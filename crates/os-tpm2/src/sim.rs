//! Pure-Rust TCG TPM 2.0 wire-protocol simulator implementing [`Tpm2Transport`].
//!
//! Operates exclusively over verbatim big-endian TCG TPM 2.0 binary command/response packets
//! encoded and decoded by [`crate::wire`], maintaining 24 PCR registers per enabled bank
//! (`SHA-384` and/or `SHA-256`), authentic `PolicyPCR` + `PolicyOR` digest chaining,
//! AES-256-GCM + HKDF-SHA-384 sealed object protection bound to persistent primary seeds,
//! HMAC-based `TPM2_Quote` attestation, and optional `state_file` persistence across reboots.

use crate::transport::Tpm2Transport;
use crate::wire::{
    self, AttestQuote, AuthCommand, MAX_POLICY_OR_DIGESTS, ParsedPublicArea, PcrSelection,
    TPM_ALG_HMAC, TPM_ALG_KEYEDHASH, TPM_ALG_NULL, TPM_ALG_SHA256, TPM_ALG_SHA384, TPM_CAP_PCRS,
    TPM_GENERATED_VALUE, TPM_PCR_COUNT, TPM_PCR_SELECT_BYTES, TPM_RC_ATTRIBUTES,
    TPM_RC_BAD_AUTH, TPM_RC_COMMAND_CODE, TPM_RC_COMMAND_SIZE, TPM_RC_FAILURE, TPM_RC_HANDLE,
    TPM_RC_HASH, TPM_RC_INTEGRITY, TPM_RC_POLICY_FAIL, TPM_RC_SIGNATURE, TPM_RC_SIZE,
    TPM_RC_SUCCESS, TPM_RC_TICKET, TPM_RC_VALUE, TPM_RH_ENDORSEMENT, TPM_RH_NULL, TPM_RH_OWNER,
    TPM_RS_PW, TPM_SE_HMAC, TPM_SE_POLICY, TPM_SE_TRIAL, TPM_ST_ATTEST_QUOTE, TPM_ST_CREATION,
    TPM_ST_HASHCHECK, TPM_ST_NO_SESSIONS, TPM_ST_SESSIONS, TPM_ST_VERIFIED, TPM_SU_CLEAR,
    TPM_SU_STATE, TPM2_CC_CREATE, TPM2_CC_CREATE_PRIMARY, TPM2_CC_FLUSH_CONTEXT,
    TPM2_CC_GET_CAPABILITY, TPM2_CC_LOAD, TPM2_CC_PCR_EXTEND, TPM2_CC_PCR_READ,
    TPM2_CC_POLICY_AUTHORIZE, TPM2_CC_POLICY_GET_DIGEST, TPM2_CC_POLICY_OR, TPM2_CC_POLICY_PCR,
    TPM2_CC_QUOTE, TPM2_CC_SIGN, TPM2_CC_START_AUTH_SESSION, TPM2_CC_STARTUP, TPM2_CC_UNSEAL,
    TPM2_CC_VERIFY_SIGNATURE, TPMA_OBJECT_DECRYPT, TPMA_OBJECT_RESTRICTED,
    TPMA_OBJECT_SENSITIVEDATAORIGIN, TPMA_OBJECT_SIGN_ENCRYPT, TPMA_OBJECT_USERWITHAUTH,
    TpmClockInfo, TpmSignature, VerifiedTicket, WireReader, WireWriter,
};
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit as AesKeyInit, Nonce};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit as HmacKeyInit, Mac};
use os_abi::tpm_ctl::PcrBank;
use serde::{Deserialize, Serialize};
use sha2::{Sha256, Sha384};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

type HmacSha256 = Hmac<Sha256>;
type HmacSha384 = Hmac<Sha384>;

const SIM_SEED_LEN: usize = 48;
const SIM_SEALED_VERSION_V1: u8 = 1;
const SIM_SEALED_VERSION_V2: u8 = 2;
const SIM_NONCE_LEN: usize = 12;
const SIM_GCM_TAG_LEN: usize = 16;
const SIM_STATE_VERSION: u32 = 1;
const SIM_FIRMWARE_VERSION: u64 = 0x0001_0000_0000_0001;
const MAX_PCR_READ_PER_CALL: usize = 8;

/// Configuration for [`SimTpm2Transport`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SimTpm2Config {
    /// Whether the `SHA-384` PCR bank (`0x000c`) is allocated and advertised in `TPM_CAP_PCRS`.
    pub enable_sha384: bool,
    /// Whether the `SHA-256` PCR bank (`0x000b`) is allocated and advertised in `TPM_CAP_PCRS`.
    pub enable_sha256: bool,
    /// Optional path persisting the hardware storage/endorsement seeds across reboots while
    /// resetting volatile PCR registers to all-zeros on each boot.
    pub state_file: Option<PathBuf>,
}

impl Default for SimTpm2Config {
    fn default() -> Self {
        Self {
            enable_sha384: true,
            enable_sha256: true,
            state_file: None,
        }
    }
}

#[derive(Serialize, Deserialize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct SimPersistentStateFile {
    #[zeroize(skip)]
    version: u32,
    storage_seed_b64: String,
    endorsement_seed_b64: String,
    #[zeroize(skip)]
    reset_count: u32,
    #[zeroize(skip)]
    clock_ms: u64,
}

struct LoadedObject {
    hierarchy: u32,
    parsed: ParsedPublicArea,
    name: Vec<u8>,
    qualified_name: Vec<u8>,
    user_auth: Zeroizing<Vec<u8>>,
    secret: Zeroizing<Vec<u8>>,
}

struct AuthSession {
    session_type: u8,
    auth_hash: PcrBank,
    policy_digest: Vec<u8>,
}

/// Pure-Rust TCG TPM 2.0 wire-protocol simulator.
pub struct SimTpm2Transport {
    config: SimTpm2Config,
    storage_seed: Zeroizing<[u8; SIM_SEED_LEN]>,
    endorsement_seed: Zeroizing<[u8; SIM_SEED_LEN]>,
    null_seed: Zeroizing<[u8; SIM_SEED_LEN]>,
    reset_count: u32,
    restart_count: u32,
    clock_ms: u64,
    pcrs_sha384: Option<[[u8; 48]; TPM_PCR_COUNT]>,
    pcrs_sha256: Option<[[u8; 32]; TPM_PCR_COUNT]>,
    pcr_update_counter: u32,
    objects: BTreeMap<u32, LoadedObject>,
    sessions: BTreeMap<u32, AuthSession>,
    next_object_handle: u32,
    next_session_handle: u32,
    started: bool,
}

impl SimTpm2Transport {
    /// Create or reopen a [`SimTpm2Transport`] with the given configuration.
    ///
    /// If `config.state_file` exists, the persistent storage & endorsement seeds are loaded
    /// while all volatile PCR banks are freshly initialized to all-zeros (simulating a reboot).
    pub fn new(config: SimTpm2Config) -> io::Result<Self> {
        let loaded = if let Some(ref path) = config.state_file {
            load_or_init_persistent_state(path)?
        } else {
            LoadedSimSeeds {
                storage_seed: random_seed()?,
                endorsement_seed: random_seed()?,
                reset_count: 1,
                clock_ms: 1000,
            }
        };
        let LoadedSimSeeds {
            storage_seed,
            endorsement_seed,
            reset_count,
            clock_ms,
        } = loaded;

        let null_seed = random_seed()?;
        let pcrs_sha384 = config.enable_sha384.then_some([[0u8; 48]; TPM_PCR_COUNT]);
        let pcrs_sha256 = config.enable_sha256.then_some([[0u8; 32]; TPM_PCR_COUNT]);

        Ok(Self {
            config,
            storage_seed,
            endorsement_seed,
            null_seed,
            reset_count,
            restart_count: 0,
            clock_ms,
            pcrs_sha384,
            pcrs_sha256,
            pcr_update_counter: 0,
            objects: BTreeMap::new(),
            sessions: BTreeMap::new(),
            next_object_handle: 0x8000_0000,
            next_session_handle: 0x0300_0000,
            started: false,
        })
    }

    /// Simulate a clean platform reboot: preserve persistent hardware seeds (`storage_seed` &
    /// `endorsement_seed`), reset all volatile PCR banks to all-zeros, clear all loaded
    /// transient handles and auth sessions, rotate the ephemeral `TPM_RH_NULL` seed, and
    /// increment `reset_count`.
    pub fn reset_for_reboot(&mut self) -> io::Result<()> {
        if let Some(ref mut bank) = self.pcrs_sha384 {
            *bank = [[0u8; 48]; TPM_PCR_COUNT];
        }
        if let Some(ref mut bank) = self.pcrs_sha256 {
            *bank = [[0u8; 32]; TPM_PCR_COUNT];
        }
        self.pcr_update_counter = 0;
        self.objects.clear();
        self.sessions.clear();
        self.next_object_handle = 0x8000_0000;
        self.next_session_handle = 0x0300_0000;
        self.null_seed = random_seed()?;
        self.reset_count = self.reset_count.saturating_add(1);
        self.clock_ms = self.clock_ms.saturating_add(1000);
        self.started = false;
        if let Some(ref path) = self.config.state_file {
            persist_state_file(
                path,
                &self.storage_seed,
                &self.endorsement_seed,
                self.reset_count,
                self.clock_ms,
            )?;
        }
        Ok(())
    }

    /// Return the simulator configuration.
    pub fn config(&self) -> &SimTpm2Config {
        &self.config
    }

    /// Return `true` if `TPM2_Startup` has been executed since the last boot/reset.
    pub const fn is_started(&self) -> bool {
        self.started
    }

    fn pcr_slice(&self, bank: PcrBank, index: u8) -> Option<&[u8]> {
        let idx = usize::from(index);
        if idx >= TPM_PCR_COUNT {
            return None;
        }
        match bank {
            PcrBank::Sha384 => self.pcrs_sha384.as_ref().map(|b| b[idx].as_slice()),
            PcrBank::Sha256 => self.pcrs_sha256.as_ref().map(|b| b[idx].as_slice()),
        }
    }

    fn extend_pcr(&mut self, bank: PcrBank, index: u8, digest: &[u8]) -> Result<(), u32> {
        let idx = usize::from(index);
        if idx >= TPM_PCR_COUNT || digest.len() != bank.digest_len() {
            return Err(TPM_RC_VALUE);
        }
        match bank {
            PcrBank::Sha384 => {
                let bank_regs = self.pcrs_sha384.as_mut().ok_or(TPM_RC_HASH)?;
                let next = wire::hash_chunks(PcrBank::Sha384, &[&bank_regs[idx], digest]);
                bank_regs[idx].copy_from_slice(&next);
            }
            PcrBank::Sha256 => {
                let bank_regs = self.pcrs_sha256.as_mut().ok_or(TPM_RC_HASH)?;
                let next = wire::hash_chunks(PcrBank::Sha256, &[&bank_regs[idx], digest]);
                bank_regs[idx].copy_from_slice(&next);
            }
        }
        Ok(())
    }

    fn compute_live_pcr_digest(
        &self,
        hash_bank: PcrBank,
        selections: &[PcrSelection],
    ) -> Result<Vec<u8>, u32> {
        let mut concat: Vec<u8> = Vec::new();
        for sel in selections {
            let sel_bank = wire::pcr_bank_from_alg(sel.hash_alg).ok_or(TPM_RC_HASH)?;
            for pcr in sel.selected_pcrs() {
                let val = self.pcr_slice(sel_bank, pcr).ok_or(TPM_RC_HASH)?;
                concat.extend_from_slice(val);
            }
        }
        Ok(wire::hash_for_bank(hash_bank, &concat))
    }

    fn alloc_object_handle(&mut self) -> Result<u32, u32> {
        let handle = self.next_object_handle;
        self.next_object_handle = self
            .next_object_handle
            .checked_add(1)
            .ok_or(TPM_RC_FAILURE)?;
        Ok(handle)
    }

    fn alloc_session_handle(&mut self) -> Result<u32, u32> {
        let handle = self.next_session_handle;
        self.next_session_handle = self
            .next_session_handle
            .checked_add(1)
            .ok_or(TPM_RC_FAILURE)?;
        Ok(handle)
    }

    fn dispatch(&mut self, command: &[u8]) -> Result<Vec<u8>, u32> {
        let (hdr, mut r) = wire::parse_packet_header(command).map_err(|_| TPM_RC_COMMAND_SIZE)?;
        self.clock_ms = self.clock_ms.saturating_add(1);

        match hdr.code {
            TPM2_CC_STARTUP => self.handle_startup(hdr.tag, &mut r),
            TPM2_CC_GET_CAPABILITY => self.handle_get_capability(hdr.tag, &mut r),
            TPM2_CC_PCR_EXTEND => self.handle_pcr_extend(hdr.tag, &mut r),
            TPM2_CC_PCR_READ => self.handle_pcr_read(hdr.tag, &mut r),
            TPM2_CC_START_AUTH_SESSION => self.handle_start_auth_session(hdr.tag, &mut r),
            TPM2_CC_POLICY_PCR => self.handle_policy_pcr(hdr.tag, &mut r),
            TPM2_CC_POLICY_OR => self.handle_policy_or(hdr.tag, &mut r),
            TPM2_CC_POLICY_AUTHORIZE => self.handle_policy_authorize(hdr.tag, &mut r),
            TPM2_CC_POLICY_GET_DIGEST => self.handle_policy_get_digest(hdr.tag, &mut r),
            TPM2_CC_CREATE_PRIMARY => self.handle_create_primary(hdr.tag, &mut r),
            TPM2_CC_CREATE => self.handle_create(hdr.tag, &mut r),
            TPM2_CC_LOAD => self.handle_load(hdr.tag, &mut r),
            TPM2_CC_UNSEAL => self.handle_unseal(hdr.tag, &mut r),
            TPM2_CC_QUOTE => self.handle_quote(hdr.tag, &mut r),
            TPM2_CC_SIGN => self.handle_sign(hdr.tag, &mut r),
            TPM2_CC_VERIFY_SIGNATURE => self.handle_verify_signature(hdr.tag, &mut r),
            TPM2_CC_FLUSH_CONTEXT => self.handle_flush_context(hdr.tag, &mut r),
            _ => Err(TPM_RC_COMMAND_CODE),
        }
    }

    fn handle_startup(&mut self, tag: u16, r: &mut WireReader<'_>) -> Result<Vec<u8>, u32> {
        if tag != TPM_ST_NO_SESSIONS {
            return Err(TPM_RC_VALUE);
        }
        let startup_type = r.read_u16().map_err(|_| TPM_RC_COMMAND_SIZE)?;
        r.ensure_eof().map_err(|_| TPM_RC_COMMAND_SIZE)?;
        if startup_type != TPM_SU_CLEAR && startup_type != TPM_SU_STATE {
            return Err(TPM_RC_VALUE);
        }
        if startup_type == TPM_SU_STATE {
            self.restart_count = self.restart_count.saturating_add(1);
        }
        self.started = true;
        WireWriter::with_header_placeholder()
            .finish_packet(TPM_ST_NO_SESSIONS, TPM_RC_SUCCESS)
            .map_err(|_| TPM_RC_FAILURE)
    }

    fn handle_get_capability(&self, tag: u16, r: &mut WireReader<'_>) -> Result<Vec<u8>, u32> {
        if tag != TPM_ST_NO_SESSIONS {
            return Err(TPM_RC_VALUE);
        }
        let capability = r.read_u32().map_err(|_| TPM_RC_COMMAND_SIZE)?;
        let _property = r.read_u32().map_err(|_| TPM_RC_COMMAND_SIZE)?;
        let _property_count = r.read_u32().map_err(|_| TPM_RC_COMMAND_SIZE)?;
        r.ensure_eof().map_err(|_| TPM_RC_COMMAND_SIZE)?;

        if capability != TPM_CAP_PCRS {
            return Err(TPM_RC_VALUE);
        }

        let mut selections = Vec::new();
        if self.pcrs_sha384.is_some() {
            selections.push(PcrSelection {
                hash_alg: TPM_ALG_SHA384,
                pcr_select: vec![0xff; TPM_PCR_SELECT_BYTES],
            });
        }
        if self.pcrs_sha256.is_some() {
            selections.push(PcrSelection {
                hash_alg: TPM_ALG_SHA256,
                pcr_select: vec![0xff; TPM_PCR_SELECT_BYTES],
            });
        }

        let mut w = WireWriter::with_header_placeholder();
        w.write_u8(0); // moreData = NO
        w.write_u32(TPM_CAP_PCRS);
        wire::write_pcr_selection_list(&mut w, &selections).map_err(|_| TPM_RC_FAILURE)?;
        w.finish_packet(TPM_ST_NO_SESSIONS, TPM_RC_SUCCESS)
            .map_err(|_| TPM_RC_FAILURE)
    }

    fn handle_pcr_extend(&mut self, tag: u16, r: &mut WireReader<'_>) -> Result<Vec<u8>, u32> {
        if tag != TPM_ST_SESSIONS {
            return Err(TPM_RC_VALUE);
        }
        let pcr_handle = r.read_u32().map_err(|_| TPM_RC_COMMAND_SIZE)?;
        let pcr = u8::try_from(pcr_handle).map_err(|_| TPM_RC_HANDLE)?;
        if usize::from(pcr) >= TPM_PCR_COUNT {
            return Err(TPM_RC_HANDLE);
        }
        let _auths = AuthCommand::read_area(r).map_err(|_| TPM_RC_SIZE)?;
        let count = usize::try_from(r.read_u32().map_err(|_| TPM_RC_COMMAND_SIZE)?)
            .map_err(|_| TPM_RC_SIZE)?;
        if count == 0 || count > 8 {
            return Err(TPM_RC_SIZE);
        }
        let mut updates: Vec<(PcrBank, Vec<u8>)> = Vec::with_capacity(count);
        for _ in 0..count {
            let alg = r.read_u16().map_err(|_| TPM_RC_COMMAND_SIZE)?;
            let dlen = wire::alg_digest_len(alg).ok_or(TPM_RC_HASH)?;
            let digest = r.read_exact(dlen).map_err(|_| TPM_RC_COMMAND_SIZE)?.to_vec();
            if let Some(bank) = wire::pcr_bank_from_alg(alg) {
                updates.push((bank, digest));
            }
        }
        r.ensure_eof().map_err(|_| TPM_RC_COMMAND_SIZE)?;

        let mut extended_any = false;
        for (bank, digest) in updates {
            let bank_enabled = match bank {
                PcrBank::Sha384 => self.pcrs_sha384.is_some(),
                PcrBank::Sha256 => self.pcrs_sha256.is_some(),
            };
            if bank_enabled {
                self.extend_pcr(bank, pcr, &digest)?;
                extended_any = true;
            }
        }
        if !extended_any {
            return Err(TPM_RC_HASH);
        }
        self.pcr_update_counter = self.pcr_update_counter.saturating_add(1);

        let mut w = WireWriter::with_header_placeholder();
        w.write_u32(0); // parameterSize = 0
        wire::write_empty_auth_response(&mut w);
        w.finish_packet(TPM_ST_SESSIONS, TPM_RC_SUCCESS)
            .map_err(|_| TPM_RC_FAILURE)
    }

    fn handle_pcr_read(&self, tag: u16, r: &mut WireReader<'_>) -> Result<Vec<u8>, u32> {
        if tag != TPM_ST_NO_SESSIONS {
            return Err(TPM_RC_VALUE);
        }
        let selections_in = wire::read_pcr_selection_list(r).map_err(|_| TPM_RC_SIZE)?;
        r.ensure_eof().map_err(|_| TPM_RC_COMMAND_SIZE)?;

        let mut selections_out = Vec::with_capacity(selections_in.len());
        let mut values: Vec<Vec<u8>> = Vec::new();

        for sel in &selections_in {
            let mut out_mask = vec![0u8; sel.pcr_select.len()];
            if let Some(bank) = wire::pcr_bank_from_alg(sel.hash_alg) {
                for pcr in sel.selected_pcrs() {
                    if values.len() >= MAX_PCR_READ_PER_CALL {
                        break;
                    }
                    if let Some(val) = self.pcr_slice(bank, pcr) {
                        out_mask[(pcr / 8) as usize] |= 1u8 << (pcr % 8);
                        values.push(val.to_vec());
                    }
                }
            }
            selections_out.push(PcrSelection {
                hash_alg: sel.hash_alg,
                pcr_select: out_mask,
            });
        }

        let mut w = WireWriter::with_header_placeholder();
        w.write_u32(self.pcr_update_counter);
        wire::write_pcr_selection_list(&mut w, &selections_out).map_err(|_| TPM_RC_FAILURE)?;
        w.write_u32(values.len() as u32);
        for v in &values {
            w.write_tpm2b(v).map_err(|_| TPM_RC_FAILURE)?;
        }
        w.finish_packet(TPM_ST_NO_SESSIONS, TPM_RC_SUCCESS)
            .map_err(|_| TPM_RC_FAILURE)
    }

    fn handle_start_auth_session(
        &mut self,
        tag: u16,
        r: &mut WireReader<'_>,
    ) -> Result<Vec<u8>, u32> {
        if tag != TPM_ST_NO_SESSIONS {
            return Err(TPM_RC_VALUE);
        }
        let _tpm_key = r.read_u32().map_err(|_| TPM_RC_COMMAND_SIZE)?;
        let _bind = r.read_u32().map_err(|_| TPM_RC_COMMAND_SIZE)?;
        let nonce_caller = r.read_tpm2b(64).map_err(|_| TPM_RC_SIZE)?;
        if nonce_caller.len() < 16 {
            return Err(TPM_RC_SIZE);
        }
        let _encrypted_salt = r.read_tpm2b(256).map_err(|_| TPM_RC_SIZE)?;
        let session_type = r.read_u8().map_err(|_| TPM_RC_COMMAND_SIZE)?;
        if !matches!(session_type, TPM_SE_HMAC | TPM_SE_POLICY | TPM_SE_TRIAL) {
            return Err(TPM_RC_VALUE);
        }
        let sym_alg = r.read_u16().map_err(|_| TPM_RC_COMMAND_SIZE)?;
        if sym_alg != TPM_ALG_NULL {
            return Err(TPM_RC_VALUE);
        }
        let auth_hash_alg = r.read_u16().map_err(|_| TPM_RC_COMMAND_SIZE)?;
        r.ensure_eof().map_err(|_| TPM_RC_COMMAND_SIZE)?;

        let auth_hash = wire::pcr_bank_from_alg(auth_hash_alg).ok_or(TPM_RC_HASH)?;
        let handle = self.alloc_session_handle()?;
        self.sessions.insert(
            handle,
            AuthSession {
                session_type,
                auth_hash,
                policy_digest: vec![0u8; auth_hash.digest_len()],
            },
        );

        let mut nonce_tpm = [0u8; 16];
        getrandom::fill(&mut nonce_tpm).map_err(|_| TPM_RC_FAILURE)?;

        let mut w = WireWriter::with_header_placeholder();
        w.write_u32(handle);
        w.write_tpm2b(&nonce_tpm).map_err(|_| TPM_RC_FAILURE)?;
        w.finish_packet(TPM_ST_NO_SESSIONS, TPM_RC_SUCCESS)
            .map_err(|_| TPM_RC_FAILURE)
    }

    fn handle_policy_pcr(&mut self, tag: u16, r: &mut WireReader<'_>) -> Result<Vec<u8>, u32> {
        if tag != TPM_ST_NO_SESSIONS {
            return Err(TPM_RC_VALUE);
        }
        let session_handle = r.read_u32().map_err(|_| TPM_RC_COMMAND_SIZE)?;
        let expected_pcr_digest = r.read_tpm2b(64).map_err(|_| TPM_RC_SIZE)?.to_vec();
        let selections = wire::read_pcr_selection_list(r).map_err(|_| TPM_RC_SIZE)?;
        r.ensure_eof().map_err(|_| TPM_RC_COMMAND_SIZE)?;

        let (session_type, auth_hash) = {
            let sess = self.sessions.get(&session_handle).ok_or(TPM_RC_HANDLE)?;
            (sess.session_type, sess.auth_hash)
        };
        if session_type != TPM_SE_POLICY && session_type != TPM_SE_TRIAL {
            return Err(TPM_RC_HANDLE);
        }

        let effective_digest = if session_type == TPM_SE_TRIAL && !expected_pcr_digest.is_empty() {
            if expected_pcr_digest.len() != auth_hash.digest_len() {
                return Err(TPM_RC_SIZE);
            }
            expected_pcr_digest
        } else {
            let live_digest = self.compute_live_pcr_digest(auth_hash, &selections)?;
            if !expected_pcr_digest.is_empty()
                && (expected_pcr_digest.len() != live_digest.len()
                    || !bool::from(expected_pcr_digest.as_slice().ct_eq(&live_digest)))
            {
                return Err(TPM_RC_VALUE);
            }
            live_digest
        };

        let sel_bytes = wire::marshal_pcr_selection_list(&selections).map_err(|_| TPM_RC_FAILURE)?;
        let cc_be = TPM2_CC_POLICY_PCR.to_be_bytes();

        let sess = self.sessions.get_mut(&session_handle).ok_or(TPM_RC_HANDLE)?;
        sess.policy_digest = wire::hash_chunks(
            auth_hash,
            &[&sess.policy_digest, &cc_be, &sel_bytes, &effective_digest],
        );

        WireWriter::with_header_placeholder()
            .finish_packet(TPM_ST_NO_SESSIONS, TPM_RC_SUCCESS)
            .map_err(|_| TPM_RC_FAILURE)
    }

    fn handle_policy_or(&mut self, tag: u16, r: &mut WireReader<'_>) -> Result<Vec<u8>, u32> {
        if tag != TPM_ST_NO_SESSIONS {
            return Err(TPM_RC_VALUE);
        }
        let session_handle = r.read_u32().map_err(|_| TPM_RC_COMMAND_SIZE)?;
        let count = usize::try_from(r.read_u32().map_err(|_| TPM_RC_COMMAND_SIZE)?)
            .map_err(|_| TPM_RC_SIZE)?;
        if !(2..=MAX_POLICY_OR_DIGESTS).contains(&count) {
            return Err(TPM_RC_VALUE);
        }
        let mut digests = Vec::with_capacity(count);
        for _ in 0..count {
            digests.push(r.read_tpm2b(64).map_err(|_| TPM_RC_SIZE)?.to_vec());
        }
        r.ensure_eof().map_err(|_| TPM_RC_COMMAND_SIZE)?;

        let sess = self.sessions.get_mut(&session_handle).ok_or(TPM_RC_HANDLE)?;
        if sess.session_type != TPM_SE_POLICY && sess.session_type != TPM_SE_TRIAL {
            return Err(TPM_RC_HANDLE);
        }
        let expected_len = sess.auth_hash.digest_len();
        for d in &digests {
            if d.len() != expected_len {
                return Err(TPM_RC_SIZE);
            }
        }

        if sess.session_type == TPM_SE_POLICY {
            let mut matched = subtle::Choice::from(0u8);
            for d in &digests {
                matched |= sess.policy_digest.as_slice().ct_eq(d.as_slice());
            }
            if !bool::from(matched) {
                return Err(TPM_RC_VALUE);
            }
        }

        sess.policy_digest =
            wire::compute_policy_or_digest(sess.auth_hash, &digests).map_err(|_| TPM_RC_FAILURE)?;

        WireWriter::with_header_placeholder()
            .finish_packet(TPM_ST_NO_SESSIONS, TPM_RC_SUCCESS)
            .map_err(|_| TPM_RC_FAILURE)
    }

    fn compute_verified_ticket(
        &self,
        hierarchy: u32,
        digest: &[u8],
        key_sign: &[u8],
    ) -> Result<Vec<u8>, u32> {
        let (seed, tag): (&[u8; SIM_SEED_LEN], &[u8]) = match hierarchy {
            TPM_RH_OWNER => (&self.storage_seed, b"owner"),
            TPM_RH_ENDORSEMENT => (&self.endorsement_seed, b"endorsement"),
            _ => return Err(TPM_RC_TICKET),
        };
        let hk = Hkdf::<Sha384>::new(Some(tag), seed.as_slice());
        let mut proof_key = Zeroizing::new([0u8; 48]);
        hk.expand(b"os-tpm2-sim-ticket-proof-v1", &mut *proof_key)
            .map_err(|_| TPM_RC_FAILURE)?;

        let mut msg = Vec::with_capacity(2 + 2 + digest.len() + 2 + key_sign.len());
        msg.extend_from_slice(&TPM_ST_VERIFIED.to_be_bytes());
        msg.extend_from_slice(
            &u16::try_from(digest.len())
                .map_err(|_| TPM_RC_SIZE)?
                .to_be_bytes(),
        );
        msg.extend_from_slice(digest);
        msg.extend_from_slice(
            &u16::try_from(key_sign.len())
                .map_err(|_| TPM_RC_SIZE)?
                .to_be_bytes(),
        );
        msg.extend_from_slice(key_sign);
        compute_hmac(PcrBank::Sha384, proof_key.as_slice(), &msg)
    }

    fn handle_policy_authorize(
        &mut self,
        tag: u16,
        r: &mut WireReader<'_>,
    ) -> Result<Vec<u8>, u32> {
        if tag != TPM_ST_NO_SESSIONS {
            return Err(TPM_RC_VALUE);
        }
        let session_handle = r.read_u32().map_err(|_| TPM_RC_COMMAND_SIZE)?;
        let approved_policy = r.read_tpm2b(64).map_err(|_| TPM_RC_SIZE)?.to_vec();
        let policy_ref = r.read_tpm2b(64).map_err(|_| TPM_RC_SIZE)?.to_vec();
        let key_sign = r.read_tpm2b(128).map_err(|_| TPM_RC_SIZE)?.to_vec();
        let check_ticket = VerifiedTicket::read_from(r).map_err(|_| TPM_RC_TICKET)?;
        r.ensure_eof().map_err(|_| TPM_RC_COMMAND_SIZE)?;

        if key_sign.is_empty() {
            return Err(TPM_RC_SIZE);
        }

        let (session_type, auth_hash, current_policy_digest) = {
            let sess = self.sessions.get(&session_handle).ok_or(TPM_RC_HANDLE)?;
            (sess.session_type, sess.auth_hash, sess.policy_digest.clone())
        };
        if session_type != TPM_SE_POLICY && session_type != TPM_SE_TRIAL {
            return Err(TPM_RC_HANDLE);
        }
        if approved_policy.len() != auth_hash.digest_len() {
            return Err(TPM_RC_SIZE);
        }

        if session_type == TPM_SE_POLICY {
            // 1. Current session policy digest MUST match the approvedPolicy being authorized.
            if current_policy_digest.len() != approved_policy.len()
                || !bool::from(
                    current_policy_digest
                        .as_slice()
                        .ct_eq(approved_policy.as_slice()),
                )
            {
                return Err(TPM_RC_VALUE);
            }
            // 2. Verify checkTicket authenticates aHash = H(approvedPolicy || policyRef) under keySign.
            let a_hash =
                wire::compute_policy_authorize_a_hash(auth_hash, &approved_policy, &policy_ref)
                    .map_err(|_| TPM_RC_SIZE)?;
            let expected_ticket =
                self.compute_verified_ticket(check_ticket.hierarchy, &a_hash, &key_sign)?;
            if check_ticket.digest.len() != expected_ticket.len()
                || !bool::from(
                    check_ticket
                        .digest
                        .as_slice()
                        .ct_eq(expected_ticket.as_slice()),
                )
            {
                return Err(TPM_RC_TICKET);
            }
        }

        let next_digest =
            wire::compute_policy_authorize_digest(auth_hash, &key_sign, &policy_ref)
                .map_err(|_| TPM_RC_FAILURE)?;
        let sess = self.sessions.get_mut(&session_handle).ok_or(TPM_RC_HANDLE)?;
        sess.policy_digest = next_digest;

        WireWriter::with_header_placeholder()
            .finish_packet(TPM_ST_NO_SESSIONS, TPM_RC_SUCCESS)
            .map_err(|_| TPM_RC_FAILURE)
    }

    fn handle_policy_get_digest(&self, tag: u16, r: &mut WireReader<'_>) -> Result<Vec<u8>, u32> {
        if tag != TPM_ST_NO_SESSIONS {
            return Err(TPM_RC_VALUE);
        }
        let session_handle = r.read_u32().map_err(|_| TPM_RC_COMMAND_SIZE)?;
        r.ensure_eof().map_err(|_| TPM_RC_COMMAND_SIZE)?;

        let sess = self.sessions.get(&session_handle).ok_or(TPM_RC_HANDLE)?;
        let mut w = WireWriter::with_header_placeholder();
        w.write_tpm2b(&sess.policy_digest)
            .map_err(|_| TPM_RC_FAILURE)?;
        w.finish_packet(TPM_ST_NO_SESSIONS, TPM_RC_SUCCESS)
            .map_err(|_| TPM_RC_FAILURE)
    }

    fn handle_create_primary(&mut self, tag: u16, r: &mut WireReader<'_>) -> Result<Vec<u8>, u32> {
        if tag != TPM_ST_SESSIONS {
            return Err(TPM_RC_VALUE);
        }
        let primary_handle = r.read_u32().map_err(|_| TPM_RC_COMMAND_SIZE)?;
        let _auths = AuthCommand::read_area(r).map_err(|_| TPM_RC_SIZE)?;
        let in_sensitive_bytes = r.read_tpm2b(1024).map_err(|_| TPM_RC_SIZE)?;
        let in_public = r.read_tpm2b(4096).map_err(|_| TPM_RC_SIZE)?.to_vec();
        let _outside_info = r.read_tpm2b(64).map_err(|_| TPM_RC_SIZE)?;
        let _creation_pcr = wire::read_pcr_selection_list(r).map_err(|_| TPM_RC_SIZE)?;
        r.ensure_eof().map_err(|_| TPM_RC_COMMAND_SIZE)?;

        let primary_user_auth = if in_sensitive_bytes.is_empty() {
            Zeroizing::new(Vec::new())
        } else {
            let mut sr = WireReader::new(in_sensitive_bytes);
            let ua = Zeroizing::new(sr.read_tpm2b(64).map_err(|_| TPM_RC_SIZE)?.to_vec());
            let _data = sr.read_tpm2b(1024).map_err(|_| TPM_RC_SIZE)?;
            sr.ensure_eof().map_err(|_| TPM_RC_SIZE)?;
            ua
        };

        let (hierarchy_seed, hierarchy_tag): (&[u8; SIM_SEED_LEN], &[u8]) = match primary_handle {
            TPM_RH_OWNER => (&self.storage_seed, b"owner"),
            TPM_RH_ENDORSEMENT => (&self.endorsement_seed, b"endorsement"),
            TPM_RH_NULL => (&self.null_seed, b"null"),
            _ => return Err(TPM_RC_HANDLE),
        };

        let parsed_in = wire::parse_public_area(&in_public).map_err(|_| TPM_RC_VALUE)?;
        let name_bank = wire::pcr_bank_from_alg(parsed_in.name_alg).ok_or(TPM_RC_HASH)?;

        // Deterministically derive primary secret & public unique from (hierarchy_seed, in_public),
        // matching real TPM 2.0 KDFa primary key derivation so SRK & AK survive reboots.
        let mut info = Vec::with_capacity(32 + in_public.len());
        info.extend_from_slice(b"os-tpm2-sim-primary-v1");
        info.extend_from_slice(&primary_handle.to_be_bytes());
        info.extend_from_slice(&in_public);

        let hk = Hkdf::<Sha384>::new(Some(hierarchy_tag), hierarchy_seed.as_slice());
        let mut primary_secret = Zeroizing::new(vec![0u8; 48]);
        hk.expand(&info, &mut primary_secret)
            .map_err(|_| TPM_RC_FAILURE)?;

        let mut unique = vec![0u8; name_bank.digest_len()];
        let hk_pub = Hkdf::<Sha384>::new(Some(b"os-tpm2-sim-pub-v1"), primary_secret.as_slice());
        hk_pub
            .expand(b"unique", &mut unique)
            .map_err(|_| TPM_RC_FAILURE)?;

        let out_public = wire::with_public_unique(&in_public, &unique).map_err(|_| TPM_RC_VALUE)?;
        let parsed_out = wire::parse_public_area(&out_public).map_err(|_| TPM_RC_FAILURE)?;
        let name = wire::compute_object_name(parsed_out.name_alg, &out_public)
            .map_err(|_| TPM_RC_FAILURE)?;
        let qualified_name = wire::compute_qualified_name(
            parsed_out.name_alg,
            &primary_handle.to_be_bytes(),
            &name,
        )
        .map_err(|_| TPM_RC_FAILURE)?;

        let obj_handle = self.alloc_object_handle()?;
        self.objects.insert(
            obj_handle,
            LoadedObject {
                hierarchy: primary_handle,
                parsed: parsed_out,
                name: name.clone(),
                qualified_name,
                user_auth: primary_user_auth,
                secret: primary_secret,
            },
        );

        let mut params = WireWriter::new();
        params.write_tpm2b(&out_public).map_err(|_| TPM_RC_FAILURE)?;
        params.write_u16(0); // creationData
        params.write_u16(0); // creationHash
        params.write_u16(TPM_ST_CREATION);
        params.write_u32(primary_handle);
        params.write_u16(0); // ticket digest
        params.write_tpm2b(&name).map_err(|_| TPM_RC_FAILURE)?;
        let param_bytes = params.finish_raw();

        let mut w = WireWriter::with_header_placeholder();
        w.write_u32(obj_handle);
        w.write_u32(param_bytes.len() as u32);
        w.write_bytes(&param_bytes);
        wire::write_empty_auth_response(&mut w);
        w.finish_packet(TPM_ST_SESSIONS, TPM_RC_SUCCESS)
            .map_err(|_| TPM_RC_FAILURE)
    }

    fn handle_create(&mut self, tag: u16, r: &mut WireReader<'_>) -> Result<Vec<u8>, u32> {
        if tag != TPM_ST_SESSIONS {
            return Err(TPM_RC_VALUE);
        }
        let parent_handle = r.read_u32().map_err(|_| TPM_RC_COMMAND_SIZE)?;
        let _auths = AuthCommand::read_area(r).map_err(|_| TPM_RC_SIZE)?;
        let in_sensitive_bytes = r.read_tpm2b(2048).map_err(|_| TPM_RC_SIZE)?;
        let in_public = r.read_tpm2b(4096).map_err(|_| TPM_RC_SIZE)?.to_vec();
        let _outside_info = r.read_tpm2b(64).map_err(|_| TPM_RC_SIZE)?;
        let _creation_pcr = wire::read_pcr_selection_list(r).map_err(|_| TPM_RC_SIZE)?;
        r.ensure_eof().map_err(|_| TPM_RC_COMMAND_SIZE)?;

        let parent = self.objects.get(&parent_handle).ok_or(TPM_RC_HANDLE)?;
        let parent_required = TPMA_OBJECT_RESTRICTED | TPMA_OBJECT_DECRYPT;
        if (parent.parsed.object_attributes & parent_required) != parent_required {
            return Err(TPM_RC_ATTRIBUTES);
        }

        // Parse TPMS_SENSITIVE_CREATE { userAuth, data }.
        let mut sr = WireReader::new(in_sensitive_bytes);
        let user_auth = Zeroizing::new(sr.read_tpm2b(64).map_err(|_| TPM_RC_SIZE)?.to_vec());
        let sensitive_data = Zeroizing::new(sr.read_tpm2b(1024).map_err(|_| TPM_RC_SIZE)?.to_vec());
        sr.ensure_eof().map_err(|_| TPM_RC_SIZE)?;

        let parsed_pub = wire::parse_public_area(&in_public).map_err(|_| TPM_RC_VALUE)?;
        let name_bank = wire::pcr_bank_from_alg(parsed_pub.name_alg).ok_or(TPM_RC_HASH)?;
        if !parsed_pub.auth_policy.is_empty()
            && parsed_pub.auth_policy.len() != name_bank.digest_len()
        {
            return Err(TPM_RC_SIZE);
        }

        // Support BOTH sealed-data objects (`SENSITIVEDATAORIGIN == 0`, caller supplies data)
        // AND TPM-generated unrestricted keyed-hash HMAC signing keys (`SENSITIVEDATAORIGIN == 1`,
        // `SIGN_ENCRYPT == 1`, `data` empty, TPM generates random key + random `unique`).
        let is_tpm_generated_hmac_key = parsed_pub.obj_type == TPM_ALG_KEYEDHASH
            && (parsed_pub.object_attributes & TPMA_OBJECT_SENSITIVEDATAORIGIN) != 0
            && (parsed_pub.object_attributes & TPMA_OBJECT_SIGN_ENCRYPT) != 0
            && (parsed_pub.object_attributes & TPMA_OBJECT_RESTRICTED) == 0
            && parsed_pub.scheme_alg == TPM_ALG_HMAC;

        let (object_secret, out_public) = if is_tpm_generated_hmac_key {
            if !sensitive_data.is_empty() {
                return Err(TPM_RC_SIZE);
            }
            let mut hmac_key = Zeroizing::new(vec![0u8; name_bank.digest_len()]);
            getrandom::fill(&mut hmac_key).map_err(|_| TPM_RC_FAILURE)?;
            let mut unique_seed = Zeroizing::new([0u8; 32]);
            getrandom::fill(&mut *unique_seed).map_err(|_| TPM_RC_FAILURE)?;
            let unique = wire::hash_chunks(name_bank, &[unique_seed.as_slice(), hmac_key.as_slice()]);
            let out_pub = wire::with_public_unique(&in_public, &unique).map_err(|_| TPM_RC_VALUE)?;
            (hmac_key, out_pub)
        } else {
            if sensitive_data.is_empty() {
                return Err(TPM_RC_SIZE);
            }
            (sensitive_data, in_public)
        };

        let ua_len_u16 = u16::try_from(user_auth.len()).map_err(|_| TPM_RC_SIZE)?;
        let mut packed_sensitive = Zeroizing::new(Vec::with_capacity(
            2 + user_auth.len() + object_secret.len(),
        ));
        packed_sensitive.extend_from_slice(&ua_len_u16.to_be_bytes());
        packed_sensitive.extend_from_slice(user_auth.as_slice());
        packed_sensitive.extend_from_slice(object_secret.as_slice());

        let mut nonce_bytes = [0u8; SIM_NONCE_LEN];
        getrandom::fill(&mut nonce_bytes).map_err(|_| TPM_RC_FAILURE)?;
        let wrap_key = derive_sealed_wrap_key(
            &parent.secret,
            &nonce_bytes,
            parsed_pub.name_alg,
            &parsed_pub.auth_policy,
        )?;
        let cipher = <Aes256Gcm as AesKeyInit>::new((&*wrap_key).into());
        let nonce = Nonce::from(nonce_bytes);
        let ct = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: packed_sensitive.as_slice(),
                    aad: &out_public,
                },
            )
            .map_err(|_| TPM_RC_FAILURE)?;

        let mut out_private = Vec::with_capacity(1 + SIM_NONCE_LEN + ct.len());
        out_private.push(SIM_SEALED_VERSION_V2);
        out_private.extend_from_slice(&nonce_bytes);
        out_private.extend_from_slice(&ct);

        let mut params = WireWriter::new();
        params
            .write_tpm2b(&out_private)
            .map_err(|_| TPM_RC_FAILURE)?;
        params
            .write_tpm2b(&out_public)
            .map_err(|_| TPM_RC_FAILURE)?;
        params.write_u16(0); // creationData
        params.write_u16(0); // creationHash
        params.write_u16(TPM_ST_CREATION);
        params.write_u32(TPM_RH_OWNER);
        params.write_u16(0); // ticket digest
        let param_bytes = params.finish_raw();

        let mut w = WireWriter::with_header_placeholder();
        w.write_u32(param_bytes.len() as u32);
        w.write_bytes(&param_bytes);
        wire::write_empty_auth_response(&mut w);
        w.finish_packet(TPM_ST_SESSIONS, TPM_RC_SUCCESS)
            .map_err(|_| TPM_RC_FAILURE)
    }

    fn handle_load(&mut self, tag: u16, r: &mut WireReader<'_>) -> Result<Vec<u8>, u32> {
        if tag != TPM_ST_SESSIONS {
            return Err(TPM_RC_VALUE);
        }
        let parent_handle = r.read_u32().map_err(|_| TPM_RC_COMMAND_SIZE)?;
        let _auths = AuthCommand::read_area(r).map_err(|_| TPM_RC_SIZE)?;
        let in_private = r.read_tpm2b(4096).map_err(|_| TPM_RC_SIZE)?;
        let in_public = r.read_tpm2b(4096).map_err(|_| TPM_RC_SIZE)?.to_vec();
        r.ensure_eof().map_err(|_| TPM_RC_COMMAND_SIZE)?;

        let parent = self.objects.get(&parent_handle).ok_or(TPM_RC_HANDLE)?;
        let parent_required = TPMA_OBJECT_RESTRICTED | TPMA_OBJECT_DECRYPT;
        if (parent.parsed.object_attributes & parent_required) != parent_required {
            return Err(TPM_RC_ATTRIBUTES);
        }

        if in_private.len() < 1 + SIM_NONCE_LEN + SIM_GCM_TAG_LEN
            || !matches!(in_private[0], SIM_SEALED_VERSION_V1 | SIM_SEALED_VERSION_V2)
        {
            return Err(TPM_RC_INTEGRITY);
        }
        let private_ver = in_private[0];
        let parsed_pub = wire::parse_public_area(&in_public).map_err(|_| TPM_RC_INTEGRITY)?;

        let mut nonce_bytes = [0u8; SIM_NONCE_LEN];
        nonce_bytes.copy_from_slice(&in_private[1..1 + SIM_NONCE_LEN]);
        let ct = &in_private[1 + SIM_NONCE_LEN..];

        let wrap_key = derive_sealed_wrap_key(
            &parent.secret,
            &nonce_bytes,
            parsed_pub.name_alg,
            &parsed_pub.auth_policy,
        )?;
        let cipher = <Aes256Gcm as AesKeyInit>::new((&*wrap_key).into());
        let nonce = Nonce::from(nonce_bytes);
        let decrypted = Zeroizing::new(
            cipher
                .decrypt(&nonce, Payload { msg: ct, aad: &in_public })
                .map_err(|_| TPM_RC_INTEGRITY)?,
        );
        let (user_auth, secret) = if private_ver == SIM_SEALED_VERSION_V2 {
            if decrypted.len() < 2 {
                return Err(TPM_RC_INTEGRITY);
            }
            let ua_len = usize::from(u16::from_be_bytes([decrypted[0], decrypted[1]]));
            if ua_len > 64 || decrypted.len() < 2 + ua_len {
                return Err(TPM_RC_INTEGRITY);
            }
            let ua = Zeroizing::new(decrypted[2..2 + ua_len].to_vec());
            let sec = Zeroizing::new(decrypted[2 + ua_len..].to_vec());
            (ua, sec)
        } else {
            (Zeroizing::new(Vec::new()), decrypted)
        };

        let parent_hierarchy = parent.hierarchy;
        let parent_qualified_name = parent.qualified_name.clone();
        let name = wire::compute_object_name(parsed_pub.name_alg, &in_public)
            .map_err(|_| TPM_RC_FAILURE)?;
        let qualified_name = wire::compute_qualified_name(
            parsed_pub.name_alg,
            &parent_qualified_name,
            &name,
        )
        .map_err(|_| TPM_RC_FAILURE)?;
        let obj_handle = self.alloc_object_handle()?;
        self.objects.insert(
            obj_handle,
            LoadedObject {
                hierarchy: parent_hierarchy,
                parsed: parsed_pub,
                name: name.clone(),
                qualified_name,
                user_auth,
                secret,
            },
        );

        let mut params = WireWriter::new();
        params.write_tpm2b(&name).map_err(|_| TPM_RC_FAILURE)?;
        let param_bytes = params.finish_raw();

        let mut w = WireWriter::with_header_placeholder();
        w.write_u32(obj_handle);
        w.write_u32(param_bytes.len() as u32);
        w.write_bytes(&param_bytes);
        wire::write_empty_auth_response(&mut w);
        w.finish_packet(TPM_ST_SESSIONS, TPM_RC_SUCCESS)
            .map_err(|_| TPM_RC_FAILURE)
    }

    fn handle_unseal(&mut self, tag: u16, r: &mut WireReader<'_>) -> Result<Vec<u8>, u32> {
        if tag != TPM_ST_SESSIONS {
            return Err(TPM_RC_VALUE);
        }
        let item_handle = r.read_u32().map_err(|_| TPM_RC_COMMAND_SIZE)?;
        let auths = AuthCommand::read_area(r).map_err(|_| TPM_RC_SIZE)?;
        r.ensure_eof().map_err(|_| TPM_RC_COMMAND_SIZE)?;
        if auths.len() != 1 {
            return Err(TPM_RC_VALUE);
        }
        let auth = &auths[0];

        let (item_secret, item_policy, item_name_alg, item_attrs) = {
            let item = self.objects.get(&item_handle).ok_or(TPM_RC_HANDLE)?;
            if item.parsed.obj_type != TPM_ALG_KEYEDHASH
                || (item.parsed.object_attributes
                    & (TPMA_OBJECT_RESTRICTED | TPMA_OBJECT_DECRYPT | TPMA_OBJECT_SIGN_ENCRYPT))
                    != 0
            {
                return Err(TPM_RC_ATTRIBUTES);
            }
            (
                Zeroizing::new(item.secret.as_slice().to_vec()),
                item.parsed.auth_policy.clone(),
                item.parsed.name_alg,
                item.parsed.object_attributes,
            )
        };

        let requires_policy =
            !item_policy.is_empty() || (item_attrs & TPMA_OBJECT_USERWITHAUTH) == 0;
        if requires_policy {
            if auth.session_handle == TPM_RS_PW {
                return Err(TPM_RC_POLICY_FAIL);
            }
            let sess = self
                .sessions
                .get(&auth.session_handle)
                .ok_or(TPM_RC_HANDLE)?;
            if sess.session_type != TPM_SE_POLICY {
                return Err(TPM_RC_POLICY_FAIL);
            }
            if sess.auth_hash.tpm_alg_id() != item_name_alg {
                return Err(TPM_RC_POLICY_FAIL);
            }
            if item_policy.is_empty()
                || sess.policy_digest.len() != item_policy.len()
                || !bool::from(sess.policy_digest.as_slice().ct_eq(&item_policy))
            {
                return Err(TPM_RC_POLICY_FAIL);
            }
            if (auth.session_attributes & 0x01) == 0 {
                self.sessions.remove(&auth.session_handle);
            }
        } else if auth.session_handle != TPM_RS_PW {
            return Err(TPM_RC_POLICY_FAIL);
        }

        let mut params = WireWriter::new();
        params
            .write_tpm2b(&item_secret)
            .map_err(|_| TPM_RC_FAILURE)?;
        let param_bytes = Zeroizing::new(params.finish_raw());

        let mut w = WireWriter::with_header_placeholder();
        w.write_u32(param_bytes.len() as u32);
        w.write_bytes(param_bytes.as_slice());
        wire::write_empty_auth_response(&mut w);
        w.finish_packet(TPM_ST_SESSIONS, TPM_RC_SUCCESS)
            .map_err(|_| TPM_RC_FAILURE)
    }

    fn handle_quote(&self, tag: u16, r: &mut WireReader<'_>) -> Result<Vec<u8>, u32> {
        if tag != TPM_ST_SESSIONS {
            return Err(TPM_RC_VALUE);
        }
        let sign_handle = r.read_u32().map_err(|_| TPM_RC_COMMAND_SIZE)?;
        let _auths = AuthCommand::read_area(r).map_err(|_| TPM_RC_SIZE)?;
        let qualifying_data = r.read_tpm2b(128).map_err(|_| TPM_RC_SIZE)?.to_vec();
        let in_scheme = r.read_u16().map_err(|_| TPM_RC_COMMAND_SIZE)?;
        if in_scheme != TPM_ALG_NULL {
            if in_scheme == TPM_ALG_HMAC {
                let _scheme_hash = r.read_u16().map_err(|_| TPM_RC_COMMAND_SIZE)?;
            } else {
                return Err(TPM_RC_VALUE);
            }
        }
        let pcr_select = wire::read_pcr_selection_list(r).map_err(|_| TPM_RC_SIZE)?;
        r.ensure_eof().map_err(|_| TPM_RC_COMMAND_SIZE)?;

        let sign_obj = self.objects.get(&sign_handle).ok_or(TPM_RC_HANDLE)?;
        let req_attrs = TPMA_OBJECT_RESTRICTED | TPMA_OBJECT_SIGN_ENCRYPT;
        if sign_obj.parsed.obj_type != TPM_ALG_KEYEDHASH
            || (sign_obj.parsed.object_attributes & req_attrs) != req_attrs
            || sign_obj.parsed.scheme_alg != TPM_ALG_HMAC
        {
            return Err(TPM_RC_ATTRIBUTES);
        }

        let sign_bank =
            wire::pcr_bank_from_alg(sign_obj.parsed.name_alg).ok_or(TPM_RC_HASH)?;
        let pcr_digest = self.compute_live_pcr_digest(sign_bank, &pcr_select)?;

        let attest = AttestQuote {
            magic: TPM_GENERATED_VALUE,
            attest_type: TPM_ST_ATTEST_QUOTE,
            qualified_signer: sign_obj.qualified_name.clone(),
            extra_data: qualifying_data,
            clock_info: TpmClockInfo {
                clock: self.clock_ms,
                reset_count: self.reset_count,
                restart_count: self.restart_count,
                safe: 1,
            },
            firmware_version: SIM_FIRMWARE_VERSION,
            pcr_select,
            pcr_digest,
        };
        let quoted_bytes = attest.marshal().map_err(|_| TPM_RC_FAILURE)?;
        let attest_hash = wire::hash_for_bank(sign_bank, &quoted_bytes);
        let hmac_digest = compute_hmac(sign_bank, &sign_obj.secret, &attest_hash)?;
        let signature = TpmSignature::Hmac {
            hash_alg: sign_bank.tpm_alg_id(),
            digest: hmac_digest,
        };

        let mut params = WireWriter::new();
        params
            .write_tpm2b(&quoted_bytes)
            .map_err(|_| TPM_RC_FAILURE)?;
        signature
            .write_to(&mut params)
            .map_err(|_| TPM_RC_FAILURE)?;
        let param_bytes = params.finish_raw();

        let mut w = WireWriter::with_header_placeholder();
        w.write_u32(param_bytes.len() as u32);
        w.write_bytes(&param_bytes);
        wire::write_empty_auth_response(&mut w);
        w.finish_packet(TPM_ST_SESSIONS, TPM_RC_SUCCESS)
            .map_err(|_| TPM_RC_FAILURE)
    }

    fn handle_sign(&self, tag: u16, r: &mut WireReader<'_>) -> Result<Vec<u8>, u32> {
        if tag != TPM_ST_SESSIONS {
            return Err(TPM_RC_VALUE);
        }
        let key_handle = r.read_u32().map_err(|_| TPM_RC_COMMAND_SIZE)?;
        let mut auths = AuthCommand::read_area(r).map_err(|_| TPM_RC_SIZE)?;
        let digest = r.read_tpm2b(64).map_err(|_| TPM_RC_SIZE)?;
        let in_scheme = r.read_u16().map_err(|_| TPM_RC_COMMAND_SIZE)?;
        let in_scheme_hash = match in_scheme {
            TPM_ALG_NULL => None,
            TPM_ALG_HMAC => Some(r.read_u16().map_err(|_| TPM_RC_COMMAND_SIZE)?),
            _ => return Err(TPM_RC_VALUE),
        };
        let val_tag = r.read_u16().map_err(|_| TPM_RC_COMMAND_SIZE)?;
        let _val_hierarchy = r.read_u32().map_err(|_| TPM_RC_COMMAND_SIZE)?;
        let _val_digest = r.read_tpm2b(64).map_err(|_| TPM_RC_SIZE)?;
        r.ensure_eof().map_err(|_| TPM_RC_COMMAND_SIZE)?;
        if val_tag != TPM_ST_HASHCHECK {
            for a in &mut auths {
                a.hmac.zeroize();
            }
            return Err(TPM_RC_TICKET);
        }
        if auths.len() != 1 || auths[0].session_handle != TPM_RS_PW {
            for a in &mut auths {
                a.hmac.zeroize();
            }
            return Err(TPM_RC_VALUE);
        }
        let supplied_auth = Zeroizing::new(std::mem::take(&mut auths[0].hmac));

        let key_obj = self.objects.get(&key_handle).ok_or(TPM_RC_HANDLE)?;
        if key_obj.parsed.obj_type != TPM_ALG_KEYEDHASH
            || (key_obj.parsed.object_attributes & TPMA_OBJECT_SIGN_ENCRYPT) == 0
            || (key_obj.parsed.object_attributes & TPMA_OBJECT_RESTRICTED) != 0
            || (key_obj.parsed.object_attributes & TPMA_OBJECT_USERWITHAUTH) == 0
            || key_obj.parsed.scheme_alg != TPM_ALG_HMAC
        {
            return Err(TPM_RC_ATTRIBUTES);
        }
        if supplied_auth.len() != key_obj.user_auth.len()
            || !bool::from(supplied_auth.as_slice().ct_eq(key_obj.user_auth.as_slice()))
        {
            return Err(TPM_RC_BAD_AUTH);
        }
        let sign_bank = wire::pcr_bank_from_alg(key_obj.parsed.name_alg).ok_or(TPM_RC_HASH)?;
        if let Some(req_hash) = in_scheme_hash
            && req_hash != sign_bank.tpm_alg_id()
        {
            return Err(TPM_RC_VALUE);
        }
        if digest.len() != sign_bank.digest_len() {
            return Err(TPM_RC_SIZE);
        }

        let hmac_digest = compute_hmac(sign_bank, &key_obj.secret, digest)?;
        let signature = TpmSignature::Hmac {
            hash_alg: sign_bank.tpm_alg_id(),
            digest: hmac_digest,
        };

        let mut params = WireWriter::new();
        signature
            .write_to(&mut params)
            .map_err(|_| TPM_RC_FAILURE)?;
        let param_bytes = params.finish_raw();

        let mut w = WireWriter::with_header_placeholder();
        w.write_u32(param_bytes.len() as u32);
        w.write_bytes(&param_bytes);
        wire::write_empty_auth_response(&mut w);
        w.finish_packet(TPM_ST_SESSIONS, TPM_RC_SUCCESS)
            .map_err(|_| TPM_RC_FAILURE)
    }

    fn handle_verify_signature(&self, tag: u16, r: &mut WireReader<'_>) -> Result<Vec<u8>, u32> {
        if tag != TPM_ST_NO_SESSIONS {
            return Err(TPM_RC_VALUE);
        }
        let key_handle = r.read_u32().map_err(|_| TPM_RC_COMMAND_SIZE)?;
        let digest = r.read_tpm2b(64).map_err(|_| TPM_RC_SIZE)?;
        let signature = TpmSignature::read_from(r).map_err(|_| TPM_RC_VALUE)?;
        r.ensure_eof().map_err(|_| TPM_RC_COMMAND_SIZE)?;

        let key_obj = self.objects.get(&key_handle).ok_or(TPM_RC_HANDLE)?;
        if key_obj.parsed.obj_type != TPM_ALG_KEYEDHASH
            || (key_obj.parsed.object_attributes & TPMA_OBJECT_SIGN_ENCRYPT) == 0
            || key_obj.parsed.scheme_alg != TPM_ALG_HMAC
        {
            return Err(TPM_RC_ATTRIBUTES);
        }
        let sign_bank = wire::pcr_bank_from_alg(key_obj.parsed.name_alg).ok_or(TPM_RC_HASH)?;
        if digest.len() != sign_bank.digest_len() {
            return Err(TPM_RC_SIZE);
        }

        let TpmSignature::Hmac {
            hash_alg,
            digest: sig_bytes,
        } = signature
        else {
            return Err(TPM_RC_SIGNATURE);
        };
        if hash_alg != sign_bank.tpm_alg_id() {
            return Err(TPM_RC_SIGNATURE);
        }
        let expected = compute_hmac(sign_bank, &key_obj.secret, digest)?;
        if sig_bytes.len() != expected.len()
            || !bool::from(sig_bytes.as_slice().ct_eq(&expected))
        {
            return Err(TPM_RC_SIGNATURE);
        }

        let ticket = match key_obj.hierarchy {
            TPM_RH_OWNER | TPM_RH_ENDORSEMENT => VerifiedTicket {
                tag: TPM_ST_VERIFIED,
                hierarchy: key_obj.hierarchy,
                digest: self.compute_verified_ticket(key_obj.hierarchy, digest, &key_obj.name)?,
            },
            _ => VerifiedTicket {
                tag: TPM_ST_VERIFIED,
                hierarchy: TPM_RH_NULL,
                digest: Vec::new(),
            },
        };

        let mut w = WireWriter::with_header_placeholder();
        ticket.write_to(&mut w).map_err(|_| TPM_RC_FAILURE)?;
        w.finish_packet(TPM_ST_NO_SESSIONS, TPM_RC_SUCCESS)
            .map_err(|_| TPM_RC_FAILURE)
    }

    fn handle_flush_context(&mut self, tag: u16, r: &mut WireReader<'_>) -> Result<Vec<u8>, u32> {
        if tag != TPM_ST_NO_SESSIONS {
            return Err(TPM_RC_VALUE);
        }
        let flush_handle = r.read_u32().map_err(|_| TPM_RC_COMMAND_SIZE)?;
        r.ensure_eof().map_err(|_| TPM_RC_COMMAND_SIZE)?;

        let removed_obj = self.objects.remove(&flush_handle).is_some();
        let removed_sess = self.sessions.remove(&flush_handle).is_some();
        if !removed_obj && !removed_sess {
            return Err(TPM_RC_HANDLE);
        }

        WireWriter::with_header_placeholder()
            .finish_packet(TPM_ST_NO_SESSIONS, TPM_RC_SUCCESS)
            .map_err(|_| TPM_RC_FAILURE)
    }
}

impl Tpm2Transport for SimTpm2Transport {
    fn transact(&mut self, command: &[u8]) -> io::Result<Vec<u8>> {
        match self.dispatch(command) {
            Ok(resp) => Ok(resp),
            Err(rc) => WireWriter::with_header_placeholder()
                .finish_packet(TPM_ST_NO_SESSIONS, rc)
                .map_err(|e| io::Error::other(e.to_string())),
        }
    }

    fn backend_name(&self) -> &'static str {
        "tpm2-sim"
    }
}

fn random_seed() -> io::Result<Zeroizing<[u8; SIM_SEED_LEN]>> {
    let mut seed = Zeroizing::new([0u8; SIM_SEED_LEN]);
    getrandom::fill(&mut *seed)
        .map_err(|e| io::Error::other(format!("CSPRNG unavailable: {e}")))?;
    Ok(seed)
}

fn derive_sealed_wrap_key(
    parent_secret: &[u8],
    nonce: &[u8; SIM_NONCE_LEN],
    name_alg: u16,
    auth_policy: &[u8],
) -> Result<Zeroizing<[u8; 32]>, u32> {
    let hk = Hkdf::<Sha384>::new(Some(nonce.as_slice()), parent_secret);
    let mut info = Vec::with_capacity(24 + 2 + auth_policy.len());
    info.extend_from_slice(b"os-tpm2-sim-sealed-v1");
    info.extend_from_slice(&name_alg.to_be_bytes());
    info.extend_from_slice(auth_policy);
    let mut key = Zeroizing::new([0u8; 32]);
    hk.expand(&info, &mut *key).map_err(|_| TPM_RC_FAILURE)?;
    Ok(key)
}

fn compute_hmac(bank: PcrBank, key: &[u8], data: &[u8]) -> Result<Vec<u8>, u32> {
    match bank {
        PcrBank::Sha384 => {
            let mut mac = <HmacSha384 as HmacKeyInit>::new_from_slice(key)
                .map_err(|_| TPM_RC_FAILURE)?;
            mac.update(data);
            Ok(mac.finalize().into_bytes().to_vec())
        }
        PcrBank::Sha256 => {
            let mut mac = <HmacSha256 as HmacKeyInit>::new_from_slice(key)
                .map_err(|_| TPM_RC_FAILURE)?;
            mac.update(data);
            Ok(mac.finalize().into_bytes().to_vec())
        }
    }
}

struct LoadedSimSeeds {
    storage_seed: Zeroizing<[u8; SIM_SEED_LEN]>,
    endorsement_seed: Zeroizing<[u8; SIM_SEED_LEN]>,
    reset_count: u32,
    clock_ms: u64,
}

fn load_or_init_persistent_state(path: &Path) -> io::Result<LoadedSimSeeds> {
    if path.exists() {
        let raw = Zeroizing::new(fs::read_to_string(path)?);
        let parsed: SimPersistentStateFile = serde_json::from_str(&raw)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        if parsed.version != SIM_STATE_VERSION {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unsupported TPM2 simulator state version",
            ));
        }
        let s_vec = Zeroizing::new(
            STANDARD
                .decode(&parsed.storage_seed_b64)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?,
        );
        let e_vec = Zeroizing::new(
            STANDARD
                .decode(&parsed.endorsement_seed_b64)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?,
        );
        if s_vec.len() != SIM_SEED_LEN || e_vec.len() != SIM_SEED_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid TPM2 simulator seed length",
            ));
        }
        let mut storage_seed = Zeroizing::new([0u8; SIM_SEED_LEN]);
        storage_seed.copy_from_slice(&s_vec);
        let mut endorsement_seed = Zeroizing::new([0u8; SIM_SEED_LEN]);
        endorsement_seed.copy_from_slice(&e_vec);

        let next_reset = parsed.reset_count.saturating_add(1);
        let next_clock = parsed.clock_ms.saturating_add(1000);
        persist_state_file(path, &storage_seed, &endorsement_seed, next_reset, next_clock)?;
        Ok(LoadedSimSeeds {
            storage_seed,
            endorsement_seed,
            reset_count: next_reset,
            clock_ms: next_clock,
        })
    } else {
        let storage_seed = random_seed()?;
        let endorsement_seed = random_seed()?;
        persist_state_file(path, &storage_seed, &endorsement_seed, 1, 1000)?;
        Ok(LoadedSimSeeds {
            storage_seed,
            endorsement_seed,
            reset_count: 1,
            clock_ms: 1000,
        })
    }
}

fn persist_state_file(
    path: &Path,
    storage_seed: &[u8; SIM_SEED_LEN],
    endorsement_seed: &[u8; SIM_SEED_LEN],
    reset_count: u32,
    clock_ms: u64,
) -> io::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let state = SimPersistentStateFile {
        version: SIM_STATE_VERSION,
        storage_seed_b64: STANDARD.encode(storage_seed),
        endorsement_seed_b64: STANDARD.encode(endorsement_seed),
        reset_count,
        clock_ms,
    };
    let json = Zeroizing::new(
        serde_json::to_string_pretty(&state)
            .map_err(|e| io::Error::other(format!("serialize sim state: {e}")))?,
    );
    let mut rand_suffix = [0u8; 8];
    getrandom::fill(&mut rand_suffix)
        .map_err(|e| io::Error::other(format!("CSPRNG unavailable: {e}")))?;
    let tmp_name = format!(
        ".{}.tmp.{}",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("tpm2-sim-state"),
        wire::encode_hex(&rand_suffix)
    );
    let tmp_path = path.with_file_name(tmp_name);
    {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600);
        let mut f = opts.open(&tmp_path)?;
        io::Write::write_all(&mut f, json.as_bytes())?;
        f.sync_all()?;
    }
    fs::rename(&tmp_path, path)?;
    Ok(())
}
