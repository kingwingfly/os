//! Verbatim big-endian TCG TPM 2.0 command & response wire protocol encoder/decoder.
//!
//! All parsers enforce strict bounds checks and never panic on truncated, oversized, or
//! malformed hardware responses.

use os_abi::tpm_ctl::{MAX_PCR_INDEX, PcrBank};
use sha2::{Digest, Sha256, Sha384};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use zeroize::Zeroizing;

// ============================================================================
// TCG TPM 2.0 Protocol Constants (Part 2: Structures & Part 3: Commands)
// ============================================================================

/// Structure tag for commands/responses without session authorization areas.
pub const TPM_ST_NO_SESSIONS: u16 = 0x8001;
/// Structure tag for commands/responses with session authorization areas.
pub const TPM_ST_SESSIONS: u16 = 0x8002;
/// Structure tag for `TPMT_TK_VERIFIED` (`TPM2_ST_VERIFIED` per TCG TPM 2.0 Part 2).
pub const TPM_ST_VERIFIED: u16 = 0x8022;
/// Structure tag for `TPMS_ATTEST` quote attestation (`TPM_ST_ATTEST_QUOTE`).
pub const TPM_ST_ATTEST_QUOTE: u16 = 0x8018;
/// Structure tag for `TPMT_TK_CREATION`.
pub const TPM_ST_CREATION: u16 = 0x8021;
/// Structure tag for `TPMT_TK_HASHCHECK`.
pub const TPM_ST_HASHCHECK: u16 = 0x8024;
/// Magic value prefixing every TPM-generated `TPMS_ATTEST` structure (`\xffTCG`).
pub const TPM_GENERATED_VALUE: u32 = 0xff54_4347;

/// Command succeeded (`TPM_RC_SUCCESS`).
pub const TPM_RC_SUCCESS: u32 = 0x0000_0000;
/// TPM not initialized or already started (`TPM_RC_INITIALIZE`).
pub const TPM_RC_INITIALIZE: u32 = 0x0000_0100;
/// General TPM failure (`TPM_RC_FAILURE`).
pub const TPM_RC_FAILURE: u32 = 0x0000_0101;
/// Command size invalid (`TPM_RC_COMMAND_SIZE`).
pub const TPM_RC_COMMAND_SIZE: u32 = 0x0000_0142;
/// Unsupported command code (`TPM_RC_COMMAND_CODE`).
pub const TPM_RC_COMMAND_CODE: u32 = 0x0000_0143;
/// Invalid object attributes (`TPM_RC_ATTRIBUTES`, FMT1 base).
pub const TPM_RC_ATTRIBUTES: u32 = 0x0000_0082;
/// Unsupported or disabled hash algorithm (`TPM_RC_HASH`, FMT1 base).
pub const TPM_RC_HASH: u32 = 0x0000_0083;
/// Out-of-range or mismatched value (`TPM_RC_VALUE`, FMT1 base).
pub const TPM_RC_VALUE: u32 = 0x0000_0084;
/// Invalid handle (`TPM_RC_HANDLE`, FMT1 base).
pub const TPM_RC_HANDLE: u32 = 0x0000_008b;
/// Authorization failed (`TPM_RC_AUTH_FAIL`, FMT1 base).
pub const TPM_RC_AUTH_FAIL: u32 = 0x0000_008e;
/// Invalid buffer/structure size (`TPM_RC_SIZE`, FMT1 base).
pub const TPM_RC_SIZE: u32 = 0x0000_0095;
/// Invalid validation ticket (`TPM_RC_TICKET`, FMT1 base).
pub const TPM_RC_TICKET: u32 = 0x0000_009a;
/// Signature verification failed (`TPM_RC_SIGNATURE`, FMT1 base).
pub const TPM_RC_SIGNATURE: u32 = 0x0000_009b;
/// Policy check failed (`TPM_RC_POLICY_FAIL`, FMT1 base).
pub const TPM_RC_POLICY_FAIL: u32 = 0x0000_009d;
/// Policy command code mismatch (`TPM_RC_POLICY_CC`, FMT1 base).
pub const TPM_RC_POLICY_CC: u32 = 0x0000_009e;
/// Integrity check failed on loaded private blob (`TPM_RC_INTEGRITY`, FMT1 base).
pub const TPM_RC_INTEGRITY: u32 = 0x0000_009f;
/// Bad authorization value (`TPM_RC_BAD_AUTH`, FMT1 base).
pub const TPM_RC_BAD_AUTH: u32 = 0x0000_00a2;
/// Policy authorization unavailable (`TPM_RC_AUTH_UNAVAILABLE`).
pub const TPM_RC_AUTH_UNAVAILABLE: u32 = 0x0000_012f;

/// `TPM_ALG_RSA`
pub const TPM_ALG_RSA: u16 = 0x0001;
/// `TPM_ALG_SHA1`
pub const TPM_ALG_SHA1: u16 = 0x0004;
/// `TPM_ALG_HMAC`
pub const TPM_ALG_HMAC: u16 = 0x0005;
/// `TPM_ALG_AES`
pub const TPM_ALG_AES: u16 = 0x0006;
/// `TPM_ALG_KEYEDHASH`
pub const TPM_ALG_KEYEDHASH: u16 = 0x0008;
/// `TPM_ALG_SHA256`
pub const TPM_ALG_SHA256: u16 = 0x000b;
/// `TPM_ALG_SHA384`
pub const TPM_ALG_SHA384: u16 = 0x000c;
/// `TPM_ALG_SHA512`
pub const TPM_ALG_SHA512: u16 = 0x000d;
/// `TPM_ALG_NULL`
pub const TPM_ALG_NULL: u16 = 0x0010;
/// `TPM_ALG_RSASSA`
pub const TPM_ALG_RSASSA: u16 = 0x0014;
/// `TPM_ALG_ECDSA`
pub const TPM_ALG_ECDSA: u16 = 0x0018;
/// `TPM_ALG_ECC`
pub const TPM_ALG_ECC: u16 = 0x0023;
/// `TPM_ALG_CFB`
pub const TPM_ALG_CFB: u16 = 0x0043;

/// `TPM_ECC_NIST_P256`
pub const TPM_ECC_NIST_P256: u16 = 0x0003;
/// `TPM_ECC_NIST_P384`
pub const TPM_ECC_NIST_P384: u16 = 0x0004;

/// `TPM2_Startup`
pub const TPM2_CC_STARTUP: u32 = 0x0000_0144;
/// `TPM2_GetCapability`
pub const TPM2_CC_GET_CAPABILITY: u32 = 0x0000_017a;
/// `TPM2_PCR_Extend`
pub const TPM2_CC_PCR_EXTEND: u32 = 0x0000_0182;
/// `TPM2_PCR_Read`
pub const TPM2_CC_PCR_READ: u32 = 0x0000_017e;
/// `TPM2_StartAuthSession`
pub const TPM2_CC_START_AUTH_SESSION: u32 = 0x0000_0176;
/// `TPM2_PolicyPCR`
pub const TPM2_CC_POLICY_PCR: u32 = 0x0000_017f;
/// `TPM2_PolicyOR`
pub const TPM2_CC_POLICY_OR: u32 = 0x0000_0171;
/// `TPM2_PolicyAuthorize`
pub const TPM2_CC_POLICY_AUTHORIZE: u32 = 0x0000_016a;
/// `TPM2_PolicyGetDigest`
pub const TPM2_CC_POLICY_GET_DIGEST: u32 = 0x0000_0189;
/// `TPM2_CreatePrimary`
pub const TPM2_CC_CREATE_PRIMARY: u32 = 0x0000_0131;
/// `TPM2_Create`
pub const TPM2_CC_CREATE: u32 = 0x0000_0153;
/// `TPM2_Load`
pub const TPM2_CC_LOAD: u32 = 0x0000_0157;
/// `TPM2_Unseal`
pub const TPM2_CC_UNSEAL: u32 = 0x0000_015e;
/// `TPM2_Quote`
pub const TPM2_CC_QUOTE: u32 = 0x0000_0158;
/// `TPM2_Sign`
pub const TPM2_CC_SIGN: u32 = 0x0000_015d;
/// `TPM2_VerifySignature`
pub const TPM2_CC_VERIFY_SIGNATURE: u32 = 0x0000_0177;
/// `TPM2_FlushContext`
pub const TPM2_CC_FLUSH_CONTEXT: u32 = 0x0000_0165;

/// Canonical `policyRef` domain tag bound into `TPM2_PolicyAuthorize` for `pcrlock` sealing.
pub const PCRLOCK_POLICY_REF: &[u8] = b"os-pcrlock-v1";

/// `TPM_SU_CLEAR`
pub const TPM_SU_CLEAR: u16 = 0x0000;
/// `TPM_SU_STATE`
pub const TPM_SU_STATE: u16 = 0x0001;

/// `TPM_CAP_PCRS`
pub const TPM_CAP_PCRS: u32 = 0x0000_0005;

/// `TPM_RH_OWNER`
pub const TPM_RH_OWNER: u32 = 0x4000_0001;
/// `TPM_RH_NULL`
pub const TPM_RH_NULL: u32 = 0x4000_0007;
/// `TPM_RS_PW` (password authorization session handle)
pub const TPM_RS_PW: u32 = 0x4000_0009;
/// `TPM_RH_ENDORSEMENT`
pub const TPM_RH_ENDORSEMENT: u32 = 0x4000_000b;

/// `TPM_SE_HMAC`
pub const TPM_SE_HMAC: u8 = 0x00;
/// `TPM_SE_POLICY`
pub const TPM_SE_POLICY: u8 = 0x01;
/// `TPM_SE_TRIAL`
pub const TPM_SE_TRIAL: u8 = 0x03;

/// `TPMA_OBJECT_FIXEDTPM`
pub const TPMA_OBJECT_FIXEDTPM: u32 = 1 << 1;
/// `TPMA_OBJECT_FIXEDPARENT`
pub const TPMA_OBJECT_FIXEDPARENT: u32 = 1 << 4;
/// `TPMA_OBJECT_SENSITIVEDATAORIGIN`
pub const TPMA_OBJECT_SENSITIVEDATAORIGIN: u32 = 1 << 5;
/// `TPMA_OBJECT_USERWITHAUTH`
pub const TPMA_OBJECT_USERWITHAUTH: u32 = 1 << 6;
/// `TPMA_OBJECT_ADMINWITHPOLICY`
pub const TPMA_OBJECT_ADMINWITHPOLICY: u32 = 1 << 7;
/// `TPMA_OBJECT_NODA`
pub const TPMA_OBJECT_NODA: u32 = 1 << 10;
/// `TPMA_OBJECT_RESTRICTED`
pub const TPMA_OBJECT_RESTRICTED: u32 = 1 << 16;
/// `TPMA_OBJECT_DECRYPT`
pub const TPMA_OBJECT_DECRYPT: u32 = 1 << 17;
/// `TPMA_OBJECT_SIGN_ENCRYPT`
pub const TPMA_OBJECT_SIGN_ENCRYPT: u32 = 1 << 18;

/// Maximum permitted wire packet size (64 KiB) to prevent OOM on malformed hardware responses.
pub const MAX_TPM_PACKET_BYTES: usize = 64 * 1024;
/// Fixed header length for all TPM 2.0 commands and responses (`tag: u16, size: u32, code: u32`).
pub const TPM_HEADER_LEN: usize = 10;
/// Number of TPM 2.0 PCR registers per bank (`0..=23`).
pub const TPM_PCR_COUNT: usize = 24;
/// Standard 3-byte PCR selection bitmask size (`24 / 8`).
pub const TPM_PCR_SELECT_BYTES: usize = 3;
/// Maximum number of digests per single `TPM2_PolicyOR` command per TCG spec.
pub const MAX_POLICY_OR_DIGESTS: usize = 8;

/// Wire codec / protocol error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WireError {
    Truncated,
    Oversized,
    InvalidHeader,
    UnexpectedTag { expected: u16, got: u16 },
    MalformedField(&'static str),
    TrailingBytes(usize),
    TpmError(u32),
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("truncated TPM2 wire buffer"),
            Self::Oversized => f.write_str("oversized TPM2 wire field or packet"),
            Self::InvalidHeader => f.write_str("invalid TPM2 wire header"),
            Self::UnexpectedTag { expected, got } => {
                write!(f, "unexpected TPM2 tag: expected 0x{expected:04x}, got 0x{got:04x}")
            }
            Self::MalformedField(msg) => write!(f, "malformed TPM2 field: {msg}"),
            Self::TrailingBytes(n) => write!(f, "unexpected trailing bytes in TPM2 response: {n}"),
            Self::TpmError(rc) => write!(f, "TPM2 returned error code 0x{rc:08x}"),
        }
    }
}

impl std::error::Error for WireError {}

/// Returns `true` if `rc` represents a TPM2 policy, authorization, integrity, or signature denial.
pub const fn is_policy_or_auth_failure(rc: u32) -> bool {
    if rc == TPM_RC_SUCCESS {
        return false;
    }
    if rc == TPM_RC_AUTH_UNAVAILABLE {
        return true;
    }
    // Strip FMT1 handle/parameter/session modifier bits (bits 6..11) when bit 7 (RC_FMT1) is set.
    let base = if (rc & 0x0000_0080) != 0 {
        rc & 0x0000_00bf
    } else {
        rc
    };
    matches!(
        base,
        TPM_RC_POLICY_FAIL
            | TPM_RC_POLICY_CC
            | TPM_RC_AUTH_FAIL
            | TPM_RC_BAD_AUTH
            | TPM_RC_INTEGRITY
            | TPM_RC_VALUE
            | TPM_RC_SIGNATURE
            | TPM_RC_TICKET
    )
}

/// Digest byte length for known TCG hash algorithm IDs.
pub const fn alg_digest_len(alg: u16) -> Option<usize> {
    match alg {
        TPM_ALG_SHA1 => Some(20),
        TPM_ALG_SHA256 => Some(32),
        TPM_ALG_SHA384 => Some(48),
        TPM_ALG_SHA512 => Some(64),
        _ => None,
    }
}

/// Convert a TCG `TPM_ALG_ID` into our supported [`PcrBank`], if supported (`SHA-384` / `SHA-256`).
pub const fn pcr_bank_from_alg(alg: u16) -> Option<PcrBank> {
    match alg {
        TPM_ALG_SHA384 => Some(PcrBank::Sha384),
        TPM_ALG_SHA256 => Some(PcrBank::Sha256),
        _ => None,
    }
}

/// Hash one or more byte slices using the active [`PcrBank`] algorithm (`SHA-384` or `SHA-256`).
pub fn hash_chunks(bank: PcrBank, chunks: &[&[u8]]) -> Vec<u8> {
    match bank {
        PcrBank::Sha384 => {
            let mut hasher = Sha384::new();
            for chunk in chunks {
                hasher.update(chunk);
            }
            hasher.finalize().to_vec()
        }
        PcrBank::Sha256 => {
            let mut hasher = Sha256::new();
            for chunk in chunks {
                hasher.update(chunk);
            }
            hasher.finalize().to_vec()
        }
    }
}

/// Hash a single byte slice with `bank`.
pub fn hash_for_bank(bank: PcrBank, data: &[u8]) -> Vec<u8> {
    hash_chunks(bank, &[data])
}

/// Encode bytes as lowercase hexadecimal.
pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Decode lowercase hexadecimal string into raw bytes.
pub fn decode_hex(hex: &str) -> Result<Vec<u8>, WireError> {
    if !hex.len().is_multiple_of(2) {
        return Err(WireError::MalformedField("odd hex digest length"));
    }
    let bytes = hex.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let (pairs, _) = bytes.as_chunks::<2>();
    for pair in pairs {
        let hi = hex_nibble(pair[0]).ok_or(WireError::MalformedField("invalid hex nibble"))?;
        let lo = hex_nibble(pair[1]).ok_or(WireError::MalformedField("invalid hex nibble"))?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

// ============================================================================
// Bounds-Checked Big-Endian Wire Reader & Writer
// ============================================================================

/// Strictly bounds-checked big-endian TPM 2.0 wire reader.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WireReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> WireReader<'a> {
    pub const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    pub const fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    pub const fn position(&self) -> usize {
        self.pos
    }

    pub fn read_exact(&mut self, len: usize) -> Result<&'a [u8], WireError> {
        let end = self.pos.checked_add(len).ok_or(WireError::Truncated)?;
        let slice = self.buf.get(self.pos..end).ok_or(WireError::Truncated)?;
        self.pos = end;
        Ok(slice)
    }

    pub fn read_u8(&mut self) -> Result<u8, WireError> {
        Ok(self.read_exact(1)?[0])
    }

    pub fn read_u16(&mut self) -> Result<u16, WireError> {
        let b = self.read_exact(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    pub fn read_u32(&mut self) -> Result<u32, WireError> {
        let b = self.read_exact(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub fn read_u64(&mut self) -> Result<u64, WireError> {
        let b = self.read_exact(8)?;
        Ok(u64::from_be_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    pub fn read_tpm2b(&mut self, max_len: usize) -> Result<&'a [u8], WireError> {
        let len = usize::from(self.read_u16()?);
        if len > max_len {
            return Err(WireError::Oversized);
        }
        self.read_exact(len)
    }

    pub fn ensure_eof(&self) -> Result<(), WireError> {
        let rem = self.remaining();
        if rem != 0 {
            return Err(WireError::TrailingBytes(rem));
        }
        Ok(())
    }
}

/// Big-endian TPM 2.0 wire writer.
#[derive(Clone, Debug, Default)]
pub struct WireWriter {
    buf: Vec<u8>,
}

impl WireWriter {
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    pub fn with_header_placeholder() -> Self {
        Self {
            buf: vec![0u8; TPM_HEADER_LEN],
        }
    }

    pub fn write_u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    pub fn write_u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    pub fn write_u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    pub fn write_u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    pub fn write_bytes(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    pub fn write_tpm2b(&mut self, bytes: &[u8]) -> Result<(), WireError> {
        let len = u16::try_from(bytes.len()).map_err(|_| WireError::Oversized)?;
        self.write_u16(len);
        self.write_bytes(bytes);
        Ok(())
    }

    pub fn finish_raw(self) -> Vec<u8> {
        self.buf
    }

    pub fn finish_packet(mut self, tag: u16, code: u32) -> Result<Vec<u8>, WireError> {
        if self.buf.len() < TPM_HEADER_LEN || self.buf.len() > MAX_TPM_PACKET_BYTES {
            return Err(WireError::Oversized);
        }
        let total = u32::try_from(self.buf.len()).map_err(|_| WireError::Oversized)?;
        self.buf[0..2].copy_from_slice(&tag.to_be_bytes());
        self.buf[2..6].copy_from_slice(&total.to_be_bytes());
        self.buf[6..10].copy_from_slice(&code.to_be_bytes());
        Ok(self.buf)
    }
}

// ============================================================================
// Common TCG Structures
// ============================================================================

/// Parsed 10-byte TPM 2.0 packet header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PacketHeader {
    pub tag: u16,
    pub size: u32,
    pub code: u32,
}

/// Parse and strictly validate a TPM 2.0 command or response header and total buffer size.
pub fn parse_packet_header(buf: &[u8]) -> Result<(PacketHeader, WireReader<'_>), WireError> {
    if buf.len() < TPM_HEADER_LEN {
        return Err(WireError::Truncated);
    }
    if buf.len() > MAX_TPM_PACKET_BYTES {
        return Err(WireError::Oversized);
    }
    let mut reader = WireReader::new(buf);
    let tag = reader.read_u16()?;
    let size = reader.read_u32()?;
    let code = reader.read_u32()?;
    if tag != TPM_ST_NO_SESSIONS && tag != TPM_ST_SESSIONS {
        return Err(WireError::InvalidHeader);
    }
    let declared = usize::try_from(size).map_err(|_| WireError::Oversized)?;
    if !(TPM_HEADER_LEN..=MAX_TPM_PACKET_BYTES).contains(&declared) {
        return Err(WireError::InvalidHeader);
    }
    if declared != buf.len() {
        return Err(if buf.len() < declared {
            WireError::Truncated
        } else {
            WireError::TrailingBytes(buf.len() - declared)
        });
    }
    Ok((PacketHeader { tag, size, code }, reader))
}

/// `TPMS_AUTH_COMMAND` wire representation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthCommand {
    pub session_handle: u32,
    pub nonce: Vec<u8>,
    pub session_attributes: u8,
    pub hmac: Vec<u8>,
}

impl AuthCommand {
    /// Empty password authorization (`TPM_RS_PW`).
    pub fn password_empty() -> Self {
        Self {
            session_handle: TPM_RS_PW,
            nonce: Vec::new(),
            session_attributes: 0,
            hmac: Vec::new(),
        }
    }

    /// Policy session authorization (`TPM_SE_POLICY` handle).
    pub fn policy_session(handle: u32, continue_session: bool) -> Self {
        Self {
            session_handle: handle,
            nonce: Vec::new(),
            session_attributes: u8::from(continue_session),
            hmac: Vec::new(),
        }
    }

    pub fn write_to(&self, w: &mut WireWriter) -> Result<(), WireError> {
        let mut inner = WireWriter::new();
        inner.write_u32(self.session_handle);
        inner.write_tpm2b(&self.nonce)?;
        inner.write_u8(self.session_attributes);
        inner.write_tpm2b(&self.hmac)?;
        let bytes = inner.finish_raw();
        let len = u32::try_from(bytes.len()).map_err(|_| WireError::Oversized)?;
        w.write_u32(len);
        w.write_bytes(&bytes);
        Ok(())
    }

    pub fn read_area(r: &mut WireReader<'_>) -> Result<Vec<Self>, WireError> {
        let auth_size = usize::try_from(r.read_u32()?).map_err(|_| WireError::Oversized)?;
        if auth_size == 0 {
            return Err(WireError::MalformedField("empty authorization area"));
        }
        let area_bytes = r.read_exact(auth_size)?;
        let mut ar = WireReader::new(area_bytes);
        let mut out = Vec::new();
        while ar.remaining() > 0 {
            let session_handle = ar.read_u32()?;
            let nonce = ar.read_tpm2b(64)?.to_vec();
            let session_attributes = ar.read_u8()?;
            let hmac = ar.read_tpm2b(64)?.to_vec();
            out.push(Self {
                session_handle,
                nonce,
                session_attributes,
                hmac,
            });
            if out.len() > 3 {
                return Err(WireError::MalformedField("too many auth sessions"));
            }
        }
        Ok(out)
    }
}

/// Write a single empty `TPMS_AUTH_RESPONSE` (used by `SimTpm2Transport`).
pub fn write_empty_auth_response(w: &mut WireWriter) {
    w.write_u16(0); // nonce
    w.write_u8(0); // session_attributes
    w.write_u16(0); // hmac
}

fn validate_auth_responses(mut r: WireReader<'_>) -> Result<(), WireError> {
    if r.remaining() == 0 {
        return Err(WireError::Truncated);
    }
    let mut count = 0usize;
    while r.remaining() > 0 {
        let _nonce = r.read_tpm2b(64)?;
        let _attrs = r.read_u8()?;
        let _hmac = r.read_tpm2b(64)?;
        count += 1;
        if count > 3 {
            return Err(WireError::MalformedField("too many auth responses"));
        }
    }
    Ok(())
}

/// `TPMS_PCR_SELECTION` entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PcrSelection {
    pub hash_alg: u16,
    pub pcr_select: Vec<u8>,
}

impl PcrSelection {
    /// Build a canonical 3-byte `TPMS_PCR_SELECTION` for a [`PcrBank`] and PCR index list (`0..=23`).
    pub fn from_bank_and_pcrs(bank: PcrBank, pcrs: &[u8]) -> Result<Self, WireError> {
        let mut mask = vec![0u8; TPM_PCR_SELECT_BYTES];
        for &pcr in pcrs {
            if pcr > MAX_PCR_INDEX {
                return Err(WireError::MalformedField("PCR index out of range"));
            }
            mask[(pcr / 8) as usize] |= 1u8 << (pcr % 8);
        }
        Ok(Self {
            hash_alg: bank.tpm_alg_id(),
            pcr_select: mask,
        })
    }

    /// Extract selected PCR indices in ascending order (`0..=23`).
    pub fn selected_pcrs(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for (byte_idx, &byte) in self.pcr_select.iter().enumerate() {
            for bit in 0..8usize {
                if (byte & (1u8 << bit)) != 0 {
                    let pcr = byte_idx * 8 + bit;
                    if pcr < TPM_PCR_COUNT {
                        out.push(pcr as u8);
                    }
                }
            }
        }
        out
    }

    pub fn is_empty(&self) -> bool {
        self.pcr_select.iter().all(|&b| b == 0)
    }

    pub fn write_to(&self, w: &mut WireWriter) -> Result<(), WireError> {
        let sz = u8::try_from(self.pcr_select.len()).map_err(|_| WireError::Oversized)?;
        if sz == 0 || sz > 4 {
            return Err(WireError::MalformedField("invalid sizeofSelect"));
        }
        w.write_u16(self.hash_alg);
        w.write_u8(sz);
        w.write_bytes(&self.pcr_select);
        Ok(())
    }

    pub fn read_from(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        let hash_alg = r.read_u16()?;
        let sz = usize::from(r.read_u8()?);
        if sz == 0 || sz > 4 {
            return Err(WireError::MalformedField("invalid sizeofSelect"));
        }
        let pcr_select = r.read_exact(sz)?.to_vec();
        Ok(Self {
            hash_alg,
            pcr_select,
        })
    }
}

/// Write a `TPML_PCR_SELECTION`.
pub fn write_pcr_selection_list(
    w: &mut WireWriter,
    selections: &[PcrSelection],
) -> Result<(), WireError> {
    if selections.len() > 16 {
        return Err(WireError::Oversized);
    }
    w.write_u32(selections.len() as u32);
    for sel in selections {
        sel.write_to(w)?;
    }
    Ok(())
}

/// Read a `TPML_PCR_SELECTION`.
pub fn read_pcr_selection_list(r: &mut WireReader<'_>) -> Result<Vec<PcrSelection>, WireError> {
    let count = usize::try_from(r.read_u32()?).map_err(|_| WireError::Oversized)?;
    if count > 16 {
        return Err(WireError::Oversized);
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        out.push(PcrSelection::read_from(r)?);
    }
    Ok(out)
}

/// Marshal a `TPML_PCR_SELECTION` to raw big-endian bytes (used inside `TPM2_PolicyPCR`).
pub fn marshal_pcr_selection_list(selections: &[PcrSelection]) -> Result<Vec<u8>, WireError> {
    let mut w = WireWriter::new();
    write_pcr_selection_list(&mut w, selections)?;
    Ok(w.finish_raw())
}

// ============================================================================
// TCG Policy Digest Computation (`PolicyPCR` & `PolicyOR`)
// ============================================================================

/// Compute the composite PCR digest `H_bank(PCR[i_0] || PCR[i_1] || ...)` in ascending PCR order.
pub fn compute_pcr_composite_digest(
    bank: PcrBank,
    pcrs: &BTreeMap<u8, Vec<u8>>,
) -> Result<Vec<u8>, WireError> {
    let expected_len = bank.digest_len();
    let mut chunks = Vec::with_capacity(pcrs.len());
    for (&idx, val) in pcrs {
        if idx > MAX_PCR_INDEX {
            return Err(WireError::MalformedField("PCR index out of range"));
        }
        if val.len() != expected_len {
            return Err(WireError::MalformedField("PCR digest length mismatch"));
        }
        chunks.push(val.as_slice());
    }
    Ok(hash_chunks(bank, &chunks))
}

/// Compute a single `TPM2_PolicyPCR` digest starting from an all-zero policy digest.
///
/// Exact TCG TPM 2.0 Part 3 Section 23.7 formula:
/// `H(0^L || TPM2_CC_POLICY_PCR (4B BE) || marshal(TPML_PCR_SELECTION) || composite_pcr_digest)`
pub fn compute_policy_pcr_digest(
    bank: PcrBank,
    pcr_indices: &[u8],
    composite_digest: &[u8],
) -> Result<Vec<u8>, WireError> {
    if composite_digest.len() != bank.digest_len() {
        return Err(WireError::MalformedField("composite PCR digest length mismatch"));
    }
    let sel = PcrSelection::from_bank_and_pcrs(bank, pcr_indices)?;
    let sel_bytes = marshal_pcr_selection_list(&[sel])?;
    let zero = vec![0u8; bank.digest_len()];
    let cc_be = TPM2_CC_POLICY_PCR.to_be_bytes();
    Ok(hash_chunks(
        bank,
        &[&zero, &cc_be, &sel_bytes, composite_digest],
    ))
}

/// Compute a single `TPM2_PolicyOR` digest over `2..=8` branch digests.
///
/// Exact TCG TPM 2.0 Part 3 Section 23.8 formula:
/// `H(0^L || TPM2_CC_POLICY_OR (4B BE) || branch_0 || branch_1 || ...)`
pub fn compute_policy_or_digest(
    bank: PcrBank,
    branch_digests: &[Vec<u8>],
) -> Result<Vec<u8>, WireError> {
    if branch_digests.len() < 2 || branch_digests.len() > MAX_POLICY_OR_DIGESTS {
        return Err(WireError::MalformedField(
            "PolicyOR requires between 2 and 8 branch digests",
        ));
    }
    let expected_len = bank.digest_len();
    for d in branch_digests {
        if d.len() != expected_len {
            return Err(WireError::MalformedField("PolicyOR branch digest length mismatch"));
        }
    }
    let zero = vec![0u8; expected_len];
    let cc_be = TPM2_CC_POLICY_OR.to_be_bytes();
    let mut chunks: Vec<&[u8]> = Vec::with_capacity(2 + branch_digests.len());
    chunks.push(&zero);
    chunks.push(&cc_be);
    for d in branch_digests {
        chunks.push(d.as_slice());
    }
    Ok(hash_chunks(bank, &chunks))
}

/// Compute the TCG `TPM2_PolicyAuthorize` signing digest `aHash = H_bank(approvedPolicy || policyRef)`.
pub fn compute_policy_authorize_a_hash(
    bank: PcrBank,
    approved_policy: &[u8],
    policy_ref: &[u8],
) -> Result<Vec<u8>, WireError> {
    if approved_policy.len() != bank.digest_len() {
        return Err(WireError::MalformedField(
            "PolicyAuthorize approvedPolicy length mismatch",
        ));
    }
    if policy_ref.len() > 64 {
        return Err(WireError::Oversized);
    }
    Ok(hash_chunks(bank, &[approved_policy, policy_ref]))
}

/// Compute the stable TCG `TPM2_PolicyAuthorize` session policy digest for `(key_sign, policy_ref)`.
///
/// Exact TCG TPM 2.0 Part 3 Section 23.16 formula:
/// - `d1 = H_bank(0^L || TPM2_CC_POLICY_AUTHORIZE (4B BE) || key_sign)`
/// - `authPolicy = H_bank(d1 || policy_ref)`
pub fn compute_policy_authorize_digest(
    bank: PcrBank,
    key_sign: &[u8],
    policy_ref: &[u8],
) -> Result<Vec<u8>, WireError> {
    if key_sign.is_empty() || key_sign.len() > 128 {
        return Err(WireError::MalformedField(
            "PolicyAuthorize keySign TPM2B_NAME length invalid",
        ));
    }
    if policy_ref.len() > 64 {
        return Err(WireError::Oversized);
    }
    let zero = vec![0u8; bank.digest_len()];
    let cc_be = TPM2_CC_POLICY_AUTHORIZE.to_be_bytes();
    let step1 = hash_chunks(bank, &[&zero, &cc_be, key_sign]);
    Ok(hash_chunks(bank, &[&step1, policy_ref]))
}

// ============================================================================
// TPMT_PUBLIC Builders & Parsers
// ============================================================================

/// Parsed header and scheme metadata of a `TPMT_PUBLIC` buffer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedPublicArea {
    pub obj_type: u16,
    pub name_alg: u16,
    pub object_attributes: u32,
    pub auth_policy: Vec<u8>,
    pub scheme_alg: u16,
    pub scheme_hash_alg: Option<u16>,
    pub unique_bytes: Vec<u8>,
}

/// Compute the TCG `TPM2B_NAME` (`nameAlg (2B BE) || H_nameAlg(public_area)`) of a `TPMT_PUBLIC`.
pub fn compute_object_name(name_alg: u16, public_area: &[u8]) -> Result<Vec<u8>, WireError> {
    let bank = pcr_bank_from_alg(name_alg)
        .ok_or(WireError::MalformedField("unsupported nameAlg"))?;
    let digest = hash_for_bank(bank, public_area);
    let mut out = Vec::with_capacity(2 + digest.len());
    out.extend_from_slice(&name_alg.to_be_bytes());
    out.extend_from_slice(&digest);
    Ok(out)
}

/// Compute the TCG TPM 2.0 Part 1 Section 16 Qualified Name of an object:
/// `QN_B = nameAlg (2B BE) || H_nameAlg(QN_parent || Name_B)`.
///
/// For a primary object created directly under a permanent hierarchy handle (such as the
/// endorsement-primary AK under `TPM_RH_ENDORSEMENT = 0x4000_000B`), `parent_qualified_name` is
/// the 4-byte big-endian hierarchy handle (`TPM_RH_ENDORSEMENT.to_be_bytes()`).
pub fn compute_qualified_name(
    name_alg: u16,
    parent_qualified_name: &[u8],
    object_name: &[u8],
) -> Result<Vec<u8>, WireError> {
    let bank = pcr_bank_from_alg(name_alg)
        .ok_or(WireError::MalformedField("unsupported nameAlg"))?;
    if parent_qualified_name.is_empty() || object_name.is_empty() {
        return Err(WireError::MalformedField("empty qualified name input"));
    }
    let digest = hash_chunks(bank, &[parent_qualified_name, object_name]);
    let mut out = Vec::with_capacity(2 + digest.len());
    out.extend_from_slice(&name_alg.to_be_bytes());
    out.extend_from_slice(&digest);
    Ok(out)
}

/// Build the standard TCG H-2 ECC NIST P-256 Storage Root Key (`SRK`) `TPMT_PUBLIC` template.
pub fn build_srk_ecc_p256_public(name_alg: u16) -> Vec<u8> {
    let mut w = WireWriter::new();
    w.write_u16(TPM_ALG_ECC);
    w.write_u16(name_alg);
    let attrs = TPMA_OBJECT_FIXEDTPM
        | TPMA_OBJECT_FIXEDPARENT
        | TPMA_OBJECT_SENSITIVEDATAORIGIN
        | TPMA_OBJECT_USERWITHAUTH
        | TPMA_OBJECT_NODA
        | TPMA_OBJECT_RESTRICTED
        | TPMA_OBJECT_DECRYPT;
    w.write_u32(attrs);
    w.write_u16(0); // authPolicy (empty)
    // TPMS_ECC_PARMS: symmetric (AES-128-CFB), scheme (NULL), curveID (NIST_P256), kdf (NULL)
    w.write_u16(TPM_ALG_AES);
    w.write_u16(128);
    w.write_u16(TPM_ALG_CFB);
    w.write_u16(TPM_ALG_NULL); // scheme
    w.write_u16(TPM_ECC_NIST_P256);
    w.write_u16(TPM_ALG_NULL); // kdf
    // TPMS_ECC_POINT unique: empty x, empty y
    w.write_u16(0);
    w.write_u16(0);
    w.finish_raw()
}

/// Build a restricted keyed-hash HMAC Attestation Key (`AK`) `TPMT_PUBLIC` template.
pub fn build_keyedhash_ak_public(bank: PcrBank) -> Vec<u8> {
    let alg = bank.tpm_alg_id();
    let mut w = WireWriter::new();
    w.write_u16(TPM_ALG_KEYEDHASH);
    w.write_u16(alg);
    let attrs = TPMA_OBJECT_FIXEDTPM
        | TPMA_OBJECT_FIXEDPARENT
        | TPMA_OBJECT_SENSITIVEDATAORIGIN
        | TPMA_OBJECT_USERWITHAUTH
        | TPMA_OBJECT_NODA
        | TPMA_OBJECT_RESTRICTED
        | TPMA_OBJECT_SIGN_ENCRYPT;
    w.write_u32(attrs);
    w.write_u16(0); // authPolicy (empty)
    // TPMS_KEYEDHASH_PARMS: scheme = TPM_ALG_HMAC with hashAlg = alg
    w.write_u16(TPM_ALG_HMAC);
    w.write_u16(alg);
    // unique: empty TPM2B_DIGEST
    w.write_u16(0);
    w.finish_raw()
}

/// Build an unrestricted keyed-hash HMAC `pcrlock` PolicyAuthorize authority child key
/// `TPMT_PUBLIC` template for `TPM2_Create` under the SRK (`TPM_RH_OWNER`).
///
/// Unlike a deterministic `TPM2_CreatePrimary` key with empty auth (which any process with TPM
/// access could recreate to forge `PolicyAuthorize` tickets), a child key created via
/// `TPM2_Create` with `TPMA_OBJECT_SENSITIVEDATAORIGIN` generates fresh hardware-random key
/// material and binds a caller-supplied random 32-byte `userAuth` inside the SRK-encrypted
/// `outPrivate` blob. Pre-unlock `TPM2_VerifySignature` requires no `userAuth`, while
/// `TPM2_Sign` requires the persisted `0o600` random `userAuth` secret.
pub fn build_pcrlock_authority_child_public(bank: PcrBank) -> Vec<u8> {
    let alg = bank.tpm_alg_id();
    let mut w = WireWriter::new();
    w.write_u16(TPM_ALG_KEYEDHASH);
    w.write_u16(alg);
    let attrs = TPMA_OBJECT_FIXEDTPM
        | TPMA_OBJECT_FIXEDPARENT
        | TPMA_OBJECT_SENSITIVEDATAORIGIN
        | TPMA_OBJECT_USERWITHAUTH
        | TPMA_OBJECT_NODA
        | TPMA_OBJECT_SIGN_ENCRYPT;
    w.write_u32(attrs);
    w.write_u16(0); // authPolicy (empty)
    // TPMS_KEYEDHASH_PARMS: scheme = TPM_ALG_HMAC with hashAlg = alg
    w.write_u16(TPM_ALG_HMAC);
    w.write_u16(alg);
    // unique: empty TPM2B_DIGEST (populated randomly by TPM2_Create)
    w.write_u16(0);
    w.finish_raw()
}

/// Legacy deterministic unrestricted keyed-hash HMAC `TPMT_PUBLIC` template retained for wire
/// compatibility and adversarial regression tests. Do NOT use for `pcrlock` authority creation;
/// use [`build_pcrlock_authority_child_public`] with a random `userAuth` via `TPM2_Create` instead.
pub fn build_pcrlock_authority_public(bank: PcrBank) -> Vec<u8> {
    let alg = bank.tpm_alg_id();
    let mut w = WireWriter::new();
    w.write_u16(TPM_ALG_KEYEDHASH);
    w.write_u16(alg);
    let attrs = TPMA_OBJECT_FIXEDTPM
        | TPMA_OBJECT_FIXEDPARENT
        | TPMA_OBJECT_SENSITIVEDATAORIGIN
        | TPMA_OBJECT_USERWITHAUTH
        | TPMA_OBJECT_NODA
        | TPMA_OBJECT_SIGN_ENCRYPT;
    w.write_u32(attrs);
    w.write_u16(0); // authPolicy (empty)
    // TPMS_KEYEDHASH_PARMS: scheme = TPM_ALG_HMAC with hashAlg = alg
    w.write_u16(TPM_ALG_HMAC);
    w.write_u16(alg);
    // unique: domain-separated digest of exact bank length for deterministic primary derivation.
    let domain_unique = hash_for_bank(bank, b"os-pcrlock-authority-v1");
    let _ = w.write_tpm2b(&domain_unique);
    w.finish_raw()
}

/// Build a policy-bound `TPM_ALG_KEYEDHASH` sealed-data `TPMT_PUBLIC` template.
///
/// Deliberately omits `TPMA_OBJECT_USERWITHAUTH` so password authorization can NEVER bypass
/// the PCR / `pcrlock` `authPolicy`.
pub fn build_sealed_data_public(bank: PcrBank, auth_policy: &[u8]) -> Result<Vec<u8>, WireError> {
    if auth_policy.len() != bank.digest_len() {
        return Err(WireError::MalformedField("authPolicy length mismatch"));
    }
    let mut w = WireWriter::new();
    w.write_u16(TPM_ALG_KEYEDHASH);
    w.write_u16(bank.tpm_alg_id());
    let attrs = TPMA_OBJECT_FIXEDTPM
        | TPMA_OBJECT_FIXEDPARENT
        | TPMA_OBJECT_ADMINWITHPOLICY
        | TPMA_OBJECT_NODA;
    w.write_u32(attrs);
    w.write_tpm2b(auth_policy)?;
    // TPMS_KEYEDHASH_PARMS: scheme = TPM_ALG_NULL (sealed data)
    w.write_u16(TPM_ALG_NULL);
    // unique: empty TPM2B_DIGEST
    w.write_u16(0);
    Ok(w.finish_raw())
}

/// Parse a `TPMT_PUBLIC` buffer (the body inside a `TPM2B_PUBLIC`) with strict bounds checks.
pub fn parse_public_area(public_area: &[u8]) -> Result<ParsedPublicArea, WireError> {
    let mut r = WireReader::new(public_area);
    let obj_type = r.read_u16()?;
    let name_alg = r.read_u16()?;
    let object_attributes = r.read_u32()?;
    let auth_policy = r.read_tpm2b(64)?.to_vec();

    let (scheme_alg, scheme_hash_alg, unique_bytes) = match obj_type {
        TPM_ALG_KEYEDHASH => {
            let scheme = r.read_u16()?;
            let scheme_hash = match scheme {
                TPM_ALG_NULL => None,
                TPM_ALG_HMAC => Some(r.read_u16()?),
                _ => return Err(WireError::MalformedField("unsupported keyedhash scheme")),
            };
            let unique = r.read_tpm2b(64)?.to_vec();
            (scheme, scheme_hash, unique)
        }
        TPM_ALG_ECC => {
            // symmetric: TPMT_SYM_DEF_OBJECT
            let sym_alg = r.read_u16()?;
            if sym_alg != TPM_ALG_NULL {
                let _key_bits = r.read_u16()?;
                let _mode = r.read_u16()?;
            }
            let scheme = r.read_u16()?;
            let scheme_hash = match scheme {
                TPM_ALG_NULL => None,
                TPM_ALG_ECDSA => Some(r.read_u16()?),
                _ => return Err(WireError::MalformedField("unsupported ECC scheme")),
            };
            let _curve_id = r.read_u16()?;
            let kdf_alg = r.read_u16()?;
            if kdf_alg != TPM_ALG_NULL {
                let _kdf_hash = r.read_u16()?;
            }
            let x = r.read_tpm2b(128)?;
            let y = r.read_tpm2b(128)?;
            let mut u = Vec::with_capacity(x.len() + y.len());
            u.extend_from_slice(x);
            u.extend_from_slice(y);
            (scheme, scheme_hash, u)
        }
        TPM_ALG_RSA => {
            let sym_alg = r.read_u16()?;
            if sym_alg != TPM_ALG_NULL {
                let _key_bits = r.read_u16()?;
                let _mode = r.read_u16()?;
            }
            let scheme = r.read_u16()?;
            let scheme_hash = match scheme {
                TPM_ALG_NULL => None,
                TPM_ALG_RSASSA => Some(r.read_u16()?),
                _ => return Err(WireError::MalformedField("unsupported RSA scheme")),
            };
            let _key_bits = r.read_u16()?;
            let _exponent = r.read_u32()?;
            let unique = r.read_tpm2b(512)?.to_vec();
            (scheme, scheme_hash, unique)
        }
        _ => return Err(WireError::MalformedField("unsupported TPMT_PUBLIC type")),
    };
    r.ensure_eof()?;

    Ok(ParsedPublicArea {
        obj_type,
        name_alg,
        object_attributes,
        auth_policy,
        scheme_alg,
        scheme_hash_alg,
        unique_bytes,
    })
}

/// Replace the `unique` field of a `TPMT_PUBLIC` buffer (used by `SimTpm2Transport` for `CreatePrimary`).
pub fn with_public_unique(public_area: &[u8], unique: &[u8]) -> Result<Vec<u8>, WireError> {
    let parsed = parse_public_area(public_area)?;
    let mut w = WireWriter::new();
    w.write_u16(parsed.obj_type);
    w.write_u16(parsed.name_alg);
    w.write_u32(parsed.object_attributes);
    w.write_tpm2b(&parsed.auth_policy)?;
    match parsed.obj_type {
        TPM_ALG_KEYEDHASH => {
            w.write_u16(parsed.scheme_alg);
            if let Some(h) = parsed.scheme_hash_alg {
                w.write_u16(h);
            }
            w.write_tpm2b(unique)?;
        }
        TPM_ALG_ECC => {
            // Re-copy parameter block up to unique point, then append deterministic x/y.
            let mut r = WireReader::new(public_area);
            let _ = r.read_u16()?;
            let _ = r.read_u16()?;
            let _ = r.read_u32()?;
            let _ = r.read_tpm2b(64)?;
            let sym_alg = r.read_u16()?;
            w.write_u16(sym_alg);
            if sym_alg != TPM_ALG_NULL {
                w.write_u16(r.read_u16()?);
                w.write_u16(r.read_u16()?);
            }
            let scheme = r.read_u16()?;
            w.write_u16(scheme);
            if scheme != TPM_ALG_NULL {
                w.write_u16(r.read_u16()?);
            }
            w.write_u16(r.read_u16()?); // curve_id
            let kdf = r.read_u16()?;
            w.write_u16(kdf);
            if kdf != TPM_ALG_NULL {
                w.write_u16(r.read_u16()?);
            }
            let half = unique.len() / 2;
            w.write_tpm2b(&unique[..half])?;
            w.write_tpm2b(&unique[half..])?;
        }
        _ => return Err(WireError::MalformedField("unsupported public type for unique")),
    }
    Ok(w.finish_raw())
}

// ============================================================================
// Quote Attestation & Signature Structures
// ============================================================================

/// Parsed `TPMS_CLOCK_INFO`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TpmClockInfo {
    pub clock: u64,
    pub reset_count: u32,
    pub restart_count: u32,
    pub safe: u8,
}

/// Parsed `TPMS_ATTEST` structure for `TPM_ST_ATTEST_QUOTE`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttestQuote {
    pub magic: u32,
    pub attest_type: u16,
    pub qualified_signer: Vec<u8>,
    pub extra_data: Vec<u8>,
    pub clock_info: TpmClockInfo,
    pub firmware_version: u64,
    pub pcr_select: Vec<PcrSelection>,
    pub pcr_digest: Vec<u8>,
}

impl AttestQuote {
    pub fn marshal(&self) -> Result<Vec<u8>, WireError> {
        let mut w = WireWriter::new();
        w.write_u32(self.magic);
        w.write_u16(self.attest_type);
        w.write_tpm2b(&self.qualified_signer)?;
        w.write_tpm2b(&self.extra_data)?;
        w.write_u64(self.clock_info.clock);
        w.write_u32(self.clock_info.reset_count);
        w.write_u32(self.clock_info.restart_count);
        w.write_u8(self.clock_info.safe);
        w.write_u64(self.firmware_version);
        write_pcr_selection_list(&mut w, &self.pcr_select)?;
        w.write_tpm2b(&self.pcr_digest)?;
        Ok(w.finish_raw())
    }

    pub fn parse(bytes: &[u8]) -> Result<Self, WireError> {
        let mut r = WireReader::new(bytes);
        let magic = r.read_u32()?;
        let attest_type = r.read_u16()?;
        if magic != TPM_GENERATED_VALUE {
            return Err(WireError::MalformedField("invalid TPMS_ATTEST magic"));
        }
        if attest_type != TPM_ST_ATTEST_QUOTE {
            return Err(WireError::MalformedField("TPMS_ATTEST is not a quote"));
        }
        let qualified_signer = r.read_tpm2b(128)?.to_vec();
        let extra_data = r.read_tpm2b(128)?.to_vec();
        let clock_info = TpmClockInfo {
            clock: r.read_u64()?,
            reset_count: r.read_u32()?,
            restart_count: r.read_u32()?,
            safe: r.read_u8()?,
        };
        let firmware_version = r.read_u64()?;
        let pcr_select = read_pcr_selection_list(&mut r)?;
        let pcr_digest = r.read_tpm2b(64)?.to_vec();
        r.ensure_eof()?;
        Ok(Self {
            magic,
            attest_type,
            qualified_signer,
            extra_data,
            clock_info,
            firmware_version,
            pcr_select,
            pcr_digest,
        })
    }
}

/// Parsed `TPMT_SIGNATURE`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TpmSignature {
    Hmac {
        hash_alg: u16,
        digest: Vec<u8>,
    },
    Ecdsa {
        hash_alg: u16,
        r: Vec<u8>,
        s: Vec<u8>,
    },
    Rsassa {
        hash_alg: u16,
        sig: Vec<u8>,
    },
}

impl TpmSignature {
    pub fn alg_name(&self) -> String {
        let hash_suffix = |h: u16| match h {
            TPM_ALG_SHA384 => "sha384",
            TPM_ALG_SHA256 => "sha256",
            TPM_ALG_SHA512 => "sha512",
            TPM_ALG_SHA1 => "sha1",
            _ => "unknown",
        };
        match self {
            Self::Hmac { hash_alg, .. } => format!("hmac-{}", hash_suffix(*hash_alg)),
            Self::Ecdsa { hash_alg, .. } => format!("ecdsa-{}", hash_suffix(*hash_alg)),
            Self::Rsassa { hash_alg, .. } => format!("rsassa-{}", hash_suffix(*hash_alg)),
        }
    }

    pub fn write_to(&self, w: &mut WireWriter) -> Result<(), WireError> {
        match self {
            Self::Hmac { hash_alg, digest } => {
                let expected = alg_digest_len(*hash_alg)
                    .ok_or(WireError::MalformedField("unknown HMAC hash alg"))?;
                if digest.len() != expected {
                    return Err(WireError::MalformedField("HMAC digest length mismatch"));
                }
                w.write_u16(TPM_ALG_HMAC);
                w.write_u16(*hash_alg);
                w.write_bytes(digest);
            }
            Self::Ecdsa { hash_alg, r, s } => {
                w.write_u16(TPM_ALG_ECDSA);
                w.write_u16(*hash_alg);
                w.write_tpm2b(r)?;
                w.write_tpm2b(s)?;
            }
            Self::Rsassa { hash_alg, sig } => {
                w.write_u16(TPM_ALG_RSASSA);
                w.write_u16(*hash_alg);
                w.write_tpm2b(sig)?;
            }
        }
        Ok(())
    }

    pub fn marshal(&self) -> Result<Vec<u8>, WireError> {
        let mut w = WireWriter::new();
        self.write_to(&mut w)?;
        Ok(w.finish_raw())
    }

    pub fn read_from(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        let sig_alg = r.read_u16()?;
        match sig_alg {
            TPM_ALG_HMAC => {
                let hash_alg = r.read_u16()?;
                let dlen = alg_digest_len(hash_alg)
                    .ok_or(WireError::MalformedField("unknown HMAC hash alg"))?;
                let digest = r.read_exact(dlen)?.to_vec();
                Ok(Self::Hmac { hash_alg, digest })
            }
            TPM_ALG_ECDSA => {
                let hash_alg = r.read_u16()?;
                let sig_r = r.read_tpm2b(128)?.to_vec();
                let sig_s = r.read_tpm2b(128)?.to_vec();
                Ok(Self::Ecdsa {
                    hash_alg,
                    r: sig_r,
                    s: sig_s,
                })
            }
            TPM_ALG_RSASSA => {
                let hash_alg = r.read_u16()?;
                let sig = r.read_tpm2b(512)?.to_vec();
                Ok(Self::Rsassa { hash_alg, sig })
            }
            _ => Err(WireError::MalformedField("unsupported signature algorithm")),
        }
    }

    pub fn parse(bytes: &[u8]) -> Result<Self, WireError> {
        let mut r = WireReader::new(bytes);
        let sig = Self::read_from(&mut r)?;
        r.ensure_eof()?;
        Ok(sig)
    }
}

// ============================================================================
// Response Frame Helpers
// ============================================================================

fn decode_no_sessions_response(resp: &[u8]) -> Result<WireReader<'_>, WireError> {
    let (hdr, reader) = parse_packet_header(resp)?;
    if hdr.code != TPM_RC_SUCCESS {
        return Err(WireError::TpmError(hdr.code));
    }
    if hdr.tag != TPM_ST_NO_SESSIONS {
        return Err(WireError::UnexpectedTag {
            expected: TPM_ST_NO_SESSIONS,
            got: hdr.tag,
        });
    }
    Ok(reader)
}

fn decode_sessions_response(
    resp: &[u8],
    handle_count: usize,
) -> Result<(Vec<u32>, WireReader<'_>), WireError> {
    let (hdr, mut reader) = parse_packet_header(resp)?;
    if hdr.code != TPM_RC_SUCCESS {
        return Err(WireError::TpmError(hdr.code));
    }
    if hdr.tag != TPM_ST_SESSIONS {
        return Err(WireError::UnexpectedTag {
            expected: TPM_ST_SESSIONS,
            got: hdr.tag,
        });
    }
    let mut handles = Vec::with_capacity(handle_count);
    for _ in 0..handle_count {
        handles.push(reader.read_u32()?);
    }
    let param_size = usize::try_from(reader.read_u32()?).map_err(|_| WireError::Oversized)?;
    let param_bytes = reader.read_exact(param_size)?;
    validate_auth_responses(reader)?;
    Ok((handles, WireReader::new(param_bytes)))
}

// ============================================================================
// 1. TPM2_Startup
// ============================================================================

pub fn encode_startup(startup_type: u16) -> Result<Vec<u8>, WireError> {
    let mut w = WireWriter::with_header_placeholder();
    w.write_u16(startup_type);
    w.finish_packet(TPM_ST_NO_SESSIONS, TPM2_CC_STARTUP)
}

pub fn decode_startup_response(resp: &[u8]) -> Result<(), WireError> {
    let r = decode_no_sessions_response(resp)?;
    r.ensure_eof()
}

// ============================================================================
// 2. TPM2_GetCapability (TPM_CAP_PCRS)
// ============================================================================

pub fn encode_get_capability(
    capability: u32,
    property: u32,
    property_count: u32,
) -> Result<Vec<u8>, WireError> {
    let mut w = WireWriter::with_header_placeholder();
    w.write_u32(capability);
    w.write_u32(property);
    w.write_u32(property_count);
    w.finish_packet(TPM_ST_NO_SESSIONS, TPM2_CC_GET_CAPABILITY)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GetCapabilityPcrsResp {
    pub more_data: bool,
    pub selections: Vec<PcrSelection>,
}

pub fn decode_get_capability_pcrs_response(resp: &[u8]) -> Result<GetCapabilityPcrsResp, WireError> {
    let mut r = decode_no_sessions_response(resp)?;
    let more_data = r.read_u8()? != 0;
    let capability = r.read_u32()?;
    if capability != TPM_CAP_PCRS {
        return Err(WireError::MalformedField("unexpected capability type"));
    }
    let selections = read_pcr_selection_list(&mut r)?;
    r.ensure_eof()?;
    Ok(GetCapabilityPcrsResp {
        more_data,
        selections,
    })
}

// ============================================================================
// 3. TPM2_PCR_Extend
// ============================================================================

pub fn encode_pcr_extend(pcr: u8, digests: &[(PcrBank, &[u8])]) -> Result<Vec<u8>, WireError> {
    if pcr > MAX_PCR_INDEX || digests.is_empty() || digests.len() > 8 {
        return Err(WireError::MalformedField("invalid PCR extend parameters"));
    }
    let mut w = WireWriter::with_header_placeholder();
    // Handle area: pcrHandle
    w.write_u32(u32::from(pcr));
    // Auth area: empty password session
    AuthCommand::password_empty().write_to(&mut w)?;
    // Parameters: TPML_DIGEST_VALUES
    w.write_u32(digests.len() as u32);
    for &(bank, digest) in digests {
        if digest.len() != bank.digest_len() {
            return Err(WireError::MalformedField("PCR extend digest length mismatch"));
        }
        w.write_u16(bank.tpm_alg_id());
        w.write_bytes(digest);
    }
    w.finish_packet(TPM_ST_SESSIONS, TPM2_CC_PCR_EXTEND)
}

pub fn decode_pcr_extend_response(resp: &[u8]) -> Result<(), WireError> {
    let (_, r) = decode_sessions_response(resp, 0)?;
    r.ensure_eof()
}

// ============================================================================
// 4. TPM2_PCR_Read
// ============================================================================

pub fn encode_pcr_read(selections: &[PcrSelection]) -> Result<Vec<u8>, WireError> {
    let mut w = WireWriter::with_header_placeholder();
    write_pcr_selection_list(&mut w, selections)?;
    w.finish_packet(TPM_ST_NO_SESSIONS, TPM2_CC_PCR_READ)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PcrReadResp {
    pub pcr_update_counter: u32,
    pub pcr_selection_out: Vec<PcrSelection>,
    pub pcr_values: Vec<Vec<u8>>,
}

pub fn decode_pcr_read_response(resp: &[u8]) -> Result<PcrReadResp, WireError> {
    let mut r = decode_no_sessions_response(resp)?;
    let pcr_update_counter = r.read_u32()?;
    let pcr_selection_out = read_pcr_selection_list(&mut r)?;
    let count = usize::try_from(r.read_u32()?).map_err(|_| WireError::Oversized)?;
    if count > TPM_PCR_COUNT * 4 {
        return Err(WireError::Oversized);
    }
    let mut pcr_values = Vec::with_capacity(count);
    for _ in 0..count {
        pcr_values.push(r.read_tpm2b(64)?.to_vec());
    }
    r.ensure_eof()?;

    // Verify digest count matches total set bits in pcr_selection_out.
    let expected_bits: usize = pcr_selection_out
        .iter()
        .map(|s| s.selected_pcrs().len())
        .sum();
    if expected_bits != pcr_values.len() {
        return Err(WireError::MalformedField(
            "PCR_Read digest count mismatches selection bitmask",
        ));
    }

    Ok(PcrReadResp {
        pcr_update_counter,
        pcr_selection_out,
        pcr_values,
    })
}

// ============================================================================
// 5. TPM2_StartAuthSession
// ============================================================================

pub fn encode_start_auth_session(
    session_type: u8,
    auth_hash: PcrBank,
    nonce_caller: &[u8],
) -> Result<Vec<u8>, WireError> {
    if nonce_caller.len() < 16 || nonce_caller.len() > 64 {
        return Err(WireError::MalformedField(
            "nonceCaller must be between 16 and 64 bytes",
        ));
    }
    let mut w = WireWriter::with_header_placeholder();
    // Handles: tpmKey = TPM_RH_NULL, bind = TPM_RH_NULL
    w.write_u32(TPM_RH_NULL);
    w.write_u32(TPM_RH_NULL);
    // Parameters
    w.write_tpm2b(nonce_caller)?;
    w.write_u16(0); // encryptedSalt (empty)
    w.write_u8(session_type);
    w.write_u16(TPM_ALG_NULL); // symmetric = TPM_ALG_NULL
    w.write_u16(auth_hash.tpm_alg_id());
    w.finish_packet(TPM_ST_NO_SESSIONS, TPM2_CC_START_AUTH_SESSION)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StartAuthSessionResp {
    pub session_handle: u32,
    pub nonce_tpm: Vec<u8>,
}

pub fn decode_start_auth_session_response(resp: &[u8]) -> Result<StartAuthSessionResp, WireError> {
    let mut r = decode_no_sessions_response(resp)?;
    let session_handle = r.read_u32()?;
    let nonce_tpm = r.read_tpm2b(64)?.to_vec();
    r.ensure_eof()?;
    Ok(StartAuthSessionResp {
        session_handle,
        nonce_tpm,
    })
}

// ============================================================================
// 6. TPM2_PolicyPCR
// ============================================================================

pub fn encode_policy_pcr(
    policy_session: u32,
    pcr_digest: &[u8],
    selections: &[PcrSelection],
) -> Result<Vec<u8>, WireError> {
    let mut w = WireWriter::with_header_placeholder();
    w.write_u32(policy_session);
    w.write_tpm2b(pcr_digest)?;
    write_pcr_selection_list(&mut w, selections)?;
    w.finish_packet(TPM_ST_NO_SESSIONS, TPM2_CC_POLICY_PCR)
}

pub fn decode_policy_pcr_response(resp: &[u8]) -> Result<(), WireError> {
    let r = decode_no_sessions_response(resp)?;
    r.ensure_eof()
}

// ============================================================================
// 7. TPM2_PolicyOR
// ============================================================================

pub fn encode_policy_or(
    policy_session: u32,
    digests: &[Vec<u8>],
) -> Result<Vec<u8>, WireError> {
    if digests.len() < 2 || digests.len() > MAX_POLICY_OR_DIGESTS {
        return Err(WireError::MalformedField(
            "TPM2_PolicyOR requires 2..=8 branch digests",
        ));
    }
    let mut w = WireWriter::with_header_placeholder();
    w.write_u32(policy_session);
    w.write_u32(digests.len() as u32);
    for d in digests {
        w.write_tpm2b(d)?;
    }
    w.finish_packet(TPM_ST_NO_SESSIONS, TPM2_CC_POLICY_OR)
}

pub fn decode_policy_or_response(resp: &[u8]) -> Result<(), WireError> {
    let r = decode_no_sessions_response(resp)?;
    r.ensure_eof()
}

// ============================================================================
// 8. TPM2_PolicyGetDigest
// ============================================================================

pub fn encode_policy_get_digest(policy_session: u32) -> Result<Vec<u8>, WireError> {
    let mut w = WireWriter::with_header_placeholder();
    w.write_u32(policy_session);
    w.finish_packet(TPM_ST_NO_SESSIONS, TPM2_CC_POLICY_GET_DIGEST)
}

pub fn decode_policy_get_digest_response(resp: &[u8]) -> Result<Vec<u8>, WireError> {
    let mut r = decode_no_sessions_response(resp)?;
    let digest = r.read_tpm2b(64)?.to_vec();
    r.ensure_eof()?;
    Ok(digest)
}

// ============================================================================
// 9. TPM2_CreatePrimary
// ============================================================================

pub fn encode_create_primary(
    primary_handle: u32,
    in_public_area: &[u8],
) -> Result<Vec<u8>, WireError> {
    let mut w = WireWriter::with_header_placeholder();
    // Handle: primaryHandle
    w.write_u32(primary_handle);
    // Auth: empty password
    AuthCommand::password_empty().write_to(&mut w)?;
    // inSensitive: TPM2B_SENSITIVE_CREATE { userAuth: empty, data: empty }
    let mut sens = WireWriter::new();
    sens.write_u16(0); // userAuth
    sens.write_u16(0); // data
    w.write_tpm2b(&sens.finish_raw())?;
    // inPublic: TPM2B_PUBLIC
    w.write_tpm2b(in_public_area)?;
    // outsideInfo: empty TPM2B_DATA
    w.write_u16(0);
    // creationPCR: empty TPML_PCR_SELECTION
    w.write_u32(0);
    w.finish_packet(TPM_ST_SESSIONS, TPM2_CC_CREATE_PRIMARY)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreatePrimaryResp {
    pub object_handle: u32,
    pub out_public: Vec<u8>,
    pub name: Vec<u8>,
}

pub fn decode_create_primary_response(resp: &[u8]) -> Result<CreatePrimaryResp, WireError> {
    let (handles, mut r) = decode_sessions_response(resp, 1)?;
    let out_public = r.read_tpm2b(4096)?.to_vec();
    let _creation_data = r.read_tpm2b(4096)?;
    let _creation_hash = r.read_tpm2b(64)?;
    // TPMT_TK_CREATION: tag (u16), hierarchy (u32), digest (TPM2B)
    let _ticket_tag = r.read_u16()?;
    let _ticket_hierarchy = r.read_u32()?;
    let _ticket_digest = r.read_tpm2b(64)?;
    let name = r.read_tpm2b(128)?.to_vec();
    r.ensure_eof()?;
    Ok(CreatePrimaryResp {
        object_handle: handles[0],
        out_public,
        name,
    })
}

// ============================================================================
// 10. TPM2_Create
// ============================================================================

pub fn encode_create(
    parent_handle: u32,
    sensitive_data: &[u8],
    in_public_area: &[u8],
) -> Result<Vec<u8>, WireError> {
    let mut buf = encode_create_zeroizing(parent_handle, &[], sensitive_data, in_public_area)?;
    Ok(std::mem::take(&mut *buf))
}

/// Encode `TPM2_Create` with caller-supplied `user_auth` and `sensitive_data` into a pre-sized
/// [`Zeroizing<Vec<u8>>`] wire buffer (avoiding heap reallocations that could leave unzeroized
/// copies of sealed secrets or object authorization values in memory).
pub fn encode_create_zeroizing(
    parent_handle: u32,
    user_auth: &[u8],
    sensitive_data: &[u8],
    in_public_area: &[u8],
) -> Result<Zeroizing<Vec<u8>>, WireError> {
    if user_auth.len() > 64 {
        return Err(WireError::Oversized);
    }
    let user_auth_len = u16::try_from(user_auth.len()).map_err(|_| WireError::Oversized)?;
    let sens_data_len = u16::try_from(sensitive_data.len()).map_err(|_| WireError::Oversized)?;
    let in_pub_len = u16::try_from(in_public_area.len()).map_err(|_| WireError::Oversized)?;

    let sens_inner_len = 2usize
        .checked_add(user_auth.len())
        .and_then(|n| n.checked_add(2))
        .and_then(|n| n.checked_add(sensitive_data.len()))
        .ok_or(WireError::Oversized)?;
    let sens_inner_u16 = u16::try_from(sens_inner_len).map_err(|_| WireError::Oversized)?;

    // Empty password auth area for parent handle: u32(9) + u32(TPM_RS_PW) + u16(0) + u8(0) + u16(0) = 13B.
    let auth_area_total = 13usize;
    let total_len = TPM_HEADER_LEN
        .checked_add(4) // parentHandle
        .and_then(|n| n.checked_add(auth_area_total))
        .and_then(|n| n.checked_add(2))
        .and_then(|n| n.checked_add(sens_inner_len))
        .and_then(|n| n.checked_add(2))
        .and_then(|n| n.checked_add(in_public_area.len()))
        .and_then(|n| n.checked_add(2)) // outsideInfo
        .and_then(|n| n.checked_add(4)) // creationPCR
        .ok_or(WireError::Oversized)?;
    if total_len > MAX_TPM_PACKET_BYTES {
        return Err(WireError::Oversized);
    }
    let total_u32 = u32::try_from(total_len).map_err(|_| WireError::Oversized)?;

    let mut out = Zeroizing::new(Vec::with_capacity(total_len));
    // Header
    out.extend_from_slice(&TPM_ST_SESSIONS.to_be_bytes());
    out.extend_from_slice(&total_u32.to_be_bytes());
    out.extend_from_slice(&TPM2_CC_CREATE.to_be_bytes());
    // Handle: parentHandle
    out.extend_from_slice(&parent_handle.to_be_bytes());
    // Auth: empty password for parent
    out.extend_from_slice(&9u32.to_be_bytes());
    out.extend_from_slice(&TPM_RS_PW.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.push(0u8);
    out.extend_from_slice(&0u16.to_be_bytes());
    // inSensitive: TPM2B_SENSITIVE_CREATE { userAuth, data }
    out.extend_from_slice(&sens_inner_u16.to_be_bytes());
    out.extend_from_slice(&user_auth_len.to_be_bytes());
    out.extend_from_slice(user_auth);
    out.extend_from_slice(&sens_data_len.to_be_bytes());
    out.extend_from_slice(sensitive_data);
    // inPublic: TPM2B_PUBLIC
    out.extend_from_slice(&in_pub_len.to_be_bytes());
    out.extend_from_slice(in_public_area);
    // outsideInfo: empty TPM2B_DATA
    out.extend_from_slice(&0u16.to_be_bytes());
    // creationPCR: empty TPML_PCR_SELECTION
    out.extend_from_slice(&0u32.to_be_bytes());
    debug_assert_eq!(out.len(), total_len);
    Ok(out)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreateResp {
    pub out_private: Vec<u8>,
    pub out_public: Vec<u8>,
}

pub fn decode_create_response(resp: &[u8]) -> Result<CreateResp, WireError> {
    let (_, mut r) = decode_sessions_response(resp, 0)?;
    let out_private = r.read_tpm2b(4096)?.to_vec();
    let out_public = r.read_tpm2b(4096)?.to_vec();
    let _creation_data = r.read_tpm2b(4096)?;
    let _creation_hash = r.read_tpm2b(64)?;
    let _ticket_tag = r.read_u16()?;
    let _ticket_hierarchy = r.read_u32()?;
    let _ticket_digest = r.read_tpm2b(64)?;
    r.ensure_eof()?;
    Ok(CreateResp {
        out_private,
        out_public,
    })
}

// ============================================================================
// 11. TPM2_Load
// ============================================================================

pub fn encode_load(
    parent_handle: u32,
    in_private: &[u8],
    in_public: &[u8],
) -> Result<Vec<u8>, WireError> {
    let mut w = WireWriter::with_header_placeholder();
    w.write_u32(parent_handle);
    AuthCommand::password_empty().write_to(&mut w)?;
    w.write_tpm2b(in_private)?;
    w.write_tpm2b(in_public)?;
    w.finish_packet(TPM_ST_SESSIONS, TPM2_CC_LOAD)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoadResp {
    pub object_handle: u32,
    pub name: Vec<u8>,
}

pub fn decode_load_response(resp: &[u8]) -> Result<LoadResp, WireError> {
    let (handles, mut r) = decode_sessions_response(resp, 1)?;
    let name = r.read_tpm2b(128)?.to_vec();
    r.ensure_eof()?;
    Ok(LoadResp {
        object_handle: handles[0],
        name,
    })
}

// ============================================================================
// 12. TPM2_Unseal
// ============================================================================

pub fn encode_unseal(item_handle: u32, auth: &AuthCommand) -> Result<Vec<u8>, WireError> {
    let mut w = WireWriter::with_header_placeholder();
    w.write_u32(item_handle);
    auth.write_to(&mut w)?;
    w.finish_packet(TPM_ST_SESSIONS, TPM2_CC_UNSEAL)
}

pub fn decode_unseal_response(resp: &[u8]) -> Result<Zeroizing<Vec<u8>>, WireError> {
    let (_, mut r) = decode_sessions_response(resp, 0)?;
    let data = Zeroizing::new(r.read_tpm2b(4096)?.to_vec());
    r.ensure_eof()?;
    Ok(data)
}

// ============================================================================
// 13. TPM2_Quote
// ============================================================================

pub fn encode_quote(
    sign_handle: u32,
    qualifying_data: &[u8],
    pcr_select: &[PcrSelection],
) -> Result<Vec<u8>, WireError> {
    let mut w = WireWriter::with_header_placeholder();
    w.write_u32(sign_handle);
    AuthCommand::password_empty().write_to(&mut w)?;
    w.write_tpm2b(qualifying_data)?;
    // inScheme = TPM_ALG_NULL (use signing key's default scheme)
    w.write_u16(TPM_ALG_NULL);
    write_pcr_selection_list(&mut w, pcr_select)?;
    w.finish_packet(TPM_ST_SESSIONS, TPM2_CC_QUOTE)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuoteResp {
    pub quoted_bytes: Vec<u8>,
    pub signature: TpmSignature,
}

pub fn decode_quote_response(resp: &[u8]) -> Result<QuoteResp, WireError> {
    let (_, mut r) = decode_sessions_response(resp, 0)?;
    let quoted_bytes = r.read_tpm2b(4096)?.to_vec();
    let signature = TpmSignature::read_from(&mut r)?;
    r.ensure_eof()?;
    Ok(QuoteResp {
        quoted_bytes,
        signature,
    })
}

// ============================================================================
// 14. TPM2_VerifySignature
// ============================================================================

/// Parsed `TPMT_TK_VERIFIED` validation ticket returned by `TPM2_VerifySignature` and
/// consumed by `TPM2_PolicyAuthorize`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedTicket {
    pub tag: u16,
    pub hierarchy: u32,
    pub digest: Vec<u8>,
}

impl VerifiedTicket {
    pub fn write_to(&self, w: &mut WireWriter) -> Result<(), WireError> {
        if self.tag != TPM_ST_VERIFIED {
            return Err(WireError::MalformedField("invalid TPMT_TK_VERIFIED tag"));
        }
        w.write_u16(self.tag);
        w.write_u32(self.hierarchy);
        w.write_tpm2b(&self.digest)?;
        Ok(())
    }

    pub fn read_from(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        let tag = r.read_u16()?;
        if tag != TPM_ST_VERIFIED {
            return Err(WireError::MalformedField("invalid TPMT_TK_VERIFIED tag"));
        }
        let hierarchy = r.read_u32()?;
        let digest = r.read_tpm2b(64)?.to_vec();
        Ok(Self {
            tag,
            hierarchy,
            digest,
        })
    }
}

pub fn encode_verify_signature(
    key_handle: u32,
    digest: &[u8],
    signature: &TpmSignature,
) -> Result<Vec<u8>, WireError> {
    let mut w = WireWriter::with_header_placeholder();
    w.write_u32(key_handle);
    w.write_tpm2b(digest)?;
    signature.write_to(&mut w)?;
    w.finish_packet(TPM_ST_NO_SESSIONS, TPM2_CC_VERIFY_SIGNATURE)
}

pub fn decode_verify_signature_response(resp: &[u8]) -> Result<VerifiedTicket, WireError> {
    let mut r = decode_no_sessions_response(resp)?;
    let ticket = VerifiedTicket::read_from(&mut r)?;
    r.ensure_eof()?;
    Ok(ticket)
}

// ============================================================================
// 14b. TPM2_Sign & TPM2_PolicyAuthorize
// ============================================================================

pub fn encode_sign(key_handle: u32, digest: &[u8]) -> Result<Vec<u8>, WireError> {
    let mut buf = encode_sign_with_auth(key_handle, &[], digest)?;
    Ok(std::mem::take(&mut *buf))
}

/// Encode `TPM2_Sign` using password authorization `user_auth` (`TPM_RS_PW`) into a pre-sized
/// [`Zeroizing<Vec<u8>>`] wire buffer so the authorization secret is wiped before deallocation.
pub fn encode_sign_with_auth(
    key_handle: u32,
    user_auth: &[u8],
    digest: &[u8],
) -> Result<Zeroizing<Vec<u8>>, WireError> {
    if user_auth.len() > 64 {
        return Err(WireError::Oversized);
    }
    let user_auth_u16 = u16::try_from(user_auth.len()).map_err(|_| WireError::Oversized)?;
    let digest_u16 = u16::try_from(digest.len()).map_err(|_| WireError::Oversized)?;

    // TPMS_AUTH_COMMAND = handle(4) + nonce(2) + attrs(1) + hmac(2 + user_auth.len())
    let auth_body_len = 9usize
        .checked_add(user_auth.len())
        .ok_or(WireError::Oversized)?;
    let auth_body_u32 = u32::try_from(auth_body_len).map_err(|_| WireError::Oversized)?;

    let total_len = TPM_HEADER_LEN
        .checked_add(4) // keyHandle
        .and_then(|n| n.checked_add(4)) // authSize
        .and_then(|n| n.checked_add(auth_body_len))
        .and_then(|n| n.checked_add(2))
        .and_then(|n| n.checked_add(digest.len()))
        .and_then(|n| n.checked_add(2)) // inScheme = TPM_ALG_NULL
        .and_then(|n| n.checked_add(2 + 4 + 2)) // validation = null TPMT_TK_HASHCHECK
        .ok_or(WireError::Oversized)?;
    if total_len > MAX_TPM_PACKET_BYTES {
        return Err(WireError::Oversized);
    }
    let total_u32 = u32::try_from(total_len).map_err(|_| WireError::Oversized)?;

    let mut out = Zeroizing::new(Vec::with_capacity(total_len));
    out.extend_from_slice(&TPM_ST_SESSIONS.to_be_bytes());
    out.extend_from_slice(&total_u32.to_be_bytes());
    out.extend_from_slice(&TPM2_CC_SIGN.to_be_bytes());
    out.extend_from_slice(&key_handle.to_be_bytes());
    out.extend_from_slice(&auth_body_u32.to_be_bytes());
    out.extend_from_slice(&TPM_RS_PW.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes()); // nonce
    out.push(0u8); // sessionAttributes
    out.extend_from_slice(&user_auth_u16.to_be_bytes());
    out.extend_from_slice(user_auth);
    out.extend_from_slice(&digest_u16.to_be_bytes());
    out.extend_from_slice(digest);
    // inScheme = TPM_ALG_NULL (use signing key's default scheme)
    out.extend_from_slice(&TPM_ALG_NULL.to_be_bytes());
    // validation = null TPMT_TK_HASHCHECK (unrestricted signing key)
    out.extend_from_slice(&TPM_ST_HASHCHECK.to_be_bytes());
    out.extend_from_slice(&TPM_RH_NULL.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    debug_assert_eq!(out.len(), total_len);
    Ok(out)
}

pub fn decode_sign_response(resp: &[u8]) -> Result<TpmSignature, WireError> {
    let (_, mut r) = decode_sessions_response(resp, 0)?;
    let signature = TpmSignature::read_from(&mut r)?;
    r.ensure_eof()?;
    Ok(signature)
}

pub fn encode_policy_authorize(
    policy_session: u32,
    approved_policy: &[u8],
    policy_ref: &[u8],
    key_sign: &[u8],
    check_ticket: &VerifiedTicket,
) -> Result<Vec<u8>, WireError> {
    let mut w = WireWriter::with_header_placeholder();
    w.write_u32(policy_session);
    w.write_tpm2b(approved_policy)?;
    w.write_tpm2b(policy_ref)?;
    w.write_tpm2b(key_sign)?;
    check_ticket.write_to(&mut w)?;
    w.finish_packet(TPM_ST_NO_SESSIONS, TPM2_CC_POLICY_AUTHORIZE)
}

pub fn decode_policy_authorize_response(resp: &[u8]) -> Result<(), WireError> {
    let r = decode_no_sessions_response(resp)?;
    r.ensure_eof()
}

// ============================================================================
// 15. TPM2_FlushContext
// ============================================================================

pub fn encode_flush_context(flush_handle: u32) -> Result<Vec<u8>, WireError> {
    let mut w = WireWriter::with_header_placeholder();
    w.write_u32(flush_handle);
    w.finish_packet(TPM_ST_NO_SESSIONS, TPM2_CC_FLUSH_CONTEXT)
}

pub fn decode_flush_context_response(resp: &[u8]) -> Result<(), WireError> {
    let r = decode_no_sessions_response(resp)?;
    r.ensure_eof()
}

/// Canonicalize a PCR index slice into a deduplicated ascending list (`0..=23`).
pub fn canonicalize_pcrs(pcrs: &[u8]) -> Result<Vec<u8>, WireError> {
    let mut set = BTreeSet::new();
    for &p in pcrs {
        if p > MAX_PCR_INDEX {
            return Err(WireError::MalformedField("PCR index out of range"));
        }
        set.insert(p);
    }
    Ok(set.into_iter().collect())
}
