//! Core Pure-PQC (CNSA 2.0) cryptographic primitives, identity types, wire constants,
//! SAS fingerprinting, export-password PSK derivation, and standalone ML-KEM-1024 /
//! ML-DSA-87 helpers shared between the authenticated tunnel and SFrame audio E2EE.

use argon2::{Algorithm, Argon2, Params as Argon2Params, Version as Argon2Version};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, KeyInit as HmacKeyInit, Mac};
use ml_dsa::Keypair;
use ml_kem::{Decapsulate, KeyExport};
use sha2::{Digest, Sha384};
use std::{cmp::Ordering, fmt};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

type HmacSha384 = Hmac<Sha384>;

// ---------------------------------------------------------------------------
// Protocol & Wire Format Constants
// ---------------------------------------------------------------------------

/// Current Pure-PQC Authenticated Tunnel wire protocol version.
pub const PROTOCOL_VERSION: u8 = 2;

/// Canonical domain separator prefix in [`build_prologue`].
pub const PROLOGUE_DOMAIN: &[u8] = b"os.pqc-tunnel.v2";

/// FIPS 204 ML-DSA-87 signing context for Flight 1 (`ClientHello`).
pub const CTX_INITIATOR: &[u8] = b"os.pqc-tunnel.v2/initiator";
/// FIPS 204 ML-DSA-87 signing context for Flight 2 (`ServerHello`).
pub const CTX_RESPONDER: &[u8] = b"os.pqc-tunnel.v2/responder";

/// HMAC-SHA-384 label for `confirm_r` (ServerFinished).
pub const LABEL_SERVER_FINISHED: &[u8] = b"server-finished";
/// HMAC-SHA-384 label for `confirm_i` (ClientFinished).
pub const LABEL_CLIENT_FINISHED: &[u8] = b"client-finished";
/// SHA-384 domain separator for SAS fingerprint derivation.
pub const LABEL_SAS: &[u8] = b"os.pqc-tunnel.sas.v2";

/// HKDF-SHA-384 labels for directional keys, confirmation MAC keys, and PCS rekey secret.
pub const LABEL_KEY_I2R: &[u8] = b"os.pqc-tunnel.v2/k-i2r";
pub const LABEL_IV_I2R: &[u8] = b"os.pqc-tunnel.v2/iv-i2r";
pub const LABEL_KEY_R2I: &[u8] = b"os.pqc-tunnel.v2/k-r2i";
pub const LABEL_IV_R2I: &[u8] = b"os.pqc-tunnel.v2/iv-r2i";
pub const LABEL_CONFIRM_R: &[u8] = b"os.pqc-tunnel.v2/confirm-r";
pub const LABEL_CONFIRM_I: &[u8] = b"os.pqc-tunnel.v2/confirm-i";
pub const LABEL_REKEY_SECRET: &[u8] = b"os.pqc-tunnel.v2/rekey-secret";

/// Wire message type byte for Flight 1 (`ClientHello`).
pub const MSG_CLIENT_HELLO: u8 = 0x01;
/// Wire message type byte for Flight 2 (`ServerHello`).
pub const MSG_SERVER_HELLO: u8 = 0x02;
/// Wire message type byte for Flight 3 (`ClientFinished`).
pub const MSG_CLIENT_FINISHED: u8 = 0x03;

/// Wire frame type byte for encrypted application data.
pub const FRAME_DATA: u8 = 0x10;
/// Wire frame type byte for PCS rekey initiation (carries fresh ML-KEM-1024 `ek_new`).
pub const FRAME_REKEY_INIT: u8 = 0x11;
/// Wire frame type byte for PCS rekey response (carries ML-KEM-1024 `ct_new`).
pub const FRAME_REKEY_RESP: u8 = 0x12;

/// AEAD AAD direction byte for Initiator -> Responder traffic.
pub const DIR_I2R: u8 = 0x01;
/// AEAD AAD direction byte for Responder -> Initiator traffic.
pub const DIR_R2I: u8 = 0x02;

/// Handshake Hello flag bit indicating the optional 2592-byte ML-DSA-87 public key is present.
pub const FLAG_INCLUDES_PK: u8 = 0x01;
/// `ClientHello` flag bit requesting the Responder include its 2592-byte ML-DSA-87 public key
/// in `ServerHello` (used in `PinnedKeyId` and `Tofu` modes).
pub const FLAG_REQUEST_PEER_PK: u8 = 0x02;

/// FIPS 204 ML-DSA-87 seed length in bytes.
pub const ML_DSA_87_SEED_LEN: usize = 32;
/// FIPS 204 ML-DSA-87 encoded public key length in bytes.
pub const ML_DSA_87_PUBLIC_KEY_LEN: usize = 2592;
/// FIPS 204 ML-DSA-87 encoded signature length in bytes.
pub const ML_DSA_87_SIGNATURE_LEN: usize = 4627;
/// Maximum FIPS 204 §5.2 context string length in bytes.
pub const MAX_ML_DSA_CONTEXT_LEN: usize = 255;

/// FIPS 203 ML-KEM-1024 `(d, z)` seed length in bytes.
pub const ML_KEM_1024_SEED_LEN: usize = 64;
/// FIPS 203 ML-KEM-1024 encoded encapsulation (public) key length in bytes.
pub const ML_KEM_1024_PUBLIC_KEY_LEN: usize = 1568;
/// FIPS 203 ML-KEM-1024 ciphertext length in bytes.
pub const ML_KEM_1024_CIPHERTEXT_LEN: usize = 1568;
/// FIPS 203 ML-KEM-1024 shared secret length in bytes.
pub const ML_KEM_1024_SHARED_KEY_LEN: usize = 32;

/// SHA-384 digest length in bytes.
pub const SHA384_LEN: usize = 48;
/// Identity key identifier (`SHA-384(ml_dsa_87_pk)`) length in bytes.
pub const KEY_ID_LEN: usize = SHA384_LEN;
/// Handshake per-flight random nonce length in bytes.
pub const HANDSHAKE_NONCE_LEN: usize = 32;
/// Key-confirmation HMAC-SHA-384 tag length in bytes.
pub const CONFIRM_MAC_LEN: usize = SHA384_LEN;
/// Export-password Argon2id PSK length in bytes.
pub const EXPORT_PSK_LEN: usize = 48;

/// AES-256-GCM key length in bytes.
pub const AES_GCM_KEY_LEN: usize = 32;
/// AES-256-GCM 96-bit nonce length in bytes (`iv_prefix[4] || seq_be[8]`).
pub const AES_GCM_NONCE_LEN: usize = 12;
/// Per-epoch directional IV prefix length in bytes.
pub const AES_GCM_IV_PREFIX_LEN: usize = 4;
/// AES-256-GCM authentication tag length in bytes.
pub const AES_GCM_TAG_LEN: usize = 16;

/// Wire frame header length in bytes: `[frame_type: 1][epoch: 4][seq: 8]`.
pub const FRAME_HEADER_LEN: usize = 1 + 4 + 8;
/// Total per-frame encryption overhead in bytes (`13`-byte header + `16`-byte GCM tag = `29`).
pub const FRAME_OVERHEAD: usize = FRAME_HEADER_LEN + AES_GCM_TAG_LEN;
/// Exact wire length of standalone `ClientFinished`: `[0x03][confirm_i: 48B]`.
pub const CLIENT_FINISHED_LEN: usize = 1 + CONFIRM_MAC_LEN;

/// Minimum wire length of `ClientHello` (pinned mode without optional public key).
pub const CLIENT_HELLO_MIN_LEN: usize = 1
    + 1
    + 1
    + HANDSHAKE_NONCE_LEN
    + KEY_ID_LEN
    + KEY_ID_LEN
    + ML_KEM_1024_PUBLIC_KEY_LEN
    + 2
    + ML_DSA_87_SIGNATURE_LEN;
/// Maximum wire length of `ClientHello` (with optional 2592-byte ML-DSA-87 public key).
pub const CLIENT_HELLO_MAX_LEN: usize = CLIENT_HELLO_MIN_LEN + ML_DSA_87_PUBLIC_KEY_LEN;

/// Minimum wire length of `ServerHello` (pinned mode without optional public key).
pub const SERVER_HELLO_MIN_LEN: usize = 1
    + 1
    + 1
    + HANDSHAKE_NONCE_LEN
    + KEY_ID_LEN
    + ML_KEM_1024_CIPHERTEXT_LEN
    + 2
    + CONFIRM_MAC_LEN
    + ML_DSA_87_SIGNATURE_LEN;
/// Maximum wire length of `ServerHello` (with optional 2592-byte ML-DSA-87 public key).
pub const SERVER_HELLO_MAX_LEN: usize = SERVER_HELLO_MIN_LEN + ML_DSA_87_PUBLIC_KEY_LEN;

/// Maximum authenticated data records allowed under a single epoch key (`2^20`).
pub const MAX_RECORDS_PER_EPOCH: u64 = 1 << 20;
/// Maximum authenticated plaintext bytes allowed under a single epoch key (`4 GiB`).
pub const MAX_BYTES_PER_EPOCH: u64 = 1 << 32;
/// Maximum failed AEAD authentication attempts allowed per epoch before failing closed.
pub const MAX_FAILED_AUTH_PER_EPOCH: u32 = 64;
/// Sliding replay window size in packets for unordered datagram mode.
pub const DATAGRAM_REPLAY_WINDOW: u64 = 256;
/// Default bounded capacity for [`crate::NonceReplayCache`].
pub const DEFAULT_NONCE_CACHE_CAPACITY: usize = 4096;

/// Upper bound on a single frame's plaintext length (`4 MiB`) to prevent allocation DoS.
pub const MAX_FRAME_PLAINTEXT_LEN: usize = 4 * 1024 * 1024;
/// Upper bound on tunnel prologue length (`64 KiB`).
pub const MAX_PROLOGUE_LEN: usize = 64 * 1024;

/// Production Argon2id memory cost for [`derive_export_psk`] (`64 MiB` = `65_536 KiB`).
pub const EXPORT_PSK_M_KIB: u32 = 65_536;
/// Production Argon2id time cost for [`derive_export_psk`].
pub const EXPORT_PSK_T: u32 = 3;
/// Production Argon2id parallelism for [`derive_export_psk`].
pub const EXPORT_PSK_P: u32 = 1;
/// Minimum allowed `export_salt` length in bytes for [`derive_export_psk`].
pub const EXPORT_PSK_MIN_SALT_LEN: usize = 16;
/// Maximum allowed `export_salt` length in bytes for [`derive_export_psk`].
pub const EXPORT_PSK_MAX_SALT_LEN: usize = 128;

// ---------------------------------------------------------------------------
// Error Type
// ---------------------------------------------------------------------------

/// Errors produced by `pqc-tunnel` handshakes, framing, PCS rekey, and crypto helpers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TunnelError {
    /// Platform CSPRNG failed to supply random bytes.
    RngUnavailable(String),
    /// Caller supplied an invalid argument or configuration.
    InvalidArgument(&'static str),
    /// Glare tie-break rejected identical local and remote endpoint IDs.
    EqualEndpointIds,
    /// Wire message failed strict framing or length validation before allocation.
    InvalidWireFormat(&'static str),
    /// Peer advertised an unsupported protocol version (expected `2`).
    UnsupportedVersion(u8),
    /// Replayed handshake nonce or duplicate/out-of-window data sequence number.
    ReplayDetected,
    /// Peer key ID or public key did not match the expected pinned or self-certified identity.
    IdentityMismatch,
    /// Peer omitted its 2592-byte ML-DSA-87 public key when required (TOFU or `PinnedKeyId` mode).
    MissingPeerPublicKey,
    /// ML-DSA-87 signature verification failed.
    SignatureVerificationFailed,
    /// Constant-time HMAC-SHA-384 key confirmation (`ServerFinished` or `ClientFinished`) failed.
    KeyConfirmationFailed,
    /// Peer supplied a malformed ML-KEM-1024 encapsulation key or ciphertext.
    InvalidKemKey,
    /// Application data was attempted before the 3-flight handshake completed or after close.
    NotEstablished,
    /// Handshake completion was invoked more than once.
    AlreadyEstablished,
    /// Received an unknown or unexpected wire frame type byte.
    UnexpectedFrameType(u8),
    /// AES-256-GCM authentication tag verification failed.
    AuthenticationFailed,
    /// Stream-mode frame arrived out of strict monotonic sequence order.
    OutOfOrder { expected: u64, got: u64 },
    /// Frame references an unknown or expired epoch outside the 2-epoch receive window.
    EpochUnknown(u32),
    /// Per-epoch record or byte limit reached; caller must perform a PCS rekey.
    EpochLimitReached(&'static str),
    /// Failed AEAD authentication limit (`64`) reached; session keys were zeroized and closed.
    FailedAuthLimitExceeded,
    /// A PCS rekey is already in flight on this session.
    RekeyInProgress,
    /// Received a `RekeyResp` when no `RekeyInit` is pending.
    NoRekeyInProgress,
    /// Epoch counter reached `u32::MAX` and cannot rotate further.
    RekeyEpochOverflow,
    /// Argon2id export PSK derivation failed.
    KdfFailed(String),
    /// Canonical unpadded base64url decoding failed.
    InvalidBase64Url,
}

impl fmt::Display for TunnelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RngUnavailable(msg) => write!(f, "CSPRNG unavailable: {msg}"),
            Self::InvalidArgument(msg) => write!(f, "invalid argument: {msg}"),
            Self::EqualEndpointIds => write!(f, "glare tie-break rejected equal endpoint IDs"),
            Self::InvalidWireFormat(msg) => write!(f, "invalid wire format: {msg}"),
            Self::UnsupportedVersion(v) => {
                write!(f, "unsupported tunnel version {v} (expected {PROTOCOL_VERSION})")
            }
            Self::ReplayDetected => write!(f, "replay detected"),
            Self::IdentityMismatch => write!(f, "peer identity mismatch"),
            Self::MissingPeerPublicKey => write!(f, "peer omitted required ML-DSA-87 public key"),
            Self::SignatureVerificationFailed => write!(f, "ML-DSA-87 signature verification failed"),
            Self::KeyConfirmationFailed => write!(f, "handshake key confirmation failed"),
            Self::InvalidKemKey => write!(f, "invalid ML-KEM-1024 key or ciphertext"),
            Self::NotEstablished => write!(f, "tunnel is not established"),
            Self::AlreadyEstablished => write!(f, "tunnel handshake already completed"),
            Self::UnexpectedFrameType(t) => write!(f, "unexpected tunnel frame type 0x{t:02x}"),
            Self::AuthenticationFailed => write!(f, "frame AEAD authentication failed"),
            Self::OutOfOrder { expected, got } => {
                write!(f, "out-of-order stream frame: expected seq {expected}, got {got}")
            }
            Self::EpochUnknown(e) => write!(f, "unknown or expired tunnel epoch {e}"),
            Self::EpochLimitReached(msg) => write!(f, "epoch limit reached: {msg}"),
            Self::FailedAuthLimitExceeded => {
                write!(f, "failed authentication limit exceeded; session closed")
            }
            Self::RekeyInProgress => write!(f, "PCS rekey already in progress"),
            Self::NoRekeyInProgress => write!(f, "no PCS rekey in progress"),
            Self::RekeyEpochOverflow => write!(f, "tunnel epoch counter overflow"),
            Self::KdfFailed(msg) => write!(f, "export PSK KDF failed: {msg}"),
            Self::InvalidBase64Url => write!(f, "invalid canonical unpadded base64url"),
        }
    }
}

impl std::error::Error for TunnelError {}

// ---------------------------------------------------------------------------
// Low-Level Crypto & Encoding Helpers
// ---------------------------------------------------------------------------

pub(crate) fn fill_random(dest: &mut [u8]) -> Result<(), TunnelError> {
    getrandom::fill(dest).map_err(|e| TunnelError::RngUnavailable(e.to_string()))
}

/// Compute raw 48-byte SHA-384 digest.
pub fn sha384(data: &[u8]) -> [u8; SHA384_LEN] {
    let digest = Sha384::digest(data);
    let mut out = [0u8; SHA384_LEN];
    out.copy_from_slice(&digest);
    out
}

pub(crate) fn hmac_sha384(key: &[u8], data: &[u8]) -> [u8; SHA384_LEN] {
    let mut mac = <HmacSha384 as HmacKeyInit>::new_from_slice(key)
        .expect("HMAC-SHA-384 accepts keys of any length");
    mac.update(data);
    let bytes = mac.finalize().into_bytes();
    let mut out = [0u8; SHA384_LEN];
    out.copy_from_slice(&bytes);
    out
}

/// Compute the 48-byte tunnel identity key identifier: `SHA-384(ml_dsa_87_pk)`.
pub fn key_id(ml_dsa_87_pk: &[u8]) -> [u8; KEY_ID_LEN] {
    sha384(ml_dsa_87_pk)
}

/// Encode bytes as lowercase hex.
pub fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Format a 48-byte identity `key_id` as 96 lowercase hex characters.
pub fn format_key_id_hex(kid: &[u8; KEY_ID_LEN]) -> String {
    encode_hex_lower(kid)
}

/// Parse a 96-hex-character (case-insensitive) SHA-384 identity `key_id`.
pub fn parse_key_id_hex(hex: &str) -> Result<[u8; KEY_ID_LEN], TunnelError> {
    let bytes = hex.as_bytes();
    if bytes.len() != KEY_ID_LEN * 2 {
        return Err(TunnelError::InvalidArgument(
            "key_id hex must be exactly 96 hex characters",
        ));
    }
    let mut out = [0u8; KEY_ID_LEN];
    for (dst, pair) in out.iter_mut().zip(bytes.as_chunks::<2>().0) {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        *dst = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, TunnelError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(TunnelError::InvalidArgument("invalid hex digit in key_id")),
    }
}

/// Encode binary tunnel messages as canonical unpadded base64url for JSON `Signal` envelopes.
pub fn encode_base64url(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Decode a canonical unpadded base64url string (e.g., from a JSON `Signal` envelope).
pub fn decode_base64url(input: &str) -> Result<Vec<u8>, TunnelError> {
    URL_SAFE_NO_PAD
        .decode(input)
        .map_err(|_| TunnelError::InvalidBase64Url)
}

/// Strictly decode canonical unpadded base64url, rejecting oversized inputs BEFORE allocating.
pub fn decode_base64url_bounded(
    input: &str,
    max_decoded_len: usize,
) -> Result<Vec<u8>, TunnelError> {
    // Reject invalid remainder lengths (1 mod 4 is impossible in base64).
    if input.len() % 4 == 1 {
        return Err(TunnelError::InvalidBase64Url);
    }
    let estimated = (input.len() / 4)
        .checked_mul(3)
        .and_then(|n| {
            n.checked_add(match input.len() % 4 {
                0 => 0,
                2 => 1,
                3 => 2,
                _ => unreachable!(),
            })
        })
        .ok_or(TunnelError::InvalidBase64Url)?;
    if estimated > max_decoded_len {
        return Err(TunnelError::InvalidWireFormat(
            "base64url payload exceeds maximum allowed length",
        ));
    }
    let decoded = decode_base64url(input)?;
    if decoded.len() > max_decoded_len {
        return Err(TunnelError::InvalidWireFormat(
            "decoded payload exceeds maximum allowed length",
        ));
    }
    Ok(decoded)
}

/// Build the canonical length-prefixed tunnel handshake prologue bound into every handshake
/// signature, transcript hash, key derivation, and per-frame AEAD AAD:
///
/// `pqc_common::encode_fields(&[b"os.pqc-tunnel.v2", channel_kind, channel_id, relay_session_nonce, initiator_id, responder_id])`.
pub fn build_prologue(
    channel_kind: &str,
    channel_id: &str,
    relay_session_nonce: &[u8],
    initiator_id: &str,
    responder_id: &str,
) -> Vec<u8> {
    pqc_common::encode_fields(&[
        PROLOGUE_DOMAIN,
        channel_kind.as_bytes(),
        channel_id.as_bytes(),
        relay_session_nonce,
        initiator_id.as_bytes(),
        responder_id.as_bytes(),
    ])
}

/// Deterministic glare tie-break: the lexicographically lower endpoint ID is the Initiator.
///
/// Rejects empty or equal endpoint IDs so a peer can never ambiguously assume both roles.
pub fn is_initiator(local_id: &str, remote_id: &str) -> Result<bool, TunnelError> {
    if local_id.is_empty() || remote_id.is_empty() {
        return Err(TunnelError::InvalidArgument(
            "endpoint IDs must not be empty",
        ));
    }
    match local_id.cmp(remote_id) {
        Ordering::Less => Ok(true),
        Ordering::Greater => Ok(false),
        Ordering::Equal => Err(TunnelError::EqualEndpointIds),
    }
}

/// Format a human-verifiable Short Authentication String (SAS) fingerprint from a tunnel's
/// 48-byte `transcript_hash`: 6 hyphen-separated groups of 4 uppercase hex characters
/// (96 bits of collision-resistant SHA-384 entropy, e.g. `A1B2-C3D4-E5F6-0718-293A-4B5C`).
pub fn format_sas_fingerprint(transcript_hash: &[u8; SHA384_LEN]) -> String {
    const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";
    let sas_input = pqc_common::encode_fields(&[LABEL_SAS, transcript_hash]);
    let digest = sha384(&sas_input);
    // 12 bytes = 24 uppercase hex chars = 6 groups of 4 chars + 5 hyphens = 29 ASCII chars.
    let mut out = String::with_capacity(29);
    for (i, &b) in digest[..12].iter().enumerate() {
        if i > 0 && i % 2 == 0 {
            out.push('-');
        }
        out.push(HEX_UPPER[(b >> 4) as usize] as char);
        out.push(HEX_UPPER[(b & 0x0f) as usize] as char);
    }
    out
}

/// Derive a 48-byte end-to-end Pre-Shared Key (PSK) from a Shared Mount export password
/// and `export_salt` using Argon2id v19 (`m = 65536 KiB`, `t = 3`, `p = 1`, `out = 48`).
///
/// Scratch memory and output are wrapped in [`Zeroizing`] so password-derived material is
/// immediately wiped from RAM on drop.
pub fn derive_export_psk(
    password: &str,
    export_salt: &[u8],
) -> Result<Zeroizing<[u8; EXPORT_PSK_LEN]>, TunnelError> {
    derive_export_psk_with_params(
        password,
        export_salt,
        EXPORT_PSK_M_KIB,
        EXPORT_PSK_T,
        EXPORT_PSK_P,
    )
}

#[cfg(any(test, feature = "fast-test-kdf"))]
pub fn derive_export_psk_fast_for_test(
    password: &str,
    export_salt: &[u8],
) -> Result<Zeroizing<[u8; EXPORT_PSK_LEN]>, TunnelError> {
    derive_export_psk_with_params(password, export_salt, 1024, 1, 1)
}

fn derive_export_psk_with_params(
    password: &str,
    export_salt: &[u8],
    m_kib: u32,
    t: u32,
    p: u32,
) -> Result<Zeroizing<[u8; EXPORT_PSK_LEN]>, TunnelError> {
    if password.is_empty() {
        return Err(TunnelError::InvalidArgument(
            "export password must not be empty",
        ));
    }
    if export_salt.len() < EXPORT_PSK_MIN_SALT_LEN || export_salt.len() > EXPORT_PSK_MAX_SALT_LEN {
        return Err(TunnelError::InvalidArgument(
            "export_salt length must be between 16 and 128 bytes",
        ));
    }
    let argon2_params = Argon2Params::new(m_kib, t, p, Some(EXPORT_PSK_LEN))
        .map_err(|e| TunnelError::KdfFailed(format!("invalid Argon2id params: {e}")))?;
    let block_count = argon2_params.block_count();
    let mut raw_blocks: Vec<argon2::Block> = Vec::new();
    raw_blocks
        .try_reserve_exact(block_count)
        .map_err(|_| {
            TunnelError::KdfFailed(format!(
                "failed to allocate {block_count} KiB Argon2id scratch memory"
            ))
        })?;
    raw_blocks.resize(block_count, argon2::Block::new());
    let mut blocks = Zeroizing::new(raw_blocks);

    let mut out = Zeroizing::new([0u8; EXPORT_PSK_LEN]);
    let ctx = Argon2::new(Algorithm::Argon2id, Argon2Version::V0x13, argon2_params);
    ctx.hash_password_into_with_memory(
        password.as_bytes(),
        export_salt,
        out.as_mut(),
        &mut blocks,
    )
    .map_err(|e| TunnelError::KdfFailed(format!("Argon2id hashing failed: {e}")))?;
    Ok(out)
}

// ---------------------------------------------------------------------------
// Long-Term ML-DSA-87 Identity Keypair
// ---------------------------------------------------------------------------

/// Long-term or ephemeral FIPS 204 ML-DSA-87 tunnel identity keypair.
///
/// Stores the 32-byte ML-DSA-87 seed with [`ZeroizeOnDrop`] and caches the derived
/// 2592-byte public key and 48-byte `SHA-384(pk)` key identifier.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct IdentityKeypair {
    seed: [u8; ML_DSA_87_SEED_LEN],
    #[zeroize(skip)]
    public_key: Vec<u8>,
    #[zeroize(skip)]
    key_id: [u8; KEY_ID_LEN],
}

impl fmt::Debug for IdentityKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdentityKeypair")
            .field("seed", &"<redacted>")
            .field("key_id", &format_key_id_hex(&self.key_id))
            .finish()
    }
}

impl IdentityKeypair {
    /// Generate a fresh random ML-DSA-87 identity keypair using the platform CSPRNG.
    pub fn generate() -> Result<Self, TunnelError> {
        let mut seed = Zeroizing::new([0u8; ML_DSA_87_SEED_LEN]);
        fill_random(seed.as_mut())?;
        Ok(Self::from_seed(*seed))
    }

    /// Deterministically construct an [`IdentityKeypair`] from a 32-byte ML-DSA-87 seed.
    pub fn from_seed(seed: [u8; ML_DSA_87_SEED_LEN]) -> Self {
        let public_key = ml_dsa_87_public_from_seed_array(&seed);
        let key_id = key_id(&public_key);
        Self {
            seed,
            public_key,
            key_id,
        }
    }

    /// Deterministically construct an [`IdentityKeypair`] from a 32-byte seed slice.
    pub fn from_seed_slice(seed: &[u8]) -> Result<Self, TunnelError> {
        let arr: [u8; ML_DSA_87_SEED_LEN] = seed
            .try_into()
            .map_err(|_| TunnelError::InvalidArgument("ML-DSA-87 seed must be 32 bytes"))?;
        Ok(Self::from_seed(arr))
    }

    /// Borrow the 32-byte secret ML-DSA-87 seed.
    pub fn seed(&self) -> &[u8; ML_DSA_87_SEED_LEN] {
        &self.seed
    }

    /// Borrow the 2592-byte encoded ML-DSA-87 verifying (public) key.
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    /// Return the 48-byte identity key identifier (`SHA-384(public_key)`).
    pub fn key_id(&self) -> [u8; KEY_ID_LEN] {
        self.key_id
    }

    /// Return the 96-hex-character SHA-384 key identifier.
    pub fn key_id_hex(&self) -> String {
        format_key_id_hex(&self.key_id)
    }

    /// Deterministically sign `msg` with explicit FIPS 204 context `ctx`.
    ///
    /// Strictly uses `sk.expanded_key().sign_deterministic(msg, ctx)` (never `signature::Signer`).
    pub fn sign(&self, msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>, TunnelError> {
        ml_dsa_87_sign(&self.seed, msg, ctx)
    }
}

// ---------------------------------------------------------------------------
// Standalone ML-KEM-1024 & ML-DSA-87 Primitives (Tunnel + Audio SFrame E2EE)
// ---------------------------------------------------------------------------

pub(crate) fn ml_dsa_87_public_from_seed_array(seed: &[u8; ML_DSA_87_SEED_LEN]) -> Vec<u8> {
    let mut dsa_seed = ml_dsa::Seed::from(*seed);
    let sk = ml_dsa::SigningKey::<ml_dsa::MlDsa87>::from_seed(&dsa_seed);
    dsa_seed.zeroize();
    sk.verifying_key().encode().to_vec()
}

/// Generate a fresh ML-DSA-87 keypair returning `(seed[32], public_key[2592])`.
pub fn ml_dsa_87_generate_keypair() -> Result<(Zeroizing<[u8; ML_DSA_87_SEED_LEN]>, Vec<u8>), TunnelError>
{
    let mut seed = Zeroizing::new([0u8; ML_DSA_87_SEED_LEN]);
    fill_random(seed.as_mut())?;
    let pk = ml_dsa_87_public_from_seed_array(&seed);
    Ok((seed, pk))
}

/// Deterministically derive the 2592-byte ML-DSA-87 public key from a 32-byte seed.
pub fn ml_dsa_87_public_from_seed(seed: &[u8]) -> Result<Vec<u8>, TunnelError> {
    let arr: [u8; ML_DSA_87_SEED_LEN] = seed
        .try_into()
        .map_err(|_| TunnelError::InvalidArgument("ML-DSA-87 seed must be 32 bytes"))?;
    Ok(ml_dsa_87_public_from_seed_array(&arr))
}

/// Sign `msg` deterministically under ML-DSA-87 with explicit FIPS 204 context `ctx`.
///
/// Strictly calls `sk.expanded_key().sign_deterministic(msg, ctx)` (never `signature::Signer`).
pub fn ml_dsa_87_sign(seed: &[u8], msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>, TunnelError> {
    if ctx.len() > MAX_ML_DSA_CONTEXT_LEN {
        return Err(TunnelError::InvalidArgument(
            "ML-DSA-87 context exceeds 255 bytes",
        ));
    }
    let arr: [u8; ML_DSA_87_SEED_LEN] = seed
        .try_into()
        .map_err(|_| TunnelError::InvalidArgument("ML-DSA-87 seed must be 32 bytes"))?;
    let mut dsa_seed = ml_dsa::Seed::from(arr);
    let sk = ml_dsa::SigningKey::<ml_dsa::MlDsa87>::from_seed(&dsa_seed);
    dsa_seed.zeroize();
    let sig = sk
        .expanded_key()
        .sign_deterministic(msg, ctx)
        .map_err(|_| TunnelError::InvalidArgument("ML-DSA-87 deterministic signing failed"))?;
    Ok(sig.encode().to_vec())
}

/// Verify an ML-DSA-87 signature with explicit FIPS 204 context `ctx`.
///
/// Strictly calls `vk.verify_with_context(msg, ctx, &sig)` (never `signature::Verifier`).
pub fn ml_dsa_87_verify(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    if ctx.len() > MAX_ML_DSA_CONTEXT_LEN
        || pk.len() != ML_DSA_87_PUBLIC_KEY_LEN
        || sig.len() != ML_DSA_87_SIGNATURE_LEN
    {
        return false;
    }
    let Ok(encoded_vk) = ml_dsa::EncodedVerifyingKey::<ml_dsa::MlDsa87>::try_from(pk) else {
        return false;
    };
    let vk = ml_dsa::VerifyingKey::<ml_dsa::MlDsa87>::decode(&encoded_vk);
    let Ok(signature) = ml_dsa::Signature::<ml_dsa::MlDsa87>::try_from(sig) else {
        return false;
    };
    vk.verify_with_context(msg, ctx, &signature)
}

pub(crate) fn kem_generate_dk() -> Result<(ml_kem::DecapsulationKey1024, [u8; ML_KEM_1024_PUBLIC_KEY_LEN]), TunnelError>
{
    let mut seed_bytes = Zeroizing::new([0u8; ML_KEM_1024_SEED_LEN]);
    fill_random(seed_bytes.as_mut())?;
    let mut kem_seed = ml_kem::Seed::from(*seed_bytes);
    let dk = ml_kem::DecapsulationKey1024::from_seed(kem_seed);
    kem_seed.as_mut_slice().zeroize();
    let ek_arr = dk.encapsulation_key().to_bytes();
    let mut ek = [0u8; ML_KEM_1024_PUBLIC_KEY_LEN];
    ek.copy_from_slice(ek_arr.as_slice());
    Ok((dk, ek))
}

pub(crate) fn kem_encaps_raw(
    ek_bytes: &[u8],
) -> Result<([u8; ML_KEM_1024_CIPHERTEXT_LEN], Zeroizing<[u8; ML_KEM_1024_SHARED_KEY_LEN]>), TunnelError>
{
    if ek_bytes.len() != ML_KEM_1024_PUBLIC_KEY_LEN {
        return Err(TunnelError::InvalidKemKey);
    }
    let encoded_ek = ml_kem::Key::<ml_kem::EncapsulationKey1024>::try_from(ek_bytes)
        .map_err(|_| TunnelError::InvalidKemKey)?;
    let ek = ml_kem::EncapsulationKey1024::new(&encoded_ek)
        .map_err(|_| TunnelError::InvalidKemKey)?;
    let mut m_bytes = Zeroizing::new([0u8; 32]);
    fill_random(m_bytes.as_mut())?;
    let mut m = ml_kem::B32::from(*m_bytes);
    let (ct, mut ss) = ek.encapsulate_deterministic(&m);
    m.as_mut_slice().zeroize();

    let mut ct_out = [0u8; ML_KEM_1024_CIPHERTEXT_LEN];
    ct_out.copy_from_slice(ct.as_slice());
    let mut ss_out = Zeroizing::new([0u8; ML_KEM_1024_SHARED_KEY_LEN]);
    ss_out.copy_from_slice(ss.as_slice());
    ss.as_mut_slice().zeroize();
    Ok((ct_out, ss_out))
}

pub(crate) fn kem_decaps_raw(
    dk: &ml_kem::DecapsulationKey1024,
    ct_bytes: &[u8],
) -> Result<Zeroizing<[u8; ML_KEM_1024_SHARED_KEY_LEN]>, TunnelError> {
    if ct_bytes.len() != ML_KEM_1024_CIPHERTEXT_LEN {
        return Err(TunnelError::InvalidKemKey);
    }
    let ct = ml_kem::ml_kem_1024::Ciphertext::try_from(ct_bytes)
        .map_err(|_| TunnelError::InvalidKemKey)?;
    let mut ss = dk.decapsulate(&ct);
    let mut ss_out = Zeroizing::new([0u8; ML_KEM_1024_SHARED_KEY_LEN]);
    ss_out.copy_from_slice(ss.as_slice());
    ss.as_mut_slice().zeroize();
    Ok(ss_out)
}

/// Generate a fresh ML-KEM-1024 keypair returning `(dk_seed[64], ek[1568])`.
pub fn ml_kem_1024_generate_keypair()
-> Result<(Zeroizing<[u8; ML_KEM_1024_SEED_LEN]>, Vec<u8>), TunnelError> {
    let mut seed_bytes = Zeroizing::new([0u8; ML_KEM_1024_SEED_LEN]);
    fill_random(seed_bytes.as_mut())?;
    let mut kem_seed = ml_kem::Seed::from(*seed_bytes);
    let dk = ml_kem::DecapsulationKey1024::from_seed(kem_seed);
    kem_seed.as_mut_slice().zeroize();
    let ek = dk.encapsulation_key().to_bytes().to_vec();
    Ok((seed_bytes, ek))
}

/// Deterministically derive the 1568-byte ML-KEM-1024 encapsulation key from a 64-byte `(d, z)` seed.
pub fn ml_kem_1024_public_from_seed(dk_seed: &[u8]) -> Result<Vec<u8>, TunnelError> {
    let arr: [u8; ML_KEM_1024_SEED_LEN] = dk_seed
        .try_into()
        .map_err(|_| TunnelError::InvalidArgument("ML-KEM-1024 seed must be 64 bytes"))?;
    let mut kem_seed = ml_kem::Seed::from(arr);
    let dk = ml_kem::DecapsulationKey1024::from_seed(kem_seed);
    kem_seed.as_mut_slice().zeroize();
    Ok(dk.encapsulation_key().to_bytes().to_vec())
}

/// Encapsulate a fresh 32-byte ML-KEM-1024 shared secret to `ek` (`1568` bytes),
/// returning `(ct[1568], ss[32])`.
pub fn ml_kem_1024_encaps(
    ek: &[u8],
) -> Result<(Vec<u8>, Zeroizing<[u8; ML_KEM_1024_SHARED_KEY_LEN]>), TunnelError> {
    let (ct, ss) = kem_encaps_raw(ek)?;
    Ok((ct.to_vec(), ss))
}

/// Decapsulate an ML-KEM-1024 ciphertext (`1568` bytes) using a 64-byte `(d, z)` seed,
/// returning the 32-byte shared secret wrapped in [`Zeroizing`].
pub fn ml_kem_1024_decaps(
    dk_seed: &[u8],
    ct: &[u8],
) -> Result<Zeroizing<[u8; ML_KEM_1024_SHARED_KEY_LEN]>, TunnelError> {
    let arr: [u8; ML_KEM_1024_SEED_LEN] = dk_seed
        .try_into()
        .map_err(|_| TunnelError::InvalidArgument("ML-KEM-1024 seed must be 64 bytes"))?;
    let mut kem_seed = ml_kem::Seed::from(arr);
    let dk = ml_kem::DecapsulationKey1024::from_seed(kem_seed);
    kem_seed.as_mut_slice().zeroize();
    kem_decaps_raw(&dk, ct)
}
