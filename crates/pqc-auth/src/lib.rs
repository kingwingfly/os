#![forbid(unsafe_code)]

//! Pure-PQC (CNSA 2.0) authentication, zero-knowledge key custody, replay-resistant
//! ML-DSA-87 challenges, RFC 9964 Service Account JWS, and at-rest AEAD helpers.
//!
//! Shared verbatim between Rust crates (`worker`, `utilities`, `xtask`) and the
//! lazy-loaded browser WASM bundle (`pqc-auth.wasm` / `dist/pqc-auth.js`).
//!
//! Security invariants:
//! - `#![forbid(unsafe_code)]` across the entire crate.
//! - Zero RNG calls at module initialization / global scope (`workerd` safe).
//! - Explicit FIPS 204 context strings via `sk.expanded_key().sign_deterministic(msg, ctx)`
//!   and `vk.verify_with_context(msg, ctx, &sig)` — never `signature::Signer`/`Verifier`.
//! - Hardcoded Argon2id anti-downgrade floor (`m_kib >= 49_152` = 48 MiB) enforced
//!   before memory allocation.
//! - Unwrapped user secret bundles are verified against server-returned ML-KEM-1024
//!   and ML-DSA-87 public keys in constant time before release.

use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use argon2::{Algorithm, Argon2, Params as Argon2Params, Version as Argon2Version};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ml_dsa::Keypair;
use ml_kem::KeyExport;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha384};
use std::fmt;
use subtle::ConstantTimeEq;
#[cfg(feature = "wasm")]
use wasm_bindgen::prelude::*;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub mod creds;
pub use creds::{
    CRED_AEAD_ALG_AES_256_GCM, CRED_FIXED_HEADER_LEN, CRED_FLAG_HAS_CRED_NAME,
    CRED_FLAG_HAS_NOT_AFTER, CRED_FLAG_HAS_UNIT_BINDING, CRED_FORMAT_VERSION,
    CRED_KDF_ALG_HKDF_SHA384, CRED_KEM_ALG_ML_KEM_1024, CRED_KEY_FILE_VERSION, CRED_KEY_ID_ALG,
    CRED_MAGIC, CRED_MAX_BLOB_LEN, CRED_MIN_BLOB_LEN, CRED_V1_AAD_DOMAIN, CRED_V1_HKDF_SALT,
    CredError, CredKeyScope, CredMetadata, CredSealOptions, CredUnsealPolicy, HostCredKeypair,
    HostCredPublicKey, LUKS2_PQC_TOKEN_TYPE, LUKS2_PQC_UNIT_NAME, Luks2PqcTokenInfo,
    MAX_CRED_NAME_LEN, MAX_CRED_PLAINTEXT_BYTES, MAX_CRED_UNIT_LEN, cred_key_id, cred_key_id_hex,
    inspect_cred_v1, inspect_luks2_pqc_token, seal_cred_v1, seal_luks2_pqc_token, unseal_cred_v1,
    unseal_cred_v1_with_policy, unseal_luks2_pqc_token,
};

pub mod dek_wrap;
pub use dek_wrap::{
    CTX_VOL_DEK_WRAP_V2, DEK_WRAP_V2_VERSION, DOMAIN_VOL_DEK_COMMIT_V2, DekWrapV2,
    HKDF_SALT_VOL_DEK_V2, VOLUME_DEK_LEN, VOLUME_LINEAGE_ID_LEN, WRAPPED_VOLUME_DEK_LEN,
    compute_volume_dek_commit_v2, unwrap_volume_dek_v2, verify_volume_dek_wrap_v2_signature,
    volume_key_id, volume_key_id_hex, wrap_volume_dek_v2,
};
#[cfg(feature = "wasm")]
pub use dek_wrap::{
    wasm_unwrap_volume_dek_v2, wasm_verify_volume_dek_wrap_v2_signature, wasm_wrap_volume_dek_v2,
};

pub mod publisher_key;
pub use publisher_key::{
    GeneratedPublisherKeyOffline, GeneratedPublisherKeyWrapped, MAX_PUBLISHER_ID_LEN,
    MAX_PUBLISHER_WRAP_RECIPIENTS, PUBLISHER_BUNDLE_PLAINTEXT_LEN,
    PUBLISHER_DUAL_SIG_DEFAULT_DOMAIN, PUBLISHER_KEY_COMMIT_INFO, PUBLISHER_KEY_DSA_KID_ALG,
    PUBLISHER_KEY_SLH_KID_ALG, PUBLISHER_KEY_WRAP_ALG, PUBLISHER_KEY_WRAP_INFO,
    PUBLISHER_KEY_WRAP_SIG_ALG, PUBLISHER_KEY_WRAP_SIG_DOMAIN, PUBLISHER_KEY_WRAP_V1_VERSION,
    PublisherKeyBundle, PublisherKeyWrapV1, PublisherPublicKeys, PublisherWrapRecipient,
    SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN, SLH_DSA_SHA2_256S_SEED_LEN, SLH_DSA_SHA2_256S_SIGNATURE_LEN,
    WRAPPED_PUBLISHER_BUNDLE_LEN, compute_publisher_bundle_commit_v1,
    generate_publisher_key_offline, generate_publisher_key_wrapped, publisher_dsa_kid_hex,
    publisher_key_wrap_v1_aad, publisher_key_wrap_v1_signing_input, publisher_slh_kid_hex,
    sign_dual_with_publisher_bundle, sign_dual_with_publisher_bundle_ctx, unwrap_publisher_key_v1,
    verify_dual_with_publisher_keys, verify_dual_with_publisher_keys_ctx,
    verify_publisher_key_wrap_v1, wrap_publisher_key_batch, wrap_publisher_key_v1,
};
#[cfg(feature = "wasm")]
pub use publisher_key::{
    wasm_generate_publisher_key_offline, wasm_generate_publisher_key_wrapped,
    wasm_rewrap_publisher_key, wasm_sign_publisher_dual, wasm_sign_wrapped_publisher_dual,
    wasm_verify_publisher_key_wrap,
};

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// Canonical Argon2id algorithm identifier in [`KdfParams::alg`].
pub const KDF_ALG_ARGON2ID: &str = "argon2id";
/// Production default Argon2id memory cost (`64 MiB` = `65_536 KiB`).
pub const DEFAULT_M_KIB: u32 = 65_536;
/// Production default Argon2id time cost (iterations).
pub const DEFAULT_T: u32 = 3;
/// Production default Argon2id parallelism (lanes).
pub const DEFAULT_P: u32 = 1;

/// Hardcoded minimum Argon2id memory floor (`48 MiB` = `49_152 KiB`, anti-downgrade).
pub const MIN_M_KIB: u32 = 49_152;
/// Hardcoded maximum Argon2id memory ceiling (`256 MiB` = `262_144 KiB`, wasm32 OOM guard).
pub const MAX_M_KIB: u32 = 262_144;
/// Minimum Argon2id time cost (iterations).
pub const MIN_T: u32 = 1;
/// Maximum Argon2id time cost (iterations).
pub const MAX_T: u32 = 10;
/// Minimum Argon2id parallelism (lanes).
pub const MIN_P: u32 = 1;
/// Maximum Argon2id parallelism (lanes).
pub const MAX_P: u32 = 4;

/// Required KDF salt length in bytes.
pub const KDF_SALT_LEN: usize = 32;
/// Argon2id master output length in bytes (384 bits).
pub const ARGON2_OUT_LEN: usize = 48;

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

/// Serialized plaintext length of [`UserSecretBundle`] (`ml_kem_1024_seed || ml_dsa_87_seed`).
pub const USER_BUNDLE_PLAINTEXT_LEN: usize = ML_KEM_1024_SEED_LEN + ML_DSA_87_SEED_LEN;
/// AES-256-GCM nonce length in bytes (96 bits).
pub const AES_GCM_NONCE_LEN: usize = 12;
/// AES-256-GCM authentication tag length in bytes (128 bits).
pub const AES_GCM_TAG_LEN: usize = 16;
/// Expected ciphertext length (plaintext + tag) for a wrapped [`UserSecretBundle`].
pub const WRAPPED_BUNDLE_CT_LEN: usize = USER_BUNDLE_PLAINTEXT_LEN + AES_GCM_TAG_LEN;
/// Recovery key entropy length in bytes (256 bits).
pub const RECOVERY_KEY_LEN: usize = 32;
/// SHA-384 digest length in bytes.
pub const SHA384_LEN: usize = 48;

/// Format version of [`WrappedKeySlot`].
pub const WRAPPED_SLOT_VERSION: u32 = 3;
/// Canonical AEAD algorithm name in [`WrappedKeySlot::alg`].
pub const WRAPPED_SLOT_ALG: &str = "AES-256-GCM";
/// Slot identifier for password-wrapped user key bundles.
pub const SLOT_PASSWORD: &str = "password";
/// Slot identifier for recovery-key-wrapped user key bundles.
pub const SLOT_RECOVERY: &str = "recovery";

/// HKDF-SHA-384 info domain for password-derived ML-DSA-87 authentication signing seed.
pub const HKDF_INFO_AUTH_SIGN: &[u8] = b"os.cloud.auth-sign.v3";
/// HKDF-SHA-384 info domain for password-derived AES-256-GCM bundle wrapping key.
pub const HKDF_INFO_KEYWRAP: &[u8] = b"os.cloud.keywrap.v3";
/// HKDF-SHA-384 info domain for recovery-key-derived ML-DSA-87 signing seed.
pub const HKDF_INFO_RECOVERY_SIGN: &[u8] = b"os.cloud.recovery-sign.v3";
/// HKDF-SHA-384 info domain for recovery-key-derived AES-256-GCM bundle wrapping key.
pub const HKDF_INFO_RECOVERY_WRAP: &[u8] = b"os.cloud.recovery-wrap.v3";

/// AAD domain separator for AES-256-GCM wrapped user key slots.
pub const AAD_DOMAIN_USER_KEYS: &[u8] = b"os.user-keys.v3";
/// ML-DSA-87 context and transcript domain for login challenges.
pub const CTX_LOGIN: &[u8] = b"os.cloud.login.v3";
/// ML-DSA-87 context and transcript domain for sensitive action re-authentication challenges.
pub const CTX_REAUTH: &[u8] = b"os.cloud.reauth.v3";
/// ML-DSA-87 context and transcript domain for account recovery challenges.
pub const CTX_RECOVERY: &[u8] = b"os.cloud.recovery.v3";
/// Canonical re-auth action for 2-step signed recovery unlock (`POST /api/cloud-auth/recover/unlock`).
pub const ACTION_RECOVER_UNLOCK: &str = "recover_unlock";
/// Canonical re-auth action for recovery-key proof-of-possession during identity rotation
/// (`POST /api/cloud-auth/rotate-identity`, Codex H2).
pub const ACTION_ROTATE_IDENTITY_RECOVERY: &str = "rotate_identity_recovery";

/// HKDF-SHA-384 salt for server at-rest AEAD key derivation.
pub const AT_REST_HKDF_SALT: &[u8] = b"os.secret.v3";
/// HKDF-SHA-384 info and AAD domain for server at-rest AEAD protection.
pub const AT_REST_DOMAIN: &[u8] = b"os.wrapped-at-rest.v3";
/// Wire prefix for version 3 server at-rest AEAD envelopes.
pub const AT_REST_VERSION_TAG: &str = "v3";

/// RFC 9964 JWK key type for Asymmetric Key Pair (`AKP`).
pub const SA_JWK_KTY: &str = "AKP";
/// RFC 9964 JWK / JWS algorithm identifier for FIPS 204 ML-DSA-87.
pub const SA_JWK_ALG: &str = "ML-DSA-87";

/// Maximum accepted decoded length for challenge nonces (bytes, M13 DoS guard).
pub const MAX_CHALLENGE_NONCE_LEN: usize = 256;
/// Maximum accepted decoded length for RFC 9964 JWS protected headers (bytes, M13 DoS guard).
pub const MAX_JWS_PROTECTED_LEN: usize = 8 * 1024;
/// Maximum accepted decoded length for RFC 9964 JWS payloads (bytes, M13 DoS guard).
pub const MAX_JWS_PAYLOAD_LEN: usize = 64 * 1024;
/// Maximum accepted plaintext length for server at-rest AEAD envelopes (64 KiB, M13 DoS guard).
pub const AT_REST_MAX_PLAINTEXT_LEN: usize = 64 * 1024;
/// Maximum accepted decoded ciphertext+tag length for server at-rest AEAD envelopes.
pub const AT_REST_MAX_CIPHERTEXT_LEN: usize = AT_REST_MAX_PLAINTEXT_LEN + AES_GCM_TAG_LEN;
/// Maximum accepted raw input string length for [`parse_recovery_key`] (M13 DoS guard).
pub const MAX_RECOVERY_KEY_INPUT_LEN: usize = 256;

// ---------------------------------------------------------------------------
// Internal Encoding / Crypto Helpers
// ---------------------------------------------------------------------------

fn fill_random(dest: &mut [u8]) -> Result<(), String> {
    getrandom::fill(dest).map_err(|e| format!("CSPRNG unavailable: {e}"))
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn encode_b64url(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Exact encoded length in ASCII characters of `raw_len` bytes under unpadded base64url.
pub(crate) const fn b64url_nopad_encoded_len(raw_len: usize) -> usize {
    let full = raw_len / 3;
    let tail = match raw_len % 3 {
        0 => 0,
        1 => 2,
        _ => 3,
    };
    full * 4 + tail
}

#[cfg(test)]
fn decode_b64url_vec(s: &str, label: &str) -> Result<Vec<u8>, String> {
    URL_SAFE_NO_PAD
        .decode(s)
        .map_err(|_| format!("invalid canonical unpadded base64url for {label}"))
}

/// Decode canonical unpadded base64url with an upfront encoded-length bound checked strictly
/// BEFORE allocating or decoding (M13 DoS guard).
pub(crate) fn decode_b64url_bounded(
    s: &str,
    max_decoded_len: usize,
    label: &str,
) -> Result<Vec<u8>, String> {
    let max_b64_len = b64url_nopad_encoded_len(max_decoded_len);
    if s.len() > max_b64_len {
        return Err(format!(
            "{label} base64url length {} exceeds maximum {max_b64_len} chars ({max_decoded_len} bytes)",
            s.len()
        ));
    }
    let raw = URL_SAFE_NO_PAD
        .decode(s)
        .map_err(|_| format!("invalid canonical unpadded base64url for {label}"))?;
    if raw.len() > max_decoded_len {
        return Err(format!(
            "{label} decoded length {} exceeds maximum {max_decoded_len} bytes",
            raw.len()
        ));
    }
    Ok(raw)
}

/// Decode canonical unpadded base64url of exact decoded byte length `N`, rejecting mismatched
/// input lengths strictly BEFORE allocating or decoding (M13 DoS guard).
pub(crate) fn decode_b64url_exact<const N: usize>(s: &str, label: &str) -> Result<[u8; N], String> {
    let expected_b64_len = b64url_nopad_encoded_len(N);
    if s.len() != expected_b64_len {
        return Err(format!(
            "invalid {label} length: expected {N} bytes ({expected_b64_len} base64url chars), got {} chars",
            s.len()
        ));
    }
    let raw = Zeroizing::new(
        URL_SAFE_NO_PAD
            .decode(s)
            .map_err(|_| format!("invalid canonical unpadded base64url for {label}"))?,
    );
    if raw.len() != N {
        return Err(format!(
            "invalid {label} length: expected {N} bytes, got {}",
            raw.len()
        ));
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&raw);
    Ok(out)
}

/// Secret-safe variant of [`decode_b64url_exact`] that places decoded bytes directly into
/// [`Zeroizing`] without exposing an unzeroized stack array (M13 + M14).
pub(crate) fn decode_b64url_exact_secret<const N: usize>(
    s: &str,
    label: &str,
) -> Result<Zeroizing<[u8; N]>, String> {
    let expected_b64_len = b64url_nopad_encoded_len(N);
    if s.len() != expected_b64_len {
        return Err(format!(
            "invalid {label} length: expected {N} bytes ({expected_b64_len} base64url chars), got {} chars",
            s.len()
        ));
    }
    let raw = Zeroizing::new(
        URL_SAFE_NO_PAD
            .decode(s)
            .map_err(|_| format!("invalid canonical unpadded base64url for {label}"))?,
    );
    if raw.len() != N {
        return Err(format!(
            "invalid {label} length: expected {N} bytes, got {}",
            raw.len()
        ));
    }
    let mut out = Zeroizing::new([0u8; N]);
    out.copy_from_slice(&raw);
    Ok(out)
}

/// Compute raw 48-byte SHA-384 digest.
pub fn sha384(data: &[u8]) -> [u8; SHA384_LEN] {
    let digest = Sha384::digest(data);
    let mut out = [0u8; SHA384_LEN];
    out.copy_from_slice(&digest);
    out
}

/// Compute lowercase 96-hex key identifier:
/// `SHA-384(pqc_common::encode_fields(&[alg.as_bytes(), pubkey]))`.
pub fn key_id_hex(alg: &str, pubkey: &[u8]) -> String {
    let framed = pqc_common::encode_fields(&[alg.as_bytes(), pubkey]);
    encode_hex_lower(&sha384(&framed))
}

/// Compute RFC 9964 Service Account `kid`: lowercase 96-hex
/// `SHA-384(pqc_common::encode_fields(&[b"ML-DSA-87", dsa_pubkey]))`.
pub fn sa_key_id_hex(dsa_pubkey: &[u8]) -> String {
    key_id_hex(SA_JWK_ALG, dsa_pubkey)
}

/// Deterministically expand a 32-byte ML-DSA-87 seed into its 2592-byte public key.
pub fn ml_dsa_87_public_from_seed(seed: &[u8; ML_DSA_87_SEED_LEN]) -> Vec<u8> {
    let mut dsa_seed = ml_dsa::Seed::from(*seed);
    let sk = ml_dsa::SigningKey::<ml_dsa::MlDsa87>::from_seed(&dsa_seed);
    dsa_seed.zeroize();
    sk.verifying_key().encode().to_vec()
}

/// Deterministically expand a 64-byte FIPS 203 `(d, z)` ML-KEM-1024 seed into its
/// 1568-byte encapsulation (public) key.
pub fn ml_kem_1024_public_from_seed(seed: &[u8; ML_KEM_1024_SEED_LEN]) -> Vec<u8> {
    let mut kem_seed = ml_kem::Seed::from(*seed);
    let dk = ml_kem::DecapsulationKey1024::from_seed(kem_seed);
    kem_seed.zeroize();
    dk.encapsulation_key().to_bytes().to_vec()
}

/// Sign `msg` deterministically under ML-DSA-87 with explicit FIPS 204 context `ctx`.
///
/// Always calls `sk.expanded_key().sign_deterministic(msg, ctx)` (never `signature::Signer`).
pub fn sign_ml_dsa_87(
    seed: &[u8; ML_DSA_87_SEED_LEN],
    msg: &[u8],
    ctx: &[u8],
) -> Result<Vec<u8>, String> {
    if ctx.len() > MAX_ML_DSA_CONTEXT_LEN {
        return Err(format!(
            "ML-DSA-87 context length {} exceeds maximum {MAX_ML_DSA_CONTEXT_LEN}",
            ctx.len()
        ));
    }
    let mut dsa_seed = ml_dsa::Seed::from(*seed);
    let sk = ml_dsa::SigningKey::<ml_dsa::MlDsa87>::from_seed(&dsa_seed);
    dsa_seed.zeroize();
    let sig = sk
        .expanded_key()
        .sign_deterministic(msg, ctx)
        .map_err(|_| "ML-DSA-87 deterministic signing failed".to_string())?;
    Ok(sig.encode().to_vec())
}

/// Verify an ML-DSA-87 signature with explicit FIPS 204 context `ctx`.
///
/// Enforces exact 2592-byte public key, exact 4627-byte signature, and `ctx.len() <= 255`.
/// Always calls `vk.verify_with_context(msg, ctx, &sig)` (never `signature::Verifier`).
pub fn verify_ml_dsa_87(pubkey: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    if ctx.len() > MAX_ML_DSA_CONTEXT_LEN
        || pubkey.len() != ML_DSA_87_PUBLIC_KEY_LEN
        || sig.len() != ML_DSA_87_SIGNATURE_LEN
    {
        return false;
    }
    let Ok(encoded_vk) = ml_dsa::EncodedVerifyingKey::<ml_dsa::MlDsa87>::try_from(pubkey) else {
        return false;
    };
    let vk = ml_dsa::VerifyingKey::<ml_dsa::MlDsa87>::decode(&encoded_vk);
    let Ok(signature) = ml_dsa::Signature::<ml_dsa::MlDsa87>::try_from(sig) else {
        return false;
    };
    vk.verify_with_context(msg, ctx, &signature)
}

// ---------------------------------------------------------------------------
// (a) Strict Argon2id KDF Params & Anti-Downgrade Floor
// ---------------------------------------------------------------------------

/// Strict Argon2id key derivation parameters bound to an enrollment/user record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KdfParams {
    /// Must be `"argon2id"`.
    pub alg: String,
    /// Memory cost in KiB (`MIN_M_KIB..=MAX_M_KIB`, production default `65_536`).
    pub m_kib: u32,
    /// Time cost in iterations (`MIN_T..=MAX_T`, production default `3`).
    pub t: u32,
    /// Parallelism / lanes (`MIN_P..=MAX_P`, production default `1`).
    pub p: u32,
    /// 32-byte salt encoded as canonical unpadded base64url.
    pub salt_b64: String,
}

/// Construct production-default Argon2id KDF parameters (`64 MiB`, `t=3`, `p=1`).
pub fn default_kdf_params(salt: [u8; KDF_SALT_LEN]) -> KdfParams {
    KdfParams {
        alg: KDF_ALG_ARGON2ID.to_string(),
        m_kib: DEFAULT_M_KIB,
        t: DEFAULT_T,
        p: DEFAULT_P,
        salt_b64: encode_b64url(&salt),
    }
}

/// Construct fastest floor-compliant Argon2id KDF parameters for tests (`48 MiB`, `t=1`, `p=1`).
///
/// Strictly respects the production anti-downgrade floor (`MIN_M_KIB = 49_152`,
/// `MIN_T = 1`, `MIN_P = 1`) — the validation floor is never relaxed.
#[cfg(any(test, feature = "fast-test-kdf"))]
pub fn default_test_kdf_params(salt: [u8; KDF_SALT_LEN]) -> KdfParams {
    KdfParams {
        alg: KDF_ALG_ARGON2ID.to_string(),
        m_kib: MIN_M_KIB,
        t: MIN_T,
        p: MIN_P,
        salt_b64: encode_b64url(&salt),
    }
}

/// Validate Argon2id KDF parameters against hardcoded anti-downgrade floor and OOM
/// ceilings BEFORE any memory allocation, returning the decoded 32-byte salt.
pub fn validate_kdf_params(params: &KdfParams) -> Result<[u8; KDF_SALT_LEN], String> {
    if params.alg != KDF_ALG_ARGON2ID {
        return Err(format!(
            "unsupported KDF algorithm '{}': expected '{KDF_ALG_ARGON2ID}'",
            params.alg
        ));
    }
    if params.m_kib < MIN_M_KIB || params.m_kib > MAX_M_KIB {
        return Err(format!(
            "Argon2id m_kib {} out of allowed range {MIN_M_KIB}..={MAX_M_KIB}",
            params.m_kib
        ));
    }
    if params.t < MIN_T || params.t > MAX_T {
        return Err(format!(
            "Argon2id time cost {} out of allowed range {MIN_T}..={MAX_T}",
            params.t
        ));
    }
    if params.p < MIN_P || params.p > MAX_P {
        return Err(format!(
            "Argon2id parallelism {} out of allowed range {MIN_P}..={MAX_P}",
            params.p
        ));
    }
    if params.m_kib < params.p.saturating_mul(8) {
        return Err(format!(
            "Argon2id m_kib {} must be at least 8 * p ({})",
            params.m_kib,
            params.p.saturating_mul(8)
        ));
    }
    decode_b64url_exact::<KDF_SALT_LEN>(&params.salt_b64, "kdf salt")
}

// ---------------------------------------------------------------------------
// (b) Split-Key Derivation (Password & Recovery Key)
// ---------------------------------------------------------------------------

/// Split password-derived keys: separate authentication signing keypair and
/// AES-256-GCM bundle wrapping key, bound to immutable `user_id` + 32-byte `salt`.
#[derive(ZeroizeOnDrop)]
pub struct DerivedPasswordKeys {
    /// 32-byte ML-DSA-87 seed for authentication challenges (never sent to server).
    pub auth_sign_seed: Zeroizing<[u8; ML_DSA_87_SEED_LEN]>,
    /// 2592-byte ML-DSA-87 public key registered on the server.
    #[zeroize(skip)]
    pub auth_pk: Vec<u8>,
    /// 32-byte AES-256-GCM key used to wrap/unwrap the password key slot.
    pub key_wrap_key: Zeroizing<[u8; 32]>,
}

impl DerivedPasswordKeys {
    /// Canonical unpadded base64url encoding of `auth_pk` (2592 bytes).
    pub fn auth_pk_b64(&self) -> String {
        encode_b64url(&self.auth_pk)
    }
}

impl fmt::Debug for DerivedPasswordKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DerivedPasswordKeys")
            .field("auth_sign_seed", &"<redacted>")
            .field("auth_pk_len", &self.auth_pk.len())
            .field("key_wrap_key", &"<redacted>")
            .finish()
    }
}

/// Derive split authentication signing key and key-wrapping key from `password`,
/// immutable `user_id`, and validated Argon2id `params`.
///
/// Enforces [`validate_kdf_params`] before allocating Argon2id memory, runs Argon2id v19
/// into a zeroizing 48-byte master secret, extracts an HKDF-SHA-384 PRK with `salt`,
/// and expands domain-separated subkeys bound to `user_id`.
pub fn derive_password_keys(
    password: &str,
    user_id: &str,
    params: &KdfParams,
) -> Result<DerivedPasswordKeys, String> {
    if user_id.is_empty() {
        return Err("user_id must not be empty".to_string());
    }
    let salt = validate_kdf_params(params)?;

    let argon2_params = Argon2Params::new(params.m_kib, params.t, params.p, Some(ARGON2_OUT_LEN))
        .map_err(|e| format!("invalid Argon2id parameters: {e}"))?;
    let block_count = argon2_params.block_count();
    let mut raw_blocks: Vec<argon2::Block> = Vec::new();
    raw_blocks
        .try_reserve_exact(block_count)
        .map_err(|_| format!("failed to allocate {block_count} KiB Argon2id scratch memory"))?;
    raw_blocks.resize(block_count, argon2::Block::new());
    let mut blocks = Zeroizing::new(raw_blocks);

    let mut master = Zeroizing::new([0u8; ARGON2_OUT_LEN]);
    let ctx = Argon2::new(Algorithm::Argon2id, Argon2Version::V0x13, argon2_params);
    ctx.hash_password_into_with_memory(password.as_bytes(), &salt, master.as_mut(), &mut blocks)
        .map_err(|e| format!("Argon2id key derivation failed: {e}"))?;
    drop(blocks);

    let prk = Zeroizing::new(pqc_common::hkdf_sha384_extract(&salt, master.as_slice()));
    drop(master);

    let auth_sign_seed = Zeroizing::new(pqc_common::hkdf_sha384_expand_prk::<ML_DSA_87_SEED_LEN>(
        &prk,
        &[HKDF_INFO_AUTH_SIGN, user_id.as_bytes()],
    ));
    let key_wrap_key = Zeroizing::new(pqc_common::hkdf_sha384_expand_prk::<32>(
        &prk,
        &[HKDF_INFO_KEYWRAP, user_id.as_bytes()],
    ));
    let auth_pk = ml_dsa_87_public_from_seed(&auth_sign_seed);

    Ok(DerivedPasswordKeys {
        auth_sign_seed,
        auth_pk,
        key_wrap_key,
    })
}

/// Split recovery-key-derived keys: separate recovery signing keypair and
/// AES-256-GCM recovery slot wrapping key, bound to immutable `user_id` + 32-byte `salt`.
#[derive(ZeroizeOnDrop)]
pub struct DerivedRecoveryKeys {
    /// 32-byte ML-DSA-87 seed for recovery challenges.
    pub recovery_sign_seed: Zeroizing<[u8; ML_DSA_87_SEED_LEN]>,
    /// 2592-byte ML-DSA-87 recovery public key registered on the server.
    #[zeroize(skip)]
    pub recovery_pk: Vec<u8>,
    /// 32-byte AES-256-GCM key used to wrap/unwrap the recovery key slot.
    pub rk_wrap_key: Zeroizing<[u8; 32]>,
}

impl DerivedRecoveryKeys {
    /// Canonical unpadded base64url encoding of `recovery_pk` (2592 bytes).
    pub fn recovery_pk_b64(&self) -> String {
        encode_b64url(&self.recovery_pk)
    }
}

impl fmt::Debug for DerivedRecoveryKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DerivedRecoveryKeys")
            .field("recovery_sign_seed", &"<redacted>")
            .field("recovery_pk_len", &self.recovery_pk.len())
            .field("rk_wrap_key", &"<redacted>")
            .finish()
    }
}

/// Derive split recovery signing key and recovery-slot wrapping key from a 256-bit
/// `recovery_key`, immutable `user_id`, and 32-byte `salt`.
pub fn derive_recovery_keys(
    recovery_key: &[u8; RECOVERY_KEY_LEN],
    user_id: &str,
    salt: &[u8; KDF_SALT_LEN],
) -> DerivedRecoveryKeys {
    let rk_prk = Zeroizing::new(pqc_common::hkdf_sha384_extract(salt, recovery_key));
    let recovery_sign_seed = Zeroizing::new(pqc_common::hkdf_sha384_expand_prk::<
        ML_DSA_87_SEED_LEN,
    >(&rk_prk, &[HKDF_INFO_RECOVERY_SIGN, user_id.as_bytes()]));
    let rk_wrap_key = Zeroizing::new(pqc_common::hkdf_sha384_expand_prk::<32>(
        &rk_prk,
        &[HKDF_INFO_RECOVERY_WRAP, user_id.as_bytes()],
    ));
    let recovery_pk = ml_dsa_87_public_from_seed(&recovery_sign_seed);

    DerivedRecoveryKeys {
        recovery_sign_seed,
        recovery_pk,
        rk_wrap_key,
    }
}

/// Format a 256-bit recovery key as 8 hyphen-separated groups of 8 uppercase hex
/// characters (`XXXXXXXX-XXXXXXXX-...`, 71 ASCII chars).
pub fn format_recovery_key(key: &[u8; RECOVERY_KEY_LEN]) -> String {
    const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(RECOVERY_KEY_LEN * 2 + 7);
    for (i, &b) in key.iter().enumerate() {
        if i > 0 && i % 4 == 0 {
            out.push('-');
        }
        out.push(HEX_UPPER[(b >> 4) as usize] as char);
        out.push(HEX_UPPER[(b & 0x0f) as usize] as char);
    }
    out
}

/// Parse a 256-bit recovery key from either its formatted hex display string
/// (case-insensitive, hyphens and ASCII whitespace ignored) or canonical 43-char
/// unpadded base64url.
pub fn parse_recovery_key(input: &str) -> Result<Zeroizing<[u8; RECOVERY_KEY_LEN]>, String> {
    if input.len() > MAX_RECOVERY_KEY_INPUT_LEN {
        return Err(format!(
            "invalid recovery key: input length {} exceeds maximum {MAX_RECOVERY_KEY_INPUT_LEN} bytes",
            input.len()
        ));
    }
    let trimmed = input.trim();
    if trimmed.len() == b64url_nopad_encoded_len(RECOVERY_KEY_LEN)
        && !trimmed.contains([' ', '\t', '\r', '\n'])
        && let Ok(bytes) = decode_b64url_exact_secret::<RECOVERY_KEY_LEN>(trimmed, "recovery key")
    {
        return Ok(bytes);
    }

    let mut hex_digits = Zeroizing::new([0u8; RECOVERY_KEY_LEN * 2]);
    let mut count = 0usize;
    for &b in trimmed.as_bytes() {
        if b == b'-' || b.is_ascii_whitespace() {
            continue;
        }
        let nibble = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => {
                return Err(
                    "invalid recovery key: expected formatted hex or 43-char base64url".to_string(),
                );
            }
        };
        if count >= RECOVERY_KEY_LEN * 2 {
            return Err(format!(
                "invalid recovery key length: expected {} hex digits or 43-char base64url",
                RECOVERY_KEY_LEN * 2
            ));
        }
        hex_digits[count] = nibble;
        count += 1;
    }

    if count != RECOVERY_KEY_LEN * 2 {
        return Err(format!(
            "invalid recovery key length: expected {} hex digits or 43-char base64url",
            RECOVERY_KEY_LEN * 2
        ));
    }

    let mut key = Zeroizing::new([0u8; RECOVERY_KEY_LEN]);
    for (dst, pair) in key.iter_mut().zip(hex_digits.as_chunks::<2>().0) {
        *dst = (pair[0] << 4) | pair[1];
    }
    Ok(key)
}

// ---------------------------------------------------------------------------
// (c) User Secret Bundle & AES-256-GCM Key Slots
// ---------------------------------------------------------------------------

/// User's long-lived zero-knowledge post-quantum secret seed bundle (96 bytes total).
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct UserSecretBundle {
    /// FIPS 203 ML-KEM-1024 64-byte `(d, z)` seed.
    pub ml_kem_1024_seed: [u8; ML_KEM_1024_SEED_LEN],
    /// FIPS 204 ML-DSA-87 32-byte seed.
    pub ml_dsa_87_seed: [u8; ML_DSA_87_SEED_LEN],
}

impl fmt::Debug for UserSecretBundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UserSecretBundle")
            .field("ml_kem_1024_seed", &"<redacted>")
            .field("ml_dsa_87_seed", &"<redacted>")
            .finish()
    }
}

impl UserSecretBundle {
    /// Generate a fresh random [`UserSecretBundle`] using the platform CSPRNG.
    pub fn generate() -> Result<Self, String> {
        let mut bundle = Self {
            ml_kem_1024_seed: [0u8; ML_KEM_1024_SEED_LEN],
            ml_dsa_87_seed: [0u8; ML_DSA_87_SEED_LEN],
        };
        fill_random(&mut bundle.ml_kem_1024_seed)?;
        fill_random(&mut bundle.ml_dsa_87_seed)?;
        Ok(bundle)
    }

    /// Serialize into canonical 96-byte plaintext (`ml_kem_1024_seed || ml_dsa_87_seed`).
    pub fn to_bytes(&self) -> Zeroizing<[u8; USER_BUNDLE_PLAINTEXT_LEN]> {
        let mut out = Zeroizing::new([0u8; USER_BUNDLE_PLAINTEXT_LEN]);
        out[..ML_KEM_1024_SEED_LEN].copy_from_slice(&self.ml_kem_1024_seed);
        out[ML_KEM_1024_SEED_LEN..].copy_from_slice(&self.ml_dsa_87_seed);
        out
    }

    /// Parse from exact 96-byte plaintext (`ml_kem_1024_seed || ml_dsa_87_seed`).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() != USER_BUNDLE_PLAINTEXT_LEN {
            return Err(format!(
                "invalid user secret bundle length: expected {USER_BUNDLE_PLAINTEXT_LEN}, got {}",
                bytes.len()
            ));
        }
        let mut bundle = Self {
            ml_kem_1024_seed: [0u8; ML_KEM_1024_SEED_LEN],
            ml_dsa_87_seed: [0u8; ML_DSA_87_SEED_LEN],
        };
        bundle
            .ml_kem_1024_seed
            .copy_from_slice(&bytes[..ML_KEM_1024_SEED_LEN]);
        bundle
            .ml_dsa_87_seed
            .copy_from_slice(&bytes[ML_KEM_1024_SEED_LEN..]);
        Ok(bundle)
    }

    /// Derive the 1568-byte ML-KEM-1024 encapsulation (public) key.
    pub fn ml_kem_1024_public_key(&self) -> Vec<u8> {
        ml_kem_1024_public_from_seed(&self.ml_kem_1024_seed)
    }

    /// Derive the 2592-byte ML-DSA-87 verifying (public) key.
    pub fn ml_dsa_87_public_key(&self) -> Vec<u8> {
        ml_dsa_87_public_from_seed(&self.ml_dsa_87_seed)
    }

    /// Expand the ML-KEM-1024 decapsulation key from the stored 64-byte `(d, z)` seed.
    pub fn ml_kem_1024_decapsulation_key(&self) -> ml_kem::DecapsulationKey1024 {
        let mut kem_seed = ml_kem::Seed::from(self.ml_kem_1024_seed);
        let dk = ml_kem::DecapsulationKey1024::from_seed(kem_seed);
        kem_seed.zeroize();
        dk
    }

    /// Expand the ML-DSA-87 signing key from the stored 32-byte seed.
    pub fn ml_dsa_87_signing_key(&self) -> ml_dsa::SigningKey<ml_dsa::MlDsa87> {
        let mut dsa_seed = ml_dsa::Seed::from(self.ml_dsa_87_seed);
        let sk = ml_dsa::SigningKey::<ml_dsa::MlDsa87>::from_seed(&dsa_seed);
        dsa_seed.zeroize();
        sk
    }
}

/// AES-256-GCM wrapped [`UserSecretBundle`] slot stored opaquely on the server.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WrappedKeySlot {
    /// Wire schema version (must be `3`).
    pub v: u32,
    /// AEAD algorithm identifier (must be `"AES-256-GCM"`).
    pub alg: String,
    /// Monotonic user key bundle version bound into AAD.
    pub key_version: u32,
    /// Random 12-byte GCM nonce as canonical unpadded base64url.
    pub nonce_b64: String,
    /// Ciphertext || 16-byte GCM tag (112 bytes total) as canonical unpadded base64url.
    pub ct_b64: String,
}

fn user_bundle_aad(user_id: &str, slot: &str, key_version: u32) -> Vec<u8> {
    pqc_common::encode_fields(&[
        AAD_DOMAIN_USER_KEYS,
        user_id.as_bytes(),
        slot.as_bytes(),
        &key_version.to_be_bytes(),
    ])
}

/// Validate a [`WrappedKeySlot`] structure and return `(nonce, ciphertext_with_tag)`.
pub fn validate_wrapped_key_slot(
    wrapped: &WrappedKeySlot,
) -> Result<([u8; AES_GCM_NONCE_LEN], Vec<u8>), String> {
    if wrapped.v != WRAPPED_SLOT_VERSION {
        return Err(format!(
            "unsupported wrapped key slot version {}: expected {WRAPPED_SLOT_VERSION}",
            wrapped.v
        ));
    }
    if wrapped.alg != WRAPPED_SLOT_ALG {
        return Err(format!(
            "unsupported wrapped key slot alg '{}': expected '{WRAPPED_SLOT_ALG}'",
            wrapped.alg
        ));
    }
    if wrapped.key_version == 0 {
        return Err("wrapped key slot key_version must be >= 1".to_string());
    }
    let nonce = decode_b64url_exact::<AES_GCM_NONCE_LEN>(&wrapped.nonce_b64, "wrapped slot nonce")?;
    let ct = decode_b64url_exact::<WRAPPED_BUNDLE_CT_LEN>(
        &wrapped.ct_b64,
        "wrapped slot ciphertext",
    )?;
    Ok((nonce, ct.to_vec()))
}

/// Compute canonical SHA-384 digest of a [`WrappedKeySlot`] independent of JSON formatting.
///
/// Used to bind `new_pw_wrapped_sha384` into recovery challenge transcripts identically
/// on both browser JS and Worker Rust.
pub fn hash_wrapped_key_slot(wrapped: &WrappedKeySlot) -> Result<[u8; SHA384_LEN], String> {
    let (nonce, ct) = validate_wrapped_key_slot(wrapped)?;
    let encoded = pqc_common::encode_fields(&[
        &wrapped.v.to_be_bytes(),
        wrapped.alg.as_bytes(),
        &wrapped.key_version.to_be_bytes(),
        &nonce,
        &ct,
    ]);
    Ok(sha384(&encoded))
}

/// Compute canonical SHA-384 digest of validated [`KdfParams`] independent of JSON formatting.
///
/// Binds `(alg, m_kib, t, p, decoded_salt_bytes)` into password-change and recovery commit
/// transcripts (Codex M2).
pub fn hash_kdf_params(kdf: &KdfParams) -> Result<[u8; SHA384_LEN], String> {
    let salt_bytes = validate_kdf_params(kdf)?;
    let encoded = pqc_common::encode_fields(&[
        kdf.alg.as_bytes(),
        &kdf.m_kib.to_be_bytes(),
        &kdf.t.to_be_bytes(),
        &kdf.p.to_be_bytes(),
        &salt_bytes,
    ]);
    Ok(sha384(&encoded))
}

/// Compute canonical SHA-384 payload digest for password change re-authentication
/// (`POST /api/cloud-auth/password`), binding `new_auth_pk`, canonical `new_kdf`, and
/// canonical `new_pw_wrapped` (Codex M2).
pub fn password_change_payload_sha384(
    new_auth_pk: &[u8],
    new_kdf: &KdfParams,
    new_pw_wrapped: &WrappedKeySlot,
) -> Result<[u8; SHA384_LEN], String> {
    if new_auth_pk.len() != ML_DSA_87_PUBLIC_KEY_LEN {
        return Err(format!(
            "invalid new_auth_pk length: expected {ML_DSA_87_PUBLIC_KEY_LEN} bytes, got {}",
            new_auth_pk.len()
        ));
    }
    let kdf_hash = hash_kdf_params(new_kdf)?;
    let slot_hash = hash_wrapped_key_slot(new_pw_wrapped)?;
    let encoded = pqc_common::encode_fields(&[new_auth_pk, &kdf_hash, &slot_hash]);
    Ok(sha384(&encoded))
}

/// Compute canonical SHA-384 payload digest for identity rotation re-authentication
/// (`POST /api/cloud-auth/rotate-identity`), shared between browser WASM and Worker Rust.
pub fn rotate_identity_payload_sha384(
    new_key_version: u32,
    ml_kem_1024_pk: &[u8],
    ml_dsa_87_pk: &[u8],
    pw_wrapped: &WrappedKeySlot,
    recovery_wrapped: &WrappedKeySlot,
) -> Result<[u8; SHA384_LEN], String> {
    if new_key_version < 2 {
        return Err("new_key_version must be >= 2 for identity rotation".to_string());
    }
    if ml_kem_1024_pk.len() != ML_KEM_1024_PUBLIC_KEY_LEN {
        return Err(format!(
            "invalid ml_kem_1024_pk length: expected {ML_KEM_1024_PUBLIC_KEY_LEN} bytes, got {}",
            ml_kem_1024_pk.len()
        ));
    }
    if ml_dsa_87_pk.len() != ML_DSA_87_PUBLIC_KEY_LEN {
        return Err(format!(
            "invalid ml_dsa_87_pk length: expected {ML_DSA_87_PUBLIC_KEY_LEN} bytes, got {}",
            ml_dsa_87_pk.len()
        ));
    }
    let pw_hash = hash_wrapped_key_slot(pw_wrapped)?;
    let rec_hash = hash_wrapped_key_slot(recovery_wrapped)?;
    let encoded = pqc_common::encode_fields(&[
        &new_key_version.to_be_bytes(),
        ml_kem_1024_pk,
        ml_dsa_87_pk,
        &pw_hash,
        &rec_hash,
    ]);
    Ok(sha384(&encoded))
}

/// Compute canonical SHA-384 digest of a 2592-byte ML-DSA-87 `auth_pk`.
pub fn hash_auth_pk(auth_pk: &[u8]) -> Result<[u8; SHA384_LEN], String> {
    if auth_pk.len() != ML_DSA_87_PUBLIC_KEY_LEN {
        return Err(format!(
            "invalid auth_pk length: expected {ML_DSA_87_PUBLIC_KEY_LEN} bytes, got {}",
            auth_pk.len()
        ));
    }
    Ok(sha384(auth_pk))
}

/// Encrypt a 96-byte [`UserSecretBundle`] under `wrap_key` using AES-256-GCM with a
/// fresh random 12-byte nonce and canonical AAD bound to `(user_id, slot, key_version)`.
pub fn wrap_user_bundle(
    wrap_key: &[u8; 32],
    user_id: &str,
    slot: &str,
    key_version: u32,
    bundle: &UserSecretBundle,
) -> Result<WrappedKeySlot, String> {
    if user_id.is_empty() || slot.is_empty() {
        return Err("user_id and slot must not be empty".to_string());
    }
    if key_version == 0 {
        return Err("key_version must be >= 1".to_string());
    }

    let mut nonce_bytes = [0u8; AES_GCM_NONCE_LEN];
    fill_random(&mut nonce_bytes)?;
    let nonce = Nonce::from(nonce_bytes);
    let aad = user_bundle_aad(user_id, slot, key_version);
    let plaintext = bundle.to_bytes();

    let cipher = Aes256Gcm::new(wrap_key.into());
    let ct = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext.as_slice(),
                aad: &aad,
            },
        )
        .map_err(|_| "AES-256-GCM bundle wrap failed".to_string())?;

    Ok(WrappedKeySlot {
        v: WRAPPED_SLOT_VERSION,
        alg: WRAPPED_SLOT_ALG.to_string(),
        key_version,
        nonce_b64: encode_b64url(&nonce_bytes),
        ct_b64: encode_b64url(&ct),
    })
}

/// Decrypt a [`WrappedKeySlot`] AND verify that the derived ML-KEM-1024 and ML-DSA-87
/// public keys match server-returned public keys in constant time (Opus X4).
pub fn unwrap_and_verify_user_bundle(
    wrap_key: &[u8; 32],
    user_id: &str,
    slot: &str,
    key_version: u32,
    wrapped: &WrappedKeySlot,
    expected_kem_pk_b64: &str,
    expected_dsa_pk_b64: &str,
) -> Result<UserSecretBundle, String> {
    if user_id.is_empty() || slot.is_empty() {
        return Err("user_id and slot must not be empty".to_string());
    }
    let (nonce_bytes, ct) = validate_wrapped_key_slot(wrapped)?;
    if wrapped.key_version != key_version {
        return Err(format!(
            "wrapped key_version mismatch: expected {key_version}, got {}",
            wrapped.key_version
        ));
    }

    let expected_kem_pk = decode_b64url_exact::<ML_KEM_1024_PUBLIC_KEY_LEN>(
        expected_kem_pk_b64,
        "expected ML-KEM-1024 public key",
    )?;
    let expected_dsa_pk = decode_b64url_exact::<ML_DSA_87_PUBLIC_KEY_LEN>(
        expected_dsa_pk_b64,
        "expected ML-DSA-87 public key",
    )?;

    let aad = user_bundle_aad(user_id, slot, key_version);
    let nonce = Nonce::from(nonce_bytes);
    let cipher = Aes256Gcm::new(wrap_key.into());
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: &ct,
                    aad: &aad,
                },
            )
            .map_err(|_| "failed to unwrap user key bundle (wrong secret or tampered slot)".to_string())?,
    );

    let bundle = UserSecretBundle::from_bytes(&plaintext)?;
    let derived_kem_pk = bundle.ml_kem_1024_public_key();
    let derived_dsa_pk = bundle.ml_dsa_87_public_key();
    let kem_ok = bool::from(derived_kem_pk.as_slice().ct_eq(&expected_kem_pk));
    let dsa_ok = bool::from(derived_dsa_pk.as_slice().ct_eq(&expected_dsa_pk));
    if !kem_ok || !dsa_ok {
        return Err(
            "unwrapped user key bundle public keys do not match server-registered public keys"
                .to_string(),
        );
    }

    Ok(bundle)
}

/// Verify in constant time that a [`UserSecretBundle`] derives exact expected
/// ML-KEM-1024 and ML-DSA-87 public keys.
pub fn verify_bundle_against_public_keys(
    bundle: &UserSecretBundle,
    expected_kem_pk_b64: &str,
    expected_dsa_pk_b64: &str,
) -> Result<bool, String> {
    let expected_kem_pk = decode_b64url_exact::<ML_KEM_1024_PUBLIC_KEY_LEN>(
        expected_kem_pk_b64,
        "expected ML-KEM-1024 public key",
    )?;
    let expected_dsa_pk = decode_b64url_exact::<ML_DSA_87_PUBLIC_KEY_LEN>(
        expected_dsa_pk_b64,
        "expected ML-DSA-87 public key",
    )?;
    let derived_kem_pk = bundle.ml_kem_1024_public_key();
    let derived_dsa_pk = bundle.ml_dsa_87_public_key();
    let kem_ok = bool::from(derived_kem_pk.as_slice().ct_eq(&expected_kem_pk));
    let dsa_ok = bool::from(derived_dsa_pk.as_slice().ct_eq(&expected_dsa_pk));
    Ok(kem_ok && dsa_ok)
}

/// Verify in constant time that raw 96-byte `[ml_kem_seed(64) || ml_dsa_seed(32)]`
/// bundle bytes derive exact expected ML-KEM-1024 and ML-DSA-87 public keys (Codex H4).
pub fn verify_bundle_bytes_against_public_keys(
    bundle_bytes: &[u8],
    expected_kem_pk_b64: &str,
    expected_dsa_pk_b64: &str,
) -> Result<bool, String> {
    let bundle = UserSecretBundle::from_bytes(bundle_bytes)?;
    verify_bundle_against_public_keys(&bundle, expected_kem_pk_b64, expected_dsa_pk_b64)
}

/// Owned-buffer variant of [`verify_bundle_bytes_against_public_keys`] that immediately wraps
/// `bundle_bytes` in [`Zeroizing`] so the caller/WASM linear-memory allocation is wiped before
/// returning on every path.
pub fn verify_owned_bundle_bytes_against_public_keys(
    bundle_bytes: Vec<u8>,
    expected_kem_pk_b64: &str,
    expected_dsa_pk_b64: &str,
) -> Result<bool, String> {
    let bundle_bytes = Zeroizing::new(bundle_bytes);
    verify_bundle_bytes_against_public_keys(
        bundle_bytes.as_slice(),
        expected_kem_pk_b64,
        expected_dsa_pk_b64,
    )
}

/// Derive canonical base64url `(ml_kem_1024_pk_b64, ml_dsa_87_pk_b64)` from raw 96-byte
/// `[ml_kem_seed(64) || ml_dsa_seed(32)]` bundle bytes without exposing seed strings (Codex H4).
pub fn derive_public_keys_from_bundle_bytes(
    bundle_bytes: &[u8],
) -> Result<(String, String), String> {
    let bundle = UserSecretBundle::from_bytes(bundle_bytes)?;
    Ok((
        encode_b64url(&bundle.ml_kem_1024_public_key()),
        encode_b64url(&bundle.ml_dsa_87_public_key()),
    ))
}

/// Owned-buffer variant of [`derive_public_keys_from_bundle_bytes`] that immediately wraps
/// `bundle_bytes` in [`Zeroizing`] so the caller/WASM linear-memory allocation is wiped before
/// returning on every path.
pub fn derive_public_keys_from_owned_bundle_bytes(
    bundle_bytes: Vec<u8>,
) -> Result<(String, String), String> {
    let bundle_bytes = Zeroizing::new(bundle_bytes);
    derive_public_keys_from_bundle_bytes(bundle_bytes.as_slice())
}

/// Owned-buffer password re-wrap helper that immediately wraps `bundle_bytes` in [`Zeroizing`]
/// and wipes both the owned input allocation and the parsed [`UserSecretBundle`] before returning.
pub fn rewrap_owned_bundle_bytes_for_new_password(
    user_id: &str,
    key_version: u32,
    bundle_bytes: Vec<u8>,
    new_password: &str,
    new_kdf_params: KdfParams,
) -> Result<PasswordChangeRewrapOutput, String> {
    let bundle_bytes = Zeroizing::new(bundle_bytes);
    let bundle = UserSecretBundle::from_bytes(bundle_bytes.as_slice())?;
    rewrap_bundle_for_new_password(user_id, key_version, &bundle, new_password, new_kdf_params)
}

/// Complete client-side enrollment output.
///
/// NOTE: `recovery_key_b64` and `recovery_key_display` are client-only secrets
/// shown once to the user and MUST NEVER be transmitted to the server.
#[derive(Clone, Serialize, Deserialize, ZeroizeOnDrop)]
pub struct EnrollmentOutput {
    #[zeroize(skip)]
    pub user_id: String,
    #[zeroize(skip)]
    pub key_version: u32,
    #[zeroize(skip)]
    pub kdf_params: KdfParams,
    /// Fresh random 32-byte recovery salt as unpadded base64url (distinct from `kdf_params.salt_b64`).
    #[zeroize(skip)]
    pub recovery_salt_b64: String,
    #[zeroize(skip)]
    pub auth_pk_b64: String,
    #[zeroize(skip)]
    pub recovery_pk_b64: String,
    #[zeroize(skip)]
    pub ml_kem_1024_pk_b64: String,
    #[zeroize(skip)]
    pub ml_dsa_87_pk_b64: String,
    #[zeroize(skip)]
    pub pw_wrapped_keys: WrappedKeySlot,
    #[zeroize(skip)]
    pub recovery_wrapped_keys: WrappedKeySlot,
    /// Raw 32-byte recovery key as unpadded base64url (client-only secret).
    pub recovery_key_b64: String,
    /// Human-readable grouped uppercase hex recovery key (client-only secret).
    pub recovery_key_display: String,
}

impl fmt::Debug for EnrollmentOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnrollmentOutput")
            .field("user_id", &self.user_id)
            .field("key_version", &self.key_version)
            .field("kdf_params", &self.kdf_params)
            .field("recovery_salt_b64", &self.recovery_salt_b64)
            .field("auth_pk_b64_len", &self.auth_pk_b64.len())
            .field("recovery_pk_b64_len", &self.recovery_pk_b64.len())
            .field("ml_kem_1024_pk_b64_len", &self.ml_kem_1024_pk_b64.len())
            .field("ml_dsa_87_pk_b64_len", &self.ml_dsa_87_pk_b64.len())
            .field("pw_wrapped_keys", &self.pw_wrapped_keys)
            .field("recovery_wrapped_keys", &self.recovery_wrapped_keys)
            .field("recovery_key_b64", &"<redacted>")
            .field("recovery_key_display", &"<redacted>")
            .finish()
    }
}

/// Generate a complete user enrollment using caller-supplied validated [`KdfParams`],
/// returning both the public/wrapped [`EnrollmentOutput`] and the raw [`UserSecretBundle`].
pub fn generate_enrollment_with_params_and_bundle(
    user_id: &str,
    password: &str,
    kdf_params: KdfParams,
) -> Result<(EnrollmentOutput, UserSecretBundle), String> {
    if user_id.is_empty() {
        return Err("user_id must not be empty".to_string());
    }
    let salt = validate_kdf_params(&kdf_params)?;
    let key_version = 1u32;

    let pw_keys = derive_password_keys(password, user_id, &kdf_params)?;

    let mut recovery_key = Zeroizing::new([0u8; RECOVERY_KEY_LEN]);
    fill_random(recovery_key.as_mut())?;
    let mut recovery_salt = [0u8; KDF_SALT_LEN];
    loop {
        fill_random(&mut recovery_salt)?;
        if recovery_salt != salt {
            break;
        }
    }
    let recovery_salt_b64 = encode_b64url(&recovery_salt);
    let rk_keys = derive_recovery_keys(&recovery_key, user_id, &recovery_salt);

    let bundle = UserSecretBundle::generate()?;
    let ml_kem_1024_pk_b64 = encode_b64url(&bundle.ml_kem_1024_public_key());
    let ml_dsa_87_pk_b64 = encode_b64url(&bundle.ml_dsa_87_public_key());

    let pw_wrapped_keys = wrap_user_bundle(
        &pw_keys.key_wrap_key,
        user_id,
        SLOT_PASSWORD,
        key_version,
        &bundle,
    )?;
    let recovery_wrapped_keys = wrap_user_bundle(
        &rk_keys.rk_wrap_key,
        user_id,
        SLOT_RECOVERY,
        key_version,
        &bundle,
    )?;

    let recovery_key_b64 = encode_b64url(recovery_key.as_slice());
    let recovery_key_display = format_recovery_key(&recovery_key);

    Ok((
        EnrollmentOutput {
            user_id: user_id.to_string(),
            key_version,
            kdf_params,
            recovery_salt_b64,
            auth_pk_b64: pw_keys.auth_pk_b64(),
            recovery_pk_b64: rk_keys.recovery_pk_b64(),
            ml_kem_1024_pk_b64,
            ml_dsa_87_pk_b64,
            pw_wrapped_keys,
            recovery_wrapped_keys,
            recovery_key_b64,
            recovery_key_display,
        },
        bundle,
    ))
}

/// Generate a complete user enrollment using caller-supplied validated [`KdfParams`].
pub fn generate_enrollment_with_params(
    user_id: &str,
    password: &str,
    kdf_params: KdfParams,
) -> Result<EnrollmentOutput, String> {
    generate_enrollment_with_params_and_bundle(user_id, password, kdf_params).map(|(out, _)| out)
}

/// Generate a complete user enrollment with fresh random 32-byte salt and production
/// Argon2id parameters (`64 MiB`, `t=3`, `p=1`), returning `(EnrollmentOutput, UserSecretBundle)`.
pub fn generate_enrollment_with_bundle(
    user_id: &str,
    password: &str,
) -> Result<(EnrollmentOutput, UserSecretBundle), String> {
    let mut salt = [0u8; KDF_SALT_LEN];
    fill_random(&mut salt)?;
    let params = default_kdf_params(salt);
    generate_enrollment_with_params_and_bundle(user_id, password, params)
}

/// Generate a complete user enrollment with fresh random 32-byte salt and production
/// Argon2id parameters (`64 MiB`, `t=3`, `p=1`).
pub fn generate_enrollment(user_id: &str, password: &str) -> Result<EnrollmentOutput, String> {
    generate_enrollment_with_bundle(user_id, password).map(|(out, _)| out)
}

/// Output of re-wrapping an existing verified [`UserSecretBundle`] under a new password.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasswordChangeRewrapOutput {
    pub key_version: u32,
    pub new_kdf_params: KdfParams,
    pub new_auth_pk_b64: String,
    pub new_pw_wrapped_keys: WrappedKeySlot,
    pub new_auth_pk_sha384_b64: String,
    pub new_pw_wrapped_sha384_b64: String,
    pub new_kdf_sha384_b64: String,
    pub password_change_payload_sha384_b64: String,
}

/// Re-wrap an already verified [`UserSecretBundle`] under a new password with `new_kdf_params`.
pub fn rewrap_bundle_for_new_password(
    user_id: &str,
    key_version: u32,
    bundle: &UserSecretBundle,
    new_password: &str,
    new_kdf_params: KdfParams,
) -> Result<PasswordChangeRewrapOutput, String> {
    let new_pw_keys = derive_password_keys(new_password, user_id, &new_kdf_params)?;
    let new_pw_wrapped_keys = wrap_user_bundle(
        &new_pw_keys.key_wrap_key,
        user_id,
        SLOT_PASSWORD,
        key_version,
        bundle,
    )?;
    let new_auth_pk_sha384 = hash_auth_pk(&new_pw_keys.auth_pk)?;
    let new_pw_wrapped_sha384 = hash_wrapped_key_slot(&new_pw_wrapped_keys)?;
    let new_kdf_sha384 = hash_kdf_params(&new_kdf_params)?;
    let payload_sha384 =
        password_change_payload_sha384(&new_pw_keys.auth_pk, &new_kdf_params, &new_pw_wrapped_keys)?;

    Ok(PasswordChangeRewrapOutput {
        key_version,
        new_kdf_params,
        new_auth_pk_b64: new_pw_keys.auth_pk_b64(),
        new_pw_wrapped_keys,
        new_auth_pk_sha384_b64: encode_b64url(&new_auth_pk_sha384),
        new_pw_wrapped_sha384_b64: encode_b64url(&new_pw_wrapped_sha384),
        new_kdf_sha384_b64: encode_b64url(&new_kdf_sha384),
        password_change_payload_sha384_b64: encode_b64url(&payload_sha384),
    })
}

/// Re-wrap a verified [`UserSecretBundle`] into a recovery key slot under `(recovery_key, salt)`.
///
/// Returns `(recovery_pk_b64, recovery_wrapped_keys)`.
pub fn rewrap_recovery_slot(
    recovery_key: &[u8; RECOVERY_KEY_LEN],
    user_id: &str,
    salt: &[u8; KDF_SALT_LEN],
    key_version: u32,
    bundle: &UserSecretBundle,
) -> Result<(String, WrappedKeySlot), String> {
    let rk_keys = derive_recovery_keys(recovery_key, user_id, salt);
    let wrapped = wrap_user_bundle(
        &rk_keys.rk_wrap_key,
        user_id,
        SLOT_RECOVERY,
        key_version,
        bundle,
    )?;
    Ok((rk_keys.recovery_pk_b64(), wrapped))
}

// ---------------------------------------------------------------------------
// (d) Replay-Resistant ML-DSA-87 Challenge Sign & Verify
// ---------------------------------------------------------------------------

/// Build canonical login challenge transcript bytes.
pub fn login_challenge_message(
    origin: &str,
    user_id: &str,
    challenge_id: &str,
    nonce_bytes: &[u8],
) -> Vec<u8> {
    pqc_common::encode_fields(&[
        CTX_LOGIN,
        origin.as_bytes(),
        user_id.as_bytes(),
        challenge_id.as_bytes(),
        nonce_bytes,
    ])
}

/// Sign a login challenge with `auth_sign_seed` under FIPS 204 context `b"os.cloud.login.v3"`.
pub fn sign_login_challenge(
    auth_sign_seed: &[u8; ML_DSA_87_SEED_LEN],
    origin: &str,
    user_id: &str,
    challenge_id: &str,
    nonce_bytes: &[u8],
) -> Result<Vec<u8>, String> {
    if origin.is_empty() || user_id.is_empty() || challenge_id.is_empty() || nonce_bytes.is_empty()
    {
        return Err("login challenge fields and nonce must not be empty".to_string());
    }
    let msg = login_challenge_message(origin, user_id, challenge_id, nonce_bytes);
    sign_ml_dsa_87(auth_sign_seed, &msg, CTX_LOGIN)
}

/// Verify a login challenge signature under FIPS 204 context `b"os.cloud.login.v3"`.
pub fn verify_login_challenge(
    auth_pk: &[u8],
    origin: &str,
    user_id: &str,
    challenge_id: &str,
    nonce_bytes: &[u8],
    sig: &[u8],
) -> bool {
    if origin.is_empty() || user_id.is_empty() || challenge_id.is_empty() || nonce_bytes.is_empty()
    {
        return false;
    }
    let msg = login_challenge_message(origin, user_id, challenge_id, nonce_bytes);
    verify_ml_dsa_87(auth_pk, &msg, CTX_LOGIN, sig)
}

/// Build canonical re-authentication challenge transcript bytes.
pub fn reauth_challenge_message(
    origin: &str,
    user_id: &str,
    action: &str,
    challenge_id: &str,
    nonce_bytes: &[u8],
    payload_sha384: &[u8; SHA384_LEN],
) -> Vec<u8> {
    pqc_common::encode_fields(&[
        CTX_REAUTH,
        origin.as_bytes(),
        user_id.as_bytes(),
        action.as_bytes(),
        challenge_id.as_bytes(),
        nonce_bytes,
        payload_sha384,
    ])
}

/// Sign a re-authentication challenge with `auth_sign_seed` under context `b"os.cloud.reauth.v3"`.
pub fn sign_reauth_challenge(
    auth_sign_seed: &[u8; ML_DSA_87_SEED_LEN],
    origin: &str,
    user_id: &str,
    action: &str,
    challenge_id: &str,
    nonce_bytes: &[u8],
    payload_sha384: &[u8; SHA384_LEN],
) -> Result<Vec<u8>, String> {
    if origin.is_empty()
        || user_id.is_empty()
        || action.is_empty()
        || challenge_id.is_empty()
        || nonce_bytes.is_empty()
    {
        return Err("reauth challenge fields and nonce must not be empty".to_string());
    }
    let msg = reauth_challenge_message(
        origin,
        user_id,
        action,
        challenge_id,
        nonce_bytes,
        payload_sha384,
    );
    sign_ml_dsa_87(auth_sign_seed, &msg, CTX_REAUTH)
}

/// Verify a re-authentication challenge signature under context `b"os.cloud.reauth.v3"`.
#[allow(clippy::too_many_arguments)]
pub fn verify_reauth_challenge(
    auth_pk: &[u8],
    origin: &str,
    user_id: &str,
    action: &str,
    challenge_id: &str,
    nonce_bytes: &[u8],
    payload_sha384: &[u8; SHA384_LEN],
    sig: &[u8],
) -> bool {
    if origin.is_empty()
        || user_id.is_empty()
        || action.is_empty()
        || challenge_id.is_empty()
        || nonce_bytes.is_empty()
    {
        return false;
    }
    let msg = reauth_challenge_message(
        origin,
        user_id,
        action,
        challenge_id,
        nonce_bytes,
        payload_sha384,
    );
    verify_ml_dsa_87(auth_pk, &msg, CTX_REAUTH, sig)
}

/// Build canonical account recovery challenge transcript bytes, binding
/// `new_auth_pk_sha384`, `new_pw_wrapped_sha384`, and `new_kdf_sha384` (Codex M2).
pub fn recovery_challenge_message(
    origin: &str,
    user_id: &str,
    challenge_id: &str,
    nonce_bytes: &[u8],
    new_auth_pk_sha384: &[u8; SHA384_LEN],
    new_pw_wrapped_sha384: &[u8; SHA384_LEN],
    new_kdf_sha384: &[u8; SHA384_LEN],
) -> Vec<u8> {
    pqc_common::encode_fields(&[
        CTX_RECOVERY,
        origin.as_bytes(),
        user_id.as_bytes(),
        challenge_id.as_bytes(),
        nonce_bytes,
        new_auth_pk_sha384,
        new_pw_wrapped_sha384,
        new_kdf_sha384,
    ])
}

/// Sign an account recovery challenge with `recovery_sign_seed` under context `b"os.cloud.recovery.v3"`.
#[allow(clippy::too_many_arguments)]
pub fn sign_recovery_challenge(
    recovery_sign_seed: &[u8; ML_DSA_87_SEED_LEN],
    origin: &str,
    user_id: &str,
    challenge_id: &str,
    nonce_bytes: &[u8],
    new_auth_pk_sha384: &[u8; SHA384_LEN],
    new_pw_wrapped_sha384: &[u8; SHA384_LEN],
    new_kdf_sha384: &[u8; SHA384_LEN],
) -> Result<Vec<u8>, String> {
    if origin.is_empty() || user_id.is_empty() || challenge_id.is_empty() || nonce_bytes.is_empty()
    {
        return Err("recovery challenge fields and nonce must not be empty".to_string());
    }
    let msg = recovery_challenge_message(
        origin,
        user_id,
        challenge_id,
        nonce_bytes,
        new_auth_pk_sha384,
        new_pw_wrapped_sha384,
        new_kdf_sha384,
    );
    sign_ml_dsa_87(recovery_sign_seed, &msg, CTX_RECOVERY)
}

/// Verify an account recovery challenge signature under context `b"os.cloud.recovery.v3"`.
#[allow(clippy::too_many_arguments)]
pub fn verify_recovery_challenge(
    recovery_pk: &[u8],
    origin: &str,
    user_id: &str,
    challenge_id: &str,
    nonce_bytes: &[u8],
    new_auth_pk_sha384: &[u8; SHA384_LEN],
    new_pw_wrapped_sha384: &[u8; SHA384_LEN],
    new_kdf_sha384: &[u8; SHA384_LEN],
    sig: &[u8],
) -> bool {
    if origin.is_empty() || user_id.is_empty() || challenge_id.is_empty() || nonce_bytes.is_empty()
    {
        return false;
    }
    let msg = recovery_challenge_message(
        origin,
        user_id,
        challenge_id,
        nonce_bytes,
        new_auth_pk_sha384,
        new_pw_wrapped_sha384,
        new_kdf_sha384,
    );
    verify_ml_dsa_87(recovery_pk, &msg, CTX_RECOVERY, sig)
}

/// Sign recovery-key proof-of-possession for identity rotation (`POST /api/cloud-auth/rotate-identity`,
/// Codex H2) using `CTX_REAUTH` with `action = "rotate_identity_recovery"` and `payload_sha384`.
#[allow(clippy::too_many_arguments)]
pub fn sign_rotate_identity_recovery_proof(
    recovery_key: &str,
    user_id: &str,
    recovery_salt_b64: &str,
    origin: &str,
    challenge_id: &str,
    nonce_bytes: &[u8],
    payload_sha384: &[u8; SHA384_LEN],
) -> Result<Vec<u8>, String> {
    if recovery_salt_b64.is_empty() {
        return Err("recovery_salt_b64 is required for identity rotation".to_string());
    }
    let rk_salt = decode_b64url_exact::<KDF_SALT_LEN>(recovery_salt_b64, "recovery salt")?;
    let rk = parse_recovery_key(recovery_key)?;
    let rk_keys = derive_recovery_keys(&rk, user_id, &rk_salt);
    sign_reauth_challenge(
        &rk_keys.recovery_sign_seed,
        origin,
        user_id,
        ACTION_ROTATE_IDENTITY_RECOVERY,
        challenge_id,
        nonce_bytes,
        payload_sha384,
    )
}

/// Verify recovery-key proof-of-possession for identity rotation (`POST /api/cloud-auth/rotate-identity`,
/// Codex H2) under `CTX_REAUTH` with `action = "rotate_identity_recovery"`.
#[allow(clippy::too_many_arguments)]
pub fn verify_rotate_identity_recovery_proof(
    recovery_pk: &[u8],
    origin: &str,
    user_id: &str,
    challenge_id: &str,
    nonce_bytes: &[u8],
    payload_sha384: &[u8; SHA384_LEN],
    sig: &[u8],
) -> bool {
    verify_reauth_challenge(
        recovery_pk,
        origin,
        user_id,
        ACTION_ROTATE_IDENTITY_RECOVERY,
        challenge_id,
        nonce_bytes,
        payload_sha384,
        sig,
    )
}

/// Sign Step 2 of 2-step signed account recovery (`POST /api/cloud-auth/recover/unlock`)
/// using `recovery_sign_seed` under `CTX_REAUTH` with `action = "recover_unlock"` and
/// `payload_sha384 = sha384(b"")`.
pub fn sign_recovery_unlock_challenge(
    recovery_sign_seed: &[u8; ML_DSA_87_SEED_LEN],
    origin: &str,
    user_id: &str,
    challenge_id: &str,
    nonce_bytes: &[u8],
) -> Result<Vec<u8>, String> {
    let empty_hash = sha384(b"");
    sign_reauth_challenge(
        recovery_sign_seed,
        origin,
        user_id,
        ACTION_RECOVER_UNLOCK,
        challenge_id,
        nonce_bytes,
        &empty_hash,
    )
}

/// Verify Step 2 of 2-step signed account recovery (`POST /api/cloud-auth/recover/unlock`)
/// under `CTX_REAUTH` with `action = "recover_unlock"` and `payload_sha384 = sha384(b"")`.
pub fn verify_recovery_unlock_challenge(
    recovery_pk: &[u8],
    origin: &str,
    user_id: &str,
    challenge_id: &str,
    nonce_bytes: &[u8],
    sig: &[u8],
) -> bool {
    let empty_hash = sha384(b"");
    verify_reauth_challenge(
        recovery_pk,
        origin,
        user_id,
        ACTION_RECOVER_UNLOCK,
        challenge_id,
        nonce_bytes,
        &empty_hash,
        sig,
    )
}

/// Output of generating a rotated user identity bundle (`POST /api/cloud-auth/rotate-identity`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RotatedIdentityOutput {
    pub user_id: String,
    pub new_key_version: u32,
    pub ml_kem_1024_pk_b64: String,
    pub ml_dsa_87_pk_b64: String,
    pub pw_wrapped_keys: WrappedKeySlot,
    pub recovery_wrapped_keys: WrappedKeySlot,
    pub pw_wrapped_sha384_b64: String,
    pub recovery_wrapped_sha384_b64: String,
    pub payload_sha384_b64: String,
}

/// Generate a fresh [`UserSecretBundle`] for identity key rotation (`new_key_version >= 2`)
/// wrapped into both password and recovery slots under the user's existing KDF parameters
/// and persisted `recovery_salt_b64` (Codex H2 — empty `recovery_salt_b64` is rejected!).
pub fn generate_rotated_identity_with_bundle(
    user_id: &str,
    password: &str,
    recovery_key: &str,
    kdf_params: &KdfParams,
    recovery_salt_b64: &str,
    new_key_version: u32,
) -> Result<(RotatedIdentityOutput, UserSecretBundle), String> {
    if user_id.is_empty() {
        return Err("user_id must not be empty".to_string());
    }
    if new_key_version < 2 {
        return Err("new_key_version must be >= 2 for identity rotation".to_string());
    }
    if recovery_salt_b64.is_empty() {
        return Err("recovery_salt_b64 is required for identity rotation".to_string());
    }
    let _pw_salt = validate_kdf_params(kdf_params)?;
    let rk_salt = decode_b64url_exact::<KDF_SALT_LEN>(recovery_salt_b64, "recovery salt")?;
    let pw_keys = derive_password_keys(password, user_id, kdf_params)?;
    let rk = parse_recovery_key(recovery_key)?;
    let rk_keys = derive_recovery_keys(&rk, user_id, &rk_salt);

    let bundle = UserSecretBundle::generate()?;
    let ml_kem_1024_pk = bundle.ml_kem_1024_public_key();
    let ml_dsa_87_pk = bundle.ml_dsa_87_public_key();
    let ml_kem_1024_pk_b64 = encode_b64url(&ml_kem_1024_pk);
    let ml_dsa_87_pk_b64 = encode_b64url(&ml_dsa_87_pk);

    let pw_wrapped_keys = wrap_user_bundle(
        &pw_keys.key_wrap_key,
        user_id,
        SLOT_PASSWORD,
        new_key_version,
        &bundle,
    )?;
    let recovery_wrapped_keys = wrap_user_bundle(
        &rk_keys.rk_wrap_key,
        user_id,
        SLOT_RECOVERY,
        new_key_version,
        &bundle,
    )?;
    let pw_wrapped_sha384 = hash_wrapped_key_slot(&pw_wrapped_keys)?;
    let recovery_wrapped_sha384 = hash_wrapped_key_slot(&recovery_wrapped_keys)?;
    let payload_sha384 = rotate_identity_payload_sha384(
        new_key_version,
        &ml_kem_1024_pk,
        &ml_dsa_87_pk,
        &pw_wrapped_keys,
        &recovery_wrapped_keys,
    )?;

    Ok((
        RotatedIdentityOutput {
            user_id: user_id.to_string(),
            new_key_version,
            ml_kem_1024_pk_b64,
            ml_dsa_87_pk_b64,
            pw_wrapped_keys,
            recovery_wrapped_keys,
            pw_wrapped_sha384_b64: encode_b64url(&pw_wrapped_sha384),
            recovery_wrapped_sha384_b64: encode_b64url(&recovery_wrapped_sha384),
            payload_sha384_b64: encode_b64url(&payload_sha384),
        },
        bundle,
    ))
}

/// Generate a fresh [`UserSecretBundle`] for identity key rotation (`new_key_version >= 2`),
/// returning only the public/wrapped [`RotatedIdentityOutput`].
pub fn generate_rotated_identity(
    user_id: &str,
    password: &str,
    recovery_key: &str,
    kdf_params: &KdfParams,
    recovery_salt_b64: &str,
    new_key_version: u32,
) -> Result<RotatedIdentityOutput, String> {
    generate_rotated_identity_with_bundle(
        user_id,
        password,
        recovery_key,
        kdf_params,
        recovery_salt_b64,
        new_key_version,
    )
    .map(|(out, _)| out)
}

// ---------------------------------------------------------------------------
// (e) Client-Generated RFC 9964 Service Account Keys & JWS
// ---------------------------------------------------------------------------

/// RFC 9964 `AKP` public JWK for an ML-DSA-87 Service Account key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SaPublicJwk {
    /// Must be `"AKP"`.
    pub kty: String,
    /// Must be `"ML-DSA-87"`.
    pub alg: String,
    /// 96-char lowercase hex `SHA-384(encode_fields(&[b"ML-DSA-87", pub_bytes]))`.
    pub kid: String,
    /// 2592-byte ML-DSA-87 public key as canonical unpadded base64url.
    #[serde(rename = "pub")]
    pub pub_b64: String,
}

/// RFC 9964 `AKP` private JWK for an ML-DSA-87 Service Account key (client-only).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct SaPrivateJwk {
    #[zeroize(skip)]
    pub kty: String,
    #[zeroize(skip)]
    pub alg: String,
    #[zeroize(skip)]
    pub kid: String,
    #[zeroize(skip)]
    #[serde(rename = "pub")]
    pub pub_b64: String,
    /// 32-byte ML-DSA-87 seed as canonical unpadded base64url.
    #[serde(rename = "priv")]
    pub priv_b64: String,
}

impl fmt::Debug for SaPrivateJwk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SaPrivateJwk")
            .field("kty", &self.kty)
            .field("alg", &self.alg)
            .field("kid", &self.kid)
            .field("pub_b64_len", &self.pub_b64.len())
            .field("priv_b64", &"<redacted>")
            .finish()
    }
}

/// Complete client-generated Service Account PQC keypair bundle (ML-DSA-87 + ML-KEM-1024).
#[derive(Clone, Serialize, Deserialize, ZeroizeOnDrop)]
pub struct SaGeneratedKeypair {
    #[zeroize(skip)]
    pub kid: String,
    #[zeroize(skip)]
    pub public_jwk: SaPublicJwk,
    pub private_jwk: SaPrivateJwk,
    /// 1568-byte ML-KEM-1024 encapsulation key as canonical unpadded base64url.
    #[zeroize(skip)]
    pub kem_public_key_b64: String,
    /// 64-byte ML-KEM-1024 `(d, z)` seed as canonical unpadded base64url (client-only).
    pub kem_seed_b64: String,
}

impl fmt::Debug for SaGeneratedKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SaGeneratedKeypair")
            .field("kid", &self.kid)
            .field("public_jwk", &self.public_jwk)
            .field("private_jwk", &self.private_jwk)
            .field("kem_public_key_b64_len", &self.kem_public_key_b64.len())
            .field("kem_seed_b64", &"<redacted>")
            .finish()
    }
}

/// Generate a fresh client-side RFC 9964 Service Account keypair:
/// random 32-byte ML-DSA-87 seed + random 64-byte ML-KEM-1024 `(d, z)` seed.
pub fn generate_sa_keypair() -> Result<SaGeneratedKeypair, String> {
    let mut dsa_seed = Zeroizing::new([0u8; ML_DSA_87_SEED_LEN]);
    let mut kem_seed = Zeroizing::new([0u8; ML_KEM_1024_SEED_LEN]);
    fill_random(dsa_seed.as_mut())?;
    fill_random(kem_seed.as_mut())?;

    let dsa_pk = ml_dsa_87_public_from_seed(&dsa_seed);
    let kem_pk = ml_kem_1024_public_from_seed(&kem_seed);

    let kid = sa_key_id_hex(&dsa_pk);
    let pub_b64 = encode_b64url(&dsa_pk);
    let priv_b64 = encode_b64url(dsa_seed.as_slice());

    let public_jwk = SaPublicJwk {
        kty: SA_JWK_KTY.to_string(),
        alg: SA_JWK_ALG.to_string(),
        kid: kid.clone(),
        pub_b64: pub_b64.clone(),
    };
    let private_jwk = SaPrivateJwk {
        kty: SA_JWK_KTY.to_string(),
        alg: SA_JWK_ALG.to_string(),
        kid: kid.clone(),
        pub_b64,
        priv_b64,
    };

    Ok(SaGeneratedKeypair {
        kid,
        public_jwk,
        private_jwk,
        kem_public_key_b64: encode_b64url(&kem_pk),
        kem_seed_b64: encode_b64url(kem_seed.as_slice()),
    })
}

/// Strictly validate an RFC 9964 [`SaPublicJwk`] and return its decoded 2592-byte
/// ML-DSA-87 public key bytes.
pub fn validate_sa_public_jwk(jwk: &SaPublicJwk) -> Result<Vec<u8>, String> {
    if jwk.kty != SA_JWK_KTY {
        return Err(format!(
            "invalid SA JWK kty '{}': expected '{SA_JWK_KTY}'",
            jwk.kty
        ));
    }
    if jwk.alg != SA_JWK_ALG {
        return Err(format!(
            "invalid SA JWK alg '{}': expected '{SA_JWK_ALG}'",
            jwk.alg
        ));
    }
    let pk = decode_b64url_exact::<ML_DSA_87_PUBLIC_KEY_LEN>(&jwk.pub_b64, "SA JWK pub")?;
    let expected_kid = sa_key_id_hex(&pk);
    if jwk.kid != expected_kid {
        return Err("SA JWK kid does not match SHA-384(enc(\"ML-DSA-87\", pub))".to_string());
    }
    Ok(pk.to_vec())
}

/// Sign exact ASCII `"{protected_b64}.{payload_b64}"` under ML-DSA-87 with **EMPTY
/// context `b""`** per RFC 9964, returning the canonical unpadded base64url signature
/// (`sig_b64`).
pub fn sign_jws_ml_dsa_87(
    priv_seed_b64: &str,
    protected_b64: &str,
    payload_b64: &str,
) -> Result<String, String> {
    if protected_b64.is_empty() {
        return Err("JWS protected header must not be empty".to_string());
    }
    let _ = decode_b64url_bounded(protected_b64, MAX_JWS_PROTECTED_LEN, "JWS protected header")?;
    let _ = decode_b64url_bounded(payload_b64, MAX_JWS_PAYLOAD_LEN, "JWS payload")?;

    let seed =
        decode_b64url_exact_secret::<ML_DSA_87_SEED_LEN>(priv_seed_b64, "ML-DSA-87 private seed")?;
    let signing_input = format!("{protected_b64}.{payload_b64}");
    let sig = sign_ml_dsa_87(&seed, signing_input.as_bytes(), b"")?;
    Ok(encode_b64url(&sig))
}

/// Verify an RFC 9964 ML-DSA-87 JWS signature with **EMPTY context `b""`**.
///
/// Enforces strict canonical unpadded base64url decoding and exact lengths
/// (`2592`-byte public key, `4627`-byte signature).
pub fn verify_jws_ml_dsa_87(pub_b64: &str, signing_input: &str, sig_b64: &str) -> bool {
    if signing_input.is_empty() || !signing_input.is_ascii() {
        return false;
    }
    let Ok(pk) = decode_b64url_exact::<ML_DSA_87_PUBLIC_KEY_LEN>(pub_b64, "JWS pub") else {
        return false;
    };
    let Ok(sig) = decode_b64url_exact::<ML_DSA_87_SIGNATURE_LEN>(sig_b64, "JWS sig") else {
        return false;
    };
    verify_ml_dsa_87(&pk, signing_input.as_bytes(), b"", &sig)
}

/// Build and sign a complete RFC 9964 compact JWT (`"{protected_b64}.{payload_b64}.{sig_b64}"`)
/// from a validated [`SaPrivateJwk`] and JSON payload object string.
pub fn sign_sa_jwt(private_jwk: &SaPrivateJwk, payload_json: &str) -> Result<String, String> {
    if private_jwk.kty != SA_JWK_KTY {
        return Err(format!(
            "invalid SA private JWK kty '{}': expected '{SA_JWK_KTY}'",
            private_jwk.kty
        ));
    }
    if private_jwk.alg != SA_JWK_ALG {
        return Err(format!(
            "invalid SA private JWK alg '{}': expected '{SA_JWK_ALG}'",
            private_jwk.alg
        ));
    }
    if payload_json.len() > MAX_JWS_PAYLOAD_LEN {
        return Err(format!(
            "JWT payload JSON length {} exceeds maximum {MAX_JWS_PAYLOAD_LEN} bytes",
            payload_json.len()
        ));
    }
    let seed = decode_b64url_exact_secret::<ML_DSA_87_SEED_LEN>(
        &private_jwk.priv_b64,
        "SA private JWK priv",
    )?;
    let derived_pk = ml_dsa_87_public_from_seed(&seed);
    let expected_pub = decode_b64url_exact::<ML_DSA_87_PUBLIC_KEY_LEN>(
        &private_jwk.pub_b64,
        "SA private JWK pub",
    )?;
    if !bool::from(derived_pk.as_slice().ct_eq(&expected_pub)) {
        return Err("SA private JWK pub does not match derived key from priv".to_string());
    }
    let expected_kid = sa_key_id_hex(&derived_pk);
    if private_jwk.kid != expected_kid {
        return Err("SA private JWK kid does not match derived public key".to_string());
    }

    let payload_val: serde_json::Value =
        serde_json::from_str(payload_json).map_err(|e| format!("invalid JWT payload JSON: {e}"))?;
    if !payload_val.is_object() {
        return Err("JWT payload JSON must be an object".to_string());
    }

    let header = serde_json::json!({
        "alg": SA_JWK_ALG,
        "typ": "JWT",
        "kid": private_jwk.kid,
    });
    let protected_json =
        serde_json::to_string(&header).map_err(|e| format!("header serialization failed: {e}"))?;
    let protected_b64 = encode_b64url(protected_json.as_bytes());
    let payload_b64 = encode_b64url(payload_json.as_bytes());
    let signing_input = format!("{protected_b64}.{payload_b64}");
    let sig = sign_ml_dsa_87(&seed, signing_input.as_bytes(), b"")?;
    let sig_b64 = encode_b64url(&sig);
    Ok(format!("{signing_input}.{sig_b64}"))
}

// ---------------------------------------------------------------------------
// (f) Server At-Rest AEAD Helper (Opus H8b)
// ---------------------------------------------------------------------------

fn derive_at_rest_key(session_secret: &[u8], user_id: &str) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(pqc_common::hkdf_sha384_derive::<32>(
        session_secret,
        AT_REST_HKDF_SALT,
        &[AT_REST_DOMAIN, user_id.as_bytes()],
    ))
}

fn at_rest_aad(user_id: &str, slot: &str) -> Vec<u8> {
    pqc_common::encode_fields(&[AT_REST_DOMAIN, user_id.as_bytes(), slot.as_bytes()])
}

/// Seal `plaintext` for server SQLite at-rest storage using AES-256-GCM keyed by
/// `hkdf_sha384_derive::<32>(session_secret, b"os.secret.v3", &[b"os.wrapped-at-rest.v3", user_id])`
/// with a random 12-byte nonce and AAD `encode_fields(&[b"os.wrapped-at-rest.v3", user_id, slot])`.
///
/// Output format: `"v3.<nonce_b64url>.<ciphertext_and_tag_b64url>"`.
pub fn seal_at_rest(
    session_secret: &[u8],
    user_id: &str,
    slot: &str,
    plaintext: &[u8],
) -> Result<String, String> {
    if session_secret.is_empty() {
        return Err("session_secret must not be empty".to_string());
    }
    if user_id.is_empty() || slot.is_empty() {
        return Err("user_id and slot must not be empty".to_string());
    }
    if plaintext.len() > AT_REST_MAX_PLAINTEXT_LEN {
        return Err(format!(
            "at-rest plaintext length {} exceeds maximum {AT_REST_MAX_PLAINTEXT_LEN} bytes",
            plaintext.len()
        ));
    }
    let key = derive_at_rest_key(session_secret, user_id);
    let aad = at_rest_aad(user_id, slot);
    let mut nonce_bytes = [0u8; AES_GCM_NONCE_LEN];
    fill_random(&mut nonce_bytes)?;
    let nonce = Nonce::from(nonce_bytes);

    let cipher = Aes256Gcm::new((&*key).into());
    let ct = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| "at-rest AEAD seal failed".to_string())?;

    Ok(format!(
        "{AT_REST_VERSION_TAG}.{}.{}",
        encode_b64url(&nonce_bytes),
        encode_b64url(&ct)
    ))
}

/// Open a server at-rest AEAD envelope produced by [`seal_at_rest`], returning the decrypted
/// plaintext wrapped in [`Zeroizing`].
pub fn open_at_rest(
    session_secret: &[u8],
    user_id: &str,
    slot: &str,
    sealed: &str,
) -> Result<Zeroizing<Vec<u8>>, String> {
    if session_secret.is_empty() {
        return Err("session_secret must not be empty".to_string());
    }
    if user_id.is_empty() || slot.is_empty() {
        return Err("user_id and slot must not be empty".to_string());
    }
    let mut parts = sealed.split('.');
    let Some(version) = parts.next() else {
        return Err("malformed at-rest envelope".to_string());
    };
    let Some(nonce_b64) = parts.next() else {
        return Err("malformed at-rest envelope: missing nonce".to_string());
    };
    let Some(ct_b64) = parts.next() else {
        return Err("malformed at-rest envelope: missing ciphertext".to_string());
    };
    if parts.next().is_some() {
        return Err("malformed at-rest envelope: trailing components".to_string());
    }
    if version != AT_REST_VERSION_TAG {
        return Err(format!(
            "unsupported at-rest envelope version '{version}': expected '{AT_REST_VERSION_TAG}'"
        ));
    }

    let nonce_bytes = decode_b64url_exact::<AES_GCM_NONCE_LEN>(nonce_b64, "at-rest nonce")?;
    let ct = decode_b64url_bounded(ct_b64, AT_REST_MAX_CIPHERTEXT_LEN, "at-rest ciphertext")?;
    if ct.len() < AES_GCM_TAG_LEN {
        return Err("at-rest ciphertext truncated below 16-byte GCM tag".to_string());
    }

    let key = derive_at_rest_key(session_secret, user_id);
    let aad = at_rest_aad(user_id, slot);
    let nonce = Nonce::from(nonce_bytes);
    let cipher = Aes256Gcm::new((&*key).into());

    let plaintext = cipher
        .decrypt(
            &nonce,
            Payload {
                msg: &ct,
                aad: &aad,
            },
        )
        .map_err(|_| {
            "at-rest AEAD open failed (wrong key, wrong binding, or tampered data)".to_string()
        })?;
    Ok(Zeroizing::new(plaintext))
}

// ---------------------------------------------------------------------------
// (g) Shared JSON Adapter Layer & `#[wasm_bindgen]` Browser Exports
// ---------------------------------------------------------------------------

/// JSON response payload for [`wasm_sign_login_challenge`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedChallengeOutput {
    pub signature_b64: String,
    pub auth_pk_b64: String,
}

/// JSON response payload for [`wasm_sign_reauth_challenge`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedReauthOutput {
    pub signature_b64: String,
    pub auth_pk_b64: String,
    pub payload_sha384_b64: String,
}

/// JSON response payload for [`wasm_sign_recovery_challenge`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedRecoveryOutput {
    pub signature_b64: String,
    pub recovery_pk_b64: String,
    pub new_auth_pk_sha384_b64: String,
    pub new_pw_wrapped_sha384_b64: String,
    pub new_kdf_sha384_b64: String,
}

/// JSON response payload for [`wasm_sign_recovery_unlock_challenge`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedRecoveryUnlockOutput {
    pub signature_b64: String,
    pub recovery_pk_b64: String,
}

/// JSON response payload for [`wasm_sign_rotate_identity_recovery_proof`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedRotateIdentityRecoveryProofOutput {
    pub signature_b64: String,
    pub recovery_pk_b64: String,
    pub payload_sha384_b64: String,
}

/// Test-only JSON response payload for verifying unwrapped seed round-trips in Rust unit tests.
/// Never exposed via WASM exports (Codex H4 — vault seeds cross WASM only as raw `Uint8Array(96)`).
#[cfg(test)]
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ZeroizeOnDrop)]
pub struct UnwrappedUserKeysOutput {
    pub ml_kem_1024_seed_b64: String,
    pub ml_dsa_87_seed_b64: String,
    #[zeroize(skip)]
    pub ml_kem_1024_pk_b64: String,
    #[zeroize(skip)]
    pub ml_dsa_87_pk_b64: String,
}

#[cfg(test)]
impl fmt::Debug for UnwrappedUserKeysOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnwrappedUserKeysOutput")
            .field("ml_kem_1024_seed_b64", &"<redacted>")
            .field("ml_dsa_87_seed_b64", &"<redacted>")
            .field("ml_kem_1024_pk_b64_len", &self.ml_kem_1024_pk_b64.len())
            .field("ml_dsa_87_pk_b64_len", &self.ml_dsa_87_pk_b64.len())
            .finish()
    }
}

#[cfg(any(feature = "wasm", test))]
#[allow(clippy::too_many_arguments)]
fn unwrap_slot_from_json(
    secret: &str,
    user_id: &str,
    kdf_params_or_salt: &str,
    wrapped_slot_json: &str,
    slot: &str,
    key_version: u32,
    expected_kem_pk_b64: &str,
    expected_dsa_pk_b64: &str,
) -> Result<UserSecretBundle, String> {
    let wrapped: WrappedKeySlot = serde_json::from_str(wrapped_slot_json)
        .map_err(|e| format!("invalid wrapped_slot_json: {e}"))?;

    match slot {
        SLOT_PASSWORD => {
            let params: KdfParams = serde_json::from_str(kdf_params_or_salt)
                .map_err(|e| format!("invalid kdf_params_json: {e}"))?;
            let derived = derive_password_keys(secret, user_id, &params)?;
            unwrap_and_verify_user_bundle(
                &derived.key_wrap_key,
                user_id,
                slot,
                key_version,
                &wrapped,
                expected_kem_pk_b64,
                expected_dsa_pk_b64,
            )
        }
        SLOT_RECOVERY => {
            let salt = if kdf_params_or_salt.trim_start().starts_with('{') {
                let params: KdfParams = serde_json::from_str(kdf_params_or_salt)
                    .map_err(|e| format!("invalid kdf_params_json: {e}"))?;
                validate_kdf_params(&params)?
            } else {
                decode_b64url_exact::<KDF_SALT_LEN>(kdf_params_or_salt, "recovery salt")?
            };
            let rk = parse_recovery_key(secret)?;
            let derived = derive_recovery_keys(&rk, user_id, &salt);
            unwrap_and_verify_user_bundle(
                &derived.rk_wrap_key,
                user_id,
                slot,
                key_version,
                &wrapped,
                expected_kem_pk_b64,
                expected_dsa_pk_b64,
            )
        }
        other => Err(format!(
            "unsupported key slot '{other}': expected '{SLOT_PASSWORD}' or '{SLOT_RECOVERY}'"
        )),
    }
}

#[cfg(any(feature = "wasm", test))]
fn sign_login_challenge_json(
    password: &str,
    user_id: &str,
    kdf_params_json: &str,
    origin: &str,
    challenge_id: &str,
    nonce_b64: &str,
) -> Result<String, String> {
    let params: KdfParams = serde_json::from_str(kdf_params_json)
        .map_err(|e| format!("invalid kdf_params_json: {e}"))?;
    let nonce_bytes =
        decode_b64url_bounded(nonce_b64, MAX_CHALLENGE_NONCE_LEN, "challenge nonce")?;
    let derived = derive_password_keys(password, user_id, &params)?;
    let sig = sign_login_challenge(
        &derived.auth_sign_seed,
        origin,
        user_id,
        challenge_id,
        &nonce_bytes,
    )?;
    let out = SignedChallengeOutput {
        signature_b64: encode_b64url(&sig),
        auth_pk_b64: derived.auth_pk_b64(),
    };
    serde_json::to_string(&out).map_err(|e| format!("serialization failed: {e}"))
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn unwrap_user_keys_json(
    secret: &str,
    user_id: &str,
    kdf_params_json: &str,
    wrapped_slot_json: &str,
    slot: &str,
    key_version: u32,
    expected_kem_pk_b64: &str,
    expected_dsa_pk_b64: &str,
) -> Result<String, String> {
    let bundle = unwrap_slot_from_json(
        secret,
        user_id,
        kdf_params_json,
        wrapped_slot_json,
        slot,
        key_version,
        expected_kem_pk_b64,
        expected_dsa_pk_b64,
    )?;
    let out = UnwrappedUserKeysOutput {
        ml_kem_1024_seed_b64: encode_b64url(&bundle.ml_kem_1024_seed),
        ml_dsa_87_seed_b64: encode_b64url(&bundle.ml_dsa_87_seed),
        ml_kem_1024_pk_b64: encode_b64url(&bundle.ml_kem_1024_public_key()),
        ml_dsa_87_pk_b64: encode_b64url(&bundle.ml_dsa_87_public_key()),
    };
    serde_json::to_string(&out).map_err(|e| format!("serialization failed: {e}"))
}

#[cfg(any(feature = "wasm", test))]
#[allow(clippy::too_many_arguments)]
fn sign_reauth_challenge_digest_json(
    password: &str,
    user_id: &str,
    kdf_params_json: &str,
    origin: &str,
    action: &str,
    challenge_id: &str,
    nonce_b64: &str,
    payload_sha384: &[u8; SHA384_LEN],
) -> Result<String, String> {
    let params: KdfParams = serde_json::from_str(kdf_params_json)
        .map_err(|e| format!("invalid kdf_params_json: {e}"))?;
    let nonce_bytes =
        decode_b64url_bounded(nonce_b64, MAX_CHALLENGE_NONCE_LEN, "challenge nonce")?;
    let derived = derive_password_keys(password, user_id, &params)?;
    let sig = sign_reauth_challenge(
        &derived.auth_sign_seed,
        origin,
        user_id,
        action,
        challenge_id,
        &nonce_bytes,
        payload_sha384,
    )?;
    let out = SignedReauthOutput {
        signature_b64: encode_b64url(&sig),
        auth_pk_b64: derived.auth_pk_b64(),
        payload_sha384_b64: encode_b64url(payload_sha384),
    };
    serde_json::to_string(&out).map_err(|e| format!("serialization failed: {e}"))
}

#[cfg(any(feature = "wasm", test))]
#[allow(clippy::too_many_arguments)]
fn sign_reauth_challenge_json(
    password: &str,
    user_id: &str,
    kdf_params_json: &str,
    origin: &str,
    action: &str,
    challenge_id: &str,
    nonce_b64: &str,
    payload_bytes: &[u8],
) -> Result<String, String> {
    let payload_sha384 = sha384(payload_bytes);
    sign_reauth_challenge_digest_json(
        password,
        user_id,
        kdf_params_json,
        origin,
        action,
        challenge_id,
        nonce_b64,
        &payload_sha384,
    )
}

#[cfg(any(feature = "wasm", test))]
#[allow(clippy::too_many_arguments)]
fn sign_recovery_challenge_json(
    recovery_key: &str,
    user_id: &str,
    salt_b64: &str,
    origin: &str,
    challenge_id: &str,
    nonce_b64: &str,
    new_auth_pk_b64: &str,
    new_pw_wrapped_json: &str,
    new_kdf_params_json: &str,
) -> Result<String, String> {
    let rk = parse_recovery_key(recovery_key)?;
    let salt = decode_b64url_exact::<KDF_SALT_LEN>(salt_b64, "recovery salt")?;
    let nonce_bytes =
        decode_b64url_bounded(nonce_b64, MAX_CHALLENGE_NONCE_LEN, "challenge nonce")?;
    let new_auth_pk =
        decode_b64url_exact::<ML_DSA_87_PUBLIC_KEY_LEN>(new_auth_pk_b64, "new auth_pk")?;
    let new_pw_wrapped: WrappedKeySlot = serde_json::from_str(new_pw_wrapped_json)
        .map_err(|e| format!("invalid new_pw_wrapped_json: {e}"))?;
    let new_kdf: KdfParams = serde_json::from_str(new_kdf_params_json)
        .map_err(|e| format!("invalid new_kdf_params_json: {e}"))?;

    let new_auth_pk_sha384 = hash_auth_pk(&new_auth_pk)?;
    let new_pw_wrapped_sha384 = hash_wrapped_key_slot(&new_pw_wrapped)?;
    let new_kdf_sha384 = hash_kdf_params(&new_kdf)?;
    let rk_keys = derive_recovery_keys(&rk, user_id, &salt);
    let sig = sign_recovery_challenge(
        &rk_keys.recovery_sign_seed,
        origin,
        user_id,
        challenge_id,
        &nonce_bytes,
        &new_auth_pk_sha384,
        &new_pw_wrapped_sha384,
        &new_kdf_sha384,
    )?;
    let out = SignedRecoveryOutput {
        signature_b64: encode_b64url(&sig),
        recovery_pk_b64: rk_keys.recovery_pk_b64(),
        new_auth_pk_sha384_b64: encode_b64url(&new_auth_pk_sha384),
        new_pw_wrapped_sha384_b64: encode_b64url(&new_pw_wrapped_sha384),
        new_kdf_sha384_b64: encode_b64url(&new_kdf_sha384),
    };
    serde_json::to_string(&out).map_err(|e| format!("serialization failed: {e}"))
}

#[cfg(any(feature = "wasm", test))]
#[allow(clippy::too_many_arguments)]
fn sign_rotate_identity_recovery_proof_json(
    recovery_key: &str,
    user_id: &str,
    recovery_salt_b64: &str,
    origin: &str,
    challenge_id: &str,
    nonce_b64: &str,
    payload_sha384_b64: &str,
) -> Result<String, String> {
    if recovery_salt_b64.is_empty() {
        return Err("recovery_salt_b64 is required for identity rotation".to_string());
    }
    let rk_salt = decode_b64url_exact::<KDF_SALT_LEN>(recovery_salt_b64, "recovery salt")?;
    let rk = parse_recovery_key(recovery_key)?;
    let nonce_bytes =
        decode_b64url_bounded(nonce_b64, MAX_CHALLENGE_NONCE_LEN, "challenge nonce")?;
    let payload_sha384 =
        decode_b64url_exact::<SHA384_LEN>(payload_sha384_b64, "payload_sha384")?;
    let rk_keys = derive_recovery_keys(&rk, user_id, &rk_salt);
    let sig = sign_reauth_challenge(
        &rk_keys.recovery_sign_seed,
        origin,
        user_id,
        ACTION_ROTATE_IDENTITY_RECOVERY,
        challenge_id,
        &nonce_bytes,
        &payload_sha384,
    )?;
    let out = SignedRotateIdentityRecoveryProofOutput {
        signature_b64: encode_b64url(&sig),
        recovery_pk_b64: rk_keys.recovery_pk_b64(),
        payload_sha384_b64: encode_b64url(&payload_sha384),
    };
    serde_json::to_string(&out).map_err(|e| format!("serialization failed: {e}"))
}

#[cfg(any(feature = "wasm", test))]
fn sign_recovery_unlock_challenge_json(
    recovery_key: &str,
    user_id: &str,
    salt_or_kdf_json: &str,
    origin: &str,
    challenge_id: &str,
    nonce_b64: &str,
) -> Result<String, String> {
    let rk = parse_recovery_key(recovery_key)?;
    let salt = if salt_or_kdf_json.trim_start().starts_with('{') {
        let params: KdfParams = serde_json::from_str(salt_or_kdf_json)
            .map_err(|e| format!("invalid kdf_params_json: {e}"))?;
        validate_kdf_params(&params)?
    } else {
        decode_b64url_exact::<KDF_SALT_LEN>(salt_or_kdf_json, "recovery salt")?
    };
    let nonce_bytes =
        decode_b64url_bounded(nonce_b64, MAX_CHALLENGE_NONCE_LEN, "challenge nonce")?;
    let rk_keys = derive_recovery_keys(&rk, user_id, &salt);
    let sig = sign_recovery_unlock_challenge(
        &rk_keys.recovery_sign_seed,
        origin,
        user_id,
        challenge_id,
        &nonce_bytes,
    )?;
    let out = SignedRecoveryUnlockOutput {
        signature_b64: encode_b64url(&sig),
        recovery_pk_b64: rk_keys.recovery_pk_b64(),
    };
    serde_json::to_string(&out).map_err(|e| format!("serialization failed: {e}"))
}

#[cfg(any(feature = "wasm", test))]
#[allow(clippy::too_many_arguments)]
fn rewrap_for_password_change_json_with_params(
    old_secret: &str,
    old_slot: &str,
    user_id: &str,
    old_kdf_params_json: &str,
    old_wrapped_slot_json: &str,
    key_version: u32,
    expected_kem_pk_b64: &str,
    expected_dsa_pk_b64: &str,
    new_password: &str,
    new_kdf_params: KdfParams,
) -> Result<String, String> {
    let bundle = unwrap_slot_from_json(
        old_secret,
        user_id,
        old_kdf_params_json,
        old_wrapped_slot_json,
        old_slot,
        key_version,
        expected_kem_pk_b64,
        expected_dsa_pk_b64,
    )?;
    let out =
        rewrap_bundle_for_new_password(user_id, key_version, &bundle, new_password, new_kdf_params)?;
    serde_json::to_string(&out).map_err(|e| format!("serialization failed: {e}"))
}

#[cfg(feature = "wasm")]
fn to_js_err(err: String) -> JsValue {
    JsValue::from_str(&err)
}

#[cfg(feature = "wasm")]
fn bundle_to_js_uint8_array(bundle: &UserSecretBundle) -> js_sys::Uint8Array {
    let raw = bundle.to_bytes();
    js_sys::Uint8Array::from(raw.as_slice())
}

#[cfg(feature = "wasm")]
fn public_and_bundle_to_js(
    public_json: &str,
    bundle: &UserSecretBundle,
) -> Result<JsValue, JsValue> {
    let obj = js_sys::Object::new();
    js_sys::Reflect::set(
        &obj,
        &JsValue::from_str("public_json"),
        &JsValue::from_str(public_json),
    )?;
    let arr = bundle_to_js_uint8_array(bundle);
    js_sys::Reflect::set(&obj, &JsValue::from_str("bundle_bytes"), &arr.into())?;
    Ok(obj.into())
}

/// Generate a fresh enrollment bundle using production Argon2id defaults (`64 MiB`, `t=3`, `p=1`).
///
/// Returns JSON of [`EnrollmentOutput`] (public keys, wrapped slots, recovery key, KDF params —
/// never plaintext vault seed strings). Owned `password` and serialized JSON are wrapped in
/// [`Zeroizing`] so WASM linear-memory copies are wiped before deallocation (Opus H11).
#[cfg(feature = "wasm")]
#[wasm_bindgen]
pub fn wasm_generate_enrollment(
    user_id: &str,
    password: String,
) -> Result<js_sys::JsString, JsValue> {
    let password = Zeroizing::new(password);
    let out = generate_enrollment(user_id, password.as_str()).map_err(to_js_err)?;
    let json =
        Zeroizing::new(serde_json::to_string(&out).map_err(|e| JsValue::from_str(&e.to_string()))?);
    Ok(js_sys::JsString::from(json.as_str()))
}

/// Generate a fresh enrollment bundle inside the dedicated kernel Worker (Codex H4),
/// returning `{ public_json: string, bundle_bytes: Uint8Array(96) }` where `public_json`
/// contains ONLY public keys, wrapped slots, recovery key, and KDF params (never seed strings).
#[cfg(feature = "wasm")]
#[wasm_bindgen]
pub fn wasm_generate_user_enrollment_with_bundle_bytes(
    user_id: &str,
    password: String,
) -> Result<JsValue, JsValue> {
    let password = Zeroizing::new(password);
    let (out, bundle) =
        generate_enrollment_with_bundle(user_id, password.as_str()).map_err(to_js_err)?;
    let public_json =
        Zeroizing::new(serde_json::to_string(&out).map_err(|e| JsValue::from_str(&e.to_string()))?);
    public_and_bundle_to_js(public_json.as_str(), &bundle)
}

/// Derive password auth key (enforcing Argon2id floor) and sign a login challenge.
///
/// Returns JSON of [`SignedChallengeOutput`].
#[cfg(feature = "wasm")]
#[wasm_bindgen]
pub fn wasm_sign_login_challenge(
    password: String,
    user_id: &str,
    kdf_params_json: &str,
    origin: &str,
    challenge_id: &str,
    nonce_b64: &str,
) -> Result<String, JsValue> {
    let password = Zeroizing::new(password);
    sign_login_challenge_json(
        password.as_str(),
        user_id,
        kdf_params_json,
        origin,
        challenge_id,
        nonce_b64,
    )
    .map_err(to_js_err)
}

/// Unwrap a `"password"` key slot AND verify its derived ML-KEM-1024 and ML-DSA-87 public
/// keys in constant time (Opus X4 + Codex H4), returning raw 96-byte `[ml_kem_seed(64) || ml_dsa_seed(32)]`
/// directly as `Uint8Array` (zeroizing Rust buffers before returning; never creating JS seed strings).
#[cfg(feature = "wasm")]
#[wasm_bindgen]
#[allow(clippy::too_many_arguments)]
pub fn wasm_unwrap_and_verify_user_bundle_bytes(
    password: String,
    user_id: &str,
    kdf_params_json: &str,
    pw_wrapped_json: &str,
    key_version: u32,
    expected_ml_kem_pk_b64: &str,
    expected_ml_dsa_pk_b64: &str,
) -> Result<js_sys::Uint8Array, JsValue> {
    let password = Zeroizing::new(password);
    let bundle = unwrap_slot_from_json(
        password.as_str(),
        user_id,
        kdf_params_json,
        pw_wrapped_json,
        SLOT_PASSWORD,
        key_version,
        expected_ml_kem_pk_b64,
        expected_ml_dsa_pk_b64,
    )
    .map_err(to_js_err)?;
    Ok(bundle_to_js_uint8_array(&bundle))
}

/// Unwrap a `"recovery"` key slot AND verify its derived ML-KEM-1024 and ML-DSA-87 public
/// keys in constant time (Opus X4 + Codex H4), returning raw 96-byte `[ml_kem_seed(64) || ml_dsa_seed(32)]`
/// directly as `Uint8Array` (zeroizing Rust buffers before returning; never creating JS seed strings).
#[cfg(feature = "wasm")]
#[wasm_bindgen]
#[allow(clippy::too_many_arguments)]
pub fn wasm_unwrap_and_verify_recovery_bundle_bytes(
    recovery_key: String,
    user_id: &str,
    recovery_salt_b64: &str,
    recovery_wrapped_json: &str,
    key_version: u32,
    expected_ml_kem_pk_b64: &str,
    expected_ml_dsa_pk_b64: &str,
) -> Result<js_sys::Uint8Array, JsValue> {
    let recovery_key = Zeroizing::new(recovery_key);
    if recovery_salt_b64.is_empty() {
        return Err(JsValue::from_str("recovery_salt_b64 must not be empty"));
    }
    let bundle = unwrap_slot_from_json(
        recovery_key.as_str(),
        user_id,
        recovery_salt_b64,
        recovery_wrapped_json,
        SLOT_RECOVERY,
        key_version,
        expected_ml_kem_pk_b64,
        expected_ml_dsa_pk_b64,
    )
    .map_err(to_js_err)?;
    Ok(bundle_to_js_uint8_array(&bundle))
}

/// Verify raw 96-byte `[ml_kem_seed(64) || ml_dsa_seed(32)]` bundle bytes against server-verified
/// ML-KEM-1024 and ML-DSA-87 public keys in constant time without creating JS seed strings (Codex H4).
///
/// Accepts an owned `Vec<u8>` so `wasm-bindgen` transfers ownership of its linear-memory input
/// buffer to Rust, which immediately wraps it in [`Zeroizing`] and wipes it before deallocation.
#[cfg(feature = "wasm")]
#[wasm_bindgen]
pub fn wasm_verify_bundle_bytes_against_public_keys(
    bundle_bytes: Vec<u8>,
    expected_ml_kem_pk_b64: &str,
    expected_ml_dsa_pk_b64: &str,
) -> Result<bool, JsValue> {
    let bundle_bytes = Zeroizing::new(bundle_bytes);
    verify_bundle_bytes_against_public_keys(
        bundle_bytes.as_slice(),
        expected_ml_kem_pk_b64,
        expected_ml_dsa_pk_b64,
    )
    .map_err(to_js_err)
}

/// Derive `{ ml_kem_1024_pk_b64, ml_dsa_87_pk_b64 }` from raw 96-byte bundle bytes without
/// creating JS seed strings (Codex H4).
///
/// Accepts an owned `Vec<u8>` so `wasm-bindgen` transfers ownership of its linear-memory input
/// buffer to Rust, which immediately wraps it in [`Zeroizing`] and wipes it before deallocation.
#[cfg(feature = "wasm")]
#[wasm_bindgen]
pub fn wasm_derive_public_keys_from_bundle_bytes(
    bundle_bytes: Vec<u8>,
) -> Result<JsValue, JsValue> {
    let bundle_bytes = Zeroizing::new(bundle_bytes);
    let (kem_pk_b64, dsa_pk_b64) =
        derive_public_keys_from_bundle_bytes(bundle_bytes.as_slice()).map_err(to_js_err)?;
    let obj = js_sys::Object::new();
    js_sys::Reflect::set(
        &obj,
        &JsValue::from_str("ml_kem_1024_pk_b64"),
        &JsValue::from_str(&kem_pk_b64),
    )?;
    js_sys::Reflect::set(
        &obj,
        &JsValue::from_str("ml_dsa_87_pk_b64"),
        &JsValue::from_str(&dsa_pk_b64),
    )?;
    Ok(obj.into())
}

/// Compute canonical SHA-384 digest (unpadded base64url) of validated `KdfParams` JSON (Codex M2).
#[cfg(feature = "wasm")]
#[wasm_bindgen]
pub fn wasm_hash_kdf_params_b64(kdf_params_json: &str) -> Result<String, JsValue> {
    let kdf: KdfParams = serde_json::from_str(kdf_params_json)
        .map_err(|e| JsValue::from_str(&format!("invalid kdf_params_json: {e}")))?;
    let digest = hash_kdf_params(&kdf).map_err(to_js_err)?;
    Ok(encode_b64url(&digest))
}

/// Compute canonical SHA-384 payload digest (unpadded base64url) for password change reauth (Codex M2).
#[cfg(feature = "wasm")]
#[wasm_bindgen]
pub fn wasm_password_change_payload_sha384_b64(
    new_auth_pk_b64: &str,
    new_kdf_params_json: &str,
    new_pw_wrapped_json: &str,
) -> Result<String, JsValue> {
    let new_auth_pk = decode_b64url_exact::<ML_DSA_87_PUBLIC_KEY_LEN>(
        new_auth_pk_b64,
        "new_auth_pk",
    )
    .map_err(to_js_err)?;
    let new_kdf: KdfParams = serde_json::from_str(new_kdf_params_json)
        .map_err(|e| JsValue::from_str(&format!("invalid new_kdf_params_json: {e}")))?;
    let new_pw_wrapped: WrappedKeySlot = serde_json::from_str(new_pw_wrapped_json)
        .map_err(|e| JsValue::from_str(&format!("invalid new_pw_wrapped_json: {e}")))?;
    let digest = password_change_payload_sha384(&new_auth_pk, &new_kdf, &new_pw_wrapped)
        .map_err(to_js_err)?;
    Ok(encode_b64url(&digest))
}

/// Compute canonical SHA-384 payload digest (unpadded base64url) for identity rotation reauth (Codex H2).
#[cfg(feature = "wasm")]
#[wasm_bindgen]
pub fn wasm_rotate_identity_payload_sha384_b64(
    new_key_version: u32,
    ml_kem_1024_pk_b64: &str,
    ml_dsa_87_pk_b64: &str,
    pw_wrapped_json: &str,
    recovery_wrapped_json: &str,
) -> Result<String, JsValue> {
    let kem_pk = decode_b64url_exact::<ML_KEM_1024_PUBLIC_KEY_LEN>(
        ml_kem_1024_pk_b64,
        "ml_kem_1024_pk",
    )
    .map_err(to_js_err)?;
    let dsa_pk = decode_b64url_exact::<ML_DSA_87_PUBLIC_KEY_LEN>(
        ml_dsa_87_pk_b64,
        "ml_dsa_87_pk",
    )
    .map_err(to_js_err)?;
    let pw_wrapped: WrappedKeySlot = serde_json::from_str(pw_wrapped_json)
        .map_err(|e| JsValue::from_str(&format!("invalid pw_wrapped_json: {e}")))?;
    let recovery_wrapped: WrappedKeySlot = serde_json::from_str(recovery_wrapped_json)
        .map_err(|e| JsValue::from_str(&format!("invalid recovery_wrapped_json: {e}")))?;
    let digest = rotate_identity_payload_sha384(
        new_key_version,
        &kem_pk,
        &dsa_pk,
        &pw_wrapped,
        &recovery_wrapped,
    )
    .map_err(to_js_err)?;
    Ok(encode_b64url(&digest))
}

/// Derive password auth key (enforcing Argon2id floor) and sign a sensitive-action reauth challenge
/// over `sha384(payload_bytes)`.
///
/// Returns JSON of [`SignedReauthOutput`].
#[cfg(feature = "wasm")]
#[wasm_bindgen]
#[allow(clippy::too_many_arguments)]
pub fn wasm_sign_reauth_challenge(
    password: String,
    user_id: &str,
    kdf_params_json: &str,
    origin: &str,
    action: &str,
    challenge_id: &str,
    nonce_b64: &str,
    payload_bytes: &[u8],
) -> Result<String, JsValue> {
    let password = Zeroizing::new(password);
    sign_reauth_challenge_json(
        password.as_str(),
        user_id,
        kdf_params_json,
        origin,
        action,
        challenge_id,
        nonce_b64,
        payload_bytes,
    )
    .map_err(to_js_err)
}

/// Derive password auth key (enforcing Argon2id floor) and sign a sensitive-action reauth challenge
/// over a precomputed 48-byte canonical SHA-384 digest (`payload_sha384_b64`).
///
/// Returns JSON of [`SignedReauthOutput`].
#[cfg(feature = "wasm")]
#[wasm_bindgen]
#[allow(clippy::too_many_arguments)]
pub fn wasm_sign_reauth_challenge_digest(
    password: String,
    user_id: &str,
    kdf_params_json: &str,
    origin: &str,
    action: &str,
    challenge_id: &str,
    nonce_b64: &str,
    payload_sha384_b64: &str,
) -> Result<String, JsValue> {
    let password = Zeroizing::new(password);
    let payload_sha384 = decode_b64url_exact::<SHA384_LEN>(payload_sha384_b64, "payload_sha384")
        .map_err(to_js_err)?;
    sign_reauth_challenge_digest_json(
        password.as_str(),
        user_id,
        kdf_params_json,
        origin,
        action,
        challenge_id,
        nonce_b64,
        &payload_sha384,
    )
    .map_err(to_js_err)
}

/// Derive recovery signing key and sign an account recovery challenge bound to
/// `hash_auth_pk(new_auth_pk)`, `hash_wrapped_key_slot(new_pw_wrapped)`, and
/// `hash_kdf_params(new_kdf)` (Codex M2).
///
/// Returns JSON of [`SignedRecoveryOutput`].
#[cfg(feature = "wasm")]
#[wasm_bindgen]
#[allow(clippy::too_many_arguments)]
pub fn wasm_sign_recovery_challenge(
    recovery_key: String,
    user_id: &str,
    salt_b64: &str,
    origin: &str,
    challenge_id: &str,
    nonce_b64: &str,
    new_auth_pk_b64: &str,
    new_pw_wrapped_json: &str,
    new_kdf_params_json: &str,
) -> Result<String, JsValue> {
    let recovery_key = Zeroizing::new(recovery_key);
    sign_recovery_challenge_json(
        recovery_key.as_str(),
        user_id,
        salt_b64,
        origin,
        challenge_id,
        nonce_b64,
        new_auth_pk_b64,
        new_pw_wrapped_json,
        new_kdf_params_json,
    )
    .map_err(to_js_err)
}

/// Derive recovery signing key and sign Step 2 recovery unlock challenge
/// (`CTX_REAUTH`, `action = "recover_unlock"`, `payload_sha384 = sha384(b"")`).
///
/// `salt_or_kdf_json` may be either the 32-byte unpadded base64url salt or a `KdfParams` JSON object.
/// Returns JSON of [`SignedRecoveryUnlockOutput`].
#[cfg(feature = "wasm")]
#[wasm_bindgen]
pub fn wasm_sign_recovery_unlock_challenge(
    recovery_key: String,
    user_id: &str,
    salt_or_kdf_json: &str,
    origin: &str,
    challenge_id: &str,
    nonce_b64: &str,
) -> Result<String, JsValue> {
    let recovery_key = Zeroizing::new(recovery_key);
    sign_recovery_unlock_challenge_json(
        recovery_key.as_str(),
        user_id,
        salt_or_kdf_json,
        origin,
        challenge_id,
        nonce_b64,
    )
    .map_err(to_js_err)
}

/// Derive recovery signing key (requiring persisted non-empty `recovery_salt_b64`) and sign
/// identity-rotation proof-of-possession (`CTX_REAUTH`, `action = "rotate_identity_recovery"`,
/// `payload_sha384_b64`, Codex H2).
///
/// Returns JSON of [`SignedRotateIdentityRecoveryProofOutput`].
#[cfg(feature = "wasm")]
#[wasm_bindgen]
#[allow(clippy::too_many_arguments)]
pub fn wasm_sign_rotate_identity_recovery_proof(
    recovery_key: String,
    user_id: &str,
    recovery_salt_b64: &str,
    origin: &str,
    challenge_id: &str,
    nonce_b64: &str,
    payload_sha384_b64: &str,
) -> Result<String, JsValue> {
    let recovery_key = Zeroizing::new(recovery_key);
    sign_rotate_identity_recovery_proof_json(
        recovery_key.as_str(),
        user_id,
        recovery_salt_b64,
        origin,
        challenge_id,
        nonce_b64,
        payload_sha384_b64,
    )
    .map_err(to_js_err)
}

/// Generate a fresh rotated user identity bundle (`new_key_version >= 2`) wrapped into
/// both password and recovery slots under `kdf_params_json` and required `recovery_salt_b64` (Codex H2).
///
/// Returns JSON of [`RotatedIdentityOutput`].
#[cfg(feature = "wasm")]
#[wasm_bindgen]
pub fn wasm_generate_rotated_identity(
    user_id: &str,
    password: String,
    recovery_key: String,
    kdf_params_json: &str,
    recovery_salt_b64: &str,
    new_key_version: u32,
) -> Result<String, JsValue> {
    let password = Zeroizing::new(password);
    let recovery_key = Zeroizing::new(recovery_key);
    let kdf_params: KdfParams = serde_json::from_str(kdf_params_json)
        .map_err(|e| JsValue::from_str(&format!("invalid kdf_params_json: {e}")))?;
    let out = generate_rotated_identity(
        user_id,
        password.as_str(),
        recovery_key.as_str(),
        &kdf_params,
        recovery_salt_b64,
        new_key_version,
    )
    .map_err(to_js_err)?;
    serde_json::to_string(&out).map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Generate a fresh rotated user identity bundle inside the dedicated kernel Worker (Codex H2 + H4),
/// returning `{ public_json: string, bundle_bytes: Uint8Array(96) }` without ever exposing seed strings.
#[cfg(feature = "wasm")]
#[wasm_bindgen]
pub fn wasm_generate_rotated_identity_with_bundle_bytes(
    user_id: &str,
    password: String,
    recovery_key: String,
    kdf_params_json: &str,
    recovery_salt_b64: &str,
    new_key_version: u32,
) -> Result<JsValue, JsValue> {
    let password = Zeroizing::new(password);
    let recovery_key = Zeroizing::new(recovery_key);
    let kdf_params: KdfParams = serde_json::from_str(kdf_params_json)
        .map_err(|e| JsValue::from_str(&format!("invalid kdf_params_json: {e}")))?;
    let (out, bundle) = generate_rotated_identity_with_bundle(
        user_id,
        password.as_str(),
        recovery_key.as_str(),
        &kdf_params,
        recovery_salt_b64,
        new_key_version,
    )
    .map_err(to_js_err)?;
    let public_json =
        Zeroizing::new(serde_json::to_string(&out).map_err(|e| JsValue::from_str(&e.to_string()))?);
    public_and_bundle_to_js(public_json.as_str(), &bundle)
}

/// Verify a login challenge signature (unpadded base64url `auth_pk_b64`, `nonce_b64`, `signature_b64`).
#[cfg(feature = "wasm")]
#[wasm_bindgen]
pub fn wasm_verify_login_challenge(
    auth_pk_b64: &str,
    origin: &str,
    user_id: &str,
    challenge_id: &str,
    nonce_b64: &str,
    signature_b64: &str,
) -> bool {
    let Ok(pk) = decode_b64url_exact::<ML_DSA_87_PUBLIC_KEY_LEN>(auth_pk_b64, "auth_pk") else {
        return false;
    };
    let Ok(nonce) = decode_b64url_bounded(nonce_b64, MAX_CHALLENGE_NONCE_LEN, "nonce") else {
        return false;
    };
    let Ok(sig) = decode_b64url_exact::<ML_DSA_87_SIGNATURE_LEN>(signature_b64, "signature") else {
        return false;
    };
    verify_login_challenge(&pk, origin, user_id, challenge_id, &nonce, &sig)
}

/// Verify an RFC 9964 ML-DSA-87 JWS signature (empty context `b""`).
#[cfg(feature = "wasm")]
#[wasm_bindgen]
pub fn wasm_verify_jws_ml_dsa_87(pub_b64: &str, signing_input: &str, sig_b64: &str) -> bool {
    verify_jws_ml_dsa_87(pub_b64, signing_input, sig_b64)
}

/// Unwrap & verify an existing `"password"` or `"recovery"` key slot (Opus X4), then
/// re-wrap the user secret bundle under `new_password` with a fresh 32-byte salt and
/// production Argon2id defaults (`64 MiB`, `t=3`, `p=1`).
///
/// Returns JSON of [`PasswordChangeRewrapOutput`].
#[cfg(feature = "wasm")]
#[wasm_bindgen]
#[allow(clippy::too_many_arguments)]
pub fn wasm_rewrap_for_password_change(
    old_secret: String,
    old_slot: &str,
    user_id: &str,
    old_kdf_params_json: &str,
    old_wrapped_slot_json: &str,
    key_version: u32,
    expected_kem_pk_b64: &str,
    expected_dsa_pk_b64: &str,
    new_password: String,
) -> Result<String, JsValue> {
    let old_secret = Zeroizing::new(old_secret);
    let new_password = Zeroizing::new(new_password);
    let mut new_salt = [0u8; KDF_SALT_LEN];
    fill_random(&mut new_salt).map_err(to_js_err)?;
    let new_kdf_params = default_kdf_params(new_salt);
    rewrap_for_password_change_json_with_params(
        old_secret.as_str(),
        old_slot,
        user_id,
        old_kdf_params_json,
        old_wrapped_slot_json,
        key_version,
        expected_kem_pk_b64,
        expected_dsa_pk_b64,
        new_password.as_str(),
        new_kdf_params,
    )
    .map_err(to_js_err)
}

/// Unwrap & verify an existing `"password"` or `"recovery"` key slot and re-wrap under
/// `new_password`, returning `{ public_json: string, bundle_bytes: Uint8Array(96) }` so the
/// dedicated Worker can keep/install the verified bundle without creating seed strings (Codex H4).
#[cfg(feature = "wasm")]
#[wasm_bindgen]
#[allow(clippy::too_many_arguments)]
pub fn wasm_rewrap_for_password_change_with_bundle_bytes(
    old_secret: String,
    old_slot: &str,
    user_id: &str,
    old_kdf_params_json: &str,
    old_wrapped_slot_json: &str,
    key_version: u32,
    expected_kem_pk_b64: &str,
    expected_dsa_pk_b64: &str,
    new_password: String,
) -> Result<JsValue, JsValue> {
    let old_secret = Zeroizing::new(old_secret);
    let new_password = Zeroizing::new(new_password);
    let bundle = unwrap_slot_from_json(
        old_secret.as_str(),
        user_id,
        old_kdf_params_json,
        old_wrapped_slot_json,
        old_slot,
        key_version,
        expected_kem_pk_b64,
        expected_dsa_pk_b64,
    )
    .map_err(to_js_err)?;
    let mut new_salt = [0u8; KDF_SALT_LEN];
    fill_random(&mut new_salt).map_err(to_js_err)?;
    let new_kdf_params = default_kdf_params(new_salt);
    let out = rewrap_bundle_for_new_password(
        user_id,
        key_version,
        &bundle,
        new_password.as_str(),
        new_kdf_params,
    )
    .map_err(to_js_err)?;
    let public_json =
        Zeroizing::new(serde_json::to_string(&out).map_err(|e| JsValue::from_str(&e.to_string()))?);
    public_and_bundle_to_js(public_json.as_str(), &bundle)
}

/// Re-wrap an already-verified 96-byte bundle held in dedicated Worker custody under `new_password`
/// with a fresh 32-byte salt and production Argon2id defaults (`64 MiB`, `t=3`, `p=1`).
///
/// Accepts an owned `Vec<u8>` so `wasm-bindgen` transfers ownership of its linear-memory input
/// buffer to Rust, which immediately wraps it in [`Zeroizing`] and wipes it before deallocation.
///
/// Returns JSON of [`PasswordChangeRewrapOutput`].
#[cfg(feature = "wasm")]
#[wasm_bindgen]
pub fn wasm_rewrap_bundle_bytes_for_new_password(
    user_id: &str,
    key_version: u32,
    bundle_bytes: Vec<u8>,
    new_password: String,
) -> Result<String, JsValue> {
    let bundle_bytes = Zeroizing::new(bundle_bytes);
    let new_password = Zeroizing::new(new_password);
    let bundle = UserSecretBundle::from_bytes(bundle_bytes.as_slice()).map_err(to_js_err)?;
    let mut new_salt = [0u8; KDF_SALT_LEN];
    fill_random(&mut new_salt).map_err(to_js_err)?;
    let new_kdf_params = default_kdf_params(new_salt);
    let out = rewrap_bundle_for_new_password(
        user_id,
        key_version,
        &bundle,
        new_password.as_str(),
        new_kdf_params,
    )
    .map_err(to_js_err)?;
    serde_json::to_string(&out).map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Generate a fresh client-side RFC 9964 Service Account keypair (`ML-DSA-87` + `ML-KEM-1024`).
///
/// Returns JSON of [`SaGeneratedKeypair`]. The intermediate WASM heap JSON buffer containing
/// private seeds is zeroized before deallocation (Opus H11).
#[cfg(feature = "wasm")]
#[wasm_bindgen]
pub fn wasm_generate_sa_keypair() -> Result<js_sys::JsString, JsValue> {
    let kp = generate_sa_keypair().map_err(to_js_err)?;
    let json =
        Zeroizing::new(serde_json::to_string(&kp).map_err(|e| JsValue::from_str(&e.to_string()))?);
    Ok(js_sys::JsString::from(json.as_str()))
}

/// Sign an RFC 9964 ML-DSA-87 Service Account JWT (empty context `b""`) from a
/// serialized [`SaPrivateJwk`] JSON string and JSON payload object string.
///
/// Returns the compact JWS `"{protected_b64}.{payload_b64}.{sig_b64}"`.
#[cfg(feature = "wasm")]
#[wasm_bindgen]
pub fn wasm_sign_sa_jwt(private_jwk_json: String, payload_json: &str) -> Result<String, JsValue> {
    let private_jwk_json = Zeroizing::new(private_jwk_json);
    let private_jwk: SaPrivateJwk = serde_json::from_str(private_jwk_json.as_str())
        .map_err(|e| JsValue::from_str(&format!("invalid private_jwk_json: {e}")))?;
    sign_sa_jwt(&private_jwk, payload_json).map_err(to_js_err)
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use ml_kem::{Decapsulate, EncapsulationKey1024};

    fn test_salt(byte: u8) -> [u8; KDF_SALT_LEN] {
        [byte; KDF_SALT_LEN]
    }

    #[test]
    fn kdf_params_floor_and_bounds_enforced() {
        let salt = test_salt(0x11);
        let valid_default = default_kdf_params(salt);
        assert_eq!(valid_default.m_kib, DEFAULT_M_KIB);
        assert_eq!(valid_default.t, DEFAULT_T);
        assert_eq!(valid_default.p, DEFAULT_P);
        assert_eq!(validate_kdf_params(&valid_default).unwrap(), salt);

        let valid_min = default_test_kdf_params(salt);
        assert_eq!(validate_kdf_params(&valid_min).unwrap(), salt);

        let valid_max = KdfParams {
            alg: KDF_ALG_ARGON2ID.to_string(),
            m_kib: MAX_M_KIB,
            t: MAX_T,
            p: MAX_P,
            salt_b64: encode_b64url(&salt),
        };
        assert_eq!(validate_kdf_params(&valid_max).unwrap(), salt);

        // Wrong algorithm rejected.
        let mut bad_alg = valid_min.clone();
        bad_alg.alg = "argon2i".to_string();
        assert!(validate_kdf_params(&bad_alg).is_err());

        // Below 48 MiB anti-downgrade floor rejected!
        let mut low_mem = valid_min.clone();
        low_mem.m_kib = MIN_M_KIB - 1;
        assert!(validate_kdf_params(&low_mem).is_err());
        low_mem.m_kib = 1024;
        assert!(validate_kdf_params(&low_mem).is_err());

        // Above 256 MiB OOM cap rejected!
        let mut high_mem = valid_min.clone();
        high_mem.m_kib = MAX_M_KIB + 1;
        assert!(validate_kdf_params(&high_mem).is_err());

        // Time bounds rejected.
        let mut bad_t = valid_min.clone();
        bad_t.t = 0;
        assert!(validate_kdf_params(&bad_t).is_err());
        bad_t.t = MAX_T + 1;
        assert!(validate_kdf_params(&bad_t).is_err());

        // Parallelism bounds rejected.
        let mut bad_p = valid_min.clone();
        bad_p.p = 0;
        assert!(validate_kdf_params(&bad_p).is_err());
        bad_p.p = MAX_P + 1;
        assert!(validate_kdf_params(&bad_p).is_err());

        // Salt length & strict base64url rejected.
        let mut short_salt = valid_min.clone();
        short_salt.salt_b64 = encode_b64url(&[0x11u8; 31]);
        assert!(validate_kdf_params(&short_salt).is_err());

        let mut long_salt = valid_min.clone();
        long_salt.salt_b64 = encode_b64url(&[0x11u8; 33]);
        assert!(validate_kdf_params(&long_salt).is_err());

        let mut padded_salt = valid_min.clone();
        padded_salt.salt_b64.push('=');
        assert!(validate_kdf_params(&padded_salt).is_err());

        // Derive rejects downgraded params BEFORE allocation.
        let mut downgraded = valid_min.clone();
        downgraded.m_kib = 8;
        assert!(derive_password_keys("pass", "usr_1", &downgraded).is_err());
    }

    #[test]
    fn split_key_derivation_is_deterministic_and_domain_separated() {
        let params = default_test_kdf_params(test_salt(0x22));
        let k1 = derive_password_keys("correct horse battery staple", "usr_alice", &params)
            .expect("derive alice");
        let k1_again = derive_password_keys("correct horse battery staple", "usr_alice", &params)
            .expect("derive alice again");
        assert_eq!(*k1.auth_sign_seed, *k1_again.auth_sign_seed);
        assert_eq!(*k1.key_wrap_key, *k1_again.key_wrap_key);
        assert_eq!(k1.auth_pk, k1_again.auth_pk);
        assert_eq!(k1.auth_pk.len(), ML_DSA_87_PUBLIC_KEY_LEN);

        // Auth signing seed and key-wrapping key are independent.
        assert_ne!(*k1.auth_sign_seed, *k1.key_wrap_key);

        // Different immutable user_id yields completely different keys for same password+salt.
        let k_bob = derive_password_keys("correct horse battery staple", "usr_bob", &params)
            .expect("derive bob");
        assert_ne!(*k1.auth_sign_seed, *k_bob.auth_sign_seed);
        assert_ne!(*k1.key_wrap_key, *k_bob.key_wrap_key);
        assert_ne!(k1.auth_pk, k_bob.auth_pk);

        // Recovery key derivation is deterministic and domain-separated.
        let rk = [0x33u8; RECOVERY_KEY_LEN];
        let salt = test_salt(0x22);
        let r1 = derive_recovery_keys(&rk, "usr_alice", &salt);
        let r2 = derive_recovery_keys(&rk, "usr_bob", &salt);
        assert_eq!(r1.recovery_pk.len(), ML_DSA_87_PUBLIC_KEY_LEN);
        assert_ne!(*r1.recovery_sign_seed, *r1.rk_wrap_key);
        assert_ne!(*r1.recovery_sign_seed, *r2.recovery_sign_seed);
        assert_ne!(*r1.rk_wrap_key, *r2.rk_wrap_key);
    }

    #[test]
    fn ml_kem_1024_seed_expansion_and_round_trip() {
        let bundle = UserSecretBundle::generate().expect("generate bundle");
        let ek_bytes = bundle.ml_kem_1024_public_key();
        assert_eq!(ek_bytes.len(), ML_KEM_1024_PUBLIC_KEY_LEN);
        assert_eq!(
            ek_bytes,
            ml_kem_1024_public_from_seed(&bundle.ml_kem_1024_seed)
        );

        let dk = bundle.ml_kem_1024_decapsulation_key();
        let ek_arr = ml_kem::array::Array::try_from(ek_bytes.as_slice()).expect("1568B ek");
        let ek = EncapsulationKey1024::new(&ek_arr).expect("valid ML-KEM-1024 ek");
        assert_eq!(ek.to_bytes().as_slice(), ek_bytes.as_slice());

        // Verify deterministic encapsulation + decapsulation round-trip against FIPS 203 dk.
        let m = ml_kem::B32::from([0x5au8; 32]);
        let (ct, ss_enc) = ek.encapsulate_deterministic(&m);
        assert_eq!(ct.as_slice().len(), ML_KEM_1024_CIPHERTEXT_LEN);
        assert_eq!(ss_enc.as_slice().len(), ML_KEM_1024_SHARED_KEY_LEN);
        let ss_dec = dk.decapsulate(&ct);
        assert_eq!(ss_enc, ss_dec);
    }

    #[test]
    fn enrollment_production_defaults_and_both_slots_unwrap() {
        let enrolled =
            generate_enrollment("usr_prod_1", "S3cur3-PQC-P@ssphrase!").expect("production enroll");
        assert_eq!(enrolled.user_id, "usr_prod_1");
        assert_eq!(enrolled.key_version, 1);
        assert_eq!(enrolled.kdf_params.alg, KDF_ALG_ARGON2ID);
        assert_eq!(enrolled.kdf_params.m_kib, DEFAULT_M_KIB);
        assert_eq!(enrolled.kdf_params.t, DEFAULT_T);
        assert_eq!(enrolled.kdf_params.p, DEFAULT_P);

        let salt = validate_kdf_params(&enrolled.kdf_params).expect("valid salt");
        let rec_salt = decode_b64url_exact::<KDF_SALT_LEN>(
            &enrolled.recovery_salt_b64,
            "recovery_salt_b64",
        )
        .expect("valid recovery salt");
        assert_ne!(
            enrolled.recovery_salt_b64, enrolled.kdf_params.salt_b64,
            "M8: fresh enrollment recovery_salt_b64 must be distinct from login salt"
        );
        assert_ne!(rec_salt, salt);
        let pw_keys =
            derive_password_keys("S3cur3-PQC-P@ssphrase!", "usr_prod_1", &enrolled.kdf_params)
                .expect("derive pw keys");
        assert_eq!(pw_keys.auth_pk_b64(), enrolled.auth_pk_b64);

        let bundle_from_pw = unwrap_and_verify_user_bundle(
            &pw_keys.key_wrap_key,
            "usr_prod_1",
            SLOT_PASSWORD,
            1,
            &enrolled.pw_wrapped_keys,
            &enrolled.ml_kem_1024_pk_b64,
            &enrolled.ml_dsa_87_pk_b64,
        )
        .expect("unwrap pw slot");

        let rk_from_display =
            parse_recovery_key(&enrolled.recovery_key_display).expect("parse display recovery key");
        let rk_from_b64 =
            parse_recovery_key(&enrolled.recovery_key_b64).expect("parse b64 recovery key");
        assert_eq!(*rk_from_display, *rk_from_b64);

        let rk_keys = derive_recovery_keys(&rk_from_display, "usr_prod_1", &rec_salt);
        assert_eq!(rk_keys.recovery_pk_b64(), enrolled.recovery_pk_b64);
        assert_ne!(
            derive_recovery_keys(&rk_from_display, "usr_prod_1", &salt).recovery_pk_b64(),
            enrolled.recovery_pk_b64
        );

        let bundle_from_rk = unwrap_and_verify_user_bundle(
            &rk_keys.rk_wrap_key,
            "usr_prod_1",
            SLOT_RECOVERY,
            1,
            &enrolled.recovery_wrapped_keys,
            &enrolled.ml_kem_1024_pk_b64,
            &enrolled.ml_dsa_87_pk_b64,
        )
        .expect("unwrap recovery slot");

        assert_eq!(bundle_from_pw, bundle_from_rk);
    }

    #[test]
    fn unwrap_rejects_pk_mismatch_slot_swap_wrong_user_and_tampering() {
        let params = default_test_kdf_params(test_salt(0x44));
        let enrolled =
            generate_enrollment_with_params("usr_x4", "hunter2-pqc", params).expect("enroll");
        let pw_keys =
            derive_password_keys("hunter2-pqc", "usr_x4", &enrolled.kdf_params).expect("derive");

        // Opus X4: server substitutes different ML-KEM-1024 PK -> MUST reject!
        let other_bundle = UserSecretBundle::generate().expect("other bundle");
        let wrong_kem_pk = encode_b64url(&other_bundle.ml_kem_1024_public_key());
        let wrong_dsa_pk = encode_b64url(&other_bundle.ml_dsa_87_public_key());

        assert!(
            unwrap_and_verify_user_bundle(
                &pw_keys.key_wrap_key,
                "usr_x4",
                SLOT_PASSWORD,
                1,
                &enrolled.pw_wrapped_keys,
                &wrong_kem_pk,
                &enrolled.ml_dsa_87_pk_b64,
            )
            .is_err()
        );
        // Opus X4: server substitutes different ML-DSA-87 PK -> MUST reject!
        assert!(
            unwrap_and_verify_user_bundle(
                &pw_keys.key_wrap_key,
                "usr_x4",
                SLOT_PASSWORD,
                1,
                &enrolled.pw_wrapped_keys,
                &enrolled.ml_kem_1024_pk_b64,
                &wrong_dsa_pk,
            )
            .is_err()
        );

        // Wrong user_id (AAD mismatch) rejected.
        assert!(
            unwrap_and_verify_user_bundle(
                &pw_keys.key_wrap_key,
                "usr_other",
                SLOT_PASSWORD,
                1,
                &enrolled.pw_wrapped_keys,
                &enrolled.ml_kem_1024_pk_b64,
                &enrolled.ml_dsa_87_pk_b64,
            )
            .is_err()
        );

        // Slot swap ("password" wrapped slot opened as "recovery") rejected.
        assert!(
            unwrap_and_verify_user_bundle(
                &pw_keys.key_wrap_key,
                "usr_x4",
                SLOT_RECOVERY,
                1,
                &enrolled.pw_wrapped_keys,
                &enrolled.ml_kem_1024_pk_b64,
                &enrolled.ml_dsa_87_pk_b64,
            )
            .is_err()
        );

        // Key version mismatch rejected.
        assert!(
            unwrap_and_verify_user_bundle(
                &pw_keys.key_wrap_key,
                "usr_x4",
                SLOT_PASSWORD,
                2,
                &enrolled.pw_wrapped_keys,
                &enrolled.ml_kem_1024_pk_b64,
                &enrolled.ml_dsa_87_pk_b64,
            )
            .is_err()
        );

        // Tampered ciphertext rejected.
        let mut tampered = enrolled.pw_wrapped_keys.clone();
        let mut ct_bytes = decode_b64url_vec(&tampered.ct_b64, "ct").unwrap();
        ct_bytes[0] ^= 0x01;
        tampered.ct_b64 = encode_b64url(&ct_bytes);
        assert!(
            unwrap_and_verify_user_bundle(
                &pw_keys.key_wrap_key,
                "usr_x4",
                SLOT_PASSWORD,
                1,
                &tampered,
                &enrolled.ml_kem_1024_pk_b64,
                &enrolled.ml_dsa_87_pk_b64,
            )
            .is_err()
        );
    }

    #[test]
    fn login_reauth_and_recovery_challenges_and_domain_separation() {
        let params = default_test_kdf_params(test_salt(0x55));
        let pw_keys = derive_password_keys("pw-challenge", "usr_ch", &params).expect("pw keys");
        let rk = [0x66u8; RECOVERY_KEY_LEN];
        let rk_keys = derive_recovery_keys(&rk, "usr_ch", &test_salt(0x55));

        let origin = "https://os.example.workers.dev";
        let challenge_id = "ch_0123456789abcdef";
        let nonce = [0x77u8; 32];

        // 1. Login challenge
        let login_sig = sign_login_challenge(
            &pw_keys.auth_sign_seed,
            origin,
            "usr_ch",
            challenge_id,
            &nonce,
        )
        .expect("sign login");
        assert_eq!(login_sig.len(), ML_DSA_87_SIGNATURE_LEN);
        assert!(verify_login_challenge(
            &pw_keys.auth_pk,
            origin,
            "usr_ch",
            challenge_id,
            &nonce,
            &login_sig
        ));
        // Wrong origin / user / challenge_id / nonce / key fail.
        assert!(!verify_login_challenge(
            &pw_keys.auth_pk,
            "https://evil.example",
            "usr_ch",
            challenge_id,
            &nonce,
            &login_sig
        ));
        assert!(!verify_login_challenge(
            &pw_keys.auth_pk,
            origin,
            "usr_other",
            challenge_id,
            &nonce,
            &login_sig
        ));
        assert!(!verify_login_challenge(
            &pw_keys.auth_pk,
            origin,
            "usr_ch",
            "ch_other",
            &nonce,
            &login_sig
        ));
        assert!(!verify_login_challenge(
            &pw_keys.auth_pk,
            origin,
            "usr_ch",
            challenge_id,
            &[0x78u8; 32],
            &login_sig
        ));
        assert!(!verify_login_challenge(
            &rk_keys.recovery_pk,
            origin,
            "usr_ch",
            challenge_id,
            &nonce,
            &login_sig
        ));

        // 2. Reauth challenge
        let payload_hash = sha384(b"{\"action\":\"rotate_key\"}");
        let reauth_sig = sign_reauth_challenge(
            &pw_keys.auth_sign_seed,
            origin,
            "usr_ch",
            "password_change",
            challenge_id,
            &nonce,
            &payload_hash,
        )
        .expect("sign reauth");
        assert!(verify_reauth_challenge(
            &pw_keys.auth_pk,
            origin,
            "usr_ch",
            "password_change",
            challenge_id,
            &nonce,
            &payload_hash,
            &reauth_sig
        ));
        assert!(!verify_reauth_challenge(
            &pw_keys.auth_pk,
            origin,
            "usr_ch",
            "delete_account",
            challenge_id,
            &nonce,
            &payload_hash,
            &reauth_sig
        ));
        assert!(!verify_reauth_challenge(
            &pw_keys.auth_pk,
            origin,
            "usr_ch",
            "password_change",
            challenge_id,
            &nonce,
            &sha384(b"tampered"),
            &reauth_sig
        ));
        // Cross-domain: login sig MUST NOT verify as reauth or vice versa.
        assert!(!verify_reauth_challenge(
            &pw_keys.auth_pk,
            origin,
            "usr_ch",
            "password_change",
            challenge_id,
            &nonce,
            &payload_hash,
            &login_sig
        ));

        // 3. Recovery challenge (bound to new_auth_pk, new_pw_wrapped, AND canonical new_kdf!)
        let new_auth_pk_hash = hash_auth_pk(&pw_keys.auth_pk).unwrap();
        let new_pw_wrapped_hash = sha384(b"wrapped-slot-canonical");
        let new_kdf_hash = hash_kdf_params(&params).unwrap();
        let rec_sig = sign_recovery_challenge(
            &rk_keys.recovery_sign_seed,
            origin,
            "usr_ch",
            challenge_id,
            &nonce,
            &new_auth_pk_hash,
            &new_pw_wrapped_hash,
            &new_kdf_hash,
        )
        .expect("sign recovery");
        assert!(verify_recovery_challenge(
            &rk_keys.recovery_pk,
            origin,
            "usr_ch",
            challenge_id,
            &nonce,
            &new_auth_pk_hash,
            &new_pw_wrapped_hash,
            &new_kdf_hash,
            &rec_sig
        ));
        assert!(!verify_recovery_challenge(
            &rk_keys.recovery_pk,
            origin,
            "usr_ch",
            challenge_id,
            &nonce,
            &sha384(b"wrong-pk"),
            &new_pw_wrapped_hash,
            &new_kdf_hash,
            &rec_sig
        ));
        assert!(!verify_recovery_challenge(
            &rk_keys.recovery_pk,
            origin,
            "usr_ch",
            challenge_id,
            &nonce,
            &new_auth_pk_hash,
            &sha384(b"wrong-wrapped"),
            &new_kdf_hash,
            &rec_sig
        ));
        // Codex M2: mutating new_kdf_sha384 MUST invalidate the recovery signature!
        let mut alt_kdf = params.clone();
        alt_kdf.t += 1;
        let alt_kdf_hash = hash_kdf_params(&alt_kdf).unwrap();
        assert_ne!(alt_kdf_hash, new_kdf_hash);
        assert!(!verify_recovery_challenge(
            &rk_keys.recovery_pk,
            origin,
            "usr_ch",
            challenge_id,
            &nonce,
            &new_auth_pk_hash,
            &new_pw_wrapped_hash,
            &alt_kdf_hash,
            &rec_sig
        ));
    }

    #[test]
    fn recovery_and_password_change_rewrap_flow_preserves_user_bundle() {
        let salt1 = test_salt(0x81);
        let params1 = default_test_kdf_params(salt1);
        let enrolled =
            generate_enrollment_with_params("usr_rec", "old-password", params1).expect("enroll");
        let kdf1_json = serde_json::to_string(&enrolled.kdf_params).unwrap();
        let pw_slot1_json = serde_json::to_string(&enrolled.pw_wrapped_keys).unwrap();
        let rk_slot1_json = serde_json::to_string(&enrolled.recovery_wrapped_keys).unwrap();

        // JSON login helper round-trip
        let nonce = [0x99u8; 32];
        let nonce_b64 = encode_b64url(&nonce);
        let login_out_json = sign_login_challenge_json(
            "old-password",
            "usr_rec",
            &kdf1_json,
            "https://os.local",
            "ch_login_1",
            &nonce_b64,
        )
        .expect("json login sign");
        let login_out: SignedChallengeOutput = serde_json::from_str(&login_out_json).unwrap();
        let auth_pk1 = decode_b64url_vec(&enrolled.auth_pk_b64, "auth_pk").unwrap();
        let login_sig = decode_b64url_vec(&login_out.signature_b64, "sig").unwrap();
        assert!(verify_login_challenge(
            &auth_pk1,
            "https://os.local",
            "usr_rec",
            "ch_login_1",
            &nonce,
            &login_sig
        ));

        // Unwrap via JSON adapter
        let unwrapped_json = unwrap_user_keys_json(
            "old-password",
            "usr_rec",
            &kdf1_json,
            &pw_slot1_json,
            SLOT_PASSWORD,
            1,
            &enrolled.ml_kem_1024_pk_b64,
            &enrolled.ml_dsa_87_pk_b64,
        )
        .expect("json unwrap");
        let unwrapped: UnwrappedUserKeysOutput = serde_json::from_str(&unwrapped_json).unwrap();
        assert_eq!(unwrapped.ml_kem_1024_pk_b64, enrolled.ml_kem_1024_pk_b64);
        assert_eq!(unwrapped.ml_dsa_87_pk_b64, enrolled.ml_dsa_87_pk_b64);

        // Recovery password reset using formatted recovery key display string
        let params2 = default_test_kdf_params(test_salt(0x82));
        let rewrap_json = rewrap_for_password_change_json_with_params(
            &enrolled.recovery_key_display,
            SLOT_RECOVERY,
            "usr_rec",
            &enrolled.recovery_salt_b64,
            &rk_slot1_json,
            1,
            &enrolled.ml_kem_1024_pk_b64,
            &enrolled.ml_dsa_87_pk_b64,
            "brand-new-password",
            params2,
        )
        .expect("recovery rewrap");
        let rewrapped: PasswordChangeRewrapOutput = serde_json::from_str(&rewrap_json).unwrap();
        assert_ne!(rewrapped.new_auth_pk_b64, enrolled.auth_pk_b64);

        // Sign recovery challenge bound to new_auth_pk & new_pw_wrapped (using differently-ordered JSON!)
        let reordered_wrapped_json = format!(
            "{{\"ct_b64\":\"{}\",\"nonce_b64\":\"{}\",\"key_version\":{},\"alg\":\"{}\",\"v\":{}}}",
            rewrapped.new_pw_wrapped_keys.ct_b64,
            rewrapped.new_pw_wrapped_keys.nonce_b64,
            rewrapped.new_pw_wrapped_keys.key_version,
            rewrapped.new_pw_wrapped_keys.alg,
            rewrapped.new_pw_wrapped_keys.v
        );
        let kdf2_json = serde_json::to_string(&rewrapped.new_kdf_params).unwrap();
        let rec_out_json = sign_recovery_challenge_json(
            &enrolled.recovery_key_display,
            "usr_rec",
            &enrolled.recovery_salt_b64,
            "https://os.local",
            "ch_rec_1",
            &nonce_b64,
            &rewrapped.new_auth_pk_b64,
            &reordered_wrapped_json,
            &kdf2_json,
        )
        .expect("json recovery sign");
        let rec_out: SignedRecoveryOutput = serde_json::from_str(&rec_out_json).unwrap();
        assert_eq!(
            rec_out.new_pw_wrapped_sha384_b64,
            rewrapped.new_pw_wrapped_sha384_b64
        );
        assert_eq!(rec_out.new_kdf_sha384_b64, rewrapped.new_kdf_sha384_b64);

        let rec_pk = decode_b64url_vec(&enrolled.recovery_pk_b64, "rec_pk").unwrap();
        let rec_sig = decode_b64url_vec(&rec_out.signature_b64, "rec_sig").unwrap();
        let new_auth_pk_bytes = decode_b64url_vec(&rewrapped.new_auth_pk_b64, "new_auth_pk").unwrap();
        assert!(verify_recovery_challenge(
            &rec_pk,
            "https://os.local",
            "usr_rec",
            "ch_rec_1",
            &nonce,
            &hash_auth_pk(&new_auth_pk_bytes).unwrap(),
            &hash_wrapped_key_slot(&rewrapped.new_pw_wrapped_keys).unwrap(),
            &hash_kdf_params(&rewrapped.new_kdf_params).unwrap(),
            &rec_sig
        ));

        // Codex M2: password_change_payload_sha384 commits to new_kdf!
        let pw_change_digest = password_change_payload_sha384(
            &new_auth_pk_bytes,
            &rewrapped.new_kdf_params,
            &rewrapped.new_pw_wrapped_keys,
        )
        .unwrap();
        assert_eq!(
            encode_b64url(&pw_change_digest),
            rewrapped.password_change_payload_sha384_b64
        );
        let mut tampered_kdf = rewrapped.new_kdf_params.clone();
        tampered_kdf.salt_b64 = encode_b64url(&test_salt(0x83));
        assert_ne!(
            password_change_payload_sha384(
                &new_auth_pk_bytes,
                &tampered_kdf,
                &rewrapped.new_pw_wrapped_keys,
            )
            .unwrap(),
            pw_change_digest
        );

        // New password unwraps to IDENTICAL underlying ML-KEM-1024 & ML-DSA-87 seeds!
        let pw_slot2_json = serde_json::to_string(&rewrapped.new_pw_wrapped_keys).unwrap();
        let unwrapped2_json = unwrap_user_keys_json(
            "brand-new-password",
            "usr_rec",
            &kdf2_json,
            &pw_slot2_json,
            SLOT_PASSWORD,
            1,
            &enrolled.ml_kem_1024_pk_b64,
            &enrolled.ml_dsa_87_pk_b64,
        )
        .expect("unwrap after reset");
        let unwrapped2: UnwrappedUserKeysOutput = serde_json::from_str(&unwrapped2_json).unwrap();
        assert_eq!(unwrapped2.ml_kem_1024_seed_b64, unwrapped.ml_kem_1024_seed_b64);
        assert_eq!(unwrapped2.ml_dsa_87_seed_b64, unwrapped.ml_dsa_87_seed_b64);
    }

    #[test]
    fn rfc9964_sa_keypair_and_empty_context_jws() {
        let kp = generate_sa_keypair().expect("generate sa keypair");
        assert_eq!(kp.public_jwk.kty, "AKP");
        assert_eq!(kp.public_jwk.alg, "ML-DSA-87");
        assert_eq!(kp.kid.len(), 96);
        assert_eq!(kp.kid, kp.public_jwk.kid);
        assert_eq!(kp.kid, kp.private_jwk.kid);

        let pk_bytes = validate_sa_public_jwk(&kp.public_jwk).expect("valid public JWK");
        assert_eq!(pk_bytes.len(), ML_DSA_87_PUBLIC_KEY_LEN);
        assert_eq!(
            decode_b64url_vec(&kp.kem_public_key_b64, "kem_pk")
                .unwrap()
                .len(),
            ML_KEM_1024_PUBLIC_KEY_LEN
        );
        assert_eq!(
            decode_b64url_vec(&kp.kem_seed_b64, "kem_seed")
                .unwrap()
                .len(),
            ML_KEM_1024_SEED_LEN
        );

        // Verify exact JSON field names ("pub" / "priv") per RFC 9964.
        let pub_val = serde_json::to_value(&kp.public_jwk).unwrap();
        assert_eq!(pub_val["kty"], "AKP");
        assert_eq!(pub_val["alg"], "ML-DSA-87");
        assert!(pub_val.get("pub").is_some());
        assert!(pub_val.get("priv").is_none());

        let priv_val = serde_json::to_value(&kp.private_jwk).unwrap();
        assert!(priv_val.get("priv").is_some());

        // Sign & verify compact SA JWT with EMPTY context b"" per RFC 9964.
        let jwt = sign_sa_jwt(
            &kp.private_jwk,
            r#"{"iss":"sa@acme.sa.os","sub":"sa:acme:ci","aud":"https://os.local","exp":2000000000}"#,
        )
        .expect("sign sa jwt");
        let parts: Vec<&str> = jwt.split('.').collect();
        assert_eq!(parts.len(), 3);
        let signing_input = format!("{}.{}", parts[0], parts[1]);
        assert!(verify_jws_ml_dsa_87(
            &kp.public_jwk.pub_b64,
            &signing_input,
            parts[2]
        ));

        // Empty-context JWS signature MUST NOT validate under a non-empty FIPS 204 context.
        let raw_sig = decode_b64url_vec(parts[2], "sig").unwrap();
        assert!(!verify_ml_dsa_87(
            &pk_bytes,
            signing_input.as_bytes(),
            CTX_LOGIN,
            &raw_sig
        ));

        // Non-empty-context signature MUST NOT validate as RFC 9964 JWS.
        let seed_bytes = decode_b64url_exact::<ML_DSA_87_SEED_LEN>(&kp.private_jwk.priv_b64, "priv")
            .unwrap();
        let non_empty_ctx_sig =
            sign_ml_dsa_87(&seed_bytes, signing_input.as_bytes(), CTX_LOGIN).unwrap();
        assert!(!verify_jws_ml_dsa_87(
            &kp.public_jwk.pub_b64,
            &signing_input,
            &encode_b64url(&non_empty_ctx_sig)
        ));

        // Reject padded base64url, tampered input, wrong length.
        assert!(!verify_jws_ml_dsa_87(
            &format!("{}=", kp.public_jwk.pub_b64),
            &signing_input,
            parts[2]
        ));
        assert!(!verify_jws_ml_dsa_87(
            &kp.public_jwk.pub_b64,
            &format!("{signing_input}x"),
            parts[2]
        ));
        assert!(!verify_jws_ml_dsa_87(
            &kp.public_jwk.pub_b64,
            &signing_input,
            &format!("{}=", parts[2])
        ));

        // validate_sa_public_jwk rejects tampered kid or alg.
        let mut bad_kid = kp.public_jwk.clone();
        bad_kid.kid = "0".repeat(96);
        assert!(validate_sa_public_jwk(&bad_kid).is_err());
        let mut bad_kty = kp.public_jwk.clone();
        bad_kty.kty = "OKP".to_string();
        assert!(validate_sa_public_jwk(&bad_kty).is_err());
    }

    #[test]
    fn server_at_rest_aead_round_trip_and_tamper_rejections() {
        let secret = b"worker-session-secret-32-bytes-minimum!";
        let plaintext = br#"{"v":3,"alg":"AES-256-GCM","key_version":1}"#;

        let sealed1 =
            seal_at_rest(secret, "usr_42", SLOT_PASSWORD, plaintext).expect("seal_at_rest 1");
        let sealed2 =
            seal_at_rest(secret, "usr_42", SLOT_PASSWORD, plaintext).expect("seal_at_rest 2");
        assert!(sealed1.starts_with("v3."));
        // Fresh random nonce ensures distinct envelopes.
        assert_ne!(sealed1, sealed2);

        let opened = open_at_rest(secret, "usr_42", SLOT_PASSWORD, &sealed1).expect("open_at_rest");
        assert_eq!(opened.as_slice(), plaintext);

        // Wrong secret, wrong user_id, slot swap, tampered version, tampered ct all fail.
        assert!(open_at_rest(b"wrong-secret", "usr_42", SLOT_PASSWORD, &sealed1).is_err());
        assert!(open_at_rest(secret, "usr_43", SLOT_PASSWORD, &sealed1).is_err());
        assert!(open_at_rest(secret, "usr_42", SLOT_RECOVERY, &sealed1).is_err());
        assert!(open_at_rest(secret, "usr_42", SLOT_PASSWORD, &sealed1.replacen("v3.", "v2.", 1)).is_err());
        assert!(open_at_rest(secret, "usr_42", SLOT_PASSWORD, &format!("{sealed1}.extra")).is_err());

        // Flip a byte in ciphertext.
        let mut parts: Vec<String> = sealed1.split('.').map(str::to_string).collect();
        let mut ct = decode_b64url_vec(&parts[2], "ct").unwrap();
        ct[0] ^= 0x80;
        parts[2] = encode_b64url(&ct);
        let tampered = parts.join(".");
        assert!(open_at_rest(secret, "usr_42", SLOT_PASSWORD, &tampered).is_err());

        // Empty inputs rejected.
        assert!(seal_at_rest(b"", "usr_42", SLOT_PASSWORD, plaintext).is_err());
        assert!(seal_at_rest(secret, "", SLOT_PASSWORD, plaintext).is_err());
        assert!(seal_at_rest(secret, "usr_42", "", plaintext).is_err());
    }

    #[test]
    fn debug_formatting_redacts_all_secrets() {
        let params = default_test_kdf_params(test_salt(0xaa));
        let enrolled =
            generate_enrollment_with_params("usr_dbg", "secret-pass", params).expect("enroll");
        let dbg_enrolled = format!("{enrolled:?}");
        assert!(!dbg_enrolled.contains(&enrolled.recovery_key_b64));
        assert!(!dbg_enrolled.contains(&enrolled.recovery_key_display));

        let pw_keys =
            derive_password_keys("secret-pass", "usr_dbg", &enrolled.kdf_params).expect("derive");
        assert!(format!("{pw_keys:?}").contains("<redacted>"));

        let rk = parse_recovery_key(&enrolled.recovery_key_b64).unwrap();
        let rk_keys = derive_recovery_keys(&rk, "usr_dbg", &test_salt(0xaa));
        assert!(format!("{rk_keys:?}").contains("<redacted>"));

        let bundle = UserSecretBundle::generate().unwrap();
        assert!(format!("{bundle:?}").contains("<redacted>"));

        let sa_kp = generate_sa_keypair().unwrap();
        let dbg_sa = format!("{sa_kp:?}");
        assert!(!dbg_sa.contains(&sa_kp.private_jwk.priv_b64));
        assert!(!dbg_sa.contains(&sa_kp.kem_seed_b64));
    }

    #[test]
    fn recovery_key_format_and_parse_edge_cases() {
        let key: [u8; RECOVERY_KEY_LEN] = core::array::from_fn(|i| (i as u8).wrapping_mul(17));
        let display = format_recovery_key(&key);
        assert_eq!(display.len(), 71);
        assert_eq!(display.split('-').count(), 8);
        assert!(display.split('-').all(|g| g.len() == 8));

        assert_eq!(*parse_recovery_key(&display).unwrap(), key);
        assert_eq!(
            *parse_recovery_key(&format!("  {} \n", display.to_ascii_lowercase())).unwrap(),
            key
        );
        assert_eq!(*parse_recovery_key(&display.replace('-', " ")).unwrap(), key);
        assert_eq!(*parse_recovery_key(&encode_b64url(&key)).unwrap(), key);

        // Reject invalid recovery keys.
        assert!(parse_recovery_key("").is_err());
        assert!(parse_recovery_key(&display[..display.len() - 2]).is_err());
        assert!(parse_recovery_key(&format!("{display}00")).is_err());
        assert!(parse_recovery_key(&format!("{}=", encode_b64url(&key))).is_err());
        assert!(parse_recovery_key("ZZZZ-not-hex").is_err());
    }

    #[test]
    fn reauth_json_adapter_jws_rejections_and_context_limits() {
        let params = default_test_kdf_params(test_salt(0xbb));
        let enrolled =
            generate_enrollment_with_params("usr_edge", "edge-pass", params).expect("enroll");
        let kdf_json = serde_json::to_string(&enrolled.kdf_params).unwrap();
        let nonce = [0x42u8; 32];
        let payload = br#"{"op":"rotate_recovery_key"}"#;

        let reauth_json = sign_reauth_challenge_json(
            "edge-pass",
            "usr_edge",
            &kdf_json,
            "https://os.local",
            "rotate_recovery",
            "ch_reauth_1",
            &encode_b64url(&nonce),
            payload,
        )
        .expect("reauth json");
        let reauth: SignedReauthOutput = serde_json::from_str(&reauth_json).unwrap();
        let auth_pk = decode_b64url_vec(&enrolled.auth_pk_b64, "pk").unwrap();
        let sig = decode_b64url_vec(&reauth.signature_b64, "sig").unwrap();
        let expected_hash = sha384(payload);
        assert_eq!(reauth.payload_sha384_b64, encode_b64url(&expected_hash));
        assert!(verify_reauth_challenge(
            &auth_pk,
            "https://os.local",
            "usr_edge",
            "rotate_recovery",
            "ch_reauth_1",
            &nonce,
            &expected_hash,
            &sig
        ));

        // Rewrap recovery slot with fresh recovery key.
        let bundle = unwrap_slot_from_json(
            "edge-pass",
            "usr_edge",
            &kdf_json,
            &serde_json::to_string(&enrolled.pw_wrapped_keys).unwrap(),
            SLOT_PASSWORD,
            1,
            &enrolled.ml_kem_1024_pk_b64,
            &enrolled.ml_dsa_87_pk_b64,
        )
        .unwrap();
        let new_rk = [0xcdu8; RECOVERY_KEY_LEN];
        let new_rk_salt = test_salt(0xce);
        let (new_rk_pk_b64, new_rk_slot) =
            rewrap_recovery_slot(&new_rk, "usr_edge", &new_rk_salt, 1, &bundle).unwrap();
        assert_ne!(new_rk_pk_b64, enrolled.recovery_pk_b64);
        let unwrapped_rk = unwrap_slot_from_json(
            &format_recovery_key(&new_rk),
            "usr_edge",
            &encode_b64url(&new_rk_salt),
            &serde_json::to_string(&new_rk_slot).unwrap(),
            SLOT_RECOVERY,
            1,
            &enrolled.ml_kem_1024_pk_b64,
            &enrolled.ml_dsa_87_pk_b64,
        )
        .unwrap();
        assert_eq!(unwrapped_rk, bundle);

        // sign_jws_ml_dsa_87 rejects dot smuggling and non-base64url inputs.
        let kp = generate_sa_keypair().unwrap();
        assert!(sign_jws_ml_dsa_87(&kp.private_jwk.priv_b64, "abc.def", "e30").is_err());
        assert!(sign_jws_ml_dsa_87(&kp.private_jwk.priv_b64, "", "e30").is_err());
        assert!(sign_jws_ml_dsa_87(&kp.private_jwk.priv_b64, "e30=", "e30").is_err());

        // sign_sa_jwt rejects mismatched pub/priv and non-object payload.
        assert!(sign_sa_jwt(&kp.private_jwk, "[1,2,3]").is_err());
        let mut tampered_jwk = kp.private_jwk.clone();
        tampered_jwk.kid = "f".repeat(96);
        assert!(sign_sa_jwt(&tampered_jwk, r#"{"sub":"x"}"#).is_err());

        // FIPS 204 context > 255 bytes rejected.
        let seed = [0x11u8; ML_DSA_87_SEED_LEN];
        assert!(sign_ml_dsa_87(&seed, b"msg", &[b'x'; 256]).is_err());
        assert!(!verify_ml_dsa_87(&auth_pk, b"msg", &[b'x'; 256], &sig));
    }

    #[test]
    fn recovery_unlock_and_identity_rotation_roundtrip() {
        let salt = test_salt(0xd4);
        let params = default_test_kdf_params(salt);
        let enrolled =
            generate_enrollment_with_params("usr_rot", "rot-pass-1", params).expect("enroll");
        assert_ne!(enrolled.recovery_salt_b64, enrolled.kdf_params.salt_b64);
        let mut rec_kdf = enrolled.kdf_params.clone();
        rec_kdf.salt_b64 = enrolled.recovery_salt_b64.clone();
        let rec_kdf_json = serde_json::to_string(&rec_kdf).unwrap();
        let nonce = [0x5eu8; 32];
        let nonce_b64 = encode_b64url(&nonce);

        // Recovery unlock challenge via JSON adapter (both raw salt & KdfParams JSON accepted).
        let unlock_from_salt = sign_recovery_unlock_challenge_json(
            &enrolled.recovery_key_display,
            "usr_rot",
            &enrolled.recovery_salt_b64,
            "https://os.local",
            "ch_unlock_1",
            &nonce_b64,
        )
        .expect("unlock from salt");
        let unlock_from_kdf = sign_recovery_unlock_challenge_json(
            &enrolled.recovery_key_b64,
            "usr_rot",
            &rec_kdf_json,
            "https://os.local",
            "ch_unlock_1",
            &nonce_b64,
        )
        .expect("unlock from kdf json");
        assert_eq!(unlock_from_salt, unlock_from_kdf);

        let parsed: SignedRecoveryUnlockOutput = serde_json::from_str(&unlock_from_salt).unwrap();
        assert_eq!(parsed.recovery_pk_b64, enrolled.recovery_pk_b64);
        let rk_pk = decode_b64url_vec(&enrolled.recovery_pk_b64, "rk_pk").unwrap();
        let sig = decode_b64url_vec(&parsed.signature_b64, "sig").unwrap();
        assert!(verify_recovery_unlock_challenge(
            &rk_pk,
            "https://os.local",
            "usr_rot",
            "ch_unlock_1",
            &nonce,
            &sig
        ));
        // Matches worker-side `verify_reauth_challenge(..., "recover_unlock", ..., &sha384(b""), sig)` byte-for-byte.
        assert!(verify_reauth_challenge(
            &rk_pk,
            "https://os.local",
            "usr_rot",
            ACTION_RECOVER_UNLOCK,
            "ch_unlock_1",
            &nonce,
            &sha384(b""),
            &sig
        ));
        // Wrong origin or password auth_pk must fail.
        let auth_pk = decode_b64url_vec(&enrolled.auth_pk_b64, "auth_pk").unwrap();
        assert!(!verify_recovery_unlock_challenge(
            &auth_pk,
            "https://os.local",
            "usr_rot",
            "ch_unlock_1",
            &nonce,
            &sig
        ));
        assert!(!verify_recovery_unlock_challenge(
            &rk_pk,
            "https://evil.local",
            "usr_rot",
            "ch_unlock_1",
            &nonce,
            &sig
        ));

        // Rotate identity to key_version = 2 and verify both slots unwrap to the new bundle.
        assert!(generate_rotated_identity(
            "usr_rot",
            "rot-pass-1",
            &enrolled.recovery_key_display,
            &enrolled.kdf_params,
            &enrolled.recovery_salt_b64,
            1
        )
        .is_err());
        // Codex H2: empty recovery_salt_b64 MUST be rejected (never silently fall back to pw_salt)!
        assert!(generate_rotated_identity(
            "usr_rot",
            "rot-pass-1",
            &enrolled.recovery_key_display,
            &enrolled.kdf_params,
            "",
            2
        )
        .is_err());
        let (rotated, rotated_bundle) = generate_rotated_identity_with_bundle(
            "usr_rot",
            "rot-pass-1",
            &enrolled.recovery_key_display,
            &enrolled.kdf_params,
            &enrolled.recovery_salt_b64,
            2,
        )
        .expect("rotate identity");
        assert_eq!(rotated.new_key_version, 2);
        assert_ne!(rotated.ml_kem_1024_pk_b64, enrolled.ml_kem_1024_pk_b64);
        assert_ne!(rotated.ml_dsa_87_pk_b64, enrolled.ml_dsa_87_pk_b64);

        // Codex H4: raw 96-byte bundle verification and PK derivation without seed strings.
        let raw_bundle = rotated_bundle.to_bytes();
        assert!(verify_bundle_bytes_against_public_keys(
            raw_bundle.as_slice(),
            &rotated.ml_kem_1024_pk_b64,
            &rotated.ml_dsa_87_pk_b64,
        )
        .unwrap());
        assert!(!verify_bundle_bytes_against_public_keys(
            raw_bundle.as_slice(),
            &enrolled.ml_kem_1024_pk_b64,
            &rotated.ml_dsa_87_pk_b64,
        )
        .unwrap());
        assert_eq!(
            derive_public_keys_from_bundle_bytes(raw_bundle.as_slice()).unwrap(),
            (
                rotated.ml_kem_1024_pk_b64.clone(),
                rotated.ml_dsa_87_pk_b64.clone()
            )
        );

        // Codex H2: rotate_identity recovery-key proof-of-possession round-trip & mismatch checks.
        let payload_sha384 =
            decode_b64url_exact::<SHA384_LEN>(&rotated.payload_sha384_b64, "payload_sha384")
                .unwrap();
        assert_eq!(
            payload_sha384,
            rotate_identity_payload_sha384(
                2,
                &decode_b64url_vec(&rotated.ml_kem_1024_pk_b64, "kem").unwrap(),
                &decode_b64url_vec(&rotated.ml_dsa_87_pk_b64, "dsa").unwrap(),
                &rotated.pw_wrapped_keys,
                &rotated.recovery_wrapped_keys,
            )
            .unwrap()
        );
        let rot_rk_sig = sign_rotate_identity_recovery_proof(
            &enrolled.recovery_key_display,
            "usr_rot",
            &enrolled.recovery_salt_b64,
            "https://os.local",
            "ch_rot_1",
            &nonce,
            &payload_sha384,
        )
        .expect("sign rotate recovery proof");
        assert!(verify_rotate_identity_recovery_proof(
            &rk_pk,
            "https://os.local",
            "usr_rot",
            "ch_rot_1",
            &nonce,
            &payload_sha384,
            &rot_rk_sig,
        ));
        assert!(!verify_rotate_identity_recovery_proof(
            &auth_pk,
            "https://os.local",
            "usr_rot",
            "ch_rot_1",
            &nonce,
            &payload_sha384,
            &rot_rk_sig,
        ));
        assert!(!verify_rotate_identity_recovery_proof(
            &rk_pk,
            "https://os.local",
            "usr_rot",
            "ch_rot_1",
            &nonce,
            &sha384(b"tampered-rot"),
            &rot_rk_sig,
        ));
        assert!(sign_rotate_identity_recovery_proof(
            &enrolled.recovery_key_display,
            "usr_rot",
            "",
            "https://os.local",
            "ch_rot_1",
            &nonce,
            &payload_sha384,
        )
        .is_err());
        let rot_rk_json = sign_rotate_identity_recovery_proof_json(
            &enrolled.recovery_key_display,
            "usr_rot",
            &enrolled.recovery_salt_b64,
            "https://os.local",
            "ch_rot_1",
            &nonce_b64,
            &rotated.payload_sha384_b64,
        )
        .unwrap();
        let parsed_rot_rk: SignedRotateIdentityRecoveryProofOutput =
            serde_json::from_str(&rot_rk_json).unwrap();
        assert_eq!(parsed_rot_rk.recovery_pk_b64, enrolled.recovery_pk_b64);
        assert_eq!(
            decode_b64url_vec(&parsed_rot_rk.signature_b64, "sig").unwrap(),
            rot_rk_sig
        );

        let pw_keys =
            derive_password_keys("rot-pass-1", "usr_rot", &enrolled.kdf_params).unwrap();
        let rk = parse_recovery_key(&enrolled.recovery_key_display).unwrap();
        let rec_salt =
            decode_b64url_exact::<KDF_SALT_LEN>(&enrolled.recovery_salt_b64, "rec_salt").unwrap();
        let rk_keys = derive_recovery_keys(&rk, "usr_rot", &rec_salt);
        let b_pw = unwrap_and_verify_user_bundle(
            &pw_keys.key_wrap_key,
            "usr_rot",
            SLOT_PASSWORD,
            2,
            &rotated.pw_wrapped_keys,
            &rotated.ml_kem_1024_pk_b64,
            &rotated.ml_dsa_87_pk_b64,
        )
        .expect("unwrap rotated pw");
        let b_rk = unwrap_and_verify_user_bundle(
            &rk_keys.rk_wrap_key,
            "usr_rot",
            SLOT_RECOVERY,
            2,
            &rotated.recovery_wrapped_keys,
            &rotated.ml_kem_1024_pk_b64,
            &rotated.ml_dsa_87_pk_b64,
        )
        .expect("unwrap rotated rk");
        assert_eq!(b_pw, b_rk);
        assert_eq!(b_pw, rotated_bundle);
    }

    #[test]
    fn owned_raw_bundle_bytes_apis_verify_derive_rewrap_and_zeroize() {
        let bundle = UserSecretBundle::generate().unwrap();
        let raw = bundle.to_bytes();
        let kem_pk_b64 = encode_b64url(&bundle.ml_kem_1024_public_key());
        let dsa_pk_b64 = encode_b64url(&bundle.ml_dsa_87_public_key());

        assert!(
            verify_owned_bundle_bytes_against_public_keys(
                raw.to_vec(),
                &kem_pk_b64,
                &dsa_pk_b64,
            )
            .unwrap()
        );
        let mut wrong_raw = raw.to_vec();
        wrong_raw[0] ^= 0xff;
        assert!(
            !verify_owned_bundle_bytes_against_public_keys(
                wrong_raw,
                &kem_pk_b64,
                &dsa_pk_b64,
            )
            .unwrap()
        );
        assert!(
            verify_owned_bundle_bytes_against_public_keys(
                vec![0xAA; 16],
                &kem_pk_b64,
                &dsa_pk_b64,
            )
            .is_err()
        );

        let (derived_kem, derived_dsa) =
            derive_public_keys_from_owned_bundle_bytes(raw.to_vec()).unwrap();
        assert_eq!(derived_kem, kem_pk_b64);
        assert_eq!(derived_dsa, dsa_pk_b64);
        assert!(derive_public_keys_from_owned_bundle_bytes(vec![0xBB; 10]).is_err());

        let new_kdf = default_test_kdf_params(test_salt(0x55));
        let rewrapped = rewrap_owned_bundle_bytes_for_new_password(
            "usr_owned_zeroize",
            1,
            raw.to_vec(),
            "new-secret-pw",
            new_kdf.clone(),
        )
        .unwrap();
        let pw_keys = derive_password_keys("new-secret-pw", "usr_owned_zeroize", &new_kdf).unwrap();
        let unwrapped = unwrap_and_verify_user_bundle(
            &pw_keys.key_wrap_key,
            "usr_owned_zeroize",
            SLOT_PASSWORD,
            1,
            &rewrapped.new_pw_wrapped_keys,
            &kem_pk_b64,
            &dsa_pk_b64,
        )
        .unwrap();
        assert_eq!(unwrapped, bundle);
    }

    #[test]
    fn m13_bounded_b64url_and_recovery_key_reject_oversized_inputs_before_decode() {
        // Exact encoded-length check rejects oversized strings without allocating.
        let huge_b64 = "A".repeat(1024 * 1024);
        assert!(decode_b64url_exact::<32>(&huge_b64, "salt").is_err());
        assert!(decode_b64url_exact_secret::<32>(&huge_b64, "seed").is_err());
        assert!(decode_b64url_bounded(&huge_b64, 64, "nonce").is_err());

        // parse_recovery_key rejects huge whitespace/hyphen/hex payloads up front.
        assert!(parse_recovery_key(&"-".repeat(MAX_RECOVERY_KEY_INPUT_LEN + 1)).is_err());
        assert!(parse_recovery_key(&"A".repeat(MAX_RECOVERY_KEY_INPUT_LEN + 1)).is_err());
        assert!(parse_recovery_key(&"0".repeat(RECOVERY_KEY_LEN * 2 + 2)).is_err());

        // Valid 43-char base64url and formatted hex still round-trip cleanly.
        let rk = [0x5Au8; RECOVERY_KEY_LEN];
        let b64 = encode_b64url(&rk);
        let display = format_recovery_key(&rk);
        assert_eq!(*parse_recovery_key(&b64).unwrap(), rk);
        assert_eq!(*parse_recovery_key(&display).unwrap(), rk);

        // open_at_rest & seal_at_rest reject oversized ciphertexts/plaintexts.
        let secret = b"0123456789abcdef0123456789abcdef";
        assert!(seal_at_rest(secret, "usr_1", SLOT_PASSWORD, &vec![0u8; AT_REST_MAX_PLAINTEXT_LEN + 1]).is_err());
        let valid_nonce = encode_b64url(&[0u8; AES_GCM_NONCE_LEN]);
        let oversized_sealed = format!(
            "{AT_REST_VERSION_TAG}.{valid_nonce}.{}",
            "A".repeat(b64url_nopad_encoded_len(AT_REST_MAX_CIPHERTEXT_LEN) + 4)
        );
        assert!(open_at_rest(secret, "usr_1", SLOT_PASSWORD, &oversized_sealed).is_err());

        // verify_jws_ml_dsa_87 & sign_jws_ml_dsa_87 reject oversized inputs.
        assert!(!verify_jws_ml_dsa_87(&huge_b64, "a.b", &huge_b64));
        let seed_b64 = encode_b64url(&[0x33u8; ML_DSA_87_SEED_LEN]);
        let oversized_hdr = "A".repeat(b64url_nopad_encoded_len(MAX_JWS_PROTECTED_LEN) + 4);
        assert!(sign_jws_ml_dsa_87(&seed_b64, &oversized_hdr, "e30").is_err());
        let oversized_pay = "A".repeat(b64url_nopad_encoded_len(MAX_JWS_PAYLOAD_LEN) + 4);
        assert!(sign_jws_ml_dsa_87(&seed_b64, "e30", &oversized_pay).is_err());

        // LUKS2 PQC token parser rejects oversized cred_b64 before base64 decode.
        let oversized_cred_b64 = "A".repeat(b64url_nopad_encoded_len(CRED_MAX_BLOB_LEN) + 4);
        let token_val = serde_json::json!({
            "type": LUKS2_PQC_TOKEN_TYPE,
            "keyslots": ["0"],
            "pqc_cred_version": 1,
            "alg": CRED_KEY_ID_ALG,
            "key_id_hex": "0".repeat(SHA384_LEN * 2),
            "cred_b64": oversized_cred_b64,
        });
        assert!(inspect_luks2_pqc_token(&token_val).is_err());
    }
}
