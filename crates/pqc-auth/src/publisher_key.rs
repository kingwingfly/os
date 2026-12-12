//! Dual-algorithm (`ML-DSA-87` + `SLH-DSA-SHA2-256s`) Publisher Keypairs and signed,
//! key-committed `ML-KEM-1024` owner-wrapped envelopes ([`PublisherKeyWrapV1`], Phase 2 `#133`).
//!
//! Security invariants:
//! - Leaves [`crate::UserSecretBundle`] (`96 B`) completely untouched.
//! - Keeps `SLH-DSA-SHA2-256s` signing strictly inside `crates/pqc-auth` (`dist/pqc_auth_bg.wasm`),
//!   never inside `os-client-kernel` normal dependencies.
//! - Plaintext [`PublisherKeyBundle`] (`128 B`) and all KEM shared secrets, KEKs, commit keys,
//!   and seeds are wrapped in `Zeroizing` / `ZeroizeOnDrop`.
//! - Signature verification executes strictly BEFORE expanding `recipient_kem_seed` or calling
//!   `ML-KEM-1024` decapsulation.
//! - KID derivation matches the frozen Phase 2 contract (`#994` §3):
//!   - `dsa_kid_hex = key_id_hex("ml-dsa-87", &ml_dsa_87_pk)` (length-prefixed `SHA-384`)
//!   - `slh_kid_hex = key_id_hex("slh-dsa-sha2-256s", &slh_dsa_pk)` (length-prefixed `SHA-384`)
//!   - `granter_dsa_kid_hex = key_id_hex("ml-dsa-87", &granter_vk)` (length-prefixed `SHA-384`)
//!   - `recipient_kem_kid_hex = hex(SHA-384(ml_kem_1024_pk))` (raw `SHA-384`, matching `DekWrapV2`)

use crate::{
    AES_GCM_NONCE_LEN, AES_GCM_TAG_LEN, MAX_ML_DSA_CONTEXT_LEN, ML_DSA_87_PUBLIC_KEY_LEN,
    ML_DSA_87_SEED_LEN, ML_DSA_87_SIGNATURE_LEN, ML_KEM_1024_CIPHERTEXT_LEN,
    ML_KEM_1024_PUBLIC_KEY_LEN, ML_KEM_1024_SEED_LEN, ML_KEM_1024_SHARED_KEY_LEN, SHA384_LEN,
    decode_b64url_exact, encode_b64url, fill_random, key_id_hex,
    ml_dsa_87_public_from_seed, sha384, sign_ml_dsa_87, verify_ml_dsa_87, volume_key_id,
    volume_key_id_hex,
};
use aes_gcm::{
    Aes256Gcm, KeyInit as AesKeyInit, Nonce,
    aead::{Aead, Payload},
};
use hmac::{Hmac, KeyInit as HmacKeyInit, Mac};
use ml_dsa::Keypair;
use ml_kem::{Decapsulate, KeyExport};
use serde::{Deserialize, Serialize};
use sha2::Sha384;
use slh_dsa::{Sha2_256s, Signature as SlhSignature, SigningKey as SlhSigningKey, VerifyingKey as SlhVerifyingKey};
use std::collections::HashSet;
use std::fmt;
use subtle::ConstantTimeEq;
#[cfg(feature = "wasm")]
use wasm_bindgen::prelude::*;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

type HmacSha384 = Hmac<Sha384>;

/// Byte length of each `SLH-DSA-SHA2-256s` internal keygen seed (`SK.seed`, `SK.prf`, `PK.seed`).
pub const SLH_DSA_SHA2_256S_SEED_LEN: usize = 32;
/// FIPS 205 `SLH-DSA-SHA2-256s` encoded public key length in bytes.
pub const SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN: usize = 64;
/// FIPS 205 `SLH-DSA-SHA2-256s` encoded signature length in bytes.
pub const SLH_DSA_SHA2_256S_SIGNATURE_LEN: usize = 29_792;

/// Serialized plaintext length of [`PublisherKeyBundle`]:
/// `ml_dsa_87_seed[32] || slh_dsa_sk_seed[32] || slh_dsa_sk_prf[32] || slh_dsa_pk_seed[32]`.
pub const PUBLISHER_BUNDLE_PLAINTEXT_LEN: usize =
    ML_DSA_87_SEED_LEN + SLH_DSA_SHA2_256S_SEED_LEN * 3;
/// Byte length of `wrapped_bundle` (`128 B plaintext || 16 B AES-256-GCM tag`).
pub const WRAPPED_PUBLISHER_BUNDLE_LEN: usize = PUBLISHER_BUNDLE_PLAINTEXT_LEN + AES_GCM_TAG_LEN;

/// Wire version for [`PublisherKeyWrapV1`].
pub const PUBLISHER_KEY_WRAP_V1_VERSION: u8 = 1;
/// Canonical KEM+KDF+AEAD algorithm identifier in [`PublisherKeyWrapV1::alg`].
pub const PUBLISHER_KEY_WRAP_ALG: &str = "ML-KEM-1024+HKDF-SHA384+AES-256-GCM";
/// Canonical granter signature algorithm identifier in [`PublisherKeyWrapV1::sig_alg`].
pub const PUBLISHER_KEY_WRAP_SIG_ALG: &str = "ML-DSA-87";

/// Algorithm label used in length-prefixed `key_id_hex` for `ML-DSA-87` publisher/granter keys.
pub const PUBLISHER_KEY_DSA_KID_ALG: &str = "ml-dsa-87";
/// Algorithm label used in length-prefixed `key_id_hex` for `SLH-DSA-SHA2-256s` publisher keys.
pub const PUBLISHER_KEY_SLH_KID_ALG: &str = "slh-dsa-sha2-256s";

/// HKDF-SHA-384 info and canonical AAD domain separator for [`PublisherKeyWrapV1`].
pub const PUBLISHER_KEY_WRAP_INFO: &[u8] = b"os.pub-key-wrap.v1";
/// Domain prefix for deriving the `HMAC-SHA-384` commitment key in [`PublisherKeyWrapV1`].
pub const PUBLISHER_KEY_COMMIT_INFO: &[u8] = b"os.pub-key-commit.v1";
/// FIPS 204 `ML-DSA-87` context and transcript domain separator for [`PublisherKeyWrapV1`].
pub const PUBLISHER_KEY_WRAP_SIG_DOMAIN: &[u8] = b"os.pub-key-wrap-sig.v1";
/// Default FIPS 204 / FIPS 205 signing domain for [`sign_dual_with_publisher_bundle`].
pub const PUBLISHER_DUAL_SIG_DEFAULT_DOMAIN: &[u8] = b"os.publisher.sign.v1";

/// Maximum permitted length in bytes for `publisher_key_id` and `owner_id`.
pub const MAX_PUBLISHER_ID_LEN: usize = 256;
/// Maximum number of recipient wraps produced in a single WASM wrap/rewrap batch.
pub const MAX_PUBLISHER_WRAP_RECIPIENTS: usize = 256;

/// Dual-algorithm publisher private seed bundle (`128 B`, zeroized on drop).
///
/// Canonical wire layout (`128` bytes):
/// `ml_dsa_87_seed[32] || slh_dsa_sk_seed[32] || slh_dsa_sk_prf[32] || slh_dsa_pk_seed[32]`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct PublisherKeyBundle {
    pub ml_dsa_87_seed: [u8; ML_DSA_87_SEED_LEN],
    pub slh_dsa_sk_seed: [u8; SLH_DSA_SHA2_256S_SEED_LEN],
    pub slh_dsa_sk_prf: [u8; SLH_DSA_SHA2_256S_SEED_LEN],
    pub slh_dsa_pk_seed: [u8; SLH_DSA_SHA2_256S_SEED_LEN],
}

impl fmt::Debug for PublisherKeyBundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PublisherKeyBundle([REDACTED 128 bytes])")
    }
}

/// Public keys and canonical 96-hex key identifiers derived from a [`PublisherKeyBundle`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublisherPublicKeys {
    pub ml_dsa_87_pk: Vec<u8>,
    pub dsa_kid_hex: String,
    pub slh_dsa_sha2_256s_pk: Vec<u8>,
    pub slh_kid_hex: String,
}

impl PublisherKeyBundle {
    /// Generate a fresh random 128-byte dual publisher seed bundle using `getrandom`.
    pub fn generate() -> Result<Self, String> {
        let mut raw = Zeroizing::new([0u8; PUBLISHER_BUNDLE_PLAINTEXT_LEN]);
        fill_random(raw.as_mut())?;
        Self::from_bytes(raw.as_slice())
    }

    /// Serialize into the canonical 128-byte `Zeroizing` layout:
    /// `ml_dsa_87_seed[32] || slh_dsa_sk_seed[32] || slh_dsa_sk_prf[32] || slh_dsa_pk_seed[32]`.
    pub fn to_bytes(&self) -> Zeroizing<[u8; PUBLISHER_BUNDLE_PLAINTEXT_LEN]> {
        let mut out = Zeroizing::new([0u8; PUBLISHER_BUNDLE_PLAINTEXT_LEN]);
        out[0..32].copy_from_slice(&self.ml_dsa_87_seed);
        out[32..64].copy_from_slice(&self.slh_dsa_sk_seed);
        out[64..96].copy_from_slice(&self.slh_dsa_sk_prf);
        out[96..128].copy_from_slice(&self.slh_dsa_pk_seed);
        out
    }

    /// Parse a canonical 128-byte dual publisher seed bundle.
    pub fn from_bytes(raw: &[u8]) -> Result<Self, String> {
        if raw.len() != PUBLISHER_BUNDLE_PLAINTEXT_LEN {
            return Err(format!(
                "invalid PublisherKeyBundle length: expected {PUBLISHER_BUNDLE_PLAINTEXT_LEN} bytes, got {}",
                raw.len()
            ));
        }
        let mut ml_dsa_87_seed = [0u8; ML_DSA_87_SEED_LEN];
        let mut slh_dsa_sk_seed = [0u8; SLH_DSA_SHA2_256S_SEED_LEN];
        let mut slh_dsa_sk_prf = [0u8; SLH_DSA_SHA2_256S_SEED_LEN];
        let mut slh_dsa_pk_seed = [0u8; SLH_DSA_SHA2_256S_SEED_LEN];
        ml_dsa_87_seed.copy_from_slice(&raw[0..32]);
        slh_dsa_sk_seed.copy_from_slice(&raw[32..64]);
        slh_dsa_sk_prf.copy_from_slice(&raw[64..96]);
        slh_dsa_pk_seed.copy_from_slice(&raw[96..128]);
        Ok(Self {
            ml_dsa_87_seed,
            slh_dsa_sk_seed,
            slh_dsa_sk_prf,
            slh_dsa_pk_seed,
        })
    }

    /// Reconstruct the FIPS 205 `SLH-DSA-SHA2-256s` signing key from the three 32-byte seeds.
    fn slh_signing_key(&self) -> SlhSigningKey<Sha2_256s> {
        SlhSigningKey::<Sha2_256s>::slh_keygen_internal(
            &self.slh_dsa_sk_seed,
            &self.slh_dsa_sk_prf,
            &self.slh_dsa_pk_seed,
        )
    }

    /// Deterministically derive the 2592-byte FIPS 204 `ML-DSA-87` public key.
    pub fn ml_dsa_87_public_key(&self) -> Vec<u8> {
        ml_dsa_87_public_from_seed(&self.ml_dsa_87_seed)
    }

    /// Deterministically derive the 64-byte FIPS 205 `SLH-DSA-SHA2-256s` public key.
    pub fn slh_dsa_public_key(&self) -> Vec<u8> {
        let sk = self.slh_signing_key();
        sk.as_ref().to_vec()
    }

    /// Deterministically derive both public keys and their canonical length-prefixed `SHA-384`
    /// key identifiers.
    pub fn public_keys(&self) -> PublisherPublicKeys {
        let ml_dsa_87_pk = self.ml_dsa_87_public_key();
        let dsa_kid_hex = publisher_dsa_kid_hex(&ml_dsa_87_pk);
        let slh_dsa_sha2_256s_pk = self.slh_dsa_public_key();
        let slh_kid_hex = publisher_slh_kid_hex(&slh_dsa_sha2_256s_pk);
        PublisherPublicKeys {
            ml_dsa_87_pk,
            dsa_kid_hex,
            slh_dsa_sha2_256s_pk,
            slh_kid_hex,
        }
    }
}

/// Compute `dsa_kid_hex` / `granter_dsa_kid_hex` matching `pqc_verify::key_id_hex("ml-dsa-87", pk)`.
pub fn publisher_dsa_kid_hex(ml_dsa_87_pk: &[u8]) -> String {
    key_id_hex(PUBLISHER_KEY_DSA_KID_ALG, ml_dsa_87_pk)
}

/// Compute `slh_kid_hex` matching `pqc_verify::key_id_hex("slh-dsa-sha2-256s", pk)`.
pub fn publisher_slh_kid_hex(slh_dsa_pk: &[u8]) -> String {
    key_id_hex(PUBLISHER_KEY_SLH_KID_ALG, slh_dsa_pk)
}

/// Signed, key-committed `ML-KEM-1024` + `ML-DSA-87` envelope wrapping a 128-byte
/// [`PublisherKeyBundle`] for an organization owner (`#994` §3).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublisherKeyWrapV1 {
    pub version: u8,
    pub alg: String,
    pub sig_alg: String,
    pub publisher_key_id: String,
    pub owner_id: String,
    pub key_version: u32,
    pub dsa_kid_hex: String,
    pub slh_kid_hex: String,
    pub recipient_kem_kid_hex: String,
    pub granter_dsa_kid_hex: String,
    pub kem_ct_b64: String,
    pub nonce_b64: String,
    pub wrapped_bundle_b64: String,
    pub bundle_commit_b64: String,
    pub sig_b64: String,
}

/// Output of generating a wrapped dual publisher keypair for one or more org owners.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeneratedPublisherKeyWrapped {
    pub ml_dsa_87_pk_b64: String,
    pub dsa_kid_hex: String,
    pub slh_dsa_sha2_256s_pk_b64: String,
    pub slh_kid_hex: String,
    pub wraps: Vec<PublisherKeyWrapV1>,
}

/// Output of generating an offline CI dual publisher keypair (pubkeys + one-time seed bundle).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeneratedPublisherKeyOffline {
    pub ml_dsa_87_pk_b64: String,
    pub dsa_kid_hex: String,
    pub slh_dsa_sha2_256s_pk_b64: String,
    pub slh_kid_hex: String,
    pub wraps: Vec<PublisherKeyWrapV1>,
    pub offline_bundle_b64: String,
}

impl Drop for GeneratedPublisherKeyOffline {
    fn drop(&mut self) {
        self.offline_bundle_b64.zeroize();
    }
}

impl fmt::Debug for GeneratedPublisherKeyOffline {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GeneratedPublisherKeyOffline")
            .field("dsa_kid_hex", &self.dsa_kid_hex)
            .field("slh_kid_hex", &self.slh_kid_hex)
            .field("offline_bundle_b64", &"[REDACTED]")
            .finish()
    }
}

/// Recipient public key entry accepted by [`wasm_generate_publisher_key_wrapped`] and
/// [`wasm_rewrap_publisher_key`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublisherWrapRecipient {
    #[serde(default)]
    pub uid: Option<u32>,
    #[serde(default)]
    pub kem_kid_hex: Option<String>,
    pub kem_pk_b64: String,
}

fn validate_id(val: &str, label: &str) -> Result<(), String> {
    if val.is_empty()
        || val.len() > MAX_PUBLISHER_ID_LEN
        || val.bytes().any(|b| !(0x21..=0x7e).contains(&b))
    {
        return Err(format!(
            "invalid {label}: must be 1..={MAX_PUBLISHER_ID_LEN} printable non-whitespace ASCII chars"
        ));
    }
    Ok(())
}

fn hex_nibble_lower(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

fn decode_hex_lower_exact<const N: usize>(hex: &str, label: &str) -> Result<[u8; N], String> {
    if hex.len() != N * 2 || !hex.is_ascii() {
        return Err(format!(
            "invalid {label}: expected {} lowercase hex characters, got {}",
            N * 2,
            hex.len()
        ));
    }
    let bytes = hex.as_bytes();
    let mut out = [0u8; N];
    for i in 0..N {
        let hi = hex_nibble_lower(bytes[i * 2])
            .ok_or_else(|| format!("invalid lowercase hex character in {label}"))?;
        let lo = hex_nibble_lower(bytes[i * 2 + 1])
            .ok_or_else(|| format!("invalid lowercase hex character in {label}"))?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

/// Compute the uniform 48-byte commitment across all recipient wraps in a batch (`#994` §3):
/// `HMAC-SHA-384(key = SHA-384(b"os.pub-key-commit.v1" || bundle_bytes), msg = encode_fields(&[publisher_key_id, owner_id, &key_version.to_be_bytes(), dsa_kid_hex, slh_kid_hex]))`.
pub fn compute_publisher_bundle_commit_v1(
    bundle_bytes: &[u8; PUBLISHER_BUNDLE_PLAINTEXT_LEN],
    publisher_key_id: &str,
    owner_id: &str,
    key_version: u32,
    dsa_kid_hex: &str,
    slh_kid_hex: &str,
) -> Result<[u8; SHA384_LEN], String> {
    validate_id(publisher_key_id, "publisher_key_id")?;
    validate_id(owner_id, "owner_id")?;
    if key_version == 0 {
        return Err("publisher key_version must be >= 1".to_string());
    }
    let _ = decode_hex_lower_exact::<SHA384_LEN>(dsa_kid_hex, "dsa_kid_hex")?;
    let _ = decode_hex_lower_exact::<SHA384_LEN>(slh_kid_hex, "slh_kid_hex")?;

    let mut key_input = Zeroizing::new(Vec::with_capacity(
        PUBLISHER_KEY_COMMIT_INFO.len() + PUBLISHER_BUNDLE_PLAINTEXT_LEN,
    ));
    key_input.extend_from_slice(PUBLISHER_KEY_COMMIT_INFO);
    key_input.extend_from_slice(bundle_bytes.as_slice());
    let commit_key = Zeroizing::new(sha384(&key_input));
    drop(key_input);

    let msg = pqc_common::encode_fields(&[
        publisher_key_id.as_bytes(),
        owner_id.as_bytes(),
        &key_version.to_be_bytes(),
        dsa_kid_hex.as_bytes(),
        slh_kid_hex.as_bytes(),
    ]);
    let mut mac = <HmacSha384 as HmacKeyInit>::new_from_slice(commit_key.as_slice())
        .map_err(|_| "HMAC-SHA-384 initialization failed".to_string())?;
    mac.update(&msg);
    let tag = mac.finalize().into_bytes();
    let mut out = [0u8; SHA384_LEN];
    out.copy_from_slice(tag.as_slice());
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
pub fn publisher_key_wrap_v1_aad(
    publisher_key_id: &str,
    owner_id: &str,
    key_version: u32,
    dsa_kid_hex: &str,
    slh_kid_hex: &str,
    recipient_kem_kid_hex: &str,
    granter_dsa_kid_hex: &str,
) -> Vec<u8> {
    pqc_common::encode_fields(&[
        PUBLISHER_KEY_WRAP_INFO,
        publisher_key_id.as_bytes(),
        owner_id.as_bytes(),
        &key_version.to_be_bytes(),
        dsa_kid_hex.as_bytes(),
        slh_kid_hex.as_bytes(),
        recipient_kem_kid_hex.as_bytes(),
        granter_dsa_kid_hex.as_bytes(),
    ])
}

#[allow(clippy::too_many_arguments)]
pub fn publisher_key_wrap_v1_signing_input(
    alg: &str,
    sig_alg: &str,
    publisher_key_id: &str,
    owner_id: &str,
    key_version: u32,
    dsa_kid_hex: &str,
    slh_kid_hex: &str,
    recipient_kem_kid_hex: &str,
    granter_dsa_kid_hex: &str,
    kem_ct_bytes: &[u8; ML_KEM_1024_CIPHERTEXT_LEN],
    nonce_bytes: &[u8; AES_GCM_NONCE_LEN],
    wrapped_bundle_bytes: &[u8; WRAPPED_PUBLISHER_BUNDLE_LEN],
    bundle_commit_bytes: &[u8; SHA384_LEN],
) -> Vec<u8> {
    pqc_common::encode_fields(&[
        PUBLISHER_KEY_WRAP_SIG_DOMAIN,
        b"1",
        alg.as_bytes(),
        sig_alg.as_bytes(),
        publisher_key_id.as_bytes(),
        owner_id.as_bytes(),
        &key_version.to_be_bytes(),
        dsa_kid_hex.as_bytes(),
        slh_kid_hex.as_bytes(),
        recipient_kem_kid_hex.as_bytes(),
        granter_dsa_kid_hex.as_bytes(),
        kem_ct_bytes.as_slice(),
        nonce_bytes.as_slice(),
        wrapped_bundle_bytes.as_slice(),
        bundle_commit_bytes.as_slice(),
    ])
}

fn derive_publisher_wrap_kek(
    shared_secret: &[u8; ML_KEM_1024_SHARED_KEY_LEN],
    canonical_aad: &[u8],
) -> Zeroizing<[u8; 32]> {
    let salt = sha384(canonical_aad);
    Zeroizing::new(pqc_common::hkdf_sha384_derive::<32>(
        shared_secret.as_slice(),
        &salt,
        &[PUBLISHER_KEY_WRAP_INFO],
    ))
}

struct ParsedPublisherKeyWrapV1 {
    key_version: u32,
    recipient_kem_kid: [u8; SHA384_LEN],
    granter_dsa_kid: [u8; SHA384_LEN],
    kem_ct: [u8; ML_KEM_1024_CIPHERTEXT_LEN],
    nonce: [u8; AES_GCM_NONCE_LEN],
    wrapped_bundle: [u8; WRAPPED_PUBLISHER_BUNDLE_LEN],
    bundle_commit: [u8; SHA384_LEN],
    sig: [u8; ML_DSA_87_SIGNATURE_LEN],
}

fn parse_publisher_key_wrap_v1(wrap: &PublisherKeyWrapV1) -> Result<ParsedPublisherKeyWrapV1, String> {
    if wrap.version != PUBLISHER_KEY_WRAP_V1_VERSION {
        return Err(format!(
            "unsupported PublisherKeyWrapV1 version {}: expected {PUBLISHER_KEY_WRAP_V1_VERSION}",
            wrap.version
        ));
    }
    if wrap.alg != PUBLISHER_KEY_WRAP_ALG {
        return Err(format!("unsupported PublisherKeyWrapV1 alg {:?}", wrap.alg));
    }
    if wrap.sig_alg != PUBLISHER_KEY_WRAP_SIG_ALG {
        return Err(format!(
            "unsupported PublisherKeyWrapV1 sig_alg {:?}",
            wrap.sig_alg
        ));
    }
    validate_id(&wrap.publisher_key_id, "publisher_key_id")?;
    validate_id(&wrap.owner_id, "owner_id")?;
    if wrap.key_version == 0 {
        return Err("PublisherKeyWrapV1 key_version must be >= 1".to_string());
    }
    let _ = decode_hex_lower_exact::<SHA384_LEN>(&wrap.dsa_kid_hex, "dsa_kid_hex")?;
    let _ = decode_hex_lower_exact::<SHA384_LEN>(&wrap.slh_kid_hex, "slh_kid_hex")?;
    let recipient_kem_kid = decode_hex_lower_exact::<SHA384_LEN>(
        &wrap.recipient_kem_kid_hex,
        "recipient_kem_kid_hex",
    )?;
    let granter_dsa_kid =
        decode_hex_lower_exact::<SHA384_LEN>(&wrap.granter_dsa_kid_hex, "granter_dsa_kid_hex")?;
    let kem_ct =
        decode_b64url_exact::<ML_KEM_1024_CIPHERTEXT_LEN>(&wrap.kem_ct_b64, "kem_ct_b64")?;
    let nonce = decode_b64url_exact::<AES_GCM_NONCE_LEN>(&wrap.nonce_b64, "nonce_b64")?;
    let wrapped_bundle = decode_b64url_exact::<WRAPPED_PUBLISHER_BUNDLE_LEN>(
        &wrap.wrapped_bundle_b64,
        "wrapped_bundle_b64",
    )?;
    let bundle_commit =
        decode_b64url_exact::<SHA384_LEN>(&wrap.bundle_commit_b64, "bundle_commit_b64")?;
    let sig = decode_b64url_exact::<ML_DSA_87_SIGNATURE_LEN>(&wrap.sig_b64, "sig_b64")?;

    Ok(ParsedPublisherKeyWrapV1 {
        key_version: wrap.key_version,
        recipient_kem_kid,
        granter_dsa_kid,
        kem_ct,
        nonce,
        wrapped_bundle,
        bundle_commit,
        sig,
    })
}

fn validate_granter_and_sig(
    wrap: &PublisherKeyWrapV1,
    parsed: &ParsedPublisherKeyWrapV1,
    expected_granter_vk: &[u8],
) -> Result<(), String> {
    if expected_granter_vk.len() != ML_DSA_87_PUBLIC_KEY_LEN {
        return Err(format!(
            "invalid expected_granter_vk length: expected {ML_DSA_87_PUBLIC_KEY_LEN} bytes, got {}",
            expected_granter_vk.len()
        ));
    }
    let expected_granter_kid_hex = publisher_dsa_kid_hex(expected_granter_vk);
    let expected_granter_kid =
        decode_hex_lower_exact::<SHA384_LEN>(&expected_granter_kid_hex, "expected_granter_kid")?;
    if !bool::from(parsed.granter_dsa_kid.ct_eq(&expected_granter_kid)) {
        return Err(
            "PublisherKeyWrapV1 granter_dsa_kid_hex does not match key_id_hex(\"ml-dsa-87\", expected_granter_vk)"
                .to_string(),
        );
    }
    let signing_input = publisher_key_wrap_v1_signing_input(
        &wrap.alg,
        &wrap.sig_alg,
        &wrap.publisher_key_id,
        &wrap.owner_id,
        parsed.key_version,
        &wrap.dsa_kid_hex,
        &wrap.slh_kid_hex,
        &wrap.recipient_kem_kid_hex,
        &wrap.granter_dsa_kid_hex,
        &parsed.kem_ct,
        &parsed.nonce,
        &parsed.wrapped_bundle,
        &parsed.bundle_commit,
    );
    if !verify_ml_dsa_87(
        expected_granter_vk,
        &signing_input,
        PUBLISHER_KEY_WRAP_SIG_DOMAIN,
        &parsed.sig,
    ) {
        return Err("invalid granter ML-DSA-87 signature on PublisherKeyWrapV1".to_string());
    }
    Ok(())
}

/// Validate canonical framing, exact byte lengths, `granter_dsa_kid_hex`, and deterministic
/// `ML-DSA-87` signature (`ctx = b"os.pub-key-wrap-sig.v1"`) on a [`PublisherKeyWrapV1`].
pub fn verify_publisher_key_wrap_v1(
    wrap: &PublisherKeyWrapV1,
    expected_granter_vk: &[u8],
) -> Result<(), String> {
    let parsed = parse_publisher_key_wrap_v1(wrap)?;
    validate_granter_and_sig(wrap, &parsed, expected_granter_vk)
}

/// Wrap a 128-byte [`PublisherKeyBundle`] for `recipient_ek` (`ML-KEM-1024`, 1568 B),
/// committing the bundle uniformly across recipients and signing the canonical transcript
/// deterministically under `granter_dsa_seed` (`ML-DSA-87`, `ctx = b"os.pub-key-wrap-sig.v1"`).
pub fn wrap_publisher_key_v1(
    publisher_key_id: &str,
    owner_id: &str,
    key_version: u32,
    bundle: &PublisherKeyBundle,
    recipient_ek: &[u8],
    granter_dsa_seed: &[u8; ML_DSA_87_SEED_LEN],
) -> Result<PublisherKeyWrapV1, String> {
    let pubkeys = bundle.public_keys();
    wrap_publisher_key_v1_with_pubkeys(
        publisher_key_id,
        owner_id,
        key_version,
        bundle,
        &pubkeys,
        recipient_ek,
        granter_dsa_seed,
    )
}

fn wrap_publisher_key_v1_with_pubkeys(
    publisher_key_id: &str,
    owner_id: &str,
    key_version: u32,
    bundle: &PublisherKeyBundle,
    pubkeys: &PublisherPublicKeys,
    recipient_ek: &[u8],
    granter_dsa_seed: &[u8; ML_DSA_87_SEED_LEN],
) -> Result<PublisherKeyWrapV1, String> {
    validate_id(publisher_key_id, "publisher_key_id")?;
    validate_id(owner_id, "owner_id")?;
    if key_version == 0 {
        return Err("publisher key_version must be >= 1".to_string());
    }
    if recipient_ek.len() != ML_KEM_1024_PUBLIC_KEY_LEN {
        return Err(format!(
            "invalid recipient_ek length: expected {ML_KEM_1024_PUBLIC_KEY_LEN} bytes, got {}",
            recipient_ek.len()
        ));
    }
    let encoded_ek = ml_kem::Key::<ml_kem::EncapsulationKey1024>::try_from(recipient_ek)
        .map_err(|_| "invalid ML-KEM-1024 recipient encapsulation key".to_string())?;
    let ek = ml_kem::EncapsulationKey1024::new(&encoded_ek)
        .map_err(|_| "invalid ML-KEM-1024 recipient encapsulation key encoding".to_string())?;

    let mut m_bytes = Zeroizing::new([0u8; 32]);
    fill_random(m_bytes.as_mut())?;
    let mut m = ml_kem::B32::from(*m_bytes);
    let (ct, mut raw_ss) = ek.encapsulate_deterministic(&m);
    m.as_mut_slice().zeroize();
    drop(m_bytes);

    let mut kem_ct = [0u8; ML_KEM_1024_CIPHERTEXT_LEN];
    kem_ct.copy_from_slice(ct.as_slice());
    let mut ss = Zeroizing::new([0u8; ML_KEM_1024_SHARED_KEY_LEN]);
    ss.copy_from_slice(raw_ss.as_slice());
    raw_ss.as_mut_slice().zeroize();

    let recipient_kem_kid_hex = volume_key_id_hex(recipient_ek);

    let mut dsa_seed = ml_dsa::Seed::from(*granter_dsa_seed);
    let granter_sk = ml_dsa::SigningKey::<ml_dsa::MlDsa87>::from_seed(&dsa_seed);
    dsa_seed.zeroize();
    let granter_vk = granter_sk.verifying_key().encode();
    let granter_dsa_kid_hex = publisher_dsa_kid_hex(granter_vk.as_slice());

    let bundle_bytes = bundle.to_bytes();
    let bundle_commit = compute_publisher_bundle_commit_v1(
        &bundle_bytes,
        publisher_key_id,
        owner_id,
        key_version,
        &pubkeys.dsa_kid_hex,
        &pubkeys.slh_kid_hex,
    )?;

    let canonical_aad = publisher_key_wrap_v1_aad(
        publisher_key_id,
        owner_id,
        key_version,
        &pubkeys.dsa_kid_hex,
        &pubkeys.slh_kid_hex,
        &recipient_kem_kid_hex,
        &granter_dsa_kid_hex,
    );
    let kek = derive_publisher_wrap_kek(&ss, &canonical_aad);
    drop(ss);

    let mut nonce = [0u8; AES_GCM_NONCE_LEN];
    fill_random(&mut nonce)?;
    let cipher = <Aes256Gcm as AesKeyInit>::new((&*kek).into());
    let gcm_nonce = Nonce::from(nonce);
    let wrapped_vec = cipher
        .encrypt(
            &gcm_nonce,
            Payload {
                msg: bundle_bytes.as_slice(),
                aad: &canonical_aad,
            },
        )
        .map_err(|_| "AES-256-GCM publisher key wrap failed".to_string())?;
    drop(cipher);
    drop(kek);
    drop(bundle_bytes);
    let wrapped_bundle: [u8; WRAPPED_PUBLISHER_BUNDLE_LEN] = wrapped_vec
        .try_into()
        .map_err(|_| "unexpected wrapped publisher bundle ciphertext length".to_string())?;

    let signing_input = publisher_key_wrap_v1_signing_input(
        PUBLISHER_KEY_WRAP_ALG,
        PUBLISHER_KEY_WRAP_SIG_ALG,
        publisher_key_id,
        owner_id,
        key_version,
        &pubkeys.dsa_kid_hex,
        &pubkeys.slh_kid_hex,
        &recipient_kem_kid_hex,
        &granter_dsa_kid_hex,
        &kem_ct,
        &nonce,
        &wrapped_bundle,
        &bundle_commit,
    );
    let sig = granter_sk
        .expanded_key()
        .sign_deterministic(&signing_input, PUBLISHER_KEY_WRAP_SIG_DOMAIN)
        .map_err(|_| "ML-DSA-87 deterministic signing failed".to_string())?;
    let sig_encoded = sig.encode();

    Ok(PublisherKeyWrapV1 {
        version: PUBLISHER_KEY_WRAP_V1_VERSION,
        alg: PUBLISHER_KEY_WRAP_ALG.to_string(),
        sig_alg: PUBLISHER_KEY_WRAP_SIG_ALG.to_string(),
        publisher_key_id: publisher_key_id.to_string(),
        owner_id: owner_id.to_string(),
        key_version,
        dsa_kid_hex: pubkeys.dsa_kid_hex.clone(),
        slh_kid_hex: pubkeys.slh_kid_hex.clone(),
        recipient_kem_kid_hex,
        granter_dsa_kid_hex,
        kem_ct_b64: encode_b64url(&kem_ct),
        nonce_b64: encode_b64url(&nonce),
        wrapped_bundle_b64: encode_b64url(&wrapped_bundle),
        bundle_commit_b64: encode_b64url(&bundle_commit),
        sig_b64: encode_b64url(sig_encoded.as_slice()),
    })
}

fn unwrap_publisher_key_v1_inner<F>(
    wrap: &PublisherKeyWrapV1,
    expected_publisher_key_id: &str,
    expected_owner_id: &str,
    expected_key_version: u32,
    recipient_ek: &[u8],
    expected_granter_vk: &[u8],
    decapsulate: F,
) -> Result<PublisherKeyBundle, String>
where
    F: FnOnce(
        &[u8; ML_KEM_1024_CIPHERTEXT_LEN],
    ) -> Result<Zeroizing<[u8; ML_KEM_1024_SHARED_KEY_LEN]>, String>,
{
    validate_id(expected_publisher_key_id, "expected_publisher_key_id")?;
    validate_id(expected_owner_id, "expected_owner_id")?;
    if expected_key_version == 0 {
        return Err("expected_key_version must be >= 1".to_string());
    }
    if recipient_ek.len() != ML_KEM_1024_PUBLIC_KEY_LEN {
        return Err(format!(
            "invalid recipient_ek length: expected {ML_KEM_1024_PUBLIC_KEY_LEN} bytes, got {}",
            recipient_ek.len()
        ));
    }

    let parsed = parse_publisher_key_wrap_v1(wrap)?;
    if wrap.publisher_key_id != expected_publisher_key_id {
        return Err("PublisherKeyWrapV1 publisher_key_id mismatch".to_string());
    }
    if wrap.owner_id != expected_owner_id {
        return Err("PublisherKeyWrapV1 owner_id mismatch".to_string());
    }
    if parsed.key_version != expected_key_version {
        return Err(format!(
            "PublisherKeyWrapV1 key_version mismatch: expected {expected_key_version}, got {}",
            parsed.key_version
        ));
    }
    let expected_recipient_kid = volume_key_id(recipient_ek);
    if !bool::from(parsed.recipient_kem_kid.ct_eq(&expected_recipient_kid)) {
        return Err(
            "PublisherKeyWrapV1 recipient_kem_kid_hex does not match SHA-384(recipient_ek)"
                .to_string(),
        );
    }
    let encoded_ek = ml_kem::Key::<ml_kem::EncapsulationKey1024>::try_from(recipient_ek)
        .map_err(|_| "invalid ML-KEM-1024 recipient encapsulation key".to_string())?;
    let _ = ml_kem::EncapsulationKey1024::new(&encoded_ek)
        .map_err(|_| "invalid ML-KEM-1024 recipient encapsulation key encoding".to_string())?;

    // Verify granter ML-DSA-87 signature strictly BEFORE touching recipient KEM secret key.
    validate_granter_and_sig(wrap, &parsed, expected_granter_vk)?;

    let ss = decapsulate(&parsed.kem_ct)?;
    let canonical_aad = publisher_key_wrap_v1_aad(
        &wrap.publisher_key_id,
        &wrap.owner_id,
        parsed.key_version,
        &wrap.dsa_kid_hex,
        &wrap.slh_kid_hex,
        &wrap.recipient_kem_kid_hex,
        &wrap.granter_dsa_kid_hex,
    );
    let kek = derive_publisher_wrap_kek(&ss, &canonical_aad);
    drop(ss);

    let cipher = <Aes256Gcm as AesKeyInit>::new((&*kek).into());
    let gcm_nonce = Nonce::from(parsed.nonce);
    let pt = Zeroizing::new(
        cipher
            .decrypt(
                &gcm_nonce,
                Payload {
                    msg: parsed.wrapped_bundle.as_slice(),
                    aad: &canonical_aad,
                },
            )
            .map_err(|_| "AES-256-GCM publisher key unwrap authentication failed".to_string())?,
    );
    drop(cipher);
    drop(kek);

    let bundle = PublisherKeyBundle::from_bytes(pt.as_slice())?;
    drop(pt);

    // Recompute and verify commitment in constant time.
    let bundle_bytes = bundle.to_bytes();
    let expected_commit = compute_publisher_bundle_commit_v1(
        &bundle_bytes,
        &wrap.publisher_key_id,
        &wrap.owner_id,
        parsed.key_version,
        &wrap.dsa_kid_hex,
        &wrap.slh_kid_hex,
    )?;
    drop(bundle_bytes);
    if !bool::from(expected_commit.ct_eq(&parsed.bundle_commit)) {
        return Err("PublisherKeyWrapV1 bundle_commit verification failed".to_string());
    }

    // Confirm reconstructed seed bundle matches the claimed dual public key IDs.
    let derived = bundle.public_keys();
    if !bool::from(derived.dsa_kid_hex.as_bytes().ct_eq(wrap.dsa_kid_hex.as_bytes())) {
        return Err("unwrapped PublisherKeyBundle ML-DSA-87 key does not match dsa_kid_hex".to_string());
    }
    if !bool::from(derived.slh_kid_hex.as_bytes().ct_eq(wrap.slh_kid_hex.as_bytes())) {
        return Err(
            "unwrapped PublisherKeyBundle SLH-DSA-SHA2-256s key does not match slh_kid_hex"
                .to_string(),
        );
    }

    Ok(bundle)
}

/// Strictly verify and unwrap a [`PublisherKeyWrapV1`] into a zeroizing [`PublisherKeyBundle`].
pub fn unwrap_publisher_key_v1(
    wrap: &PublisherKeyWrapV1,
    expected_publisher_key_id: &str,
    expected_owner_id: &str,
    expected_key_version: u32,
    recipient_kem_seed: &[u8; ML_KEM_1024_SEED_LEN],
    recipient_ek: &[u8],
    expected_granter_vk: &[u8],
) -> Result<PublisherKeyBundle, String> {
    unwrap_publisher_key_v1_inner(
        wrap,
        expected_publisher_key_id,
        expected_owner_id,
        expected_key_version,
        recipient_ek,
        expected_granter_vk,
        |kem_ct| {
            let mut seed = ml_kem::Seed::from(*recipient_kem_seed);
            let dk = ml_kem::DecapsulationKey1024::from_seed(seed);
            seed.as_mut_slice().zeroize();
            let derived_ek = dk.encapsulation_key().to_bytes();
            if !bool::from(derived_ek.as_slice().ct_eq(recipient_ek)) {
                return Err("recipient_kem_seed does not correspond to recipient_ek".to_string());
            }
            let ct = ml_kem::ml_kem_1024::Ciphertext::try_from(kem_ct.as_slice())
                .map_err(|_| "invalid ML-KEM-1024 ciphertext".to_string())?;
            let mut raw_ss = dk.decapsulate(&ct);
            let mut ss = Zeroizing::new([0u8; ML_KEM_1024_SHARED_KEY_LEN]);
            ss.copy_from_slice(raw_ss.as_slice());
            raw_ss.as_mut_slice().zeroize();
            Ok(ss)
        },
    )
}

/// Generate a fresh dual publisher keypair and wrap it to every recipient in `recipients`.
pub fn generate_publisher_key_wrapped(
    publisher_key_id: &str,
    owner_id: &str,
    key_version: u32,
    recipients: &[PublisherWrapRecipient],
    granter_dsa_seed: &[u8; ML_DSA_87_SEED_LEN],
) -> Result<GeneratedPublisherKeyWrapped, String> {
    let bundle = PublisherKeyBundle::generate()?;
    wrap_publisher_key_batch(
        publisher_key_id,
        owner_id,
        key_version,
        &bundle,
        recipients,
        granter_dsa_seed,
    )
}

/// Wrap an existing [`PublisherKeyBundle`] for a validated batch of unique `ML-KEM-1024`
/// recipients, guaranteeing a uniform `bundle_commit_b64` across every wrap.
pub fn wrap_publisher_key_batch(
    publisher_key_id: &str,
    owner_id: &str,
    key_version: u32,
    bundle: &PublisherKeyBundle,
    recipients: &[PublisherWrapRecipient],
    granter_dsa_seed: &[u8; ML_DSA_87_SEED_LEN],
) -> Result<GeneratedPublisherKeyWrapped, String> {
    validate_id(publisher_key_id, "publisher_key_id")?;
    validate_id(owner_id, "owner_id")?;
    if key_version == 0 {
        return Err("publisher key_version must be >= 1".to_string());
    }
    if recipients.is_empty() {
        return Err("at least one recipient is required for wrapped publisher key".to_string());
    }
    if recipients.len() > MAX_PUBLISHER_WRAP_RECIPIENTS {
        return Err(format!(
            "recipient count {} exceeds maximum {MAX_PUBLISHER_WRAP_RECIPIENTS}",
            recipients.len()
        ));
    }

    let mut decoded_recipients = Vec::with_capacity(recipients.len());
    let mut seen_kids = HashSet::with_capacity(recipients.len());
    for r in recipients {
        let ek = decode_b64url_exact::<ML_KEM_1024_PUBLIC_KEY_LEN>(
            &r.kem_pk_b64,
            "recipient.kem_pk_b64",
        )?;
        let actual_kid = volume_key_id_hex(&ek);
        if let Some(declared) = r.kem_kid_hex.as_deref() {
            let _ = decode_hex_lower_exact::<SHA384_LEN>(declared, "recipient.kem_kid_hex")?;
            if declared != actual_kid {
                return Err(format!(
                    "recipient kem_kid_hex mismatch: declared {declared}, computed {actual_kid}"
                ));
            }
        }
        if !seen_kids.insert(actual_kid) {
            return Err("duplicate recipient kem_kid_hex in publisher key wrap batch".to_string());
        }
        decoded_recipients.push(ek);
    }

    let pubkeys = bundle.public_keys();
    let mut wraps = Vec::with_capacity(decoded_recipients.len());
    let mut expected_commit: Option<String> = None;
    for ek in &decoded_recipients {
        let w = wrap_publisher_key_v1_with_pubkeys(
            publisher_key_id,
            owner_id,
            key_version,
            bundle,
            &pubkeys,
            ek.as_slice(),
            granter_dsa_seed,
        )?;
        match expected_commit.as_deref() {
            None => expected_commit = Some(w.bundle_commit_b64.clone()),
            Some(c) if c == w.bundle_commit_b64 => {}
            Some(_) => return Err("inconsistent bundle_commit_b64 across recipient wraps".to_string()),
        }
        wraps.push(w);
    }

    Ok(GeneratedPublisherKeyWrapped {
        ml_dsa_87_pk_b64: encode_b64url(&pubkeys.ml_dsa_87_pk),
        dsa_kid_hex: pubkeys.dsa_kid_hex,
        slh_dsa_sha2_256s_pk_b64: encode_b64url(&pubkeys.slh_dsa_sha2_256s_pk),
        slh_kid_hex: pubkeys.slh_kid_hex,
        wraps,
    })
}

/// Generate a fresh offline CI dual publisher keypair (pubkeys only on server, one-time
/// `offline_bundle_b64` seed returned to caller for `0600` local custody).
pub fn generate_publisher_key_offline() -> Result<GeneratedPublisherKeyOffline, String> {
    let bundle = PublisherKeyBundle::generate()?;
    let pubkeys = bundle.public_keys();
    let raw = bundle.to_bytes();
    Ok(GeneratedPublisherKeyOffline {
        ml_dsa_87_pk_b64: encode_b64url(&pubkeys.ml_dsa_87_pk),
        dsa_kid_hex: pubkeys.dsa_kid_hex,
        slh_dsa_sha2_256s_pk_b64: encode_b64url(&pubkeys.slh_dsa_sha2_256s_pk),
        slh_kid_hex: pubkeys.slh_kid_hex,
        wraps: Vec::new(),
        offline_bundle_b64: encode_b64url(raw.as_slice()),
    })
}

/// Deterministically sign `msg` under BOTH `ML-DSA-87` (FIPS 204) and `SLH-DSA-SHA2-256s`
/// (FIPS 205) with explicit non-empty context `ctx` (`1..=255` bytes).
pub fn sign_dual_with_publisher_bundle_ctx(
    bundle: &PublisherKeyBundle,
    msg: &[u8],
    ctx: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), String> {
    if ctx.is_empty() || ctx.len() > MAX_ML_DSA_CONTEXT_LEN {
        return Err(format!(
            "dual signature context length {} must be in 1..={MAX_ML_DSA_CONTEXT_LEN}",
            ctx.len()
        ));
    }
    let ml_sig = sign_ml_dsa_87(&bundle.ml_dsa_87_seed, msg, ctx)?;
    let slh_sk = bundle.slh_signing_key();
    let slh_sig = slh_sk
        .try_sign_with_context(msg, ctx, None)
        .map_err(|_| "SLH-DSA-SHA2-256s deterministic signing failed".to_string())?
        .to_vec();
    debug_assert_eq!(ml_sig.len(), ML_DSA_87_SIGNATURE_LEN);
    debug_assert_eq!(slh_sig.len(), SLH_DSA_SHA2_256S_SIGNATURE_LEN);
    Ok((ml_sig, slh_sig))
}

/// Deterministically sign `msg` under BOTH `ML-DSA-87` and `SLH-DSA-SHA2-256s` using the default
/// publisher signing domain [`PUBLISHER_DUAL_SIG_DEFAULT_DOMAIN`].
pub fn sign_dual_with_publisher_bundle(
    bundle: &PublisherKeyBundle,
    msg: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), String> {
    sign_dual_with_publisher_bundle_ctx(bundle, msg, PUBLISHER_DUAL_SIG_DEFAULT_DOMAIN)
}

/// Verify a paired `(ML-DSA-87, SLH-DSA-SHA2-256s)` signature under explicit non-empty context
/// `ctx` (`1..=255` bytes).
pub fn verify_dual_with_publisher_keys_ctx(
    ml_dsa_87_pk: &[u8],
    slh_dsa_pk: &[u8],
    msg: &[u8],
    ctx: &[u8],
    ml_dsa_87_sig: &[u8],
    slh_dsa_sig: &[u8],
) -> bool {
    if ctx.is_empty()
        || ctx.len() > MAX_ML_DSA_CONTEXT_LEN
        || slh_dsa_pk.len() != SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN
        || slh_dsa_sig.len() != SLH_DSA_SHA2_256S_SIGNATURE_LEN
    {
        return false;
    }
    if !verify_ml_dsa_87(ml_dsa_87_pk, msg, ctx, ml_dsa_87_sig) {
        return false;
    }
    let Ok(slh_vk) = SlhVerifyingKey::<Sha2_256s>::try_from(slh_dsa_pk) else {
        return false;
    };
    let Ok(sig) = SlhSignature::<Sha2_256s>::try_from(slh_dsa_sig) else {
        return false;
    };
    slh_vk.try_verify_with_context(msg, ctx, &sig).is_ok()
}

/// Verify a paired `(ML-DSA-87, SLH-DSA-SHA2-256s)` signature under
/// [`PUBLISHER_DUAL_SIG_DEFAULT_DOMAIN`].
pub fn verify_dual_with_publisher_keys(
    ml_dsa_87_pk: &[u8],
    slh_dsa_pk: &[u8],
    msg: &[u8],
    ml_dsa_87_sig: &[u8],
    slh_dsa_sig: &[u8],
) -> bool {
    verify_dual_with_publisher_keys_ctx(
        ml_dsa_87_pk,
        slh_dsa_pk,
        msg,
        PUBLISHER_DUAL_SIG_DEFAULT_DOMAIN,
        ml_dsa_87_sig,
        slh_dsa_sig,
    )
}

// ---------------------------------------------------------------------------
// `#[wasm_bindgen]` Browser Worker Exports (owned `Vec<u8>` zeroized in WASM)
// ---------------------------------------------------------------------------

#[cfg(feature = "wasm")]
#[derive(Serialize)]
struct WasmDualSignOutput {
    dsa_kid_hex: String,
    slh_kid_hex: String,
    ml_dsa_87_sig_b64: String,
    slh_dsa_sha2_256s_sig_b64: String,
}

#[cfg(feature = "wasm")]
#[wasm_bindgen]
pub fn wasm_generate_publisher_key_wrapped(
    publisher_key_id: &str,
    owner_id: &str,
    key_version: u32,
    recipients_json: &str,
    granter_dsa_seed: Vec<u8>,
) -> Result<String, JsValue> {
    let granter_dsa_seed = Zeroizing::new(granter_dsa_seed);
    if granter_dsa_seed.len() != ML_DSA_87_SEED_LEN {
        return Err(crate::to_js_err(format!(
            "invalid granter_dsa_seed length: expected {ML_DSA_87_SEED_LEN}, got {}",
            granter_dsa_seed.len()
        )));
    }
    let recipients: Vec<PublisherWrapRecipient> = serde_json::from_str(recipients_json)
        .map_err(|e| crate::to_js_err(format!("invalid recipients_json: {e}")))?;
    let mut seed = Zeroizing::new([0u8; ML_DSA_87_SEED_LEN]);
    seed.copy_from_slice(granter_dsa_seed.as_slice());

    let out = generate_publisher_key_wrapped(
        publisher_key_id,
        owner_id,
        key_version,
        &recipients,
        &seed,
    )
    .map_err(crate::to_js_err)?;
    serde_json::to_string(&out).map_err(|e| JsValue::from_str(&e.to_string()))
}

#[cfg(feature = "wasm")]
#[wasm_bindgen]
pub fn wasm_generate_publisher_key_offline() -> Result<js_sys::JsString, JsValue> {
    let out = generate_publisher_key_offline().map_err(crate::to_js_err)?;
    let json = Zeroizing::new(
        serde_json::to_string(&out).map_err(|e| JsValue::from_str(&e.to_string()))?,
    );
    Ok(js_sys::JsString::from(json.as_str()))
}

#[cfg(feature = "wasm")]
#[allow(clippy::too_many_arguments)]
#[wasm_bindgen]
pub fn wasm_rewrap_publisher_key(
    current_wrap_json: &str,
    expected_publisher_key_id: &str,
    expected_owner_id: &str,
    expected_key_version: u32,
    new_key_version: u32,
    recipients_json: &str,
    recipient_kem_seed: Vec<u8>,
    recipient_ek: &[u8],
    expected_granter_vk: &[u8],
    new_granter_dsa_seed: Vec<u8>,
) -> Result<String, JsValue> {
    let recipient_kem_seed = Zeroizing::new(recipient_kem_seed);
    let new_granter_dsa_seed = Zeroizing::new(new_granter_dsa_seed);
    if recipient_kem_seed.len() != ML_KEM_1024_SEED_LEN {
        return Err(crate::to_js_err(format!(
            "invalid recipient_kem_seed length: expected {ML_KEM_1024_SEED_LEN}, got {}",
            recipient_kem_seed.len()
        )));
    }
    if new_granter_dsa_seed.len() != ML_DSA_87_SEED_LEN {
        return Err(crate::to_js_err(format!(
            "invalid new_granter_dsa_seed length: expected {ML_DSA_87_SEED_LEN}, got {}",
            new_granter_dsa_seed.len()
        )));
    }
    let current_wrap: PublisherKeyWrapV1 = serde_json::from_str(current_wrap_json)
        .map_err(|e| crate::to_js_err(format!("invalid PublisherKeyWrapV1 JSON: {e}")))?;
    let recipients: Vec<PublisherWrapRecipient> = serde_json::from_str(recipients_json)
        .map_err(|e| crate::to_js_err(format!("invalid recipients_json: {e}")))?;
    let mut kem_seed = Zeroizing::new([0u8; ML_KEM_1024_SEED_LEN]);
    kem_seed.copy_from_slice(recipient_kem_seed.as_slice());
    let mut dsa_seed = Zeroizing::new([0u8; ML_DSA_87_SEED_LEN]);
    dsa_seed.copy_from_slice(new_granter_dsa_seed.as_slice());

    let bundle = unwrap_publisher_key_v1(
        &current_wrap,
        expected_publisher_key_id,
        expected_owner_id,
        expected_key_version,
        &kem_seed,
        recipient_ek,
        expected_granter_vk,
    )
    .map_err(crate::to_js_err)?;

    let out = wrap_publisher_key_batch(
        expected_publisher_key_id,
        expected_owner_id,
        new_key_version,
        &bundle,
        &recipients,
        &dsa_seed,
    )
    .map_err(crate::to_js_err)?;
    serde_json::to_string(&out).map_err(|e| JsValue::from_str(&e.to_string()))
}

#[cfg(feature = "wasm")]
#[wasm_bindgen]
pub fn wasm_verify_publisher_key_wrap(wrap_json: &str, expected_granter_vk: &[u8]) -> bool {
    let Ok(wrap) = serde_json::from_str::<PublisherKeyWrapV1>(wrap_json) else {
        return false;
    };
    verify_publisher_key_wrap_v1(&wrap, expected_granter_vk).is_ok()
}

#[cfg(feature = "wasm")]
#[wasm_bindgen]
pub fn wasm_sign_publisher_dual(
    bundle_bytes: Vec<u8>,
    msg: &[u8],
    domain: &str,
) -> Result<String, JsValue> {
    let bundle_bytes = Zeroizing::new(bundle_bytes);
    let bundle = PublisherKeyBundle::from_bytes(bundle_bytes.as_slice()).map_err(crate::to_js_err)?;
    let pubkeys = bundle.public_keys();
    let (ml_sig, slh_sig) =
        sign_dual_with_publisher_bundle_ctx(&bundle, msg, domain.as_bytes())
            .map_err(crate::to_js_err)?;
    let out = WasmDualSignOutput {
        dsa_kid_hex: pubkeys.dsa_kid_hex,
        slh_kid_hex: pubkeys.slh_kid_hex,
        ml_dsa_87_sig_b64: encode_b64url(&ml_sig),
        slh_dsa_sha2_256s_sig_b64: encode_b64url(&slh_sig),
    };
    serde_json::to_string(&out).map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Unwrap a verified `PublisherKeyWrapV1` envelope strictly inside zeroizing Rust memory and emit
/// dual `ML-DSA-87` + `SLH-DSA-SHA2-256s` signatures over `msg` under explicit FIPS 204/205
/// context `domain`, without ever exposing the 128-byte plaintext `PublisherKeyBundle` to callers.
#[allow(clippy::too_many_arguments)]
pub fn sign_wrapped_publisher_dual_ctx(
    current_wrap: &PublisherKeyWrapV1,
    expected_publisher_key_id: &str,
    expected_owner_id: &str,
    expected_key_version: u32,
    recipient_kem_seed: &[u8; ML_KEM_1024_SEED_LEN],
    recipient_ek: &[u8],
    expected_granter_vk: &[u8],
    msg: &[u8],
    domain: &[u8],
) -> Result<(PublisherPublicKeys, Vec<u8>, Vec<u8>), String> {
    let bundle = unwrap_publisher_key_v1(
        current_wrap,
        expected_publisher_key_id,
        expected_owner_id,
        expected_key_version,
        recipient_kem_seed,
        recipient_ek,
        expected_granter_vk,
    )?;
    let pubkeys = bundle.public_keys();
    let (ml_sig, slh_sig) = sign_dual_with_publisher_bundle_ctx(&bundle, msg, domain)?;
    Ok((pubkeys, ml_sig, slh_sig))
}

#[cfg(feature = "wasm")]
#[allow(clippy::too_many_arguments)]
#[wasm_bindgen]
pub fn wasm_sign_wrapped_publisher_dual(
    current_wrap_json: &str,
    expected_publisher_key_id: &str,
    expected_owner_id: &str,
    expected_key_version: u32,
    recipient_kem_seed: Vec<u8>,
    recipient_ek: &[u8],
    expected_granter_vk: &[u8],
    msg: &[u8],
    domain: &str,
) -> Result<String, JsValue> {
    let recipient_kem_seed = Zeroizing::new(recipient_kem_seed);
    if recipient_kem_seed.len() != ML_KEM_1024_SEED_LEN {
        return Err(crate::to_js_err(format!(
            "invalid recipient_kem_seed length: expected {ML_KEM_1024_SEED_LEN}, got {}",
            recipient_kem_seed.len()
        )));
    }
    if domain.is_empty() {
        return Err(crate::to_js_err("signing domain must not be empty".to_string()));
    }
    let current_wrap: PublisherKeyWrapV1 = serde_json::from_str(current_wrap_json)
        .map_err(|e| crate::to_js_err(format!("invalid PublisherKeyWrapV1 JSON: {e}")))?;
    let mut kem_seed = Zeroizing::new([0u8; ML_KEM_1024_SEED_LEN]);
    kem_seed.copy_from_slice(recipient_kem_seed.as_slice());
    let (pubkeys, ml_sig, slh_sig) = sign_wrapped_publisher_dual_ctx(
        &current_wrap,
        expected_publisher_key_id,
        expected_owner_id,
        expected_key_version,
        &kem_seed,
        recipient_ek,
        expected_granter_vk,
        msg,
        domain.as_bytes(),
    )
    .map_err(crate::to_js_err)?;
    let out = WasmDualSignOutput {
        dsa_kid_hex: pubkeys.dsa_kid_hex,
        slh_kid_hex: pubkeys.slh_kid_hex,
        ml_dsa_87_sig_b64: encode_b64url(&ml_sig),
        slh_dsa_sha2_256s_sig_b64: encode_b64url(&slh_sig),
    };
    serde_json::to_string(&out).map_err(|e| JsValue::from_str(&e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{USER_BUNDLE_PLAINTEXT_LEN, encode_hex_lower, ml_kem_1024_public_from_seed};
    use std::sync::atomic::{AtomicBool, Ordering};

    fn owner_keys(tag: u8) -> ([u8; ML_KEM_1024_SEED_LEN], Vec<u8>, [u8; ML_DSA_87_SEED_LEN], Vec<u8>) {
        let kem_seed = [tag; ML_KEM_1024_SEED_LEN];
        let kem_pk = ml_kem_1024_public_from_seed(&kem_seed);
        let dsa_seed = [tag.wrapping_add(0x40); ML_DSA_87_SEED_LEN];
        let dsa_pk = ml_dsa_87_public_from_seed(&dsa_seed);
        (kem_seed, kem_pk, dsa_seed, dsa_pk)
    }

    #[test]
    fn user_secret_bundle_length_is_unchanged() {
        assert_eq!(USER_BUNDLE_PLAINTEXT_LEN, 96);
        assert_eq!(PUBLISHER_BUNDLE_PLAINTEXT_LEN, 128);
        assert_eq!(WRAPPED_PUBLISHER_BUNDLE_LEN, 144);
    }

    #[test]
    fn wrap_unwrap_round_trip_and_multi_owner_uniform_commit() {
        let (alice_kem_seed, alice_ek, alice_dsa_seed, alice_vk) = owner_keys(0x11);
        let (bob_kem_seed, bob_ek, _bob_dsa_seed, _bob_vk) = owner_keys(0x22);

        let recipients = vec![
            PublisherWrapRecipient {
                uid: Some(1000),
                kem_kid_hex: Some(volume_key_id_hex(&alice_ek)),
                kem_pk_b64: encode_b64url(&alice_ek),
            },
            PublisherWrapRecipient {
                uid: Some(1001),
                kem_kid_hex: Some(volume_key_id_hex(&bob_ek)),
                kem_pk_b64: encode_b64url(&bob_ek),
            },
        ];

        let generated = generate_publisher_key_wrapped(
            "pk:org-acme:main",
            "org:acme",
            1,
            &recipients,
            &alice_dsa_seed,
        )
        .expect("generate wrapped publisher key");

        assert_eq!(generated.wraps.len(), 2);
        let w_alice = &generated.wraps[0];
        let w_bob = &generated.wraps[1];

        // Uniform bundle_commit_b64 across all recipient wraps in the batch.
        assert_eq!(w_alice.bundle_commit_b64, w_bob.bundle_commit_b64);
        assert_ne!(w_alice.kem_ct_b64, w_bob.kem_ct_b64);
        assert_eq!(w_alice.version, 1);
        assert_eq!(w_alice.alg, PUBLISHER_KEY_WRAP_ALG);
        assert_eq!(w_alice.sig_alg, PUBLISHER_KEY_WRAP_SIG_ALG);
        assert_eq!(w_alice.key_version, 1);
        assert_eq!(w_alice.dsa_kid_hex, generated.dsa_kid_hex);
        assert_eq!(w_alice.slh_kid_hex, generated.slh_kid_hex);
        assert_eq!(w_alice.granter_dsa_kid_hex, publisher_dsa_kid_hex(&alice_vk));
        assert_eq!(w_alice.recipient_kem_kid_hex, volume_key_id_hex(&alice_ek));
        assert_eq!(w_bob.recipient_kem_kid_hex, volume_key_id_hex(&bob_ek));

        // Verify KID derivation rule: length-prefixed for DSA/SLH, raw SHA-384 for KEM.
        let dsa_pk = decode_b64url_exact::<ML_DSA_87_PUBLIC_KEY_LEN>(&generated.ml_dsa_87_pk_b64, "dsa_pk").unwrap();
        let slh_pk = decode_b64url_exact::<SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN>(&generated.slh_dsa_sha2_256s_pk_b64, "slh_pk").unwrap();
        assert_eq!(
            generated.dsa_kid_hex,
            encode_hex_lower(&sha384(&pqc_common::encode_fields(&[b"ml-dsa-87", &dsa_pk])))
        );
        assert_eq!(
            generated.slh_kid_hex,
            encode_hex_lower(&sha384(&pqc_common::encode_fields(&[b"slh-dsa-sha2-256s", &slh_pk])))
        );
        assert_eq!(w_alice.recipient_kem_kid_hex, encode_hex_lower(&sha384(&alice_ek)));

        // Signatures verify cleanly.
        verify_publisher_key_wrap_v1(w_alice, &alice_vk).expect("verify alice wrap");
        verify_publisher_key_wrap_v1(w_bob, &alice_vk).expect("verify bob wrap");

        // Both owners unwrap identical 128-byte seed bundles.
        let b_alice = unwrap_publisher_key_v1(
            w_alice,
            "pk:org-acme:main",
            "org:acme",
            1,
            &alice_kem_seed,
            &alice_ek,
            &alice_vk,
        )
        .expect("alice unwrap");
        let b_bob = unwrap_publisher_key_v1(
            w_bob,
            "pk:org-acme:main",
            "org:acme",
            1,
            &bob_kem_seed,
            &bob_ek,
            &alice_vk,
        )
        .expect("bob unwrap");
        assert_eq!(*b_alice.to_bytes(), *b_bob.to_bytes());
        assert_eq!(b_alice.public_keys().dsa_kid_hex, generated.dsa_kid_hex);
        assert_eq!(b_alice.public_keys().slh_kid_hex, generated.slh_kid_hex);
        assert_eq!(format!("{b_alice:?}"), "PublisherKeyBundle([REDACTED 128 bytes])");
    }

    #[test]
    fn rewrap_preserves_identity_and_rejects_tampering_before_decapsulation() {
        let (alice_kem_seed, alice_ek, alice_dsa_seed, alice_vk) = owner_keys(0x31);
        let (carol_kem_seed, carol_ek, carol_dsa_seed, carol_vk) = owner_keys(0x41);

        let bundle = PublisherKeyBundle::from_bytes(&[0x5au8; PUBLISHER_BUNDLE_PLAINTEXT_LEN])
            .expect("deterministic bundle");
        let wrap = wrap_publisher_key_v1(
            "pk:org-test:1",
            "org:test",
            1,
            &bundle,
            &alice_ek,
            &alice_dsa_seed,
        )
        .expect("wrap v1");

        // Tampered signature must fail BEFORE decapsulate closure is invoked.
        let mut bad_sig = wrap.clone();
        let mut sig_bytes = decode_b64url_exact::<ML_DSA_87_SIGNATURE_LEN>(&wrap.sig_b64, "sig").unwrap();
        sig_bytes[0] ^= 0x01;
        bad_sig.sig_b64 = encode_b64url(&sig_bytes);
        let decaps_called = AtomicBool::new(false);
        let err = unwrap_publisher_key_v1_inner(
            &bad_sig,
            "pk:org-test:1",
            "org:test",
            1,
            &alice_ek,
            &alice_vk,
            |_| {
                decaps_called.store(true, Ordering::SeqCst);
                unreachable!("decapsulation must not run on bad signature")
            },
        )
        .unwrap_err();
        assert!(err.contains("signature"), "unexpected err: {err}");
        assert!(!decaps_called.load(Ordering::SeqCst));

        // Tampered metadata fields / version / commit / wrapped ciphertext / nonce rejected.
        let mut bad_owner = wrap.clone();
        bad_owner.owner_id = "org:evil".into();
        assert!(verify_publisher_key_wrap_v1(&bad_owner, &alice_vk).is_err());

        let mut bad_ver = wrap.clone();
        bad_ver.key_version = 2;
        assert!(verify_publisher_key_wrap_v1(&bad_ver, &alice_vk).is_err());

        let mut bad_commit = wrap.clone();
        let mut c = decode_b64url_exact::<SHA384_LEN>(&wrap.bundle_commit_b64, "commit").unwrap();
        c[10] ^= 0xff;
        bad_commit.bundle_commit_b64 = encode_b64url(&c);
        assert!(verify_publisher_key_wrap_v1(&bad_commit, &alice_vk).is_err());

        // Even if a malicious granter re-signs a forged `bundle_commit_b64`, unwrap rejects it!
        let forged_commit_input = publisher_key_wrap_v1_signing_input(
            &bad_commit.alg,
            &bad_commit.sig_alg,
            &bad_commit.publisher_key_id,
            &bad_commit.owner_id,
            bad_commit.key_version,
            &bad_commit.dsa_kid_hex,
            &bad_commit.slh_kid_hex,
            &bad_commit.recipient_kem_kid_hex,
            &bad_commit.granter_dsa_kid_hex,
            &decode_b64url_exact(&bad_commit.kem_ct_b64, "ct").unwrap(),
            &decode_b64url_exact(&bad_commit.nonce_b64, "nonce").unwrap(),
            &decode_b64url_exact(&bad_commit.wrapped_bundle_b64, "wb").unwrap(),
            &c,
        );
        bad_commit.sig_b64 = encode_b64url(
            &sign_ml_dsa_87(&alice_dsa_seed, &forged_commit_input, PUBLISHER_KEY_WRAP_SIG_DOMAIN)
                .unwrap(),
        );
        assert!(verify_publisher_key_wrap_v1(&bad_commit, &alice_vk).is_ok());
        let commit_err = unwrap_publisher_key_v1(
            &bad_commit,
            "pk:org-test:1",
            "org:test",
            1,
            &alice_kem_seed,
            &alice_ek,
            &alice_vk,
        )
        .unwrap_err();
        assert!(commit_err.contains("bundle_commit"), "unexpected err: {commit_err}");

        // Wrong expected granter VK rejected.
        assert!(verify_publisher_key_wrap_v1(&wrap, &carol_vk).is_err());

        // Re-wrap for Carol at key_version=2 by re-signing with Carol's key keeps exact bundle.
        let mut tampered_ct = wrap.clone();
        let mut wb = decode_b64url_exact::<WRAPPED_PUBLISHER_BUNDLE_LEN>(&wrap.wrapped_bundle_b64, "wb").unwrap();
        wb[0] ^= 0x80;
        tampered_ct.wrapped_bundle_b64 = encode_b64url(&wb);
        let resigned_ct_input = publisher_key_wrap_v1_signing_input(
            &tampered_ct.alg,
            &tampered_ct.sig_alg,
            &tampered_ct.publisher_key_id,
            &tampered_ct.owner_id,
            tampered_ct.key_version,
            &tampered_ct.dsa_kid_hex,
            &tampered_ct.slh_kid_hex,
            &tampered_ct.recipient_kem_kid_hex,
            &tampered_ct.granter_dsa_kid_hex,
            &decode_b64url_exact(&tampered_ct.kem_ct_b64, "ct").unwrap(),
            &decode_b64url_exact(&tampered_ct.nonce_b64, "nonce").unwrap(),
            &wb,
            &decode_b64url_exact(&tampered_ct.bundle_commit_b64, "commit").unwrap(),
        );
        tampered_ct.sig_b64 = encode_b64url(
            &sign_ml_dsa_87(&alice_dsa_seed, &resigned_ct_input, PUBLISHER_KEY_WRAP_SIG_DOMAIN)
                .unwrap(),
        );
        assert!(
            unwrap_publisher_key_v1(
                &tampered_ct,
                "pk:org-test:1",
                "org:test",
                1,
                &alice_kem_seed,
                &alice_ek,
                &alice_vk,
            )
            .unwrap_err()
            .contains("AES-256-GCM")
        );

        // Wrong key_version on expected unwrap rejected.
        assert!(
            unwrap_publisher_key_v1(
                &wrap,
                "pk:org-test:1",
                "org:test",
                2,
                &alice_kem_seed,
                &alice_ek,
                &alice_vk,
            )
            .is_err()
        );

        let rewrapped = wrap_publisher_key_batch(
            "pk:org-test:1",
            "org:test",
            2,
            &bundle,
            &[PublisherWrapRecipient {
                uid: Some(1002),
                kem_kid_hex: Some(volume_key_id_hex(&carol_ek)),
                kem_pk_b64: encode_b64url(&carol_ek),
            }],
            &carol_dsa_seed,
        )
        .expect("rewrap v2");
        assert_ne!(rewrapped.wraps[0].bundle_commit_b64, wrap.bundle_commit_b64);
        let unwrapped_v2 = unwrap_publisher_key_v1(
            &rewrapped.wraps[0],
            "pk:org-test:1",
            "org:test",
            2,
            &carol_kem_seed,
            &carol_ek,
            &carol_vk,
        )
        .expect("carol unwrap v2");
        assert_eq!(*unwrapped_v2.to_bytes(), *bundle.to_bytes());
    }

    #[test]
    fn offline_ci_deterministic_reconstruction_and_dual_sign_verify() {
        let offline = generate_publisher_key_offline().expect("generate offline publisher key");
        assert!(offline.wraps.is_empty());
        let raw = decode_b64url_exact::<PUBLISHER_BUNDLE_PLAINTEXT_LEN>(
            &offline.offline_bundle_b64,
            "offline_bundle_b64",
        )
        .expect("128-byte offline bundle");
        let reconstructed = PublisherKeyBundle::from_bytes(&raw).expect("reconstruct bundle");
        let pk = reconstructed.public_keys();
        assert_eq!(encode_b64url(&pk.ml_dsa_87_pk), offline.ml_dsa_87_pk_b64);
        assert_eq!(pk.dsa_kid_hex, offline.dsa_kid_hex);
        assert_eq!(
            encode_b64url(&pk.slh_dsa_sha2_256s_pk),
            offline.slh_dsa_sha2_256s_pk_b64
        );
        assert_eq!(pk.slh_kid_hex, offline.slh_kid_hex);
        assert_eq!(pk.ml_dsa_87_pk.len(), ML_DSA_87_PUBLIC_KEY_LEN);
        assert_eq!(pk.slh_dsa_sha2_256s_pk.len(), SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN);

        // Dual sign & verify (deterministic + tamper rejection + domain separation).
        let msg = b"canonical-phase2-publisher-manifest-digest";
        let (ml_sig, slh_sig) =
            sign_dual_with_publisher_bundle(&reconstructed, msg).expect("dual sign");
        assert_eq!(ml_sig.len(), ML_DSA_87_SIGNATURE_LEN);
        assert_eq!(slh_sig.len(), SLH_DSA_SHA2_256S_SIGNATURE_LEN);
        assert!(verify_dual_with_publisher_keys(
            &pk.ml_dsa_87_pk,
            &pk.slh_dsa_sha2_256s_pk,
            msg,
            &ml_sig,
            &slh_sig,
        ));

        // Wrong context rejected.
        assert!(!verify_dual_with_publisher_keys_ctx(
            &pk.ml_dsa_87_pk,
            &pk.slh_dsa_sha2_256s_pk,
            msg,
            b"os.other.domain.v1",
            &ml_sig,
            &slh_sig,
        ));
        // Empty context rejected.
        assert!(sign_dual_with_publisher_bundle_ctx(&reconstructed, msg, b"").is_err());

        // Tampered ML-DSA sig rejected.
        let mut bad_ml = ml_sig.clone();
        bad_ml[0] ^= 0x01;
        assert!(!verify_dual_with_publisher_keys(
            &pk.ml_dsa_87_pk,
            &pk.slh_dsa_sha2_256s_pk,
            msg,
            &bad_ml,
            &slh_sig,
        ));

        // Tampered SLH-DSA sig rejected.
        let mut bad_slh = slh_sig.clone();
        bad_slh[0] ^= 0x01;
        assert!(!verify_dual_with_publisher_keys(
            &pk.ml_dsa_87_pk,
            &pk.slh_dsa_sha2_256s_pk,
            msg,
            &ml_sig,
            &bad_slh,
        ));

        // Tampered message rejected.
        assert!(!verify_dual_with_publisher_keys(
            &pk.ml_dsa_87_pk,
            &pk.slh_dsa_sha2_256s_pk,
            b"tampered",
            &ml_sig,
            &slh_sig,
        ));
    }

    #[test]
    fn batch_rejects_empty_duplicate_and_mismatched_kid() {
        let (_k1, ek1, dsa_seed, _vk) = owner_keys(0x77);
        assert!(
            generate_publisher_key_wrapped("pk:1", "org:a", 1, &[], &dsa_seed).is_err()
        );
        let dup = vec![
            PublisherWrapRecipient {
                uid: Some(1),
                kem_kid_hex: Some(volume_key_id_hex(&ek1)),
                kem_pk_b64: encode_b64url(&ek1),
            },
            PublisherWrapRecipient {
                uid: Some(2),
                kem_kid_hex: None,
                kem_pk_b64: encode_b64url(&ek1),
            },
        ];
        assert!(
            generate_publisher_key_wrapped("pk:1", "org:a", 1, &dup, &dsa_seed)
                .unwrap_err()
                .contains("duplicate")
        );
        let bad_kid = vec![PublisherWrapRecipient {
            uid: Some(1),
            kem_kid_hex: Some("0".repeat(96)),
            kem_pk_b64: encode_b64url(&ek1),
        }];
        assert!(
            generate_publisher_key_wrapped("pk:1", "org:a", 1, &bad_kid, &dsa_seed)
                .unwrap_err()
                .contains("mismatch")
        );
    }

    #[test]
    fn reject_unknown_json_fields_on_wrap() {
        let (_k1, ek1, dsa_seed, _vk) = owner_keys(0x88);
        let bundle = PublisherKeyBundle::from_bytes(&[0x33u8; 128]).unwrap();
        let wrap = wrap_publisher_key_v1("pk:1", "org:a", 1, &bundle, &ek1, &dsa_seed).unwrap();
        let mut val = serde_json::to_value(&wrap).unwrap();
        val.as_object_mut().unwrap().insert("extra".into(), serde_json::json!(true));
        assert!(serde_json::from_value::<PublisherKeyWrapV1>(val).is_err());
    }

    #[test]
    fn sign_wrapped_publisher_dual_ctx_verifies_catalog_ddi_v4_and_rejects_mismatch() {
        let (alice_kem_seed, alice_ek, alice_dsa_seed, alice_vk) = owner_keys(0x91);
        let (_bob_kem_seed, _bob_ek, _bob_dsa_seed, bob_vk) = owner_keys(0x92);
        let generated = generate_publisher_key_wrapped(
            "pk:org-acme:catalog",
            "org:acme",
            2,
            &[PublisherWrapRecipient {
                uid: Some(1000),
                kem_kid_hex: Some(volume_key_id_hex(&alice_ek)),
                kem_pk_b64: encode_b64url(&alice_ek),
            }],
            &alice_dsa_seed,
        )
        .expect("generate wrapped publisher key");
        let wrap = &generated.wraps[0];
        let transcript = b"canonical-catalog-ddi-v4-transcript";
        let domain = b"os.catalog.ddi.v4";
        let (pubkeys, ml_sig, slh_sig) = sign_wrapped_publisher_dual_ctx(
            wrap,
            "pk:org-acme:catalog",
            "org:acme",
            2,
            &alice_kem_seed,
            &alice_ek,
            &alice_vk,
            transcript,
            domain,
        )
        .expect("unwrap and dual-sign");
        assert_eq!(pubkeys.dsa_kid_hex, generated.dsa_kid_hex);
        assert_eq!(pubkeys.slh_kid_hex, generated.slh_kid_hex);
        assert_eq!(ml_sig.len(), ML_DSA_87_SIGNATURE_LEN);
        assert_eq!(slh_sig.len(), SLH_DSA_SHA2_256S_SIGNATURE_LEN);
        let ml_pk: [u8; ML_DSA_87_PUBLIC_KEY_LEN] =
            crate::decode_b64url_exact(&generated.ml_dsa_87_pk_b64, "ml_pk").unwrap();
        let slh_pk: [u8; SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN] =
            crate::decode_b64url_exact(&generated.slh_dsa_sha2_256s_pk_b64, "slh_pk").unwrap();
        assert!(verify_dual_with_publisher_keys_ctx(&ml_pk, &slh_pk, transcript, domain, &ml_sig, &slh_sig));
        assert!(!verify_dual_with_publisher_keys_ctx(&ml_pk, &slh_pk, transcript, b"os.release.v4", &ml_sig, &slh_sig));

        // Wrong owner, key_version, granter VK, or empty domain must fail closed.
        assert!(sign_wrapped_publisher_dual_ctx(wrap, "pk:org-acme:catalog", "org:evil", 2, &alice_kem_seed, &alice_ek, &alice_vk, transcript, domain).is_err());
        assert!(sign_wrapped_publisher_dual_ctx(wrap, "pk:org-acme:catalog", "org:acme", 3, &alice_kem_seed, &alice_ek, &alice_vk, transcript, domain).is_err());
        assert!(sign_wrapped_publisher_dual_ctx(wrap, "pk:org-acme:catalog", "org:acme", 2, &alice_kem_seed, &alice_ek, &bob_vk, transcript, domain).is_err());
        assert!(sign_wrapped_publisher_dual_ctx(wrap, "pk:org-acme:catalog", "org:acme", 2, &alice_kem_seed, &alice_ek, &alice_vk, transcript, b"").is_err());
    }
}
