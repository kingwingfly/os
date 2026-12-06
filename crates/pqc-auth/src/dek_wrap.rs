//! Signed, key-committed `ML-KEM-1024` + `ML-DSA-87` CowFS volume DEK wraps ([`DekWrapV2`],
//! Wave E Step E0).
//!
//! Hosted in `pqc-auth` so browser callers reuse the lazy-loaded `dist/pqc_auth_bg.wasm` bundle
//! inside `vault-host.js` without pulling `ml-kem` or `ml-dsa` into `client_kernel_bg.wasm`,
//! while native crates (`worker`, `os-csi`, `os-nbd`, `utilities`, `os-native`) call the exact
//! same Rust implementation directly.

use crate::{
    AES_GCM_NONCE_LEN, AES_GCM_TAG_LEN, ML_DSA_87_PUBLIC_KEY_LEN, ML_DSA_87_SEED_LEN,
    ML_DSA_87_SIGNATURE_LEN, ML_KEM_1024_CIPHERTEXT_LEN, ML_KEM_1024_PUBLIC_KEY_LEN,
    ML_KEM_1024_SEED_LEN, ML_KEM_1024_SHARED_KEY_LEN, SHA384_LEN, decode_b64url_exact,
    encode_b64url, encode_hex_lower, fill_random, sha384, verify_ml_dsa_87,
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
use subtle::ConstantTimeEq;
#[cfg(feature = "wasm")]
use wasm_bindgen::prelude::*;
use zeroize::{Zeroize, Zeroizing};

type HmacSha384 = Hmac<Sha384>;

/// Wire format version for [`DekWrapV2`].
pub const DEK_WRAP_V2_VERSION: u8 = 2;
/// Byte length of an immutable CowFS volume `origin_lineage_id`.
pub const VOLUME_LINEAGE_ID_LEN: usize = 16;
/// Byte length of a symmetric CowFS volume DEK (AES-256).
pub const VOLUME_DEK_LEN: usize = 32;
/// Byte length of `wrapped_dek` (`32B DEK || 16B AES-256-GCM tag`).
pub const WRAPPED_VOLUME_DEK_LEN: usize = VOLUME_DEK_LEN + AES_GCM_TAG_LEN;

/// HKDF-SHA-384 salt for deriving the 256-bit `kek` wrapping key from the `ML-KEM-1024` shared
/// secret.
pub const HKDF_SALT_VOL_DEK_V2: &[u8] = b"os.vol-dek.v2";
/// HMAC-SHA-384 domain label for key-committing `dek_commit`.
pub const DOMAIN_VOL_DEK_COMMIT_V2: &[u8] = b"os.vol-dek-commit.v2";
/// FIPS 204 `ML-DSA-87` context string, signing transcript domain, and AES-256-GCM AAD domain
/// for [`DekWrapV2`].
pub const CTX_VOL_DEK_WRAP_V2: &[u8] = b"os.vol-dek-wrap.v2";

/// Signed, key-committed `ML-KEM-1024` + `ML-DSA-87` CowFS volume DEK wrap (Wave E).
///
/// All hex fields use strict lowercase ASCII hex; all binary fields use canonical unpadded
/// base64url with exact decoded byte-length validation.
///
/// Key identifiers in `DekWrapV2` are raw `SHA-384(pubkey)` (96 lowercase hex chars):
/// - `recipient_kid_hex = hex(SHA-384(recipient_ek))`
/// - `granter_kid_hex = hex(SHA-384(granter_vk))`
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DekWrapV2 {
    /// Wire version (must be `2`).
    pub version: u8,
    /// 16-byte immutable origin lineage ID as 32 lowercase hex characters.
    pub origin_lineage_id_hex: String,
    /// Volume key epoch (must be `>= 1`).
    pub key_epoch: u32,
    /// `SHA-384(recipient_ek)` as 96 lowercase hex characters.
    pub recipient_kid_hex: String,
    /// `SHA-384(granter_vk)` as 96 lowercase hex characters.
    pub granter_kid_hex: String,
    /// 1568-byte FIPS 203 `ML-KEM-1024` ciphertext (canonical unpadded base64url).
    pub kem_ct_b64: String,
    /// 12-byte random AES-256-GCM nonce (canonical unpadded base64url).
    pub nonce_b64: String,
    /// 48-byte `HMAC-SHA-384(dek, encode_fields(&[b"os.vol-dek-commit.v2", lineage_id, epoch_be]))`.
    pub dek_commit_b64: String,
    /// 48-byte AES-256-GCM wrapped DEK (`32B ciphertext || 16B tag`, canonical unpadded base64url).
    pub wrapped_dek_b64: String,
    /// 4627-byte deterministic FIPS 204 `ML-DSA-87` signature with `ctx = b"os.vol-dek-wrap.v2"`.
    pub granter_sig_b64: String,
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

/// Compute raw 48-byte `DekWrapV2` key identifier (`SHA-384(pubkey)`).
pub fn volume_key_id(pubkey: &[u8]) -> [u8; SHA384_LEN] {
    sha384(pubkey)
}

/// Compute 96-character lowercase hex `DekWrapV2` key identifier (`hex(SHA-384(pubkey))`).
pub fn volume_key_id_hex(pubkey: &[u8]) -> String {
    encode_hex_lower(&sha384(pubkey))
}

/// Reserved all-zero lineage ID (rejected consistently across `os-abi`, `os-cowtree`, `os-cowfs`,
/// and `pqc-auth`).
const ZERO_LINEAGE_ID: [u8; VOLUME_LINEAGE_ID_LEN] = [0u8; VOLUME_LINEAGE_ID_LEN];

fn reject_zero_lineage_id(
    lineage_id: &[u8; VOLUME_LINEAGE_ID_LEN],
    label: &str,
) -> Result<(), String> {
    if bool::from(lineage_id.ct_eq(&ZERO_LINEAGE_ID)) {
        return Err(format!("{label} must not be all-zero"));
    }
    Ok(())
}

/// Compute the 48-byte key-committing MAC over `(origin_lineage_id, key_epoch)` under `dek`:
/// `HMAC-SHA-384(dek, encode_fields(&[b"os.vol-dek-commit.v2", &lineage_id, &key_epoch.to_be_bytes()]))`.
pub fn compute_volume_dek_commit_v2(
    dek: &[u8; VOLUME_DEK_LEN],
    origin_lineage_id: &[u8; VOLUME_LINEAGE_ID_LEN],
    key_epoch: u32,
) -> Result<[u8; SHA384_LEN], String> {
    if key_epoch == 0 {
        return Err("volume key_epoch must be >= 1".to_string());
    }
    reject_zero_lineage_id(origin_lineage_id, "origin_lineage_id")?;
    let msg = pqc_common::encode_fields(&[
        DOMAIN_VOL_DEK_COMMIT_V2,
        origin_lineage_id.as_slice(),
        &key_epoch.to_be_bytes(),
    ]);
    let mut mac = <HmacSha384 as HmacKeyInit>::new_from_slice(dek.as_slice())
        .map_err(|_| "HMAC-SHA-384 initialization failed".to_string())?;
    mac.update(&msg);
    let tag = mac.finalize().into_bytes();
    let mut out = [0u8; SHA384_LEN];
    out.copy_from_slice(tag.as_slice());
    Ok(out)
}

fn derive_dek_wrap_kek(
    shared_secret: &[u8; ML_KEM_1024_SHARED_KEY_LEN],
    lineage_id: &[u8; VOLUME_LINEAGE_ID_LEN],
    key_epoch: u32,
    recipient_kid: &[u8; SHA384_LEN],
    recipient_ek_hash: &[u8; SHA384_LEN],
    kem_ct_hash: &[u8; SHA384_LEN],
) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(pqc_common::hkdf_sha384_derive::<32>(
        shared_secret.as_slice(),
        HKDF_SALT_VOL_DEK_V2,
        &[
            lineage_id.as_slice(),
            &key_epoch.to_be_bytes(),
            recipient_kid.as_slice(),
            recipient_ek_hash.as_slice(),
            kem_ct_hash.as_slice(),
        ],
    ))
}

#[allow(clippy::too_many_arguments)]
fn dek_wrap_v2_aad(
    lineage_id: &[u8; VOLUME_LINEAGE_ID_LEN],
    key_epoch: u32,
    recipient_kid: &[u8; SHA384_LEN],
    recipient_ek_hash: &[u8; SHA384_LEN],
    kem_ct_hash: &[u8; SHA384_LEN],
    dek_commit: &[u8; SHA384_LEN],
    granter_kid: &[u8; SHA384_LEN],
) -> Vec<u8> {
    pqc_common::encode_fields(&[
        CTX_VOL_DEK_WRAP_V2,
        lineage_id.as_slice(),
        &key_epoch.to_be_bytes(),
        recipient_kid.as_slice(),
        recipient_ek_hash.as_slice(),
        kem_ct_hash.as_slice(),
        dek_commit.as_slice(),
        granter_kid.as_slice(),
    ])
}

#[allow(clippy::too_many_arguments)]
fn dek_wrap_v2_signing_input(
    lineage_id: &[u8; VOLUME_LINEAGE_ID_LEN],
    key_epoch: u32,
    recipient_kid: &[u8; SHA384_LEN],
    granter_kid: &[u8; SHA384_LEN],
    kem_ct: &[u8; ML_KEM_1024_CIPHERTEXT_LEN],
    nonce: &[u8; AES_GCM_NONCE_LEN],
    dek_commit: &[u8; SHA384_LEN],
    wrapped_dek: &[u8; WRAPPED_VOLUME_DEK_LEN],
) -> Vec<u8> {
    pqc_common::encode_fields(&[
        CTX_VOL_DEK_WRAP_V2,
        &[DEK_WRAP_V2_VERSION],
        lineage_id.as_slice(),
        &key_epoch.to_be_bytes(),
        recipient_kid.as_slice(),
        granter_kid.as_slice(),
        kem_ct.as_slice(),
        nonce.as_slice(),
        dek_commit.as_slice(),
        wrapped_dek.as_slice(),
    ])
}

struct ParsedDekWrapV2 {
    lineage_id: [u8; VOLUME_LINEAGE_ID_LEN],
    key_epoch: u32,
    recipient_kid: [u8; SHA384_LEN],
    granter_kid: [u8; SHA384_LEN],
    kem_ct: [u8; ML_KEM_1024_CIPHERTEXT_LEN],
    nonce: [u8; AES_GCM_NONCE_LEN],
    dek_commit: [u8; SHA384_LEN],
    wrapped_dek: [u8; WRAPPED_VOLUME_DEK_LEN],
    granter_sig: [u8; ML_DSA_87_SIGNATURE_LEN],
}

fn parse_dek_wrap_v2(wrap: &DekWrapV2) -> Result<ParsedDekWrapV2, String> {
    if wrap.version != DEK_WRAP_V2_VERSION {
        return Err(format!(
            "unsupported DekWrapV2 version {}: expected {DEK_WRAP_V2_VERSION}",
            wrap.version
        ));
    }
    if wrap.key_epoch == 0 {
        return Err("DekWrapV2 key_epoch must be >= 1".to_string());
    }
    let lineage_id =
        decode_hex_lower_exact::<VOLUME_LINEAGE_ID_LEN>(&wrap.origin_lineage_id_hex, "origin_lineage_id_hex")?;
    reject_zero_lineage_id(&lineage_id, "DekWrapV2 origin_lineage_id_hex")?;
    let recipient_kid =
        decode_hex_lower_exact::<SHA384_LEN>(&wrap.recipient_kid_hex, "recipient_kid_hex")?;
    let granter_kid =
        decode_hex_lower_exact::<SHA384_LEN>(&wrap.granter_kid_hex, "granter_kid_hex")?;
    let kem_ct = decode_b64url_exact::<ML_KEM_1024_CIPHERTEXT_LEN>(&wrap.kem_ct_b64, "kem_ct_b64")?;
    let nonce = decode_b64url_exact::<AES_GCM_NONCE_LEN>(&wrap.nonce_b64, "nonce_b64")?;
    let dek_commit = decode_b64url_exact::<SHA384_LEN>(&wrap.dek_commit_b64, "dek_commit_b64")?;
    let wrapped_dek =
        decode_b64url_exact::<WRAPPED_VOLUME_DEK_LEN>(&wrap.wrapped_dek_b64, "wrapped_dek_b64")?;
    let granter_sig =
        decode_b64url_exact::<ML_DSA_87_SIGNATURE_LEN>(&wrap.granter_sig_b64, "granter_sig_b64")?;

    Ok(ParsedDekWrapV2 {
        lineage_id,
        key_epoch: wrap.key_epoch,
        recipient_kid,
        granter_kid,
        kem_ct,
        nonce,
        dek_commit,
        wrapped_dek,
        granter_sig,
    })
}

fn validate_granter_and_sig(
    parsed: &ParsedDekWrapV2,
    expected_granter_vk: &[u8],
) -> Result<(), String> {
    if expected_granter_vk.len() != ML_DSA_87_PUBLIC_KEY_LEN {
        return Err(format!(
            "invalid expected_granter_vk length: expected {ML_DSA_87_PUBLIC_KEY_LEN} bytes, got {}",
            expected_granter_vk.len()
        ));
    }
    let expected_granter_kid = volume_key_id(expected_granter_vk);
    if !bool::from(parsed.granter_kid.ct_eq(&expected_granter_kid)) {
        return Err("DekWrapV2 granter_kid_hex does not match SHA-384(expected_granter_vk)".to_string());
    }
    let signing_input = dek_wrap_v2_signing_input(
        &parsed.lineage_id,
        parsed.key_epoch,
        &parsed.recipient_kid,
        &parsed.granter_kid,
        &parsed.kem_ct,
        &parsed.nonce,
        &parsed.dek_commit,
        &parsed.wrapped_dek,
    );
    if !verify_ml_dsa_87(
        expected_granter_vk,
        &signing_input,
        CTX_VOL_DEK_WRAP_V2,
        &parsed.granter_sig,
    ) {
        return Err("invalid granter ML-DSA-87 signature on DekWrapV2".to_string());
    }
    Ok(())
}

/// Validate all canonical fields, exact byte lengths, `granter_kid_hex == SHA-384(expected_granter_vk)`,
/// and the deterministic `ML-DSA-87` signature (`ctx = b"os.vol-dek-wrap.v2"`) of `wrap`.
///
/// Suitable for zero-knowledge server-side admission checks in `StorageVolume` DO without holding
/// any secret keys or calling `ML-KEM-1024`.
pub fn verify_volume_dek_wrap_v2_signature(
    wrap: &DekWrapV2,
    expected_granter_vk: &[u8],
) -> Result<(), String> {
    let parsed = parse_dek_wrap_v2(wrap)?;
    validate_granter_and_sig(&parsed, expected_granter_vk)
}

/// Wrap a 32-byte CowFS volume `dek` for `recipient_ek` (`ML-KEM-1024`, 1568B), committing the DEK
/// with `HMAC-SHA-384` and signing the entire canonical wrap with the granter's deterministic
/// `ML-DSA-87` key (`ctx = b"os.vol-dek-wrap.v2"`).
pub fn wrap_volume_dek_v2(
    origin_lineage_id: &[u8; VOLUME_LINEAGE_ID_LEN],
    key_epoch: u32,
    dek: &[u8; VOLUME_DEK_LEN],
    recipient_ek: &[u8],
    granter_dsa_seed: &[u8; ML_DSA_87_SEED_LEN],
) -> Result<DekWrapV2, String> {
    if key_epoch == 0 {
        return Err("volume key_epoch must be >= 1".to_string());
    }
    reject_zero_lineage_id(origin_lineage_id, "origin_lineage_id")?;
    if recipient_ek.len() != ML_KEM_1024_PUBLIC_KEY_LEN {
        return Err(format!(
            "invalid recipient_ek length: expected {ML_KEM_1024_PUBLIC_KEY_LEN} bytes, got {}",
            recipient_ek.len()
        ));
    }
    let encoded_ek = ml_kem::Key::<ml_kem::EncapsulationKey1024>::try_from(recipient_ek)
        .map_err(|_| "invalid ML-KEM-1024 recipient encapsulation key".to_string())?;
    // Performs FIPS 203 encapsulation-key modulus validation.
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

    let recipient_ek_hash = sha384(recipient_ek);
    let recipient_kid = recipient_ek_hash;
    let kem_ct_hash = sha384(&kem_ct);

    let mut dsa_seed = ml_dsa::Seed::from(*granter_dsa_seed);
    let granter_sk = ml_dsa::SigningKey::<ml_dsa::MlDsa87>::from_seed(&dsa_seed);
    dsa_seed.zeroize();
    let granter_vk = granter_sk.verifying_key().encode();
    let granter_kid = volume_key_id(granter_vk.as_slice());

    let dek_commit = compute_volume_dek_commit_v2(dek, origin_lineage_id, key_epoch)?;
    let kek = derive_dek_wrap_kek(
        &ss,
        origin_lineage_id,
        key_epoch,
        &recipient_kid,
        &recipient_ek_hash,
        &kem_ct_hash,
    );
    drop(ss);

    let aad = dek_wrap_v2_aad(
        origin_lineage_id,
        key_epoch,
        &recipient_kid,
        &recipient_ek_hash,
        &kem_ct_hash,
        &dek_commit,
        &granter_kid,
    );
    let mut nonce = [0u8; AES_GCM_NONCE_LEN];
    fill_random(&mut nonce)?;
    let cipher = <Aes256Gcm as AesKeyInit>::new((&*kek).into());
    let gcm_nonce = Nonce::from(nonce);
    let wrapped_vec = cipher
        .encrypt(
            &gcm_nonce,
            Payload {
                msg: dek.as_slice(),
                aad: &aad,
            },
        )
        .map_err(|_| "AES-256-GCM DEK wrap failed".to_string())?;
    drop(cipher);
    drop(kek);
    let wrapped_dek: [u8; WRAPPED_VOLUME_DEK_LEN] = wrapped_vec
        .try_into()
        .map_err(|_| "unexpected wrapped DEK ciphertext length".to_string())?;

    let signing_input = dek_wrap_v2_signing_input(
        origin_lineage_id,
        key_epoch,
        &recipient_kid,
        &granter_kid,
        &kem_ct,
        &nonce,
        &dek_commit,
        &wrapped_dek,
    );
    let sig = granter_sk
        .expanded_key()
        .sign_deterministic(&signing_input, CTX_VOL_DEK_WRAP_V2)
        .map_err(|_| "ML-DSA-87 deterministic signing failed".to_string())?;
    let sig_encoded = sig.encode();

    Ok(DekWrapV2 {
        version: DEK_WRAP_V2_VERSION,
        origin_lineage_id_hex: encode_hex_lower(origin_lineage_id),
        key_epoch,
        recipient_kid_hex: encode_hex_lower(&recipient_kid),
        granter_kid_hex: encode_hex_lower(&granter_kid),
        kem_ct_b64: encode_b64url(&kem_ct),
        nonce_b64: encode_b64url(&nonce),
        dek_commit_b64: encode_b64url(&dek_commit),
        wrapped_dek_b64: encode_b64url(&wrapped_dek),
        granter_sig_b64: encode_b64url(sig_encoded.as_slice()),
    })
}

fn unwrap_volume_dek_v2_inner<F>(
    wrap: &DekWrapV2,
    expected_origin_lineage_id: &[u8; VOLUME_LINEAGE_ID_LEN],
    expected_key_epoch: u32,
    recipient_ek: &[u8],
    expected_granter_vk: &[u8],
    decapsulate: F,
) -> Result<Zeroizing<[u8; VOLUME_DEK_LEN]>, String>
where
    F: FnOnce(&[u8; ML_KEM_1024_CIPHERTEXT_LEN]) -> Result<Zeroizing<[u8; ML_KEM_1024_SHARED_KEY_LEN]>, String>,
{
    if expected_key_epoch == 0 {
        return Err("expected_key_epoch must be >= 1".to_string());
    }
    reject_zero_lineage_id(expected_origin_lineage_id, "expected_origin_lineage_id")?;
    if recipient_ek.len() != ML_KEM_1024_PUBLIC_KEY_LEN {
        return Err(format!(
            "invalid recipient_ek length: expected {ML_KEM_1024_PUBLIC_KEY_LEN} bytes, got {}",
            recipient_ek.len()
        ));
    }
    // 1. Validate canonical encoding, exact field lengths, version == 2, key_epoch >= 1,
    //    origin_lineage_id match, key_epoch match, recipient_kid == SHA-384(recipient_ek),
    //    and granter_kid == SHA-384(expected_granter_vk).
    let parsed = parse_dek_wrap_v2(wrap)?;
    if parsed.key_epoch != expected_key_epoch {
        return Err(format!(
            "DekWrapV2 key_epoch mismatch: expected {expected_key_epoch}, got {}",
            parsed.key_epoch
        ));
    }
    if !bool::from(parsed.lineage_id.ct_eq(expected_origin_lineage_id)) {
        return Err("DekWrapV2 origin_lineage_id_hex mismatch".to_string());
    }
    let recipient_ek_hash = sha384(recipient_ek);
    if !bool::from(parsed.recipient_kid.ct_eq(&recipient_ek_hash)) {
        return Err("DekWrapV2 recipient_kid_hex does not match SHA-384(recipient_ek)".to_string());
    }
    // Validate FIPS 203 modulus encoding on recipient_ek as well.
    let encoded_ek = ml_kem::Key::<ml_kem::EncapsulationKey1024>::try_from(recipient_ek)
        .map_err(|_| "invalid ML-KEM-1024 recipient encapsulation key".to_string())?;
    let _ = ml_kem::EncapsulationKey1024::new(&encoded_ek)
        .map_err(|_| "invalid ML-KEM-1024 recipient encapsulation key encoding".to_string())?;

    // 2. Verify granter's ML-DSA-87 signature BEFORE touching recipient KEM secret key or calling
    //    ML-KEM-1024 decapsulation.
    validate_granter_and_sig(&parsed, expected_granter_vk)?;

    // 3. Decapsulate shared secret `ss` and derive `kek`, zeroizing both immediately after use.
    let ss = decapsulate(&parsed.kem_ct)?;
    let kem_ct_hash = sha384(&parsed.kem_ct);
    let kek = derive_dek_wrap_kek(
        &ss,
        &parsed.lineage_id,
        parsed.key_epoch,
        &parsed.recipient_kid,
        &recipient_ek_hash,
        &kem_ct_hash,
    );
    drop(ss);

    // 4. Decrypt `dek` via AES-256-GCM with canonical AAD.
    let aad = dek_wrap_v2_aad(
        &parsed.lineage_id,
        parsed.key_epoch,
        &parsed.recipient_kid,
        &recipient_ek_hash,
        &kem_ct_hash,
        &parsed.dek_commit,
        &parsed.granter_kid,
    );
    let cipher = <Aes256Gcm as AesKeyInit>::new((&*kek).into());
    let gcm_nonce = Nonce::from(parsed.nonce);
    let pt = Zeroizing::new(
        cipher
            .decrypt(
                &gcm_nonce,
                Payload {
                    msg: parsed.wrapped_dek.as_slice(),
                    aad: &aad,
                },
            )
            .map_err(|_| "AES-256-GCM DEK unwrap authentication failed".to_string())?,
    );
    drop(cipher);
    drop(kek);
    if pt.len() != VOLUME_DEK_LEN {
        return Err("invalid decrypted volume DEK length".to_string());
    }
    let mut dek = Zeroizing::new([0u8; VOLUME_DEK_LEN]);
    dek.copy_from_slice(pt.as_slice());
    drop(pt);

    // 5. Recompute `dek_commit` and verify in constant time via `hmac::Mac::verify_slice`.
    let commit_msg = pqc_common::encode_fields(&[
        DOMAIN_VOL_DEK_COMMIT_V2,
        parsed.lineage_id.as_slice(),
        &parsed.key_epoch.to_be_bytes(),
    ]);
    let mut mac = <HmacSha384 as HmacKeyInit>::new_from_slice(dek.as_slice())
        .map_err(|_| "HMAC-SHA-384 initialization failed".to_string())?;
    mac.update(&commit_msg);
    mac.verify_slice(&parsed.dek_commit)
        .map_err(|_| "DekWrapV2 dek_commit verification failed".to_string())?;

    Ok(dek)
}

/// Strictly verify and unwrap a [`DekWrapV2`], returning `Zeroizing<[u8; 32]>`.
///
/// Enforces:
/// 1. Exact field lengths, `version == 2`, `key_epoch >= 1`, `origin_lineage_id` match,
///    `key_epoch` match, `recipient_kid == SHA-384(recipient_ek)`, and
///    `granter_kid == SHA-384(expected_granter_vk)`.
/// 2. `ML-DSA-87` signature verification (`ctx = b"os.vol-dek-wrap.v2"`) strictly BEFORE expanding
///    `recipient_kem_seed` or invoking `ML-KEM-1024` decapsulation.
/// 3. Constant-time confirmation that `recipient_kem_seed` expands to `recipient_ek`, followed by
///    `ML-KEM-1024` decapsulation and immediate zeroization of `ss` and `kek`.
/// 4. `AES-256-GCM` decryption bound to canonical `aad`.
/// 5. Constant-time `HMAC-SHA-384` verification of `dek_commit` before releasing the DEK.
pub fn unwrap_volume_dek_v2(
    wrap: &DekWrapV2,
    expected_origin_lineage_id: &[u8; VOLUME_LINEAGE_ID_LEN],
    expected_key_epoch: u32,
    recipient_kem_seed: &[u8; ML_KEM_1024_SEED_LEN],
    recipient_ek: &[u8],
    expected_granter_vk: &[u8],
) -> Result<Zeroizing<[u8; VOLUME_DEK_LEN]>, String> {
    unwrap_volume_dek_v2_inner(
        wrap,
        expected_origin_lineage_id,
        expected_key_epoch,
        recipient_ek,
        expected_granter_vk,
        |kem_ct| {
            let mut seed = ml_kem::Seed::from(*recipient_kem_seed);
            let dk = ml_kem::DecapsulationKey1024::from_seed(seed);
            seed.as_mut_slice().zeroize();
            let derived_ek = dk.encapsulation_key().to_bytes();
            if !bool::from(derived_ek.as_slice().ct_eq(recipient_ek)) {
                return Err(
                    "recipient_kem_seed does not correspond to recipient_ek".to_string()
                );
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

// ---------------------------------------------------------------------------
// `#[wasm_bindgen]` Browser Worker Exports (zero JS secret base64 strings)
// ---------------------------------------------------------------------------

/// Wrap a 32-byte volume DEK for `recipient_ek` (`Uint8Array(1568)`) signed by `granter_dsa_seed`
/// (`Uint8Array(32)`), returning canonical JSON of [`DekWrapV2`].
///
/// Accepts owned `Vec<u8>` buffers for `dek_bytes` and `granter_dsa_seed` so `wasm-bindgen`
/// transfers ownership into Rust, which immediately wraps both in `Zeroizing` and wipes WASM
/// linear memory before deallocation.
#[cfg(feature = "wasm")]
#[wasm_bindgen]
pub fn wasm_wrap_volume_dek_v2(
    origin_lineage_id_hex: &str,
    key_epoch: u32,
    dek_bytes: Vec<u8>,
    recipient_ek: &[u8],
    granter_dsa_seed: Vec<u8>,
) -> Result<String, JsValue> {
    let dek_bytes = Zeroizing::new(dek_bytes);
    let granter_dsa_seed = Zeroizing::new(granter_dsa_seed);
    let lineage_id =
        decode_hex_lower_exact::<VOLUME_LINEAGE_ID_LEN>(origin_lineage_id_hex, "origin_lineage_id_hex")
            .map_err(crate::to_js_err)?;
    if dek_bytes.len() != VOLUME_DEK_LEN {
        return Err(crate::to_js_err(format!(
            "invalid dek_bytes length: expected {VOLUME_DEK_LEN}, got {}",
            dek_bytes.len()
        )));
    }
    if granter_dsa_seed.len() != ML_DSA_87_SEED_LEN {
        return Err(crate::to_js_err(format!(
            "invalid granter_dsa_seed length: expected {ML_DSA_87_SEED_LEN}, got {}",
            granter_dsa_seed.len()
        )));
    }
    let mut dek = Zeroizing::new([0u8; VOLUME_DEK_LEN]);
    dek.copy_from_slice(dek_bytes.as_slice());
    let mut dsa_seed = Zeroizing::new([0u8; ML_DSA_87_SEED_LEN]);
    dsa_seed.copy_from_slice(granter_dsa_seed.as_slice());

    let wrapped = wrap_volume_dek_v2(&lineage_id, key_epoch, &dek, recipient_ek, &dsa_seed)
        .map_err(crate::to_js_err)?;
    serde_json::to_string(&wrapped).map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Verify and unwrap a [`DekWrapV2`] JSON string inside the dedicated kernel Worker, returning the
/// raw 32-byte DEK directly as `Uint8Array` (never creating a JS base64 string of the DEK).
///
/// Accepts an owned `Vec<u8>` for `recipient_kem_seed` (`64` bytes), immediately wrapping it in
/// `Zeroizing` so WASM linear memory is wiped before deallocation.
#[cfg(feature = "wasm")]
#[wasm_bindgen]
pub fn wasm_unwrap_volume_dek_v2(
    wrap_json: &str,
    expected_origin_lineage_id_hex: &str,
    expected_key_epoch: u32,
    recipient_kem_seed: Vec<u8>,
    recipient_ek: &[u8],
    expected_granter_vk: &[u8],
) -> Result<js_sys::Uint8Array, JsValue> {
    let recipient_kem_seed = Zeroizing::new(recipient_kem_seed);
    if recipient_kem_seed.len() != ML_KEM_1024_SEED_LEN {
        return Err(crate::to_js_err(format!(
            "invalid recipient_kem_seed length: expected {ML_KEM_1024_SEED_LEN}, got {}",
            recipient_kem_seed.len()
        )));
    }
    let expected_lineage = decode_hex_lower_exact::<VOLUME_LINEAGE_ID_LEN>(
        expected_origin_lineage_id_hex,
        "expected_origin_lineage_id_hex",
    )
    .map_err(crate::to_js_err)?;
    let wrap: DekWrapV2 = serde_json::from_str(wrap_json)
        .map_err(|e| JsValue::from_str(&format!("invalid DekWrapV2 JSON: {e}")))?;
    let mut kem_seed = Zeroizing::new([0u8; ML_KEM_1024_SEED_LEN]);
    kem_seed.copy_from_slice(recipient_kem_seed.as_slice());

    let dek = unwrap_volume_dek_v2(
        &wrap,
        &expected_lineage,
        expected_key_epoch,
        &kem_seed,
        recipient_ek,
        expected_granter_vk,
    )
    .map_err(crate::to_js_err)?;
    Ok(js_sys::Uint8Array::from(dek.as_slice()))
}

/// Verify the `ML-DSA-87` signature and canonical structure of a [`DekWrapV2`] JSON string.
#[cfg(feature = "wasm")]
#[wasm_bindgen]
pub fn wasm_verify_volume_dek_wrap_v2_signature(
    wrap_json: &str,
    expected_granter_vk: &[u8],
) -> bool {
    let Ok(wrap) = serde_json::from_str::<DekWrapV2>(wrap_json) else {
        return false;
    };
    verify_volume_dek_wrap_v2_signature(&wrap, expected_granter_vk).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ml_dsa_87_public_from_seed, ml_kem_1024_public_from_seed};
    use std::sync::atomic::{AtomicBool, Ordering};

    fn test_keys() -> (
        [u8; ML_KEM_1024_SEED_LEN],
        Vec<u8>,
        [u8; ML_DSA_87_SEED_LEN],
        Vec<u8>,
    ) {
        let recipient_kem_seed = [0x17u8; ML_KEM_1024_SEED_LEN];
        let recipient_ek = ml_kem_1024_public_from_seed(&recipient_kem_seed);
        let granter_dsa_seed = [0x29u8; ML_DSA_87_SEED_LEN];
        let granter_vk = ml_dsa_87_public_from_seed(&granter_dsa_seed);
        (recipient_kem_seed, recipient_ek, granter_dsa_seed, granter_vk)
    }

    #[test]
    fn dek_wrap_v2_roundtrip_and_strict_serde() {
        let (recipient_kem_seed, recipient_ek, granter_dsa_seed, granter_vk) = test_keys();
        let lineage = [0x42u8; VOLUME_LINEAGE_ID_LEN];
        let epoch = 5;
        let dek = [0x9au8; VOLUME_DEK_LEN];

        let wrap =
            wrap_volume_dek_v2(&lineage, epoch, &dek, &recipient_ek, &granter_dsa_seed).unwrap();
        assert_eq!(wrap.version, 2);
        assert_eq!(wrap.origin_lineage_id_hex, "42".repeat(16));
        assert_eq!(wrap.key_epoch, 5);
        assert_eq!(wrap.recipient_kid_hex, volume_key_id_hex(&recipient_ek));
        assert_eq!(wrap.recipient_kid_hex.len(), 96);
        assert_eq!(wrap.granter_kid_hex, volume_key_id_hex(&granter_vk));
        assert_eq!(wrap.granter_kid_hex.len(), 96);

        // Server-side admission check succeeds without any secret keys.
        assert!(verify_volume_dek_wrap_v2_signature(&wrap, &granter_vk).is_ok());

        // Strict JSON round-trip and deny_unknown_fields.
        let json = serde_json::to_string(&wrap).unwrap();
        let decoded: DekWrapV2 = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, wrap);
        let with_extra = json.replacen("\"version\":2", "\"version\":2,\"extra\":1", 1);
        assert!(serde_json::from_str::<DekWrapV2>(&with_extra).is_err());

        // Recipient unwraps and recovers exact 32-byte DEK.
        let recovered = unwrap_volume_dek_v2(
            &wrap,
            &lineage,
            epoch,
            &recipient_kem_seed,
            &recipient_ek,
            &granter_vk,
        )
        .unwrap();
        assert_eq!(*recovered, dek);

        // Key epoch 0 rejected.
        assert!(wrap_volume_dek_v2(&lineage, 0, &dek, &recipient_ek, &granter_dsa_seed).is_err());
    }

    #[test]
    fn dek_wrap_v2_rejects_forged_signature_before_decapsulation() {
        let (_recipient_kem_seed, recipient_ek, granter_dsa_seed, granter_vk) = test_keys();
        let lineage = [0x11u8; VOLUME_LINEAGE_ID_LEN];
        let epoch = 1;
        let dek = [0x33u8; VOLUME_DEK_LEN];
        let mut forged =
            wrap_volume_dek_v2(&lineage, epoch, &dek, &recipient_ek, &granter_dsa_seed).unwrap();

        // Flip a single bit in granter_sig_b64.
        let mut sig =
            decode_b64url_exact::<ML_DSA_87_SIGNATURE_LEN>(&forged.granter_sig_b64, "sig").unwrap();
        sig[0] ^= 0x01;
        forged.granter_sig_b64 = encode_b64url(&sig);

        assert!(verify_volume_dek_wrap_v2_signature(&forged, &granter_vk).is_err());

        let decaps_called = AtomicBool::new(false);
        let err = unwrap_volume_dek_v2_inner(
            &forged,
            &lineage,
            epoch,
            &recipient_ek,
            &granter_vk,
            |_| {
                decaps_called.store(true, Ordering::SeqCst);
                panic!("ML-KEM-1024 decapsulation MUST NOT run before ML-DSA-87 signature verifies");
            },
        )
        .unwrap_err();
        assert!(!decaps_called.load(Ordering::SeqCst));
        assert!(err.contains("signature"), "unexpected error: {err}");

        // Even via public unwrap_volume_dek_v2 with a deliberately mismatched recipient_kem_seed,
        // signature failure fires first (never reaching seed expansion / decapsulation).
        let wrong_seed = [0xffu8; ML_KEM_1024_SEED_LEN];
        let err_pub =
            unwrap_volume_dek_v2(&forged, &lineage, epoch, &wrong_seed, &recipient_ek, &granter_vk)
                .unwrap_err();
        assert!(err_pub.contains("signature"), "unexpected error: {err_pub}");
    }

    #[test]
    fn dek_wrap_v2_rejects_wrong_dek_commit_even_with_valid_signature() {
        let (recipient_kem_seed, recipient_ek, granter_dsa_seed, granter_vk) = test_keys();
        let lineage = [0x55u8; VOLUME_LINEAGE_ID_LEN];
        let epoch = 2;
        let dek = [0x77u8; VOLUME_DEK_LEN];
        let other_dek = [0x88u8; VOLUME_DEK_LEN];

        // Construct a validly encrypted and validly ML-DSA-87-signed wrap whose `dek_commit`
        // commits to `other_dek` instead of the wrapped `dek` (equivocating granter test).
        let encoded_ek = ml_kem::Key::<ml_kem::EncapsulationKey1024>::try_from(recipient_ek.as_slice())
            .unwrap();
        let ek = ml_kem::EncapsulationKey1024::new(&encoded_ek).unwrap();
        let m = ml_kem::B32::from([0x05u8; 32]);
        let (ct, raw_ss) = ek.encapsulate_deterministic(&m);
        let mut kem_ct = [0u8; ML_KEM_1024_CIPHERTEXT_LEN];
        kem_ct.copy_from_slice(ct.as_slice());
        let mut ss = [0u8; ML_KEM_1024_SHARED_KEY_LEN];
        ss.copy_from_slice(raw_ss.as_slice());

        let recipient_ek_hash = sha384(&recipient_ek);
        let kem_ct_hash = sha384(&kem_ct);
        let granter_kid = volume_key_id(&granter_vk);
        let bogus_commit = compute_volume_dek_commit_v2(&other_dek, &lineage, epoch).unwrap();
        let kek = derive_dek_wrap_kek(
            &ss,
            &lineage,
            epoch,
            &recipient_ek_hash,
            &recipient_ek_hash,
            &kem_ct_hash,
        );
        let aad = dek_wrap_v2_aad(
            &lineage,
            epoch,
            &recipient_ek_hash,
            &recipient_ek_hash,
            &kem_ct_hash,
            &bogus_commit,
            &granter_kid,
        );
        let nonce = [0x12u8; AES_GCM_NONCE_LEN];
        let cipher = <Aes256Gcm as AesKeyInit>::new((&*kek).into());
        let gcm_nonce = Nonce::from(nonce);
        let wrapped_dek: [u8; WRAPPED_VOLUME_DEK_LEN] = cipher
            .encrypt(
                &gcm_nonce,
                Payload {
                    msg: &dek,
                    aad: &aad,
                },
            )
            .unwrap()
            .try_into()
            .unwrap();
        let signing_input = dek_wrap_v2_signing_input(
            &lineage,
            epoch,
            &recipient_ek_hash,
            &granter_kid,
            &kem_ct,
            &nonce,
            &bogus_commit,
            &wrapped_dek,
        );
        let sig = crate::sign_ml_dsa_87(&granter_dsa_seed, &signing_input, CTX_VOL_DEK_WRAP_V2)
            .unwrap();

        let equivocating = DekWrapV2 {
            version: DEK_WRAP_V2_VERSION,
            origin_lineage_id_hex: encode_hex_lower(&lineage),
            key_epoch: epoch,
            recipient_kid_hex: encode_hex_lower(&recipient_ek_hash),
            granter_kid_hex: encode_hex_lower(&granter_kid),
            kem_ct_b64: encode_b64url(&kem_ct),
            nonce_b64: encode_b64url(&nonce),
            dek_commit_b64: encode_b64url(&bogus_commit),
            wrapped_dek_b64: encode_b64url(&wrapped_dek),
            granter_sig_b64: encode_b64url(&sig),
        };
        // Server signature check sees a structurally valid signed wrap,
        assert!(verify_volume_dek_wrap_v2_signature(&equivocating, &granter_vk).is_ok());
        // ...but recipient rejects the mismatched `dek_commit` in constant time!
        let err = unwrap_volume_dek_v2(
            &equivocating,
            &lineage,
            epoch,
            &recipient_kem_seed,
            &recipient_ek,
            &granter_vk,
        )
        .unwrap_err();
        assert!(err.contains("dek_commit"), "unexpected error: {err}");
    }

    #[test]
    fn dek_wrap_v2_rejects_wrong_lineage_epoch_recipient_granter_and_noncanonical_hex() {
        let (recipient_kem_seed, recipient_ek, granter_dsa_seed, granter_vk) = test_keys();
        let other_kem_seed = [0x61u8; ML_KEM_1024_SEED_LEN];
        let other_ek = ml_kem_1024_public_from_seed(&other_kem_seed);
        let other_dsa_seed = [0x71u8; ML_DSA_87_SEED_LEN];
        let other_vk = ml_dsa_87_public_from_seed(&other_dsa_seed);

        let lineage = [0xabu8; VOLUME_LINEAGE_ID_LEN];
        let other_lineage = [0xcdu8; VOLUME_LINEAGE_ID_LEN];
        let epoch = 3;
        let dek = [0xefu8; VOLUME_DEK_LEN];
        let wrap =
            wrap_volume_dek_v2(&lineage, epoch, &dek, &recipient_ek, &granter_dsa_seed).unwrap();

        // Wrong lineage_id.
        assert!(
            unwrap_volume_dek_v2(
                &wrap,
                &other_lineage,
                epoch,
                &recipient_kem_seed,
                &recipient_ek,
                &granter_vk,
            )
            .is_err()
        );
        // Wrong key_epoch.
        assert!(
            unwrap_volume_dek_v2(
                &wrap,
                &lineage,
                epoch + 1,
                &recipient_kem_seed,
                &recipient_ek,
                &granter_vk,
            )
            .is_err()
        );
        // Wrong recipient_ek.
        assert!(
            unwrap_volume_dek_v2(
                &wrap,
                &lineage,
                epoch,
                &other_kem_seed,
                &other_ek,
                &granter_vk,
            )
            .is_err()
        );
        // Mismatched recipient_kem_seed vs recipient_ek.
        assert!(
            unwrap_volume_dek_v2(
                &wrap,
                &lineage,
                epoch,
                &other_kem_seed,
                &recipient_ek,
                &granter_vk,
            )
            .is_err()
        );
        // Wrong expected_granter_vk.
        assert!(
            unwrap_volume_dek_v2(
                &wrap,
                &lineage,
                epoch,
                &recipient_kem_seed,
                &recipient_ek,
                &other_vk,
            )
            .is_err()
        );
        // Non-canonical uppercase hex rejected.
        let mut upper = wrap.clone();
        upper.origin_lineage_id_hex = upper.origin_lineage_id_hex.to_ascii_uppercase();
        assert!(verify_volume_dek_wrap_v2_signature(&upper, &granter_vk).is_err());
        // Wrong version rejected.
        let mut bad_ver = wrap;
        bad_ver.version = 1;
        assert!(verify_volume_dek_wrap_v2_signature(&bad_ver, &granter_vk).is_err());
    }

    #[test]
    fn rejects_zero_lineage_id_in_commit_wrap_verify_and_unwrap() {
        let (recipient_kem_seed, recipient_ek, granter_dsa_seed, granter_vk) = test_keys();
        let zero_lineage = [0u8; VOLUME_LINEAGE_ID_LEN];
        let valid_lineage = [0x17u8; VOLUME_LINEAGE_ID_LEN];
        let epoch = 1u32;
        let dek = [0x29u8; VOLUME_DEK_LEN];

        assert!(compute_volume_dek_commit_v2(&dek, &zero_lineage, epoch).is_err());
        assert!(
            wrap_volume_dek_v2(&zero_lineage, epoch, &dek, &recipient_ek, &granter_dsa_seed)
                .is_err()
        );

        let valid_wrap =
            wrap_volume_dek_v2(&valid_lineage, epoch, &dek, &recipient_ek, &granter_dsa_seed)
                .expect("wrap with non-zero lineage");
        let mut zero_wrap = valid_wrap.clone();
        zero_wrap.origin_lineage_id_hex = "00".repeat(VOLUME_LINEAGE_ID_LEN);
        assert!(parse_dek_wrap_v2(&zero_wrap).is_err());
        assert!(verify_volume_dek_wrap_v2_signature(&zero_wrap, &granter_vk).is_err());
        assert!(
            unwrap_volume_dek_v2(
                &zero_wrap,
                &zero_lineage,
                epoch,
                &recipient_kem_seed,
                &recipient_ek,
                &granter_vk,
            )
            .is_err()
        );
        assert!(
            unwrap_volume_dek_v2(
                &valid_wrap,
                &zero_lineage,
                epoch,
                &recipient_kem_seed,
                &recipient_ek,
                &granter_vk,
            )
            .is_err()
        );
    }
}
