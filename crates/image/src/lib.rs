#![forbid(unsafe_code)]

//! Exact-byte pure-PQC (CNSA 2.0) image verification shared by build tools and the runtime.
//!
//! Uses mandatory dual FIPS 204 ML-DSA-87 (`ml-dsa-87`) + FIPS 205 SLH-DSA-SHA2-256s
//! (`slh-dsa-sha2-256s`) v4 signatures over identical canonical bytes, offline cold-root
//! delegations for `official_public` catalog publishing, dual-signed root trust rotations, and
//! FIPS 180-4 SHA-384 for all content & manifest digests.
//! A verified publisher is not an authorization to mount or execute anything.
//!
//! Disable the default `signing` Cargo feature (`default-features = false`) for a strictly
//! verify-only build containing zero signing or key-generation code.

mod composition;
mod strict;
pub use composition::Composition;
pub use strict::parse;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
#[cfg(feature = "signing")]
use ml_dsa::Keypair as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha384};
use std::collections::{BTreeMap, BTreeSet};

pub const MANIFEST_MAX: usize = 4 * 1024 * 1024;
pub const ENTRIES_MAX: usize = 16_384;
pub const ABI: u32 = 1;
/// Matches `abi::contract::RELEASE_VERSION` (Contract v2 #76/#78).
pub const PROTOCOL: u32 = 2;

/// Legacy pure-PQC v3 image manifest schema version (explicitly rejected by v4 verifiers).
pub const IMAGE_VERSION_V3: u32 = 3;
/// Legacy pure-PQC v3 release manifest schema version (explicitly rejected by v4 verifiers).
pub const RELEASE_VERSION_V3: u32 = 3;
/// Legacy pure-PQC v3 trust bundle schema version (explicitly rejected by v4 verifiers).
pub const TRUST_VERSION_V3: u32 = 3;
/// Legacy pure-PQC v3 detached signature schema version (explicitly rejected by v4 verifiers).
pub const SIGNATURE_VERSION_V3: u32 = 3;

/// Pure-PQC v4 image manifest schema version.
pub const IMAGE_VERSION: u32 = 4;
/// Pure-PQC v4 release manifest schema version.
pub const RELEASE_VERSION: u32 = 4;
/// Pure-PQC v4 trust bundle schema version.
pub const TRUST_VERSION: u32 = 4;
/// Pure-PQC v4 detached and dual signature schema version.
pub const SIGNATURE_VERSION: u32 = 4;
/// Pure-PQC v4 catalog DDI manifest schema version.
pub const CATALOG_DDI_VERSION: u32 = 4;
/// Pure-PQC v4 cold-root delegation schema version.
pub const DELEGATION_VERSION: u32 = 4;
/// Pure-PQC v3 trust rotation payload & signature bundle schema version (backward-compatible chain).
pub const ROTATION_VERSION: u32 = 3;
/// Matches `abi::contract::HOST_ADAPTER_VERSION` (HostAdapter v2, Contract v2).
pub const HOST_ADAPTER: u32 = 2;
/// `OsAuthority` schema version (synchronized with `crates/worker/src/db.rs` `SCHEMA_VERSION`).
pub const SCHEMA: u32 = 11;
pub const LEVEL: u32 = 1;
pub const CHUNK_SIZE_MIN: u32 = 64 * 1024;
pub const CHUNK_SIZE_DEFAULT: u32 = 256 * 1024;
pub const CHUNK_SIZE_MAX: u32 = 1024 * 1024;
pub const MAX_CONCURRENT_CHUNK_FETCHES: usize = 4;
/// Maximum number of embedded cold-root delegations permitted in a single [`Trust`] bundle.
pub const MAX_TRUST_DELEGATIONS: usize = 256;
/// Maximum number of revoked delegation IDs permitted in a single [`Trust`] bundle or rotation.
pub const MAX_REVOKED_DELEGATIONS: usize = 4096;
/// Maximum byte length of a kernel/UKI `default_cmdline` string.
pub const MAX_KERNEL_CMDLINE_LEN: usize = 4096;

/// Authoritative publisher name for `official_public` catalogs and cold-root delegations.
pub const OFFICIAL_PUBLISHER: &str = "root";
/// Declared encryption mode for `official_public` catalog DDIs.
pub const ENCRYPTION_MODE_PUBLIC_UNENCRYPTED: &str = "public_unencrypted";
/// Declared encryption mode for `private` and `org` catalog DDIs (mandatory Wave E ZK).
pub const ENCRYPTION_MODE_ENCRYPTED: &str = "encrypted";

/// FIPS 204 ML-DSA-87 algorithm identifier.
pub const ALG_ML_DSA_87: &str = "ml-dsa-87";
/// FIPS 205 SLH-DSA-SHA2-256s algorithm identifier.
pub const ALG_SLH_DSA_SHA2_256S: &str = "slh-dsa-sha2-256s";

/// FIPS 204 ML-DSA-87 seed length in bytes.
pub const ML_DSA_87_SEED_LEN: usize = 32;
/// FIPS 204 ML-DSA-87 encoded public key length in bytes.
pub const ML_DSA_87_PUBLIC_KEY_LEN: usize = 2592;
/// FIPS 204 ML-DSA-87 encoded signature length in bytes.
pub const ML_DSA_87_SIGNATURE_LEN: usize = 4627;

/// FIPS 205 SLH-DSA-SHA2-256s serialized secret key length in bytes (`sk_seed || sk_prf || pk_seed || pk_root`).
pub const SLH_DSA_SHA2_256S_SECRET_KEY_LEN: usize = 128;
/// FIPS 205 SLH-DSA-SHA2-256s encoded public key length in bytes.
pub const SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN: usize = 64;
/// FIPS 205 SLH-DSA-SHA2-256s encoded signature length in bytes.
pub const SLH_DSA_SHA2_256S_SIGNATURE_LEN: usize = 29_792;
/// Maximum FIPS 204 §5.2 / FIPS 205 §10.2 context string length in bytes.
pub const MAX_CONTEXT_LEN: usize = 255;

/// Legacy v3 signing context (explicitly rejected by v4 verifiers; kept for error reporting).
pub const SIGNING_DOMAIN_RELEASE_V3: &str = "os.release.v3";
/// Legacy v3 signing context (explicitly rejected by v4 verifiers; kept for error reporting).
pub const SIGNING_DOMAIN_IMAGE_V3: &str = "os.image.v3";
/// Legacy v3 signing context (explicitly rejected by v4 verifiers; kept for error reporting).
pub const SIGNING_DOMAIN_OCI_ARTIFACT_V3: &str = "os.oci.artifact.v3";
/// Legacy v3 signing context (explicitly rejected by v4 verifiers; kept for error reporting).
pub const SIGNING_DOMAIN_KERNEL_V3: &str = "os.kernel.v3";
/// Signing context (`ctx = domain.as_bytes()`) for dual-signed root trust rotation (`root_mldsa_keys` AND `root_slh_keys`).
pub const SIGNING_DOMAIN_TRUST_ROTATION_V3: &str = "os.trust.rotation.v3";

/// v4 dual-signature signing context (`ctx = domain.as_bytes()`) for Release v4 manifests.
pub const SIGNING_DOMAIN_RELEASE_V4: &str = "os.release.v4";
/// v4 dual-signature signing context (`ctx = domain.as_bytes()`) for Image v4 manifests.
pub const SIGNING_DOMAIN_IMAGE_V4: &str = "os.image.v4";
/// v4 dual-signature signing context (`ctx = domain.as_bytes()`) for OCI artifact referrers.
pub const SIGNING_DOMAIN_OCI_ARTIFACT_V4: &str = "os.oci.artifact.v4";
/// v4 dual-signature signing context (`ctx = domain.as_bytes()`) for `WasmKernelDescriptor` / UKI artifacts.
pub const SIGNING_DOMAIN_KERNEL_V4: &str = "os.kernel.v4";
/// v4 dual-signature signing context (`ctx = domain.as_bytes()`) for `CatalogDdiManifestV4` transcripts.
pub const SIGNING_DOMAIN_CATALOG_DDI_V4: &str = "os.catalog.ddi.v4";
/// v4 dual-signature signing context (`ctx = domain.as_bytes()`) for `ColdRootDelegationV4` transcripts.
pub const SIGNING_DOMAIN_DELEGATION_V4: &str = "os.delegation.v4";
/// Dual-signature signing context (`ctx = domain.as_bytes()`) for package repository indexes (`os.pkg.index.v1`).
pub const SIGNING_DOMAIN_PKG_INDEX: &str = "os.pkg.index.v1";
/// v4 dual-signature signing context (`ctx = domain.as_bytes()`) for multi-region snapshot replication & failover manifests.
pub const SIGNING_DOMAIN_SNAPSHOT_REPLICATION_V4: &str = "os.snapshot.replication.v4";

/// Returns `true` for any pure-PQC dual-signature domain.
pub fn is_v4_signing_domain(domain: &str) -> bool {
    matches!(
        domain,
        SIGNING_DOMAIN_RELEASE_V4
            | SIGNING_DOMAIN_IMAGE_V4
            | SIGNING_DOMAIN_OCI_ARTIFACT_V4
            | SIGNING_DOMAIN_KERNEL_V4
            | SIGNING_DOMAIN_CATALOG_DDI_V4
            | SIGNING_DOMAIN_DELEGATION_V4
            | SIGNING_DOMAIN_PKG_INDEX
            | SIGNING_DOMAIN_SNAPSHOT_REPLICATION_V4
    )
}

/// Returns `true` for the 4 v4 release/artifact domains accepted by [`Trust::verify_dual`].
pub fn is_v4_artifact_domain(domain: &str) -> bool {
    matches!(
        domain,
        SIGNING_DOMAIN_RELEASE_V4
            | SIGNING_DOMAIN_IMAGE_V4
            | SIGNING_DOMAIN_OCI_ARTIFACT_V4
            | SIGNING_DOMAIN_KERNEL_V4
    )
}

/// Returns `true` for legacy single-signature v3 artifact domains (always rejected in v4).
pub fn is_legacy_v3_artifact_domain(domain: &str) -> bool {
    matches!(
        domain,
        SIGNING_DOMAIN_RELEASE_V3
            | SIGNING_DOMAIN_IMAGE_V3
            | SIGNING_DOMAIN_OCI_ARTIFACT_V3
            | SIGNING_DOMAIN_KERNEL_V3
    )
}

/// FIPS 180-4 SHA-384 of the empty byte slice `b""`.
pub const EMPTY_SHA384: &str = "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b";
pub const FEATURES: &[&str] = &["wasi-preview1", "os-abi-1", "wasix-fork-v4"];
pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error(pub String);
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for Error {}
impl From<serde_json::Error> for Error {
    fn from(value: serde_json::Error) -> Self {
        Self(value.to_string())
    }
}

pub(crate) fn require(ok: bool, message: &str) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(Error(message.into()))
    }
}

pub fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Compute lowercase 96-character SHA-384 hex digest.
pub fn digest(bytes: &[u8]) -> String {
    hex(&Sha384::digest(bytes))
}

/// Alias for [`digest`] (lowercase 96-character SHA-384 hex digest).
pub fn sha384_hex(bytes: &[u8]) -> String {
    digest(bytes)
}

pub fn unhex<const N: usize>(s: &str) -> Result<[u8; N]> {
    require(
        s.len() == N * 2
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "invalid lowercase hexadecimal value",
    )?;
    let mut out = [0; N];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16)
            .map_err(|_| Error("invalid hex".into()))?;
    }
    Ok(out)
}

/// Encode bytes as unpadded base64url (RFC 4648 §5).
pub fn b64url_encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Strictly decode an unpadded canonical base64url string.
pub fn b64url_decode_strict(s: &str) -> Result<Vec<u8>> {
    require(
        s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
        "invalid base64url characters",
    )?;
    let decoded = URL_SAFE_NO_PAD
        .decode(s.as_bytes())
        .map_err(|_| Error("invalid base64url encoding".into()))?;
    require(
        URL_SAFE_NO_PAD.encode(&decoded) == s,
        "non-canonical base64url encoding",
    )?;
    Ok(decoded)
}

/// Strictly decode an unpadded canonical base64url string of exact decoded byte length `expected_len`,
/// checking the encoded length BEFORE decoding.
pub fn b64url_decode_exact(s: &str, expected_len: usize) -> Result<Vec<u8>> {
    let expected_b64_len = expected_len
        .checked_mul(4)
        .ok_or_else(|| Error("base64url length overflow".into()))?
        .div_ceil(3);
    require(s.len() == expected_b64_len, "invalid base64url length")?;
    let decoded = b64url_decode_strict(s)?;
    require(decoded.len() == expected_len, "decoded length mismatch")?;
    Ok(decoded)
}

/// Compute lowercase 96-hex domain-separated key identifier:
/// `SHA-384(pqc_common::encode_fields(&[alg.as_bytes(), pubkey]))`.
pub fn key_id_hex(alg: &str, pubkey: &[u8]) -> String {
    digest(&pqc_common::encode_fields(&[alg.as_bytes(), pubkey]))
}

/// Derive the 2592-byte FIPS 204 ML-DSA-87 public key from a 32-byte seed.
#[cfg(feature = "signing")]
pub fn mldsa87_public_key_from_seed(seed: &[u8; ML_DSA_87_SEED_LEN]) -> Vec<u8> {
    let sk = ml_dsa::SigningKey::<ml_dsa::MlDsa87>::from_seed(&ml_dsa::Seed::from(*seed));
    sk.verifying_key().encode().to_vec()
}

/// Generate a fresh 128-byte FIPS 205 SLH-DSA-SHA2-256s secret key using a cryptographic RNG.
#[cfg(feature = "signing")]
pub fn slh_dsa_keygen<R: slh_dsa::signature::rand_core::CryptoRng + ?Sized>(
    rng: &mut R,
) -> [u8; SLH_DSA_SHA2_256S_SECRET_KEY_LEN] {
    let sk = slh_dsa::SigningKey::<slh_dsa::Sha2_256s>::new(rng);
    let raw = sk.to_bytes();
    let mut out = [0u8; SLH_DSA_SHA2_256S_SECRET_KEY_LEN];
    out.copy_from_slice(raw.as_slice());
    out
}

/// Extract the 64-byte FIPS 205 SLH-DSA-SHA2-256s public key from a 128-byte serialized secret key.
#[cfg(feature = "signing")]
pub fn slh_dsa_public_key_from_secret(
    sk_bytes: &[u8; SLH_DSA_SHA2_256S_SECRET_KEY_LEN],
) -> Result<Vec<u8>> {
    let sk = slh_dsa::SigningKey::<slh_dsa::Sha2_256s>::try_from(sk_bytes.as_slice())
        .map_err(|_| Error("invalid SLH-DSA-SHA2-256s secret key".into()))?;
    Ok(sk.as_ref().to_vec())
}

/// Verify an ML-DSA-87 (FIPS 204) signature with explicit context `ctx = domain.as_bytes()`.
/// Never uses `signature::Verifier` empty context.
pub fn verify_mldsa87_raw(domain: &str, msg: &[u8], pubkey: &[u8], sig: &[u8]) -> bool {
    if domain.len() > MAX_CONTEXT_LEN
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
    vk.verify_with_context(msg, domain.as_bytes(), &signature)
}

/// Verify an SLH-DSA-SHA2-256s (FIPS 205) signature with explicit context `ctx = domain.as_bytes()`.
pub fn verify_slh_dsa_raw(domain: &str, msg: &[u8], pubkey: &[u8], sig: &[u8]) -> bool {
    if domain.len() > MAX_CONTEXT_LEN
        || pubkey.len() != SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN
        || sig.len() != SLH_DSA_SHA2_256S_SIGNATURE_LEN
    {
        return false;
    }
    let Ok(vk) = slh_dsa::VerifyingKey::<slh_dsa::Sha2_256s>::try_from(pubkey) else {
        return false;
    };
    let Ok(signature) = slh_dsa::Signature::<slh_dsa::Sha2_256s>::try_from(sig) else {
        return false;
    };
    vk.try_verify_with_context(msg, domain.as_bytes(), &signature)
        .is_ok()
}

/// Deterministically sign raw payload bytes `msg` under explicit FIPS 204 context
/// `ctx = domain.as_bytes()` using ML-DSA-87 (`sign_deterministic`).
#[cfg(feature = "signing")]
pub fn sign_mldsa87(
    domain: &str,
    msg: &[u8],
    seed: &[u8; ML_DSA_87_SEED_LEN],
) -> Result<Detached> {
    if is_legacy_v3_artifact_domain(domain) {
        return Err(Error(
            "legacy v3 single-signature domain rejected; dual-signed v4 domain required".into(),
        ));
    }
    require(
        is_v4_signing_domain(domain) || domain == SIGNING_DOMAIN_TRUST_ROTATION_V3,
        "unknown ML-DSA-87 signing domain",
    )?;
    require(msg.len() <= MANIFEST_MAX, "manifest too large")?;
    let sk = ml_dsa::SigningKey::<ml_dsa::MlDsa87>::from_seed(&ml_dsa::Seed::from(*seed));
    let pk = sk.verifying_key().encode();
    let sig = sk
        .expanded_key()
        .sign_deterministic(msg, domain.as_bytes())
        .map_err(|_| Error("ML-DSA-87 signing failed".into()))?
        .encode();
    Ok(Detached {
        format: "os.signature".into(),
        version: SIGNATURE_VERSION,
        alg: ALG_ML_DSA_87.into(),
        key: key_id_hex(ALG_ML_DSA_87, pk.as_slice()),
        signature: b64url_encode(sig.as_slice()),
    })
}

/// Deterministically sign raw payload bytes `msg` under explicit FIPS 205 context
/// `ctx = domain.as_bytes()` using SLH-DSA-SHA2-256s (`try_sign_with_context(..., None)`).
#[cfg(feature = "signing")]
pub fn sign_slh_dsa(
    domain: &str,
    msg: &[u8],
    sk_bytes: &[u8; SLH_DSA_SHA2_256S_SECRET_KEY_LEN],
) -> Result<Detached> {
    if is_legacy_v3_artifact_domain(domain) {
        return Err(Error(
            "legacy v3 single-signature domain rejected; dual-signed v4 domain required".into(),
        ));
    }
    require(
        is_v4_signing_domain(domain) || domain == SIGNING_DOMAIN_TRUST_ROTATION_V3,
        "unknown SLH-DSA-SHA2-256s signing domain",
    )?;
    require(msg.len() <= MANIFEST_MAX, "manifest too large")?;
    let sk = slh_dsa::SigningKey::<slh_dsa::Sha2_256s>::try_from(sk_bytes.as_slice())
        .map_err(|_| Error("invalid SLH-DSA-SHA2-256s secret key".into()))?;
    let pk = sk.as_ref().to_vec();
    let sig = sk
        .try_sign_with_context(msg, domain.as_bytes(), None)
        .map_err(|_| Error("SLH-DSA-SHA2-256s signing failed".into()))?
        .to_vec();
    Ok(Detached {
        format: "os.signature".into(),
        version: SIGNATURE_VERSION,
        alg: ALG_SLH_DSA_SHA2_256S.into(),
        key: key_id_hex(ALG_SLH_DSA_SHA2_256S, &pk),
        signature: b64url_encode(&sig),
    })
}

/// Deterministically dual-sign exact canonical payload bytes `msg` under a v4 domain using BOTH
/// FIPS 204 `ML-DSA-87` AND FIPS 205 `SLH-DSA-SHA2-256s` with `ctx = domain.as_bytes()`.
#[cfg(feature = "signing")]
pub fn sign_dual_v4(
    domain: &str,
    msg: &[u8],
    mldsa_seed: &[u8; ML_DSA_87_SEED_LEN],
    slh_sk: &[u8; SLH_DSA_SHA2_256S_SECRET_KEY_LEN],
) -> Result<DualSignatureV4> {
    if is_legacy_v3_artifact_domain(domain) {
        return Err(Error(
            "legacy v3 single-signature domain rejected; dual-signed v4 domain required".into(),
        ));
    }
    require(is_v4_signing_domain(domain), "unknown v4 signing domain")?;
    let mldsa = sign_mldsa87(domain, msg, mldsa_seed)?;
    let slh = sign_slh_dsa(domain, msg, slh_sk)?;
    Ok(DualSignatureV4 {
        version: SIGNATURE_VERSION,
        domain: domain.to_string(),
        mldsa,
        slh,
    })
}

/// Validate exact `manifest_json` UTF-8 bytes as a [`CatalogDdiManifestV4`] and dual-sign its
/// canonical [`catalog_ddi_v4_transcript`] under [`SIGNING_DOMAIN_CATALOG_DDI_V4`].
#[cfg(feature = "signing")]
pub fn sign_catalog_ddi_v4(
    manifest_json: &[u8],
    mldsa_seed: &[u8; ML_DSA_87_SEED_LEN],
    slh_sk: &[u8; SLH_DSA_SHA2_256S_SECRET_KEY_LEN],
) -> Result<DualSignatureV4> {
    let manifest = CatalogDdiManifestV4::parse(manifest_json)?;
    let transcript = catalog_ddi_v4_transcript(&manifest, manifest_json)?;
    sign_dual_v4(SIGNING_DOMAIN_CATALOG_DDI_V4, &transcript, mldsa_seed, slh_sk)
}

/// Validate a [`ColdRootDelegationV4`] and dual-sign its canonical [`delegation_v4_transcript`]
/// with the offline cold-root (`ML-DSA-87` + `SLH-DSA-SHA2-256s`) keys under
/// [`SIGNING_DOMAIN_DELEGATION_V4`].
#[cfg(feature = "signing")]
pub fn sign_cold_root_delegation_v4(
    delegation: ColdRootDelegationV4,
    root_mldsa_seed: &[u8; ML_DSA_87_SEED_LEN],
    root_slh_sk: &[u8; SLH_DSA_SHA2_256S_SECRET_KEY_LEN],
) -> Result<SignedColdRootDelegationV4> {
    delegation.validate()?;
    let transcript = delegation_v4_transcript(&delegation)?;
    let signature = sign_dual_v4(
        SIGNING_DOMAIN_DELEGATION_V4,
        &transcript,
        root_mldsa_seed,
        root_slh_sk,
    )?;
    Ok(SignedColdRootDelegationV4 {
        delegation,
        signature,
    })
}

/// Produce and self-verify a dual-signed `os.trust.rotation` v3 payload + `os.rotation-signatures`
/// v3 bundle advancing `raw_current_trust_bytes` -> `raw_next_trust_bytes`.
#[cfg(feature = "signing")]
pub fn sign_trust_rotation(
    raw_current_trust_bytes: &[u8],
    raw_next_trust_bytes: &[u8],
    root_mldsa_seed: &[u8; ML_DSA_87_SEED_LEN],
    root_slh_sk: &[u8; SLH_DSA_SHA2_256S_SECRET_KEY_LEN],
) -> Result<(Vec<u8>, Vec<u8>)> {
    let current = Trust::parse(raw_current_trust_bytes)?;
    let next = Trust::parse(raw_next_trust_bytes)?;
    require(
        current.epoch.checked_add(1) == Some(next.epoch),
        "next trust epoch must equal current.epoch + 1",
    )?;
    require(
        next.min_release_seq >= current.min_release_seq,
        "next trust min_release_seq cannot decrease",
    )?;
    require(
        current.revoked.is_subset(&next.revoked),
        "next trust cannot remove revoked keys",
    )?;
    require(
        next.min_delegation_revocation_seq >= current.min_delegation_revocation_seq,
        "next trust min_delegation_revocation_seq cannot decrease",
    )?;
    require(
        current
            .revoked_delegations
            .is_subset(&next.revoked_delegations),
        "next trust cannot remove revoked delegations",
    )?;
    let rotation = TrustRotation {
        format: "os.trust.rotation".into(),
        version: ROTATION_VERSION,
        epoch: next.epoch,
        previous_trust_sha384: sha384_hex(raw_current_trust_bytes),
        trust_b64: b64url_encode(raw_next_trust_bytes),
        min_delegation_revocation_seq: Some(next.min_delegation_revocation_seq),
        revoked_delegations: next.revoked_delegations.iter().cloned().collect(),
    };
    let raw_rotation_bytes = serde_json::to_vec(&rotation)?;
    let mldsa = sign_mldsa87(
        SIGNING_DOMAIN_TRUST_ROTATION_V3,
        &raw_rotation_bytes,
        root_mldsa_seed,
    )?;
    let slh = sign_slh_dsa(
        SIGNING_DOMAIN_TRUST_ROTATION_V3,
        &raw_rotation_bytes,
        root_slh_sk,
    )?;
    let sigs = RotationSignatures {
        format: "os.rotation-signatures".into(),
        version: ROTATION_VERSION,
        mldsa,
        slh,
    };
    let raw_sig_bytes = serde_json::to_vec(&sigs)?;
    Trust::verify_rotation(raw_current_trust_bytes, &raw_rotation_bytes, &raw_sig_bytes)?;
    Ok((raw_rotation_bytes, raw_sig_bytes))
}

pub fn valid_chunk_size(chunk_size: u32) -> bool {
    (CHUNK_SIZE_MIN..=CHUNK_SIZE_MAX).contains(&chunk_size) && chunk_size.is_power_of_two()
}

pub fn expected_chunk_count(size: u64, chunk_size: u32) -> Result<usize> {
    require(
        valid_chunk_size(chunk_size),
        "invalid chunk size (must be power of two in 64 KiB..=1 MiB)",
    )?;
    if size == 0 {
        return Ok(0);
    }
    let count = size.div_ceil(u64::from(chunk_size));
    usize::try_from(count).map_err(|_| Error("chunk count overflow".into()))
}

pub fn chunk_digests(bytes: &[u8], chunk_size: u32) -> Result<Vec<String>> {
    require(
        valid_chunk_size(chunk_size),
        "invalid chunk size (must be power of two in 64 KiB..=1 MiB)",
    )?;
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    Ok(bytes.chunks(chunk_size as usize).map(digest).collect())
}

/// Stream-verifies a content reader against its declared whole-file SHA-384, exact size,
/// chunk size, and every ordered chunk SHA-384 digest using bounded 64 KiB buffering.
pub fn verify_reader_chunks<R: std::io::Read>(
    mut reader: R,
    expected_sha384: &str,
    expected_size: u64,
    chunk_size: u32,
    expected_chunks: &[String],
) -> Result<()> {
    let expected_count = expected_chunk_count(expected_size, chunk_size)?;
    require(
        expected_chunks.len() == expected_count,
        "chunk digest count mismatch",
    )?;
    unhex::<48>(expected_sha384)?;
    for c in expected_chunks {
        unhex::<48>(c)?;
    }
    let cs = chunk_size as usize;
    let mut whole_hash = Sha384::new();
    let mut chunk_hash = Sha384::new();
    let mut chunk_filled = 0usize;
    let mut chunk_index = 0usize;
    let mut total_len = 0u64;
    let mut buf = [0u8; 65_536];
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| Error(format!("content read error: {e}")))?;
        if n == 0 {
            break;
        }
        total_len = total_len
            .checked_add(n as u64)
            .ok_or_else(|| Error("content length overflow".into()))?;
        require(total_len <= expected_size, "content length mismatch")?;
        whole_hash.update(&buf[..n]);
        let mut slice = &buf[..n];
        while !slice.is_empty() {
            let take = slice.len().min(cs - chunk_filled);
            chunk_hash.update(&slice[..take]);
            chunk_filled += take;
            slice = &slice[take..];
            if chunk_filled == cs {
                let expected = expected_chunks
                    .get(chunk_index)
                    .ok_or_else(|| Error("chunk index out of range".into()))?;
                require(
                    hex(&chunk_hash.finalize_reset()) == *expected,
                    "chunk digest mismatch",
                )?;
                chunk_filled = 0;
                chunk_index += 1;
            }
        }
    }
    if chunk_filled > 0 {
        let expected = expected_chunks
            .get(chunk_index)
            .ok_or_else(|| Error("chunk index out of range".into()))?;
        require(
            hex(&chunk_hash.finalize()) == *expected,
            "chunk digest mismatch",
        )?;
        chunk_index += 1;
    }
    require(
        total_len == expected_size
            && chunk_index == expected_chunks.len()
            && hex(&whole_hash.finalize()) == expected_sha384,
        "content digest or length mismatch",
    )?;
    Ok(())
}

pub fn valid_path(path: &str) -> bool {
    path.starts_with('/')
        && path.len() <= 4096
        && !path.contains('\0')
        && (path == "/"
            || path[1..]
                .split('/')
                .all(|p| !p.is_empty() && p != "." && p != ".." && p.len() <= 255))
}
pub fn below(path: &str, root: &str) -> bool {
    path == root || path.strip_prefix(root).is_some_and(|s| s.starts_with('/'))
}
pub fn parent(path: &str) -> &str {
    path.rsplit_once('/')
        .map_or("/", |(p, _)| if p.is_empty() { "/" } else { p })
}
/// Immutable identity, OS-release, and trust-store paths forbidden across `Base`, `Sysext`,
/// and `Confext` images (and protected from whiteout, opaque-dir hiding, or symlink redirection).
pub const PROTECTED_PATHS: &[&str] = &[
    "/etc/passwd",
    "/etc/group",
    "/etc/shadow",
    "/etc/gshadow",
    "/etc/sudoers",
    "/etc/sudoers.d",
    "/etc/os-trust",
    "/etc/os/homed-keys",
    "/etc/os-release",
    "/usr/lib/os-release",
    "/etc/initrd-release",
    "/usr/lib/initrd-release",
];

pub fn protected(path: &str) -> bool {
    PROTECTED_PATHS.iter().any(|p| below(path, p))
}

/// Returns `true` when `dir` is a strict or equal ancestor of any entry in [`PROTECTED_PATHS`]
/// (e.g. `"/"`, `"/etc"`, `"/etc/os"`, `"/usr"`, `"/usr/lib"`).
///
/// Replacing such a directory with a non-directory, symlink, whiteout, or opaque directory marker
/// would hide or redirect protected OS identity/trust files.
pub fn is_protected_ancestor(dir: &str) -> bool {
    if !valid_path(dir) {
        return false;
    }
    if dir == "/" {
        return true;
    }
    PROTECTED_PATHS.iter().any(|p| below(p, dir))
}

fn path_in_extension_roots(path: &str, class: DdiKind) -> bool {
    match class {
        DdiKind::Sysext => path == "/" || below(path, "/usr") || below(path, "/opt"),
        DdiKind::Confext => path == "/" || below(path, "/etc"),
        _ => false,
    }
}

fn has_forbidden_whiteout_or_opaque(path: &str, reject_all_whiteouts: bool) -> bool {
    if !valid_path(path) {
        return true;
    }
    if path == "/" {
        return false;
    }
    let segments: Vec<&str> = path[1..].split('/').collect();
    for (idx, &seg) in segments.iter().enumerate() {
        let is_last = idx + 1 == segments.len();
        if seg == ".wh..wh..opq" {
            if reject_all_whiteouts || !is_last {
                return true;
            }
            let dir = parent(path);
            if protected(dir) || is_protected_ancestor(dir) {
                return true;
            }
        } else if seg.starts_with(".wh..wh.") {
            return true;
        } else if let Some(target_name) = seg.strip_prefix(".wh.") {
            if reject_all_whiteouts
                || !is_last
                || target_name.is_empty()
                || target_name == "."
                || target_name == ".."
                || target_name.starts_with(".wh.")
            {
                return true;
            }
            let dir = parent(path);
            let whited_out = if dir == "/" {
                format!("/{target_name}")
            } else {
                format!("{dir}/{target_name}")
            };
            if protected(&whited_out) || is_protected_ancestor(&whited_out) {
                return true;
            }
        }
    }
    false
}

/// Returns `true` when a symlink at `link_path -> target` inside a `Kind::Base` image MUST be
/// rejected (replaces a protected path/ancestor such as `/usr/lib/os-release` or `/usr/lib`,
/// escapes `/`, targets `/`, `/etc`, a protected path, a whiteout marker, or an out-of-root path).
fn is_forbidden_base_symlink(link_path: &str, target: &str) -> bool {
    if !valid_path(link_path)
        || protected(link_path)
        || is_protected_ancestor(link_path)
        || has_forbidden_whiteout_or_opaque(link_path, true)
        || target.is_empty()
        || target.len() > 4096
        || target.contains('\0')
    {
        return true;
    }
    let mut parts: Vec<&str> = if target.starts_with('/') {
        Vec::new()
    } else {
        let dir = parent(link_path);
        if dir == "/" {
            Vec::new()
        } else {
            dir[1..].split('/').collect()
        }
    };
    for seg in target.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if parts.pop().is_none() {
                    return true;
                }
            }
            name => {
                if name.len() > 255 {
                    return true;
                }
                parts.push(name);
            }
        }
    }
    let resolved = if parts.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", parts.join("/"))
    };
    if resolved == "/"
        || protected(&resolved)
        || has_forbidden_whiteout_or_opaque(&resolved, true)
    {
        return true;
    }
    !(below(&resolved, "/usr")
        || below(&resolved, "/sys")
        || matches!(resolved.as_str(), "/bin" | "/sbin" | "/lib" | "/lib64"))
}

/// Returns `true` when `path` MUST be rejected inside a `sysext` or `confext` extension image.
///
/// Rejects:
/// - invalid paths and non-extension `DdiKind` values,
/// - paths outside the class's managed hierarchy (`/usr`, `/opt` for `Sysext`; `/etc` for `Confext`),
/// - any [`protected`] path (including `/etc/os-release`, `/usr/lib/os-release`,
///   `/etc/initrd-release`, `/usr/lib/initrd-release`, `/etc/os-trust`, `/etc/os/homed-keys`,
///   and `/etc/{passwd,group,shadow,gshadow,sudoers,sudoers.d}`),
/// - OCI/overlayfs whiteouts (`.wh.<name>`) targeting any protected path or ancestor of a
///   protected path (e.g. `.wh.os-release`, `.wh.passwd`, `.wh.os`, `.wh.lib`),
/// - opaque directory markers (`.wh..wh..opq`) placed on `/etc`, `/usr`, `/usr/lib`, `/etc/os`,
///   or any ancestor of a protected path,
/// - malformed/nested `.wh.` path components or unknown `.wh..wh.*` internal markers.
pub fn is_forbidden_extension_path(path: &str, class: DdiKind) -> bool {
    if !valid_path(path) || !path_in_extension_roots(path, class) {
        return true;
    }
    if path == "/" {
        return false;
    }
    if protected(path) {
        return true;
    }
    has_forbidden_whiteout_or_opaque(path, false)
}

/// Returns `true` when setting `trusted.overlay.opaque = "y"` on `dir_path` inside an extension
/// of `class` MUST be rejected (e.g. on `/etc`, `/etc/os`, `/usr`, `/usr/lib`).
pub fn is_forbidden_extension_opaque_dir(dir_path: &str, class: DdiKind) -> bool {
    is_forbidden_extension_path(dir_path, class) || is_protected_ancestor(dir_path)
}

/// Returns `true` when a symlink at `link_path -> target` inside an extension of `class` MUST be
/// rejected (replaces a protected path/ancestor, escapes `/`, traverses out-of-root prefixes,
/// resolves to `"/"` or any protected ancestor directory, or resolves to a forbidden/protected/whiteout path).
pub fn is_forbidden_extension_symlink(link_path: &str, target: &str, class: DdiKind) -> bool {
    if is_forbidden_extension_path(link_path, class)
        || is_protected_ancestor(link_path)
        || target.is_empty()
        || target.len() > 4096
        || target.contains('\0')
    {
        return true;
    }
    let mut parts: Vec<&str> = if target.starts_with('/') {
        Vec::new()
    } else {
        let dir = parent(link_path);
        if dir == "/" {
            Vec::new()
        } else {
            dir[1..].split('/').collect()
        }
    };
    for seg in target.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if parts.is_empty() {
                    return true;
                }
                if !path_in_extension_roots(&format!("/{}", parts[0]), class) {
                    return true;
                }
                parts.pop();
            }
            name => {
                if name.len() > 255 {
                    return true;
                }
                parts.push(name);
            }
        }
    }
    let resolved = if parts.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", parts.join("/"))
    };
    resolved == "/"
        || is_protected_ancestor(&resolved)
        || is_forbidden_extension_path(&resolved, class)
        || has_forbidden_whiteout_or_opaque(&resolved, true)
}

/// Combined extension entry policy check covering paths, opaque directories, and symlinks.
pub fn is_forbidden_extension_entry(
    path: &str,
    class: DdiKind,
    is_dir: bool,
    symlink_target: Option<&str>,
    is_opaque_dir: bool,
) -> bool {
    if is_forbidden_extension_path(path, class) {
        return true;
    }
    if !is_dir && is_protected_ancestor(path) {
        return true;
    }
    if is_opaque_dir && is_forbidden_extension_opaque_dir(path, class) {
        return true;
    }
    if let Some(target) = symlink_target
        && is_forbidden_extension_symlink(path, target, class)
    {
        return true;
    }
    false
}

/// Iteratively audit all symlinks in a `sysext` or `confext` extension tree against multi-hop
/// symlink chain escapes, symlink loops (`> 40` hops), protected paths, protected ancestor
/// directories, and whiteout targets (`R2-H14`).
///
/// `symlinks` yields canonical `(link_path, target)` pairs for every symlink in the extension
/// tree (and may also include any known lower-layer symlinks). Every symlink is validated both
/// lexically via [`is_forbidden_extension_symlink`] and physically by expanding intermediate and
/// final symlinks iteratively so shallower intermediate links (e.g., `/etc/a/b/c/l1 -> /etc/x` +
/// `/etc/a/b/c/l2 -> l1/../../var/...`, or `/etc/l1 -> /etc/os/sub` +
/// `/etc/l2 -> /etc/l1/../homed-keys`) cannot escape extension roots or target protected paths.
pub fn audit_extension_tree_symlinks<'a, I>(class: DdiKind, symlinks: I) -> Result<()>
where
    I: IntoIterator<Item = (&'a str, &'a str)>,
{
    require(
        matches!(class, DdiKind::Sysext | DdiKind::Confext),
        "extension symlink audit requires sysext or confext class",
    )?;
    let mut map: BTreeMap<&'a str, &'a str> = BTreeMap::new();
    for (link_path, target) in symlinks {
        if is_forbidden_extension_symlink(link_path, target, class) {
            return Err(Error(format!(
                "forbidden {class} symlink '{link_path}' -> '{target}'"
            )));
        }
        if map.insert(link_path, target).is_some() {
            return Err(Error(format!(
                "duplicate {class} symlink entry '{link_path}'"
            )));
        }
    }

    for &link_path in map.keys() {
        let mut anc = parent(link_path);
        while anc != "/" {
            if map.contains_key(anc) {
                return Err(Error(format!(
                    "extension symlink '{link_path}' lies beneath symlink ancestor '{anc}'"
                )));
            }
            anc = parent(anc);
        }
    }

    for &link_path in map.keys() {
        let mut todo: std::collections::VecDeque<String> = link_path[1..]
            .split('/')
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();
        let mut parts: Vec<String> = Vec::new();
        let mut hops: usize = 0;

        while let Some(seg) = todo.pop_front() {
            match seg.as_str() {
                "" | "." => continue,
                ".." => {
                    if parts.is_empty() {
                        return Err(Error(format!(
                            "extension symlink '{link_path}' escapes filesystem root"
                        )));
                    }
                    if !path_in_extension_roots(&format!("/{}", parts[0]), class) {
                        return Err(Error(format!(
                            "extension symlink '{link_path}' traverses outside {class} roots"
                        )));
                    }
                    parts.pop();
                    continue;
                }
                name => {
                    if name.len() > 255 || name.contains('\0') {
                        return Err(Error(format!(
                            "extension symlink '{link_path}' contains invalid component"
                        )));
                    }
                    parts.push(name.to_string());
                }
            }

            let current = format!("/{}", parts.join("/"));
            if let Some(&target) = map.get(current.as_str()) {
                hops += 1;
                if hops > 40 {
                    return Err(Error(format!(
                        "extension symlink '{link_path}' exceeds maximum hop depth (loop)"
                    )));
                }
                if target.is_empty() || target.len() > 4096 || target.contains('\0') {
                    return Err(Error(format!(
                        "extension symlink '{link_path}' expands invalid target"
                    )));
                }
                parts.pop();
                if target.starts_with('/') {
                    parts.clear();
                }
                for tseg in target.split('/').rev() {
                    todo.push_front(tseg.to_string());
                }
            } else if !todo.is_empty()
                && (!path_in_extension_roots(&format!("/{}", parts[0]), class)
                    || protected(&current)
                    || has_forbidden_whiteout_or_opaque(&current, true))
            {
                return Err(Error(format!(
                    "extension symlink '{link_path}' traverses forbidden intermediate path '{current}'"
                )));
            }
        }

        let resolved = if parts.is_empty() {
            "/".to_string()
        } else {
            format!("/{}", parts.join("/"))
        };
        if resolved == "/"
            || is_protected_ancestor(&resolved)
            || is_forbidden_extension_path(&resolved, class)
            || has_forbidden_whiteout_or_opaque(&resolved, true)
        {
            return Err(Error(format!(
                "extension symlink '{link_path}' physically resolves to forbidden target '{resolved}'"
            )));
        }
    }

    Ok(())
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Boot,
    Initramfs,
    RootTemplate,
    Base,
    Sysext,
    Confext,
    Workload,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub path: String,
    pub uid: u32,
    pub gid: u32,
    pub mode: u16,
    pub node: Node,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
pub enum Node {
    Directory,
    File {
        sha384: String,
        size: u64,
        /// Power-of-two chunk size in `[64 KiB, 1 MiB]` (default `256 KiB`).
        chunk_size: u32,
        /// Ordered lowercase hex SHA-384 of each chunk (`ceil(size / chunk_size)` entries; empty iff `size == 0`).
        /// Enables streaming range verification of any slice without buffering the whole blob.
        chunks: Vec<String>,
    },
    Symlink {
        target: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Image {
    pub format: String,
    pub version: u32,
    pub kind: Kind,
    pub name: String,
    pub revision: String,
    pub abi: u32,
    pub features: Vec<String>,
    pub level: u32,
    pub provenance: BTreeMap<String, String>,
    pub entries: Vec<Entry>,
}

impl Image {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let image: Self = parse(bytes)?;
        image.validate()?;
        Ok(image)
    }
    pub fn validate(&self) -> Result<()> {
        self.validate_shallow()?;
        if matches!(self.kind, Kind::Initramfs | Kind::RootTemplate) {
            Composition::standalone(self)?;
        }
        Ok(())
    }
    pub(crate) fn validate_shallow(&self) -> Result<()> {
        if self.format == "os.image" && self.version == IMAGE_VERSION_V3 {
            return Err(Error(
                "legacy v3 image manifest rejected; v4 required".into(),
            ));
        }
        require(
            self.format == "os.image" && self.version == IMAGE_VERSION,
            "unsupported image format/version",
        )?;
        require(
            self.abi == ABI && self.level == LEVEL,
            "incompatible image ABI/level",
        )?;
        bounded(&self.name, 128)?;
        bounded(&self.revision, 128)?;
        provenance(&self.provenance)?;
        let mut features = BTreeSet::new();
        for feature in &self.features {
            require(
                FEATURES.contains(&feature.as_str()) && features.insert(feature),
                "unknown/duplicate required feature",
            )?;
        }
        require(self.entries.len() <= ENTRIES_MAX, "too many image entries")?;
        let mut previous = None;
        let mut total = 0u64;
        for entry in &self.entries {
            require(valid_path(&entry.path), "invalid image path")?;
            require(
                previous.is_none_or(|p: &str| p < entry.path.as_str()),
                "entries must be sorted and unique",
            )?;
            previous = Some(entry.path.as_str());
            require(
                entry.mode <= 0o1777,
                "unsupported permission bits (set-ID images are not supported)",
            )?;
            require(
                self.allows(&entry.path, matches!(entry.node, Node::Directory)),
                "entry outside image roots or protected identity path",
            )?;
            match &entry.node {
                Node::Directory => {}
                Node::File {
                    sha384,
                    size,
                    chunk_size,
                    chunks,
                } => {
                    unhex::<48>(sha384)?;
                    require(*size <= i64::MAX as u64, "file too large")?;
                    let expected = expected_chunk_count(*size, *chunk_size)?;
                    require(chunks.len() == expected, "chunk digest count mismatch")?;
                    for chunk in chunks {
                        unhex::<48>(chunk)?;
                    }
                    if *size == 0 {
                        require(
                            sha384 == EMPTY_SHA384 && chunks.is_empty(),
                            "empty file digest/chunks mismatch",
                        )?;
                    } else if chunks.len() == 1 {
                        require(
                            chunks[0] == *sha384,
                            "single-chunk digest must match file sha384",
                        )?;
                    }
                    total = total
                        .checked_add(*size)
                        .ok_or_else(|| Error("image size overflow".into()))?;
                }
                Node::Symlink { target } => {
                    bounded(target, 4096)?;
                    match self.kind {
                        Kind::Base => require(
                            !is_forbidden_base_symlink(&entry.path, target),
                            "base symlink targets forbidden or out-of-root path",
                        )?,
                        Kind::Sysext => require(
                            !is_forbidden_extension_symlink(&entry.path, target, DdiKind::Sysext),
                            "sysext symlink targets forbidden or out-of-root path",
                        )?,
                        Kind::Confext => require(
                            !is_forbidden_extension_symlink(&entry.path, target, DdiKind::Confext),
                            "confext symlink targets forbidden or out-of-root path",
                        )?,
                        _ => {}
                    }
                }
            }
        }
        if let Some(ddi_kind) = match self.kind {
            Kind::Sysext => Some(DdiKind::Sysext),
            Kind::Confext => Some(DdiKind::Confext),
            _ => None,
        } {
            let symlinks = self.entries.iter().filter_map(|e| match &e.node {
                Node::Symlink { target } => Some((e.path.as_str(), target.as_str())),
                _ => None,
            });
            audit_extension_tree_symlinks(ddi_kind, symlinks)?;
        }
        Ok(())
    }
    pub fn allows(&self, path: &str, directory: bool) -> bool {
        if path == "/" {
            return directory;
        }
        match self.kind {
            Kind::Boot => !below(path, "/boot") && !below(path, "/api"),
            Kind::Initramfs => {
                path == "/init"
                    || below(path, "/bin")
                    || below(path, "/sbin")
                    || below(path, "/lib")
                    || below(path, "/lib64")
                    || below(path, "/usr")
                    || (below(path, "/etc") && !protected(path))
                    || (directory
                        && matches!(path, "/dev" | "/proc" | "/run" | "/sysroot" | "/tmp"))
            }
            Kind::RootTemplate => {
                !below(path, "/etc/os-trust")
                    && (below(path, "/boot")
                        || below(path, "/etc")
                        || below(path, "/var")
                        || below(path, "/root")
                        || below(path, "/home")
                        || (!directory && path == "/usr/lib/os-release")
                        || (directory
                            && matches!(
                                path,
                                "/.extra"
                                    | "/.extra/sysext"
                                    | "/.extra/confext"
                                    | "/.extra/credentials"
                                    | "/boot"
                                    | "/dev"
                                    | "/dev/pts"
                                    | "/mnt"
                                    | "/mnt/cloud"
                                    | "/mnt/local"
                                    | "/mnt/public"
                                    | "/mnt/shared"
                                    | "/mnt/sysroots"
                                    | "/opt"
                                    | "/opt/private"
                                    | "/proc"
                                    | "/run"
                                    | "/srv"
                                    | "/sys"
                                    | "/tmp"
                                    | "/usr"
                                    | "/usr/lib"
                                    | "/usr/lib/repart.d"
                                    | "/usr/lib/sysupdate.d"
                            )))
            }
            Kind::Base => {
                let base_root_allowed = below(path, "/usr")
                    || below(path, "/sys")
                    || matches!(path, "/bin" | "/sbin" | "/lib" | "/lib64")
                    || (directory && matches!(path, "/opt" | "/etc"));
                let allowed_os_release = !directory && path == "/usr/lib/os-release";
                base_root_allowed
                    && !has_forbidden_whiteout_or_opaque(path, true)
                    && (allowed_os_release
                        || (!protected(path) && (directory || !is_protected_ancestor(path))))
            }
            Kind::Sysext => {
                !is_forbidden_extension_path(path, DdiKind::Sysext)
                    && (directory || !is_protected_ancestor(path))
            }
            Kind::Confext => {
                !is_forbidden_extension_path(path, DdiKind::Confext)
                    && (directory || !is_protected_ancestor(path))
            }
            Kind::Workload => below(path, "/workload"),
        }
    }
    /// Stream-verifies every regular file in the image against its whole-file SHA-384, exact size,
    /// and every per-chunk SHA-384 digest in `entry.chunks`.
    pub fn verify_content<R: std::io::Read>(
        &self,
        mut open: impl FnMut(&str) -> Result<R>,
    ) -> Result<()> {
        for entry in &self.entries {
            if let Node::File {
                sha384,
                size,
                chunk_size,
                chunks,
            } = &entry.node
            {
                let reader = open(sha384)?;
                verify_reader_chunks(reader, sha384, *size, *chunk_size, chunks)?;
            }
        }
        Ok(())
    }
}

fn bounded(s: &str, max: usize) -> Result<()> {
    require(
        !s.is_empty() && s.len() <= max && !s.contains('\0'),
        "empty/oversized/NUL string",
    )
}
fn provenance(p: &BTreeMap<String, String>) -> Result<()> {
    require(p.len() <= 32, "too many provenance fields")?;
    for (k, v) in p {
        bounded(k, 128)?;
        bounded(v, 4096)?;
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Range {
    pub min: u32,
    pub max: u32,
}
impl Range {
    pub fn contains(&self, value: u32) -> bool {
        self.min <= value && value <= self.max
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LoaderMeta {
    pub entry: String,
    pub client_kernel_js: String,
    pub client_kernel_wasm: String,
    pub client_kernel_sha384: String,
    pub pqc_verify_js: String,
    pub pqc_verify_wasm: String,
    pub pqc_verify_sha384: String,
    pub host_adapter: Range,
}

impl LoaderMeta {
    pub fn validate(&self) -> Result<()> {
        for path in [
            &self.entry,
            &self.client_kernel_js,
            &self.client_kernel_wasm,
            &self.pqc_verify_js,
            &self.pqc_verify_wasm,
        ] {
            require(
                valid_path(path) && path != "/" && !below(path, "/boot") && !below(path, "/api"),
                "invalid loader asset path",
            )?;
        }
        unhex::<48>(&self.client_kernel_sha384)?;
        unhex::<48>(&self.pqc_verify_sha384)?;
        require(
            self.host_adapter.contains(HOST_ADAPTER),
            "incompatible host adapter version range",
        )?;
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Release {
    pub format: String,
    pub version: u32,
    pub name: String,
    pub loader: LoaderMeta,
    pub kernel_descriptor_sha384: String,
    pub initramfs_descriptor_sha384: String,
    pub boot: String,
    pub initramfs: String,
    pub root_template: String,
    pub base: String,
    pub sysext: Vec<String>,
    pub confext: Vec<String>,
    pub protocol: Range,
    pub schema: Range,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_seq: Option<u64>,
    pub provenance: BTreeMap<String, String>,
}

pub type ReleaseV4 = Release;
pub type ReleaseV3 = Release;

impl Release {
    pub const REQUIRED_INITRAMFS_BINS: &'static [&'static str] = &[
        "/init",
        "/bin/mount",
        "/bin/switch_root",
        "/bin/cowfsck",
        "/bin/sh",
    ];

    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let release: Self = parse(bytes)?;
        release.validate()?;
        Ok(release)
    }

    /// Extract the effective monotonic release sequence from `self.release_seq` and/or
    /// `self.provenance["release_seq"]` (strict unsigned decimal). Rejects malformed or
    /// conflicting values.
    pub fn effective_release_seq(&self) -> Result<Option<u64>> {
        let mut seq = self.release_seq;
        if let Some(raw) = self.provenance.get("release_seq") {
            require(
                !raw.is_empty() && raw.bytes().all(|b| b.is_ascii_digit()),
                "invalid provenance.release_seq",
            )?;
            let parsed: u64 = raw
                .parse()
                .map_err(|_| Error("out-of-range provenance.release_seq".into()))?;
            if let Some(existing) = seq {
                require(
                    existing == parsed,
                    "conflicting release_seq and provenance.release_seq",
                )?;
            }
            seq = Some(parsed);
        }
        Ok(seq)
    }

    pub fn validate(&self) -> Result<()> {
        if self.format == "os.release" && self.version == RELEASE_VERSION_V3 {
            return Err(Error(
                "legacy v3 release manifest rejected; v4 required".into(),
            ));
        }
        require(
            self.format == "os.release" && self.version == RELEASE_VERSION,
            "unsupported release format/version",
        )?;
        bounded(&self.name, 128)?;
        self.loader.validate()?;
        unhex::<48>(&self.kernel_descriptor_sha384)?;
        unhex::<48>(&self.initramfs_descriptor_sha384)?;
        provenance(&self.provenance)?;
        self.effective_release_seq()?;
        require(
            self.protocol.contains(PROTOCOL) && self.schema.contains(SCHEMA),
            "incompatible authority protocol or state schema",
        )?;
        require(
            self.sysext.len() + self.confext.len() <= 32,
            "too many extensions",
        )?;
        let mut seen = BTreeSet::new();
        for id in self.images() {
            unhex::<48>(id)?;
            require(seen.insert(id), "duplicate release image")?;
        }
        Ok(())
    }

    /// Verify that exact `releases/<id>/kernel.json` bytes match `self.kernel_descriptor_sha384`,
    /// bind `sha384` / `initramfs_sha384` to `self.loader.client_kernel_sha384` and `self.initramfs`,
    /// accept only `"os.wasm.kernel"` or `"os.wasm.uki"` (requiring `initramfs_sha384` on UKI),
    /// sanitize `default_cmdline` (no NUL/control chars, `<= 4096` bytes), and verify that any
    /// present `expected_root_sha384` is a valid 96-hex SHA-384 matching `self.root_template`.
    pub fn verify_kernel_descriptor_binding(
        &self,
        kernel_raw: &[u8],
        kernel_sha384: &str,
        initramfs_sha384: Option<&str>,
    ) -> Result<()> {
        self.verify_kernel_descriptor_binding_with_root(
            kernel_raw,
            kernel_sha384,
            initramfs_sha384,
            &self.root_template,
        )
    }

    /// Like [`Self::verify_kernel_descriptor_binding`], pinning any present `expected_root_sha384`
    /// field in `kernel_raw` against an explicit 96-hex `expected_root_sha384` digest.
    pub fn verify_kernel_descriptor_binding_with_root(
        &self,
        kernel_raw: &[u8],
        kernel_sha384: &str,
        initramfs_sha384: Option<&str>,
        expected_root_sha384: &str,
    ) -> Result<()> {
        require(
            digest(kernel_raw) == self.kernel_descriptor_sha384,
            "kernel descriptor digest mismatch with release.kernel_descriptor_sha384",
        )?;
        require(
            kernel_sha384 == self.loader.client_kernel_sha384,
            "kernel descriptor sha384 mismatch with release.loader.client_kernel_sha384",
        )?;
        require(
            initramfs_sha384 == Some(self.initramfs.as_str()),
            "kernel descriptor initramfs_sha384 mismatch with release.initramfs",
        )?;
        unhex::<48>(expected_root_sha384)?;
        let serde_json::Value::Object(obj) = parse::<serde_json::Value>(kernel_raw)? else {
            return Err(Error("kernel descriptor JSON must be an object".into()));
        };
        let kind = obj
            .get("kind")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| Error("kernel descriptor missing string kind".into()))?;
        require(
            kind == "os.wasm.kernel" || kind == "os.wasm.uki",
            "kernel descriptor kind must be os.wasm.kernel or os.wasm.uki",
        )?;
        if let Some(arch_val) = obj.get("architecture") {
            let arch = arch_val
                .as_str()
                .ok_or_else(|| Error("kernel descriptor architecture must be a string".into()))?;
            require(
                arch == "wasm32",
                "kernel descriptor architecture mismatch (expected wasm32)",
            )?;
        }
        let raw_sha = obj
            .get("sha384")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| Error("kernel descriptor missing string sha384".into()))?;
        require(
            raw_sha == kernel_sha384,
            "kernel descriptor JSON sha384 disagrees with caller kernel_sha384",
        )?;
        match obj.get("initramfs_sha384") {
            Some(serde_json::Value::String(raw_init)) => {
                require(
                    raw_init == &self.initramfs,
                    "kernel descriptor JSON initramfs_sha384 mismatch with release.initramfs",
                )?;
            }
            None | Some(serde_json::Value::Null) if kind == "os.wasm.uki" => {
                return Err(Error(
                    "UKI kernel descriptor missing initramfs_sha384 binding".into(),
                ));
            }
            None | Some(serde_json::Value::Null) => {}
            Some(_) => {
                return Err(Error(
                    "kernel descriptor initramfs_sha384 must be a string".into(),
                ));
            }
        }
        match obj.get("default_cmdline") {
            None | Some(serde_json::Value::Null) => {}
            Some(serde_json::Value::String(cmdline)) => {
                require(
                    cmdline.len() <= MAX_KERNEL_CMDLINE_LEN
                        && !cmdline.contains('\0')
                        && !cmdline.chars().any(char::is_control),
                    "kernel descriptor default_cmdline contains NUL/control characters or exceeds max length",
                )?;
            }
            Some(_) => {
                return Err(Error(
                    "kernel descriptor default_cmdline must be a string".into(),
                ));
            }
        }
        let root_kind = match obj.get("expected_root_kind") {
            None | Some(serde_json::Value::Null) => None,
            Some(serde_json::Value::String(k)) => {
                require(
                    k == "os.image.root_template.json.sha384" || k == "os.cowfs.root.sha384",
                    "kernel descriptor expected_root_kind is unsupported",
                )?;
                Some(k.as_str())
            }
            Some(_) => {
                return Err(Error(
                    "kernel descriptor expected_root_kind must be a string".into(),
                ));
            }
        };
        match obj.get("expected_root_sha384") {
            None | Some(serde_json::Value::Null) => {
                require(
                    root_kind.is_none(),
                    "kernel descriptor expected_root_kind requires expected_root_sha384",
                )?;
            }
            Some(serde_json::Value::String(root_sha)) => {
                unhex::<48>(root_sha)?;
                if root_kind != Some("os.cowfs.root.sha384") {
                    require(
                        root_sha == expected_root_sha384,
                        "kernel descriptor expected_root_sha384 mismatch with release root image digest",
                    )?;
                }
            }
            Some(_) => {
                return Err(Error(
                    "kernel descriptor expected_root_sha384 must be a string".into(),
                ));
            }
        }
        Ok(())
    }

    /// Verify that exact `releases/<id>/initramfs.json` bytes match
    /// `self.initramfs_descriptor_sha384` and that its `kind`/`architecture`/`sha384` fields
    /// bind to `"os.wasm.initramfs"`, `"wasm32"`, and `self.initramfs`.
    pub fn verify_initramfs_descriptor_binding(
        &self,
        raw: &[u8],
        kind: &str,
        arch: &str,
        sha384: &str,
    ) -> Result<()> {
        require(
            digest(raw) == self.initramfs_descriptor_sha384,
            "initramfs descriptor digest mismatch with release.initramfs_descriptor_sha384",
        )?;
        require(
            kind == "os.wasm.initramfs",
            "initramfs descriptor kind mismatch (expected os.wasm.initramfs)",
        )?;
        require(
            arch == "wasm32",
            "initramfs descriptor architecture mismatch (expected wasm32)",
        )?;
        require(
            sha384 == self.initramfs,
            "initramfs descriptor sha384 mismatch with release.initramfs",
        )?;
        Ok(())
    }

    /// Yields `[boot, initramfs, root_template, base, sysext..., confext...]`.
    pub fn images(&self) -> impl Iterator<Item = &str> {
        [&self.boot, &self.initramfs, &self.root_template, &self.base]
            .into_iter()
            .chain(&self.sysext)
            .chain(&self.confext)
            .map(String::as_str)
    }

    /// Verifies that the signed `Kind::Boot` image carries every loader asset named in
    /// `self.loader` and binds `client_kernel_sha384` and `pqc_verify_sha384` to the exact Wasm
    /// artifact digests.
    pub fn verify_boot_loader(&self, boot: &Image) -> Result<()> {
        require(boot.kind == Kind::Boot, "expected boot image")?;
        let find_file = |path: &str| -> Result<&str> {
            boot.entries
                .iter()
                .find_map(|entry| {
                    if entry.path == path
                        && let Node::File { sha384, .. } = &entry.node
                    {
                        return Some(sha384.as_str());
                    }
                    None
                })
                .ok_or_else(|| Error(format!("boot loader asset missing: {path}")))
        };
        let _ = find_file(&self.loader.entry)?;
        let _ = find_file(&self.loader.client_kernel_js)?;
        let wasm_sha = find_file(&self.loader.client_kernel_wasm)?;
        require(
            wasm_sha == self.loader.client_kernel_sha384,
            "loader client_kernel_sha384 mismatch",
        )?;
        let _ = find_file(&self.loader.pqc_verify_js)?;
        let pqc_wasm_sha = find_file(&self.loader.pqc_verify_wasm)?;
        require(
            pqc_wasm_sha == self.loader.pqc_verify_sha384,
            "loader pqc_verify_sha384 mismatch",
        )?;
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Detached {
    pub format: String,
    pub version: u32,
    pub alg: String,
    pub key: String,
    pub signature: String,
}

/// Mandatory pure-PQC v4 dual signature (`ML-DSA-87` + `SLH-DSA-SHA2-256s`).
///
/// Both detached signatures MUST verify over the exact same canonical bytes using explicit
/// FIPS 204 / FIPS 205 context `ctx = domain.as_bytes()` and canonical unpadded base64url.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DualSignatureV4 {
    pub version: u32,
    pub domain: String,
    pub mldsa: Detached,
    pub slh: Detached,
}

impl DualSignatureV4 {
    /// Strictly parse a JSON [`DualSignatureV4`], rejecting duplicate keys, unknown fields, and
    /// legacy single-signature `os.signature` payloads with an explicit downgrade error.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        match parse::<Self>(bytes) {
            Ok(sig) => Ok(sig),
            Err(err) => {
                if let Ok(serde_json::Value::Object(obj)) = parse::<serde_json::Value>(bytes)
                    && obj.get("format").and_then(serde_json::Value::as_str) == Some("os.signature")
                {
                    return Err(Error(
                        "legacy single-signature payload rejected; mandatory dual ML-DSA-87 + SLH-DSA-SHA2-256s v4 signature required"
                            .into(),
                    ));
                }
                Err(err)
            }
        }
    }

    /// Validate version, domain, algorithms, key ID formats, and canonical unpadded base64url
    /// signature byte lengths, returning `(mldsa_sig_bytes, slh_sig_bytes)`.
    pub fn validate_structure(&self, expected_domain: &str) -> Result<(Vec<u8>, Vec<u8>)> {
        if is_legacy_v3_artifact_domain(expected_domain)
            || is_legacy_v3_artifact_domain(&self.domain)
        {
            return Err(Error(
                "legacy v3 single-signature domain rejected; dual-signed v4 domain required".into(),
            ));
        }
        if self.version == SIGNATURE_VERSION_V3 {
            return Err(Error(
                "legacy v3 signature version rejected; v4 dual signature required".into(),
            ));
        }
        require(
            self.version == SIGNATURE_VERSION,
            "unsupported dual signature version",
        )?;
        require(
            is_v4_signing_domain(expected_domain),
            "unknown or disallowed v4 signing domain",
        )?;
        require(self.domain == expected_domain, "signature domain mismatch")?;
        if self.mldsa.version == SIGNATURE_VERSION_V3 || self.slh.version == SIGNATURE_VERSION_V3 {
            return Err(Error(
                "legacy v3 detached signature rejected inside v4 dual signature".into(),
            ));
        }
        require(
            self.mldsa.format == "os.signature"
                && self.mldsa.version == SIGNATURE_VERSION
                && self.mldsa.alg == ALG_ML_DSA_87,
            "invalid dual signature mldsa header",
        )?;
        unhex::<48>(&self.mldsa.key)?;
        let mldsa_sig = b64url_decode_exact(&self.mldsa.signature, ML_DSA_87_SIGNATURE_LEN)?;

        require(
            self.slh.format == "os.signature"
                && self.slh.version == SIGNATURE_VERSION
                && self.slh.alg == ALG_SLH_DSA_SHA2_256S,
            "invalid dual signature slh header",
        )?;
        unhex::<48>(&self.slh.key)?;
        let slh_sig = b64url_decode_exact(&self.slh.signature, SLH_DSA_SHA2_256S_SIGNATURE_LEN)?;
        Ok((mldsa_sig, slh_sig))
    }

    /// Verify BOTH `ML-DSA-87` and `SLH-DSA-SHA2-256s` signatures against explicit raw public keys
    /// over identical canonical bytes `msg` under `ctx = expected_domain.as_bytes()`.
    pub fn verify_with_raw_keys(
        &self,
        expected_domain: &str,
        msg: &[u8],
        mldsa_pk: &[u8],
        slh_pk: &[u8],
    ) -> Result<(String, String)> {
        require(msg.len() <= MANIFEST_MAX, "manifest too large")?;
        let (mldsa_sig, slh_sig) = self.validate_structure(expected_domain)?;
        require(
            mldsa_pk.len() == ML_DSA_87_PUBLIC_KEY_LEN,
            "invalid ML-DSA-87 public key length",
        )?;
        require(
            slh_pk.len() == SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN,
            "invalid SLH-DSA-SHA2-256s public key length",
        )?;
        let dsa_kid = key_id_hex(ALG_ML_DSA_87, mldsa_pk);
        let slh_kid = key_id_hex(ALG_SLH_DSA_SHA2_256S, slh_pk);
        require(
            self.mldsa.key == dsa_kid,
            "ML-DSA-87 key identifier mismatch",
        )?;
        require(
            self.slh.key == slh_kid,
            "SLH-DSA-SHA2-256s key identifier mismatch",
        )?;
        require(
            verify_mldsa87_raw(expected_domain, msg, mldsa_pk, &mldsa_sig),
            "invalid ML-DSA-87 signature",
        )?;
        require(
            verify_slh_dsa_raw(expected_domain, msg, slh_pk, &slh_sig),
            "invalid SLH-DSA-SHA2-256s signature",
        )?;
        Ok((dsa_kid, slh_kid))
    }
}

/// Permitted image / DDI catalog scopes (`#134` Phase 3 — 3rd-party public images are disallowed).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "snake_case")]
pub enum CatalogScope {
    OfficialPublic,
    Private,
    Org,
}

impl CatalogScope {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OfficialPublic => "official_public",
            Self::Private => "private",
            Self::Org => "org",
        }
    }

    pub fn parse(raw: &str) -> Result<Self> {
        match raw {
            "official_public" => Ok(Self::OfficialPublic),
            "private" => Ok(Self::Private),
            "org" => Ok(Self::Org),
            _ => Err(Error(format!(
                "unsupported catalog scope '{raw}' (only official_public, private, org are permitted)"
            ))),
        }
    }
}

impl std::fmt::Display for CatalogScope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Returns `true` when `path` MUST be rejected inside an immutable `DdiKind::App` image.
///
/// App DDIs are mounted strictly read-only (`nodev,nosuid`) inside a private launch mount
/// namespace and NEVER overlay `/usr` or `/etc`. Rejects invalid paths, protected OS identity/trust
/// paths, whiteout/opaque markers, and any path attempting to supply host `/etc`, `/usr`, `/boot`,
/// `/dev`, `/proc`, `/sys`, `/run`, or `/var` trees (apps live under `/app`, `/share`, `/bin`,
/// `/lib`, `/assets`, `/manifest.json`, or `/` root).
pub fn is_forbidden_app_path(path: &str) -> bool {
    if !valid_path(path) {
        return true;
    }
    if path == "/" {
        return false;
    }
    if protected(path)
        || is_protected_ancestor(path)
        || has_forbidden_whiteout_or_opaque(path, true)
    {
        return true;
    }
    below(path, "/etc")
        || below(path, "/usr")
        || below(path, "/boot")
        || below(path, "/dev")
        || below(path, "/proc")
        || below(path, "/sys")
        || below(path, "/run")
        || below(path, "/var")
        || below(path, "/root")
        || below(path, "/home")
}

/// Returns `true` when a symlink at `link_path -> target` inside an immutable `DdiKind::App` image
/// MUST be rejected (escapes app root, targets a forbidden/host path, or targets a whiteout).
pub fn is_forbidden_app_symlink(link_path: &str, target: &str) -> bool {
    if is_forbidden_app_path(link_path)
        || target.is_empty()
        || target.len() > 4096
        || target.contains('\0')
    {
        return true;
    }
    let mut parts: Vec<&str> = if target.starts_with('/') {
        Vec::new()
    } else {
        let dir = parent(link_path);
        if dir == "/" {
            Vec::new()
        } else {
            dir[1..].split('/').collect()
        }
    };
    for seg in target.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if parts.pop().is_none() {
                    return true;
                }
            }
            name => {
                if name.len() > 255 {
                    return true;
                }
                parts.push(name);
            }
        }
    }
    let resolved = if parts.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", parts.join("/"))
    };
    resolved == "/"
        || is_forbidden_app_path(&resolved)
        || has_forbidden_whiteout_or_opaque(&resolved, true)
}

/// Iteratively audit all symlinks inside an immutable `DdiKind::App` tree against root escapes,
/// loops (`> 40` hops), forbidden host paths, and whiteout markers.
pub fn audit_app_tree_symlinks<'a, I>(symlinks: I) -> Result<()>
where
    I: IntoIterator<Item = (&'a str, &'a str)>,
{
    let mut map: BTreeMap<&'a str, &'a str> = BTreeMap::new();
    for (link_path, target) in symlinks {
        if is_forbidden_app_symlink(link_path, target) {
            return Err(Error(format!(
                "forbidden app symlink '{link_path}' -> '{target}'"
            )));
        }
        if map.insert(link_path, target).is_some() {
            return Err(Error(format!("duplicate app symlink entry '{link_path}'")));
        }
    }
    for &link_path in map.keys() {
        let mut anc = parent(link_path);
        while anc != "/" {
            if map.contains_key(anc) {
                return Err(Error(format!(
                    "app symlink '{link_path}' lies beneath symlink ancestor '{anc}'"
                )));
            }
            anc = parent(anc);
        }
    }
    for &link_path in map.keys() {
        let mut todo: std::collections::VecDeque<String> = link_path[1..]
            .split('/')
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();
        let mut parts: Vec<String> = Vec::new();
        let mut hops: usize = 0;
        while let Some(seg) = todo.pop_front() {
            match seg.as_str() {
                "" | "." => continue,
                ".." => {
                    if parts.pop().is_none() {
                        return Err(Error(format!(
                            "app symlink '{link_path}' escapes app filesystem root"
                        )));
                    }
                    continue;
                }
                name => {
                    if name.len() > 255 || name.contains('\0') {
                        return Err(Error(format!(
                            "app symlink '{link_path}' contains invalid component"
                        )));
                    }
                    parts.push(name.to_string());
                }
            }
            let current = format!("/{}", parts.join("/"));
            if let Some(&target) = map.get(current.as_str()) {
                hops += 1;
                if hops > 40 {
                    return Err(Error(format!(
                        "app symlink '{link_path}' exceeds maximum hop depth (loop)"
                    )));
                }
                if target.is_empty() || target.len() > 4096 || target.contains('\0') {
                    return Err(Error(format!(
                        "app symlink '{link_path}' expands invalid target"
                    )));
                }
                parts.pop();
                if target.starts_with('/') {
                    parts.clear();
                }
                for tseg in target.split('/').rev() {
                    todo.push_front(tseg.to_string());
                }
            } else if !todo.is_empty() && is_forbidden_app_path(&current) {
                return Err(Error(format!(
                    "app symlink '{link_path}' traverses forbidden intermediate path '{current}'"
                )));
            }
        }
        let resolved = if parts.is_empty() {
            "/".to_string()
        } else {
            format!("/{}", parts.join("/"))
        };
        if resolved == "/" || is_forbidden_app_path(&resolved) {
            return Err(Error(format!(
                "app symlink '{link_path}' physically resolves to forbidden target '{resolved}'"
            )));
        }
    }
    Ok(())
}

/// Discoverable Disk Image (DDI) kind in the catalog and package system.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "snake_case")]
pub enum DdiKind {
    Rootfs,
    Boot,
    Sysext,
    Confext,
    App,
    Home,
}

impl DdiKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Rootfs => "rootfs",
            Self::Boot => "boot",
            Self::Sysext => "sysext",
            Self::Confext => "confext",
            Self::App => "app",
            Self::Home => "home",
        }
    }

    pub fn parse(raw: &str) -> Result<Self> {
        match raw {
            "rootfs" => Ok(Self::Rootfs),
            "boot" => Ok(Self::Boot),
            "sysext" => Ok(Self::Sysext),
            "confext" => Ok(Self::Confext),
            "app" => Ok(Self::App),
            "home" => Ok(Self::Home),
            _ => Err(Error(format!("unsupported DDI kind '{raw}'"))),
        }
    }
}

impl std::fmt::Display for DdiKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

pub fn valid_catalog_slug(slug: &str) -> bool {
    let b = slug.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && (b[b.len() - 1].is_ascii_lowercase() || b[b.len() - 1].is_ascii_digit())
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

pub fn valid_catalog_version(version: &str) -> bool {
    let b = version.as_bytes();
    !b.is_empty()
        && b.len() <= 128
        && b[0].is_ascii_alphanumeric()
        && !version.contains("..")
        && b.iter().all(|c| {
            c.is_ascii_alphanumeric() || matches!(*c, b'.' | b'_' | b'+' | b'-' | b'~' | b'^')
        })
}

pub fn valid_publisher_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id != "."
        && id != ".."
        && !id.contains("..")
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'.' | b'_' | b'-'))
}

pub fn valid_delegation_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id != "."
        && id != ".."
        && !id.contains("..")
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Canonical v4 catalog DDI manifest (`#1101` §1), dual-signed under
/// [`SIGNING_DOMAIN_CATALOG_DDI_V4`] via [`catalog_ddi_v4_transcript`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CatalogDdiManifestV4 {
    pub schema_version: u32,
    pub publisher: String,
    pub scope: CatalogScope,
    pub kind: DdiKind,
    pub slug: String,
    pub version: String,
    pub publisher_key_id: String,
    pub key_epoch: u32,
    pub root_digest_sha384: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encryption_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oci_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub architecture: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<u64>,
    /// Optional monotonic release sequence bound into the signed `manifest_json` bytes for
    /// anti-rollback verification via [`Trust::check_catalog_release_seq`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_seq: Option<u64>,
}

impl CatalogDdiManifestV4 {
    /// Strictly parse UTF-8 JSON bytes (rejecting duplicate keys and unknown fields) and validate.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        std::str::from_utf8(bytes)
            .map_err(|_| Error("catalog manifest must be valid UTF-8".into()))?;
        let manifest: Self = parse(bytes)?;
        manifest.validate()?;
        Ok(manifest)
    }

    /// Validate all canonical fields and scope/publisher/encryption invariants.
    pub fn validate(&self) -> Result<()> {
        if self.schema_version == IMAGE_VERSION_V3 {
            return Err(Error(
                "legacy v3 catalog manifest rejected; schema_version 4 required".into(),
            ));
        }
        require(
            self.schema_version == CATALOG_DDI_VERSION,
            "unsupported catalog manifest schema_version (expected 4)",
        )?;
        require(
            valid_publisher_id(&self.publisher),
            "invalid catalog manifest publisher",
        )?;
        if self.scope == CatalogScope::OfficialPublic {
            require(
                self.publisher == OFFICIAL_PUBLISHER,
                "official_public catalog manifest publisher must be 'root'",
            )?;
        }
        require(
            valid_catalog_slug(&self.slug),
            "invalid catalog manifest slug",
        )?;
        require(
            valid_catalog_version(&self.version),
            "invalid catalog manifest version",
        )?;
        require(
            valid_publisher_id(&self.publisher_key_id),
            "invalid catalog manifest publisher_key_id",
        )?;
        require(
            self.key_epoch >= 1,
            "catalog manifest key_epoch must be >= 1",
        )?;
        unhex::<48>(&self.root_digest_sha384)?;
        if let Some(ref mode) = self.encryption_mode {
            let expected = if self.scope == CatalogScope::OfficialPublic {
                ENCRYPTION_MODE_PUBLIC_UNENCRYPTED
            } else {
                ENCRYPTION_MODE_ENCRYPTED
            };
            require(
                mode == expected,
                "catalog manifest encryption_mode violates scope policy",
            )?;
        }
        if let Some(ref oci_ref) = self.oci_ref {
            require(
                !oci_ref.is_empty()
                    && oci_ref.len() <= 512
                    && !oci_ref.contains('\0')
                    && !oci_ref
                        .chars()
                        .any(|c| c.is_control() || c.is_whitespace()),
                "invalid catalog manifest oci_ref",
            )?;
        }
        if let Some(ref vol) = self.volume_id {
            require(
                valid_delegation_id(vol),
                "invalid catalog manifest volume_id",
            )?;
        }
        if let Some(ref tenant) = self.tenant {
            require(
                valid_delegation_id(tenant),
                "invalid catalog manifest tenant",
            )?;
        }
        if let Some(ref desc) = self.description {
            require(
                desc.len() <= 1024 && !desc.contains('\0') && !desc.chars().any(char::is_control),
                "invalid catalog manifest description",
            )?;
        }
        if let Some(ref arch) = self.architecture {
            require(
                !arch.is_empty()
                    && arch.len() <= 64
                    && arch.bytes().all(|b| {
                        b.is_ascii_lowercase()
                            || b.is_ascii_digit()
                            || matches!(b, b'.' | b'_' | b'-')
                    }),
                "invalid catalog manifest architecture",
            )?;
        }
        Ok(())
    }

    /// Compute the canonical length-prefixed signing transcript bound to exact `manifest_json` bytes.
    pub fn transcript(&self, manifest_json: &[u8]) -> Result<Vec<u8>> {
        catalog_ddi_v4_transcript(self, manifest_json)
    }
}

/// Build the canonical `os.catalog.ddi.v4` signing transcript (`#1101` §1):
/// `encode_fields(&[b"os.catalog.ddi.v4", b"4", publisher, scope, kind, slug, version, publisher_key_id, &key_epoch.to_be_bytes(), root_digest_sha384, &Sha384::digest(manifest_json)])`.
///
/// `root_digest_sha384` is encoded as its 96-byte lowercase ASCII hex string; the final element
/// is the raw 48-byte SHA-384 digest of the exact `manifest_json` UTF-8 bytes.
pub fn catalog_ddi_v4_transcript(
    manifest: &CatalogDdiManifestV4,
    manifest_json: &[u8],
) -> Result<Vec<u8>> {
    manifest.validate()?;
    require(manifest_json.len() <= MANIFEST_MAX, "manifest too large")?;
    let manifest_sha384 = Sha384::digest(manifest_json);
    let key_epoch_be = manifest.key_epoch.to_be_bytes();
    Ok(pqc_common::encode_fields(&[
        SIGNING_DOMAIN_CATALOG_DDI_V4.as_bytes(),
        b"4",
        manifest.publisher.as_bytes(),
        manifest.scope.as_str().as_bytes(),
        manifest.kind.as_str().as_bytes(),
        manifest.slug.as_bytes(),
        manifest.version.as_bytes(),
        manifest.publisher_key_id.as_bytes(),
        &key_epoch_be,
        manifest.root_digest_sha384.as_bytes(),
        manifest_sha384.as_slice(),
    ]))
}

/// Strictly parse `manifest_json` as [`CatalogDdiManifestV4`] and verify BOTH `ML-DSA-87` and
/// `SLH-DSA-SHA2-256s` signatures against explicit authoritative public keys (`mldsa_pk`, `slh_pk`)
/// over [`catalog_ddi_v4_transcript`].
pub fn verify_catalog_ddi_v4(
    manifest_json: &[u8],
    signature: &DualSignatureV4,
    mldsa_pk: &[u8],
    slh_pk: &[u8],
) -> Result<(CatalogDdiManifestV4, String, String)> {
    let manifest = CatalogDdiManifestV4::parse(manifest_json)?;
    let transcript = catalog_ddi_v4_transcript(&manifest, manifest_json)?;
    let (dsa_kid, slh_kid) = signature.verify_with_raw_keys(
        SIGNING_DOMAIN_CATALOG_DDI_V4,
        &transcript,
        mldsa_pk,
        slh_pk,
    )?;
    Ok((manifest, dsa_kid, slh_kid))
}

/// Verify an `official_public` [`CatalogDdiManifestV4`] end-to-end against a pinned [`Trust`]
/// anchor and an accompanying [`SignedColdRootDelegationV4`] at Unix timestamp `now`.
pub fn verify_official_catalog_ddi_v4(
    manifest_json: &[u8],
    signature: &DualSignatureV4,
    delegation: &SignedColdRootDelegationV4,
    trust: &Trust,
    now: u64,
) -> Result<(CatalogDdiManifestV4, String, String)> {
    let (mldsa_pk, slh_pk) = delegation.verify_cold_root_delegation_v4(trust, now)?;
    let manifest = CatalogDdiManifestV4::parse(manifest_json)?;
    require(
        manifest.scope == CatalogScope::OfficialPublic,
        "cold-root delegation is strictly restricted to official_public scope",
    )?;
    require(
        manifest.publisher == OFFICIAL_PUBLISHER,
        "cold-root delegation is strictly restricted to publisher 'root'",
    )?;
    require(
        manifest.publisher_key_id == delegation.delegation.publisher_key_id,
        "catalog manifest publisher_key_id does not match delegation",
    )?;
    require(
        manifest.key_epoch == delegation.delegation.key_epoch,
        "catalog manifest key_epoch does not match delegation",
    )?;
    let transcript = catalog_ddi_v4_transcript(&manifest, manifest_json)?;
    let (dsa_kid, slh_kid) = signature.verify_with_raw_keys(
        SIGNING_DOMAIN_CATALOG_DDI_V4,
        &transcript,
        &mldsa_pk,
        &slh_pk,
    )?;
    Ok((manifest, dsa_kid, slh_kid))
}

/// Pinned paired publisher public keys (`ML-DSA-87` + `SLH-DSA-SHA2-256s`) for verify-only local
/// `private` and `org` `sysext`/`confext` DDI authentication (loaded exclusively from kernel
/// trust, RO `/etc/os-trust/publisher-pins.json`, or ESP-pinned store — never writable `/var`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PublisherPin {
    pub key_id: String,
    pub mldsa_87_pk_b64: String,
    pub slh_dsa_sha2_256s_pk_b64: String,
    pub scope: CatalogScope,
    pub publisher: String,
    #[serde(default)]
    pub revoked: bool,
}

impl PublisherPin {
    /// Strictly parse a JSON array of [`PublisherPin`] entries (rejecting duplicate keys and
    /// unknown fields; preserving `revoked: true` entries so revocations are enforced).
    pub fn parse_list(bytes: &[u8]) -> Result<Vec<Self>> {
        require(bytes.len() <= MANIFEST_MAX, "publisher pins list too large")?;
        let pins: Vec<Self> = parse(bytes)?;
        for pin in &pins {
            let _ = pin.validate_and_decode()?;
        }
        Ok(pins)
    }

    /// Validate structural invariants and decode paired `(ml_dsa_87_pk_2592, slh_dsa_sha2_256s_pk_64)`.
    ///
    /// Does not reject `self.revoked == true` so callers can retain revocation markers; use
    /// [`verify_local_extension_manifest_v4`] to enforce revocation fail-closed.
    pub fn validate_and_decode(&self) -> Result<(Vec<u8>, Vec<u8>)> {
        require(
            valid_publisher_id(&self.key_id),
            "invalid publisher pin key_id",
        )?;
        require(
            valid_publisher_id(&self.publisher),
            "invalid publisher pin publisher",
        )?;
        require(
            matches!(self.scope, CatalogScope::Private | CatalogScope::Org),
            "publisher pins are strictly restricted to private and org scopes (official_public requires cold-root delegation)",
        )?;
        let mldsa_pk = b64url_decode_exact(&self.mldsa_87_pk_b64, ML_DSA_87_PUBLIC_KEY_LEN)?;
        let slh_pk = b64url_decode_exact(
            &self.slh_dsa_sha2_256s_pk_b64,
            SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN,
        )?;
        Ok((mldsa_pk, slh_pk))
    }
}

/// Strictly verify a local dual-signed v4 `sysext` or `confext` DDI manifest and detached
/// `ML-DSA-87 + SLH-DSA-SHA2-256s` signature (`os.catalog.ddi.v4`) without any signing code
/// (`default-features = false` compatible).
///
/// Enforces (fail-closed):
/// - `expected_kind` is `DdiKind::Sysext` or `DdiKind::Confext` and matches `manifest.kind`,
/// - `manifest.slug == expected_slug`, `manifest.architecture == Some("wasm32")`,
/// - `manifest.root_digest_sha384 == expected_root_digest_sha384` (96-hex lowercase SHA-384),
/// - mandatory dual v4 signature (`DualSignatureV4::parse` rejects legacy single-sig v3),
/// - neither signature key ID is listed in `trust.revoked`,
/// - `official_public`: verified strictly via [`verify_official_catalog_ddi_v4`] against `trust`
///   and either `delegation_json` or an embedded entry in `trust.delegations` at Unix time `now`,
/// - `private` / `org`: `delegation_json` must be `None`; verified strictly against a single
///   non-revoked [`PublisherPin`] matching `(publisher_key_id, scope, publisher)` and BOTH
///   decoded key IDs (never mixing keys across pins; any matching `revoked: true` pin or revoked
///   decoded key ID immediately rejects even if another duplicate pin is unrevoked).
#[allow(clippy::too_many_arguments)]
pub fn verify_local_extension_manifest_v4(
    manifest_json: &[u8],
    signature_json: &[u8],
    expected_kind: DdiKind,
    expected_slug: &str,
    expected_root_digest_sha384: &str,
    trust: &Trust,
    delegation_json: Option<&[u8]>,
    publisher_pins: &[PublisherPin],
    now: u64,
) -> Result<(CatalogDdiManifestV4, String, String)> {
    require(
        matches!(expected_kind, DdiKind::Sysext | DdiKind::Confext),
        "local extension verification requires sysext or confext DDI kind",
    )?;
    verify_local_ddi_manifest_inner(
        manifest_json,
        signature_json,
        expected_kind,
        expected_slug,
        expected_root_digest_sha384,
        trust,
        delegation_json,
        publisher_pins,
        now,
    )
}

/// Strictly verify a local dual-signed immutable `DdiKind::App` manifest and detached
/// `ML-DSA-87 + SLH-DSA-SHA2-256s` signature without any signing code (`default-features = false`).
#[allow(clippy::too_many_arguments)]
pub fn verify_local_app_manifest_v4(
    manifest_json: &[u8],
    signature_json: &[u8],
    expected_slug: &str,
    expected_root_digest_sha384: &str,
    trust: &Trust,
    delegation_json: Option<&[u8]>,
    publisher_pins: &[PublisherPin],
    now: u64,
) -> Result<(CatalogDdiManifestV4, String, String)> {
    verify_local_ddi_manifest_inner(
        manifest_json,
        signature_json,
        DdiKind::App,
        expected_slug,
        expected_root_digest_sha384,
        trust,
        delegation_json,
        publisher_pins,
        now,
    )
}

#[allow(clippy::too_many_arguments)]
fn verify_local_ddi_manifest_inner(
    manifest_json: &[u8],
    signature_json: &[u8],
    expected_kind: DdiKind,
    expected_slug: &str,
    expected_root_digest_sha384: &str,
    trust: &Trust,
    delegation_json: Option<&[u8]>,
    publisher_pins: &[PublisherPin],
    now: u64,
) -> Result<(CatalogDdiManifestV4, String, String)> {
    require(
        valid_catalog_slug(expected_slug),
        "invalid expected extension slug",
    )?;
    unhex::<48>(expected_root_digest_sha384)?;
    trust.validate()?;

    require(manifest_json.len() <= MANIFEST_MAX, "manifest too large")?;
    require(signature_json.len() <= MANIFEST_MAX, "signature too large")?;

    let manifest = CatalogDdiManifestV4::parse(manifest_json)?;
    require(
        manifest.kind == expected_kind,
        "extension manifest kind mismatch",
    )?;
    require(
        manifest.slug == expected_slug,
        "extension manifest slug mismatch",
    )?;
    require(
        manifest.architecture.as_deref() == Some("wasm32"),
        "extension manifest architecture must be 'wasm32'",
    )?;
    require(
        manifest.root_digest_sha384 == expected_root_digest_sha384,
        "extension manifest root_digest_sha384 mismatch",
    )?;

    let signature = DualSignatureV4::parse(signature_json)?;
    signature.validate_structure(SIGNING_DOMAIN_CATALOG_DDI_V4)?;
    require(
        !trust.revoked.contains(&signature.mldsa.key),
        "extension ML-DSA-87 signing key is revoked in trust bundle",
    )?;
    require(
        !trust.revoked.contains(&signature.slh.key),
        "extension SLH-DSA-SHA2-256s signing key is revoked in trust bundle",
    )?;

    match manifest.scope {
        CatalogScope::OfficialPublic => {
            require(
                manifest.publisher == OFFICIAL_PUBLISHER,
                "official_public extension manifest publisher must be 'root'",
            )?;
            if let Some(del_bytes) = delegation_json {
                require(del_bytes.len() <= MANIFEST_MAX, "delegation too large")?;
                let delegation = SignedColdRootDelegationV4::parse(del_bytes)?;
                return verify_official_catalog_ddi_v4(
                    manifest_json,
                    &signature,
                    &delegation,
                    trust,
                    now,
                );
            }
            let mut last_err: Option<Error> = None;
            for del in &trust.delegations {
                if del.delegation.dsa_kid_hex == signature.mldsa.key
                    && del.delegation.slh_kid_hex == signature.slh.key
                {
                    match verify_official_catalog_ddi_v4(manifest_json, &signature, del, trust, now)
                    {
                        Ok(verified) => return Ok(verified),
                        Err(err) => last_err = Some(err),
                    }
                }
            }
            Err(last_err.unwrap_or_else(|| {
                Error("untrusted official_public extension delegation key pair".into())
            }))
        }
        CatalogScope::Private | CatalogScope::Org => {
            require(
                delegation_json.is_none(),
                "cold-root delegation is not permitted for private/org extension manifests",
            )?;
            let mut candidate: Option<(Vec<u8>, Vec<u8>)> = None;
            for pin in publisher_pins {
                let (mldsa_pk, slh_pk) = pin.validate_and_decode()?;
                let pin_dsa_kid = key_id_hex(ALG_ML_DSA_87, &mldsa_pk);
                let pin_slh_kid = key_id_hex(ALG_SLH_DSA_SHA2_256S, &slh_pk);
                let id_matches = pin.key_id == manifest.publisher_key_id
                    && pin.scope == manifest.scope
                    && pin.publisher == manifest.publisher;
                let keys_match_either =
                    pin_dsa_kid == signature.mldsa.key || pin_slh_kid == signature.slh.key;
                if pin.revoked && (id_matches || keys_match_either) {
                    return Err(Error("extension publisher pin is revoked".into()));
                }
                if id_matches
                    && pin_dsa_kid == signature.mldsa.key
                    && pin_slh_kid == signature.slh.key
                    && candidate.is_none()
                {
                    candidate = Some((mldsa_pk, slh_pk));
                }
            }
            let (mldsa_pk, slh_pk) = candidate.ok_or_else(|| {
                Error("no trusted publisher pin matches extension manifest and signature".into())
            })?;
            verify_catalog_ddi_v4(manifest_json, &signature, &mldsa_pk, &slh_pk)
        }
    }
}

/// Offline cold-root delegation payload (`#1101` §2), strictly restricted to `official_public`
/// publishing by `root` and dual-signed by `root_mldsa_keys` AND `root_slh_keys` under
/// [`SIGNING_DOMAIN_DELEGATION_V4`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ColdRootDelegationV4 {
    pub version: u32,
    pub delegation_id: String,
    pub scope: String,
    pub publisher: String,
    pub publisher_key_id: String,
    pub key_epoch: u32,
    pub ml_dsa_87_pk_b64: String,
    pub dsa_kid_hex: String,
    pub slh_dsa_sha2_256s_pk_b64: String,
    pub slh_kid_hex: String,
    pub not_before: u64,
    pub expires_at: u64,
    pub revocation_seq: u64,
}

impl ColdRootDelegationV4 {
    /// Validate policy invariants, canonical base64url public keys, and derived SHA-384 KIDs,
    /// returning `(raw_mldsa_pk_2592, raw_slh_pk_64)`.
    pub fn validate_and_decode_keys(&self) -> Result<(Vec<u8>, Vec<u8>)> {
        if self.version == TRUST_VERSION_V3 {
            return Err(Error(
                "legacy v3 delegation rejected; version 4 required".into(),
            ));
        }
        require(
            self.version == DELEGATION_VERSION,
            "unsupported delegation version (expected 4)",
        )?;
        require(
            valid_delegation_id(&self.delegation_id),
            "invalid delegation_id",
        )?;
        require(
            self.scope == CatalogScope::OfficialPublic.as_str(),
            "delegation scope must be official_public",
        )?;
        require(
            self.publisher == OFFICIAL_PUBLISHER,
            "delegation publisher must be root",
        )?;
        require(
            valid_publisher_id(&self.publisher_key_id),
            "invalid delegation publisher_key_id",
        )?;
        require(self.key_epoch >= 1, "delegation key_epoch must be >= 1")?;
        require(
            self.not_before < self.expires_at,
            "delegation not_before must be strictly less than expires_at",
        )?;
        self.decode_and_verify_keys()
    }

    fn decode_and_verify_keys(&self) -> Result<(Vec<u8>, Vec<u8>)> {
        unhex::<48>(&self.dsa_kid_hex)?;
        unhex::<48>(&self.slh_kid_hex)?;
        let mldsa_pk = b64url_decode_exact(&self.ml_dsa_87_pk_b64, ML_DSA_87_PUBLIC_KEY_LEN)?;
        let slh_pk =
            b64url_decode_exact(&self.slh_dsa_sha2_256s_pk_b64, SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN)?;
        require(
            key_id_hex(ALG_ML_DSA_87, &mldsa_pk) == self.dsa_kid_hex,
            "delegation dsa_kid_hex does not match ml_dsa_87_pk_b64",
        )?;
        require(
            key_id_hex(ALG_SLH_DSA_SHA2_256S, &slh_pk) == self.slh_kid_hex,
            "delegation slh_kid_hex does not match slh_dsa_sha2_256s_pk_b64",
        )?;
        Ok((mldsa_pk, slh_pk))
    }

    /// Validate all structural, policy, and derived-KID invariants of this delegation.
    pub fn validate(&self) -> Result<()> {
        let _ = self.validate_and_decode_keys()?;
        Ok(())
    }

    /// Compute the canonical [`delegation_v4_transcript`] bytes for this delegation.
    pub fn transcript(&self) -> Result<Vec<u8>> {
        delegation_v4_transcript(self)
    }
}

/// Build the canonical `os.delegation.v4` signing transcript (`#1101` §2):
/// `encode_fields(&[b"os.delegation.v4", b"4", delegation_id, scope, publisher, publisher_key_id, &key_epoch.to_be_bytes(), dsa_kid_hex, slh_kid_hex, &not_before.to_be_bytes(), &expires_at.to_be_bytes(), &revocation_seq.to_be_bytes(), &ml_dsa_87_pk, &slh_dsa_pk])`.
///
/// Decodes and checks exact key byte lengths (`2592 B` ML-DSA-87, `64 B` SLH-DSA-SHA2-256s) and
/// KID parity (`key_id_hex`).
pub fn delegation_v4_transcript(delegation: &ColdRootDelegationV4) -> Result<Vec<u8>> {
    let (mldsa_pk, slh_pk) = delegation.decode_and_verify_keys()?;
    let key_epoch_be = delegation.key_epoch.to_be_bytes();
    let not_before_be = delegation.not_before.to_be_bytes();
    let expires_at_be = delegation.expires_at.to_be_bytes();
    let revocation_seq_be = delegation.revocation_seq.to_be_bytes();
    Ok(pqc_common::encode_fields(&[
        SIGNING_DOMAIN_DELEGATION_V4.as_bytes(),
        b"4",
        delegation.delegation_id.as_bytes(),
        delegation.scope.as_bytes(),
        delegation.publisher.as_bytes(),
        delegation.publisher_key_id.as_bytes(),
        &key_epoch_be,
        delegation.dsa_kid_hex.as_bytes(),
        delegation.slh_kid_hex.as_bytes(),
        &not_before_be,
        &expires_at_be,
        &revocation_seq_be,
        &mldsa_pk,
        &slh_pk,
    ]))
}

/// Signed offline cold-root delegation bundle (`#1101` §2).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SignedColdRootDelegationV4 {
    pub delegation: ColdRootDelegationV4,
    pub signature: DualSignatureV4,
}

impl SignedColdRootDelegationV4 {
    /// Strictly parse a JSON [`SignedColdRootDelegationV4`] (rejecting duplicate keys and unknown fields).
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        parse(bytes)
    }

    /// Verify this cold-root delegation against pinned `trust` at Unix timestamp `now` (seconds).
    ///
    /// Enforces:
    /// - `version == 4`, `scope == "official_public"`, `publisher == "root"`, `key_epoch >= 1`
    /// - `not_before < expires_at`, `now >= not_before`, `now < expires_at`
    /// - `revocation_seq >= trust.min_delegation_revocation_seq`
    /// - `delegation_id` not in `trust.revoked_delegations`
    /// - neither `dsa_kid_hex` nor `slh_kid_hex` in `trust.revoked`
    /// - canonical base64url decoded key lengths and derived SHA-384 KID parity
    /// - valid dual cold-root signatures (`trust.root_mldsa_keys` AND `trust.root_slh_keys`,
    ///   neither revoked) over [`delegation_v4_transcript`] with `ctx = b"os.delegation.v4"`.
    ///
    /// Returns the verified delegate raw public keys `(ml_dsa_87_pk, slh_dsa_sha2_256s_pk)`.
    pub fn verify_cold_root_delegation_v4(
        &self,
        trust: &Trust,
        now: u64,
    ) -> Result<(Vec<u8>, Vec<u8>)> {
        trust.validate()?;
        let (mldsa_pk, slh_pk) = self.delegation.validate_and_decode_keys()?;
        require(
            now >= self.delegation.not_before,
            "delegation is not yet valid",
        )?;
        require(now < self.delegation.expires_at, "delegation has expired")?;
        require(
            self.delegation.revocation_seq >= trust.min_delegation_revocation_seq,
            "delegation revocation_seq is below trust min_delegation_revocation_seq floor",
        )?;
        require(
            !trust
                .revoked_delegations
                .contains(&self.delegation.delegation_id),
            "delegation has been revoked",
        )?;
        require(
            !trust.revoked.contains(&self.delegation.dsa_kid_hex),
            "delegation ML-DSA-87 key is revoked",
        )?;
        require(
            !trust.revoked.contains(&self.delegation.slh_kid_hex),
            "delegation SLH-DSA-SHA2-256s key is revoked",
        )?;
        self.signature
            .validate_structure(SIGNING_DOMAIN_DELEGATION_V4)?;
        let transcript = delegation_v4_transcript(&self.delegation)?;
        verify_detached_against_map(
            SIGNING_DOMAIN_DELEGATION_V4,
            &transcript,
            &self.signature.mldsa,
            &trust.root_mldsa_keys,
            &trust.revoked,
            ALG_ML_DSA_87,
        )?;
        verify_detached_against_map(
            SIGNING_DOMAIN_DELEGATION_V4,
            &transcript,
            &self.signature.slh,
            &trust.root_slh_keys,
            &trust.revoked,
            ALG_SLH_DSA_SHA2_256S,
        )?;
        Ok((mldsa_pk, slh_pk))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TrustKeyEntry {
    pub alg: String,
    pub public_key: String,
}

impl TrustKeyEntry {
    pub fn new(alg: &str, public_key_bytes: &[u8]) -> Result<(String, Self)> {
        let expected_len = match alg {
            ALG_ML_DSA_87 => ML_DSA_87_PUBLIC_KEY_LEN,
            ALG_SLH_DSA_SHA2_256S => SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN,
            _ => return Err(Error("unsupported key algorithm".into())),
        };
        require(
            public_key_bytes.len() == expected_len,
            "invalid public key byte length",
        )?;
        let id = key_id_hex(alg, public_key_bytes);
        Ok((
            id,
            Self {
                alg: alg.into(),
                public_key: b64url_encode(public_key_bytes),
            },
        ))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Trust {
    pub format: String,
    pub version: u32,
    pub epoch: u64,
    pub min_release_seq: u64,
    pub root_mldsa_keys: BTreeMap<String, TrustKeyEntry>,
    pub root_slh_keys: BTreeMap<String, TrustKeyEntry>,
    pub release_keys: BTreeMap<String, TrustKeyEntry>,
    #[serde(default)]
    pub release_slh_keys: BTreeMap<String, TrustKeyEntry>,
    pub revoked: BTreeSet<String>,
    #[serde(default)]
    pub min_delegation_revocation_seq: u64,
    #[serde(default)]
    pub revoked_delegations: BTreeSet<String>,
    #[serde(default)]
    pub delegations: Vec<SignedColdRootDelegationV4>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub homed_keys: BTreeMap<String, TrustKeyEntry>,
}

impl Default for Trust {
    fn default() -> Self {
        Self {
            format: "os.trust".into(),
            version: TRUST_VERSION,
            epoch: 1,
            min_release_seq: 0,
            root_mldsa_keys: BTreeMap::new(),
            root_slh_keys: BTreeMap::new(),
            release_keys: BTreeMap::new(),
            release_slh_keys: BTreeMap::new(),
            revoked: BTreeSet::new(),
            min_delegation_revocation_seq: 0,
            revoked_delegations: BTreeSet::new(),
            delegations: Vec::new(),
            homed_keys: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TrustRotation {
    pub format: String,
    pub version: u32,
    pub epoch: u64,
    pub previous_trust_sha384: String,
    pub trust_b64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_delegation_revocation_seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub revoked_delegations: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RotationSignatures {
    pub format: String,
    pub version: u32,
    pub mldsa: Detached,
    pub slh: Detached,
}

/// Wire entry stored in `/boot/trust-rotations.json` and emitted in `/boot/entries`
/// under `trust_rotations`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TrustRotationRecord {
    pub payload_b64: String,
    pub signature: RotationSignatures,
}

fn validate_rotation_delegation_fields(rotation: &TrustRotation, next_trust: &Trust) -> Result<()> {
    require(
        rotation.revoked_delegations.len() <= MAX_REVOKED_DELEGATIONS,
        "too many revoked delegations in rotation payload",
    )?;
    let mut seen = BTreeSet::new();
    for id in &rotation.revoked_delegations {
        require(
            valid_delegation_id(id),
            "invalid revoked delegation_id in rotation payload",
        )?;
        require(
            seen.insert(id.as_str()),
            "duplicate revoked delegation_id in rotation payload",
        )?;
        require(
            next_trust.revoked_delegations.contains(id),
            "rotation revoked_delegations entry missing from next trust bundle",
        )?;
    }
    if let Some(rot_min) = rotation.min_delegation_revocation_seq {
        require(
            rot_min == next_trust.min_delegation_revocation_seq,
            "rotation min_delegation_revocation_seq mismatch with next trust bundle",
        )?;
    }
    Ok(())
}

impl TrustRotationRecord {
    /// Validate structural integrity of a rotation record and return `(raw_payload_bytes, parsed_rotation, next_raw_trust_bytes)`.
    pub fn validate_and_decode(&self) -> Result<(Vec<u8>, TrustRotation, Vec<u8>)> {
        let raw_payload = b64url_decode_strict(&self.payload_b64)?;
        require(
            raw_payload.len() <= MANIFEST_MAX,
            "rotation payload too large",
        )?;
        let rotation: TrustRotation = parse(&raw_payload)?;
        require(
            rotation.format == "os.trust.rotation" && rotation.version == ROTATION_VERSION,
            "unsupported trust rotation format/version",
        )?;
        unhex::<48>(&rotation.previous_trust_sha384)?;
        require(rotation.epoch >= 2, "rotation epoch must be >= 2")?;
        require(
            self.signature.format == "os.rotation-signatures"
                && self.signature.version == ROTATION_VERSION,
            "unsupported rotation signatures format/version",
        )?;
        require(
            self.signature.mldsa.format == "os.signature"
                && self.signature.mldsa.version == SIGNATURE_VERSION
                && self.signature.mldsa.alg == ALG_ML_DSA_87,
            "invalid rotation mldsa signature header",
        )?;
        unhex::<48>(&self.signature.mldsa.key)?;
        b64url_decode_exact(&self.signature.mldsa.signature, ML_DSA_87_SIGNATURE_LEN)?;
        require(
            self.signature.slh.format == "os.signature"
                && self.signature.slh.version == SIGNATURE_VERSION
                && self.signature.slh.alg == ALG_SLH_DSA_SHA2_256S,
            "invalid rotation slh signature header",
        )?;
        unhex::<48>(&self.signature.slh.key)?;
        b64url_decode_exact(&self.signature.slh.signature, SLH_DSA_SHA2_256S_SIGNATURE_LEN)?;

        let next_raw = b64url_decode_strict(&rotation.trust_b64)?;
        require(next_raw.len() <= MANIFEST_MAX, "next trust bundle too large")?;
        let next_trust = Trust::parse(&next_raw)?;
        require(
            next_trust.epoch == rotation.epoch,
            "next trust epoch mismatch",
        )?;
        validate_rotation_delegation_fields(&rotation, &next_trust)?;
        Ok((raw_payload, rotation, next_raw))
    }
}

/// Strictly parse and structurally validate a `/boot/trust-rotations.json` array.
pub fn parse_trust_rotations(bytes: &[u8]) -> Result<Vec<TrustRotationRecord>> {
    let records: Vec<TrustRotationRecord> = parse(bytes)?;
    for record in &records {
        record.validate_and_decode()?;
    }
    Ok(records)
}

fn validate_key_map(
    map: &BTreeMap<String, TrustKeyEntry>,
    required_alg: &str,
    expected_pk_len: usize,
) -> Result<()> {
    for (key_id, entry) in map {
        unhex::<48>(key_id)?;
        require(entry.alg == required_alg, "trust key algorithm mismatch")?;
        let pk = b64url_decode_exact(&entry.public_key, expected_pk_len)?;
        require(
            key_id_hex(&entry.alg, &pk) == *key_id,
            "trust key identifier mismatch",
        )?;
    }
    Ok(())
}

fn verify_detached_against_map(
    domain: &str,
    bytes: &[u8],
    sig: &Detached,
    keys: &BTreeMap<String, TrustKeyEntry>,
    revoked: &BTreeSet<String>,
    required_alg: &str,
) -> Result<String> {
    if sig.format == "os.signature" && sig.version == SIGNATURE_VERSION_V3 {
        return Err(Error(
            "legacy v3 signature rejected; v4 dual signature required".into(),
        ));
    }
    require(
        sig.format == "os.signature" && sig.version == SIGNATURE_VERSION,
        "unsupported signature format/version",
    )?;
    require(sig.alg == required_alg, "signature algorithm mismatch")?;
    unhex::<48>(&sig.key)?;
    require(!revoked.contains(&sig.key), "publisher key revoked")?;
    let entry = keys
        .get(&sig.key)
        .ok_or_else(|| Error("untrusted publisher".into()))?;
    require(
        entry.alg == sig.alg && entry.alg == required_alg,
        "key entry algorithm mismatch",
    )?;
    let (expected_pk_len, expected_sig_len) = match required_alg {
        ALG_ML_DSA_87 => (ML_DSA_87_PUBLIC_KEY_LEN, ML_DSA_87_SIGNATURE_LEN),
        ALG_SLH_DSA_SHA2_256S => (
            SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN,
            SLH_DSA_SHA2_256S_SIGNATURE_LEN,
        ),
        _ => return Err(Error("unsupported signature algorithm".into())),
    };
    let pk = b64url_decode_exact(&entry.public_key, expected_pk_len)?;
    require(
        key_id_hex(&entry.alg, &pk) == sig.key,
        "key identifier mismatch",
    )?;
    let sig_bytes = b64url_decode_exact(&sig.signature, expected_sig_len)?;
    let ok = match required_alg {
        ALG_ML_DSA_87 => verify_mldsa87_raw(domain, bytes, &pk, &sig_bytes),
        ALG_SLH_DSA_SHA2_256S => verify_slh_dsa_raw(domain, bytes, &pk, &sig_bytes),
        _ => false,
    };
    require(ok, "invalid signature")?;
    Ok(sig.key.clone())
}

impl Trust {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let trust: Self = parse(bytes)?;
        trust.validate()?;
        Ok(trust)
    }

    pub fn validate(&self) -> Result<()> {
        if self.format == "os.trust" && self.version == TRUST_VERSION_V3 {
            return Err(Error(
                "legacy v3 trust bundle rejected; v4 trust bundle required".into(),
            ));
        }
        require(
            self.format == "os.trust" && self.version == TRUST_VERSION,
            "unsupported trust format/version",
        )?;
        require(self.epoch >= 1, "trust epoch must be >= 1")?;
        validate_key_map(
            &self.root_mldsa_keys,
            ALG_ML_DSA_87,
            ML_DSA_87_PUBLIC_KEY_LEN,
        )?;
        validate_key_map(
            &self.root_slh_keys,
            ALG_SLH_DSA_SHA2_256S,
            SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN,
        )?;
        validate_key_map(&self.release_keys, ALG_ML_DSA_87, ML_DSA_87_PUBLIC_KEY_LEN)?;
        validate_key_map(
            &self.release_slh_keys,
            ALG_SLH_DSA_SHA2_256S,
            SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN,
        )?;
        validate_key_map(&self.homed_keys, ALG_ML_DSA_87, ML_DSA_87_PUBLIC_KEY_LEN)?;
        for revoked_id in &self.revoked {
            unhex::<48>(revoked_id)?;
        }
        require(
            self.revoked_delegations.len() <= MAX_REVOKED_DELEGATIONS,
            "too many revoked delegations",
        )?;
        for revoked_del in &self.revoked_delegations {
            require(
                valid_delegation_id(revoked_del),
                "invalid revoked delegation_id",
            )?;
        }
        require(
            self.delegations.len() <= MAX_TRUST_DELEGATIONS,
            "too many embedded trust delegations",
        )?;
        let mut seen_delegations = BTreeSet::new();
        for del in &self.delegations {
            del.delegation.validate()?;
            del.signature
                .validate_structure(SIGNING_DOMAIN_DELEGATION_V4)?;
            require(
                seen_delegations.insert(del.delegation.delegation_id.as_str()),
                "duplicate delegation_id in trust bundle",
            )?;
        }
        Ok(())
    }

    /// Insert a release ML-DSA-87 public key into `release_keys` and return its 96-hex key ID.
    pub fn add_release_key(&mut self, pk: &[u8]) -> Result<String> {
        let (id, entry) = TrustKeyEntry::new(ALG_ML_DSA_87, pk)?;
        self.release_keys.insert(id.clone(), entry);
        Ok(id)
    }

    /// Insert a release SLH-DSA-SHA2-256s public key into `release_slh_keys` and return its 96-hex key ID.
    pub fn add_release_slh_key(&mut self, pk: &[u8]) -> Result<String> {
        let (id, entry) = TrustKeyEntry::new(ALG_SLH_DSA_SHA2_256S, pk)?;
        self.release_slh_keys.insert(id.clone(), entry);
        Ok(id)
    }

    /// Insert a root ML-DSA-87 public key into `root_mldsa_keys` and return its 96-hex key ID.
    pub fn add_root_mldsa_key(&mut self, pk: &[u8]) -> Result<String> {
        let (id, entry) = TrustKeyEntry::new(ALG_ML_DSA_87, pk)?;
        self.root_mldsa_keys.insert(id.clone(), entry);
        Ok(id)
    }

    /// Insert a root SLH-DSA-SHA2-256s public key into `root_slh_keys` and return its 96-hex key ID.
    pub fn add_root_slh_key(&mut self, pk: &[u8]) -> Result<String> {
        let (id, entry) = TrustKeyEntry::new(ALG_SLH_DSA_SHA2_256S, pk)?;
        self.root_slh_keys.insert(id.clone(), entry);
        Ok(id)
    }

    /// Insert a trusted `systemd-homed` `ML-DSA-87` user-record signer public key into
    /// `homed_keys` and return its 96-hex key ID.
    pub fn add_homed_key(&mut self, pk: &[u8]) -> Result<String> {
        let (id, entry) = TrustKeyEntry::new(ALG_ML_DSA_87, pk)?;
        self.homed_keys.insert(id.clone(), entry);
        Ok(id)
    }

    /// Verify a [`SignedColdRootDelegationV4`] against this pinned trust anchor at Unix time `now`.
    pub fn verify_delegation(
        &self,
        delegation: &SignedColdRootDelegationV4,
        now: u64,
    ) -> Result<(Vec<u8>, Vec<u8>)> {
        delegation.verify_cold_root_delegation_v4(self, now)
    }

    /// Enforce the signed `min_release_seq` floor against `release`.
    ///
    /// Computes the effective sequence from `release.release_seq` and/or
    /// `release.provenance["release_seq"]` (rejecting malformed or conflicting values).
    /// When `self.min_release_seq > 0`, the release MUST carry an effective sequence
    /// `>= self.min_release_seq`.
    pub fn check_release_seq(&self, release: &Release) -> Result<()> {
        let seq = release.effective_release_seq()?;
        if self.min_release_seq > 0 {
            let seq = seq.ok_or_else(|| {
                Error(format!(
                    "release missing release_seq (min_release_seq floor is {})",
                    self.min_release_seq
                ))
            })?;
            require(
                seq >= self.min_release_seq,
                &format!(
                    "release_seq {seq} is below signed min_release_seq floor {}",
                    self.min_release_seq
                ),
            )?;
        }
        Ok(())
    }

    /// Enforce the monotonic `min_release_seq` anti-rollback floor against a signed
    /// [`CatalogDdiManifestV4`], combining both this trust bundle's `self.min_release_seq` and
    /// an out-of-`/var` persisted `host_min_seq`.
    ///
    /// Computes `effective_min = self.min_release_seq.max(host_min_seq)`. When `effective_min > 0`,
    /// `manifest.release_seq` MUST be `Some(seq)` with `seq >= effective_min`; missing or lower
    /// values fail closed.
    pub fn check_catalog_release_seq(
        &self,
        manifest: &CatalogDdiManifestV4,
        host_min_seq: u64,
    ) -> Result<()> {
        manifest.validate()?;
        let effective_min = self.min_release_seq.max(host_min_seq);
        if effective_min > 0 {
            let seq = manifest.release_seq.ok_or_else(|| {
                Error(format!(
                    "catalog manifest missing release_seq (effective min_release_seq floor is {effective_min})"
                ))
            })?;
            require(
                seq >= effective_min,
                &format!(
                    "catalog manifest release_seq {seq} is below effective min_release_seq floor {effective_min}"
                ),
            )?;
        }
        Ok(())
    }

    /// Verify a mandatory dual [`DualSignatureV4`] (`ML-DSA-87` + `SLH-DSA-SHA2-256s`) under a v4
    /// artifact domain (`os.release.v4`, `os.image.v4`, `os.oci.artifact.v4`, or `os.kernel.v4`)
    /// against active non-revoked `(release_keys, release_slh_keys)`.
    ///
    /// Legacy single-signature v3 payloads and v3 domains are strictly rejected.
    /// To also allow verification against embedded time-bounded [`ColdRootDelegationV4`] entries,
    /// call [`Self::verify_dual_at`] with the current Unix timestamp `now`.
    pub fn verify_dual(
        &self,
        domain: &str,
        bytes: &[u8],
        signature_bytes: &[u8],
    ) -> Result<(String, String)> {
        self.verify_dual_inner(domain, bytes, signature_bytes, None)
    }

    /// Verify a mandatory dual [`DualSignatureV4`] under a v4 signing domain:
    /// 1. For the 4 v4 release/artifact domains (`os.release.v4`, `os.image.v4`,
    ///    `os.oci.artifact.v4`, `os.kernel.v4`), accepts **ONLY** active non-revoked
    ///    `(release_keys, release_slh_keys)`. Embedded `official_public`
    ///    [`ColdRootDelegationV4`] entries are **never** accepted for unscoped release, image,
    ///    kernel, or OCI bytes (Phase 3 R2 H1).
    /// 2. For [`SIGNING_DOMAIN_CATALOG_DDI_V4`] (`os.catalog.ddi.v4`), accepts **ONLY** a single
    ///    embedded [`SignedColdRootDelegationV4`] in `self.delegations` that verifies at Unix
    ///    timestamp `now` (`official_public`, `root`, non-expired, non-revoked, above
    ///    `min_delegation_revocation_seq`, valid dual cold-root signatures) over `bytes` parsed as
    ///    a scope-bearing [`CatalogDdiManifestV4`] whose `scope`, `publisher`,
    ///    `publisher_key_id`, and `key_epoch` match the delegation (via
    ///    [`verify_official_catalog_ddi_v4`]).
    ///
    /// Never mixes an ML-DSA-87 key from one source with an SLH-DSA-SHA2-256s key from another.
    pub fn verify_dual_at(
        &self,
        domain: &str,
        bytes: &[u8],
        signature_bytes: &[u8],
        now: u64,
    ) -> Result<(String, String)> {
        self.verify_dual_inner(domain, bytes, signature_bytes, Some(now))
    }

    fn verify_dual_inner(
        &self,
        domain: &str,
        bytes: &[u8],
        signature_bytes: &[u8],
        now: Option<u64>,
    ) -> Result<(String, String)> {
        self.validate()?;
        if is_legacy_v3_artifact_domain(domain) {
            return Err(Error(
                "legacy v3 single-signature domain rejected; dual-signed v4 domain required".into(),
            ));
        }
        let is_catalog_ddi = domain == SIGNING_DOMAIN_CATALOG_DDI_V4;
        require(
            is_v4_artifact_domain(domain) || is_catalog_ddi,
            "unknown or disallowed v4 artifact signing domain",
        )?;
        require(bytes.len() <= MANIFEST_MAX, "manifest too large")?;
        let signature = DualSignatureV4::parse(signature_bytes)?;
        signature.validate_structure(domain)?;
        require(
            !self.revoked.contains(&signature.mldsa.key),
            "publisher ML-DSA-87 key revoked",
        )?;
        require(
            !self.revoked.contains(&signature.slh.key),
            "publisher SLH-DSA-SHA2-256s key revoked",
        )?;

        if is_catalog_ddi {
            let Some(ts) = now else {
                return Err(Error(
                    "os.catalog.ddi.v4 delegation verification requires explicit timestamp (use verify_dual_at)"
                        .into(),
                ));
            };
            // Parse and validate the scope-bearing `CatalogDdiManifestV4` before checking
            // delegations so arbitrary unscoped bytes can never verify under `os.catalog.ddi.v4`.
            let _ = CatalogDdiManifestV4::parse(bytes)?;
            let mut last_err: Option<Error> = None;
            for del in &self.delegations {
                if del.delegation.dsa_kid_hex == signature.mldsa.key
                    && del.delegation.slh_kid_hex == signature.slh.key
                {
                    match verify_official_catalog_ddi_v4(bytes, &signature, del, self, ts) {
                        Ok((_manifest, dsa_kid, slh_kid)) => return Ok((dsa_kid, slh_kid)),
                        Err(e) => last_err = Some(e),
                    }
                }
            }
            if let Some(err) = last_err {
                return Err(err);
            }
            return Err(Error(
                "untrusted official_public catalog delegation key pair".into(),
            ));
        }

        if self.release_keys.contains_key(&signature.mldsa.key)
            && self.release_slh_keys.contains_key(&signature.slh.key)
        {
            let mldsa_kid = verify_detached_against_map(
                domain,
                bytes,
                &signature.mldsa,
                &self.release_keys,
                &self.revoked,
                ALG_ML_DSA_87,
            )?;
            let slh_kid = verify_detached_against_map(
                domain,
                bytes,
                &signature.slh,
                &self.release_slh_keys,
                &self.revoked,
                ALG_SLH_DSA_SHA2_256S,
            )?;
            return Ok((mldsa_kid, slh_kid));
        }

        if self.delegations.iter().any(|del| {
            del.delegation.dsa_kid_hex == signature.mldsa.key
                || del.delegation.slh_kid_hex == signature.slh.key
        }) {
            return Err(Error(
                "official_public cold-root delegations are strictly restricted to os.catalog.ddi.v4 manifests"
                    .into(),
            ));
        }

        Err(Error("untrusted publisher key pair".into()))
    }

    /// Verify a mandatory dual [`DualSignatureV4`] under a v4 artifact domain against active
    /// non-revoked `(release_keys, release_slh_keys)`, returning the verified `ML-DSA-87` key ID.
    ///
    /// Legacy single-signature v3 payloads and v3 domains are strictly rejected.
    pub fn verify(&self, domain: &str, bytes: &[u8], detached: &[u8]) -> Result<String> {
        let (mldsa_kid, _slh_kid) = self.verify_dual(domain, bytes, detached)?;
        Ok(mldsa_kid)
    }

    /// Verify a dual-signed `os.trust.rotation` v3 + `os.rotation-signatures` v3 transition
    /// over exact raw bytes `raw_current_trust_bytes` -> `(next_raw_trust_bytes, next_trust)`.
    ///
    /// Requires BOTH a valid non-revoked `root_mldsa_keys` ML-DSA-87 signature AND a valid
    /// non-revoked `root_slh_keys` SLH-DSA-SHA2-256s signature over `raw_rotation_bytes` under
    /// `SIGNING_DOMAIN_TRUST_ROTATION_V3`, and enforces monotonic non-decreasing `min_release_seq`,
    /// monotonic non-decreasing `min_delegation_revocation_seq`, superset `revoked`, and superset
    /// `revoked_delegations`.
    pub fn verify_rotation(
        raw_current_trust_bytes: &[u8],
        raw_rotation_bytes: &[u8],
        raw_sig_bytes: &[u8],
    ) -> Result<(Vec<u8>, Trust)> {
        let current = Trust::parse(raw_current_trust_bytes)?;
        require(
            raw_rotation_bytes.len() <= MANIFEST_MAX,
            "rotation payload too large",
        )?;
        let rotation: TrustRotation = parse(raw_rotation_bytes)?;
        require(
            rotation.format == "os.trust.rotation" && rotation.version == ROTATION_VERSION,
            "unsupported trust rotation format/version",
        )?;
        unhex::<48>(&rotation.previous_trust_sha384)?;
        require(
            rotation.previous_trust_sha384 == sha384_hex(raw_current_trust_bytes),
            "previous_trust_sha384 mismatch",
        )?;
        require(
            current.epoch.checked_add(1) == Some(rotation.epoch),
            "rotation epoch must equal current.epoch + 1",
        )?;

        let sigs: RotationSignatures = parse(raw_sig_bytes)?;
        require(
            sigs.format == "os.rotation-signatures" && sigs.version == ROTATION_VERSION,
            "unsupported rotation signatures format/version",
        )?;
        verify_detached_against_map(
            SIGNING_DOMAIN_TRUST_ROTATION_V3,
            raw_rotation_bytes,
            &sigs.mldsa,
            &current.root_mldsa_keys,
            &current.revoked,
            ALG_ML_DSA_87,
        )?;
        verify_detached_against_map(
            SIGNING_DOMAIN_TRUST_ROTATION_V3,
            raw_rotation_bytes,
            &sigs.slh,
            &current.root_slh_keys,
            &current.revoked,
            ALG_SLH_DSA_SHA2_256S,
        )?;

        let next_raw_bytes = b64url_decode_strict(&rotation.trust_b64)?;
        require(
            next_raw_bytes.len() <= MANIFEST_MAX,
            "next trust bundle too large",
        )?;
        let next_trust = Trust::parse(&next_raw_bytes)?;
        require(
            next_trust.epoch == rotation.epoch,
            "next trust epoch mismatch",
        )?;
        require(
            next_trust.min_release_seq >= current.min_release_seq,
            "next trust min_release_seq rollback rejected",
        )?;
        require(
            current.revoked.is_subset(&next_trust.revoked),
            "next trust dropped revoked keys",
        )?;
        require(
            next_trust.min_delegation_revocation_seq >= current.min_delegation_revocation_seq,
            "next trust min_delegation_revocation_seq rollback rejected",
        )?;
        require(
            current
                .revoked_delegations
                .is_subset(&next_trust.revoked_delegations),
            "next trust dropped revoked delegations",
        )?;
        validate_rotation_delegation_fields(&rotation, &next_trust)?;
        Ok((next_raw_bytes, next_trust))
    }
}

#[cfg(test)]
mod root_template_allowlist_tests {
    use super::*;

    fn empty_image(kind: Kind) -> Image {
        Image {
            format: "os.image".into(),
            version: IMAGE_VERSION,
            kind,
            name: "allowlist-test".into(),
            revision: "1".into(),
            abi: ABI,
            level: LEVEL,
            features: Vec::new(),
            provenance: BTreeMap::new(),
            entries: Vec::new(),
        }
    }

    #[test]
    fn root_template_allows_amutable_stage1_dirs_and_baked_os_release_only() {
        let rt = empty_image(Kind::RootTemplate);
        for dir in [
            "/.extra",
            "/.extra/sysext",
            "/.extra/confext",
            "/.extra/credentials",
            "/etc/os",
            "/etc/os/homed-keys",
            "/usr/lib",
            "/usr/lib/repart.d",
            "/usr/lib/sysupdate.d",
        ] {
            assert!(rt.allows(dir, true), "RootTemplate must allow dir {dir}");
        }
        assert!(rt.allows("/etc/os-release", false));
        assert!(rt.allows("/usr/lib/os-release", false));
        // Files under /.extra or arbitrary /usr/lib/* stay rejected in RootTemplate.
        assert!(!rt.allows("/.extra/evil.raw", false));
        assert!(!rt.allows("/.extra/sysext/evil.raw", false));
        assert!(!rt.allows("/.extra/confext/evil.raw", false));
        assert!(!rt.allows("/.extra/credentials/evil.cred", false));
        assert!(!rt.allows("/usr/lib/repart.d/10-var.conf", false));
        assert!(!rt.allows("/usr/lib/sysupdate.d/10-os.conf", false));
        assert!(!rt.allows("/usr/lib/other", false));
        assert!(!rt.allows("/usr/lib/os-release", true));
        assert!(!rt.allows("/etc/os-trust", false));

        // Kind::Base is the signed immutable OS `/usr` image: baked file `/usr/lib/os-release`
        // is allowed (never as dir or symlink), while `/etc/*`, `/usr/lib/initrd-release`,
        // `/.extra`, whiteouts, opaque markers, and non-dir protected ancestors stay rejected.
        let base_img = empty_image(Kind::Base);
        assert!(base_img.allows("/usr/lib/os-release", false));
        assert!(!base_img.allows("/usr/lib/os-release", true));
        assert!(!base_img.allows("/usr/lib/initrd-release", false));
        assert!(!base_img.allows("/etc/os-release", false));
        assert!(!base_img.allows("/etc/os/homed-keys", true));
        assert!(!base_img.allows("/etc/os/homed-keys/k.json", false));
        assert!(!base_img.allows("/.extra", true));
        assert!(!base_img.allows("/usr/lib/.wh.os-release", false));
        assert!(!base_img.allows("/usr/lib/.wh..wh..opq", false));
        assert!(!base_img.allows("/usr/.wh.lib", false));
        assert!(!base_img.allows("/usr/lib", false));
        assert!(base_img.allows("/usr/lib", true));

        // Sysext and Confext strictly reject ALL protected os-release, initrd-release,
        // trust-store, homed-keys, and identity paths.
        for kind in [Kind::Sysext, Kind::Confext] {
            let img = empty_image(kind);
            assert!(!img.allows("/etc/os-release", false), "{kind:?} must block /etc/os-release");
            assert!(!img.allows("/usr/lib/os-release", false), "{kind:?} must block /usr/lib/os-release");
            assert!(!img.allows("/etc/initrd-release", false), "{kind:?} must block /etc/initrd-release");
            assert!(!img.allows("/usr/lib/initrd-release", false), "{kind:?} must block /usr/lib/initrd-release");
            assert!(!img.allows("/etc/os-trust", false), "{kind:?} must block /etc/os-trust");
            assert!(!img.allows("/etc/os/homed-keys", true), "{kind:?} must block /etc/os/homed-keys");
            assert!(!img.allows("/etc/os/homed-keys/k.json", false), "{kind:?} must block /etc/os/homed-keys/*");
            assert!(!img.allows("/.extra", true), "{kind:?} must block /.extra");
        }
    }

    #[test]
    fn catalog_ddi_release_seq_backwards_compat_and_anti_rollback_floor() {
        let legacy_json = serde_json::json!({
            "schema_version": CATALOG_DDI_VERSION,
            "publisher": "root",
            "scope": "official_public",
            "kind": "sysext",
            "slug": "devtools",
            "version": "1.0.0",
            "publisher_key_id": "pubk:root-main",
            "key_epoch": 1,
            "root_digest_sha384": "a".repeat(96),
            "encryption_mode": ENCRYPTION_MODE_PUBLIC_UNENCRYPTED
        });
        let raw_legacy = serde_json::to_vec(&legacy_json).unwrap();
        let parsed = CatalogDdiManifestV4::parse(&raw_legacy).unwrap();
        assert_eq!(parsed.release_seq, None);
        // Omitting `None` keeps serialized wire bytes backwards-compatible.
        let reencoded = serde_json::to_value(&parsed).unwrap();
        assert!(reencoded.get("release_seq").is_none());

        // Floor 0 allows legacy manifests with release_seq: None.
        let mut trust = Trust::default();
        assert_eq!(trust.min_release_seq, 0);
        trust.check_catalog_release_seq(&parsed, 0).unwrap();

        // Any non-zero floor (from either trust or out-of-/var host_min_seq) fails closed on None.
        assert!(trust.check_catalog_release_seq(&parsed, 1).is_err());
        trust.min_release_seq = 5;
        assert!(trust.check_catalog_release_seq(&parsed, 0).is_err());

        // Enforce effective_min = max(trust.min_release_seq, host_min_seq).
        let mut with_seq = parsed.clone();
        with_seq.release_seq = Some(4);
        assert!(trust.check_catalog_release_seq(&with_seq, 0).is_err());

        with_seq.release_seq = Some(5);
        trust.check_catalog_release_seq(&with_seq, 0).unwrap();
        trust.check_catalog_release_seq(&with_seq, 5).unwrap();
        // Higher host_min_seq overrides lower trust.min_release_seq.
        assert!(trust.check_catalog_release_seq(&with_seq, 6).is_err());

        with_seq.release_seq = Some(7);
        trust.check_catalog_release_seq(&with_seq, 6).unwrap();
        let seq_val = serde_json::to_value(&with_seq).unwrap();
        assert_eq!(seq_val["release_seq"], 7);
        let rt = CatalogDdiManifestV4::parse(&serde_json::to_vec(&with_seq).unwrap()).unwrap();
        assert_eq!(rt.release_seq, Some(7));

        // Invalid manifest fails closed even when both floors are 0.
        let mut bad = parsed;
        bad.key_epoch = 0;
        let zero_trust = Trust::default();
        assert!(zero_trust.check_catalog_release_seq(&bad, 0).is_err());
    }
}
