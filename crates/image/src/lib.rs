#![forbid(unsafe_code)]

//! Exact-byte pure-PQC (CNSA 2.0) image verification shared by build tools and the runtime.
//!
//! Uses FIPS 204 ML-DSA-87 (`ml-dsa-87`), FIPS 205 SLH-DSA-SHA2-256s (`slh-dsa-sha2-256s`) for
//! dual-signed root trust rotations, and FIPS 180-4 SHA-384 for all content & manifest digests.
//! A verified publisher is not an authorization to mount or execute anything.

mod composition;
mod strict;
pub use composition::Composition;
pub use strict::parse;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ml_dsa::Keypair as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha384};
use std::collections::{BTreeMap, BTreeSet};

pub const MANIFEST_MAX: usize = 4 * 1024 * 1024;
pub const ENTRIES_MAX: usize = 16_384;
pub const ABI: u32 = 1;
/// Matches `abi::contract::RELEASE_VERSION` (Contract v2 #76/#78).
pub const PROTOCOL: u32 = 2;
/// Pure-PQC v3 image manifest schema version.
pub const IMAGE_VERSION: u32 = 3;
/// Pure-PQC v3 release manifest schema version.
pub const RELEASE_VERSION: u32 = 3;
/// Pure-PQC v3 trust bundle schema version.
pub const TRUST_VERSION: u32 = 3;
/// Pure-PQC v3 detached signature schema version.
pub const SIGNATURE_VERSION: u32 = 3;
/// Pure-PQC v3 trust rotation payload & signature bundle schema version.
pub const ROTATION_VERSION: u32 = 3;
/// Matches `abi::contract::HOST_ADAPTER_VERSION` (HostAdapter v2, Contract v2).
pub const HOST_ADAPTER: u32 = 2;
/// `OsAuthority` schema version.
pub const SCHEMA: u32 = 10;
pub const LEVEL: u32 = 1;
pub const CHUNK_SIZE_MIN: u32 = 64 * 1024;
pub const CHUNK_SIZE_DEFAULT: u32 = 256 * 1024;
pub const CHUNK_SIZE_MAX: u32 = 1024 * 1024;
pub const MAX_CONCURRENT_CHUNK_FETCHES: usize = 4;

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

/// Signing context (`ctx = domain.as_bytes()`) for Release v3 manifests (`ml-dsa-87`, `release_keys`).
pub const SIGNING_DOMAIN_RELEASE_V3: &str = "os.release.v3";
/// Signing context (`ctx = domain.as_bytes()`) for Image v3 manifests (`ml-dsa-87`, `release_keys`).
pub const SIGNING_DOMAIN_IMAGE_V3: &str = "os.image.v3";
/// Signing context (`ctx = domain.as_bytes()`) for OCI artifact referrers (`ml-dsa-87`, `release_keys`).
pub const SIGNING_DOMAIN_OCI_ARTIFACT_V3: &str = "os.oci.artifact.v3";
/// Signing context (`ctx = domain.as_bytes()`) for `WasmKernelDescriptor` (`ml-dsa-87`, `release_keys`).
pub const SIGNING_DOMAIN_KERNEL_V3: &str = "os.kernel.v3";
/// Signing context (`ctx = domain.as_bytes()`) for dual-signed root trust rotation (`root_mldsa_keys` AND `root_slh_keys`).
pub const SIGNING_DOMAIN_TRUST_ROTATION_V3: &str = "os.trust.rotation.v3";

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
    let expected_b64_len = (expected_len * 4).div_ceil(3);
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
pub fn mldsa87_public_key_from_seed(seed: &[u8; ML_DSA_87_SEED_LEN]) -> Vec<u8> {
    let sk = ml_dsa::SigningKey::<ml_dsa::MlDsa87>::from_seed(&ml_dsa::Seed::from(*seed));
    sk.verifying_key().encode().to_vec()
}

/// Generate a fresh 128-byte FIPS 205 SLH-DSA-SHA2-256s secret key using a cryptographic RNG.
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
pub fn sign_mldsa87(
    domain: &str,
    msg: &[u8],
    seed: &[u8; ML_DSA_87_SEED_LEN],
) -> Result<Detached> {
    require(
        matches!(
            domain,
            SIGNING_DOMAIN_RELEASE_V3
                | SIGNING_DOMAIN_IMAGE_V3
                | SIGNING_DOMAIN_OCI_ARTIFACT_V3
                | SIGNING_DOMAIN_KERNEL_V3
                | SIGNING_DOMAIN_TRUST_ROTATION_V3
        ),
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
pub fn sign_slh_dsa(
    domain: &str,
    msg: &[u8],
    sk_bytes: &[u8; SLH_DSA_SHA2_256S_SECRET_KEY_LEN],
) -> Result<Detached> {
    require(
        domain == SIGNING_DOMAIN_TRUST_ROTATION_V3,
        "SLH-DSA-SHA2-256s is restricted to os.trust.rotation.v3",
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

/// Produce and self-verify a dual-signed `os.trust.rotation` v3 payload + `os.rotation-signatures`
/// v3 bundle advancing `raw_current_trust_bytes` -> `raw_next_trust_bytes`.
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
    let rotation = TrustRotation {
        format: "os.trust.rotation".into(),
        version: ROTATION_VERSION,
        epoch: next.epoch,
        previous_trust_sha384: sha384_hex(raw_current_trust_bytes),
        trust_b64: b64url_encode(raw_next_trust_bytes),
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
pub fn protected(path: &str) -> bool {
    [
        "/etc/passwd",
        "/etc/group",
        "/etc/shadow",
        "/etc/gshadow",
        "/etc/sudoers",
        "/etc/sudoers.d",
        "/etc/os-trust",
    ]
    .iter()
    .any(|p| below(path, p))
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
                }
            }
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
                        || (directory
                            && matches!(
                                path,
                                "/boot"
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
                            )))
            }
            Kind::Base => {
                below(path, "/usr")
                    || below(path, "/sys")
                    || matches!(path, "/bin" | "/sbin" | "/lib" | "/lib64")
                    || (directory && matches!(path, "/opt" | "/etc"))
            }
            Kind::Sysext => below(path, "/usr") || below(path, "/opt"),
            Kind::Confext => below(path, "/etc") && !protected(path),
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

    /// Verify that exact `releases/<id>/kernel.json` bytes match `self.kernel_descriptor_sha384`
    /// and that its `sha384` / `initramfs_sha384` fields bind to `self.loader.client_kernel_sha384`
    /// and `self.initramfs` (the complete initramfs image manifest digest).
    pub fn verify_kernel_descriptor_binding(
        &self,
        kernel_raw: &[u8],
        kernel_sha384: &str,
        initramfs_sha384: Option<&str>,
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
    pub revoked: BTreeSet<String>,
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
            revoked: BTreeSet::new(),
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
        for revoked_id in &self.revoked {
            unhex::<48>(revoked_id)?;
        }
        Ok(())
    }

    /// Insert a release ML-DSA-87 public key into `release_keys` and return its 96-hex key ID.
    pub fn add_release_key(&mut self, pk: &[u8]) -> Result<String> {
        let (id, entry) = TrustKeyEntry::new(ALG_ML_DSA_87, pk)?;
        self.release_keys.insert(id.clone(), entry);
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

    /// Verify a detached ML-DSA-87 (`os.signature` v3) signature under a single-signature v3 domain
    /// (`os.release.v3`, `os.image.v3`, `os.oci.artifact.v3`, or `os.kernel.v3`) against
    /// non-revoked `release_keys`.
    pub fn verify(&self, domain: &str, bytes: &[u8], detached: &[u8]) -> Result<String> {
        self.validate()?;
        require(
            matches!(
                domain,
                SIGNING_DOMAIN_RELEASE_V3
                    | SIGNING_DOMAIN_IMAGE_V3
                    | SIGNING_DOMAIN_OCI_ARTIFACT_V3
                    | SIGNING_DOMAIN_KERNEL_V3
            ),
            "unknown or disallowed single-signature domain",
        )?;
        require(bytes.len() <= MANIFEST_MAX, "manifest too large")?;
        let signature: Detached = parse(detached)?;
        verify_detached_against_map(
            domain,
            bytes,
            &signature,
            &self.release_keys,
            &self.revoked,
            ALG_ML_DSA_87,
        )
    }

    /// Verify a dual-signed `os.trust.rotation` v3 + `os.rotation-signatures` v3 transition
    /// over exact raw bytes `raw_current_trust_bytes` -> `(next_raw_trust_bytes, next_trust)`.
    ///
    /// Requires BOTH a valid non-revoked `root_mldsa_keys` ML-DSA-87 signature AND a valid
    /// non-revoked `root_slh_keys` SLH-DSA-SHA2-256s signature over `raw_rotation_bytes` under
    /// `SIGNING_DOMAIN_TRUST_ROTATION_V3`.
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
        Ok((next_raw_bytes, next_trust))
    }
}
