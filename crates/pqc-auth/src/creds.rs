//! Post-quantum sealed credentials (`OSCR` v1 binary format for `systemd-creds`) and
//! LUKS2 PQC token helpers (`os-pqc-mlkem1024` for `systemd-repart Encrypt=pqc` and
//! `cryptsetup` unlock).
//!
//! Cryptographic construction (CNSA 2.0 / FIPS 203):
//! - Key encapsulation: FIPS 203 `ML-KEM-1024` (with strict encapsulation-key modulus check).
//! - Key derivation: RFC 5869 `HKDF-SHA-384` with salt `b"os.cred.v1.hkdf"` and canonical
//!   length-prefixed `info = encode_fields(&[version_be, scope, key_id, sha384(ek), sha384(kem_ct)])`.
//! - Authenticated encryption: `AES-256-GCM` with 12-byte CSPRNG nonce and canonical
//!   length-prefixed AAD binding every header field and `nonce`.
//!
//! Security invariants:
//! - `#![forbid(unsafe_code)]` (inherited from crate root).
//! - All secret seeds, ML-KEM shared secrets, derived CEKs, serialized private key JSON,
//!   and decrypted credential plaintexts are wrapped in `Zeroizing` / `ZeroizeOnDrop`.
//! - `unseal_cred_v1` / `unseal_cred_v1_with_policy` fail closed strictly BEFORE expanding
//!   the ML-KEM-1024 seed or running decapsulation on: exact bounds/flags/UTF-8, unit binding,
//!   credential name binding, `not_after_unix_s` expiry, and constant-time `key_id` match.

use crate::{
    AES_GCM_NONCE_LEN, AES_GCM_TAG_LEN, ML_KEM_1024_CIPHERTEXT_LEN, ML_KEM_1024_PUBLIC_KEY_LEN,
    ML_KEM_1024_SEED_LEN, ML_KEM_1024_SHARED_KEY_LEN, SHA384_LEN, decode_b64url_vec,
    encode_b64url, encode_hex_lower, fill_random, ml_kem_1024_public_from_seed, sha384,
};
use aes_gcm::{
    Aes256Gcm, KeyInit as AesKeyInit, Nonce,
    aead::{Aead, Payload},
};
use ml_kem::{Decapsulate, KeyExport};
use serde::{Deserialize, Serialize};
use std::fmt;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

// ---------------------------------------------------------------------------
// Wire Format & Protocol Constants
// ---------------------------------------------------------------------------

/// Magic header prefix for `OSCR` v1 sealed credential blobs.
pub const CRED_MAGIC: &[u8; 4] = b"OSCR";
/// Binary wire format version (`1`).
pub const CRED_FORMAT_VERSION: u16 = 1;

/// Flag bit 0: credential carries a non-zero `not_after_unix_s` expiry timestamp.
pub const CRED_FLAG_HAS_NOT_AFTER: u16 = 1 << 0;
/// Flag bit 1: credential is bound to a non-empty `unit_name`.
pub const CRED_FLAG_HAS_UNIT_BINDING: u16 = 1 << 1;
/// Flag bit 2: credential is bound to a non-empty `cred_name`.
pub const CRED_FLAG_HAS_CRED_NAME: u16 = 1 << 2;
/// Bitmask of all defined v1 flag bits; any unknown bit is rejected fail-closed.
const CRED_KNOWN_FLAGS_MASK: u16 =
    CRED_FLAG_HAS_NOT_AFTER | CRED_FLAG_HAS_UNIT_BINDING | CRED_FLAG_HAS_CRED_NAME;

/// KEM algorithm identifier: `1` = FIPS 203 `ML-KEM-1024`.
pub const CRED_KEM_ALG_ML_KEM_1024: u8 = 1;
/// KDF algorithm identifier: `1` = RFC 5869 `HKDF-SHA-384`.
pub const CRED_KDF_ALG_HKDF_SHA384: u8 = 1;
/// AEAD algorithm identifier: `1` = `AES-256-GCM`.
pub const CRED_AEAD_ALG_AES_256_GCM: u8 = 1;

/// Algorithm label used in length-prefixed `key_id` derivation (`SHA-384(encode_fields(&[b"ML-KEM-1024", ek]))`).
pub const CRED_KEY_ID_ALG: &str = "ML-KEM-1024";
/// JSON file schema version for [`HostCredKeypair`] and [`HostCredPublicKey`].
pub const CRED_KEY_FILE_VERSION: u32 = 1;

/// HKDF-SHA-384 salt for deriving the 32-byte `AES-256-GCM` CEK in `OSCR` v1.
pub const CRED_V1_HKDF_SALT: &[u8] = b"os.cred.v1.hkdf";
/// Canonical AAD domain separator for `OSCR` v1 `AES-256-GCM` encryption.
pub const CRED_V1_AAD_DOMAIN: &[u8] = b"os.cred.v1.aad";

/// Maximum UTF-8 byte length of `unit_name`.
pub const MAX_CRED_UNIT_LEN: usize = 128;
/// Maximum UTF-8 byte length of `cred_name`.
pub const MAX_CRED_NAME_LEN: usize = 64;
/// Maximum credential plaintext size (`1 MiB`).
pub const MAX_CRED_PLAINTEXT_BYTES: usize = 1024 * 1024;

/// Fixed prefix size of an `OSCR` v1 binary header (before variable `unit_name` / `cred_name`).
pub const CRED_FIXED_HEADER_LEN: usize = 80;
/// Minimum possible valid `OSCR` v1 blob length (empty plaintext, no unit/name).
pub const CRED_MIN_BLOB_LEN: usize = CRED_FIXED_HEADER_LEN
    + ML_KEM_1024_CIPHERTEXT_LEN
    + AES_GCM_NONCE_LEN
    + 4
    + AES_GCM_TAG_LEN;
/// Maximum possible valid `OSCR` v1 blob length (`128 B` unit + `64 B` name + `1 MiB` plaintext).
pub const CRED_MAX_BLOB_LEN: usize = CRED_FIXED_HEADER_LEN
    + MAX_CRED_UNIT_LEN
    + MAX_CRED_NAME_LEN
    + ML_KEM_1024_CIPHERTEXT_LEN
    + AES_GCM_NONCE_LEN
    + 4
    + MAX_CRED_PLAINTEXT_BYTES
    + AES_GCM_TAG_LEN;

/// LUKS2 JSON token `"type"` for `ML-KEM-1024` PQC-sealed volume passphrases.
pub const LUKS2_PQC_TOKEN_TYPE: &str = "os-pqc-mlkem1024";
/// Fixed `OSCR` v1 `unit_name` domain binding for LUKS2 PQC tokens.
pub const LUKS2_PQC_UNIT_NAME: &str = "os-luks2-volume";

// ---------------------------------------------------------------------------
// Public Types & Errors
// ---------------------------------------------------------------------------

/// Scope of the credential recipient keypair bound into the `OSCR` v1 header, HKDF, and AAD.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[repr(u8)]
pub enum CredKeyScope {
    /// Per-host credential key (`/var/lib/os/credstore/host.mlkem1024.{key,pub}` or `/boot/os/credstore/`).
    Host = 1,
    /// Organization-scoped credential key.
    Org = 2,
    /// Caller-specified custom credential key.
    Custom = 3,
}

impl CredKeyScope {
    /// Wire byte representation (`1 = Host`, `2 = Org`, `3 = Custom`).
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Decode from wire byte (`1 = Host`, `2 = Org`, `3 = Custom`).
    pub fn from_u8(raw: u8) -> Result<Self, CredError> {
        match raw {
            1 => Ok(Self::Host),
            2 => Ok(Self::Org),
            3 => Ok(Self::Custom),
            other => Err(CredError::InvalidFormat(format!(
                "invalid credential key_scope {other}: expected 1 (host), 2 (org), or 3 (custom)"
            ))),
        }
    }

    /// Lowercase canonical string name (`"host"`, `"org"`, `"custom"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Host => "host",
            Self::Org => "org",
            Self::Custom => "custom",
        }
    }
}

impl fmt::Display for CredKeyScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Explicit error type for `OSCR` v1 credential and LUKS2 PQC token operations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CredError {
    /// Malformed binary header, invalid flags/lengths, trailing bytes, invalid UTF-8,
    /// or malformed JSON key/token schema.
    InvalidFormat(String),
    /// Recognized `OSCR` blob with an unsupported wire format version.
    UnsupportedVersion(u16),
    /// Credential unit binding did not satisfy the expected unit requirement.
    WrongUnit {
        expected: Option<String>,
        actual: Option<String>,
    },
    /// Credential name binding did not satisfy the expected name requirement.
    WrongName {
        expected: Option<String>,
        actual: Option<String>,
    },
    /// Credential `not_after_unix_s` timestamp has elapsed (or `now_unix_s == 0` when bounded).
    Expired {
        not_after_unix_s: u64,
        now_unix_s: u64,
    },
    /// Credential `key_id` does not match the supplied [`HostCredKeypair`].
    KeyMismatch {
        expected_key_id_hex: String,
        actual_key_id_hex: String,
    },
    /// `AES-256-GCM` authentication tag verification failed (tampered header, KEM ciphertext,
    /// nonce, ciphertext, or tag).
    AuthFailed,
    /// Underlying cryptographic primitive or CSPRNG error (e.g., invalid ML-KEM-1024 public key).
    CryptoError(String),
}

impl fmt::Display for CredError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidFormat(msg) => write!(f, "invalid credential format: {msg}"),
            Self::UnsupportedVersion(v) => write!(
                f,
                "unsupported credential format version {v}: expected {CRED_FORMAT_VERSION}"
            ),
            Self::WrongUnit { expected, actual } => write!(
                f,
                "credential unit binding mismatch: expected {}, got {}",
                expected.as_deref().unwrap_or("<none>"),
                actual.as_deref().unwrap_or("<none>")
            ),
            Self::WrongName { expected, actual } => write!(
                f,
                "credential name binding mismatch: expected {}, got {}",
                expected.as_deref().unwrap_or("<none>"),
                actual.as_deref().unwrap_or("<none>")
            ),
            Self::Expired {
                not_after_unix_s,
                now_unix_s,
            } => write!(
                f,
                "credential expired (not_after_unix_s={not_after_unix_s}, now_unix_s={now_unix_s})"
            ),
            Self::KeyMismatch {
                expected_key_id_hex,
                actual_key_id_hex,
            } => write!(
                f,
                "credential key_id mismatch: blob requires {expected_key_id_hex}, keypair is {actual_key_id_hex}"
            ),
            Self::AuthFailed => f.write_str("credential AEAD authentication failed"),
            Self::CryptoError(msg) => write!(f, "credential cryptographic error: {msg}"),
        }
    }
}

impl std::error::Error for CredError {}

/// Sealing options for [`seal_cred_v1`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CredSealOptions<'a> {
    /// Recipient key scope (`Host`, `Org`, or `Custom`).
    pub scope: CredKeyScope,
    /// Optional exact systemd unit binding (e.g. `"demo.service"`, `1..=128` UTF-8 bytes).
    pub unit_name: Option<&'a str>,
    /// Optional credential name binding (e.g. `"db-pass"`, `1..=64` UTF-8 bytes).
    pub cred_name: Option<&'a str>,
    /// Creation timestamp (UNIX seconds).
    pub created_unix_s: u64,
    /// Optional expiry timestamp (UNIX seconds; must be `> 0` when `Some`).
    pub not_after_unix_s: Option<u64>,
}

/// Explicit unsealing verification policy for [`unseal_cred_v1_with_policy`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CredUnsealPolicy<'a> {
    /// Expected systemd unit name.
    pub expected_unit: Option<&'a str>,
    /// If `true`, reject credentials that do not have `CRED_FLAG_HAS_UNIT_BINDING` set.
    /// Note: credentials that DO have `CRED_FLAG_HAS_UNIT_BINDING` ALWAYS require
    /// `expected_unit == Some(actual)` regardless of this flag.
    pub require_unit_binding: bool,
    /// Expected credential name.
    pub expected_name: Option<&'a str>,
    /// If `true`, reject credentials that do not have `CRED_FLAG_HAS_CRED_NAME` set
    /// or whose `cred_name` does not match `expected_name`.
    pub require_cred_name: bool,
    /// Current wall-clock UNIX timestamp in seconds (checked against `not_after_unix_s`
    /// whenever `CRED_FLAG_HAS_NOT_AFTER` is set; `0` fails closed if expiry is present).
    pub now_unix_s: u64,
}

/// Unencrypted header metadata returned by [`inspect_cred_v1`] (for `systemd-creds list` and
/// key lookup without needing any private key material).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct CredMetadata {
    /// Wire format version (`1`).
    pub version: u16,
    /// Raw header flag bitfield.
    pub flags: u16,
    /// KEM algorithm ID (`1` = ML-KEM-1024).
    pub kem_alg: u8,
    /// KDF algorithm ID (`1` = HKDF-SHA-384).
    pub kdf_alg: u8,
    /// AEAD algorithm ID (`1` = AES-256-GCM).
    pub aead_alg: u8,
    /// Recipient key scope (`host`, `org`, or `custom`).
    pub scope: CredKeyScope,
    /// Raw 48-byte `SHA-384(encode_fields(&[b"ML-KEM-1024", ek]))` recipient key ID.
    #[serde(skip_serializing)]
    pub key_id: [u8; SHA384_LEN],
    /// Lowercase 96-hex encoding of `key_id`.
    pub key_id_hex: String,
    /// Creation timestamp (UNIX seconds).
    pub created_unix_s: u64,
    /// Optional expiry timestamp (UNIX seconds; `Some` iff `CRED_FLAG_HAS_NOT_AFTER` is set).
    pub not_after_unix_s: Option<u64>,
    /// Optional bound systemd unit name (`Some` iff `CRED_FLAG_HAS_UNIT_BINDING` is set).
    pub unit_name: Option<String>,
    /// Optional bound credential name (`Some` iff `CRED_FLAG_HAS_CRED_NAME` is set).
    pub cred_name: Option<String>,
    /// Plaintext byte length (`ct_len - 16`).
    pub plaintext_len: usize,
}

impl CredMetadata {
    /// Returns `true` if this credential carries `not_after_unix_s` and is expired at `now_unix_s`
    /// (failing closed when `now_unix_s == 0`).
    pub const fn is_expired(&self, now_unix_s: u64) -> bool {
        match self.not_after_unix_s {
            Some(not_after) => now_unix_s == 0 || now_unix_s > not_after,
            None => false,
        }
    }
}

/// Public header inspection result for an `os-pqc-mlkem1024` LUKS2 JSON token.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Luks2PqcTokenInfo {
    /// LUKS2 keyslot IDs bound to this token (e.g. `["0"]`).
    pub keyslots: Vec<String>,
    /// Lowercase 96-hex recipient `key_id`.
    pub key_id_hex: String,
    /// Optional volume label bound into both the token JSON and credential `cred_name`.
    pub label: Option<String>,
    /// Parsed `OSCR` v1 header metadata of the embedded blob.
    pub metadata: CredMetadata,
}

// ---------------------------------------------------------------------------
// Host / Org Credential Keypair & Public Key
// ---------------------------------------------------------------------------

/// Compute the raw 48-byte `OSCR` v1 credential key ID:
/// `SHA-384(pqc_common::encode_fields(&[b"ML-KEM-1024", recipient_ek]))`.
pub fn cred_key_id(recipient_ek: &[u8]) -> [u8; SHA384_LEN] {
    let framed = pqc_common::encode_fields(&[CRED_KEY_ID_ALG.as_bytes(), recipient_ek]);
    sha384(&framed)
}

/// Compute the 96-character lowercase hex `OSCR` v1 credential key ID.
pub fn cred_key_id_hex(recipient_ek: &[u8]) -> String {
    encode_hex_lower(&cred_key_id(recipient_ek))
}

/// Validate a 1568-byte FIPS 203 `ML-KEM-1024` encapsulation key (exact length + modulus check).
fn validate_encapsulation_key(recipient_ek: &[u8]) -> Result<ml_kem::EncapsulationKey1024, CredError> {
    if recipient_ek.len() != ML_KEM_1024_PUBLIC_KEY_LEN {
        return Err(CredError::CryptoError(format!(
            "invalid ML-KEM-1024 encapsulation key length: expected {ML_KEM_1024_PUBLIC_KEY_LEN} bytes, got {}",
            recipient_ek.len()
        )));
    }
    let encoded_ek = ml_kem::Key::<ml_kem::EncapsulationKey1024>::try_from(recipient_ek)
        .map_err(|_| CredError::CryptoError("invalid ML-KEM-1024 encapsulation key".into()))?;
    ml_kem::EncapsulationKey1024::new(&encoded_ek).map_err(|_| {
        CredError::CryptoError(
            "invalid ML-KEM-1024 encapsulation key encoding (FIPS 203 modulus check failed)".into(),
        )
    })
}

/// Canonical JSON format for a private credential key file (`host.mlkem1024.key`).
#[derive(Serialize, Deserialize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct HostCredKeyFileJson {
    #[zeroize(skip)]
    version: u32,
    #[zeroize(skip)]
    alg: String,
    #[zeroize(skip)]
    scope: CredKeyScope,
    #[zeroize(skip)]
    key_id_hex: String,
    ml_kem_1024_seed_b64: String,
    #[zeroize(skip)]
    ml_kem_1024_pk_b64: String,
    #[zeroize(skip)]
    created_unix_s: u64,
}

/// Canonical JSON format for a public credential key file (`host.mlkem1024.pub`).
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct HostCredPublicKeyFileJson {
    version: u32,
    alg: String,
    scope: CredKeyScope,
    key_id_hex: String,
    ml_kem_1024_pk_b64: String,
    created_unix_s: u64,
}

/// `ML-KEM-1024` host/org/custom credential decryption keypair.
///
/// Stores the 64-byte FIPS 203 `(d, z)` seed inside [`Zeroizing`] (zeroized on drop),
/// along with its pre-derived 1568-byte encapsulation key and 48-byte `key_id`.
#[derive(ZeroizeOnDrop)]
pub struct HostCredKeypair {
    seed: Zeroizing<[u8; ML_KEM_1024_SEED_LEN]>,
    #[zeroize(skip)]
    ek: Vec<u8>,
    #[zeroize(skip)]
    key_id: [u8; SHA384_LEN],
    #[zeroize(skip)]
    scope: CredKeyScope,
    #[zeroize(skip)]
    created_unix_s: u64,
}

impl fmt::Debug for HostCredKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostCredKeypair")
            .field("seed", &"<redacted>")
            .field("ek_len", &self.ek.len())
            .field("key_id_hex", &self.key_id_hex())
            .field("scope", &self.scope)
            .field("created_unix_s", &self.created_unix_s)
            .finish()
    }
}

impl HostCredKeypair {
    /// Generate a fresh random host-scoped `ML-KEM-1024` credential keypair via the platform CSPRNG.
    pub fn generate() -> Result<Self, CredError> {
        Self::generate_with_meta(CredKeyScope::Host, 0)
    }

    /// Generate a fresh random `ML-KEM-1024` credential keypair with explicit `scope` and
    /// `created_unix_s` metadata.
    pub fn generate_with_meta(
        scope: CredKeyScope,
        created_unix_s: u64,
    ) -> Result<Self, CredError> {
        let mut seed = Zeroizing::new([0u8; ML_KEM_1024_SEED_LEN]);
        fill_random(seed.as_mut()).map_err(CredError::CryptoError)?;
        Ok(Self::from_zeroizing_seed(seed, scope, created_unix_s))
    }

    /// Deterministically construct a keypair from a 64-byte FIPS 203 `(d, z)` ML-KEM-1024 seed.
    pub fn from_seed(
        seed: &[u8; ML_KEM_1024_SEED_LEN],
        scope: CredKeyScope,
        created_unix_s: u64,
    ) -> Self {
        Self::from_zeroizing_seed(Zeroizing::new(*seed), scope, created_unix_s)
    }

    fn from_zeroizing_seed(
        seed: Zeroizing<[u8; ML_KEM_1024_SEED_LEN]>,
        scope: CredKeyScope,
        created_unix_s: u64,
    ) -> Self {
        let ek = ml_kem_1024_public_from_seed(&seed);
        let key_id = cred_key_id(&ek);
        Self {
            seed,
            ek,
            key_id,
            scope,
            created_unix_s,
        }
    }

    /// Return a copy of this keypair metadata updated with `scope`.
    pub fn with_scope(mut self, scope: CredKeyScope) -> Self {
        self.scope = scope;
        self
    }

    /// Return this keypair with `created_unix_s` updated.
    pub fn with_created_unix_s(mut self, created_unix_s: u64) -> Self {
        self.created_unix_s = created_unix_s;
        self
    }

    /// Key scope (`Host`, `Org`, or `Custom`).
    pub const fn scope(&self) -> CredKeyScope {
        self.scope
    }

    /// Key creation timestamp (UNIX seconds).
    pub const fn created_unix_s(&self) -> u64 {
        self.created_unix_s
    }

    /// 1568-byte FIPS 203 `ML-KEM-1024` encapsulation (public) key.
    pub fn encapsulation_key(&self) -> &[u8] {
        &self.ek
    }

    /// Raw 48-byte `SHA-384(encode_fields(&[b"ML-KEM-1024", ek]))` key identifier.
    pub const fn key_id(&self) -> &[u8; SHA384_LEN] {
        &self.key_id
    }

    /// Lowercase 96-character hex key identifier.
    pub fn key_id_hex(&self) -> String {
        encode_hex_lower(&self.key_id)
    }

    /// Extract the corresponding public-only key descriptor.
    pub fn public_key(&self) -> HostCredPublicKey {
        HostCredPublicKey {
            ek: self.ek.clone(),
            key_id: self.key_id,
            scope: self.scope,
            created_unix_s: self.created_unix_s,
        }
    }

    /// Serialize this private keypair to canonical JSON file contents (wrapped in [`Zeroizing`]).
    ///
    /// Format matches `/var/lib/os/credstore/host.mlkem1024.key`:
    /// `{ version: 1, alg: "ML-KEM-1024", scope, key_id_hex, ml_kem_1024_seed_b64, ml_kem_1024_pk_b64, created_unix_s }`.
    pub fn to_json_file(&self) -> Result<Zeroizing<String>, CredError> {
        let dto = HostCredKeyFileJson {
            version: CRED_KEY_FILE_VERSION,
            alg: CRED_KEY_ID_ALG.to_string(),
            scope: self.scope,
            key_id_hex: self.key_id_hex(),
            ml_kem_1024_seed_b64: encode_b64url(self.seed.as_slice()),
            ml_kem_1024_pk_b64: encode_b64url(&self.ek),
            created_unix_s: self.created_unix_s,
        };
        let json = serde_json::to_string_pretty(&dto)
            .map_err(|e| CredError::InvalidFormat(format!("failed to serialize key JSON: {e}")))?;
        Ok(Zeroizing::new(json))
    }

    /// Parse and strictly verify a private keypair from canonical JSON file contents.
    ///
    /// Enforces `version == 1`, `alg == "ML-KEM-1024"`, exact 64B seed / 1568B public key,
    /// constant-time confirmation that `seed` expands to `ml_kem_1024_pk_b64`, and constant-time
    /// confirmation that `key_id_hex == cred_key_id_hex(ek)`.
    pub fn from_json_file(json: &str) -> Result<Self, CredError> {
        let dto: HostCredKeyFileJson = serde_json::from_str(json)
            .map_err(|e| CredError::InvalidFormat(format!("invalid credential key JSON: {e}")))?;
        if dto.version != CRED_KEY_FILE_VERSION {
            return Err(CredError::InvalidFormat(format!(
                "unsupported credential key file version {}: expected {CRED_KEY_FILE_VERSION}",
                dto.version
            )));
        }
        if dto.alg != CRED_KEY_ID_ALG {
            return Err(CredError::InvalidFormat(format!(
                "unsupported credential key alg '{}': expected '{CRED_KEY_ID_ALG}'",
                dto.alg
            )));
        }
        let declared_kid = decode_hex_lower_exact::<SHA384_LEN>(&dto.key_id_hex, "key_id_hex")?;
        let raw_seed = Zeroizing::new(
            decode_b64url_vec(&dto.ml_kem_1024_seed_b64, "ml_kem_1024_seed_b64")
                .map_err(CredError::InvalidFormat)?,
        );
        if raw_seed.len() != ML_KEM_1024_SEED_LEN {
            return Err(CredError::InvalidFormat(format!(
                "invalid ml_kem_1024_seed_b64 length: expected {ML_KEM_1024_SEED_LEN} bytes, got {}",
                raw_seed.len()
            )));
        }
        let mut seed = Zeroizing::new([0u8; ML_KEM_1024_SEED_LEN]);
        seed.copy_from_slice(&raw_seed);
        drop(raw_seed);

        let declared_pk = decode_b64url_vec(&dto.ml_kem_1024_pk_b64, "ml_kem_1024_pk_b64")
            .map_err(CredError::InvalidFormat)?;
        if declared_pk.len() != ML_KEM_1024_PUBLIC_KEY_LEN {
            return Err(CredError::InvalidFormat(format!(
                "invalid ml_kem_1024_pk_b64 length: expected {ML_KEM_1024_PUBLIC_KEY_LEN} bytes, got {}",
                declared_pk.len()
            )));
        }

        let kp = Self::from_zeroizing_seed(seed, dto.scope, dto.created_unix_s);
        if !bool::from(kp.ek.as_slice().ct_eq(&declared_pk)) {
            return Err(CredError::InvalidFormat(
                "credential key JSON ml_kem_1024_seed_b64 does not match ml_kem_1024_pk_b64"
                    .into(),
            ));
        }
        if !bool::from(kp.key_id.ct_eq(&declared_kid)) {
            return Err(CredError::InvalidFormat(
                "credential key JSON key_id_hex does not match ml_kem_1024_pk_b64".into(),
            ));
        }
        Ok(kp)
    }

    /// Serialize the public-only key file JSON (without `ml_kem_1024_seed_b64`).
    ///
    /// Format matches `/var/lib/os/credstore/host.mlkem1024.pub`:
    /// `{ version: 1, alg: "ML-KEM-1024", scope, key_id_hex, ml_kem_1024_pk_b64, created_unix_s }`.
    pub fn public_json(&self) -> Result<String, CredError> {
        self.public_key().to_json_file()
    }
}

/// Public-only `ML-KEM-1024` credential recipient key (`host.mlkem1024.pub`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostCredPublicKey {
    ek: Vec<u8>,
    key_id: [u8; SHA384_LEN],
    scope: CredKeyScope,
    created_unix_s: u64,
}

impl HostCredPublicKey {
    /// Construct from raw 1568-byte `ML-KEM-1024` encapsulation key bytes after validating
    /// FIPS 203 modulus encoding.
    pub fn from_encapsulation_key(
        recipient_ek: &[u8],
        scope: CredKeyScope,
        created_unix_s: u64,
    ) -> Result<Self, CredError> {
        let _ = validate_encapsulation_key(recipient_ek)?;
        let key_id = cred_key_id(recipient_ek);
        Ok(Self {
            ek: recipient_ek.to_vec(),
            key_id,
            scope,
            created_unix_s,
        })
    }

    /// Parse and strictly verify a public-only key file JSON (`host.mlkem1024.pub`).
    ///
    /// Rejects unknown fields (including `ml_kem_1024_seed_b64`), invalid FIPS 203 public key
    /// encodings, and mismatched `key_id_hex`.
    pub fn from_json_file(json: &str) -> Result<Self, CredError> {
        let dto: HostCredPublicKeyFileJson = serde_json::from_str(json).map_err(|e| {
            CredError::InvalidFormat(format!("invalid credential public key JSON: {e}"))
        })?;
        if dto.version != CRED_KEY_FILE_VERSION {
            return Err(CredError::InvalidFormat(format!(
                "unsupported credential public key file version {}: expected {CRED_KEY_FILE_VERSION}",
                dto.version
            )));
        }
        if dto.alg != CRED_KEY_ID_ALG {
            return Err(CredError::InvalidFormat(format!(
                "unsupported credential public key alg '{}': expected '{CRED_KEY_ID_ALG}'",
                dto.alg
            )));
        }
        let declared_kid = decode_hex_lower_exact::<SHA384_LEN>(&dto.key_id_hex, "key_id_hex")?;
        let ek = decode_b64url_vec(&dto.ml_kem_1024_pk_b64, "ml_kem_1024_pk_b64")
            .map_err(CredError::InvalidFormat)?;
        let pub_key = Self::from_encapsulation_key(&ek, dto.scope, dto.created_unix_s)?;
        if !bool::from(pub_key.key_id.ct_eq(&declared_kid)) {
            return Err(CredError::InvalidFormat(
                "credential public key JSON key_id_hex does not match ml_kem_1024_pk_b64".into(),
            ));
        }
        Ok(pub_key)
    }

    /// Parse a recipient public key from either a public key JSON file (`host.mlkem1024.pub`) or
    /// a full private keypair JSON file (`host.mlkem1024.key`, immediately zeroizing the seed).
    pub fn from_pub_or_key_json(json: &str) -> Result<Self, CredError> {
        match Self::from_json_file(json) {
            Ok(pk) => Ok(pk),
            Err(pub_err) => match HostCredKeypair::from_json_file(json) {
                Ok(kp) => Ok(kp.public_key()),
                Err(_) => Err(pub_err),
            },
        }
    }

    /// Serialize to canonical public key JSON file contents (`host.mlkem1024.pub`).
    pub fn to_json_file(&self) -> Result<String, CredError> {
        let dto = HostCredPublicKeyFileJson {
            version: CRED_KEY_FILE_VERSION,
            alg: CRED_KEY_ID_ALG.to_string(),
            scope: self.scope,
            key_id_hex: self.key_id_hex(),
            ml_kem_1024_pk_b64: encode_b64url(&self.ek),
            created_unix_s: self.created_unix_s,
        };
        serde_json::to_string_pretty(&dto).map_err(|e| {
            CredError::InvalidFormat(format!("failed to serialize public key JSON: {e}"))
        })
    }

    /// Key scope (`Host`, `Org`, or `Custom`).
    pub const fn scope(&self) -> CredKeyScope {
        self.scope
    }

    /// Key creation timestamp (UNIX seconds).
    pub const fn created_unix_s(&self) -> u64 {
        self.created_unix_s
    }

    /// 1568-byte FIPS 203 `ML-KEM-1024` encapsulation (public) key.
    pub fn encapsulation_key(&self) -> &[u8] {
        &self.ek
    }

    /// Raw 48-byte `SHA-384(encode_fields(&[b"ML-KEM-1024", ek]))` key identifier.
    pub const fn key_id(&self) -> &[u8; SHA384_LEN] {
        &self.key_id
    }

    /// Lowercase 96-character hex key identifier.
    pub fn key_id_hex(&self) -> String {
        encode_hex_lower(&self.key_id)
    }
}

// ---------------------------------------------------------------------------
// Internal Parsing & Crypto Helpers
// ---------------------------------------------------------------------------

fn hex_nibble_lower(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

fn decode_hex_lower_exact<const N: usize>(hex: &str, label: &str) -> Result<[u8; N], CredError> {
    if hex.len() != N * 2 || !hex.is_ascii() {
        return Err(CredError::InvalidFormat(format!(
            "invalid {label}: expected {} lowercase hex characters, got {}",
            N * 2,
            hex.len()
        )));
    }
    let bytes = hex.as_bytes();
    let mut out = [0u8; N];
    for i in 0..N {
        let hi = hex_nibble_lower(bytes[i * 2]).ok_or_else(|| {
            CredError::InvalidFormat(format!("invalid lowercase hex character in {label}"))
        })?;
        let lo = hex_nibble_lower(bytes[i * 2 + 1]).ok_or_else(|| {
            CredError::InvalidFormat(format!("invalid lowercase hex character in {label}"))
        })?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn validate_label_str(s: &str, max_len: usize, field: &str) -> Result<(), CredError> {
    if s.is_empty() {
        return Err(CredError::InvalidFormat(format!(
            "{field} must not be empty when specified"
        )));
    }
    if s.len() > max_len {
        return Err(CredError::InvalidFormat(format!(
            "{field} length {} exceeds maximum {max_len} bytes",
            s.len()
        )));
    }
    if s.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(CredError::InvalidFormat(format!(
            "{field} must not contain NUL or ASCII control characters"
        )));
    }
    Ok(())
}

fn validate_luks2_keyslot_id(id: &str) -> Result<(), CredError> {
    let valid_digits = !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit());
    let no_leading_zero = id.len() == 1 || !id.starts_with('0');
    if !valid_digits || !no_leading_zero || id.parse::<u32>().is_err() {
        return Err(CredError::InvalidFormat(format!(
            "invalid LUKS2 keyslot id '{id}': expected canonical non-negative decimal u32 string"
        )));
    }
    Ok(())
}

fn derive_cred_cek_v1(
    shared_secret: &[u8; ML_KEM_1024_SHARED_KEY_LEN],
    scope: CredKeyScope,
    key_id: &[u8; SHA384_LEN],
    ek_hash: &[u8; SHA384_LEN],
    ct_hash: &[u8; SHA384_LEN],
) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(pqc_common::hkdf_sha384_derive::<32>(
        shared_secret.as_slice(),
        CRED_V1_HKDF_SALT,
        &[
            &CRED_FORMAT_VERSION.to_be_bytes(),
            &[scope.as_u8()],
            key_id.as_slice(),
            ek_hash.as_slice(),
            ct_hash.as_slice(),
        ],
    ))
}

#[allow(clippy::too_many_arguments)]
fn build_cred_v1_aad(
    flags: u16,
    kem_alg: u8,
    kdf_alg: u8,
    aead_alg: u8,
    scope: CredKeyScope,
    key_id: &[u8; SHA384_LEN],
    ek_hash: &[u8; SHA384_LEN],
    ct_hash: &[u8; SHA384_LEN],
    created_unix_s: u64,
    not_after_unix_s: u64,
    unit_name: &str,
    cred_name: &str,
    nonce: &[u8; AES_GCM_NONCE_LEN],
) -> Vec<u8> {
    pqc_common::encode_fields(&[
        CRED_V1_AAD_DOMAIN,
        &CRED_FORMAT_VERSION.to_be_bytes(),
        &flags.to_be_bytes(),
        &[kem_alg, kdf_alg, aead_alg, scope.as_u8()],
        key_id.as_slice(),
        ek_hash.as_slice(),
        ct_hash.as_slice(),
        &created_unix_s.to_be_bytes(),
        &not_after_unix_s.to_be_bytes(),
        unit_name.as_bytes(),
        cred_name.as_bytes(),
        nonce.as_slice(),
    ])
}

struct ParsedCredV1<'a> {
    version: u16,
    flags: u16,
    kem_alg: u8,
    kdf_alg: u8,
    aead_alg: u8,
    scope: CredKeyScope,
    key_id: [u8; SHA384_LEN],
    created_unix_s: u64,
    not_after_unix_s: u64,
    unit_name: Option<&'a str>,
    cred_name: Option<&'a str>,
    kem_ct: &'a [u8; ML_KEM_1024_CIPHERTEXT_LEN],
    nonce: &'a [u8; AES_GCM_NONCE_LEN],
    ciphertext_tag: &'a [u8],
}

impl ParsedCredV1<'_> {
    fn to_metadata(&self) -> CredMetadata {
        let not_after = if self.flags & CRED_FLAG_HAS_NOT_AFTER != 0 {
            Some(self.not_after_unix_s)
        } else {
            None
        };
        CredMetadata {
            version: self.version,
            flags: self.flags,
            kem_alg: self.kem_alg,
            kdf_alg: self.kdf_alg,
            aead_alg: self.aead_alg,
            scope: self.scope,
            key_id: self.key_id,
            key_id_hex: encode_hex_lower(&self.key_id),
            created_unix_s: self.created_unix_s,
            not_after_unix_s: not_after,
            unit_name: self.unit_name.map(str::to_string),
            cred_name: self.cred_name.map(str::to_string),
            plaintext_len: self.ciphertext_tag.len() - AES_GCM_TAG_LEN,
        }
    }
}

fn parse_cred_v1(blob: &[u8]) -> Result<ParsedCredV1<'_>, CredError> {
    if blob.len() < 6 {
        return Err(CredError::InvalidFormat(format!(
            "credential blob too short ({} bytes, need at least {CRED_MIN_BLOB_LEN})",
            blob.len()
        )));
    }
    if &blob[0..4] != CRED_MAGIC {
        return Err(CredError::InvalidFormat(
            "invalid credential magic: expected 'OSCR'".into(),
        ));
    }
    let version = u16::from_be_bytes([blob[4], blob[5]]);
    if version != CRED_FORMAT_VERSION {
        return Err(CredError::UnsupportedVersion(version));
    }
    if blob.len() < CRED_MIN_BLOB_LEN {
        return Err(CredError::InvalidFormat(format!(
            "credential blob truncated ({} bytes, minimum is {CRED_MIN_BLOB_LEN})",
            blob.len()
        )));
    }
    if blob.len() > CRED_MAX_BLOB_LEN {
        return Err(CredError::InvalidFormat(format!(
            "credential blob exceeds maximum size ({} > {CRED_MAX_BLOB_LEN})",
            blob.len()
        )));
    }

    let flags = u16::from_be_bytes([blob[6], blob[7]]);
    if flags & !CRED_KNOWN_FLAGS_MASK != 0 {
        return Err(CredError::InvalidFormat(format!(
            "unknown credential flag bits set: 0x{flags:04x}"
        )));
    }

    let kem_alg = blob[8];
    if kem_alg != CRED_KEM_ALG_ML_KEM_1024 {
        return Err(CredError::InvalidFormat(format!(
            "unsupported kem_alg {kem_alg}: expected {CRED_KEM_ALG_ML_KEM_1024}"
        )));
    }
    let kdf_alg = blob[9];
    if kdf_alg != CRED_KDF_ALG_HKDF_SHA384 {
        return Err(CredError::InvalidFormat(format!(
            "unsupported kdf_alg {kdf_alg}: expected {CRED_KDF_ALG_HKDF_SHA384}"
        )));
    }
    let aead_alg = blob[10];
    if aead_alg != CRED_AEAD_ALG_AES_256_GCM {
        return Err(CredError::InvalidFormat(format!(
            "unsupported aead_alg {aead_alg}: expected {CRED_AEAD_ALG_AES_256_GCM}"
        )));
    }
    let scope = CredKeyScope::from_u8(blob[11])?;

    let mut key_id = [0u8; SHA384_LEN];
    key_id.copy_from_slice(&blob[12..60]);

    let created_unix_s = u64::from_be_bytes(blob[60..68].try_into().expect("8-byte slice"));
    let not_after_unix_s = u64::from_be_bytes(blob[68..76].try_into().expect("8-byte slice"));
    let has_not_after = (flags & CRED_FLAG_HAS_NOT_AFTER) != 0;
    if has_not_after && not_after_unix_s == 0 {
        return Err(CredError::InvalidFormat(
            "HAS_NOT_AFTER flag set but not_after_unix_s is 0".into(),
        ));
    }
    if !has_not_after && not_after_unix_s != 0 {
        return Err(CredError::InvalidFormat(
            "HAS_NOT_AFTER flag clear but not_after_unix_s is non-zero".into(),
        ));
    }

    let unit_len = u16::from_be_bytes([blob[76], blob[77]]) as usize;
    let name_len = u16::from_be_bytes([blob[78], blob[79]]) as usize;
    let has_unit = (flags & CRED_FLAG_HAS_UNIT_BINDING) != 0;
    let has_name = (flags & CRED_FLAG_HAS_CRED_NAME) != 0;

    if unit_len > MAX_CRED_UNIT_LEN {
        return Err(CredError::InvalidFormat(format!(
            "unit_len {unit_len} exceeds maximum {MAX_CRED_UNIT_LEN}"
        )));
    }
    if has_unit && unit_len == 0 {
        return Err(CredError::InvalidFormat(
            "HAS_UNIT_BINDING flag set but unit_len is 0".into(),
        ));
    }
    if !has_unit && unit_len != 0 {
        return Err(CredError::InvalidFormat(
            "HAS_UNIT_BINDING flag clear but unit_len is non-zero".into(),
        ));
    }

    if name_len > MAX_CRED_NAME_LEN {
        return Err(CredError::InvalidFormat(format!(
            "name_len {name_len} exceeds maximum {MAX_CRED_NAME_LEN}"
        )));
    }
    if has_name && name_len == 0 {
        return Err(CredError::InvalidFormat(
            "HAS_CRED_NAME flag set but name_len is 0".into(),
        ));
    }
    if !has_name && name_len != 0 {
        return Err(CredError::InvalidFormat(
            "HAS_CRED_NAME flag clear but name_len is non-zero".into(),
        ));
    }

    let mut pos = CRED_FIXED_HEADER_LEN;
    let unit_end = pos
        .checked_add(unit_len)
        .ok_or_else(|| CredError::InvalidFormat("unit_len offset overflow".into()))?;
    let unit_slice = blob
        .get(pos..unit_end)
        .ok_or_else(|| CredError::InvalidFormat("truncated unit_name".into()))?;
    let unit_name = if has_unit {
        let s = std::str::from_utf8(unit_slice)
            .map_err(|_| CredError::InvalidFormat("unit_name is not valid UTF-8".into()))?;
        validate_label_str(s, MAX_CRED_UNIT_LEN, "unit_name")?;
        Some(s)
    } else {
        None
    };
    pos = unit_end;

    let name_end = pos
        .checked_add(name_len)
        .ok_or_else(|| CredError::InvalidFormat("name_len offset overflow".into()))?;
    let name_slice = blob
        .get(pos..name_end)
        .ok_or_else(|| CredError::InvalidFormat("truncated cred_name".into()))?;
    let cred_name = if has_name {
        let s = std::str::from_utf8(name_slice)
            .map_err(|_| CredError::InvalidFormat("cred_name is not valid UTF-8".into()))?;
        validate_label_str(s, MAX_CRED_NAME_LEN, "cred_name")?;
        Some(s)
    } else {
        None
    };
    pos = name_end;

    let kem_ct_end = pos
        .checked_add(ML_KEM_1024_CIPHERTEXT_LEN)
        .ok_or_else(|| CredError::InvalidFormat("kem_ct offset overflow".into()))?;
    let kem_ct: &[u8; ML_KEM_1024_CIPHERTEXT_LEN] = blob
        .get(pos..kem_ct_end)
        .ok_or_else(|| CredError::InvalidFormat("truncated ML-KEM-1024 ciphertext".into()))?
        .try_into()
        .expect("exact ML_KEM_1024_CIPHERTEXT_LEN slice");
    pos = kem_ct_end;

    let nonce_end = pos
        .checked_add(AES_GCM_NONCE_LEN)
        .ok_or_else(|| CredError::InvalidFormat("nonce offset overflow".into()))?;
    let nonce: &[u8; AES_GCM_NONCE_LEN] = blob
        .get(pos..nonce_end)
        .ok_or_else(|| CredError::InvalidFormat("truncated AES-256-GCM nonce".into()))?
        .try_into()
        .expect("exact AES_GCM_NONCE_LEN slice");
    pos = nonce_end;

    let ct_len_end = pos
        .checked_add(4)
        .ok_or_else(|| CredError::InvalidFormat("ct_len offset overflow".into()))?;
    let ct_len_bytes: [u8; 4] = blob
        .get(pos..ct_len_end)
        .ok_or_else(|| CredError::InvalidFormat("truncated ct_len".into()))?
        .try_into()
        .expect("4-byte slice");
    let ct_len = u32::from_be_bytes(ct_len_bytes) as usize;
    pos = ct_len_end;

    let max_ct_len = MAX_CRED_PLAINTEXT_BYTES + AES_GCM_TAG_LEN;
    if ct_len < AES_GCM_TAG_LEN || ct_len > max_ct_len {
        return Err(CredError::InvalidFormat(format!(
            "ct_len {ct_len} out of valid range {AES_GCM_TAG_LEN}..={max_ct_len}"
        )));
    }

    let ct_end = pos
        .checked_add(ct_len)
        .ok_or_else(|| CredError::InvalidFormat("ciphertext_tag offset overflow".into()))?;
    let ciphertext_tag = blob
        .get(pos..ct_end)
        .ok_or_else(|| CredError::InvalidFormat("truncated ciphertext_tag".into()))?;

    if ct_end != blob.len() {
        return Err(CredError::InvalidFormat(format!(
            "credential blob has {} unexpected trailing byte(s)",
            blob.len() - ct_end
        )));
    }

    Ok(ParsedCredV1 {
        version,
        flags,
        kem_alg,
        kdf_alg,
        aead_alg,
        scope,
        key_id,
        created_unix_s,
        not_after_unix_s,
        unit_name,
        cred_name,
        kem_ct,
        nonce,
        ciphertext_tag,
    })
}

// ---------------------------------------------------------------------------
// Public Seal / Inspect / Unseal API
// ---------------------------------------------------------------------------

/// Seal `plaintext` into a binary `OSCR` v1 `.cred` blob for `recipient_ek` (`ML-KEM-1024`, 1568 B).
///
/// Validates `recipient_ek` (FIPS 203 modulus check), bounds (`plaintext.len() <= 1 MiB`),
/// `unit_name` (`1..=128` B), `cred_name` (`1..=64` B), and `not_after_unix_s` (`> 0` if `Some`).
pub fn seal_cred_v1(
    recipient_ek: &[u8],
    plaintext: &[u8],
    opts: &CredSealOptions<'_>,
) -> Result<Vec<u8>, CredError> {
    if plaintext.len() > MAX_CRED_PLAINTEXT_BYTES {
        return Err(CredError::InvalidFormat(format!(
            "credential plaintext length {} exceeds maximum {MAX_CRED_PLAINTEXT_BYTES} bytes",
            plaintext.len()
        )));
    }

    let mut flags: u16 = 0;
    let not_after_unix_s = match opts.not_after_unix_s {
        Some(0) => {
            return Err(CredError::InvalidFormat(
                "not_after_unix_s must be > 0 when specified".into(),
            ));
        }
        Some(ts) => {
            flags |= CRED_FLAG_HAS_NOT_AFTER;
            ts
        }
        None => 0,
    };

    let unit_str = match opts.unit_name {
        Some(u) => {
            validate_label_str(u, MAX_CRED_UNIT_LEN, "unit_name")?;
            flags |= CRED_FLAG_HAS_UNIT_BINDING;
            u
        }
        None => "",
    };

    let name_str = match opts.cred_name {
        Some(n) => {
            validate_label_str(n, MAX_CRED_NAME_LEN, "cred_name")?;
            flags |= CRED_FLAG_HAS_CRED_NAME;
            n
        }
        None => "",
    };

    let ek = validate_encapsulation_key(recipient_ek)?;

    let mut m_bytes = Zeroizing::new([0u8; 32]);
    fill_random(m_bytes.as_mut()).map_err(CredError::CryptoError)?;
    let mut m = ml_kem::B32::from(*m_bytes);
    let (ct, mut raw_ss) = ek.encapsulate_deterministic(&m);
    m.as_mut_slice().zeroize();
    drop(m_bytes);

    let mut kem_ct = [0u8; ML_KEM_1024_CIPHERTEXT_LEN];
    kem_ct.copy_from_slice(ct.as_slice());
    let mut ss = Zeroizing::new([0u8; ML_KEM_1024_SHARED_KEY_LEN]);
    ss.copy_from_slice(raw_ss.as_slice());
    raw_ss.as_mut_slice().zeroize();

    let key_id = cred_key_id(recipient_ek);
    let ek_hash = sha384(recipient_ek);
    let ct_hash = sha384(&kem_ct);

    let cek = derive_cred_cek_v1(&ss, opts.scope, &key_id, &ek_hash, &ct_hash);
    drop(ss);

    let mut nonce = [0u8; AES_GCM_NONCE_LEN];
    fill_random(&mut nonce).map_err(CredError::CryptoError)?;

    let aad = build_cred_v1_aad(
        flags,
        CRED_KEM_ALG_ML_KEM_1024,
        CRED_KDF_ALG_HKDF_SHA384,
        CRED_AEAD_ALG_AES_256_GCM,
        opts.scope,
        &key_id,
        &ek_hash,
        &ct_hash,
        opts.created_unix_s,
        not_after_unix_s,
        unit_str,
        name_str,
        &nonce,
    );

    let cipher = <Aes256Gcm as AesKeyInit>::new((&*cek).into());
    let gcm_nonce = Nonce::from(nonce);
    let ciphertext_tag = cipher
        .encrypt(
            &gcm_nonce,
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| CredError::CryptoError("AES-256-GCM encryption failed".into()))?;
    drop(cipher);
    drop(cek);

    let ct_len = u32::try_from(ciphertext_tag.len())
        .map_err(|_| CredError::InvalidFormat("ciphertext length exceeds u32::MAX".into()))?;
    let unit_len = u16::try_from(unit_str.len()).expect("validated <= 128");
    let name_len = u16::try_from(name_str.len()).expect("validated <= 64");

    let total_len = CRED_FIXED_HEADER_LEN
        + unit_str.len()
        + name_str.len()
        + ML_KEM_1024_CIPHERTEXT_LEN
        + AES_GCM_NONCE_LEN
        + 4
        + ciphertext_tag.len();
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(CRED_MAGIC);
    out.extend_from_slice(&CRED_FORMAT_VERSION.to_be_bytes());
    out.extend_from_slice(&flags.to_be_bytes());
    out.push(CRED_KEM_ALG_ML_KEM_1024);
    out.push(CRED_KDF_ALG_HKDF_SHA384);
    out.push(CRED_AEAD_ALG_AES_256_GCM);
    out.push(opts.scope.as_u8());
    out.extend_from_slice(&key_id);
    out.extend_from_slice(&opts.created_unix_s.to_be_bytes());
    out.extend_from_slice(&not_after_unix_s.to_be_bytes());
    out.extend_from_slice(&unit_len.to_be_bytes());
    out.extend_from_slice(&name_len.to_be_bytes());
    out.extend_from_slice(unit_str.as_bytes());
    out.extend_from_slice(name_str.as_bytes());
    out.extend_from_slice(&kem_ct);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct_len.to_be_bytes());
    out.extend_from_slice(&ciphertext_tag);
    debug_assert_eq!(out.len(), total_len);
    Ok(out)
}

/// Parse and validate an `OSCR` v1 `.cred` blob's unencrypted header without requiring any
/// private key material (suitable for `systemd-creds list` and key-ID lookup).
pub fn inspect_cred_v1(blob: &[u8]) -> Result<CredMetadata, CredError> {
    let parsed = parse_cred_v1(blob)?;
    Ok(parsed.to_metadata())
}

fn unseal_cred_v1_inner<F>(
    keypair: &HostCredKeypair,
    blob: &[u8],
    policy: &CredUnsealPolicy<'_>,
    decapsulate: F,
) -> Result<Zeroizing<Vec<u8>>, CredError>
where
    F: FnOnce(
        &[u8; ML_KEM_1024_CIPHERTEXT_LEN],
    ) -> Result<Zeroizing<[u8; ML_KEM_1024_SHARED_KEY_LEN]>, CredError>,
{
    // 1. Strict binary header parse (exact bounds, magic, version, flags, algs, UTF-8, no trailing).
    let parsed = parse_cred_v1(blob)?;

    // 2. Unit binding check (BEFORE decapsulation).
    match (parsed.unit_name, policy.expected_unit) {
        (Some(actual), Some(expected)) if actual == expected => {}
        (Some(actual), expected) => {
            return Err(CredError::WrongUnit {
                expected: expected.map(str::to_string),
                actual: Some(actual.to_string()),
            });
        }
        (None, expected) if policy.require_unit_binding => {
            return Err(CredError::WrongUnit {
                expected: expected.map(str::to_string),
                actual: None,
            });
        }
        (None, _) => {}
    }

    // 3. Credential name binding check (BEFORE decapsulation).
    match (parsed.cred_name, policy.expected_name) {
        (Some(actual), Some(expected)) if actual == expected => {}
        (Some(actual), Some(expected)) => {
            return Err(CredError::WrongName {
                expected: Some(expected.to_string()),
                actual: Some(actual.to_string()),
            });
        }
        (Some(actual), None) if policy.require_cred_name => {
            return Err(CredError::WrongName {
                expected: None,
                actual: Some(actual.to_string()),
            });
        }
        (None, expected) if policy.require_cred_name => {
            return Err(CredError::WrongName {
                expected: expected.map(str::to_string),
                actual: None,
            });
        }
        (Some(_), None) | (None, _) => {}
    }

    // 4. Expiry check (BEFORE decapsulation; fail-closed if now_unix_s == 0 when bounded).
    if parsed.flags & CRED_FLAG_HAS_NOT_AFTER != 0
        && (policy.now_unix_s == 0 || policy.now_unix_s > parsed.not_after_unix_s)
    {
        return Err(CredError::Expired {
            not_after_unix_s: parsed.not_after_unix_s,
            now_unix_s: policy.now_unix_s,
        });
    }

    // 5. Constant-time recipient key_id check (BEFORE expanding seed / decapsulating).
    if !bool::from(parsed.key_id.ct_eq(&keypair.key_id)) {
        return Err(CredError::KeyMismatch {
            expected_key_id_hex: encode_hex_lower(&parsed.key_id),
            actual_key_id_hex: keypair.key_id_hex(),
        });
    }

    // 6. Decapsulate ML-KEM-1024 shared secret and derive 32-byte CEK.
    let ss = decapsulate(parsed.kem_ct)?;
    let ek_hash = sha384(&keypair.ek);
    let ct_hash = sha384(parsed.kem_ct);
    let cek = derive_cred_cek_v1(&ss, parsed.scope, &parsed.key_id, &ek_hash, &ct_hash);
    drop(ss);

    // 7. Reconstruct canonical AAD and open AES-256-GCM ciphertext.
    let aad = build_cred_v1_aad(
        parsed.flags,
        parsed.kem_alg,
        parsed.kdf_alg,
        parsed.aead_alg,
        parsed.scope,
        &parsed.key_id,
        &ek_hash,
        &ct_hash,
        parsed.created_unix_s,
        parsed.not_after_unix_s,
        parsed.unit_name.unwrap_or(""),
        parsed.cred_name.unwrap_or(""),
        parsed.nonce,
    );

    let cipher = <Aes256Gcm as AesKeyInit>::new((&*cek).into());
    let gcm_nonce = Nonce::from(*parsed.nonce);
    let plaintext = cipher
        .decrypt(
            &gcm_nonce,
            Payload {
                msg: parsed.ciphertext_tag,
                aad: &aad,
            },
        )
        .map_err(|_| CredError::AuthFailed)?;
    drop(cipher);
    drop(cek);

    Ok(Zeroizing::new(plaintext))
}

/// Unseal an `OSCR` v1 `.cred` blob using an explicit [`CredUnsealPolicy`].
///
/// Fails closed strictly BEFORE expanding the ML-KEM-1024 seed or decapsulating on:
/// header bounds/flags/UTF-8 -> unit binding -> credential name -> expiry -> `key_id` match.
pub fn unseal_cred_v1_with_policy(
    keypair: &HostCredKeypair,
    blob: &[u8],
    policy: &CredUnsealPolicy<'_>,
) -> Result<Zeroizing<Vec<u8>>, CredError> {
    unseal_cred_v1_inner(keypair, blob, policy, |kem_ct| {
        let mut seed = ml_kem::Seed::from(*keypair.seed);
        let dk = ml_kem::DecapsulationKey1024::from_seed(seed);
        seed.as_mut_slice().zeroize();

        let derived_ek = dk.encapsulation_key().to_bytes();
        let derived_kid = cred_key_id(derived_ek.as_slice());
        if !bool::from(derived_ek.as_slice().ct_eq(&keypair.ek))
            || !bool::from(derived_kid.ct_eq(&keypair.key_id))
        {
            return Err(CredError::KeyMismatch {
                expected_key_id_hex: keypair.key_id_hex(),
                actual_key_id_hex: encode_hex_lower(&derived_kid),
            });
        }

        let ct = ml_kem::ml_kem_1024::Ciphertext::try_from(kem_ct.as_slice())
            .map_err(|_| CredError::InvalidFormat("invalid ML-KEM-1024 ciphertext".into()))?;
        let mut raw_ss = dk.decapsulate(&ct);
        let mut ss = Zeroizing::new([0u8; ML_KEM_1024_SHARED_KEY_LEN]);
        ss.copy_from_slice(raw_ss.as_slice());
        raw_ss.as_mut_slice().zeroize();
        Ok(ss)
    })
}

/// Unseal an `OSCR` v1 `.cred` blob with fail-closed defaults.
///
/// - If `expected_unit` is `Some(u)`, requires the blob to have `CRED_FLAG_HAS_UNIT_BINDING`
///   set with `unit_name == u` (rejecting both mismatched units and unbound blobs).
/// - If `expected_unit` is `None`, accepts unbound blobs and rejects unit-bound blobs.
/// - If `expected_name` is `Some(n)` and the blob has `CRED_FLAG_HAS_CRED_NAME` set,
///   requires `cred_name == n`.
/// - If `CRED_FLAG_HAS_NOT_AFTER` is set, requires `now_unix_s > 0 && now_unix_s <= not_after_unix_s`.
///
/// For finer control over `require_unit_binding` / `require_cred_name`, call
/// [`unseal_cred_v1_with_policy`].
pub fn unseal_cred_v1(
    keypair: &HostCredKeypair,
    blob: &[u8],
    expected_unit: Option<&str>,
    expected_name: Option<&str>,
    now_unix_s: u64,
) -> Result<Zeroizing<Vec<u8>>, CredError> {
    let policy = CredUnsealPolicy {
        expected_unit,
        require_unit_binding: expected_unit.is_some(),
        expected_name,
        require_cred_name: false,
        now_unix_s,
    };
    unseal_cred_v1_with_policy(keypair, blob, &policy)
}

// ---------------------------------------------------------------------------
// LUKS2 PQC Token Helpers (`os-pqc-mlkem1024`)
// ---------------------------------------------------------------------------

/// Seal a LUKS2 volume passphrase into an `"os-pqc-mlkem1024"` LUKS2 JSON token.
///
/// Embeds a canonical unpadded base64url-encoded `OSCR` v1 blob bound to
/// `unit_name = "os-luks2-volume"` (and `cred_name = label` when provided), along with
/// `"type": "os-pqc-mlkem1024"`, `"keyslots": [keyslot_id]`, and `"key_id_hex"`.
pub fn seal_luks2_pqc_token(
    recipient_ek: &[u8],
    keyslot_id: &str,
    volume_passphrase: &[u8],
    label: Option<&str>,
    created_unix_s: u64,
) -> Result<serde_json::Value, CredError> {
    validate_luks2_keyslot_id(keyslot_id)?;
    if volume_passphrase.is_empty() {
        return Err(CredError::InvalidFormat(
            "LUKS2 volume passphrase must not be empty".into(),
        ));
    }
    if let Some(lbl) = label {
        validate_label_str(lbl, MAX_CRED_NAME_LEN, "label")?;
    }

    let opts = CredSealOptions {
        scope: CredKeyScope::Host,
        unit_name: Some(LUKS2_PQC_UNIT_NAME),
        cred_name: label,
        created_unix_s,
        not_after_unix_s: None,
    };
    let cred_blob = seal_cred_v1(recipient_ek, volume_passphrase, &opts)?;
    let key_id_hex = cred_key_id_hex(recipient_ek);
    let cred_b64 = encode_b64url(&cred_blob);

    let mut map = serde_json::Map::new();
    map.insert(
        "type".to_string(),
        serde_json::Value::String(LUKS2_PQC_TOKEN_TYPE.to_string()),
    );
    map.insert(
        "keyslots".to_string(),
        serde_json::Value::Array(vec![serde_json::Value::String(keyslot_id.to_string())]),
    );
    map.insert(
        "key_id_hex".to_string(),
        serde_json::Value::String(key_id_hex),
    );
    if let Some(lbl) = label {
        map.insert(
            "label".to_string(),
            serde_json::Value::String(lbl.to_string()),
        );
    }
    map.insert("cred_b64".to_string(), serde_json::Value::String(cred_b64));
    Ok(serde_json::Value::Object(map))
}

struct ParsedLuks2PqcToken {
    keyslots: Vec<String>,
    key_id: [u8; SHA384_LEN],
    key_id_hex: String,
    label: Option<String>,
    cred_blob: Vec<u8>,
}

fn parse_luks2_pqc_token(token: &serde_json::Value) -> Result<ParsedLuks2PqcToken, CredError> {
    let Some(obj) = token.as_object() else {
        return Err(CredError::InvalidFormat(
            "LUKS2 PQC token must be a JSON object".into(),
        ));
    };

    for key in obj.keys() {
        if !matches!(
            key.as_str(),
            "type" | "keyslots" | "key_id_hex" | "label" | "cred_b64"
        ) {
            return Err(CredError::InvalidFormat(format!(
                "unexpected field '{key}' in LUKS2 PQC token"
            )));
        }
    }

    let Some(tok_type) = obj.get("type").and_then(serde_json::Value::as_str) else {
        return Err(CredError::InvalidFormat(
            "LUKS2 PQC token missing string 'type' field".into(),
        ));
    };
    if tok_type != LUKS2_PQC_TOKEN_TYPE {
        return Err(CredError::InvalidFormat(format!(
            "unsupported LUKS2 PQC token type '{tok_type}': expected '{LUKS2_PQC_TOKEN_TYPE}'"
        )));
    }

    let Some(ks_arr) = obj.get("keyslots").and_then(serde_json::Value::as_array) else {
        return Err(CredError::InvalidFormat(
            "LUKS2 PQC token missing array 'keyslots' field".into(),
        ));
    };
    if ks_arr.is_empty() {
        return Err(CredError::InvalidFormat(
            "LUKS2 PQC token 'keyslots' must not be empty".into(),
        ));
    }
    let mut keyslots = Vec::with_capacity(ks_arr.len());
    for item in ks_arr {
        let Some(id) = item.as_str() else {
            return Err(CredError::InvalidFormat(
                "LUKS2 PQC token 'keyslots' entries must be strings".into(),
            ));
        };
        validate_luks2_keyslot_id(id)?;
        keyslots.push(id.to_string());
    }

    let Some(key_id_hex) = obj.get("key_id_hex").and_then(serde_json::Value::as_str) else {
        return Err(CredError::InvalidFormat(
            "LUKS2 PQC token missing string 'key_id_hex' field".into(),
        ));
    };
    let key_id = decode_hex_lower_exact::<SHA384_LEN>(key_id_hex, "key_id_hex")?;

    let label = match obj.get("label") {
        None => None,
        Some(v) => {
            let Some(s) = v.as_str() else {
                return Err(CredError::InvalidFormat(
                    "LUKS2 PQC token 'label' field must be a string".into(),
                ));
            };
            validate_label_str(s, MAX_CRED_NAME_LEN, "label")?;
            Some(s.to_string())
        }
    };

    let Some(cred_b64) = obj.get("cred_b64").and_then(serde_json::Value::as_str) else {
        return Err(CredError::InvalidFormat(
            "LUKS2 PQC token missing string 'cred_b64' field".into(),
        ));
    };
    let cred_blob = decode_b64url_vec(cred_b64, "cred_b64").map_err(CredError::InvalidFormat)?;

    Ok(ParsedLuks2PqcToken {
        keyslots,
        key_id,
        key_id_hex: key_id_hex.to_string(),
        label,
        cred_blob,
    })
}

/// Inspect an `"os-pqc-mlkem1024"` LUKS2 JSON token without needing private key material
/// (for keyslot discovery and key-ID lookup in `cryptsetup` / `systemd-repart`).
pub fn inspect_luks2_pqc_token(token: &serde_json::Value) -> Result<Luks2PqcTokenInfo, CredError> {
    let parsed = parse_luks2_pqc_token(token)?;
    let metadata = inspect_cred_v1(&parsed.cred_blob)?;
    if !bool::from(parsed.key_id.ct_eq(&metadata.key_id)) {
        return Err(CredError::InvalidFormat(
            "LUKS2 PQC token key_id_hex does not match embedded credential header".into(),
        ));
    }
    if metadata.unit_name.as_deref() != Some(LUKS2_PQC_UNIT_NAME) {
        return Err(CredError::WrongUnit {
            expected: Some(LUKS2_PQC_UNIT_NAME.to_string()),
            actual: metadata.unit_name,
        });
    }
    if metadata.cred_name != parsed.label {
        return Err(CredError::WrongName {
            expected: parsed.label,
            actual: metadata.cred_name,
        });
    }
    Ok(Luks2PqcTokenInfo {
        keyslots: parsed.keyslots,
        key_id_hex: parsed.key_id_hex,
        label: parsed.label,
        metadata,
    })
}

/// Unseal an `"os-pqc-mlkem1024"` LUKS2 JSON token into the zeroizing volume passphrase.
///
/// Fails closed BEFORE decapsulation on malformed token JSON, `key_id_hex` mismatch against
/// embedded header, non-`"os-luks2-volume"` unit binding, tampered/mismatched `label`, expiry,
/// or wrong [`HostCredKeypair`].
pub fn unseal_luks2_pqc_token(
    keypair: &HostCredKeypair,
    token: &serde_json::Value,
    now_unix_s: u64,
) -> Result<Zeroizing<Vec<u8>>, CredError> {
    let parsed = parse_luks2_pqc_token(token)?;
    let meta = inspect_cred_v1(&parsed.cred_blob)?;
    if !bool::from(parsed.key_id.ct_eq(&meta.key_id)) {
        return Err(CredError::InvalidFormat(
            "LUKS2 PQC token key_id_hex does not match embedded credential header".into(),
        ));
    }
    if meta.unit_name.as_deref() != Some(LUKS2_PQC_UNIT_NAME) {
        return Err(CredError::WrongUnit {
            expected: Some(LUKS2_PQC_UNIT_NAME.to_string()),
            actual: meta.unit_name,
        });
    }
    if meta.cred_name != parsed.label {
        return Err(CredError::WrongName {
            expected: parsed.label,
            actual: meta.cred_name,
        });
    }

    let policy = CredUnsealPolicy {
        expected_unit: Some(LUKS2_PQC_UNIT_NAME),
        require_unit_binding: true,
        expected_name: parsed.label.as_deref(),
        require_cred_name: parsed.label.is_some(),
        now_unix_s,
    };
    let passphrase = unseal_cred_v1_with_policy(keypair, &parsed.cred_blob, &policy)?;
    if passphrase.is_empty() {
        return Err(CredError::InvalidFormat(
            "unsealed LUKS2 volume passphrase must not be empty".into(),
        ));
    }
    Ok(passphrase)
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    fn deterministic_keypair(fill: u8, scope: CredKeyScope) -> HostCredKeypair {
        HostCredKeypair::from_seed(&[fill; ML_KEM_1024_SEED_LEN], scope, 1_700_000_000)
    }

    #[test]
    fn keypair_generate_json_and_public_key_roundtrip() {
        let kp = HostCredKeypair::generate()
            .unwrap()
            .with_created_unix_s(1_735_000_000);
        assert_eq!(kp.scope(), CredKeyScope::Host);
        assert_eq!(kp.created_unix_s(), 1_735_000_000);
        assert_eq!(kp.encapsulation_key().len(), ML_KEM_1024_PUBLIC_KEY_LEN);
        assert_eq!(kp.key_id_hex().len(), SHA384_LEN * 2);
        assert_eq!(
            kp.key_id_hex(),
            crate::key_id_hex(CRED_KEY_ID_ALG, kp.encapsulation_key())
        );

        // Debug output MUST redact the private seed.
        let dbg = format!("{kp:?}");
        assert!(dbg.contains("<redacted>"), "debug output: {dbg}");

        // Private key JSON round-trip.
        let key_json = kp.to_json_file().unwrap();
        let parsed_kp = HostCredKeypair::from_json_file(&key_json).unwrap();
        assert_eq!(parsed_kp.encapsulation_key(), kp.encapsulation_key());
        assert_eq!(parsed_kp.key_id(), kp.key_id());
        assert_eq!(parsed_kp.scope(), CredKeyScope::Host);
        assert_eq!(parsed_kp.created_unix_s(), 1_735_000_000);

        // Public key JSON has NO private seed and round-trips through HostCredPublicKey.
        let pub_json = kp.public_json().unwrap();
        assert!(!pub_json.contains("ml_kem_1024_seed_b64"));
        let parsed_pub = HostCredPublicKey::from_json_file(&pub_json).unwrap();
        assert_eq!(parsed_pub.encapsulation_key(), kp.encapsulation_key());
        assert_eq!(parsed_pub.key_id(), kp.key_id());
        assert_eq!(parsed_pub.scope(), CredKeyScope::Host);

        // Strict public key parser rejects private key JSON (deny_unknown_fields).
        assert!(matches!(
            HostCredPublicKey::from_json_file(&key_json),
            Err(CredError::InvalidFormat(_))
        ));

        // Convenience loader accepts both .pub and .key JSON files.
        let from_key = HostCredPublicKey::from_pub_or_key_json(&key_json).unwrap();
        assert_eq!(from_key, parsed_pub);
        let from_pub = HostCredPublicKey::from_pub_or_key_json(&pub_json).unwrap();
        assert_eq!(from_pub, parsed_pub);

        // Tampered key_id_hex in key JSON is rejected.
        let bad_kid_json = key_json.replacen(&kp.key_id_hex(), &"00".repeat(SHA384_LEN), 1);
        assert!(matches!(
            HostCredKeypair::from_json_file(&bad_kid_json),
            Err(CredError::InvalidFormat(_))
        ));
    }

    #[test]
    fn seal_unseal_roundtrip_and_wire_layout() {
        let kp = deterministic_keypair(0x11, CredKeyScope::Host);
        let plaintext = b"super-secret-database-password\n";
        let opts = CredSealOptions {
            scope: CredKeyScope::Host,
            unit_name: Some("demo.service"),
            cred_name: Some("db-pass"),
            created_unix_s: 1_700_000_000,
            not_after_unix_s: Some(1_700_003_600),
        };

        let blob = seal_cred_v1(kp.encapsulation_key(), plaintext, &opts).unwrap();

        // Exact wire layout verification matching #1465 / #1471.
        assert_eq!(&blob[0..4], b"OSCR");
        assert_eq!(u16::from_be_bytes([blob[4], blob[5]]), 1);
        assert_eq!(
            u16::from_be_bytes([blob[6], blob[7]]),
            CRED_FLAG_HAS_NOT_AFTER | CRED_FLAG_HAS_UNIT_BINDING | CRED_FLAG_HAS_CRED_NAME
        );
        assert_eq!(blob[8], CRED_KEM_ALG_ML_KEM_1024);
        assert_eq!(blob[9], CRED_KDF_ALG_HKDF_SHA384);
        assert_eq!(blob[10], CRED_AEAD_ALG_AES_256_GCM);
        assert_eq!(blob[11], CredKeyScope::Host.as_u8());
        assert_eq!(&blob[12..60], kp.key_id().as_slice());
        assert_eq!(
            u64::from_be_bytes(blob[60..68].try_into().unwrap()),
            1_700_000_000
        );
        assert_eq!(
            u64::from_be_bytes(blob[68..76].try_into().unwrap()),
            1_700_003_600
        );
        assert_eq!(
            u16::from_be_bytes([blob[76], blob[77]]) as usize,
            "demo.service".len()
        );
        assert_eq!(
            u16::from_be_bytes([blob[78], blob[79]]) as usize,
            "db-pass".len()
        );
        assert_eq!(&blob[80..80 + "demo.service".len()], b"demo.service");
        assert_eq!(
            &blob[80 + "demo.service".len()..80 + "demo.service".len() + "db-pass".len()],
            b"db-pass"
        );
        let expected_len = CRED_FIXED_HEADER_LEN
            + "demo.service".len()
            + "db-pass".len()
            + ML_KEM_1024_CIPHERTEXT_LEN
            + AES_GCM_NONCE_LEN
            + 4
            + plaintext.len()
            + AES_GCM_TAG_LEN;
        assert_eq!(blob.len(), expected_len);

        // inspect_cred_v1 works without private key.
        let meta = inspect_cred_v1(&blob).unwrap();
        assert_eq!(meta.version, 1);
        assert_eq!(meta.scope, CredKeyScope::Host);
        assert_eq!(meta.key_id, *kp.key_id());
        assert_eq!(meta.key_id_hex, kp.key_id_hex());
        assert_eq!(meta.created_unix_s, 1_700_000_000);
        assert_eq!(meta.not_after_unix_s, Some(1_700_003_600));
        assert_eq!(meta.unit_name.as_deref(), Some("demo.service"));
        assert_eq!(meta.cred_name.as_deref(), Some("db-pass"));
        assert_eq!(meta.plaintext_len, plaintext.len());
        assert!(!meta.is_expired(1_700_003_600));
        assert!(meta.is_expired(1_700_003_601));
        assert!(meta.is_expired(0));

        // Exact boundary timestamp (now == not_after) succeeds.
        let pt = unseal_cred_v1(
            &kp,
            &blob,
            Some("demo.service"),
            Some("db-pass"),
            1_700_003_600,
        )
        .unwrap();
        assert_eq!(pt.as_slice(), plaintext);

        // Empty plaintext + unbound unit/name + no expiry also round-trips.
        let unbound_opts = CredSealOptions {
            scope: CredKeyScope::Org,
            unit_name: None,
            cred_name: None,
            created_unix_s: 1_700_000_000,
            not_after_unix_s: None,
        };
        let empty_blob = seal_cred_v1(kp.encapsulation_key(), b"", &unbound_opts).unwrap();
        assert_eq!(empty_blob.len(), CRED_MIN_BLOB_LEN);
        let empty_pt = unseal_cred_v1(&kp, &empty_blob, None, None, 0).unwrap();
        assert!(empty_pt.is_empty());
    }

    #[test]
    fn fail_closed_checks_fire_before_decapsulation() {
        let kp = deterministic_keypair(0x22, CredKeyScope::Host);
        let other_kp = deterministic_keypair(0x33, CredKeyScope::Host);
        let opts = CredSealOptions {
            scope: CredKeyScope::Host,
            unit_name: Some("svc-a.service"),
            cred_name: Some("api-token"),
            created_unix_s: 1_000,
            not_after_unix_s: Some(2_000),
        };
        let blob = seal_cred_v1(kp.encapsulation_key(), b"secret", &opts).unwrap();

        let assert_no_decaps = |kp_ref: &HostCredKeypair,
                                blob_ref: &[u8],
                                policy: &CredUnsealPolicy<'_>|
         -> CredError {
            let called = AtomicBool::new(false);
            let err = unseal_cred_v1_inner(kp_ref, blob_ref, policy, |_| {
                called.store(true, Ordering::SeqCst);
                panic!("ML-KEM-1024 decapsulation MUST NOT run before metadata/policy checks");
            })
            .unwrap_err();
            assert!(!called.load(Ordering::SeqCst));
            err
        };

        // Wrong unit rejected BEFORE decapsulation.
        let err = assert_no_decaps(
            &kp,
            &blob,
            &CredUnsealPolicy {
                expected_unit: Some("svc-b.service"),
                require_unit_binding: true,
                expected_name: Some("api-token"),
                require_cred_name: false,
                now_unix_s: 1_500,
            },
        );
        assert!(matches!(err, CredError::WrongUnit { .. }), "got {err:?}");

        // Unit-bound blob with expected_unit=None rejected BEFORE decapsulation.
        let err = assert_no_decaps(
            &kp,
            &blob,
            &CredUnsealPolicy {
                expected_unit: None,
                require_unit_binding: false,
                expected_name: Some("api-token"),
                require_cred_name: false,
                now_unix_s: 1_500,
            },
        );
        assert!(matches!(err, CredError::WrongUnit { .. }), "got {err:?}");

        // Wrong cred_name rejected BEFORE decapsulation.
        let err = assert_no_decaps(
            &kp,
            &blob,
            &CredUnsealPolicy {
                expected_unit: Some("svc-a.service"),
                require_unit_binding: true,
                expected_name: Some("wrong-name"),
                require_cred_name: false,
                now_unix_s: 1_500,
            },
        );
        assert!(matches!(err, CredError::WrongName { .. }), "got {err:?}");

        // Expired timestamp rejected BEFORE decapsulation.
        let err = assert_no_decaps(
            &kp,
            &blob,
            &CredUnsealPolicy {
                expected_unit: Some("svc-a.service"),
                require_unit_binding: true,
                expected_name: Some("api-token"),
                require_cred_name: false,
                now_unix_s: 2_001,
            },
        );
        assert_eq!(
            err,
            CredError::Expired {
                not_after_unix_s: 2_000,
                now_unix_s: 2_001,
            }
        );

        // Zero clock rejected fail-closed when HAS_NOT_AFTER is set.
        let err = assert_no_decaps(
            &kp,
            &blob,
            &CredUnsealPolicy {
                expected_unit: Some("svc-a.service"),
                require_unit_binding: true,
                expected_name: Some("api-token"),
                require_cred_name: false,
                now_unix_s: 0,
            },
        );
        assert_eq!(
            err,
            CredError::Expired {
                not_after_unix_s: 2_000,
                now_unix_s: 0,
            }
        );

        // Wrong keypair rejected BEFORE decapsulation (KeyMismatch).
        let err = assert_no_decaps(
            &other_kp,
            &blob,
            &CredUnsealPolicy {
                expected_unit: Some("svc-a.service"),
                require_unit_binding: true,
                expected_name: Some("api-token"),
                require_cred_name: false,
                now_unix_s: 1_500,
            },
        );
        assert!(matches!(err, CredError::KeyMismatch { .. }), "got {err:?}");

        // Unbound blob rejected when expected_unit is Some via unseal_cred_v1.
        let unbound = seal_cred_v1(
            kp.encapsulation_key(),
            b"unbound",
            &CredSealOptions {
                scope: CredKeyScope::Host,
                unit_name: None,
                cred_name: None,
                created_unix_s: 1_000,
                not_after_unix_s: None,
            },
        )
        .unwrap();
        assert!(matches!(
            unseal_cred_v1(&kp, &unbound, Some("svc-a.service"), None, 1_500),
            Err(CredError::WrongUnit { .. })
        ));
    }

    #[test]
    fn single_byte_flips_in_all_regions_are_rejected() {
        let kp = deterministic_keypair(0x44, CredKeyScope::Host);
        let opts = CredSealOptions {
            scope: CredKeyScope::Host,
            unit_name: Some("demo.service"),
            cred_name: Some("secret"),
            created_unix_s: 1_700_000_000,
            not_after_unix_s: Some(1_700_010_000),
        };
        let blob = seal_cred_v1(kp.encapsulation_key(), b"top-secret-payload", &opts).unwrap();
        let unit_off = CRED_FIXED_HEADER_LEN;
        let name_off = unit_off + "demo.service".len();
        let kem_ct_off = name_off + "secret".len();
        let nonce_off = kem_ct_off + ML_KEM_1024_CIPHERTEXT_LEN;
        let ct_off = nonce_off + AES_GCM_NONCE_LEN + 4;
        let tag_off = blob.len() - 1;

        // 1. Flip key_scope (1 -> 2): valid parse, fails AAD/HKDF -> AuthFailed.
        let mut flipped = blob.clone();
        flipped[11] = CredKeyScope::Org.as_u8();
        assert_eq!(
            unseal_cred_v1(&kp, &flipped, Some("demo.service"), Some("secret"), 1_700_001_000),
            Err(CredError::AuthFailed)
        );

        // 2. Flip created_unix_s in header -> AuthFailed.
        let mut flipped = blob.clone();
        flipped[67] ^= 0x01;
        assert_eq!(
            unseal_cred_v1(&kp, &flipped, Some("demo.service"), Some("secret"), 1_700_001_000),
            Err(CredError::AuthFailed)
        );

        // 3. Flip not_after_unix_s in header (still in future) -> AuthFailed.
        let mut flipped = blob.clone();
        flipped[75] ^= 0x01;
        assert_eq!(
            unseal_cred_v1(&kp, &flipped, Some("demo.service"), Some("secret"), 1_700_001_000),
            Err(CredError::AuthFailed)
        );

        // 4. Flip unit_name byte -> WrongUnit for original unit, AND AuthFailed even if attacker
        //    passes the tampered unit name as expected_unit!
        let mut flipped = blob.clone();
        flipped[unit_off] ^= 0x01; // 'd' -> 'e' ("eemo.service")
        assert!(matches!(
            unseal_cred_v1(&kp, &flipped, Some("demo.service"), Some("secret"), 1_700_001_000),
            Err(CredError::WrongUnit { .. })
        ));
        assert_eq!(
            unseal_cred_v1(&kp, &flipped, Some("eemo.service"), Some("secret"), 1_700_001_000),
            Err(CredError::AuthFailed)
        );

        // 5. Flip cred_name byte -> WrongName for original name, AND AuthFailed for tampered name.
        let mut flipped = blob.clone();
        flipped[name_off] ^= 0x01; // 's' -> 'r' ("recret")
        assert!(matches!(
            unseal_cred_v1(&kp, &flipped, Some("demo.service"), Some("secret"), 1_700_001_000),
            Err(CredError::WrongName { .. })
        ));
        assert_eq!(
            unseal_cred_v1(&kp, &flipped, Some("demo.service"), Some("recret"), 1_700_001_000),
            Err(CredError::AuthFailed)
        );

        // 6. Flip kem_ct byte -> AuthFailed.
        let mut flipped = blob.clone();
        flipped[kem_ct_off + 42] ^= 0x80;
        assert_eq!(
            unseal_cred_v1(&kp, &flipped, Some("demo.service"), Some("secret"), 1_700_001_000),
            Err(CredError::AuthFailed)
        );

        // 7. Flip nonce byte -> AuthFailed.
        let mut flipped = blob.clone();
        flipped[nonce_off + 3] ^= 0x04;
        assert_eq!(
            unseal_cred_v1(&kp, &flipped, Some("demo.service"), Some("secret"), 1_700_001_000),
            Err(CredError::AuthFailed)
        );

        // 8. Flip ciphertext body byte -> AuthFailed.
        let mut flipped = blob.clone();
        flipped[ct_off] ^= 0x01;
        assert_eq!(
            unseal_cred_v1(&kp, &flipped, Some("demo.service"), Some("secret"), 1_700_001_000),
            Err(CredError::AuthFailed)
        );

        // 9. Flip GCM authentication tag byte -> AuthFailed.
        let mut flipped = blob.clone();
        flipped[tag_off] ^= 0x01;
        assert_eq!(
            unseal_cred_v1(&kp, &flipped, Some("demo.service"), Some("secret"), 1_700_001_000),
            Err(CredError::AuthFailed)
        );
    }

    #[test]
    fn malformed_headers_unknown_flags_and_trailing_bytes_rejected() {
        let kp = deterministic_keypair(0x55, CredKeyScope::Custom);
        let opts = CredSealOptions {
            scope: CredKeyScope::Custom,
            unit_name: None,
            cred_name: None,
            created_unix_s: 100,
            not_after_unix_s: None,
        };
        let blob = seal_cred_v1(kp.encapsulation_key(), b"hello", &opts).unwrap();

        // Bad magic.
        let mut bad = blob.clone();
        bad[0] = b'X';
        assert!(matches!(inspect_cred_v1(&bad), Err(CredError::InvalidFormat(_))));

        // Unsupported version.
        let mut bad = blob.clone();
        bad[4..6].copy_from_slice(&2u16.to_be_bytes());
        assert_eq!(inspect_cred_v1(&bad), Err(CredError::UnsupportedVersion(2)));

        // Unknown flag bit.
        let mut bad = blob.clone();
        bad[6..8].copy_from_slice(&(1u16 << 3).to_be_bytes());
        assert!(matches!(inspect_cred_v1(&bad), Err(CredError::InvalidFormat(_))));

        // Unknown kem_alg / kdf_alg / aead_alg / key_scope.
        for (offset, bad_val) in [(8, 2), (9, 2), (10, 2), (11, 0), (11, 4)] {
            let mut bad = blob.clone();
            bad[offset] = bad_val;
            assert!(
                matches!(inspect_cred_v1(&bad), Err(CredError::InvalidFormat(_))),
                "offset {offset} = {bad_val} should fail"
            );
        }

        // HAS_NOT_AFTER clear but not_after_unix_s non-zero.
        let mut bad = blob.clone();
        bad[68..76].copy_from_slice(&999u64.to_be_bytes());
        assert!(matches!(inspect_cred_v1(&bad), Err(CredError::InvalidFormat(_))));

        // Trailing byte rejected.
        let mut trailing = blob.clone();
        trailing.push(0x00);
        assert!(matches!(
            inspect_cred_v1(&trailing),
            Err(CredError::InvalidFormat(_))
        ));
        assert!(matches!(
            unseal_cred_v1(&kp, &trailing, None, None, 100),
            Err(CredError::InvalidFormat(_))
        ));

        // Truncated blob rejected.
        assert!(matches!(
            inspect_cred_v1(&blob[..blob.len() - 1]),
            Err(CredError::InvalidFormat(_))
        ));

        // Seal rejects empty unit_name/cred_name when Some, not_after=Some(0), and oversized plaintext.
        assert!(matches!(
            seal_cred_v1(
                kp.encapsulation_key(),
                b"x",
                &CredSealOptions {
                    scope: CredKeyScope::Host,
                    unit_name: Some(""),
                    cred_name: None,
                    created_unix_s: 0,
                    not_after_unix_s: None,
                },
            ),
            Err(CredError::InvalidFormat(_))
        ));
        assert!(matches!(
            seal_cred_v1(
                kp.encapsulation_key(),
                b"x",
                &CredSealOptions {
                    scope: CredKeyScope::Host,
                    unit_name: None,
                    cred_name: None,
                    created_unix_s: 0,
                    not_after_unix_s: Some(0),
                },
            ),
            Err(CredError::InvalidFormat(_))
        ));
        let oversized = vec![0u8; MAX_CRED_PLAINTEXT_BYTES + 1];
        assert!(matches!(
            seal_cred_v1(kp.encapsulation_key(), &oversized, &opts),
            Err(CredError::InvalidFormat(_))
        ));

        // Invalid ML-KEM-1024 encapsulation key (wrong length and FIPS 203 modulus violation).
        assert!(matches!(
            seal_cred_v1(&[0u8; 100], b"x", &opts),
            Err(CredError::CryptoError(_))
        ));
        assert!(matches!(
            seal_cred_v1(&[0xffu8; ML_KEM_1024_PUBLIC_KEY_LEN], b"x", &opts),
            Err(CredError::CryptoError(_))
        ));
        assert!(matches!(
            HostCredPublicKey::from_encapsulation_key(
                &[0xffu8; ML_KEM_1024_PUBLIC_KEY_LEN],
                CredKeyScope::Host,
                0,
            ),
            Err(CredError::CryptoError(_))
        ));

        // Flag / length consistency and UTF-8 / control-char checks.
        let named_blob = seal_cred_v1(
            kp.encapsulation_key(),
            b"abc",
            &CredSealOptions {
                scope: CredKeyScope::Host,
                unit_name: Some("demo.service"),
                cred_name: Some("db-pass"),
                created_unix_s: 100,
                not_after_unix_s: Some(200),
            },
        )
        .unwrap();

        // Invalid UTF-8 in unit_name.
        let mut bad_utf8 = named_blob.clone();
        bad_utf8[CRED_FIXED_HEADER_LEN] = 0xff;
        assert!(matches!(
            inspect_cred_v1(&bad_utf8),
            Err(CredError::InvalidFormat(_))
        ));

        // NUL byte in unit_name.
        let mut bad_nul = named_blob.clone();
        bad_nul[CRED_FIXED_HEADER_LEN] = 0x00;
        assert!(matches!(
            inspect_cred_v1(&bad_nul),
            Err(CredError::InvalidFormat(_))
        ));

        // Invalid UTF-8 in cred_name.
        let mut bad_name_utf8 = named_blob.clone();
        bad_name_utf8[CRED_FIXED_HEADER_LEN + "demo.service".len()] = 0xff;
        assert!(matches!(
            inspect_cred_v1(&bad_name_utf8),
            Err(CredError::InvalidFormat(_))
        ));

        // HAS_NOT_AFTER set but not_after == 0.
        let mut bad_exp = named_blob.clone();
        bad_exp[68..76].copy_from_slice(&0u64.to_be_bytes());
        assert!(matches!(
            inspect_cred_v1(&bad_exp),
            Err(CredError::InvalidFormat(_))
        ));

        // HAS_UNIT_BINDING clear while unit_len > 0.
        let mut bad_flags = named_blob.clone();
        let cleared_unit = CRED_FLAG_HAS_NOT_AFTER | CRED_FLAG_HAS_CRED_NAME;
        bad_flags[6..8].copy_from_slice(&cleared_unit.to_be_bytes());
        assert!(matches!(
            inspect_cred_v1(&bad_flags),
            Err(CredError::InvalidFormat(_))
        ));

        // ct_len < 16 rejected.
        let ct_len_off = CRED_FIXED_HEADER_LEN
            + "demo.service".len()
            + "db-pass".len()
            + ML_KEM_1024_CIPHERTEXT_LEN
            + AES_GCM_NONCE_LEN;
        let mut bad_ct_len = named_blob.clone();
        bad_ct_len[ct_len_off..ct_len_off + 4].copy_from_slice(&15u32.to_be_bytes());
        assert!(matches!(
            inspect_cred_v1(&bad_ct_len),
            Err(CredError::InvalidFormat(_))
        ));
    }

    #[test]
    fn unseal_policy_optional_cred_name_and_require_flags() {
        let kp = deterministic_keypair(0x88, CredKeyScope::Host);
        // Unit-bound blob WITHOUT cred_name (common for `systemd-creds encrypt --unit=foo.service`).
        let blob = seal_cred_v1(
            kp.encapsulation_key(),
            b"unit-only-secret",
            &CredSealOptions {
                scope: CredKeyScope::Host,
                unit_name: Some("foo.service"),
                cred_name: None,
                created_unix_s: 100,
                not_after_unix_s: None,
            },
        )
        .unwrap();

        // unseal_cred_v1 allows expected_name=Some("db-pass") when blob has no cred_name.
        let pt = unseal_cred_v1(&kp, &blob, Some("foo.service"), Some("db-pass"), 150).unwrap();
        assert_eq!(pt.as_slice(), b"unit-only-secret");

        // Strict policy with require_cred_name=true rejects blob without cred_name.
        let strict = CredUnsealPolicy {
            expected_unit: Some("foo.service"),
            require_unit_binding: true,
            expected_name: Some("db-pass"),
            require_cred_name: true,
            now_unix_s: 150,
        };
        assert!(matches!(
            unseal_cred_v1_with_policy(&kp, &blob, &strict),
            Err(CredError::WrongName { .. })
        ));

        // Relaxed policy with require_unit_binding=false allows an unbound blob even if
        // expected_unit is Some.
        let unbound = seal_cred_v1(
            kp.encapsulation_key(),
            b"global-secret",
            &CredSealOptions {
                scope: CredKeyScope::Host,
                unit_name: None,
                cred_name: None,
                created_unix_s: 100,
                not_after_unix_s: None,
            },
        )
        .unwrap();
        let relaxed = CredUnsealPolicy {
            expected_unit: Some("foo.service"),
            require_unit_binding: false,
            expected_name: None,
            require_cred_name: false,
            now_unix_s: 150,
        };
        let pt2 = unseal_cred_v1_with_policy(&kp, &unbound, &relaxed).unwrap();
        assert_eq!(pt2.as_slice(), b"global-secret");
    }

    #[test]
    fn luks2_pqc_token_roundtrip_and_tamper_rejection() {
        let kp = deterministic_keypair(0x66, CredKeyScope::Host);
        let wrong_kp = deterministic_keypair(0x77, CredKeyScope::Host);
        let passphrase = [0xa5u8; 32];

        // Round-trip with label.
        let token = seal_luks2_pqc_token(
            kp.encapsulation_key(),
            "0",
            &passphrase,
            Some("var"),
            1_700_000_000,
        )
        .unwrap();
        assert_eq!(token["type"], LUKS2_PQC_TOKEN_TYPE);
        assert_eq!(token["keyslots"], serde_json::json!(["0"]));
        assert_eq!(token["key_id_hex"], kp.key_id_hex());
        assert_eq!(token["label"], "var");

        let info = inspect_luks2_pqc_token(&token).unwrap();
        assert_eq!(info.keyslots, vec!["0"]);
        assert_eq!(info.key_id_hex, kp.key_id_hex());
        assert_eq!(info.label.as_deref(), Some("var"));
        assert_eq!(info.metadata.unit_name.as_deref(), Some(LUKS2_PQC_UNIT_NAME));
        assert_eq!(info.metadata.cred_name.as_deref(), Some("var"));

        let recovered = unseal_luks2_pqc_token(&kp, &token, 1_700_000_500).unwrap();
        assert_eq!(recovered.as_slice(), &passphrase);

        // Wrong keypair rejected with KeyMismatch.
        assert!(matches!(
            unseal_luks2_pqc_token(&wrong_kp, &token, 1_700_000_500),
            Err(CredError::KeyMismatch { .. })
        ));

        // Stripping or altering "label" in JSON is rejected with WrongName.
        let mut stripped = token.clone();
        stripped.as_object_mut().unwrap().remove("label");
        assert!(matches!(
            unseal_luks2_pqc_token(&kp, &stripped, 1_700_000_500),
            Err(CredError::WrongName { .. })
        ));
        let mut altered_label = token.clone();
        altered_label["label"] = serde_json::json!("home");
        assert!(matches!(
            unseal_luks2_pqc_token(&kp, &altered_label, 1_700_000_500),
            Err(CredError::WrongName { .. })
        ));

        // Substituting a normal service .cred blob fails WrongUnit!
        let svc_blob = seal_cred_v1(
            kp.encapsulation_key(),
            &passphrase,
            &CredSealOptions {
                scope: CredKeyScope::Host,
                unit_name: Some("demo.service"),
                cred_name: Some("var"),
                created_unix_s: 1_700_000_000,
                not_after_unix_s: None,
            },
        )
        .unwrap();
        let mut cross_domain = token.clone();
        cross_domain["cred_b64"] = serde_json::json!(encode_b64url(&svc_blob));
        assert!(matches!(
            unseal_luks2_pqc_token(&kp, &cross_domain, 1_700_000_500),
            Err(CredError::WrongUnit { .. })
        ));

        // Round-trip without label.
        let unlabeled = seal_luks2_pqc_token(
            kp.encapsulation_key(),
            "1",
            b"another-passphrase",
            None,
            1_700_000_000,
        )
        .unwrap();
        assert!(unlabeled.get("label").is_none());
        let recovered2 = unseal_luks2_pqc_token(&kp, &unlabeled, 1_700_000_500).unwrap();
        assert_eq!(recovered2.as_slice(), b"another-passphrase");

        // Invalid keyslot IDs (leading zero, non-numeric, empty) rejected.
        for bad_slot in ["", "00", "abc", "-1"] {
            assert!(matches!(
                seal_luks2_pqc_token(kp.encapsulation_key(), bad_slot, b"pw", None, 100),
                Err(CredError::InvalidFormat(_))
            ));
        }
    }
}
