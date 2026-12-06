//! Shared native-only Wave E volume encryption resolver for `os-nbd`, `os-csi`, and
//! `containerd-shim-os` (NEVER compiled for `wasm32`).
//!
//! Responsibilities:
//! - Load node / Service Account `ML-KEM-1024` + `ML-DSA-87` key bundles from disk while strictly
//!   enforcing owner-only (`0600` / `0400`, regular file, `O_NOFOLLOW`) permissions on Unix.
//! - Fetch and validate `GET /api/volumes/members-keys?volume=<id>` (wrapping DEKs strictly to
//!   active `members`, verifying active and historical `active: false` granter signatures via
//!   `granters` + `members`).
//! - Fetch `GetDekWraps`, verify granter `ML-DSA-87` signatures BEFORE decapsulation via
//!   `pqc_auth::unwrap_volume_dek_v2`, open `COWK` v2 `LineageKeyring`, and construct
//!   `VolumeCryptoContext` — failing closed with `Errno::EACCES` on any missing/invalid key.
//! - Enforce explicit read-only `public_unencrypted` opt-in (`rootflags=public_unencrypted,ro` /
//!   immutable signed sysroots), refusing RW or non-opted-in unencrypted mounts.
//! - Handle `rekey_required` (HTTP 412 `ESTALE`) cleanly on RW consumers by rotating the key epoch
//!   via `RotateKeyEpoch` when authorized, or returning `ERRNO_REKEY_REQUIRED` (`Errno::ESTALE`).

use abi::Errno;
use abi::remote_volume::Fence;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use cowtree::{
    ERRNO_REKEY_REQUIRED, KEY_EPOCH_INITIAL, KeyEpochUpdate, LineageKeyring, StoredDekWrap,
    VolumeCryptoContext, VolumeDek, VolumeEncryptionMeta, VolumeEncryptionMode, VolumeHead,
    VolumeId, is_encrypted_envelope, lineage_id_to_hex,
};
use os_cowfs::{RemoteVolumeStore, RemoteVolumeTransport};
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Maximum size of a native node/SA key bundle file (`256 KiB`).
const MAX_KEY_BUNDLE_BYTES: usize = 256 * 1024;
/// Maximum size of a local `0600` `KeyEpochUpdate` wrap manifest or sealed keyring (`4 MiB`).
const MAX_LOCAL_WRAP_FILE_BYTES: usize = 4 * 1024 * 1024;
/// Maximum size of a `GET /api/volumes/members-keys` response body (`4 MiB`).
const MAX_MEMBERS_KEYS_BYTES: usize = 4 * 1024 * 1024;

/// Native node / Service Account `ML-KEM-1024` + `ML-DSA-87` key bundle, zeroized on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct NativeVolumeKeyBundle {
    kem_seed: [u8; pqc_auth::ML_KEM_1024_SEED_LEN],
    dsa_seed: [u8; pqc_auth::ML_DSA_87_SEED_LEN],
    #[zeroize(skip)]
    kem_pk: Vec<u8>,
    #[zeroize(skip)]
    dsa_pk: Vec<u8>,
    #[zeroize(skip)]
    kem_kid_hex: String,
    #[zeroize(skip)]
    dsa_kid_hex: String,
}

impl fmt::Debug for NativeVolumeKeyBundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NativeVolumeKeyBundle")
            .field("kem_kid_hex", &self.kem_kid_hex)
            .field("dsa_kid_hex", &self.dsa_kid_hex)
            .field("kem_seed", &"<redacted>")
            .field("dsa_seed", &"<redacted>")
            .finish()
    }
}

impl NativeVolumeKeyBundle {
    /// Construct from raw FIPS 203 `ML-KEM-1024` (64B) and FIPS 204 `ML-DSA-87` (32B) seeds.
    pub fn from_seeds(
        kem_seed: [u8; pqc_auth::ML_KEM_1024_SEED_LEN],
        dsa_seed: [u8; pqc_auth::ML_DSA_87_SEED_LEN],
    ) -> Self {
        let kem_pk = pqc_auth::ml_kem_1024_public_from_seed(&kem_seed);
        let dsa_pk = pqc_auth::ml_dsa_87_public_from_seed(&dsa_seed);
        let kem_kid_hex = pqc_auth::volume_key_id_hex(&kem_pk);
        let dsa_kid_hex = pqc_auth::volume_key_id_hex(&dsa_pk);
        Self {
            kem_seed,
            dsa_seed,
            kem_pk,
            dsa_pk,
            kem_kid_hex,
            dsa_kid_hex,
        }
    }

    /// Generate a fresh CSPRNG `ML-KEM-1024` + `ML-DSA-87` key bundle.
    pub fn generate() -> Result<Self, Errno> {
        let kp = pqc_auth::generate_sa_keypair().map_err(|_| Errno::EIO)?;
        Self::from_json_bytes(&serde_json::to_vec(&kp).map_err(|_| Errno::EIO)?)
    }

    /// Load a key bundle from disk, strictly enforcing Unix `0600` / `0400` permissions, regular
    /// file type, and `O_NOFOLLOW` (rejecting symlinks and group/world-accessible key files with
    /// `Errno::EACCES`).
    pub fn load_from_file_0600(path: &Path) -> Result<Self, Errno> {
        let raw = read_private_file_0600(path)?;
        Self::from_json_bytes(&raw)
    }

    /// Parse either an `iamctl` / `pqc_auth::SaGeneratedKeypair` JSON bundle or a direct
    /// `{ ml_kem_1024_seed_b64, ml_dsa_87_seed_b64 }` JSON bundle, verifying any declared public
    /// keys match the expanded seeds in constant time.
    pub fn from_json_bytes(raw: &[u8]) -> Result<Self, Errno> {
        let text = Zeroizing::new(String::from_utf8(raw.to_vec()).map_err(|_| Errno::EACCES)?);
        let val: serde_json::Value = serde_json::from_str(&text).map_err(|_| Errno::EACCES)?;
        let (kem_seed_b64, dsa_seed_b64, exp_kem_pk, exp_dsa_pk) =
            if let Some(priv_jwk) = val.get("private_jwk") {
                (
                    val.get("kem_seed_b64")
                        .and_then(serde_json::Value::as_str)
                        .ok_or(Errno::EACCES)?,
                    priv_jwk
                        .get("priv")
                        .and_then(serde_json::Value::as_str)
                        .ok_or(Errno::EACCES)?,
                    val.get("kem_public_key_b64")
                        .and_then(serde_json::Value::as_str),
                    priv_jwk.get("pub").and_then(serde_json::Value::as_str),
                )
            } else {
                (
                    val.get("ml_kem_1024_seed_b64")
                        .or_else(|| val.get("kem_seed_b64"))
                        .and_then(serde_json::Value::as_str)
                        .ok_or(Errno::EACCES)?,
                    val.get("ml_dsa_87_seed_b64")
                        .or_else(|| val.get("dsa_seed_b64"))
                        .and_then(serde_json::Value::as_str)
                        .ok_or(Errno::EACCES)?,
                    val.get("ml_kem_1024_pk_b64")
                        .or_else(|| val.get("kem_public_key_b64"))
                        .and_then(serde_json::Value::as_str),
                    val.get("ml_dsa_87_pk_b64")
                        .or_else(|| val.get("dsa_public_key_b64"))
                        .and_then(serde_json::Value::as_str),
                )
            };

        let kem_vec = decode_b64url_exact(kem_seed_b64, pqc_auth::ML_KEM_1024_SEED_LEN)?;
        let dsa_vec = decode_b64url_exact(dsa_seed_b64, pqc_auth::ML_DSA_87_SEED_LEN)?;
        let mut kem_seed = Zeroizing::new([0u8; pqc_auth::ML_KEM_1024_SEED_LEN]);
        let mut dsa_seed = Zeroizing::new([0u8; pqc_auth::ML_DSA_87_SEED_LEN]);
        kem_seed.copy_from_slice(&kem_vec);
        dsa_seed.copy_from_slice(&dsa_vec);

        let bundle = Self::from_seeds(*kem_seed, *dsa_seed);
        if let Some(exp) = exp_kem_pk {
            let exp_bytes = decode_b64url_exact(exp, pqc_auth::ML_KEM_1024_PUBLIC_KEY_LEN)?;
            if !ct_eq(&bundle.kem_pk, &exp_bytes) {
                return Err(Errno::EACCES);
            }
        }
        if let Some(exp) = exp_dsa_pk {
            let exp_bytes = decode_b64url_exact(exp, pqc_auth::ML_DSA_87_PUBLIC_KEY_LEN)?;
            if !ct_eq(&bundle.dsa_pk, &exp_bytes) {
                return Err(Errno::EACCES);
            }
        }
        Ok(bundle)
    }

    pub fn kem_pk(&self) -> &[u8] {
        &self.kem_pk
    }

    pub fn dsa_pk(&self) -> &[u8] {
        &self.dsa_pk
    }

    pub fn kem_kid_hex(&self) -> &str {
        &self.kem_kid_hex
    }

    pub fn dsa_kid_hex(&self) -> &str {
        &self.dsa_kid_hex
    }

    pub fn kem_seed(&self) -> &[u8; pqc_auth::ML_KEM_1024_SEED_LEN] {
        &self.kem_seed
    }

    pub fn dsa_seed(&self) -> &[u8; pqc_auth::ML_DSA_87_SEED_LEN] {
        &self.dsa_seed
    }

    /// Build a signed, key-committed `StoredDekWrap` for `recipient_ek`.
    pub fn wrap_dek(
        &self,
        origin_lineage_id: cowtree::LineageId,
        key_epoch: cowtree::KeyEpoch,
        dek: &VolumeDek,
        recipient_ek: &[u8],
    ) -> Result<(StoredDekWrap, String), Errno> {
        let wrap = pqc_auth::wrap_volume_dek_v2(
            origin_lineage_id.as_bytes(),
            key_epoch,
            dek.as_bytes(),
            recipient_ek,
            &self.dsa_seed,
        )
        .map_err(|_| Errno::EINVAL)?;
        let commit = wrap.dek_commit_b64.clone();
        let wrap_json = serde_json::to_string(&wrap).map_err(|_| Errno::EIO)?;
        Ok((
            StoredDekWrap {
                recipient_kid_hex: wrap.recipient_kid_hex,
                granter_kid_hex: wrap.granter_kid_hex,
                origin_lineage_id,
                key_epoch,
                wrap_json,
            },
            commit,
        ))
    }

    /// Verify `expected_granter_vk`'s `ML-DSA-87` signature FIRST and unwrap a [`StoredDekWrap`].
    pub fn unwrap_dek(
        &self,
        stored: &StoredDekWrap,
        expected_lineage: cowtree::LineageId,
        expected_epoch: cowtree::KeyEpoch,
        expected_granter_vk: &[u8],
    ) -> Result<VolumeDek, Errno> {
        stored.validate().map_err(|_| Errno::EACCES)?;
        if stored.origin_lineage_id != expected_lineage
            || stored.key_epoch != expected_epoch
            || stored.recipient_kid_hex != self.kem_kid_hex
        {
            return Err(Errno::EACCES);
        }
        let wrap: pqc_auth::DekWrapV2 =
            serde_json::from_str(&stored.wrap_json).map_err(|_| Errno::EACCES)?;
        if wrap.recipient_kid_hex != stored.recipient_kid_hex
            || wrap.granter_kid_hex != stored.granter_kid_hex
            || wrap.origin_lineage_id_hex != lineage_id_to_hex(&stored.origin_lineage_id)
            || wrap.key_epoch != stored.key_epoch
        {
            return Err(Errno::EACCES);
        }
        let dek_bytes = pqc_auth::unwrap_volume_dek_v2(
            &wrap,
            expected_lineage.as_bytes(),
            expected_epoch,
            &self.kem_seed,
            &self.kem_pk,
            expected_granter_vk,
        )
        .map_err(|_| Errno::EACCES)?;
        Ok(VolumeDek::from_zeroizing(dek_bytes))
    }
}

/// Verified active member key record from `GET /api/volumes/members-keys?volume=<id>`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedMemberKey {
    pub user_id: String,
    pub principal_kind: String,
    pub kem_pk: Vec<u8>,
    pub kem_kid_hex: String,
    pub dsa_pk: Vec<u8>,
    pub dsa_kid_hex: String,
}

/// Verified `GET /api/volumes/members-keys?volume=<id>` key directory.
///
/// - Wrap new DEKs **strictly** to `members` (never `granters`).
/// - Verify `DekWrapV2` granter `ML-DSA-87` signatures against `granters` (which includes both
///   active members and historical `active: false` pre-revocation granters).
#[derive(Clone, Debug, Default)]
pub struct MembersKeysDirectory {
    pub volume: Option<String>,
    pub tenant: Option<String>,
    pub members: Vec<VerifiedMemberKey>,
    pub granters: HashMap<String, Vec<u8>>,
}

#[derive(Deserialize)]
struct RawMemberRecord {
    #[serde(default)]
    user_id: String,
    #[serde(default)]
    principal_kind: String,
    ml_kem_1024_pk_b64: String,
    kem_kid_hex: String,
    ml_dsa_87_pk_b64: String,
    dsa_kid_hex: String,
}

#[derive(Deserialize)]
struct RawGranterRecord {
    ml_dsa_87_pk_b64: String,
    dsa_kid_hex: String,
}

#[derive(Deserialize)]
struct RawMembersKeysResp {
    #[serde(default)]
    volume: Option<String>,
    #[serde(default)]
    tenant: Option<String>,
    #[serde(default)]
    members: Vec<RawMemberRecord>,
    #[serde(default)]
    granters: Vec<RawGranterRecord>,
}

impl MembersKeysDirectory {
    /// Parse and cryptographically verify `SHA-384(pk) == *_kid_hex` for every entry in a
    /// `GET /api/volumes/members-keys?volume=<id>` JSON response.
    pub fn parse_json(bytes: &[u8]) -> Result<Self, Errno> {
        if bytes.len() > MAX_MEMBERS_KEYS_BYTES {
            return Err(Errno::EFBIG);
        }
        let raw: RawMembersKeysResp = serde_json::from_slice(bytes).map_err(|_| Errno::EIO)?;
        let mut members = Vec::with_capacity(raw.members.len());
        let mut seen_kem = HashSet::with_capacity(raw.members.len());
        let mut granters = HashMap::with_capacity(raw.members.len() + raw.granters.len());

        for m in raw.members {
            let kem_pk =
                decode_b64url_exact(&m.ml_kem_1024_pk_b64, pqc_auth::ML_KEM_1024_PUBLIC_KEY_LEN)?
                    .to_vec();
            let dsa_pk =
                decode_b64url_exact(&m.ml_dsa_87_pk_b64, pqc_auth::ML_DSA_87_PUBLIC_KEY_LEN)?
                    .to_vec();
            let kem_kid = pqc_auth::volume_key_id_hex(&kem_pk);
            let dsa_kid = pqc_auth::volume_key_id_hex(&dsa_pk);
            if kem_kid != m.kem_kid_hex || dsa_kid != m.dsa_kid_hex || !seen_kem.insert(kem_kid.clone())
            {
                return Err(Errno::EACCES);
            }
            granters.insert(dsa_kid.clone(), dsa_pk.clone());
            members.push(VerifiedMemberKey {
                user_id: m.user_id,
                principal_kind: m.principal_kind,
                kem_pk,
                kem_kid_hex: kem_kid,
                dsa_pk,
                dsa_kid_hex: dsa_kid,
            });
        }
        for g in raw.granters {
            let dsa_pk =
                decode_b64url_exact(&g.ml_dsa_87_pk_b64, pqc_auth::ML_DSA_87_PUBLIC_KEY_LEN)?
                    .to_vec();
            let dsa_kid = pqc_auth::volume_key_id_hex(&dsa_pk);
            if dsa_kid != g.dsa_kid_hex {
                return Err(Errno::EACCES);
            }
            granters.insert(dsa_kid, dsa_pk);
        }
        Ok(Self {
            volume: raw.volume,
            tenant: raw.tenant,
            members,
            granters,
        })
    }

    /// Construct a minimal single-member directory (e.g. standalone node/SA self-wrapped volume).
    pub fn single_bundle(user_id: impl Into<String>, bundle: &NativeVolumeKeyBundle) -> Self {
        let mut granters = HashMap::new();
        granters.insert(bundle.dsa_kid_hex.clone(), bundle.dsa_pk.clone());
        Self {
            volume: None,
            tenant: None,
            members: vec![VerifiedMemberKey {
                user_id: user_id.into(),
                principal_kind: "service_account".into(),
                kem_pk: bundle.kem_pk.clone(),
                kem_kid_hex: bundle.kem_kid_hex.clone(),
                dsa_pk: bundle.dsa_pk.clone(),
                dsa_kid_hex: bundle.dsa_kid_hex.clone(),
            }],
            granters,
        }
    }
}

/// Fetch `GET /api/volumes/members-keys?volume=<id>` over a [`RemoteVolumeTransport`].
pub async fn fetch_members_keys<T: RemoteVolumeTransport>(
    transport: &T,
    volume: &VolumeId,
) -> Result<MembersKeysDirectory, Errno> {
    if volume.0.is_empty() || volume.0.contains(['\0', '\r', '\n']) {
        return Err(Errno::EINVAL);
    }
    let encoded_vol = percent_encode_query(&volume.0);
    let path = format!("/api/volumes/members-keys?volume={encoded_vol}");
    let reply = transport.fetch("GET", &path, &[], &[]).await?;
    match reply.status {
        200 => {
            let dir = MembersKeysDirectory::parse_json(&reply.body)?;
            if let Some(ref resp_vol) = dir.volume
                && resp_vol != &volume.0
            {
                return Err(Errno::EACCES);
            }
            Ok(dir)
        }
        401 | 403 => Err(Errno::EACCES),
        404 => Err(Errno::ENOENT),
        _ => Err(Errno::EIO),
    }
}

/// Mount-time encryption policy enforced by `os-nbd`, `os-csi`, and `containerd-shim-os`.
#[derive(Clone, Default)]
pub struct VolumeMountEncryptionPolicy {
    /// Explicit read-only opt-in (`rootflags=public_unencrypted,ro` / immutable signed sysroot).
    /// Always rejected with `Errno::EACCES` on RW mounts or `Encrypted` volumes.
    pub allow_public_unencrypted_ro: bool,
    /// When `true`, reject even unannotated local volumes (`head.encryption == None`) unless
    /// explicitly mounted read-only with `allow_public_unencrypted_ro`.
    pub strict_mode: bool,
    /// When `true` (e.g., explicit `os.csi/encryption_mode=encrypted`), the volume MUST carry
    /// `head.encryption == Some(Encrypted)` AND a `COWE` v2 root envelope regardless of the
    /// global `strict_mode` flag. Plaintext roots and `head.encryption == None` are rejected
    /// fail-closed with `Errno::EACCES`.
    pub require_encrypted: bool,
    /// Optional pre-resolved [`VolumeCryptoContext`].
    pub preloaded_crypto: Option<VolumeCryptoContext>,
    /// Optional path to a `0600` node/SA key bundle JSON file.
    pub key_bundle_path: Option<PathBuf>,
    /// Optional already-loaded node/SA key bundle (zeroized on drop).
    pub key_bundle: Option<Arc<NativeVolumeKeyBundle>>,
}

impl fmt::Debug for VolumeMountEncryptionPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VolumeMountEncryptionPolicy")
            .field("allow_public_unencrypted_ro", &self.allow_public_unencrypted_ro)
            .field("strict_mode", &self.strict_mode)
            .field("require_encrypted", &self.require_encrypted)
            .field("has_preloaded_crypto", &self.preloaded_crypto.is_some())
            .field("key_bundle_path", &self.key_bundle_path)
            .field("has_key_bundle", &self.key_bundle.is_some())
            .finish()
    }
}

impl VolumeMountEncryptionPolicy {
    /// Resolve the configured node/SA key bundle (loading `key_bundle_path` with strict `0600`
    /// enforcement if `key_bundle` is not already cached in memory).
    pub fn load_key_bundle(&self) -> Result<Option<Arc<NativeVolumeKeyBundle>>, Errno> {
        if let Some(ref b) = self.key_bundle {
            return Ok(Some(Arc::clone(b)));
        }
        if let Some(ref path) = self.key_bundle_path {
            return Ok(Some(Arc::new(NativeVolumeKeyBundle::load_from_file_0600(
                path,
            )?)));
        }
        Ok(None)
    }
}

/// Inspect Linux/CSI/OCI mount flag strings for `public_unencrypted` (standalone token or inside
/// `rootflags=...`).
pub fn has_public_unencrypted_flag(flags: &[String]) -> bool {
    flags.iter().any(|raw| {
        let trimmed = raw.trim();
        let inner = trimmed.strip_prefix("rootflags=").unwrap_or(trimmed);
        inner
            .split(',')
            .any(|tok| tok.trim() == "public_unencrypted")
    })
}

/// Validate mount flags for `public_unencrypted` opt-in: strictly requires `readonly == true`
/// (rejecting RW `public_unencrypted` with `Errno::EACCES`).
pub fn validate_public_unencrypted_mount_flags(
    flags: &[String],
    readonly: bool,
) -> Result<bool, Errno> {
    let opted_in = has_public_unencrypted_flag(flags);
    if opted_in && !readonly {
        return Err(Errno::EACCES);
    }
    Ok(opted_in)
}

/// Enforce Wave E encryption policy against a local/shared `VolumeHead` and raw root bytes.
///
/// - `Encrypted` head or `COWE` v2 root: rejects `allow_public_unencrypted_ro`, rejects plaintext
///   root on `Encrypted` head, rejects RW mount when `rekey_required == true` with
///   `ERRNO_REKEY_REQUIRED` (`Errno::ESTALE`), and fails closed with `Errno::EACCES` unless an
///   encrypted `VolumeCryptoContext` is supplied.
/// - `PublicUnencrypted` head: rejects `COWE` v2 root (`Errno::EINVAL`), and requires BOTH
///   `readonly == true` AND `allow_public_unencrypted_ro == true` (`Errno::EACCES` otherwise).
/// - Legacy unannotated local head (`None`, plaintext root): enforces `strict_mode` and rejects
///   RW `allow_public_unencrypted_ro` or an `Encrypted` `preloaded_crypto`.
pub fn enforce_local_head_policy(
    head: &VolumeHead,
    raw_root: &[u8],
    readonly: bool,
    policy: &VolumeMountEncryptionPolicy,
) -> Result<Option<VolumeCryptoContext>, Errno> {
    if policy.require_encrypted && policy.allow_public_unencrypted_ro {
        return Err(Errno::EACCES);
    }
    if policy.allow_public_unencrypted_ro && !readonly {
        return Err(Errno::EACCES);
    }
    if let Some(ref meta) = head.encryption {
        meta.validate().map_err(|_| Errno::EINVAL)?;
    }
    let root_is_cowe = is_encrypted_envelope(raw_root);

    match (head.encryption.as_ref(), root_is_cowe) {
        (Some(meta), false) if meta.mode == VolumeEncryptionMode::Encrypted => Err(Errno::EACCES),
        (Some(meta), true) if meta.mode == VolumeEncryptionMode::PublicUnencrypted => {
            Err(Errno::EINVAL)
        }
        (None, true) if policy.require_encrypted => Err(Errno::EACCES),
        (meta_opt, true) => {
            if policy.allow_public_unencrypted_ro {
                return Err(Errno::EACCES);
            }
            if !readonly && meta_opt.is_some_and(|m| m.rekey_required) {
                return Err(ERRNO_REKEY_REQUIRED);
            }
            // Validate key bundle file permissions even if preloaded_crypto wasn't provided.
            let _ = policy.load_key_bundle()?;
            match policy.preloaded_crypto.as_ref() {
                Some(ctx) if ctx.is_encrypted() => Ok(Some(ctx.clone())),
                _ => Err(Errno::EACCES),
            }
        }
        (Some(_pub_meta), false) => {
            if policy.require_encrypted || !readonly || !policy.allow_public_unencrypted_ro {
                return Err(Errno::EACCES);
            }
            if policy
                .preloaded_crypto
                .as_ref()
                .is_some_and(VolumeCryptoContext::is_encrypted)
            {
                return Err(Errno::EACCES);
            }
            Ok(Some(VolumeCryptoContext::public_unencrypted()))
        }
        (None, false) => {
            if policy.require_encrypted {
                return Err(Errno::EACCES);
            }
            if policy.strict_mode && !(readonly && policy.allow_public_unencrypted_ro) {
                return Err(Errno::EACCES);
            }
            if policy
                .preloaded_crypto
                .as_ref()
                .is_some_and(VolumeCryptoContext::is_encrypted)
            {
                return Err(Errno::EACCES);
            }
            Ok(policy.preloaded_crypto.clone())
        }
    }
}

/// Resolve a [`VolumeCryptoContext`] for a remote `StorageVolume` DO mount via `GetEncryptionMeta`
/// + `GetDekWraps` + `pqc_auth::unwrap_volume_dek_v2` + `LineageKeyring::open_keyring`.
///
/// Fails closed with:
/// - `Errno::EACCES` if an `Encrypted` volume lacks a valid `0600` node/SA key bundle, matching
///   `DekWrapV2`, trusted granter `ML-DSA-87` public key, valid signature, or valid AEAD tag;
/// - `Errno::EACCES` if a `PublicUnencrypted` volume is mounted RW or without explicit
///   `allow_public_unencrypted_ro == true`;
/// - `ERRNO_REKEY_REQUIRED` (`Errno::ESTALE`) if `readonly == false` and `meta.rekey_required` is
///   `true` (use [`resolve_and_maybe_rotate_remote_volume_crypto`] or [`rotate_remote_volume_epoch`]
///   with a live writer `Fence` lease to rotate automatically).
pub async fn resolve_remote_volume_crypto<T: RemoteVolumeTransport>(
    store: &RemoteVolumeStore<T>,
    readonly: bool,
    policy: &VolumeMountEncryptionPolicy,
    members_keys: Option<&MembersKeysDirectory>,
) -> Result<(VolumeEncryptionMeta, VolumeCryptoContext), Errno> {
    if policy.require_encrypted && policy.allow_public_unencrypted_ro {
        return Err(Errno::EACCES);
    }
    if policy.allow_public_unencrypted_ro && !readonly {
        return Err(Errno::EACCES);
    }
    let meta = store.get_encryption_meta().await?;
    meta.validate().map_err(|_| Errno::EINVAL)?;

    match meta.mode {
        VolumeEncryptionMode::PublicUnencrypted => {
            if policy.require_encrypted || !readonly || !policy.allow_public_unencrypted_ro {
                return Err(Errno::EACCES);
            }
            Ok((meta, VolumeCryptoContext::public_unencrypted()))
        }
        VolumeEncryptionMode::Encrypted => {
            if policy.allow_public_unencrypted_ro {
                return Err(Errno::EACCES);
            }
            let bundle = policy.load_key_bundle()?.ok_or(Errno::EACCES)?;
            let (wrap_meta, wraps, sealed_keyring) =
                store.get_dek_wraps(bundle.kem_kid_hex(), None).await?;
            wrap_meta.validate().map_err(|_| Errno::EINVAL)?;
            if !wrap_meta.mode.is_encrypted()
                || wrap_meta.origin_lineage_id != meta.origin_lineage_id
            {
                return Err(Errno::EACCES);
            }
            let active_epoch = wrap_meta.key_epoch;
            let stored = wraps
                .iter()
                .find(|w| {
                    w.origin_lineage_id == wrap_meta.origin_lineage_id
                        && w.key_epoch == active_epoch
                        && w.recipient_kid_hex == bundle.kem_kid_hex()
                })
                .ok_or(Errno::EACCES)?;
            let granter_vk = members_keys
                .and_then(|d| d.granters.get(&stored.granter_kid_hex).map(Vec::as_slice))
                .or_else(|| {
                    (stored.granter_kid_hex == bundle.dsa_kid_hex()).then_some(bundle.dsa_pk())
                })
                .ok_or(Errno::EACCES)?;
            let dek = bundle.unwrap_dek(
                stored,
                wrap_meta.origin_lineage_id,
                active_epoch,
                granter_vk,
            )?;
            let mut keyring = if let Some(ref sealed) = sealed_keyring
                && !sealed.is_empty()
            {
                LineageKeyring::open_keyring(
                    sealed,
                    wrap_meta.origin_lineage_id,
                    active_epoch,
                    &dek,
                )
                .map_err(|_| Errno::EACCES)?
            } else {
                LineageKeyring::new()
            };
            keyring.insert(wrap_meta.origin_lineage_id, active_epoch, dek)?;
            let keyring = Arc::new(keyring);

            if !readonly && wrap_meta.rekey_required {
                return Err(ERRNO_REKEY_REQUIRED);
            }
            let ctx = if readonly {
                VolumeCryptoContext::encrypted_ro_with_hint(
                    wrap_meta.origin_lineage_id,
                    active_epoch,
                    keyring,
                )?
            } else {
                VolumeCryptoContext::encrypted_rw(
                    wrap_meta.origin_lineage_id,
                    active_epoch,
                    keyring,
                )?
            };
            Ok((wrap_meta, ctx))
        }
    }
}

/// Atomically rotate a remote `Encrypted` volume to `new_key_epoch = max(key_epoch + 1, min_write_epoch)`
/// under a live writer `Fence` lease, preserving all historical epochs & ancestor lineage DEKs in
/// the updated `COWK` v2 `sealed_keyring` and wrapping the new DEK strictly to active `members`
/// (with uniform `dek_commit_b64`).
pub async fn rotate_remote_volume_epoch<T: RemoteVolumeTransport>(
    store: &RemoteVolumeStore<T>,
    lease: Fence,
    current_meta: &VolumeEncryptionMeta,
    current_keyring: &LineageKeyring,
    caller: &NativeVolumeKeyBundle,
    members_keys: &MembersKeysDirectory,
) -> Result<(VolumeEncryptionMeta, VolumeCryptoContext), Errno> {
    if !current_meta.mode.is_encrypted() {
        return Err(Errno::EINVAL);
    }
    current_meta.validate().map_err(|_| Errno::EINVAL)?;
    if members_keys.members.is_empty() {
        return Err(Errno::EACCES);
    }
    let next_epoch = current_meta
        .key_epoch
        .checked_add(1)
        .ok_or(Errno::EFBIG)?
        .max(current_meta.min_write_epoch)
        .max(KEY_EPOCH_INITIAL);

    let new_dek = VolumeDek::generate()?;
    let mut next_keyring = current_keyring.clone();
    next_keyring.insert(current_meta.origin_lineage_id, next_epoch, new_dek.clone())?;
    let sealed_keyring =
        next_keyring.seal_keyring(current_meta.origin_lineage_id, next_epoch, &new_dek)?;

    let mut wraps = Vec::with_capacity(members_keys.members.len());
    let mut expected_commit: Option<String> = None;
    for m in &members_keys.members {
        let (sw, commit) =
            caller.wrap_dek(current_meta.origin_lineage_id, next_epoch, &new_dek, &m.kem_pk)?;
        match &expected_commit {
            Some(c) if c != &commit => return Err(Errno::EIO),
            None => expected_commit = Some(commit),
            _ => {}
        }
        wraps.push(sw);
    }
    drop(new_dek);

    let update = KeyEpochUpdate {
        origin_lineage_id: current_meta.origin_lineage_id,
        new_key_epoch: next_epoch,
        wraps,
        sealed_keyring,
    };
    update.validate()?;
    let updated_meta = store.rotate_key_epoch(lease, update).await?;
    let ctx = VolumeCryptoContext::encrypted_rw(
        updated_meta.origin_lineage_id,
        updated_meta.key_epoch,
        Arc::new(next_keyring),
    )?;
    Ok((updated_meta, ctx))
}

/// Resolve remote volume crypto for an RW writer, automatically calling
/// [`rotate_remote_volume_epoch`] when `meta.rekey_required == true` and `members_keys` is supplied.
pub async fn resolve_and_maybe_rotate_remote_rw_crypto<T: RemoteVolumeTransport>(
    store: &RemoteVolumeStore<T>,
    lease: Fence,
    policy: &VolumeMountEncryptionPolicy,
    members_keys: Option<&MembersKeysDirectory>,
) -> Result<(VolumeEncryptionMeta, VolumeCryptoContext), Errno> {
    match resolve_remote_volume_crypto(store, false, policy, members_keys).await {
        Ok(pair) => Ok(pair),
        Err(ERRNO_REKEY_REQUIRED) => {
            let dir = members_keys.ok_or(ERRNO_REKEY_REQUIRED)?;
            let bundle = policy.load_key_bundle()?.ok_or(Errno::EACCES)?;
            // Open current keyring read-only first so historical epoch DEKs are preserved!
            let (meta, ro_ctx) =
                resolve_remote_volume_crypto(store, true, policy, Some(dir)).await?;
            let kr = ro_ctx.keyring.as_ref().ok_or(Errno::EACCES)?;
            rotate_remote_volume_epoch(store, lease, &meta, kr, &bundle, dir).await
        }
        Err(e) => Err(e),
    }
}

/// Generate a fresh CSPRNG `(LineageId, key_epoch = 1, VolumeDek)` and wrap it to `bundle`
/// (signed with `bundle`'s `ML-DSA-87` key), returning an RW [`VolumeCryptoContext`] and a
/// validated [`KeyEpochUpdate`] containing both the `DekWrapV2` and sealed `COWK` v2 keyring.
pub fn provision_local_encrypted_volume_context(
    bundle: &NativeVolumeKeyBundle,
) -> Result<(VolumeCryptoContext, KeyEpochUpdate), Errno> {
    let lineage = cowtree::generate_lineage_id()?;
    let dek = VolumeDek::generate()?;
    let epoch = KEY_EPOCH_INITIAL;
    let (stored_wrap, _commit) = bundle.wrap_dek(lineage, epoch, &dek, bundle.kem_pk())?;
    let mut keyring = LineageKeyring::new();
    keyring.insert(lineage, epoch, dek.clone())?;
    let sealed_keyring = keyring.seal_keyring(lineage, epoch, &dek)?;
    drop(dek);
    let update = KeyEpochUpdate {
        origin_lineage_id: lineage,
        new_key_epoch: epoch,
        wraps: vec![stored_wrap],
        sealed_keyring,
    };
    update.validate()?;
    let ctx = VolumeCryptoContext::encrypted_rw(lineage, epoch, Arc::new(keyring))?;
    Ok((ctx, update))
}

/// Durably create a new `0600` file (`O_CREAT | O_EXCL`, `O_NOFOLLOW`), write `bytes`, call
/// `sync_all()`, and `sync_all()` its parent directory. Removes partial files on failure.
pub fn write_private_file_0600_exclusive(path: &Path, bytes: &[u8]) -> Result<(), Errno> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::AlreadyExists => Errno::EEXIST,
            std::io::ErrorKind::PermissionDenied => Errno::EACCES,
            std::io::ErrorKind::NotFound => Errno::ENOENT,
            _ => Errno::EIO,
        })?;
    if file.write_all(bytes).and_then(|_| file.sync_all()).is_err() {
        drop(file);
        let _ = std::fs::remove_file(path);
        return Err(Errno::EIO);
    }
    drop(file);
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let dir_ok = std::fs::File::open(parent).and_then(|d| d.sync_all()).is_ok();
    if !dir_ok {
        let _ = std::fs::remove_file(path);
        return Err(Errno::EIO);
    }
    Ok(())
}

/// Open a local/CSI [`VolumeCryptoContext`] from a `0600` caller PQC key bundle plus a `0600`
/// `KeyEpochUpdate`, `StoredDekWrap`, or `DekWrapV2` JSON file (and optional standalone `0600`
/// sealed `COWK` v2 keyring file).
///
/// Verifies the granter's `ML-DSA-87` signature against `bundle.dsa_pk()` (self-signed local
/// controller/node wraps) before ML-KEM-1024 decapsulation. Fails closed with `Errno::EACCES`
/// on insecure permissions, symlinks, missing recipient wrap, or authentication failure.
pub fn open_crypto_from_local_wrap_0600(
    key_bundle_path: &Path,
    wrap_path: &Path,
    keyring_path: Option<&Path>,
    readonly: bool,
) -> Result<VolumeCryptoContext, Errno> {
    let bundle = NativeVolumeKeyBundle::load_from_file_0600(key_bundle_path)?;
    let raw = read_private_file_0600_bounded(wrap_path, MAX_LOCAL_WRAP_FILE_BYTES)?;
    let (stored, embedded_keyring): (StoredDekWrap, Option<Vec<u8>>) =
        if let Ok(upd) = serde_json::from_slice::<KeyEpochUpdate>(&raw) {
            upd.validate().map_err(|_| Errno::EACCES)?;
            let w = upd
                .wraps
                .into_iter()
                .find(|w| {
                    w.recipient_kid_hex == bundle.kem_kid_hex()
                        && w.origin_lineage_id == upd.origin_lineage_id
                        && w.key_epoch == upd.new_key_epoch
                })
                .ok_or(Errno::EACCES)?;
            (w, Some(upd.sealed_keyring))
        } else if let Ok(w) = serde_json::from_slice::<StoredDekWrap>(&raw) {
            w.validate().map_err(|_| Errno::EACCES)?;
            (w, None)
        } else if let Ok(wrap) = serde_json::from_slice::<pqc_auth::DekWrapV2>(&raw) {
            let lin = cowtree::lineage_id_from_hex(&wrap.origin_lineage_id_hex)
                .map_err(|_| Errno::EACCES)?;
            let wrap_json = String::from_utf8(raw.to_vec()).map_err(|_| Errno::EACCES)?;
            let w = StoredDekWrap {
                recipient_kid_hex: wrap.recipient_kid_hex,
                granter_kid_hex: wrap.granter_kid_hex,
                origin_lineage_id: lin,
                key_epoch: wrap.key_epoch,
                wrap_json,
            };
            w.validate().map_err(|_| Errno::EACCES)?;
            (w, None)
        } else {
            return Err(Errno::EACCES);
        };
    if stored.granter_kid_hex != bundle.dsa_kid_hex() {
        return Err(Errno::EACCES);
    }
    let lineage = stored.origin_lineage_id;
    let epoch = stored.key_epoch;
    let dek = bundle.unwrap_dek(&stored, lineage, epoch, bundle.dsa_pk())?;
    let mut keyring = if let Some(kp) = keyring_path {
        let kr_bytes = read_private_file_0600_bounded(kp, MAX_LOCAL_WRAP_FILE_BYTES)?;
        LineageKeyring::open_keyring(&kr_bytes, lineage, epoch, &dek)?
    } else if let Some(kr_bytes) = embedded_keyring.filter(|b| !b.is_empty()) {
        LineageKeyring::open_keyring(&kr_bytes, lineage, epoch, &dek)?
    } else {
        LineageKeyring::new()
    };
    keyring.insert(lineage, epoch, dek)?;
    if readonly {
        VolumeCryptoContext::encrypted_ro_with_hint(lineage, epoch, Arc::new(keyring))
    } else {
        VolumeCryptoContext::encrypted_rw(lineage, epoch, Arc::new(keyring))
    }
}

fn read_private_file_0600(path: &Path) -> Result<Zeroizing<Vec<u8>>, Errno> {
    read_private_file_0600_bounded(path, MAX_KEY_BUNDLE_BYTES)
}

fn read_private_file_0600_bounded(
    path: &Path,
    max_bytes: usize,
) -> Result<Zeroizing<Vec<u8>>, Errno> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|_| Errno::EACCES)?;
    let meta = file.metadata().map_err(|_| Errno::EACCES)?;
    if !meta.file_type().is_file() {
        return Err(Errno::EACCES);
    }
    let perms = meta.mode() & 0o7777;
    if perms & 0o7177 != 0 {
        return Err(Errno::EACCES);
    }
    let mut buf = Zeroizing::new(Vec::new());
    file.take((max_bytes + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|_| Errno::EIO)?;
    if buf.len() > max_bytes {
        return Err(Errno::EFBIG);
    }
    Ok(buf)
}

fn decode_b64url_exact(s: &str, expected: usize) -> Result<Zeroizing<Vec<u8>>, Errno> {
    let raw = Zeroizing::new(URL_SAFE_NO_PAD.decode(s.trim()).map_err(|_| Errno::EACCES)?);
    if raw.len() != expected {
        return Err(Errno::EACCES);
    }
    Ok(raw)
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn percent_encode_query(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use abi::remote_volume::{Operation as Op, Response as Reply, VolumeError};
    use cowtree::generate_lineage_id;
    use os_cowfs::RemoteHttpReply;
    use std::cell::RefCell;
    use std::os::unix::fs::PermissionsExt;
    use std::rc::Rc;
    use vfs::BoxFuture;

    struct MockRemoteVolumeTransport {
        meta: RefCell<VolumeEncryptionMeta>,
        wraps: RefCell<Vec<StoredDekWrap>>,
        sealed_keyring: RefCell<Option<Vec<u8>>>,
        members_json: RefCell<Vec<u8>>,
        rotated_epochs: RefCell<Vec<u32>>,
    }

    impl RemoteVolumeTransport for MockRemoteVolumeTransport {
        fn monotonic_seconds(&self) -> u64 {
            100
        }
        fn fetch<'a>(
            &'a self,
            method: &'a str,
            path: &'a str,
            _headers: &'a [(String, String)],
            body: &'a [u8],
        ) -> BoxFuture<'a, RemoteHttpReply> {
            let method = method.to_string();
            let path = path.to_string();
            let body = body.to_vec();
            Box::pin(async move {
                if method == "GET" && path.starts_with("/api/volumes/members-keys?volume=") {
                    return Ok(RemoteHttpReply {
                        status: 200,
                        body: self.members_json.borrow().clone(),
                        content_length: None,
                    });
                }
                if method == "POST" && path == "/api/volumes/rpc" {
                    let req: abi::remote_volume::Request = serde_json::from_slice(&body).unwrap();
                    let reply = match req.call {
                        Op::GetEncryptionMeta {} => {
                            Reply::EncryptionMeta(self.meta.borrow().clone())
                        }
                        Op::GetDekWraps {
                            recipient_kid_hex, ..
                        } => {
                            let ws: Vec<StoredDekWrap> = self
                                .wraps
                                .borrow()
                                .iter()
                                .filter(|w| w.recipient_kid_hex == recipient_kid_hex)
                                .cloned()
                                .collect();
                            Reply::DekWraps {
                                meta: self.meta.borrow().clone(),
                                wraps: ws,
                                sealed_keyring: self.sealed_keyring.borrow().clone(),
                            }
                        }
                        Op::RotateKeyEpoch { update, .. } => {
                            let mut m = self.meta.borrow_mut();
                            if update.new_key_epoch < m.min_write_epoch {
                                return Ok(RemoteHttpReply {
                                    status: 412,
                                    body: serde_json::to_vec(&VolumeError::rekey_required())
                                        .unwrap(),
                                    content_length: None,
                                });
                            }
                            m.key_epoch = update.new_key_epoch;
                            m.min_write_epoch = update.new_key_epoch;
                            m.rekey_required = false;
                            *self.wraps.borrow_mut() = update.wraps;
                            *self.sealed_keyring.borrow_mut() = Some(update.sealed_keyring);
                            self.rotated_epochs.borrow_mut().push(m.key_epoch);
                            Reply::EncryptionMeta(m.clone())
                        }
                        _ => {
                            return Ok(RemoteHttpReply {
                                status: 501,
                                body: serde_json::to_vec(&VolumeError::new(Errno::ENOSYS)).unwrap(),
                                content_length: None,
                            });
                        }
                    };
                    return Ok(RemoteHttpReply {
                        status: 200,
                        body: serde_json::to_vec(&reply).unwrap(),
                        content_length: None,
                    });
                }
                Ok(RemoteHttpReply {
                    status: 404,
                    body: vec![],
                    content_length: None,
                })
            })
        }
    }

    #[test]
    fn key_bundle_0600_enforcement_and_symlink_rejection() {
        let dir = std::env::temp_dir().join(format!("os-nbd-vc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let kp = pqc_auth::generate_sa_keypair().unwrap();
        let p = dir.join("node-key.json");
        std::fs::write(&p, serde_json::to_vec(&kp).unwrap()).unwrap();

        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(
            NativeVolumeKeyBundle::load_from_file_0600(&p).unwrap_err(),
            Errno::EACCES
        );

        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        let loaded = NativeVolumeKeyBundle::load_from_file_0600(&p).unwrap();
        assert_eq!(loaded.kem_kid_hex().len(), 96);

        let link = dir.join("link.json");
        std::os::unix::fs::symlink(&p, &link).unwrap();
        assert_eq!(
            NativeVolumeKeyBundle::load_from_file_0600(&link).unwrap_err(),
            Errno::EACCES
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn remote_volume_unwrap_forged_sig_public_opt_in_and_rekey_rotation() {
        vfs::now_or_never(async {
            let granter = NativeVolumeKeyBundle::generate().unwrap();
            let node = NativeVolumeKeyBundle::generate().unwrap();
            let lineage = generate_lineage_id().unwrap();
            let dek1 = VolumeDek::generate().unwrap();
            let (sw1, _) = granter.wrap_dek(lineage, 1, &dek1, node.kem_pk()).unwrap();
            let mut kr1 = LineageKeyring::new();
            kr1.insert(lineage, 1, dek1.clone()).unwrap();
            let sealed1 = kr1.seal_keyring(lineage, 1, &dek1).unwrap();

            // Granter is inactive historical signer; node is active remaining member.
            let members_doc = serde_json::json!({
                "volume": "vol-1",
                "tenant": "org-a",
                "members": [{
                    "uid": 1001,
                    "user_id": "sa:org-a:node-1",
                    "principal_kind": "service_account",
                    "key_version": 1,
                    "ml_kem_1024_pk_b64": URL_SAFE_NO_PAD.encode(node.kem_pk()),
                    "kem_kid_hex": node.kem_kid_hex(),
                    "ml_dsa_87_pk_b64": URL_SAFE_NO_PAD.encode(node.dsa_pk()),
                    "dsa_kid_hex": node.dsa_kid_hex()
                }],
                "granters": [{
                    "user_id": "former-owner",
                    "principal_kind": "user",
                    "ml_dsa_87_pk_b64": URL_SAFE_NO_PAD.encode(granter.dsa_pk()),
                    "dsa_kid_hex": granter.dsa_kid_hex(),
                    "active": false
                }]
            });

            let transport = Rc::new(MockRemoteVolumeTransport {
                meta: RefCell::new(VolumeEncryptionMeta::encrypted(lineage, 1).unwrap()),
                wraps: RefCell::new(vec![sw1]),
                sealed_keyring: RefCell::new(Some(sealed1)),
                members_json: RefCell::new(members_doc.to_string().into_bytes()),
                rotated_epochs: RefCell::new(vec![]),
            });
            let vol = VolumeId("vol-1".into());
            let dir = fetch_members_keys(&*transport, &vol).await.unwrap();
            assert_eq!(dir.members.len(), 1);
            assert!(dir.granters.contains_key(granter.dsa_kid_hex()));

            let store = RemoteVolumeStore::new(
                vol.clone(),
                MockRemoteVolumeTransport {
                    meta: RefCell::new(transport.meta.borrow().clone()),
                    wraps: RefCell::new(transport.wraps.borrow().clone()),
                    sealed_keyring: RefCell::new(transport.sealed_keyring.borrow().clone()),
                    members_json: RefCell::new(transport.members_json.borrow().clone()),
                    rotated_epochs: RefCell::new(vec![]),
                },
            );

            // Missing key bundle -> fail closed EACCES!
            assert_eq!(
                resolve_remote_volume_crypto(
                    &store,
                    true,
                    &VolumeMountEncryptionPolicy::default(),
                    Some(&dir),
                )
                .await
                .unwrap_err(),
                Errno::EACCES
            );

            // Unknown granter (no members_keys passed) -> fail closed EACCES!
            let node_policy = VolumeMountEncryptionPolicy {
                key_bundle: Some(Arc::new(node.clone())),
                ..VolumeMountEncryptionPolicy::default()
            };
            assert_eq!(
                resolve_remote_volume_crypto(&store, true, &node_policy, None)
                    .await
                    .unwrap_err(),
                Errno::EACCES
            );

            // Valid historical granter in `granters` -> unwraps epoch 1 cleanly!
            let (m, ctx) = resolve_remote_volume_crypto(&store, false, &node_policy, Some(&dir))
                .await
                .unwrap();
            assert_eq!(m.key_epoch, 1);
            assert!(ctx.is_encrypted());

            // Simulate revocation (`rekey_required = true`, `min_write_epoch = 2`):
            let mut rekey_meta = VolumeEncryptionMeta::encrypted(lineage, 1).unwrap();
            rekey_meta.rekey_required = true;
            rekey_meta.min_write_epoch = 2;
            let rekey_store = RemoteVolumeStore::new(
                vol.clone(),
                MockRemoteVolumeTransport {
                    meta: RefCell::new(rekey_meta),
                    wraps: RefCell::new(transport.wraps.borrow().clone()),
                    sealed_keyring: RefCell::new(transport.sealed_keyring.borrow().clone()),
                    members_json: RefCell::new(transport.members_json.borrow().clone()),
                    rotated_epochs: RefCell::new(vec![]),
                },
            );
            assert_eq!(
                resolve_remote_volume_crypto(&rekey_store, false, &node_policy, Some(&dir))
                    .await
                    .unwrap_err(),
                ERRNO_REKEY_REQUIRED
            );
            // RO mount still works to read epoch 1!
            assert!(
                resolve_remote_volume_crypto(&rekey_store, true, &node_policy, Some(&dir))
                    .await
                    .is_ok()
            );
            // RW mount with auto-rotate advances to epoch 2 while retaining epoch 1 in keyring!
            let (new_meta, new_ctx) = resolve_and_maybe_rotate_remote_rw_crypto(
                &rekey_store,
                Fence {
                    incarnation: 1,
                    fence: 1,
                },
                &node_policy,
                Some(&dir),
            )
            .await
            .unwrap();
            assert_eq!(new_meta.key_epoch, 2);
            assert!(!new_meta.rekey_required);
            let new_kr = new_ctx.keyring.as_ref().unwrap();
            assert!(new_kr.get(&lineage, 1).is_some());
            assert!(new_kr.get(&lineage, 2).is_some());

            // PublicUnencrypted remote volume: refused RW and refused RO without opt-in!
            let pub_store = RemoteVolumeStore::new(
                vol,
                MockRemoteVolumeTransport {
                    meta: RefCell::new(VolumeEncryptionMeta::public_unencrypted()),
                    wraps: RefCell::new(vec![]),
                    sealed_keyring: RefCell::new(None),
                    members_json: RefCell::new(b"{}".to_vec()),
                    rotated_epochs: RefCell::new(vec![]),
                },
            );
            assert_eq!(
                resolve_remote_volume_crypto(
                    &pub_store,
                    true,
                    &VolumeMountEncryptionPolicy::default(),
                    None,
                )
                .await
                .unwrap_err(),
                Errno::EACCES
            );
            let opt_in = VolumeMountEncryptionPolicy {
                allow_public_unencrypted_ro: true,
                ..VolumeMountEncryptionPolicy::default()
            };
            assert_eq!(
                resolve_remote_volume_crypto(&pub_store, false, &opt_in, None)
                    .await
                    .unwrap_err(),
                Errno::EACCES
            );
            let (_, pub_ctx) = resolve_remote_volume_crypto(&pub_store, true, &opt_in, None)
                .await
                .unwrap();
            assert!(!pub_ctx.is_encrypted());
        })
        .unwrap();
    }

    #[test]
    fn public_unencrypted_mount_flags_require_readonly() {
        let flags = vec!["rootflags=subvol=@,public_unencrypted".to_string()];
        assert!(validate_public_unencrypted_mount_flags(&flags, true).unwrap());
        assert_eq!(
            validate_public_unencrypted_mount_flags(&flags, false).unwrap_err(),
            Errno::EACCES
        );
        assert!(!validate_public_unencrypted_mount_flags(&["subvol=@".into()], false).unwrap());
    }

    #[test]
    fn require_encrypted_rejects_plaintext_and_unannotated_heads_even_when_non_strict() {
        let now = abi::fs::Timespec { sec: 10, nsec: 0 };
        type TestFs = os_cowfs::CowFs<
            os_cowfs::native_sqlite::NativeSqliteHeadStore,
            os_cowfs::native_sqlite::NativePackStore,
        >;
        let (plain_head, plain_nodes) =
            TestFs::build_initial_volume_nodes(VolumeId("p".into()), 0, 0, 0o755, now).unwrap();
        let plain_root = &plain_nodes
            .iter()
            .find(|(d, _)| *d == plain_head.root)
            .unwrap()
            .1;
        let policy = VolumeMountEncryptionPolicy {
            strict_mode: false,
            require_encrypted: true,
            ..VolumeMountEncryptionPolicy::default()
        };
        assert_eq!(
            enforce_local_head_policy(&plain_head, plain_root, false, &policy).unwrap_err(),
            Errno::EACCES
        );
        assert_eq!(
            enforce_local_head_policy(&plain_head, plain_root, true, &policy).unwrap_err(),
            Errno::EACCES
        );

        let bundle = NativeVolumeKeyBundle::generate().unwrap();
        let (enc_ctx, _) = provision_local_encrypted_volume_context(&bundle).unwrap();
        let (mut enc_head, enc_nodes) = TestFs::build_initial_volume_nodes_with_crypto(
            VolumeId("e".into()),
            0,
            0,
            0o755,
            now,
            None,
            Some(&enc_ctx),
        )
        .unwrap();
        let enc_root = &enc_nodes
            .iter()
            .find(|(d, _)| *d == enc_head.root)
            .unwrap()
            .1;
        let policy_with_ctx = VolumeMountEncryptionPolicy {
            strict_mode: false,
            require_encrypted: true,
            preloaded_crypto: Some(enc_ctx),
            ..VolumeMountEncryptionPolicy::default()
        };
        assert!(enforce_local_head_policy(&enc_head, enc_root, false, &policy_with_ctx).is_ok());

        // Even with a COWE v2 root, `encryption: None` is rejected when `require_encrypted == true`.
        enc_head.encryption = None;
        assert_eq!(
            enforce_local_head_policy(&enc_head, enc_root, false, &policy_with_ctx).unwrap_err(),
            Errno::EACCES
        );
    }
}
