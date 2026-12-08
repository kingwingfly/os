//! `importctl` — Linux-faithful `.tar` / `.tar.gz` & OCI DDI importer and v4 dual-signature
//! catalog CLI (`#134` Phase 3).
//!
//! - Enforces **ONLY** archive safety on `.tar` / `.tar.gz` / `.tgz` archives (malformed or
//!   truncated headers/payloads, `..` traversal, NUL bytes, non-UTF-8 paths, symlink length and
//!   loop limits, device/FIFO nodes, setuid policy, byte and inode quotas).
//! - **NEVER** rejects ELF binaries (`\x7fELF`), `.so`/`.a` libraries, scripts, or arbitrary data
//!   blobs.
//! - Uses mandatory v4 dual post-quantum signatures (`ML-DSA-87` + `SLH-DSA-SHA2-256s`) over the
//!   exact canonical `os.catalog.ddi.v4` transcript (`cowfs::oci_client::catalog_ddi_v4_transcript`)
//!   and verifies against **independent** pinned trust stores (`/api/cloud/trust/publisher-pins`
//!   or offline pinned files) — never trusting raw public keys embedded in catalog metadata.
//! - Rejects 3rd-party public scopes (`"public"`, `"community"`, etc.): only `official_public`
//!   (`root` + offline cold-root delegation), `private`, and `org` are permitted.

use crate::sysrootctl::{format_cloud_ctl_open_error, url_encode_param, validate_segment};
use abi::contract::cowfs_ioctl;
use abi::registry::{
    CowfsOciAttachSig, CowfsOciImportReq, CowfsOciImportResp, CowfsOciPushReq, CowfsOciPushResp,
};
use abi::sysroot::{CLOUD_CTL_DEVICE, CLOUD_CTL_IOCTL, CloudApiIoctlReq, CloudApiIoctlResp};
use abi::volume::{CowfsFsckReq, CowfsFsckResp};
use abi::{Call, Errno};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as BASE64_STD, URL_SAFE_NO_PAD};
use cowfs::oci_client::{
    ALG_ML_DSA_87, ALG_SLH_DSA_SHA2_256S, CATALOG_DDI_VERSION, CatalogDdiManifestV4, CatalogScope,
    DdiKind, Detached, DualSignatureV4, ENCRYPTION_MODE_ENCRYPTED,
    ENCRYPTION_MODE_PUBLIC_UNENCRYPTED, OFFICIAL_PUBLISHER, SIGNING_DOMAIN_CATALOG_DDI_V4,
    SIGNATURE_VERSION, SignedColdRootDelegationV4, Trust, catalog_ddi_v4_transcript,
    verify_catalog_ddi_v4, verify_official_catalog_ddi_v4,
};
use cowfs::oci_tar::{
    OciTarImportOptions, SetuidPolicy, SymlinkPolicy, import_tar_to_directory_with_ops,
};
use pqc_auth::publisher_key::{
    PUBLISHER_BUNDLE_PLAINTEXT_LEN, PublisherKeyBundle, SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN,
    publisher_dsa_kid_hex, publisher_slh_kid_hex, sign_dual_with_publisher_bundle_ctx,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::fs;
use std::io::Read as _;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

/// Upper bound on raw archive bytes buffered into memory for directory extraction (`512 MiB`).
const MAX_RAW_ARCHIVE_READ_BYTES: u64 = 512 * 1024 * 1024;
/// Upper bound on offline signing bundle / pin / trust / manifest JSON files (`4 MiB`).
const MAX_META_FILE_BYTES: u64 = 4 * 1024 * 1024;
/// FIPS 204 ML-DSA-87 encoded public key length in bytes.
const ML_DSA_87_PUBLIC_KEY_LEN: usize = 2592;

const USAGE: &str = "\
Usage:
  importctl import-tar <TAR_OR_TGZ> --target <DIR_OR_COWFS_DEV>
      [--max-bytes N] [--max-inodes N] [--max-entries N]
      [--strip-setuid] [--rooted-symlinks] [--snapshot <SNAP>]
      [--kind rootfs|boot|sysext|confext|home]
      [--scope official_public|private|org]
      [--slug <SLUG>] [--version <VER>]
      [--publisher <PUB>] [--org <ORG>]
      [--publisher-key-id <ID>] [--key-epoch <N>]
      [--volume-id <VOL>] [--tenant <TENANT>] [--oci-ref <REF>]
      [--delegation-id <ID>] [--description <TEXT>] [--arch <ARCH>]
      [--sign-key <BUNDLE_FILE>] [--release-key <BUNDLE_FILE>]
      [--trust <TRUST_JSON>] [--trust-sha384 <96_HEX>]
      [--stage-official-volume] [--stage-ttl-secs <60..=3600>]
      [--manifest-out <PATH>] [--sig-out <PATH>]
      [--register] [--json]
  importctl pull-oci <CATALOG_ID_OR_REF>
      [--verify-pins] [--pin <PINS_OR_TRUST_JSON>] [--trust <TRUST_JSON>]
      [--trust-sha384 <96_HEX>] [--delegation <DELEGATION_JSON>]
      [--scope-org <ORG>] [--now <UNIX_SECS>]
      [--claim-org <ORG> --claim-ns <NS> --claim-slug <SLUG>] [--json]
  importctl push-snapshot <COWFS_DEV[@SNAP]|COWPACK_FILE>
      --kind rootfs|boot|sysext|confext|home
      --scope official_public|private|org
      --slug <SLUG> --version <VER> [--device <COWFS_DEV>] [--snapshot <SNAP>]
      [--archive] [--root-sha384 <96_HEX>]
      [--publisher <PUB>] [--org <ORG>]
      [--publisher-key-id <ID>] [--key-epoch <N>]
      [--volume-id <VOL>] [--tenant <TENANT>] [--oci-ref <REF>]
      [--delegation-id <ID>] [--description <TEXT>] [--arch <ARCH>]
      [--sign-key <BUNDLE_FILE>] [--release-key <BUNDLE_FILE>]
      [--trust <TRUST_JSON>] [--trust-sha384 <96_HEX>]
      [--stage-official-volume] [--stage-ttl-secs <60..=3600>]
      [--manifest-out <PATH>] [--sig-out <PATH>]
      [--register] [--json]
  importctl stage-official-volume --volume-id <VOL> [--tenant <TENANT>]
      (--delegation-id <ID> | --publisher-key-id <ID> --key-epoch <N>)
      [--root-sha384 <96_HEX>] [--ttl-secs <60..=3600>] [--json]
  importctl verify-manifest <MANIFEST_JSON> --sig <SIG_JSON> --pin <PINS_OR_TRUST_JSON>
      [--delegation <DELEGATION_JSON>] [--trust-sha384 <96_HEX>] [--now <UNIX_SECS>] [--json]
  importctl list [--scope official_public|private|org]
      [--kind rootfs|boot|sysext|confext|home] [--org <ORG>] [--include-revoked] [--json]

Notes:
  - Only official_public (root + cold-root delegation), private, and org scopes are permitted.
    3rd-party public community images are disallowed.
  - Archive import is Linux-faithful: arbitrary ELF binaries, .so/.a libraries, scripts, and
    data blobs are preserved byte-for-byte; only archive safety and quotas are enforced.
";

/// Reserved Worker `publisher_org_id` and canonical ID prefix for `official_public` DDIs.
const OFFICIAL_PUBLISHER_ORG_ID: &str = "official:root";
const OFFICIAL_ID_SEGMENT: &str = "official_public";

#[derive(Clone, Debug, Deserialize)]
struct PublisherPinEntry {
    publisher_key_id: String,
    #[serde(default)]
    scope_org_id: Option<String>,
    #[serde(default)]
    subject_org_id: Option<String>,
    ml_dsa_87_pk_b64: String,
    #[serde(default)]
    dsa_kid_hex: Option<String>,
    slh_dsa_sha2_256s_pk_b64: String,
    #[serde(default)]
    slh_kid_hex: Option<String>,
    #[serde(default)]
    revoked_at: Option<Value>,
}

fn normalize_org_id(raw: &str) -> String {
    if raw.starts_with("org:") {
        raw.to_owned()
    } else {
        format!("org:{raw}")
    }
}

fn canonical_catalog_id_for_manifest(manifest: &CatalogDdiManifestV4) -> Result<String, String> {
    if manifest.scope == CatalogScope::OfficialPublic {
        if manifest.publisher != OFFICIAL_PUBLISHER {
            return Err(format!(
                "official_public manifest publisher '{}' must equal '{OFFICIAL_PUBLISHER}'",
                manifest.publisher
            ));
        }
        return Ok(format!(
            "ddi:{OFFICIAL_ID_SEGMENT}:{}:{}",
            manifest.slug, manifest.version
        ));
    }
    let org_seg = manifest
        .publisher
        .strip_prefix("org:")
        .filter(|s| !s.is_empty() && !s.contains(':') && !s.chars().any(char::is_whitespace))
        .ok_or_else(|| {
            format!(
                "non-official manifest publisher '{}' must have canonical 'org:<slug>' form",
                manifest.publisher
            )
        })?;
    Ok(format!("ddi:{org_seg}:{}:{}", manifest.slug, manifest.version))
}

#[derive(Clone, Debug, Deserialize)]
struct PublisherPinsEnvelope {
    pins: Vec<PublisherPinEntry>,
}

struct LoadedSignBundle {
    bundle: PublisherKeyBundle,
    publisher_key_id: Option<String>,
    key_epoch: Option<u32>,
}

fn parse_scope_strict(raw: &str) -> Result<CatalogScope, String> {
    match raw {
        "official_public" => Ok(CatalogScope::OfficialPublic),
        "private" => Ok(CatalogScope::Private),
        "org" => Ok(CatalogScope::Org),
        other => Err(format!(
            "3rd-party public or unknown catalog scope '{other}' is disallowed; only official_public (root + cold-root delegation), private, and org scopes are permitted"
        )),
    }
}

fn parse_kind_strict(raw: &str) -> Result<DdiKind, String> {
    DdiKind::parse(raw).map_err(|_| {
        format!(
            "unsupported --kind '{raw}' (expected rootfs|boot|sysext|confext|home)"
        )
    })
}

fn parse_positive_u64(flag: &str, raw: &str) -> Result<u64, String> {
    let v = raw
        .parse::<u64>()
        .map_err(|_| format!("invalid integer for {flag}: '{raw}'"))?;
    if v == 0 {
        return Err(format!("{flag} must be >= 1"));
    }
    Ok(v)
}

fn parse_positive_usize(flag: &str, raw: &str) -> Result<usize, String> {
    let v = raw
        .parse::<usize>()
        .map_err(|_| format!("invalid integer for {flag}: '{raw}'"))?;
    if v == 0 {
        return Err(format!("{flag} must be >= 1"));
    }
    Ok(v)
}

fn is_lower_hex_96(s: &str) -> bool {
    s.len() == 96
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn ct_eq_str(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn sha384_hex_local(bytes: &[u8]) -> String {
    let d = cowfs::sha384(bytes);
    cowfs::digest_to_hex(&d)
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn read_file_capped(path: &str, max_bytes: u64) -> Result<Vec<u8>, String> {
    let f = fs::File::open(path).map_err(|e| format!("cannot open '{path}': {e}"))?;
    let mut limited = f.take(max_bytes.saturating_add(1));
    let mut out = Vec::new();
    limited
        .read_to_end(&mut out)
        .map_err(|e| format!("cannot read '{path}': {e}"))?;
    if out.len() as u64 > max_bytes {
        return Err(format!("'{path}' exceeds maximum allowed size ({max_bytes} bytes)"));
    }
    Ok(out)
}

fn decode_b64url_exact(raw: &str, expected_len: usize, label: &str) -> Result<Vec<u8>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(format!("invalid canonical unpadded base64url for {label}"));
    }
    let decoded = URL_SAFE_NO_PAD
        .decode(trimmed.as_bytes())
        .map_err(|_| format!("invalid base64url encoding for {label}"))?;
    if decoded.len() != expected_len || URL_SAFE_NO_PAD.encode(&decoded) != trimmed {
        return Err(format!(
            "invalid {label} length or non-canonical base64url (expected {expected_len} bytes, got {})",
            decoded.len()
        ));
    }
    Ok(decoded)
}

fn load_sign_bundle(path: &str) -> Result<LoadedSignBundle, String> {
    let raw_bytes = Zeroizing::new(read_file_capped(path, MAX_META_FILE_BYTES)?);
    let text = Zeroizing::new(
        String::from_utf8(raw_bytes.to_vec())
            .map_err(|_| format!("signing key bundle '{path}' must be UTF-8"))?,
    );
    let trimmed = text.trim();
    if trimmed.starts_with('{') {
        let mut parsed: Value = serde_json::from_str(trimmed)
            .map_err(|e| format!("invalid JSON signing bundle '{path}': {e}"))?;
        let b64 = Zeroizing::new(
            parsed
                .get("offline_bundle_b64")
                .or_else(|| parsed.get("bundle_b64"))
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    format!(
                        "signing bundle '{path}' missing string field 'offline_bundle_b64'"
                    )
                })?
                .to_owned(),
        );
        let publisher_key_id = parsed
            .get("publisher_key_id")
            .or_else(|| parsed.get("id"))
            .and_then(Value::as_str)
            .map(str::to_owned);
        let key_epoch = parsed
            .get("key_epoch")
            .or_else(|| parsed.get("key_version"))
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok());
        // Scrub secret field from parsed JSON Value before drop.
        if let Some(obj) = parsed.as_object_mut() {
            obj.remove("offline_bundle_b64");
            obj.remove("bundle_b64");
        }
        let seed_bytes = Zeroizing::new(decode_b64url_exact(
            &b64,
            PUBLISHER_BUNDLE_PLAINTEXT_LEN,
            "offline_bundle_b64",
        )?);
        let bundle = PublisherKeyBundle::from_bytes(&seed_bytes)?;
        Ok(LoadedSignBundle {
            bundle,
            publisher_key_id,
            key_epoch,
        })
    } else {
        let seed_bytes = Zeroizing::new(decode_b64url_exact(
            trimmed,
            PUBLISHER_BUNDLE_PLAINTEXT_LEN,
            "publisher key bundle",
        )?);
        let bundle = PublisherKeyBundle::from_bytes(&seed_bytes)?;
        Ok(LoadedSignBundle {
            bundle,
            publisher_key_id: None,
            key_epoch: None,
        })
    }
}

/// Reserved signing domain for OCI 1.1 dual-signed v4 artifact signature referrers
/// (`application/vnd.os.signature.v4+json`, `#134` R2-B3).
const SIGNING_DOMAIN_OCI_ARTIFACT_V4: &str = "os.oci.artifact.v4";

/// Returns `true` iff `raw` is a digest-pinned OCI reference `<repo>@sha256:<64 lowercase hex>`
/// (`#134` R2-H11). Rejects tag-only references, uppercase hex, whitespace, and control chars.
fn is_digest_pinned_oci_ref(raw: &str) -> bool {
    let trimmed = raw.strip_prefix("oci:").unwrap_or(raw);
    let Some((repo, digest)) = trimmed.split_once('@') else {
        return false;
    };
    if repo.is_empty()
        || repo.len() > 256
        || !repo.is_ascii()
        || repo.chars().any(|c| c.is_whitespace() || c.is_control())
        || repo.contains(['@', '*', '?', '#'])
    {
        return false;
    }
    let Some(hex) = digest.strip_prefix("sha256:") else {
        return false;
    };
    hex.len() == 64
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn sign_oci_artifact_dual(
    subject_bytes: &[u8],
    bundle: &PublisherKeyBundle,
) -> Result<DualSignatureV4, String> {
    let (mldsa_sig, slh_sig) = sign_dual_with_publisher_bundle_ctx(
        bundle,
        subject_bytes,
        SIGNING_DOMAIN_OCI_ARTIFACT_V4.as_bytes(),
    )?;
    let pubkeys = bundle.public_keys();
    Ok(DualSignatureV4 {
        version: SIGNATURE_VERSION,
        domain: SIGNING_DOMAIN_OCI_ARTIFACT_V4.to_owned(),
        mldsa: Detached {
            format: "os.signature".into(),
            version: SIGNATURE_VERSION,
            alg: ALG_ML_DSA_87.into(),
            key: pubkeys.dsa_kid_hex,
            signature: URL_SAFE_NO_PAD.encode(&mldsa_sig),
        },
        slh: Detached {
            format: "os.signature".into(),
            version: SIGNATURE_VERSION,
            alg: ALG_SLH_DSA_SHA2_256S.into(),
            key: pubkeys.slh_kid_hex,
            signature: URL_SAFE_NO_PAD.encode(&slh_sig),
        },
    })
}

fn sign_catalog_manifest_dual(
    manifest_json: &str,
    bundle: &PublisherKeyBundle,
) -> Result<DualSignatureV4, String> {
    let manifest = CatalogDdiManifestV4::parse(manifest_json.as_bytes())
        .map_err(|e| format!("invalid catalog manifest: {e}"))?;
    let transcript = catalog_ddi_v4_transcript(&manifest, manifest_json.as_bytes())
        .map_err(|e| format!("cannot compute catalog transcript: {e}"))?;
    let (mldsa_sig, slh_sig) = sign_dual_with_publisher_bundle_ctx(
        bundle,
        &transcript,
        SIGNING_DOMAIN_CATALOG_DDI_V4.as_bytes(),
    )?;
    let pubkeys = bundle.public_keys();
    Ok(DualSignatureV4 {
        version: SIGNATURE_VERSION,
        domain: SIGNING_DOMAIN_CATALOG_DDI_V4.to_owned(),
        mldsa: Detached {
            format: "os.signature".into(),
            version: SIGNATURE_VERSION,
            alg: ALG_ML_DSA_87.into(),
            key: pubkeys.dsa_kid_hex,
            signature: URL_SAFE_NO_PAD.encode(&mldsa_sig),
        },
        slh: Detached {
            format: "os.signature".into(),
            version: SIGNATURE_VERSION,
            alg: ALG_SLH_DSA_SHA2_256S.into(),
            key: pubkeys.slh_kid_hex,
            signature: URL_SAFE_NO_PAD.encode(&slh_sig),
        },
    })
}

fn pin_is_revoked(pin: &PublisherPinEntry) -> bool {
    matches!(pin.revoked_at, Some(ref v) if !v.is_null())
}

fn parse_pins_json(bytes: &[u8]) -> Result<Vec<PublisherPinEntry>, String> {
    if let Ok(env) = serde_json::from_slice::<PublisherPinsEnvelope>(bytes) {
        return Ok(env.pins);
    }
    if let Ok(arr) = serde_json::from_slice::<Vec<PublisherPinEntry>>(bytes) {
        return Ok(arr);
    }
    if let Ok(single) = serde_json::from_slice::<PublisherPinEntry>(bytes) {
        return Ok(vec![single]);
    }
    Err("unrecognized publisher pins JSON format (expected {pins:[...]}, [...], or pin object)".into())
}

fn verify_manifest_against_pins(
    manifest_bytes: &[u8],
    dual_sig: &DualSignatureV4,
    pins: &[PublisherPinEntry],
    expected_subject_org_id: Option<&str>,
    expected_scope_org_id: Option<&str>,
) -> Result<(CatalogDdiManifestV4, String, String), String> {
    let manifest = CatalogDdiManifestV4::parse(manifest_bytes)
        .map_err(|e| format!("invalid CatalogDdiManifestV4: {e}"))?;
    if manifest.scope == CatalogScope::OfficialPublic {
        return Err(
            "official_public manifests MUST be verified against a pinned os.trust v4 anchor and cold-root delegation, not org publisher pins"
                .into(),
        );
    }
    if let Some(exp_org) = expected_subject_org_id
        && exp_org != manifest.publisher
    {
        return Err(format!(
            "signed manifest.publisher '{}' does not match expected subject_org_id '{exp_org}'",
            manifest.publisher
        ));
    }
    let mut last_err: Option<String> = None;
    for pin in pins {
        if pin.publisher_key_id != manifest.publisher_key_id {
            continue;
        }
        if let (Some(exp_scope), Some(pin_scope)) =
            (expected_scope_org_id, pin.scope_org_id.as_deref())
            && pin_scope != exp_scope
        {
            continue;
        }
        // H7 (#134): Strictly bind signed `manifest.publisher` to the independent pin's
        // `subject_org_id` (missing or mismatched `subject_org_id` is ALWAYS rejected!).
        match pin.subject_org_id.as_deref() {
            Some(pin_org) if pin_org == manifest.publisher => {}
            Some(pin_org) => {
                last_err = Some(format!(
                    "independent publisher pin '{}' is bound to subject_org_id '{pin_org}', not signed manifest.publisher '{}'",
                    pin.publisher_key_id, manifest.publisher
                ));
                continue;
            }
            None => {
                last_err = Some(format!(
                    "independent publisher pin '{}' is missing required subject_org_id binding for manifest.publisher '{}'",
                    pin.publisher_key_id, manifest.publisher
                ));
                continue;
            }
        }
        if pin_is_revoked(pin) {
            last_err = Some(format!(
                "pinned publisher key '{}' is revoked",
                pin.publisher_key_id
            ));
            continue;
        }
        let mldsa_pk = decode_b64url_exact(
            &pin.ml_dsa_87_pk_b64,
            ML_DSA_87_PUBLIC_KEY_LEN,
            "pin ml_dsa_87_pk_b64",
        )?;
        let slh_pk = decode_b64url_exact(
            &pin.slh_dsa_sha2_256s_pk_b64,
            SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN,
            "pin slh_dsa_sha2_256s_pk_b64",
        )?;
        let derived_dsa = publisher_dsa_kid_hex(&mldsa_pk);
        let derived_slh = publisher_slh_kid_hex(&slh_pk);
        if let Some(ref kid) = pin.dsa_kid_hex
            && *kid != derived_dsa
        {
            return Err(format!(
                "pin '{}' dsa_kid_hex does not match ml_dsa_87_pk_b64",
                pin.publisher_key_id
            ));
        }
        if let Some(ref kid) = pin.slh_kid_hex
            && *kid != derived_slh
        {
            return Err(format!(
                "pin '{}' slh_kid_hex does not match slh_dsa_sha2_256s_pk_b64",
                pin.publisher_key_id
            ));
        }
        match verify_catalog_ddi_v4(manifest_bytes, dual_sig, &mldsa_pk, &slh_pk) {
            Ok(verified) => return Ok(verified),
            Err(e) => last_err = Some(format!("dual-signature verification failed: {e}")),
        }
    }
    Err(last_err.unwrap_or_else(|| {
        format!(
            "no active independent publisher pin found for publisher '{}' / publisher_key_id '{}' (never trusting unpinned catalog metadata)",
            manifest.publisher, manifest.publisher_key_id
        )
    }))
}

fn parse_pinned_trust(trust_bytes: &[u8], expected_sha384: Option<&str>) -> Result<Trust, String> {
    if let Some(pin_hex) = expected_sha384 {
        if !is_lower_hex_96(pin_hex) {
            return Err("--trust-sha384 must be a 96-character lowercase hex SHA-384 digest".into());
        }
        let actual = sha384_hex_local(trust_bytes);
        if !ct_eq_str(&actual, pin_hex) {
            return Err(format!(
                "trust bundle SHA-384 mismatch: expected {pin_hex}, got {actual}"
            ));
        }
    }
    Trust::parse(trust_bytes).map_err(|e| format!("invalid os.trust v4 bundle: {e}"))
}

fn verify_official_manifest(
    manifest_bytes: &[u8],
    dual_sig: &DualSignatureV4,
    trust: &Trust,
    explicit_delegation: Option<&SignedColdRootDelegationV4>,
    now: u64,
) -> Result<(CatalogDdiManifestV4, String, String), String> {
    let manifest = CatalogDdiManifestV4::parse(manifest_bytes)
        .map_err(|e| format!("invalid CatalogDdiManifestV4: {e}"))?;
    if let Some(del) = explicit_delegation {
        return verify_official_catalog_ddi_v4(manifest_bytes, dual_sig, del, trust, now)
            .map_err(|e| format!("official dual-signature verification failed: {e}"));
    }
    let mut last_err: Option<String> = None;
    for del in &trust.delegations {
        if del.delegation.publisher_key_id == manifest.publisher_key_id
            && del.delegation.key_epoch == manifest.key_epoch
        {
            match verify_official_catalog_ddi_v4(manifest_bytes, dual_sig, del, trust, now) {
                Ok(ok) => return Ok(ok),
                Err(e) => last_err = Some(e.to_string()),
            }
        }
    }
    Err(last_err.unwrap_or_else(|| {
        format!(
            "no matching ColdRootDelegationV4 found for publisher_key_id '{}' epoch {} (pass --delegation <file>)",
            manifest.publisher_key_id, manifest.key_epoch
        )
    }))
}

fn batch_call(call: Call) -> Result<Value, abi::Error> {
    #[cfg(test)]
    if let Some(res) = tests::mock_batch_call(&call) {
        return res;
    }
    let reply = os_posix::batch(&[call])
        .map_err(|e| abi::Error::because(Errno::EIO, e.to_string()))?;
    reply
        .results
        .into_iter()
        .next()
        .ok_or_else(|| abi::Error::from(Errno::EIO))?
        .into_result()
}

/// Run authoritative kernel `COWFS_IOC_FSCK` against a `/dev/...` `os-cowfs` device or an
/// `OSCOWA1` `.cowpack` archive to compute & verify its authentic cowtree Merkle root head
/// (`#134` H9).
fn fsck_cowfs_snapshot(
    target_path: &str,
    expected_volume: Option<String>,
    snapshot: Option<String>,
    archive: bool,
) -> Result<CowfsFsckResp, String> {
    let opened = batch_call(Call::Open {
        path: target_path.to_owned(),
        flags: abi::O_RDONLY,
        mode: 0,
        size: None,
        sha256: None,
        version: None,
    })
    .map_err(|e| {
        if matches!(e.errno, Errno::EACCES | Errno::EPERM) {
            format!("permission denied on {target_path}; re-run with sudo")
        } else {
            format!("cannot open cowfs target '{target_path}': {e}")
        }
    })?;
    let fd = opened["fd"]
        .as_u64()
        .ok_or_else(|| "cowfs target open returned no fd".to_owned())? as u32;
    let req = CowfsFsckReq {
        volume: expected_volume,
        snapshot,
        archive,
    };
    let res = batch_call(Call::Ioctl {
        fd: fd.into(),
        request: cowfs_ioctl::COWFS_IOC_FSCK,
        arg: serde_json::to_value(&req).map_err(|e| e.to_string())?,
    })
    .map_err(|e| format!("COWFS_IOC_FSCK failed on '{target_path}': {e}"))
    .and_then(|v| serde_json::from_value::<CowfsFsckResp>(v).map_err(|e| e.to_string()));
    let _ = batch_call(Call::Close { fd: fd.into() });
    let resp = res?;
    if !resp.ok {
        return Err(format!(
            "cowfs Merkle fsck failed on '{target_path}': {}",
            resp.errors.join("; ")
        ));
    }
    if !is_lower_hex_96(&resp.root) || resp.root.bytes().all(|b| b == b'0') {
        return Err(format!(
            "cowfs fsck returned invalid or zero cowtree root digest '{}'",
            resp.root
        ));
    }
    Ok(resp)
}

/// Upload native `COWP` snapshot packs from an attached `/dev/...` `os-cowfs` device via
/// `COWFS_IOC_OCI_PUSH` (`#134` H9 / R2-H10). `allow_public_unencrypted` is enabled strictly for
/// `official_public`; `private` and `org` snapshots always remain ZK-encrypted. Validates
/// `expected_volume` against the opened device inside the ioctl and returns the kernel receipt
/// carrying the exact uploaded `volume`, `root_sha384`, `manifest_digest`, and `manifest_bytes_b64`.
fn push_cowfs_packs_oci(
    dev_path: &str,
    reference: &str,
    expected_volume: Option<String>,
    snapshot: Option<String>,
    expected_root_sha384: Option<String>,
    scope: CatalogScope,
) -> Result<CowfsOciPushResp, String> {
    let opened = batch_call(Call::Open {
        path: dev_path.to_owned(),
        flags: abi::O_RDONLY,
        mode: 0,
        size: None,
        sha256: None,
        version: None,
    })
    .map_err(|e| {
        if matches!(e.errno, Errno::EACCES | Errno::EPERM) {
            format!("permission denied on {dev_path}; re-run with sudo")
        } else {
            format!("cannot open cowfs device '{dev_path}': {e}")
        }
    })?;
    let fd = opened["fd"]
        .as_u64()
        .ok_or_else(|| "cowfs device open returned no fd".to_owned())? as u32;
    let req = CowfsOciPushReq {
        reference: reference.to_owned(),
        volume: expected_volume,
        snapshot,
        tar: false,
        max_layers_per_shard: None,
        allow_public_unencrypted: scope == CatalogScope::OfficialPublic,
        expected_root_sha384,
        attach_signature: None,
    };
    let res = batch_call(Call::Ioctl {
        fd: fd.into(),
        request: cowfs_ioctl::COWFS_IOC_OCI_PUSH,
        arg: serde_json::to_value(&req).map_err(|e| e.to_string())?,
    })
    .map_err(|e| format!("COWP snapshot upload (COWFS_IOC_OCI_PUSH) failed on '{dev_path}': {e}"))
    .and_then(|v| serde_json::from_value::<CowfsOciPushResp>(v).map_err(|e| e.to_string()));
    let _ = batch_call(Call::Close { fd: fd.into() });
    res
}

/// Dual-sign the exact uploaded OCI manifest/index bytes locally under `os.oci.artifact.v4`,
/// optionally verify the generated dual signature against a pinned `os.trust` bundle over those
/// exact bytes (`#134` R4-H14), and attach the mandatory `application/vnd.os.signature.v4+json`
/// referrer via `COWFS_IOC_OCI_PUSH` (`#134` R2-B3). Private signing keys never cross the ioctl
/// boundary.
fn sign_and_attach_oci_signature_referrer(
    dev_path: &str,
    pushed: &CowfsOciPushResp,
    expected_volume: Option<String>,
    bundle: &PublisherKeyBundle,
    verify_trust: Option<&Trust>,
) -> Result<String, String> {
    let raw_b64 = pushed.manifest_bytes_b64.as_deref().ok_or_else(|| {
        "COWFS_IOC_OCI_PUSH receipt missing manifest_bytes_b64; cannot attach required v4 OCI signature referrer"
            .to_owned()
    })?;
    let manifest_bytes = BASE64_STD
        .decode(raw_b64.trim())
        .map_err(|e| format!("invalid manifest_bytes_b64 in push receipt: {e}"))?;
    let computed_digest = cowfs::oci_sha256(&manifest_bytes).to_prefixed();
    if !ct_eq_str(&computed_digest, &pushed.manifest_digest) {
        return Err(format!(
            "push receipt manifest_bytes_b64 sha256 ({computed_digest}) disagrees with manifest_digest ({})",
            pushed.manifest_digest
        ));
    }
    if let Some(sz) = pushed.manifest_size
        && sz != manifest_bytes.len() as u64
    {
        return Err(format!(
            "push receipt manifest_size ({sz}) disagrees with decoded manifest length ({})",
            manifest_bytes.len()
        ));
    }
    let dual = sign_oci_artifact_dual(&manifest_bytes, bundle)?;
    let sig_json = serde_json::to_string(&dual)
        .map_err(|e| format!("cannot encode os.oci.artifact.v4 signature: {e}"))?;
    if let Some(trust) = verify_trust {
        // R4-H14 (#134): Cryptographically verify the generated `os.oci.artifact.v4` dual
        // signature against pinned `os.trust` (`release_keys` / `release_slh_keys` + revocations)
        // over the exact uploaded manifest bytes BEFORE attaching the OCI referrer.
        trust
            .verify_dual(
                SIGNING_DOMAIN_OCI_ARTIFACT_V4,
                &manifest_bytes,
                sig_json.as_bytes(),
            )
            .map_err(|e| {
                format!(
                    "refusing to attach os.oci.artifact.v4 OCI signature referrer: pinned os.trust verification failed over uploaded manifest bytes: {e}"
                )
            })?;
    }
    let pinned_ref = format!("{}@{}", pushed.repo, pushed.manifest_digest);
    let opened = batch_call(Call::Open {
        path: dev_path.to_owned(),
        flags: abi::O_RDONLY,
        mode: 0,
        size: None,
        sha256: None,
        version: None,
    })
    .map_err(|e| format!("cannot open cowfs device '{dev_path}' to attach OCI signature: {e}"))?;
    let fd = opened["fd"]
        .as_u64()
        .ok_or_else(|| "cowfs device open returned no fd".to_owned())? as u32;
    let req = CowfsOciPushReq {
        reference: pinned_ref,
        volume: expected_volume,
        snapshot: None,
        tar: false,
        max_layers_per_shard: None,
        allow_public_unencrypted: false,
        expected_root_sha384: None,
        attach_signature: Some(CowfsOciAttachSig {
            subject_digest: pushed.manifest_digest.clone(),
            subject_media_type: pushed.media_type.clone(),
            subject_size: manifest_bytes.len() as u64,
            signature_json: sig_json,
        }),
    };
    let res = batch_call(Call::Ioctl {
        fd: fd.into(),
        request: cowfs_ioctl::COWFS_IOC_OCI_PUSH,
        arg: serde_json::to_value(&req).map_err(|e| e.to_string())?,
    })
    .map_err(|e| {
        format!("failed to attach os.oci.artifact.v4 signature referrer on '{dev_path}': {e}")
    })
    .and_then(|v| serde_json::from_value::<CowfsOciPushResp>(v).map_err(|e| e.to_string()))
    .map(|r| r.manifest_digest);
    let _ = batch_call(Call::Close { fd: fd.into() });
    res
}

/// Extract & verify the exact uploaded cowtree Merkle root head from a `COWFS_IOC_OCI_PUSH`
/// receipt (`#134` R2-H10).
fn verified_push_receipt_root(
    pushed: &CowfsOciPushResp,
    expected_volume: &str,
    explicit_root: Option<&str>,
) -> Result<(String, String), String> {
    if let Some(ref pushed_vol) = pushed.volume
        && pushed_vol != expected_volume
    {
        return Err(format!(
            "COWFS_IOC_OCI_PUSH uploaded volume '{pushed_vol}' but verified volume was '{expected_volume}'"
        ));
    }
    let root = pushed.root_sha384.as_deref().ok_or_else(|| {
        "COWFS_IOC_OCI_PUSH receipt missing authoritative root_sha384 cowtree head".to_owned()
    })?;
    if !is_lower_hex_96(root) || root.bytes().all(|b| b == b'0') {
        return Err(format!(
            "COWFS_IOC_OCI_PUSH receipt returned invalid or zero root_sha384 '{root}'"
        ));
    }
    if let Some(exp) = explicit_root
        && !ct_eq_str(exp, root)
    {
        return Err(format!(
            "--root-sha384 ({exp}) disagrees with uploaded cowfs Merkle root ({root})"
        ));
    }
    let pinned_ref = format!("{}@{}", pushed.repo, pushed.manifest_digest);
    if !is_digest_pinned_oci_ref(&pinned_ref) {
        return Err(format!(
            "COWFS_IOC_OCI_PUSH did not return a digest-pinned sha256 manifest digest: '{pinned_ref}'"
        ));
    }
    Ok((root.to_owned(), pinned_ref))
}

/// Authoritatively verify a remote `cowfs` backing `(tenant, volume_id)` head digest and
/// encryption mode via Worker preflight `POST /api/cloud/catalog/verify-backing` (`#134` R4-H13).
/// Unlike scraping `/api/cloud/context`, this validates the live STORAGE DO head directly so
/// ordinary unlabelled CowFS sysroots and staged/non-sysroot `official_public` volumes are both
/// verified accurately before pushing `--oci-ref` artifacts or registering catalog entries.
fn verify_remote_backing_volume_exists(
    volume_id: &str,
    expected_tenant: Option<&str>,
    org: Option<&str>,
    verified_root_sha384: &str,
    scope: CatalogScope,
) -> Result<String, String> {
    let volume_id = volume_id.trim();
    if volume_id.is_empty() {
        return Err("backing remote cowfs verification requires a non-empty --volume-id".into());
    }
    if !is_lower_hex_96(verified_root_sha384) || verified_root_sha384.bytes().all(|b| b == b'0') {
        return Err(format!(
            "backing verification requires a verified non-zero 96-hex cowtree Merkle root head, got '{verified_root_sha384}'"
        ));
    }
    let want_zk = scope != CatalogScope::OfficialPublic;
    let want_mode = if want_zk {
        ENCRYPTION_MODE_ENCRYPTED
    } else {
        ENCRYPTION_MODE_PUBLIC_UNENCRYPTED
    };
    let mut req = json!({
        "scope": scope.as_str(),
        "volume_id": volume_id,
        "expected_root_sha384": verified_root_sha384,
        "zk_encrypted": want_zk,
    });
    if let Some(t) = expected_tenant.map(str::trim).filter(|s| !s.is_empty()) {
        req["tenant"] = json!(t);
    }
    if let Some(o) = org.map(str::trim).filter(|s| !s.is_empty()) {
        if o.starts_with("org:") {
            req["org_id"] = json!(o);
        } else {
            req["org"] = json!(o);
        }
    }
    let body = check_status(cloud_api(
        "POST",
        "/api/cloud/catalog/verify-backing",
        Some(req),
    )?)
    .map_err(|e| format!("backing verification failed for volume '{volume_id}': {e}"))?;
    if body["ok"].as_bool() != Some(true) {
        return Err(format!(
            "backing verification response for volume '{volume_id}' missing ok=true"
        ));
    }
    let resp_root = body["root_digest"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            format!(
                "backing verification response for volume '{volume_id}' missing authoritative root_digest"
            )
        })?;
    if !is_lower_hex_96(resp_root) || !ct_eq_str(resp_root, verified_root_sha384) {
        return Err(format!(
            "backing remote cowfs volume '{volume_id}' storage head ({resp_root}) disagrees with verified cowtree head ({verified_root_sha384})"
        ));
    }
    let resp_mode = body["encryption_mode"].as_str().ok_or_else(|| {
        format!("backing verification response for volume '{volume_id}' missing encryption_mode")
    })?;
    let resp_zk = body["zk_encrypted"].as_bool().ok_or_else(|| {
        format!("backing verification response for volume '{volume_id}' missing zk_encrypted")
    })?;
    if resp_mode != want_mode || resp_zk != want_zk {
        return Err(format!(
            "backing remote cowfs volume '{volume_id}' encryption mode ({resp_mode}, zk_encrypted={resp_zk}) disagrees with scope '{}' (expected {want_mode}, zk_encrypted={want_zk})",
            scope.as_str()
        ));
    }
    let resp_tenant = body["tenant"]
        .as_str()
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .ok_or_else(|| {
            format!("backing verification response for volume '{volume_id}' missing tenant")
        })?;
    if let Some(exp) = expected_tenant.map(str::trim).filter(|s| !s.is_empty())
        && resp_tenant != exp
    {
        return Err(format!(
            "backing remote cowfs volume '{volume_id}' resolved tenant '{resp_tenant}' disagrees with requested --tenant '{exp}'"
        ));
    }
    Ok(resp_tenant.to_owned())
}

/// Request a bounded-TTL `official_public` volume staging grant via
/// `POST /api/cloud/catalog/stage-official-volume` (`#134` R4-H10 / R4-H13) so a fresh
/// non-sysroot volume may seal its initial `PublicUnencrypted` head before catalog publication.
fn stage_official_public_volume(
    volume_id: &str,
    tenant: Option<&str>,
    delegation_id: Option<&str>,
    publisher_key_id: Option<&str>,
    key_epoch: Option<u32>,
    expected_root_sha384: Option<&str>,
    ttl_secs: Option<u64>,
) -> Result<Value, String> {
    let volume_id = volume_id.trim();
    if volume_id.is_empty() {
        return Err("stage-official-volume requires a non-empty --volume-id".into());
    }
    let del_id = delegation_id.map(str::trim).filter(|s| !s.is_empty());
    let pub_kid = publisher_key_id.map(str::trim).filter(|s| !s.is_empty());
    if del_id.is_none() && !(pub_kid.is_some() && key_epoch.is_some()) {
        return Err(
            "stage-official-volume requires --delegation-id <ID> or both --publisher-key-id <ID> and --key-epoch <N>"
                .into(),
        );
    }
    if let Some(epoch) = key_epoch
        && epoch == 0
    {
        return Err("--key-epoch must be >= 1".into());
    }
    if let Some(root) = expected_root_sha384
        && (!is_lower_hex_96(root) || root.bytes().all(|b| b == b'0'))
    {
        return Err(format!(
            "stage-official-volume --root-sha384 must be a non-zero 96-hex SHA-384 digest, got '{root}'"
        ));
    }
    if let Some(ttl) = ttl_secs
        && !(60..=3600).contains(&ttl)
    {
        return Err(format!(
            "stage-official-volume TTL must be between 60 and 3600 seconds, got {ttl}"
        ));
    }
    let mut req = json!({ "volume_id": volume_id });
    if let Some(t) = tenant.map(str::trim).filter(|s| !s.is_empty()) {
        req["tenant"] = json!(t);
    }
    if let Some(id) = del_id {
        req["delegation_id"] = json!(id);
    }
    if let Some(kid) = pub_kid {
        req["publisher_key_id"] = json!(kid);
    }
    if let Some(epoch) = key_epoch {
        req["key_epoch"] = json!(epoch);
    }
    if let Some(root) = expected_root_sha384 {
        req["expected_root_sha384"] = json!(root);
    }
    if let Some(ttl) = ttl_secs {
        req["ttl_secs"] = json!(ttl);
    }
    let body = check_status(cloud_api(
        "POST",
        "/api/cloud/catalog/stage-official-volume",
        Some(req),
    )?)
    .map_err(|e| format!("failed to stage official_public volume '{volume_id}': {e}"))?;
    if body["ok"].as_bool() != Some(true)
        || body["volume_id"].as_str() != Some(volume_id)
        || body["tenant"].as_str().is_none_or(|s| s.trim().is_empty())
        || body["delegation_id"]
            .as_str()
            .is_none_or(|s| s.trim().is_empty())
        || body["expires_at_ms"].as_u64().is_none()
    {
        return Err(format!(
            "malformed stage-official-volume response for volume '{volume_id}': {body}"
        ));
    }
    Ok(body)
}

fn maybe_stage_official_volume_for_meta(
    meta: &PublishMetaArgs,
    volume_id: &str,
    expected_root_sha384: Option<&str>,
) -> Result<Option<Value>, String> {
    if !meta.stage_official_volume {
        if meta.stage_ttl_secs.is_some() {
            return Err("--stage-ttl-secs requires --stage-official-volume".into());
        }
        return Ok(None);
    }
    if meta.scope != Some(CatalogScope::OfficialPublic) {
        return Err("--stage-official-volume applies only to --scope official_public".into());
    }
    let loaded = if meta.delegation_id.is_none()
        && (meta.publisher_key_id.is_none() || meta.key_epoch.is_none())
    {
        meta.sign_key.as_deref().map(load_sign_bundle).transpose()?
    } else {
        None
    };
    let pub_kid = meta
        .publisher_key_id
        .as_deref()
        .or_else(|| loaded.as_ref().and_then(|k| k.publisher_key_id.as_deref()));
    let key_epoch = meta
        .key_epoch
        .or_else(|| loaded.as_ref().and_then(|k| k.key_epoch));
    stage_official_public_volume(
        volume_id,
        meta.tenant.as_deref(),
        meta.delegation_id.as_deref(),
        pub_kid,
        key_epoch,
        expected_root_sha384,
        meta.stage_ttl_secs,
    )
    .map(Some)
}

fn cloud_api(method: &str, path: &str, body: Option<Value>) -> Result<CloudApiIoctlResp, String> {
    #[cfg(test)]
    if let Some(res) = tests::mock_cloud_api(method, path, body.clone()) {
        return res;
    }
    let opened = batch_call(Call::Open {
        path: CLOUD_CTL_DEVICE.into(),
        flags: abi::O_RDWR,
        mode: 0,
        size: None,
        sha256: None,
        version: None,
    })
    .map_err(format_cloud_ctl_open_error)?;
    let fd = opened["fd"]
        .as_u64()
        .ok_or_else(|| "cloud-ctl returned no file descriptor".to_owned())? as u32;
    let res = (|| {
        let req = CloudApiIoctlReq {
            method: method.to_owned(),
            path: path.to_owned(),
            body,
        };
        let raw = batch_call(Call::Ioctl {
            fd: fd.into(),
            request: CLOUD_CTL_IOCTL,
            arg: serde_json::to_value(req).map_err(|e| e.to_string())?,
        })
        .map_err(|e| {
            if matches!(e.errno, Errno::EACCES | Errno::EPERM) {
                format_cloud_ctl_open_error(e)
            } else {
                e.to_string()
            }
        })?;
        serde_json::from_value::<CloudApiIoctlResp>(raw).map_err(|e| e.to_string())
    })();
    let _ = batch_call(Call::Close { fd: fd.into() });
    res
}

fn check_status(resp: CloudApiIoctlResp) -> Result<Value, String> {
    if (200..300).contains(&resp.status) {
        return Ok(resp.body);
    }
    let err = resp
        .body
        .get("error")
        .and_then(Value::as_str)
        .unwrap_or("cloud request failed");
    let detail = resp
        .body
        .get("message")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|m| !m.is_empty() && *m != err);
    match detail {
        Some(m) => Err(format!("HTTP {}: {err}: {m}", resp.status)),
        None => Err(format!("HTTP {}: {err}", resp.status)),
    }
}

fn import_tar_into_cowfs_device(
    tar_path: &str,
    dev_path: &str,
    snapshot_name: Option<String>,
    target_volume: Option<String>,
    strip_setuid: bool,
) -> Result<CowfsOciImportResp, String> {
    let dev_open = batch_call(Call::Open {
        path: dev_path.to_owned(),
        flags: abi::O_RDWR,
        mode: 0,
        size: None,
        sha256: None,
        version: None,
    })
    .map_err(|e| {
        if matches!(e.errno, Errno::EACCES | Errno::EPERM) {
            format!("permission denied on {dev_path}; re-run with sudo")
        } else {
            format!("cannot open cowfs device '{dev_path}': {e}")
        }
    })?;
    let dev_fd = dev_open["fd"]
        .as_u64()
        .ok_or_else(|| "device open returned no fd".to_owned())? as u32;
    let in_open = batch_call(Call::Open {
        path: tar_path.to_owned(),
        flags: abi::O_RDONLY,
        mode: 0,
        size: None,
        sha256: None,
        version: None,
    });
    let in_fd = match in_open {
        Ok(v) => match v["fd"].as_u64() {
            Some(f) => f as u32,
            None => {
                let _ = batch_call(Call::Close { fd: dev_fd.into() });
                return Err("archive open returned no fd".into());
            }
        },
        Err(e) => {
            let _ = batch_call(Call::Close { fd: dev_fd.into() });
            return Err(format!("cannot open archive '{tar_path}': {e}"));
        }
    };
    let req = CowfsOciImportReq {
        stream_fd: in_fd,
        snapshot_name,
        target_volume,
        strip_setuid,
        expected_diff_id: None,
    };
    let res = batch_call(Call::Ioctl {
        fd: dev_fd.into(),
        request: cowfs_ioctl::COWFS_IOC_OCI_IMPORT,
        arg: serde_json::to_value(&req).map_err(|e| e.to_string())?,
    })
    .map_err(|e| format!("cowfs OCI import failed on '{dev_path}': {e}"))
    .and_then(|v| serde_json::from_value::<CowfsOciImportResp>(v).map_err(|e| e.to_string()));
    let _ = batch_call(Call::Close { fd: in_fd.into() });
    let _ = batch_call(Call::Close { fd: dev_fd.into() });
    res
}

/// Verify that a release signing bundle's ML-DSA-87 and SLH-DSA-SHA2-256s keys are both
/// non-revoked and actively authorized in `trust.release_keys` / `trust.release_slh_keys`
/// (never catalog-only `ColdRootDelegationV4` keys or unknown keys, `#134` R4-H14).
fn verify_release_key_authorized_in_trust(
    bundle: &PublisherKeyBundle,
    trust: &Trust,
) -> Result<(), String> {
    let pks = bundle.public_keys();
    if trust.revoked.contains(&pks.dsa_kid_hex) {
        return Err(format!(
            "--release-key ML-DSA-87 key '{}' is revoked in pinned os.trust",
            pks.dsa_kid_hex
        ));
    }
    if trust.revoked.contains(&pks.slh_kid_hex) {
        return Err(format!(
            "--release-key SLH-DSA-SHA2-256s key '{}' is revoked in pinned os.trust",
            pks.slh_kid_hex
        ));
    }
    let is_delegation_only = trust.delegations.iter().any(|del| {
        del.delegation.dsa_kid_hex == pks.dsa_kid_hex
            || del.delegation.slh_kid_hex == pks.slh_kid_hex
    });
    let Some(dsa_entry) = trust.release_keys.get(&pks.dsa_kid_hex) else {
        return Err(if is_delegation_only {
            format!(
                "--release-key ML-DSA-87 key '{}' is a catalog-only ColdRootDelegationV4 key, not authorized in os.trust release_keys for os.oci.artifact.v4",
                pks.dsa_kid_hex
            )
        } else {
            format!(
                "--release-key ML-DSA-87 key '{}' is not authorized in pinned os.trust release_keys for os.oci.artifact.v4",
                pks.dsa_kid_hex
            )
        });
    };
    let Some(slh_entry) = trust.release_slh_keys.get(&pks.slh_kid_hex) else {
        return Err(if is_delegation_only {
            format!(
                "--release-key SLH-DSA-SHA2-256s key '{}' is a catalog-only ColdRootDelegationV4 key, not authorized in os.trust release_slh_keys for os.oci.artifact.v4",
                pks.slh_kid_hex
            )
        } else {
            format!(
                "--release-key SLH-DSA-SHA2-256s key '{}' is not authorized in pinned os.trust release_slh_keys for os.oci.artifact.v4",
                pks.slh_kid_hex
            )
        });
    };
    let expected_dsa_pk = URL_SAFE_NO_PAD
        .decode(dsa_entry.public_key.trim())
        .map_err(|e| format!("invalid pinned os.trust release ML-DSA-87 public key: {e}"))?;
    let expected_slh_pk = URL_SAFE_NO_PAD
        .decode(slh_entry.public_key.trim())
        .map_err(|e| format!("invalid pinned os.trust release SLH-DSA-SHA2-256s public key: {e}"))?;
    if expected_dsa_pk.as_slice() != pks.ml_dsa_87_pk.as_slice()
        || expected_slh_pk.as_slice() != pks.slh_dsa_sha2_256s_pk.as_slice()
    {
        return Err(
            "--release-key public key bytes do not match pinned os.trust release_keys/release_slh_keys entry"
                .into(),
        );
    }
    Ok(())
}

/// Resolve the signing key bundle (and pinned `os.trust` verifier when required) used to attach
/// an `os.oci.artifact.v4` OCI signature referrer (`#134` R3-H9 / R4-H14). For `official_public`,
/// `Trust::verify_dual` strictly rejects catalog-only `ColdRootDelegationV4` keys and revoked or
/// unauthorized release keys on `os.oci.artifact.v4`, so callers MUST pass both a distinct
/// `--release-key <bundle-file>` and a pinned `--trust <os.trust.json>` (with optional
/// `--trust-sha384 <96_HEX>`).
fn load_oci_referrer_sign_bundle(
    meta: &PublishMetaArgs,
    scope: CatalogScope,
    catalog_sign_key: &LoadedSignBundle,
) -> Result<(LoadedSignBundle, Option<Trust>), String> {
    if meta.trust_sha384.is_some() && meta.trust.is_none() {
        return Err("--trust-sha384 requires --trust <os.trust.json>".into());
    }
    if scope == CatalogScope::OfficialPublic {
        let rel_path = meta.release_key.as_deref().ok_or(
            "official_public --oci-ref requires a distinct --release-key <bundle-file> authorized in os.trust release_keys/release_slh_keys to sign the os.oci.artifact.v4 referrer (refusing to sign with catalog-only ColdRootDelegationV4 --sign-key)",
        )?;
        let trust_path = meta.trust.as_deref().ok_or(
            "official_public --oci-ref requires --trust <os.trust.json> (and optional --trust-sha384 <96_HEX>) to verify --release-key authorization, revocation state, and generated os.oci.artifact.v4 signature before attaching referrer",
        )?;
        let rel = load_sign_bundle(rel_path)?;
        let rel_pks = rel.bundle.public_keys();
        let cat_pks = catalog_sign_key.bundle.public_keys();
        if rel_pks.dsa_kid_hex == cat_pks.dsa_kid_hex
            || rel_pks.slh_kid_hex == cat_pks.slh_kid_hex
        {
            return Err(
                "official_public --release-key must be distinct from the catalog ColdRootDelegationV4 --sign-key (os.oci.artifact.v4 rejects catalog-only delegation keys on pull)"
                    .into(),
            );
        }
        let trust_bytes = read_file_capped(trust_path, MAX_META_FILE_BYTES)?;
        let trust = parse_pinned_trust(&trust_bytes, meta.trust_sha384.as_deref())?;
        verify_release_key_authorized_in_trust(&rel.bundle, &trust)?;
        return Ok((rel, Some(trust)));
    }
    let opt_trust = if let Some(trust_path) = meta.trust.as_deref() {
        let trust_bytes = read_file_capped(trust_path, MAX_META_FILE_BYTES)?;
        Some(parse_pinned_trust(&trust_bytes, meta.trust_sha384.as_deref())?)
    } else {
        None
    };
    let loaded = if let Some(rel_path) = meta.release_key.as_deref() {
        load_sign_bundle(rel_path)?
    } else {
        load_sign_bundle(
            meta.sign_key
                .as_deref()
                .ok_or("missing --sign-key <bundle-file> for OCI signature referrer")?,
        )?
    };
    if let Some(ref trust) = opt_trust {
        verify_release_key_authorized_in_trust(&loaded.bundle, trust)?;
    }
    Ok((loaded, opt_trust))
}

#[derive(Default)]
struct PublishMetaArgs {
    kind: Option<DdiKind>,
    scope: Option<CatalogScope>,
    slug: Option<String>,
    version: Option<String>,
    publisher: Option<String>,
    org: Option<String>,
    publisher_key_id: Option<String>,
    key_epoch: Option<u32>,
    volume_id: Option<String>,
    tenant: Option<String>,
    oci_ref: Option<String>,
    delegation_id: Option<String>,
    description: Option<String>,
    arch: Option<String>,
    sign_key: Option<String>,
    release_key: Option<String>,
    trust: Option<String>,
    trust_sha384: Option<String>,
    stage_official_volume: bool,
    stage_ttl_secs: Option<u64>,
    manifest_out: Option<String>,
    sig_out: Option<String>,
    register: bool,
}

fn parse_publish_flag(
    meta: &mut PublishMetaArgs,
    args: &[String],
    i: &mut usize,
) -> Result<bool, String> {
    let take = |idx: &mut usize, flag: &str| -> Result<String, String> {
        *idx += 1;
        args.get(*idx)
            .cloned()
            .ok_or_else(|| format!("missing value for {flag}"))
    };
    match args[*i].as_str() {
        "--kind" => meta.kind = Some(parse_kind_strict(&take(i, "--kind")?)?),
        "--scope" => meta.scope = Some(parse_scope_strict(&take(i, "--scope")?)?),
        "--slug" => meta.slug = Some(take(i, "--slug")?),
        "--version" => meta.version = Some(take(i, "--version")?),
        "--publisher" => meta.publisher = Some(take(i, "--publisher")?),
        "--org" => meta.org = Some(take(i, "--org")?),
        "--publisher-key-id" => meta.publisher_key_id = Some(take(i, "--publisher-key-id")?),
        "--key-epoch" => {
            let raw = take(i, "--key-epoch")?;
            let n = raw
                .parse::<u32>()
                .map_err(|_| format!("invalid --key-epoch '{raw}'"))?;
            if n == 0 {
                return Err("--key-epoch must be >= 1".into());
            }
            meta.key_epoch = Some(n);
        }
        "--volume-id" => meta.volume_id = Some(take(i, "--volume-id")?),
        "--tenant" => meta.tenant = Some(take(i, "--tenant")?),
        "--oci-ref" => meta.oci_ref = Some(take(i, "--oci-ref")?),
        "--delegation-id" => meta.delegation_id = Some(take(i, "--delegation-id")?),
        "--description" => meta.description = Some(take(i, "--description")?),
        "--arch" => meta.arch = Some(take(i, "--arch")?),
        "--sign-key" => meta.sign_key = Some(take(i, "--sign-key")?),
        "--release-key" => meta.release_key = Some(take(i, "--release-key")?),
        "--trust" => meta.trust = Some(take(i, "--trust")?),
        "--trust-sha384" => meta.trust_sha384 = Some(take(i, "--trust-sha384")?),
        "--stage-official-volume" => meta.stage_official_volume = true,
        "--stage-ttl-secs" => {
            let raw = take(i, "--stage-ttl-secs")?;
            let n = parse_positive_u64("--stage-ttl-secs", &raw)?;
            if !(60..=3600).contains(&n) {
                return Err(format!(
                    "--stage-ttl-secs must be between 60 and 3600, got {n}"
                ));
            }
            meta.stage_ttl_secs = Some(n);
        }
        "--manifest-out" => meta.manifest_out = Some(take(i, "--manifest-out")?),
        "--sig-out" => meta.sig_out = Some(take(i, "--sig-out")?),
        "--register" => meta.register = true,
        _ => return Ok(false),
    }
    Ok(true)
}

fn build_sign_and_maybe_register(
    meta: &PublishMetaArgs,
    root_digest_sha384: &str,
    size_bytes: Option<u64>,
) -> Result<(String, Option<DualSignatureV4>, Option<Value>), String> {
    if !is_lower_hex_96(root_digest_sha384) {
        return Err("root digest must be a 96-character lowercase hex SHA-384 digest".into());
    }
    let kind = meta
        .kind
        .ok_or("missing required --kind <rootfs|boot|sysext|confext|home>")?;
    let scope = meta
        .scope
        .ok_or("missing required --scope <official_public|private|org>")?;
    let slug = meta.slug.as_deref().ok_or("missing required --slug <SLUG>")?;
    let version = meta
        .version
        .as_deref()
        .ok_or("missing required --version <VER>")?;
    let loaded_key = match meta.sign_key.as_deref() {
        Some(path) => Some(load_sign_bundle(path)?),
        None => None,
    };
    if meta.register && loaded_key.is_none() {
        return Err(
            "--register requires --sign-key <bundle-file> for mandatory v4 dual ML-DSA-87 + SLH-DSA-SHA2-256s signing"
                .into(),
        );
    }
    if meta.sig_out.is_some() && loaded_key.is_none() {
        return Err("--sig-out requires --sign-key <bundle-file>".into());
    }
    // R2-H11 (#134): Reject tag-only `oci_ref` and unpaired `(tenant, volume_id)` before signing
    // or sending to `POST /api/cloud/catalog` (Worker rejects both with HTTP 400).
    if let Some(ref oci_ref) = meta.oci_ref
        && !is_digest_pinned_oci_ref(oci_ref)
    {
        return Err(format!(
            "--oci-ref must be digest-pinned (<repo>@sha256:<64 lowercase hex>); tag-only reference '{oci_ref}' is rejected"
        ));
    }
    if meta.volume_id.is_some() != meta.tenant.is_some() {
        return Err(
            "catalog publish requires either BOTH --tenant and --volume-id or NEITHER (omit both for digest-pinned registry-only publish)"
                .into(),
        );
    }
    let publisher = match (scope, meta.publisher.as_deref(), meta.org.as_deref()) {
        (CatalogScope::OfficialPublic, Some(p), _) if p != OFFICIAL_PUBLISHER => {
            return Err("official_public scope strictly requires --publisher root".into());
        }
        (CatalogScope::OfficialPublic, _, _) => OFFICIAL_PUBLISHER.to_owned(),
        (CatalogScope::Org, Some(p), _) => p.to_owned(),
        (CatalogScope::Org, None, Some(o)) => normalize_org_id(o),
        (CatalogScope::Org, None, None) => {
            return Err("org scope requires --org <ORG> or --publisher <PUB>".into());
        }
        (CatalogScope::Private, Some(p), _) => p.to_owned(),
        (CatalogScope::Private, None, Some(o)) => normalize_org_id(o),
        (CatalogScope::Private, None, None) => "org:personal".to_owned(),
    };
    let publisher_key_id = meta
        .publisher_key_id
        .clone()
        .or_else(|| loaded_key.as_ref().and_then(|k| k.publisher_key_id.clone()))
        .or_else(|| {
            loaded_key
                .as_ref()
                .map(|k| k.bundle.public_keys().dsa_kid_hex[..24].to_owned())
        })
        .ok_or("missing required --publisher-key-id <ID>")?;
    let key_epoch = meta
        .key_epoch
        .or_else(|| loaded_key.as_ref().and_then(|k| k.key_epoch))
        .unwrap_or(1);
    let encryption_mode = if scope == CatalogScope::OfficialPublic {
        ENCRYPTION_MODE_PUBLIC_UNENCRYPTED.to_owned()
    } else {
        ENCRYPTION_MODE_ENCRYPTED.to_owned()
    };
    let manifest = CatalogDdiManifestV4 {
        schema_version: CATALOG_DDI_VERSION,
        publisher: publisher.clone(),
        scope,
        kind,
        slug: slug.to_owned(),
        version: version.to_owned(),
        publisher_key_id: publisher_key_id.clone(),
        key_epoch,
        root_digest_sha384: root_digest_sha384.to_owned(),
        encryption_mode: Some(encryption_mode.clone()),
        oci_ref: meta.oci_ref.clone(),
        volume_id: meta.volume_id.clone(),
        tenant: meta.tenant.clone(),
        description: meta.description.clone(),
        architecture: meta.arch.clone(),
        size_bytes,
        created_at: Some(current_unix_secs()),
    };
    manifest
        .validate()
        .map_err(|e| format!("invalid catalog manifest: {e}"))?;
    let manifest_json =
        serde_json::to_string(&manifest).map_err(|e| format!("cannot encode manifest: {e}"))?;

    let dual_sig = match loaded_key.as_ref() {
        Some(loaded) => Some(sign_catalog_manifest_dual(&manifest_json, &loaded.bundle)?),
        None => None,
    };

    if let Some(ref out_path) = meta.manifest_out {
        fs::write(out_path, manifest_json.as_bytes())
            .map_err(|e| format!("cannot write manifest '{out_path}': {e}"))?;
    }
    if let (Some(out_path), Some(sig)) = (meta.sig_out.as_deref(), dual_sig.as_ref()) {
        let sig_bytes = serde_json::to_vec_pretty(sig)
            .map_err(|e| format!("cannot encode signature: {e}"))?;
        fs::write(out_path, sig_bytes)
            .map_err(|e| format!("cannot write signature '{out_path}': {e}"))?;
    }

    let registered = if meta.register {
        let sig = dual_sig.as_ref().expect("checked above");
        let mut req = json!({
            "publisher": publisher,
            "scope": scope.as_str(),
            "kind": kind.as_str(),
            "slug": slug,
            "version": version,
            "publisher_key_id": publisher_key_id,
            "key_epoch": key_epoch,
            "root_digest_sha384": root_digest_sha384,
            "manifest_json": manifest_json,
            "mldsa_sig_b64": sig.mldsa.signature,
            "slh_sig_b64": sig.slh.signature,
            "encryption_mode": encryption_mode,
        });
        if let Some(ref org) = meta.org {
            req["org"] = json!(org);
        }
        if let Some(ref tenant) = meta.tenant {
            req["tenant"] = json!(tenant);
        }
        if let Some(ref vol) = meta.volume_id {
            req["volume_id"] = json!(vol);
        }
        if let Some(ref oci_ref) = meta.oci_ref {
            req["oci_ref"] = json!(oci_ref);
        }
        if let Some(ref del_id) = meta.delegation_id {
            req["delegation_id"] = json!(del_id);
        }
        let body = check_status(cloud_api("POST", "/api/cloud/catalog", Some(req))?)?;
        Some(body)
    } else {
        None
    };

    Ok((manifest_json, dual_sig, registered))
}

fn cmd_import_tar(args: &[String], as_json: bool) -> Result<String, String> {
    let Some(tar_path) = args.first() else {
        return Err("usage: importctl import-tar <TAR_OR_TGZ> --target <DIR_OR_COWFS_DEV> [OPTIONS]".into());
    };
    if tar_path.starts_with('-') {
        return Err(format!("expected archive path before flag '{tar_path}'"));
    }
    let mut target: Option<String> = None;
    let mut max_bytes: Option<u64> = None;
    let mut max_inodes: Option<usize> = None;
    let mut max_entries: Option<usize> = None;
    let mut strip_setuid = false;
    let mut rooted_symlinks = false;
    let mut snapshot: Option<String> = None;
    let mut meta = PublishMetaArgs::default();

    let mut i = 1;
    while i < args.len() {
        if parse_publish_flag(&mut meta, args, &mut i)? {
            i += 1;
            continue;
        }
        match args[i].as_str() {
            "--target" => {
                i += 1;
                target = Some(args.get(i).ok_or("missing value for --target")?.clone());
            }
            "--max-bytes" => {
                i += 1;
                let raw = args.get(i).ok_or("missing value for --max-bytes")?;
                max_bytes = Some(parse_positive_u64("--max-bytes", raw)?);
            }
            "--max-inodes" => {
                i += 1;
                let raw = args.get(i).ok_or("missing value for --max-inodes")?;
                max_inodes = Some(parse_positive_usize("--max-inodes", raw)?);
            }
            "--max-entries" => {
                i += 1;
                let raw = args.get(i).ok_or("missing value for --max-entries")?;
                max_entries = Some(parse_positive_usize("--max-entries", raw)?);
            }
            "--strip-setuid" => strip_setuid = true,
            "--rooted-symlinks" => rooted_symlinks = true,
            "--snapshot" => {
                i += 1;
                snapshot = Some(args.get(i).ok_or("missing value for --snapshot")?.clone());
            }
            other => return Err(format!("unknown option '{other}'")),
        }
        i += 1;
    }
    let target = target.ok_or("missing required --target <DIR_OR_COWFS_DEV>")?;

    let wants_manifest = meta.sign_key.is_some()
        || meta.manifest_out.is_some()
        || meta.sig_out.is_some()
        || meta.register;
    if meta.register && !target.starts_with("/dev/") {
        return Err(
            "--register requires importing into an os-cowfs /dev/... volume so authentic COWP packs and a cowtree Merkle root head are produced (directory extraction yields a non-cowtree tree digest only)"
                .into(),
        );
    }

    let is_cowfs_dev = target.starts_with("/dev/");
    if meta.stage_official_volume {
        if !is_cowfs_dev {
            return Err(
                "--stage-official-volume requires importing into a /dev/... cowfs volume".into(),
            );
        }
        let stage_vol = meta
            .volume_id
            .as_deref()
            .ok_or("--stage-official-volume requires --volume-id <VOL>")?;
        let _ = maybe_stage_official_volume_for_meta(&meta, stage_vol, None)?;
    } else if meta.stage_ttl_secs.is_some() {
        return Err("--stage-ttl-secs requires --stage-official-volume".into());
    }
    let (entries_imported, uncompressed_bytes, diff_id, root_sha384, inodes_created, volume_out) =
        if is_cowfs_dev {
            let resp = import_tar_into_cowfs_device(
                tar_path,
                &target,
                snapshot.clone(),
                meta.volume_id.clone(),
                strip_setuid,
            )?;
            if meta.volume_id.is_none() {
                meta.volume_id = Some(resp.volume.clone());
            }
            (
                resp.entries_imported,
                resp.uncompressed_bytes,
                resp.diff_id,
                resp.root,
                None,
                Some(resp.volume),
            )
        } else {
            let mut opts = OciTarImportOptions::default();
            if let Some(b) = max_bytes {
                opts.max_layer_uncompressed_bytes = b;
                opts.max_total_uncompressed_bytes = b;
                opts.max_file_bytes = opts.max_file_bytes.min(b);
            }
            if let Some(n) = max_inodes {
                opts.max_inodes = n;
            }
            if let Some(n) = max_entries {
                opts.max_entries = n;
            }
            if strip_setuid {
                opts.setuid_policy = SetuidPolicy::Strip;
            }
            if rooted_symlinks {
                opts.symlink_policy = SymlinkPolicy::RootedAbsolute;
            }
            let raw = read_file_capped(tar_path, MAX_RAW_ARCHIVE_READ_BYTES)?;
            let rep = import_tar_to_directory_with_ops(
                &raw,
                Path::new(&target),
                &opts,
                |sym_target, link_path| {
                    #[cfg(unix)]
                    {
                        std::os::unix::fs::symlink(sym_target, link_path).map_err(|_| Errno::EIO)
                    }
                    #[cfg(target_os = "wasi")]
                    {
                        os_posix::symlinkat(Path::new(sym_target), None, link_path)
                            .map_err(|e| os_posix::errno_of(&e).unwrap_or(Errno::EIO))
                    }
                    #[cfg(not(any(unix, target_os = "wasi")))]
                    {
                        let _ = (sym_target, link_path);
                        Err(Errno::EOPNOTSUPP)
                    }
                },
                // H10 (#134): Preserve POSIX permission bits (including `+x` on `/usr/bin/init`)
                // on `wasm32-wasip1` via `os_posix::chmod` instead of silently dropping them.
                |path, mode| {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        std::fs::set_permissions(
                            path,
                            std::fs::Permissions::from_mode(u32::from(mode)),
                        )
                        .map_err(|_| Errno::EIO)
                    }
                    #[cfg(target_os = "wasi")]
                    {
                        os_posix::chmod(path, u32::from(mode))
                            .map_err(|e| os_posix::errno_of(&e).unwrap_or(Errno::EIO))
                    }
                    #[cfg(not(any(unix, target_os = "wasi")))]
                    {
                        let _ = (path, mode);
                        Err(Errno::EOPNOTSUPP)
                    }
                },
                |path, _meta| {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::MetadataExt;
                        let _ = path;
                        Ok(_meta.mode() & 0o7777)
                    }
                    #[cfg(target_os = "wasi")]
                    {
                        os_posix::stat(path, false)
                            .map(|st| u32::from(st.mode) & 0o7777)
                            .map_err(|e| os_posix::errno_of(&e).unwrap_or(Errno::EIO))
                    }
                    #[cfg(not(any(unix, target_os = "wasi")))]
                    {
                        let _ = path;
                        Ok(if _meta.is_dir() { 0o755 } else { 0o644 })
                    }
                },
            )
            .map_err(|errno| format!("archive safety/import error ({errno:?})"))?;
            (
                rep.entries_imported,
                rep.uncompressed_bytes,
                rep.diff_id,
                rep.tree_sha384,
                Some(rep.inodes_created),
                None,
            )
        };

    // H9 / R2-B3 / R2-H10 / R2-H11 (#134): If registering from a `/dev/...` cowfs device, upload
    // COWP packs + attach dual-signed v4 OCI signature referrer (when `--oci-ref` is supplied),
    // or verify the remote backing cowfs volume & cowtree head before signing and registering.
    let mut root_sha384 = root_sha384;
    let mut push_resp: Option<CowfsOciPushResp> = None;
    let mut referrer_digest: Option<String> = None;
    if is_cowfs_dev && meta.register {
        let scope = meta
            .scope
            .ok_or("missing required --scope <official_public|private|org>")?;
        if let Some(ref raw_ref) = meta.oci_ref.clone() {
            let sign_key_path = meta.sign_key.as_deref().ok_or(
                "--register with --oci-ref requires --sign-key <bundle-file> for mandatory v4 dual signing and OCI signature referrer attachment",
            )?;
            let loaded_key = load_sign_bundle(sign_key_path)?;
            let (oci_referrer_key, referrer_trust) =
                load_oci_referrer_sign_bundle(&meta, scope, &loaded_key)?;
            let expected_vol = meta
                .volume_id
                .clone()
                .or_else(|| volume_out.clone())
                .unwrap_or_default();
            let vol_filter = (!expected_vol.is_empty()).then_some(expected_vol.clone());
            // R4-H13 (#134): When `--tenant` is supplied alongside `--oci-ref`, run authoritative
            // Worker backing preflight (`POST /api/cloud/catalog/verify-backing`) BEFORE pushing
            // any OCI packs/manifests so failed checks leave zero orphaned registry artifacts.
            let preflight_vol_and_tenant = if meta.tenant.is_some() {
                let vol_id = meta
                    .volume_id
                    .clone()
                    .filter(|v| !v.is_empty())
                    .or_else(|| (!expected_vol.is_empty()).then_some(expected_vol.clone()))
                    .ok_or("--oci-ref with --tenant requires a verified remote cowfs --volume-id")?;
                let verified_tenant = verify_remote_backing_volume_exists(
                    &vol_id,
                    meta.tenant.as_deref(),
                    meta.org.as_deref(),
                    &root_sha384,
                    scope,
                )?;
                Some((vol_id, verified_tenant))
            } else {
                None
            };
            let pushed = push_cowfs_packs_oci(
                &target,
                raw_ref,
                vol_filter.clone(),
                snapshot.clone(),
                Some(root_sha384.clone()),
                scope,
            )?;
            let (uploaded_root, pinned_ref) = verified_push_receipt_root(
                &pushed,
                pushed.volume.as_deref().unwrap_or(&expected_vol),
                Some(&root_sha384),
            )?;
            let ref_dig = sign_and_attach_oci_signature_referrer(
                &target,
                &pushed,
                vol_filter,
                &oci_referrer_key.bundle,
                referrer_trust.as_ref(),
            )?;
            if let Some((vol_id, mut verified_tenant)) = preflight_vol_and_tenant {
                if !ct_eq_str(&uploaded_root, &root_sha384) {
                    verified_tenant = verify_remote_backing_volume_exists(
                        &vol_id,
                        Some(&verified_tenant),
                        meta.org.as_deref(),
                        &uploaded_root,
                        scope,
                    )?;
                }
                meta.volume_id = Some(vol_id);
                meta.tenant = Some(verified_tenant);
            } else {
                // R2-H11 / R3-H6 (#134): On digest-pinned registry-only publish (no explicit
                // `--tenant`), omit BOTH `volume_id` and `tenant`.
                meta.volume_id = None;
            }
            root_sha384 = uploaded_root;
            meta.oci_ref = Some(pinned_ref);
            referrer_digest = Some(ref_dig);
            push_resp = Some(pushed);
        } else if let Some(ref vol_id) = meta.volume_id.clone() {
            let tenant = verify_remote_backing_volume_exists(
                vol_id,
                meta.tenant.as_deref(),
                meta.org.as_deref(),
                &root_sha384,
                scope,
            )?;
            if meta.tenant.is_none() {
                meta.tenant = Some(tenant);
            }
        }
    }

    let (manifest_json, dual_sig, registered) = if wants_manifest {
        let (mj, ds, reg) =
            build_sign_and_maybe_register(&meta, &root_sha384, Some(uncompressed_bytes))?;
        (Some(mj), ds, reg)
    } else {
        (None, None, None)
    };

    if as_json {
        let out = json!({
            "target": target,
            "volume": volume_out,
            "digest_kind": if is_cowfs_dev { "cowtree_head_sha384" } else { "directory_tree_sha384" },
            "entries_imported": entries_imported,
            "inodes_created": inodes_created,
            "uncompressed_bytes": uncompressed_bytes,
            "diff_id": diff_id,
            "root_digest_sha384": root_sha384,
            "push": push_resp,
            "signature_referrer_digest": referrer_digest,
            "manifest_json": manifest_json,
            "dual_signature": dual_sig,
            "registered": registered,
        });
        Ok(format!(
            "{}\n",
            serde_json::to_string_pretty(&out).unwrap_or_else(|_| "{}".into())
        ))
    } else {
        let mut msg = format!(
            "imported {entries_imported} entries ({uncompressed_bytes} bytes, root={root_sha384}) into {target}\n"
        );
        if let Some(ref sig) = dual_sig {
            msg.push_str(&format!(
                "dual-signed os.catalog.ddi.v4 (mldsa={} slh={})\n",
                &sig.mldsa.key[..16],
                &sig.slh.key[..16]
            ));
        }
        if let Some(ref reg) = registered {
            let id = reg["item"]["id"].as_str().unwrap_or("");
            msg.push_str(&format!("registered catalog entry {id}\n"));
        }
        Ok(msg)
    }
}

fn is_mounted_cowfs_dir(path: &str) -> bool {
    let Ok(opened) = batch_call(Call::Open {
        path: path.to_owned(),
        flags: abi::O_RDONLY,
        mode: 0,
        size: None,
        sha256: None,
        version: None,
    }) else {
        return false;
    };
    let Some(fd) = opened["fd"].as_u64() else {
        return false;
    };
    let ok = batch_call(Call::Ioctl {
        fd: (fd as u32).into(),
        request: cowfs_ioctl::COWFS_IOC_INFO,
        arg: Value::Null,
    })
    .is_ok();
    let _ = batch_call(Call::Close {
        fd: (fd as u32).into(),
    });
    ok
}

fn cmd_push_snapshot(args: &[String], as_json: bool) -> Result<String, String> {
    let Some(source) = args.first() else {
        return Err("usage: importctl push-snapshot <COWFS_DEV[@SNAP]|COWPACK_FILE> --kind <K> --scope <S> --slug <SLUG> --version <VER> [OPTIONS]".into());
    };
    if source.starts_with('-') {
        return Err(format!("expected cowfs device or .cowpack archive before flag '{source}'"));
    }
    let mut root_sha384: Option<String> = None;
    let mut device: Option<String> = None;
    let mut snapshot: Option<String> = None;
    let mut archive = false;
    let mut meta = PublishMetaArgs::default();
    let mut i = 1;
    while i < args.len() {
        if parse_publish_flag(&mut meta, args, &mut i)? {
            i += 1;
            continue;
        }
        match args[i].as_str() {
            "--root-sha384" => {
                i += 1;
                let raw = args.get(i).ok_or("missing value for --root-sha384")?;
                if !is_lower_hex_96(raw) {
                    return Err("--root-sha384 must be a 96-character lowercase hex SHA-384 digest".into());
                }
                root_sha384 = Some(raw.clone());
            }
            "--device" => {
                i += 1;
                device = Some(args.get(i).ok_or("missing value for --device")?.clone());
            }
            "--snapshot" => {
                i += 1;
                snapshot = Some(args.get(i).ok_or("missing value for --snapshot")?.clone());
            }
            "--archive" => archive = true,
            other => return Err(format!("unknown option '{other}'")),
        }
        i += 1;
    }

    // H9 / R4-H13 (#134): Never substitute a plain directory hash (`compute_directory_tree_sha384`)
    // or unchecked `--root-sha384` for an authentic `os-cowfs` cowtree Merkle root head, and never
    // register catalog metadata without uploading `COWP` packs or verifying a committed backing
    // remote `cowfs` volume! Mounted `FsType::Cowfs` directories (e.g. from `sysrootctl attach`)
    // are identified via kernel `COWFS_IOC_INFO` and verified via `COWFS_IOC_FSCK`.
    let mounted_cowfs_source = if device.is_none() && !archive && !source.starts_with("/dev/") {
        if Path::new(source).is_dir() {
            if is_mounted_cowfs_dir(source) {
                Some((source.clone(), None))
            } else {
                return Err(format!(
                    "cannot push plain host directory '{source}': directory tree hashes are NOT os-cowfs cowtree Merkle roots; import into a /dev/... cowfs volume first (e.g. `importctl import-tar <tar> --target /dev/vdN --snapshot <snap>`)"
                ));
            }
        } else if let Some((dir_part, snap_part)) = source.split_once('@')
            && !dir_part.is_empty()
            && !snap_part.is_empty()
            && Path::new(dir_part).is_dir()
            && is_mounted_cowfs_dir(dir_part)
        {
            Some((dir_part.to_owned(), Some(snap_part.to_owned())))
        } else {
            None
        }
    } else if Path::new(source).is_dir() {
        return Err(format!(
            "cannot push plain host directory '{source}': directory tree hashes are NOT os-cowfs cowtree Merkle roots; import into a /dev/... cowfs volume first (e.g. `importctl import-tar <tar> --target /dev/vdN --snapshot <snap>`)"
        ));
    } else {
        None
    };

    let (target_path, is_cowfs_dev, is_archive) = if let Some((dir_path, snap_opt)) =
        mounted_cowfs_source
    {
        if snapshot.is_none() {
            snapshot = snap_opt;
        }
        (dir_path, true, false)
    } else if let Some(ref dev) = device {
        if !dev.starts_with("/dev/") {
            return Err(format!("--device '{dev}' must be a /dev/... cowfs device"));
        }
        if let Some((vol_part, snap_part)) = source.split_once('@') {
            if snapshot.is_none() && !snap_part.is_empty() {
                snapshot = Some(snap_part.to_owned());
            }
            if meta.volume_id.is_none() && !vol_part.is_empty() && !vol_part.contains('/') {
                meta.volume_id = Some(vol_part.to_owned());
            }
        } else if meta.volume_id.is_none() && !source.contains('/') {
            meta.volume_id = Some(source.clone());
        }
        (dev.clone(), true, false)
    } else if source.starts_with("/dev/") {
        if let Some((dev_part, snap_part)) = source.split_once('@') {
            if snapshot.is_none() && !snap_part.is_empty() {
                snapshot = Some(snap_part.to_owned());
            }
            (dev_part.to_owned(), true, false)
        } else {
            (source.clone(), true, false)
        }
    } else if archive || source.ends_with(".cowpack") {
        if meta.register {
            return Err(
                "cannot --register directly from a local .cowpack file without uploading COWP packs via a /dev/... cowfs device"
                    .into(),
            );
        }
        (source.clone(), false, true)
    } else {
        return Err(format!(
            "push-snapshot requires an attached /dev/... cowfs device (or --device /dev/vdN, or a .cowpack archive) to verify the authentic cowtree Merkle root and upload COWP packs; refusing unchecked metadata-only publish for '{source}'"
        ));
    };

    let explicit_volume_id = meta.volume_id.clone();
    let explicit_tenant = meta.tenant.clone();
    let fsck = fsck_cowfs_snapshot(
        &target_path,
        explicit_volume_id.clone(),
        snapshot.clone(),
        is_archive,
    )?;
    if let Some(ref supplied) = root_sha384
        && !ct_eq_str(supplied, &fsck.root)
    {
        return Err(format!(
            "--root-sha384 ({supplied}) disagrees with verified cowfs Merkle root ({})",
            fsck.root
        ));
    }
    if let Some(ref existing_vol) = explicit_volume_id
        && existing_vol != &fsck.volume
    {
        return Err(format!(
            "--volume-id '{existing_vol}' disagrees with verified cowfs volume '{}'",
            fsck.volume
        ));
    }
    let mut resolved_root = fsck.root.clone();

    let scope = meta
        .scope
        .ok_or("missing required --scope <official_public|private|org>")?;
    let mut size_bytes: Option<u64> = None;
    let mut push_resp: Option<CowfsOciPushResp> = None;
    let mut referrer_digest: Option<String> = None;
    if is_cowfs_dev {
        if meta.stage_official_volume {
            let stage_vol = meta
                .volume_id
                .as_deref()
                .filter(|v| !v.is_empty())
                .unwrap_or(&fsck.volume);
            let _ = maybe_stage_official_volume_for_meta(
                &meta,
                stage_vol,
                Some(&resolved_root),
            )?;
        } else if meta.stage_ttl_secs.is_some() {
            return Err("--stage-ttl-secs requires --stage-official-volume".into());
        }
        if let Some(raw_ref) = meta.oci_ref.clone() {
            // R2-B3 / R4-H14 (#134): Production OCI registry snapshot pull requires a dual-signed
            // v4 `application/vnd.os.signature.v4+json` referrer; validate `--sign-key`,
            // `--release-key`, and pinned `--trust` BEFORE pushing any packs/manifests.
            let sign_key_path = meta.sign_key.as_deref().ok_or(
                "push-snapshot with --oci-ref requires --sign-key <bundle-file> to attach mandatory v4 dual-signed OCI signature referrer (os.oci.artifact.v4)",
            )?;
            let loaded_key = load_sign_bundle(sign_key_path)?;
            let (oci_referrer_key, referrer_trust) =
                load_oci_referrer_sign_bundle(&meta, scope, &loaded_key)?;
            // R4-H13 (#134): Run authoritative `POST /api/cloud/catalog/verify-backing` preflight
            // BEFORE pushing `--oci-ref` artifacts when `--tenant` is supplied alongside `--oci-ref`.
            let preflight_vol_and_tenant = if explicit_tenant.is_some() {
                let vol_id = meta
                    .volume_id
                    .clone()
                    .filter(|v| !v.is_empty())
                    .or_else(|| (!fsck.volume.is_empty()).then_some(fsck.volume.clone()))
                    .ok_or("--oci-ref with --tenant requires a verified remote cowfs --volume-id")?;
                let verified_tenant = verify_remote_backing_volume_exists(
                    &vol_id,
                    meta.tenant.as_deref(),
                    meta.org.as_deref(),
                    &resolved_root,
                    scope,
                )?;
                Some((vol_id, verified_tenant))
            } else {
                None
            };
            let pushed = push_cowfs_packs_oci(
                &target_path,
                &raw_ref,
                Some(fsck.volume.clone()),
                snapshot.clone(),
                root_sha384.clone(),
                scope,
            )?;
            // R2-H10 (#134): Sign the exact committed cowtree head returned by the push receipt
            // (never a stale pre-commit fsck head or mismatched volume).
            let (uploaded_root, pinned_ref) =
                verified_push_receipt_root(&pushed, &fsck.volume, root_sha384.as_deref())?;
            let ref_dig = sign_and_attach_oci_signature_referrer(
                &target_path,
                &pushed,
                Some(fsck.volume.clone()),
                &oci_referrer_key.bundle,
                referrer_trust.as_ref(),
            )?;
            if let Some((vol_id, mut verified_tenant)) = preflight_vol_and_tenant {
                if !ct_eq_str(&uploaded_root, &resolved_root) {
                    verified_tenant = verify_remote_backing_volume_exists(
                        &vol_id,
                        Some(&verified_tenant),
                        meta.org.as_deref(),
                        &uploaded_root,
                        scope,
                    )?;
                }
                meta.volume_id = Some(vol_id);
                meta.tenant = Some(verified_tenant);
            } else {
                // R2-H11 / R3-H6 (#134): On digest-pinned registry-only publish (no explicit
                // `--tenant`), omit BOTH `volume_id` and `tenant` (`None`, never `volume_id: Some`
                // with `tenant: None` which Worker rejects with HTTP 400).
                meta.volume_id = None;
                meta.tenant = None;
            }
            resolved_root = uploaded_root;
            size_bytes = Some(pushed.bytes_pushed);
            meta.oci_ref = Some(pinned_ref);
            referrer_digest = Some(ref_dig);
            push_resp = Some(pushed);
        } else if meta.register {
            if meta.volume_id.is_none() && !fsck.volume.is_empty() {
                meta.volume_id = Some(fsck.volume.clone());
            }
            let vol_id = meta.volume_id.clone().ok_or(
                "--register without --oci-ref requires a verified remote cowfs --volume-id",
            )?;
            let tenant = verify_remote_backing_volume_exists(
                &vol_id,
                meta.tenant.as_deref(),
                meta.org.as_deref(),
                &resolved_root,
                scope,
            )?;
            if meta.tenant.is_none() {
                meta.tenant = Some(tenant);
            }
        } else if explicit_tenant.is_none() {
            // Detached local manifest generation without `--tenant`: avoid emitting unpaired
            // `volume_id: Some` with `tenant: None`.
            meta.volume_id = None;
        } else if meta.volume_id.is_none() && !fsck.volume.is_empty() {
            meta.volume_id = Some(fsck.volume.clone());
        }
    } else {
        if meta.stage_official_volume || meta.stage_ttl_secs.is_some() {
            return Err("--stage-official-volume requires an attached /dev/... cowfs device".into());
        }
        if explicit_tenant.is_none() {
            meta.volume_id = None;
        }
    }

    let (manifest_json, dual_sig, registered) =
        build_sign_and_maybe_register(&meta, &resolved_root, size_bytes)?;

    if as_json {
        let out = json!({
            "source": source,
            "volume": fsck.volume,
            "epoch": fsck.epoch,
            "packs_verified": fsck.packs_verified,
            "digest_kind": "cowtree_head_sha384",
            "root_digest_sha384": resolved_root,
            "push": push_resp,
            "signature_referrer_digest": referrer_digest,
            "manifest_json": manifest_json,
            "dual_signature": dual_sig,
            "registered": registered,
        });
        Ok(format!(
            "{}\n",
            serde_json::to_string_pretty(&out).unwrap_or_else(|_| "{}".into())
        ))
    } else {
        let mut msg = format!(
            "verified cowfs snapshot for {source} (volume={}, root={resolved_root}, packs_verified={})\n",
            fsck.volume, fsck.packs_verified
        );
        if let Some(ref pushed) = push_resp {
            msg.push_str(&format!(
                "uploaded {} COWP packs ({} bytes) -> {}@{}\n",
                pushed.packs_pushed, pushed.bytes_pushed, pushed.repo, pushed.manifest_digest
            ));
        }
        if let Some(ref sig) = dual_sig {
            msg.push_str(&format!(
                "dual-signed os.catalog.ddi.v4 (mldsa={} slh={})\n",
                &sig.mldsa.key[..16],
                &sig.slh.key[..16]
            ));
        }
        if let Some(ref reg) = registered {
            let id = reg["item"]["id"].as_str().unwrap_or("");
            msg.push_str(&format!("registered catalog entry {id}\n"));
        }
        Ok(msg)
    }
}

fn cmd_verify_manifest(args: &[String], as_json: bool) -> Result<String, String> {
    let Some(manifest_path) = args.first() else {
        return Err("usage: importctl verify-manifest <MANIFEST_JSON> --sig <SIG_JSON> --pin <PINS_OR_TRUST_JSON> [--delegation <DEL_JSON>] [--trust-sha384 <96_HEX>] [--now <SECS>]".into());
    };
    if manifest_path.starts_with('-') {
        return Err(format!("expected manifest path before flag '{manifest_path}'"));
    }
    let mut sig_path: Option<String> = None;
    let mut pin_path: Option<String> = None;
    let mut delegation_path: Option<String> = None;
    let mut trust_sha384: Option<String> = None;
    let mut scope_org: Option<String> = None;
    let mut now: Option<u64> = None;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--sig" => {
                i += 1;
                sig_path = Some(args.get(i).ok_or("missing value for --sig")?.clone());
            }
            "--pin" | "--trust" => {
                i += 1;
                pin_path = Some(args.get(i).ok_or("missing value for --pin")?.clone());
            }
            "--delegation" => {
                i += 1;
                delegation_path =
                    Some(args.get(i).ok_or("missing value for --delegation")?.clone());
            }
            "--trust-sha384" => {
                i += 1;
                trust_sha384 = Some(args.get(i).ok_or("missing value for --trust-sha384")?.clone());
            }
            "--scope-org" => {
                i += 1;
                scope_org = Some(args.get(i).ok_or("missing value for --scope-org")?.clone());
            }
            "--now" => {
                i += 1;
                let raw = args.get(i).ok_or("missing value for --now")?;
                now = Some(
                    raw.parse::<u64>()
                        .map_err(|_| format!("invalid --now '{raw}'"))?,
                );
            }
            other => return Err(format!("unknown option '{other}'")),
        }
        i += 1;
    }
    let sig_path = sig_path.ok_or("missing required --sig <SIG_JSON>")?;
    let pin_path = pin_path.ok_or("missing required --pin <PINS_OR_TRUST_JSON>")?;

    let manifest_bytes = read_file_capped(manifest_path, MAX_META_FILE_BYTES)?;
    let sig_bytes = read_file_capped(&sig_path, MAX_META_FILE_BYTES)?;
    let pin_bytes = read_file_capped(&pin_path, MAX_META_FILE_BYTES)?;

    let manifest = CatalogDdiManifestV4::parse(&manifest_bytes)
        .map_err(|e| format!("invalid CatalogDdiManifestV4: {e}"))?;
    let dual_sig = DualSignatureV4::parse(&sig_bytes)
        .map_err(|e| format!("invalid DualSignatureV4: {e}"))?;

    let (verified, dsa_kid, slh_kid) = if manifest.scope == CatalogScope::OfficialPublic {
        let trust = parse_pinned_trust(&pin_bytes, trust_sha384.as_deref())?;
        let del = match delegation_path.as_deref() {
            Some(dp) => {
                let dbytes = read_file_capped(dp, MAX_META_FILE_BYTES)?;
                Some(
                    SignedColdRootDelegationV4::parse(&dbytes)
                        .map_err(|e| format!("invalid ColdRootDelegationV4: {e}"))?,
                )
            }
            None => None,
        };
        verify_official_manifest(
            &manifest_bytes,
            &dual_sig,
            &trust,
            del.as_ref(),
            now.unwrap_or_else(current_unix_secs),
        )?
    } else {
        if trust_sha384.is_some() {
            return Err("--trust-sha384 applies only to official_public os.trust verification".into());
        }
        let pins = parse_pins_json(&pin_bytes)?;
        let exp_scope = scope_org.as_deref().map(normalize_org_id);
        verify_manifest_against_pins(
            &manifest_bytes,
            &dual_sig,
            &pins,
            Some(manifest.publisher.as_str()),
            exp_scope.as_deref(),
        )?
    };

    if as_json {
        let out = json!({
            "verified": true,
            "scope": verified.scope.as_str(),
            "kind": verified.kind.as_str(),
            "publisher": verified.publisher,
            "slug": verified.slug,
            "version": verified.version,
            "publisher_key_id": verified.publisher_key_id,
            "key_epoch": verified.key_epoch,
            "root_digest_sha384": verified.root_digest_sha384,
            "mldsa_kid_hex": dsa_kid,
            "slh_kid_hex": slh_kid,
        });
        Ok(format!(
            "{}\n",
            serde_json::to_string_pretty(&out).unwrap_or_else(|_| "{}".into())
        ))
    } else {
        Ok(format!(
            "verified dual-sig v4 ({}/{} {}@{} scope={} root={} mldsa={} slh={})\n",
            verified.publisher,
            verified.kind.as_str(),
            verified.slug,
            verified.version,
            verified.scope.as_str(),
            &verified.root_digest_sha384[..16],
            &dsa_kid[..16],
            &slh_kid[..16],
        ))
    }
}

fn build_dual_sig_from_catalog_item(
    item: &Value,
    dsa_kid_hex: &str,
    slh_kid_hex: &str,
) -> Result<DualSignatureV4, String> {
    let mldsa_sig_b64 = item["mldsa_sig_b64"]
        .as_str()
        .ok_or("catalog item missing mldsa_sig_b64")?;
    let slh_sig_b64 = item["slh_sig_b64"]
        .as_str()
        .ok_or("catalog item missing slh_sig_b64")?;
    Ok(DualSignatureV4 {
        version: SIGNATURE_VERSION,
        domain: SIGNING_DOMAIN_CATALOG_DDI_V4.to_owned(),
        mldsa: Detached {
            format: "os.signature".into(),
            version: SIGNATURE_VERSION,
            alg: ALG_ML_DSA_87.into(),
            key: dsa_kid_hex.to_owned(),
            signature: mldsa_sig_b64.to_owned(),
        },
        slh: Detached {
            format: "os.signature".into(),
            version: SIGNATURE_VERSION,
            alg: ALG_SLH_DSA_SHA2_256S.into(),
            key: slh_kid_hex.to_owned(),
            signature: slh_sig_b64.to_owned(),
        },
    })
}

fn check_catalog_item_matches_manifest(
    item: &Value,
    manifest: &CatalogDdiManifestV4,
) -> Result<String, String> {
    let check_str = |field: &str, expected: &str| -> Result<(), String> {
        let actual = item
            .get(field)
            .and_then(Value::as_str)
            .ok_or_else(|| format!("catalog item missing field '{field}'"))?;
        if actual != expected {
            return Err(format!(
                "catalog item '{field}' ({actual}) disagrees with signed manifest ({expected})"
            ));
        }
        Ok(())
    };
    let check_opt_str = |field: &str, expected: Option<&str>| -> Result<(), String> {
        let actual = match item.get(field) {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) => Some(s.as_str()),
            Some(_) => {
                return Err(format!(
                    "catalog item '{field}' must be a string or null"
                ));
            }
        };
        if actual != expected {
            return Err(format!(
                "catalog item '{field}' ({actual:?}) disagrees with signed manifest ({expected:?})"
            ));
        }
        Ok(())
    };
    let canonical_id = canonical_catalog_id_for_manifest(manifest)?;
    check_str("id", &canonical_id)?;
    check_str("publisher", &manifest.publisher)?;
    let expected_pub_org_id = if manifest.scope == CatalogScope::OfficialPublic {
        OFFICIAL_PUBLISHER_ORG_ID
    } else {
        manifest.publisher.as_str()
    };
    check_str("publisher_org_id", expected_pub_org_id)?;
    check_str("scope", manifest.scope.as_str())?;
    check_str("kind", manifest.kind.as_str())?;
    check_str("slug", &manifest.slug)?;
    check_str("version", &manifest.version)?;
    check_str("publisher_key_id", &manifest.publisher_key_id)?;
    check_str("root_digest_sha384", &manifest.root_digest_sha384)?;
    let epoch = item
        .get("key_epoch")
        .and_then(Value::as_u64)
        .ok_or("catalog item missing key_epoch")?;
    if epoch != u64::from(manifest.key_epoch) {
        return Err(format!(
            "catalog item key_epoch ({epoch}) disagrees with signed manifest ({})",
            manifest.key_epoch
        ));
    }
    let expected_enc = if manifest.scope == CatalogScope::OfficialPublic {
        ENCRYPTION_MODE_PUBLIC_UNENCRYPTED
    } else {
        ENCRYPTION_MODE_ENCRYPTED
    };
    if let Some(ref m_enc) = manifest.encryption_mode
        && m_enc != expected_enc
    {
        return Err(format!(
            "signed manifest encryption_mode '{m_enc}' violates scope policy (expected '{expected_enc}')"
        ));
    }
    check_str("encryption_mode", expected_enc)?;
    check_opt_str("tenant", manifest.tenant.as_deref())?;
    check_opt_str("volume_id", manifest.volume_id.as_deref())?;
    check_opt_str("oci_ref", manifest.oci_ref.as_deref())?;
    Ok(canonical_id)
}

fn cmd_pull_oci(args: &[String], as_json: bool) -> Result<String, String> {
    let Some(id_or_ref) = args.first() else {
        return Err("usage: importctl pull-oci <CATALOG_ID_OR_REF> [--verify-pins] [--pin <FILE>] [--trust <FILE>] [--trust-sha384 <96_HEX>] [--scope-org <ORG>] [--claim-org <ORG> --claim-ns <NS> --claim-slug <SLUG>]".into());
    };
    if id_or_ref.starts_with('-') {
        return Err(format!("expected catalog id or ref before flag '{id_or_ref}'"));
    }
    let mut _verify_pins = true; // Independent dual-sig verification is ALWAYS enforced.
    let mut pin_path: Option<String> = None;
    let mut trust_path: Option<String> = None;
    let mut trust_sha384: Option<String> = None;
    let mut delegation_path: Option<String> = None;
    let mut scope_org: Option<String> = None;
    let mut now: Option<u64> = None;
    let mut claim_org: Option<String> = None;
    let mut claim_ns: Option<String> = None;
    let mut claim_slug: Option<String> = None;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--verify-pins" => _verify_pins = true,
            "--pin" => {
                i += 1;
                pin_path = Some(args.get(i).ok_or("missing value for --pin")?.clone());
            }
            "--trust" => {
                i += 1;
                trust_path = Some(args.get(i).ok_or("missing value for --trust")?.clone());
            }
            "--trust-sha384" => {
                i += 1;
                trust_sha384 = Some(args.get(i).ok_or("missing value for --trust-sha384")?.clone());
            }
            "--delegation" => {
                i += 1;
                delegation_path =
                    Some(args.get(i).ok_or("missing value for --delegation")?.clone());
            }
            "--scope-org" => {
                i += 1;
                scope_org = Some(args.get(i).ok_or("missing value for --scope-org")?.clone());
            }
            "--now" => {
                i += 1;
                let raw = args.get(i).ok_or("missing value for --now")?;
                now = Some(
                    raw.parse::<u64>()
                        .map_err(|_| format!("invalid --now '{raw}'"))?,
                );
            }
            "--claim-org" => {
                i += 1;
                claim_org = Some(args.get(i).ok_or("missing value for --claim-org")?.clone());
            }
            "--claim-ns" => {
                i += 1;
                claim_ns = Some(args.get(i).ok_or("missing value for --claim-ns")?.clone());
            }
            "--claim-slug" => {
                i += 1;
                claim_slug = Some(args.get(i).ok_or("missing value for --claim-slug")?.clone());
            }
            other => return Err(format!("unknown option '{other}'")),
        }
        i += 1;
    }

    let item: Value = if id_or_ref.starts_with("ddi:") {
        validate_segment(id_or_ref)?;
        let path = format!("/api/cloud/catalog/{}", url_encode_param(id_or_ref));
        let body = check_status(cloud_api("GET", &path, None)?)?;
        body.get("item")
            .cloned()
            .ok_or("catalog response missing 'item'")?
    } else {
        let body = check_status(cloud_api("GET", "/api/cloud/catalog", None)?)?;
        let items = body["items"]
            .as_array()
            .ok_or("catalog list response missing 'items'")?;
        items
            .iter()
            .find(|it| {
                it["id"].as_str() == Some(id_or_ref.as_str())
                    || it["oci_ref"].as_str() == Some(id_or_ref.as_str())
            })
            .cloned()
            .ok_or_else(|| format!("catalog entry '{id_or_ref}' not found"))?
    };

    if matches!(item.get("revoked_at"), Some(v) if !v.is_null()) {
        return Err("refusing to pull revoked catalog entry".into());
    }
    let scope_raw = item["scope"]
        .as_str()
        .ok_or("catalog item missing scope")?;
    let scope = parse_scope_strict(scope_raw)?;
    let manifest_json = item["manifest_json"]
        .as_str()
        .ok_or("catalog item missing manifest_json")?;
    let manifest = CatalogDdiManifestV4::parse(manifest_json.as_bytes())
        .map_err(|e| format!("invalid signed manifest_json: {e}"))?;
    let canonical_id = check_catalog_item_matches_manifest(&item, &manifest)?;
    if id_or_ref.starts_with("ddi:") {
        if canonical_id != *id_or_ref {
            return Err(format!(
                "requested catalog id '{id_or_ref}' disagrees with verified canonical manifest id '{canonical_id}'"
            ));
        }
    } else if manifest.oci_ref.as_deref() != Some(id_or_ref.as_str()) && canonical_id != *id_or_ref
    {
        return Err(format!(
            "requested oci_ref '{id_or_ref}' disagrees with signed manifest oci_ref ({:?})",
            manifest.oci_ref
        ));
    }

    // Independently verify BOTH ML-DSA-87 and SLH-DSA-SHA2-256s signatures against pinned trust
    // (NEVER trusting raw pubkeys embedded in catalog metadata!).
    let (dsa_kid, slh_kid) = if scope == CatalogScope::OfficialPublic {
        let trust_file = trust_path.as_deref().or(pin_path.as_deref()).ok_or(
            "official_public pull requires --trust <os.trust.json> (or --pin <os.trust.json>) for independent pinned verification",
        )?;
        let tbytes = read_file_capped(trust_file, MAX_META_FILE_BYTES)?;
        let trust = parse_pinned_trust(&tbytes, trust_sha384.as_deref())?;
        let delegation: SignedColdRootDelegationV4 = if let Some(dp) = delegation_path.as_deref() {
            let dbytes = read_file_capped(dp, MAX_META_FILE_BYTES)?;
            SignedColdRootDelegationV4::parse(&dbytes)
                .map_err(|e| format!("invalid delegation file: {e}"))?
        } else if let Some(dj) = item["delegation_json"].as_str() {
            SignedColdRootDelegationV4::parse(dj.as_bytes())
                .map_err(|e| format!("invalid catalog delegation_json: {e}"))?
        } else {
            return Err(
                "official_public entry missing delegation_json (pass --delegation <file>)".into(),
            );
        };
        if let Some(outer_del_id) = item.get("delegation_id").and_then(Value::as_str)
            && outer_del_id != delegation.delegation.delegation_id
        {
            return Err(format!(
                "catalog item delegation_id '{outer_del_id}' disagrees with signed delegation '{}'",
                delegation.delegation.delegation_id
            ));
        }
        let dual_sig = build_dual_sig_from_catalog_item(
            &item,
            &delegation.delegation.dsa_kid_hex,
            &delegation.delegation.slh_kid_hex,
        )?;
        let (_m, dk, sk) = verify_official_manifest(
            manifest_json.as_bytes(),
            &dual_sig,
            &trust,
            Some(&delegation),
            now.unwrap_or_else(current_unix_secs),
        )?;
        (dk, sk)
    } else {
        let pins: Vec<PublisherPinEntry> = if let Some(pp) = pin_path.as_deref() {
            let pbytes = read_file_capped(pp, MAX_META_FILE_BYTES)?;
            parse_pins_json(&pbytes)?
        } else {
            let mut path = "/api/cloud/trust/publisher-pins".to_owned();
            if let Some(ref so) = scope_org {
                validate_segment(so)?;
                path.push_str(&format!("?scope_org={}", url_encode_param(so)));
            }
            let body = check_status(cloud_api("GET", &path, None)?)?;
            let bytes = serde_json::to_vec(&body).map_err(|e| e.to_string())?;
            parse_pins_json(&bytes)?
        };
        let exp_scope = scope_org.as_deref().map(normalize_org_id);
        let mut last_err: Option<String> = None;
        let mut verified_pair: Option<(String, String)> = None;
        for pin in &pins {
            if pin.publisher_key_id != manifest.publisher_key_id {
                continue;
            }
            if let (Some(es), Some(ps)) = (exp_scope.as_deref(), pin.scope_org_id.as_deref())
                && ps != es
            {
                continue;
            }
            // H7 (#134): Strictly bind `pin.subject_org_id` to signed `manifest.publisher`
            // (which `check_catalog_item_matches_manifest` already proved matches outer row
            // `publisher` and `publisher_org_id`).
            match pin.subject_org_id.as_deref() {
                Some(pin_org) if pin_org == manifest.publisher => {}
                Some(pin_org) => {
                    last_err = Some(format!(
                        "independent publisher pin '{}' is bound to subject_org_id '{pin_org}', not signed manifest.publisher '{}'",
                        pin.publisher_key_id, manifest.publisher
                    ));
                    continue;
                }
                None => {
                    last_err = Some(format!(
                        "independent publisher pin '{}' is missing required subject_org_id binding",
                        pin.publisher_key_id
                    ));
                    continue;
                }
            }
            if pin_is_revoked(pin) {
                last_err = Some(format!(
                    "independent publisher pin '{}' is revoked",
                    pin.publisher_key_id
                ));
                continue;
            }
            let mldsa_pk = decode_b64url_exact(
                &pin.ml_dsa_87_pk_b64,
                ML_DSA_87_PUBLIC_KEY_LEN,
                "pin ml_dsa_87_pk_b64",
            )?;
            let slh_pk = decode_b64url_exact(
                &pin.slh_dsa_sha2_256s_pk_b64,
                SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN,
                "pin slh_dsa_sha2_256s_pk_b64",
            )?;
            let derived_dsa = publisher_dsa_kid_hex(&mldsa_pk);
            let derived_slh = publisher_slh_kid_hex(&slh_pk);
            if let Some(ref kid) = pin.dsa_kid_hex
                && *kid != derived_dsa
            {
                return Err("pin dsa_kid_hex does not match ml_dsa_87_pk_b64".into());
            }
            if let Some(ref kid) = pin.slh_kid_hex
                && *kid != derived_slh
            {
                return Err("pin slh_kid_hex does not match slh_dsa_sha2_256s_pk_b64".into());
            }
            let dual_sig = build_dual_sig_from_catalog_item(&item, &derived_dsa, &derived_slh)?;
            match verify_catalog_ddi_v4(manifest_json.as_bytes(), &dual_sig, &mldsa_pk, &slh_pk) {
                Ok((_, dk, sk)) => {
                    verified_pair = Some((dk, sk));
                    break;
                }
                Err(e) => last_err = Some(format!("dual-signature verification failed: {e}")),
            }
        }
        verified_pair.ok_or_else(|| {
            last_err.unwrap_or_else(|| {
                format!(
                    "no active independent publisher pin matched publisher '{}' / publisher_key_id '{}' (refusing to trust catalog metadata)",
                    manifest.publisher, manifest.publisher_key_id
                )
            })
        })?
    };

    let catalog_id = canonical_id.as_str();
    let claimed = match (claim_org, claim_ns, claim_slug) {
        (Some(org), Some(ns), Some(slug)) => {
            validate_segment(&org)?;
            validate_segment(&ns)?;
            validate_segment(&slug)?;
            validate_segment(catalog_id)?;
            let path = format!("/api/cloud/catalog/{}/claim", url_encode_param(catalog_id));
            let resp = check_status(cloud_api(
                "POST",
                &path,
                Some(json!({
                    "org": org,
                    "namespace": ns,
                    "slug": slug,
                })),
            )?)?;
            Some(resp)
        }
        (None, None, None) => None,
        _ => {
            return Err(
                "--claim-org, --claim-ns, and --claim-slug must all be provided together".into(),
            );
        }
    };

    if as_json {
        let out = json!({
            "verified": true,
            "catalog_id": catalog_id,
            "publisher": manifest.publisher,
            "scope": manifest.scope.as_str(),
            "kind": manifest.kind.as_str(),
            "slug": manifest.slug,
            "version": manifest.version,
            "publisher_key_id": manifest.publisher_key_id,
            "key_epoch": manifest.key_epoch,
            "root_digest_sha384": manifest.root_digest_sha384,
            "encryption_mode": if manifest.scope == CatalogScope::OfficialPublic {
                ENCRYPTION_MODE_PUBLIC_UNENCRYPTED
            } else {
                ENCRYPTION_MODE_ENCRYPTED
            },
            "tenant": manifest.tenant,
            "volume_id": manifest.volume_id,
            "oci_ref": manifest.oci_ref,
            "mldsa_kid_hex": dsa_kid,
            "slh_kid_hex": slh_kid,
            "claim": claimed,
        });
        Ok(format!(
            "{}\n",
            serde_json::to_string_pretty(&out).unwrap_or_else(|_| "{}".into())
        ))
    } else {
        let mut msg = format!(
            "verified pinned dual-sig v4 catalog entry {catalog_id} ({}, {}, root={}, mldsa={}, slh={})\n",
            manifest.scope.as_str(),
            manifest.kind.as_str(),
            &manifest.root_digest_sha384[..16],
            &dsa_kid[..16],
            &slh_kid[..16],
        );
        if let Some(ref c) = claimed {
            let sid = c["sysroot"]["id"].as_str().unwrap_or("");
            msg.push_str(&format!("claimed sysroot id={sid}\n"));
        }
        Ok(msg)
    }
}

fn cmd_list(args: &[String], as_json: bool) -> Result<String, String> {
    let mut scope: Option<CatalogScope> = None;
    let mut kind: Option<DdiKind> = None;
    let mut org: Option<String> = None;
    let mut include_revoked = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--scope" => {
                i += 1;
                let raw = args.get(i).ok_or("missing value for --scope")?;
                scope = Some(parse_scope_strict(raw)?);
            }
            "--kind" => {
                i += 1;
                let raw = args.get(i).ok_or("missing value for --kind")?;
                kind = Some(parse_kind_strict(raw)?);
            }
            "--org" => {
                i += 1;
                let raw = args.get(i).ok_or("missing value for --org")?;
                validate_segment(raw)?;
                org = Some(raw.clone());
            }
            "--include-revoked" => include_revoked = true,
            other => return Err(format!("unknown option '{other}'")),
        }
        i += 1;
    }
    let mut params = Vec::new();
    if let Some(s) = scope {
        params.push(format!("scope={}", s.as_str()));
    }
    if let Some(k) = kind {
        params.push(format!("kind={}", k.as_str()));
    }
    if let Some(ref o) = org {
        params.push(format!("org={}", url_encode_param(o)));
    }
    if include_revoked {
        params.push("include_revoked=1".into());
    }
    let path = if params.is_empty() {
        "/api/cloud/catalog".to_owned()
    } else {
        format!("/api/cloud/catalog?{}", params.join("&"))
    };
    let body = check_status(cloud_api("GET", &path, None)?)?;
    if as_json {
        Ok(format!(
            "{}\n",
            serde_json::to_string_pretty(&body).unwrap_or_else(|_| "{}".into())
        ))
    } else {
        let items = body["items"].as_array().map(Vec::as_slice).unwrap_or(&[]);
        if items.is_empty() {
            return Ok("(no catalog entries)\n".into());
        }
        let mut out = String::new();
        for it in items {
            let id = it["id"].as_str().unwrap_or("");
            let sc = it["scope"].as_str().unwrap_or("");
            let kd = it["kind"].as_str().unwrap_or("");
            let enc = it["encryption_mode"].as_str().unwrap_or("");
            let root = it["root_digest_sha384"].as_str().unwrap_or("");
            let short_root = if root.len() >= 16 { &root[..16] } else { root };
            let rev = if matches!(it.get("revoked_at"), Some(v) if !v.is_null()) {
                " [revoked]"
            } else {
                ""
            };
            out.push_str(&format!("{id}\t{sc}\t{kd}\t{enc}\t{short_root}{rev}\n"));
        }
        Ok(out)
    }
}

fn cmd_stage_official_volume(args: &[String], as_json: bool) -> Result<String, String> {
    let mut volume_id: Option<String> = None;
    let mut tenant: Option<String> = None;
    let mut delegation_id: Option<String> = None;
    let mut publisher_key_id: Option<String> = None;
    let mut key_epoch: Option<u32> = None;
    let mut expected_root_sha384: Option<String> = None;
    let mut ttl_secs: Option<u64> = None;
    let mut i = 0;
    while i < args.len() {
        let take = |idx: &mut usize, flag: &str| -> Result<String, String> {
            *idx += 1;
            args.get(*idx)
                .cloned()
                .ok_or_else(|| format!("missing value for {flag}"))
        };
        match args[i].as_str() {
            "--volume-id" => volume_id = Some(take(&mut i, "--volume-id")?),
            "--tenant" => tenant = Some(take(&mut i, "--tenant")?),
            "--delegation-id" => delegation_id = Some(take(&mut i, "--delegation-id")?),
            "--publisher-key-id" => publisher_key_id = Some(take(&mut i, "--publisher-key-id")?),
            "--key-epoch" => {
                let raw = take(&mut i, "--key-epoch")?;
                let n = raw
                    .parse::<u32>()
                    .map_err(|_| format!("invalid --key-epoch '{raw}'"))?;
                if n == 0 {
                    return Err("--key-epoch must be >= 1".into());
                }
                key_epoch = Some(n);
            }
            "--root-sha384" => {
                let raw = take(&mut i, "--root-sha384")?;
                if !is_lower_hex_96(&raw) || raw.bytes().all(|b| b == b'0') {
                    return Err(
                        "--root-sha384 must be a non-zero 96-character lowercase hex SHA-384 digest"
                            .into(),
                    );
                }
                expected_root_sha384 = Some(raw);
            }
            "--ttl-secs" => {
                let raw = take(&mut i, "--ttl-secs")?;
                ttl_secs = Some(parse_positive_u64("--ttl-secs", &raw)?);
            }
            other => return Err(format!("unknown option '{other}'")),
        }
        i += 1;
    }
    let vol = volume_id.ok_or("stage-official-volume requires --volume-id <VOL>")?;
    let body = stage_official_public_volume(
        &vol,
        tenant.as_deref(),
        delegation_id.as_deref(),
        publisher_key_id.as_deref(),
        key_epoch,
        expected_root_sha384.as_deref(),
        ttl_secs,
    )?;
    if as_json {
        serde_json::to_string_pretty(&body)
            .map(|s| format!("{s}\n"))
            .map_err(|e| e.to_string())
    } else {
        Ok(format!(
            "staged official_public volume '{}' in tenant '{}' (delegation={}, expires_at_ms={})\n",
            body["volume_id"].as_str().unwrap_or(&vol),
            body["tenant"].as_str().unwrap_or(""),
            body["delegation_id"].as_str().unwrap_or(""),
            body["expires_at_ms"].as_u64().unwrap_or(0),
        ))
    }
}

fn run_inner(args: &[String]) -> Result<String, (String, i32)> {
    let mut as_json = false;
    let mut rest = Vec::with_capacity(args.len());
    for a in args {
        if a == "--json" {
            as_json = true;
        } else {
            rest.push(a.clone());
        }
    }
    if rest.is_empty() || matches!(rest[0].as_str(), "-h" | "--help" | "help") {
        return Ok(USAGE.to_owned());
    }
    let res = match rest[0].as_str() {
        "import-tar" => cmd_import_tar(&rest[1..], as_json),
        "pull-oci" => cmd_pull_oci(&rest[1..], as_json),
        "push-snapshot" => cmd_push_snapshot(&rest[1..], as_json),
        "stage-official-volume" => cmd_stage_official_volume(&rest[1..], as_json),
        "verify-manifest" => cmd_verify_manifest(&rest[1..], as_json),
        "list" => cmd_list(&rest[1..], as_json),
        other => {
            return Err((format!("unknown subcommand '{other}'\n{USAGE}"), 2));
        }
    };
    res.map_err(|e| (e, 1))
}

pub fn run(args: &[String]) -> i32 {
    match run_inner(args) {
        Ok(out) => {
            if !out.is_empty() {
                print!("{out}");
            }
            0
        }
        Err((msg, code)) => {
            eprintln!("importctl: {msg}");
            code
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    type MockFn = Box<dyn FnMut(&str, &str, Option<Value>) -> Result<CloudApiIoctlResp, String>>;
    type MockBatchFn = Box<dyn FnMut(&Call) -> Result<Value, abi::Error>>;

    thread_local! {
        static MOCK: RefCell<Option<MockFn>> = RefCell::new(None);
        static MOCK_BATCH: RefCell<Option<MockBatchFn>> = RefCell::new(None);
    }

    pub(super) fn mock_cloud_api(
        method: &str,
        path: &str,
        body: Option<Value>,
    ) -> Option<Result<CloudApiIoctlResp, String>> {
        MOCK.with(|cell| cell.borrow_mut().as_mut().map(|f| f(method, path, body)))
    }

    pub(super) fn mock_batch_call(call: &Call) -> Option<Result<Value, abi::Error>> {
        MOCK_BATCH.with(|cell| cell.borrow_mut().as_mut().map(|f| f(call)))
    }

    fn with_mock_batch<T>(
        f: impl FnMut(&Call) -> Result<Value, abi::Error> + 'static,
        body: impl FnOnce() -> T,
    ) -> T {
        MOCK_BATCH.with(|c| *c.borrow_mut() = Some(Box::new(f)));
        let res = body();
        MOCK_BATCH.with(|c| *c.borrow_mut() = None);
        res
    }

    fn with_mock<T>(
        f: impl FnMut(&str, &str, Option<Value>) -> Result<CloudApiIoctlResp, String> + 'static,
        body: impl FnOnce() -> T,
    ) -> T {
        MOCK.with(|c| *c.borrow_mut() = Some(Box::new(f)));
        let res = body();
        MOCK.with(|c| *c.borrow_mut() = None);
        res
    }

    fn sv(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    fn minimal_ustar_file(name: &str, data: &[u8]) -> Vec<u8> {
        let mut hdr = [0u8; 512];
        let nb = name.as_bytes();
        hdr[..nb.len()].copy_from_slice(nb);
        hdr[100..108].copy_from_slice(b"0000755\0");
        hdr[108..116].copy_from_slice(b"0000000\0");
        hdr[116..124].copy_from_slice(b"0000000\0");
        let sz = format!("{:011o}\0", data.len());
        hdr[124..136].copy_from_slice(sz.as_bytes());
        hdr[136..148].copy_from_slice(b"14450000000\0");
        hdr[148..156].copy_from_slice(b"        ");
        hdr[156] = b'0';
        hdr[257..263].copy_from_slice(b"ustar\0");
        hdr[263..265].copy_from_slice(b"00");
        let cksum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
        let ck = format!("{cksum:06o}\0 ");
        hdr[148..156].copy_from_slice(ck.as_bytes());

        let pad = (512 - (data.len() % 512)) % 512;
        let mut out = Vec::with_capacity(512 + data.len() + pad + 1024);
        out.extend_from_slice(&hdr);
        out.extend_from_slice(data);
        out.extend(std::iter::repeat_n(0u8, pad + 1024));
        out
    }

    #[test]
    fn rejects_third_party_public_scope() {
        for bad in ["public", "community", "world", "anonymous"] {
            let err = parse_scope_strict(bad).unwrap_err();
            assert!(err.contains("disallowed"), "{bad}: {err}");
        }
        let (err, code) = run_inner(&sv(&["list", "--scope", "public"])).unwrap_err();
        assert_eq!(code, 1);
        assert!(err.contains("disallowed"));
    }

    #[test]
    fn import_tar_elf_dual_sign_verify_and_pull_oci_pin_check() {
        let base = std::env::temp_dir().join(format!("os-importctl-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        let mut elf = vec![0x7f, b'E', b'L', b'F', 2, 1, 1, 0];
        elf.extend_from_slice(b"linux-elf-init-bytes\x00\xff\xfe");
        let tar_path = base.join("rootfs.tar");
        fs::write(&tar_path, minimal_ustar_file("usr/bin/init", &elf)).unwrap();

        let bundle = PublisherKeyBundle::from_bytes(&[0x5au8; PUBLISHER_BUNDLE_PLAINTEXT_LEN]).unwrap();
        let pks = bundle.public_keys();
        let key_path = base.join("pub.key.json");
        fs::write(
            &key_path,
            serde_json::to_vec(&json!({
                "publisher_key_id": "pk-acme-1",
                "key_epoch": 2,
                "offline_bundle_b64": URL_SAFE_NO_PAD.encode(bundle.to_bytes().as_slice()),
            }))
            .unwrap(),
        )
        .unwrap();

        let target_dir = base.join("extracted");
        let manifest_out = base.join("manifest.json");
        let sig_out = base.join("sig.json");

        // Import + dual-sign + verify ELF preserved verbatim.
        let out = run_inner(&sv(&[
            "import-tar",
            tar_path.to_str().unwrap(),
            "--target",
            target_dir.to_str().unwrap(),
            "--kind",
            "rootfs",
            "--scope",
            "org",
            "--org",
            "acme",
            "--slug",
            "my-rootfs",
            "--version",
            "1.0.0",
            "--sign-key",
            key_path.to_str().unwrap(),
            "--manifest-out",
            manifest_out.to_str().unwrap(),
            "--sig-out",
            sig_out.to_str().unwrap(),
            "--json",
        ]))
        .unwrap();
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(fs::read(target_dir.join("usr/bin/init")).unwrap(), elf);

        let pins_path = base.join("pins.json");
        fs::write(
            &pins_path,
            serde_json::to_vec(&json!({
                "pins": [{
                    "publisher_key_id": "pk-acme-1",
                    "subject_org_id": "org:acme",
                    "ml_dsa_87_pk_b64": URL_SAFE_NO_PAD.encode(&pks.ml_dsa_87_pk),
                    "dsa_kid_hex": pks.dsa_kid_hex,
                    "slh_dsa_sha2_256s_pk_b64": URL_SAFE_NO_PAD.encode(&pks.slh_dsa_sha2_256s_pk),
                    "slh_kid_hex": pks.slh_kid_hex,
                    "revoked_at": null
                }]
            }))
            .unwrap(),
        )
        .unwrap();

        // verify-manifest passes with matching independent pin.
        let ver_out = run_inner(&sv(&[
            "verify-manifest",
            manifest_out.to_str().unwrap(),
            "--sig",
            sig_out.to_str().unwrap(),
            "--pin",
            pins_path.to_str().unwrap(),
            "--json",
        ]))
        .unwrap();
        let vv: Value = serde_json::from_str(&ver_out).unwrap();
        assert_eq!(vv["verified"], true);

        // verify-manifest rejects wrong pin even if manifest matches.
        let wrong_bundle =
            PublisherKeyBundle::from_bytes(&[0x11u8; PUBLISHER_BUNDLE_PLAINTEXT_LEN]).unwrap();
        let wpks = wrong_bundle.public_keys();
        let wrong_pins_path = base.join("wrong-pins.json");
        fs::write(
            &wrong_pins_path,
            serde_json::to_vec(&json!({
                "pins": [{
                    "publisher_key_id": "pk-acme-1",
                    "ml_dsa_87_pk_b64": URL_SAFE_NO_PAD.encode(&wpks.ml_dsa_87_pk),
                    "slh_dsa_sha2_256s_pk_b64": URL_SAFE_NO_PAD.encode(&wpks.slh_dsa_sha2_256s_pk),
                }]
            }))
            .unwrap(),
        )
        .unwrap();
        assert!(
            run_inner(&sv(&[
                "verify-manifest",
                manifest_out.to_str().unwrap(),
                "--sig",
                sig_out.to_str().unwrap(),
                "--pin",
                wrong_pins_path.to_str().unwrap(),
            ]))
            .is_err()
        );

        // pull-oci verifies against independent /api/cloud/trust/publisher-pins and ignores spoofed pubkeys on catalog item!
        let manifest_json = fs::read_to_string(&manifest_out).unwrap();
        let sig_val: Value = serde_json::from_slice(&fs::read(&sig_out).unwrap()).unwrap();
        let root_hex = v["root_digest_sha384"].as_str().unwrap().to_owned();
        let mldsa_b64 = sig_val["mldsa"]["signature"].as_str().unwrap().to_owned();
        let slh_b64 = sig_val["slh"]["signature"].as_str().unwrap().to_owned();
        let good_pin_ml = URL_SAFE_NO_PAD.encode(&pks.ml_dsa_87_pk);
        let good_pin_slh = URL_SAFE_NO_PAD.encode(&pks.slh_dsa_sha2_256s_pk);
        let spoof_ml = URL_SAFE_NO_PAD.encode(&wpks.ml_dsa_87_pk);
        let spoof_slh = URL_SAFE_NO_PAD.encode(&wpks.slh_dsa_sha2_256s_pk);

        let pulled = with_mock(
            move |method, path, _body| match (method, path) {
                ("GET", p) if p.starts_with("/api/cloud/catalog/") => Ok(CloudApiIoctlResp {
                    status: 200,
                    body: json!({
                        "item": {
                            "id": "ddi:acme:my-rootfs:1.0.0",
                            "publisher": "org:acme",
                            "scope": "org",
                            "kind": "rootfs",
                            "slug": "my-rootfs",
                            "version": "1.0.0",
                            "publisher_org_id": "org:acme",
                            "publisher_key_id": "pk-acme-1",
                            "key_epoch": 2,
                            "root_digest_sha384": root_hex,
                            "encryption_mode": "encrypted",
                            "tenant": null,
                            "volume_id": null,
                            "oci_ref": null,
                            "manifest_json": manifest_json,
                            "mldsa_sig_b64": mldsa_b64,
                            "slh_sig_b64": slh_b64,
                            // Spoofed attacker pubkeys embedded in catalog metadata MUST be ignored:
                            "ml_dsa_87_pk_b64": spoof_ml,
                            "slh_dsa_sha2_256s_pk_b64": spoof_slh,
                            "revoked_at": null,
                        }
                    }),
                }),
                ("GET", "/api/cloud/trust/publisher-pins") => Ok(CloudApiIoctlResp {
                    status: 200,
                    body: json!({
                        "pins": [{
                            "publisher_key_id": "pk-acme-1",
                            "subject_org_id": "org:acme",
                            "ml_dsa_87_pk_b64": good_pin_ml,
                            "slh_dsa_sha2_256s_pk_b64": good_pin_slh,
                            "revoked_at": null
                        }]
                    }),
                }),
                _ => Err(format!("unexpected call {method} {path}")),
            },
            || run_inner(&sv(&["pull-oci", "ddi:acme:my-rootfs:1.0.0", "--verify-pins", "--json"])),
        )
        .unwrap();
        let pv: Value = serde_json::from_str(&pulled).unwrap();
        assert_eq!(pv["verified"], true);

        // EACCES from /dev/cloud-ctl surfaces clear sudo hint.
        let (eacces_err, _) = with_mock(
            |_m, _p, _b| Err(format_cloud_ctl_open_error(abi::Error::from(Errno::EACCES))),
            || run_inner(&sv(&["list"])),
        )
        .unwrap_err();
        assert!(eacces_err.contains("sudo"), "{eacces_err}");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn h7_rejects_publisher_pin_and_outer_catalog_row_mismatches() {
        let bundle =
            PublisherKeyBundle::from_bytes(&[0x6bu8; PUBLISHER_BUNDLE_PLAINTEXT_LEN]).unwrap();
        let pks = bundle.public_keys();
        let root_hex = "ab".repeat(48);
        let manifest = CatalogDdiManifestV4 {
            schema_version: CATALOG_DDI_VERSION,
            publisher: "org:acme".into(),
            scope: CatalogScope::Org,
            kind: DdiKind::Rootfs,
            slug: "app".into(),
            version: "1.2.3".into(),
            publisher_key_id: "pk-acme-1".into(),
            key_epoch: 3,
            root_digest_sha384: root_hex.clone(),
            encryption_mode: Some(ENCRYPTION_MODE_ENCRYPTED.into()),
            oci_ref: Some(format!("acme/app@sha256:{}", "cd".repeat(32))),
            volume_id: Some("sr_acme_default_app".into()),
            tenant: Some("org-acme".into()),
            description: None,
            architecture: Some("wasm32".into()),
            size_bytes: Some(128),
            created_at: Some(1_700_000_000),
        };
        let manifest_json = serde_json::to_string(&manifest).unwrap();
        let dual_sig = sign_catalog_manifest_dual(&manifest_json, &bundle).unwrap();

        let mk_pin = |subject: Option<&str>, scope: Option<&str>| PublisherPinEntry {
            publisher_key_id: "pk-acme-1".into(),
            scope_org_id: scope.map(str::to_owned),
            subject_org_id: subject.map(str::to_owned),
            ml_dsa_87_pk_b64: URL_SAFE_NO_PAD.encode(&pks.ml_dsa_87_pk),
            dsa_kid_hex: Some(pks.dsa_kid_hex.clone()),
            slh_dsa_sha2_256s_pk_b64: URL_SAFE_NO_PAD.encode(&pks.slh_dsa_sha2_256s_pk),
            slh_kid_hex: Some(pks.slh_kid_hex.clone()),
            revoked_at: None,
        };

        // Matching pin passes.
        assert!(
            verify_manifest_against_pins(
                manifest_json.as_bytes(),
                &dual_sig,
                &[mk_pin(Some("org:acme"), Some("org:acme"))],
                Some("org:acme"),
                Some("org:acme"),
            )
            .is_ok()
        );
        // Missing `subject_org_id` on pin MUST fail even with valid dual signature!
        assert!(
            verify_manifest_against_pins(
                manifest_json.as_bytes(),
                &dual_sig,
                &[mk_pin(None, Some("org:acme"))],
                Some("org:acme"),
                Some("org:acme"),
            )
            .is_err()
        );
        // Pin bound to a different `subject_org_id` (`org:evil`) MUST fail even with valid dual sig!
        assert!(
            verify_manifest_against_pins(
                manifest_json.as_bytes(),
                &dual_sig,
                &[mk_pin(Some("org:evil"), Some("org:acme"))],
                Some("org:acme"),
                Some("org:acme"),
            )
            .is_err()
        );
        // Cross-scope pin (`scope_org_id = org:other`) MUST NOT satisfy `--scope-org acme`.
        assert!(
            verify_manifest_against_pins(
                manifest_json.as_bytes(),
                &dual_sig,
                &[mk_pin(Some("org:acme"), Some("org:other"))],
                Some("org:acme"),
                Some("org:acme"),
            )
            .is_err()
        );

        let valid_row = json!({
            "id": "ddi:acme:app:1.2.3",
            "publisher": "org:acme",
            "publisher_org_id": "org:acme",
            "scope": "org",
            "kind": "rootfs",
            "slug": "app",
            "version": "1.2.3",
            "publisher_key_id": "pk-acme-1",
            "key_epoch": 3,
            "root_digest_sha384": root_hex,
            "encryption_mode": "encrypted",
            "tenant": "org-acme",
            "volume_id": "sr_acme_default_app",
            "oci_ref": format!("acme/app@sha256:{}", "cd".repeat(32)),
        });
        assert_eq!(
            check_catalog_item_matches_manifest(&valid_row, &manifest).unwrap(),
            "ddi:acme:app:1.2.3"
        );

        // Mutating ANY single outer catalog row field MUST fail parity verification!
        for (field, spoof) in [
            ("id", json!("ddi:evil:app:1.2.3")),
            ("publisher", json!("org:evil")),
            ("publisher_org_id", json!("org:evil")),
            ("scope", json!("private")),
            ("kind", json!("sysext")),
            ("slug", json!("other")),
            ("version", json!("9.9.9")),
            ("publisher_key_id", json!("pk-other")),
            ("key_epoch", json!(4)),
            ("root_digest_sha384", json!("ff".repeat(48))),
            ("encryption_mode", json!("public_unencrypted")),
            ("tenant", json!("org-evil")),
            ("tenant", Value::Null),
            ("volume_id", json!("sr_evil_default_app")),
            ("volume_id", Value::Null),
            ("oci_ref", json!("evil/app:latest")),
            ("oci_ref", Value::Null),
        ] {
            let mut tampered = valid_row.clone();
            tampered[field] = spoof;
            assert!(
                check_catalog_item_matches_manifest(&tampered, &manifest).is_err(),
                "expected mismatch error when tampering outer field '{field}'"
            );
        }
    }

    #[test]
    fn h9_push_snapshot_rejects_plain_dir_and_uploads_verified_cowp_packs() {
        let base = std::env::temp_dir().join(format!("os-importctl-h9-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        let bundle =
            PublisherKeyBundle::from_bytes(&[0x7cu8; PUBLISHER_BUNDLE_PLAINTEXT_LEN]).unwrap();
        let key_path = base.join("pub.key.json");
        fs::write(
            &key_path,
            serde_json::to_vec(&json!({
                "publisher_key_id": "pk-acme-h9",
                "key_epoch": 1,
                "offline_bundle_b64": URL_SAFE_NO_PAD.encode(bundle.to_bytes().as_slice()),
            }))
            .unwrap(),
        )
        .unwrap();

        // 1. Plain host directory is REJECTED (never hashed as a cowtree Merkle root).
        let (dir_err, _) = run_inner(&sv(&[
            "push-snapshot",
            base.to_str().unwrap(),
            "--kind",
            "rootfs",
            "--scope",
            "org",
            "--org",
            "acme",
            "--slug",
            "app",
            "--version",
            "1.0.0",
        ]))
        .unwrap_err();
        assert!(dir_err.contains("cowtree"), "{dir_err}");

        // 2. Unchecked `--root-sha384` without a `/dev/...` device is REJECTED.
        let fake_root = "de".repeat(48);
        let (raw_err, _) = run_inner(&sv(&[
            "push-snapshot",
            "sr_acme_default_app",
            "--root-sha384",
            &fake_root,
            "--kind",
            "rootfs",
            "--scope",
            "org",
            "--org",
            "acme",
            "--slug",
            "app",
            "--version",
            "1.0.0",
            "--sign-key",
            key_path.to_str().unwrap(),
            "--register",
        ]))
        .unwrap_err();
        assert!(raw_err.contains("/dev/"), "{raw_err}");

        // 3. `/dev/vd1@v1` verifies real cowtree Merkle root via `COWFS_IOC_FSCK`, uploads COWP
        //    packs via `COWFS_IOC_OCI_PUSH` with `volume` check & `allow_public_unencrypted = false`,
        //    attaches mandatory v4 dual-signed `os.oci.artifact.v4` referrer (`R2-B3`), signs the
        //    push receipt's committed `root_sha384` (`R2-H10`), omits BOTH `volume_id` and `tenant`
        //    on digest-pinned registry-only publish (`R2-H11`), and registers the verified manifest!
        let pre_fsck_root = "41".repeat(48);
        let committed_root = "42".repeat(48);
        let fake_manifest = br#"{"schemaVersion":2,"artifactType":"application/vnd.os.cowfs.snapshot.v1"}"#;
        let sha256_dig = cowfs::oci_sha256(fake_manifest).to_prefixed();
        let ref_sig_dig = format!("sha256:{}", "aa".repeat(32));
        let pre_fsck_c = pre_fsck_root.clone();
        let committed_c = committed_root.clone();
        let sha256_c = sha256_dig.clone();
        let ref_sig_c = ref_sig_dig.clone();
        let manifest_b64 = BASE64_STD.encode(fake_manifest);
        let push_calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let push_calls_c = push_calls.clone();
        let pushed_out = with_mock_batch(
            move |call| match call {
                Call::Open { path, .. } => {
                    assert_eq!(path, "/dev/vd1");
                    Ok(json!({ "fd": 7 }))
                }
                Call::Ioctl { request, arg, .. } if *request == cowfs_ioctl::COWFS_IOC_FSCK => {
                    let req: CowfsFsckReq = serde_json::from_value(arg.clone()).unwrap();
                    assert_eq!(req.snapshot.as_deref(), Some("v1"));
                    assert!(!req.archive);
                    Ok(serde_json::to_value(CowfsFsckResp {
                        ok: true,
                        volume: "sr_acme_default_app".into(),
                        format_version: 2,
                        epoch: 4,
                        root: pre_fsck_c.clone(),
                        subvols_checked: 1,
                        nodes_verified: 10,
                        extents_verified: 3,
                        packs_verified: 2,
                        orphan_inodes: 0,
                        errors: Vec::new(),
                    })
                    .unwrap())
                }
                Call::Ioctl { request, arg, .. } if *request == cowfs_ioctl::COWFS_IOC_OCI_PUSH => {
                    let req: CowfsOciPushReq = serde_json::from_value(arg.clone()).unwrap();
                    let n = push_calls_c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    assert_eq!(req.volume.as_deref(), Some("sr_acme_default_app"));
                    if n == 0 {
                        assert_eq!(req.reference, "acme/app:1.0.0");
                        assert_eq!(req.snapshot.as_deref(), Some("v1"));
                        assert!(!req.tar);
                        assert!(req.attach_signature.is_none());
                        assert!(
                            !req.allow_public_unencrypted,
                            "org scope must keep COWP packs ZK-encrypted"
                        );
                        Ok(serde_json::to_value(CowfsOciPushResp {
                            repo: "acme/app".into(),
                            reference: "1.0.0".into(),
                            manifest_digest: sha256_c.clone(),
                            media_type: "application/vnd.oci.image.manifest.v1+json".into(),
                            shards: 1,
                            packs_pushed: 2,
                            bytes_pushed: 8192,
                            volume: Some("sr_acme_default_app".into()),
                            root_sha384: Some(committed_c.clone()),
                            manifest_size: Some(fake_manifest.len() as u64),
                            manifest_bytes_b64: Some(manifest_b64.clone()),
                        })
                        .unwrap())
                    } else {
                        let sig = req.attach_signature.expect("second call attaches v4 OCI referrer");
                        assert_eq!(sig.subject_digest, sha256_c);
                        assert_eq!(sig.subject_size, fake_manifest.len() as u64);
                        let parsed = DualSignatureV4::parse(sig.signature_json.as_bytes()).unwrap();
                        parsed
                            .validate_structure(SIGNING_DOMAIN_OCI_ARTIFACT_V4)
                            .unwrap();
                        Ok(serde_json::to_value(CowfsOciPushResp {
                            repo: "acme/app".into(),
                            reference: sha256_c.clone(),
                            manifest_digest: ref_sig_c.clone(),
                            media_type: "application/vnd.os.signature.v4+json".into(),
                            shards: 0,
                            packs_pushed: 0,
                            bytes_pushed: sig.signature_json.len() as u64,
                            volume: Some("sr_acme_default_app".into()),
                            root_sha384: None,
                            manifest_size: None,
                            manifest_bytes_b64: None,
                        })
                        .unwrap())
                    }
                }
                Call::Close { .. } => Ok(json!({})),
                other => Err(abi::Error::because(Errno::EINVAL, format!("{other:?}"))),
            },
            || {
                let committed_check = committed_root.clone();
                let sha256_check = sha256_dig.clone();
                with_mock(
                    move |method, path, body| {
                        assert_eq!(method, "POST");
                        assert_eq!(path, "/api/cloud/catalog");
                        let b = body.unwrap();
                        assert_eq!(b["publisher"], "org:acme");
                        // R2-H10: Signed & registered root MUST be the push receipt's committed head!
                        assert_eq!(b["root_digest_sha384"], committed_check);
                        // R2-H11: Digest-pinned registry-only publish omits BOTH volume_id and tenant!
                        assert!(b.get("volume_id").is_none(), "unexpected volume_id: {b}");
                        assert!(b.get("tenant").is_none(), "unexpected tenant: {b}");
                        assert_eq!(b["oci_ref"], format!("acme/app@{sha256_check}"));
                        assert_eq!(b["encryption_mode"], "encrypted");
                        Ok(CloudApiIoctlResp {
                            status: 201,
                            body: json!({ "item": { "id": "ddi:acme:app:1.0.0" } }),
                        })
                    },
                    || {
                        run_inner(&sv(&[
                            "push-snapshot",
                            "/dev/vd1@v1",
                            "--kind",
                            "rootfs",
                            "--scope",
                            "org",
                            "--org",
                            "acme",
                            "--slug",
                            "app",
                            "--version",
                            "1.0.0",
                            "--oci-ref",
                            "acme/app:1.0.0",
                            "--sign-key",
                            key_path.to_str().unwrap(),
                            "--register",
                            "--json",
                        ]))
                    },
                )
            },
        )
        .unwrap();
        assert_eq!(push_calls.load(std::sync::atomic::Ordering::SeqCst), 2);
        let pv: Value = serde_json::from_str(&pushed_out).unwrap();
        assert_eq!(pv["digest_kind"], "cowtree_head_sha384");
        assert_eq!(pv["root_digest_sha384"], committed_root);
        assert_eq!(pv["push"]["packs_pushed"], 2);
        assert_eq!(pv["signature_referrer_digest"], ref_sig_dig);
        assert_eq!(pv["registered"]["item"]["id"], "ddi:acme:app:1.0.0");

        // 4. R2-B3: push-snapshot with --oci-ref WITHOUT --sign-key fails clearly before push.
        let missing_key_root = "43".repeat(48);
        let (no_key_err, _) = with_mock_batch(
            move |call| match call {
                Call::Open { .. } => Ok(json!({ "fd": 8 })),
                Call::Ioctl { request, .. } if *request == cowfs_ioctl::COWFS_IOC_FSCK => {
                    Ok(serde_json::to_value(CowfsFsckResp {
                        ok: true,
                        volume: "sr_acme_default_app".into(),
                        format_version: 2,
                        epoch: 1,
                        root: missing_key_root.clone(),
                        subvols_checked: 1,
                        nodes_verified: 1,
                        extents_verified: 0,
                        packs_verified: 1,
                        orphan_inodes: 0,
                        errors: Vec::new(),
                    })
                    .unwrap())
                }
                Call::Close { .. } => Ok(json!({})),
                other => Err(abi::Error::because(Errno::EINVAL, format!("should not push: {other:?}"))),
            },
            || {
                run_inner(&sv(&[
                    "push-snapshot",
                    "/dev/vd1@v1",
                    "--kind",
                    "rootfs",
                    "--scope",
                    "org",
                    "--org",
                    "acme",
                    "--slug",
                    "app",
                    "--version",
                    "1.0.1",
                    "--oci-ref",
                    "acme/app:1.0.1",
                ]))
            },
        )
        .unwrap_err();
        assert!(no_key_err.contains("--sign-key"), "{no_key_err}");

        // 5. R2-H11: tag-only oci_ref rejected in build_sign_and_maybe_register; digest-pinned passes.
        assert!(!is_digest_pinned_oci_ref("acme/app:1.0.0"));
        assert!(!is_digest_pinned_oci_ref(&format!("acme/app@sha256:{}", "AA".repeat(32))));
        assert!(is_digest_pinned_oci_ref(&format!("acme/app@sha256:{}", "ab".repeat(32))));
        let bad_meta = PublishMetaArgs {
            kind: Some(DdiKind::Rootfs),
            scope: Some(CatalogScope::Org),
            org: Some("acme".into()),
            slug: Some("app".into()),
            version: Some("1.0.2".into()),
            oci_ref: Some("acme/app:1.0.2".into()),
            sign_key: Some(key_path.to_str().unwrap().into()),
            ..Default::default()
        };
        assert!(
            build_sign_and_maybe_register(&bad_meta, &committed_root, None)
                .unwrap_err()
                .contains("digest-pinned")
        );
        let unpaired_meta = PublishMetaArgs {
            oci_ref: Some(format!("acme/app@sha256:{}", "ab".repeat(32))),
            volume_id: Some("sr_acme_default_app".into()),
            tenant: None,
            ..bad_meta
        };
        assert!(
            build_sign_and_maybe_register(&unpaired_meta, &committed_root, None)
                .unwrap_err()
                .contains("BOTH --tenant and --volume-id")
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn r4_h13_h10_h14_authoritative_backing_preflight_staging_and_pinned_release_trust() {
        let base = std::env::temp_dir().join(format!("importctl-r4-h13-h14-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let cat_bundle = PublisherKeyBundle::generate().unwrap();
        let rel_bundle = PublisherKeyBundle::generate().unwrap();
        let other_bundle = PublisherKeyBundle::generate().unwrap();
        let del2_bundle = PublisherKeyBundle::generate().unwrap();
        let root_bundle = PublisherKeyBundle::generate().unwrap();
        let rel_pks = rel_bundle.public_keys();
        let root_pks = root_bundle.public_keys();
        let del2_pks = del2_bundle.public_keys();
        let cat_path = base.join("cat.key");
        let rel_path = base.join("rel.key");
        let other_path = base.join("other.key");
        let del2_path = base.join("del2.key");
        fs::write(&cat_path, URL_SAFE_NO_PAD.encode(cat_bundle.to_bytes())).unwrap();
        fs::write(&rel_path, URL_SAFE_NO_PAD.encode(rel_bundle.to_bytes())).unwrap();
        fs::write(&other_path, URL_SAFE_NO_PAD.encode(other_bundle.to_bytes())).unwrap();
        fs::write(&del2_path, URL_SAFE_NO_PAD.encode(del2_bundle.to_bytes())).unwrap();

        let head = "ab".repeat(48);
        let other = "cd".repeat(48);

        // 1. R4-H13: `verify_remote_backing_volume_exists` uses authoritative
        //    `POST /api/cloud/catalog/verify-backing` (NOT `/api/cloud/context` labels), so
        //    ordinary unlabelled CowFS `org` sysroots and non-sysroot `official_public` volumes
        //    both pass with exact `#1185` request/response fields.
        let head_ok = head.clone();
        let resolved_org_tenant = with_mock(
            move |method, path, body| {
                assert_eq!(method, "POST");
                assert_eq!(path, "/api/cloud/catalog/verify-backing");
                let b = body.expect("verify-backing body");
                assert_eq!(b["scope"], "org");
                assert_eq!(b["org"], "acme");
                assert_eq!(b["tenant"], "org-acme");
                assert_eq!(b["volume_id"], "sr_acme_default_plain");
                assert_eq!(b["expected_root_sha384"], head_ok);
                assert_eq!(b["zk_encrypted"], true);
                assert!(b.get("org_id").is_none());
                Ok(CloudApiIoctlResp {
                    status: 200,
                    body: json!({
                        "ok": true,
                        "tenant": "org-acme",
                        "root_digest": head_ok,
                        "encryption_mode": "encrypted",
                        "zk_encrypted": true,
                    }),
                })
            },
            || {
                verify_remote_backing_volume_exists(
                    "sr_acme_default_plain",
                    Some("org-acme"),
                    Some("acme"),
                    &head,
                    CatalogScope::Org,
                )
            },
        )
        .unwrap();
        assert_eq!(resolved_org_tenant, "org-acme");

        // `official_public` passes `zk_encrypted: false` and expects `public_unencrypted`.
        let head_pub = head.clone();
        let resolved_pub_tenant = with_mock(
            move |method, path, body| {
                assert_eq!(method, "POST");
                assert_eq!(path, "/api/cloud/catalog/verify-backing");
                let b = body.unwrap();
                assert_eq!(b["scope"], "official_public");
                assert_eq!(b["zk_encrypted"], false);
                assert_eq!(b["volume_id"], "vol-official-1");
                Ok(CloudApiIoctlResp {
                    status: 200,
                    body: json!({
                        "ok": true,
                        "tenant": "org-personal-0",
                        "root_digest": head_pub,
                        "encryption_mode": "public_unencrypted",
                        "zk_encrypted": false,
                    }),
                })
            },
            || {
                verify_remote_backing_volume_exists(
                    "vol-official-1",
                    Some("org-personal-0"),
                    None,
                    &head,
                    CatalogScope::OfficialPublic,
                )
            },
        )
        .unwrap();
        assert_eq!(resolved_pub_tenant, "org-personal-0");

        // `org:` prefixed input populates `org_id` instead of `org`.
        let head_oid = head.clone();
        assert_eq!(
            with_mock(
                move |_, _, body| {
                    let b = body.unwrap();
                    assert_eq!(b["org_id"], "org:acme");
                    assert!(b.get("org").is_none());
                    Ok(CloudApiIoctlResp {
                        status: 200,
                        body: json!({
                            "ok": true,
                            "tenant": "org-acme",
                            "root_digest": head_oid,
                            "encryption_mode": "encrypted",
                            "zk_encrypted": true,
                        }),
                    })
                },
                || {
                    verify_remote_backing_volume_exists(
                        "vol-1",
                        None,
                        Some("org:acme"),
                        &head,
                        CatalogScope::Org,
                    )
                },
            )
            .unwrap(),
            "org-acme"
        );

        // Fail closed on Worker 409 codes (preserving both code & message) and malformed 200 bodies.
        for code in [
            "catalog_backing_not_materialized",
            "catalog_root_digest_mismatch",
            "catalog_backing_encryption_mismatch",
            "catalog_backing_volume_aliased",
        ] {
            let err = with_mock(
                move |_, _, _| {
                    Ok(CloudApiIoctlResp {
                        status: 409,
                        body: json!({ "error": code, "message": format!("detail for {code}") }),
                    })
                },
                || {
                    verify_remote_backing_volume_exists(
                        "vol-1",
                        Some("org-acme"),
                        Some("acme"),
                        &head,
                        CatalogScope::Org,
                    )
                },
            )
            .unwrap_err();
            assert!(err.contains(code) && err.contains("detail for"), "{err}");
        }
        let other_c = other.clone();
        assert!(
            with_mock(
                move |_, _, _| {
                    Ok(CloudApiIoctlResp {
                        status: 200,
                        body: json!({
                            "ok": true,
                            "tenant": "org-acme",
                            "root_digest": other_c,
                            "encryption_mode": "encrypted",
                            "zk_encrypted": true,
                        }),
                    })
                },
                || verify_remote_backing_volume_exists(
                    "vol-1",
                    Some("org-acme"),
                    Some("acme"),
                    &head,
                    CatalogScope::Org,
                ),
            )
            .is_err()
        );
        let head_enc = head.clone();
        assert!(
            with_mock(
                move |_, _, _| {
                    Ok(CloudApiIoctlResp {
                        status: 200,
                        body: json!({
                            "ok": true,
                            "tenant": "org-acme",
                            "root_digest": head_enc,
                            "encryption_mode": "public_unencrypted",
                            "zk_encrypted": false,
                        }),
                    })
                },
                || verify_remote_backing_volume_exists(
                    "vol-1",
                    Some("org-acme"),
                    Some("acme"),
                    &head,
                    CatalogScope::Org,
                ),
            )
            .is_err()
        );

        // 2. R4-H13: `push-snapshot` with `--oci-ref` + `--tenant` calls `verify-backing`
        //    STRICTLY BEFORE `COWFS_IOC_OCI_PUSH` (zero registry writes on preflight 409!).
        let h_fsck = head.clone();
        let preflight_called = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let preflight_called_c = preflight_called.clone();
        let push_calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let push_calls_c = push_calls.clone();
        let (oci_tenant_err, _) = with_mock_batch(
            move |call| match call {
                Call::Open { .. } => Ok(json!({ "fd": 9 })),
                Call::Ioctl { request, .. } if *request == cowfs_ioctl::COWFS_IOC_FSCK => {
                    Ok(serde_json::to_value(CowfsFsckResp {
                        ok: true,
                        volume: "vol-1".into(),
                        format_version: 2,
                        epoch: 1,
                        root: h_fsck.clone(),
                        subvols_checked: 1,
                        nodes_verified: 1,
                        extents_verified: 0,
                        packs_verified: 1,
                        orphan_inodes: 0,
                        errors: Vec::new(),
                    })
                    .unwrap())
                }
                Call::Ioctl { request, .. } if *request == cowfs_ioctl::COWFS_IOC_OCI_PUSH => {
                    push_calls_c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    panic!("COWFS_IOC_OCI_PUSH must NOT be called when verify-backing fails");
                }
                Call::Close { .. } => Ok(json!({})),
                other => Err(abi::Error::because(Errno::EINVAL, format!("{other:?}"))),
            },
            || {
                with_mock(
                    move |method, path, body| {
                        assert_eq!(method, "POST");
                        assert_eq!(path, "/api/cloud/catalog/verify-backing");
                        assert_eq!(body.unwrap()["volume_id"], "vol-1");
                        preflight_called_c.store(true, std::sync::atomic::Ordering::SeqCst);
                        Ok(CloudApiIoctlResp {
                            status: 409,
                            body: json!({
                                "error": "catalog_backing_not_materialized",
                                "message": "volume has no committed head"
                            }),
                        })
                    },
                    || {
                        run_inner(&sv(&[
                            "push-snapshot",
                            "/dev/vd1",
                            "--kind",
                            "rootfs",
                            "--scope",
                            "org",
                            "--org",
                            "acme",
                            "--slug",
                            "app",
                            "--version",
                            "1.0.0",
                            "--tenant",
                            "org-acme",
                            "--oci-ref",
                            "acme/app:1.0.0",
                            "--sign-key",
                            cat_path.to_str().unwrap(),
                        ]))
                    },
                )
            },
        )
        .unwrap_err();
        assert!(preflight_called.load(std::sync::atomic::Ordering::SeqCst));
        assert_eq!(push_calls.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert!(
            oci_tenant_err.contains("catalog_backing_not_materialized"),
            "{oci_tenant_err}"
        );

        // 3. R4-H10 / R4-H13: `stage-official-volume` subcommand emits exact `#1185` JSON schema
        //    and validates bounds/required delegation coordinates.
        let head_stage = head.clone();
        let stage_out = with_mock(
            move |method, path, body| {
                assert_eq!(method, "POST");
                assert_eq!(path, "/api/cloud/catalog/stage-official-volume");
                let b = body.unwrap();
                assert_eq!(b["volume_id"], "vol-official-fresh");
                assert_eq!(b["tenant"], "org-personal-0");
                assert_eq!(b["delegation_id"], "del-2026-01");
                assert_eq!(b["expected_root_sha384"], head_stage);
                assert_eq!(b["ttl_secs"], 600);
                Ok(CloudApiIoctlResp {
                    status: 200,
                    body: json!({
                        "ok": true,
                        "tenant": "org-personal-0",
                        "volume_id": "vol-official-fresh",
                        "delegation_id": "del-2026-01",
                        "expected_root_sha384": head_stage,
                        "expires_at_ms": 1_900_000_000_000u64,
                    }),
                })
            },
            || {
                run_inner(&sv(&[
                    "stage-official-volume",
                    "--volume-id",
                    "vol-official-fresh",
                    "--tenant",
                    "org-personal-0",
                    "--delegation-id",
                    "del-2026-01",
                    "--root-sha384",
                    &head,
                    "--ttl-secs",
                    "600",
                    "--json",
                ]))
            },
        )
        .unwrap();
        let stage_json: Value = serde_json::from_str(&stage_out).unwrap();
        assert_eq!(stage_json["ok"], true);
        assert_eq!(stage_json["volume_id"], "vol-official-fresh");
        assert!(
            stage_official_public_volume("v", None, Some("d"), None, None, None, Some(30)).is_err()
        );
        assert!(
            stage_official_public_volume("v", None, None, Some("kid"), None, None, None).is_err()
        );

        // 4. R4-H14: `official_public` OCI referrer requires distinct `--release-key` AND
        //    authorization + non-revocation in pinned `os.trust` (`release_keys` / `release_slh_keys`),
        //    plus full cryptographic `Trust::verify_dual` over exact uploaded manifest bytes BEFORE
        //    attaching the OCI referrer.
        let mut trust = Trust::default();
        trust.add_root_mldsa_key(&root_pks.ml_dsa_87_pk).unwrap();
        trust.add_root_slh_key(&root_pks.slh_dsa_sha2_256s_pk).unwrap();
        trust.add_release_key(&rel_pks.ml_dsa_87_pk).unwrap();
        trust.add_release_slh_key(&rel_pks.slh_dsa_sha2_256s_pk).unwrap();
        // Embed a distinct catalog-only ColdRootDelegationV4 (`del2_bundle`) in `trust.delegations`.
        let del_payload = cowfs::oci_client::ColdRootDelegationV4 {
            version: 4,
            delegation_id: "del-cat-only".into(),
            scope: CatalogScope::OfficialPublic.as_str().into(),
            publisher: "root".into(),
            publisher_key_id: "cat-only-2".into(),
            key_epoch: 1,
            ml_dsa_87_pk_b64: URL_SAFE_NO_PAD.encode(&del2_pks.ml_dsa_87_pk),
            dsa_kid_hex: del2_pks.dsa_kid_hex.clone(),
            slh_dsa_sha2_256s_pk_b64: URL_SAFE_NO_PAD.encode(&del2_pks.slh_dsa_sha2_256s_pk),
            slh_kid_hex: del2_pks.slh_kid_hex.clone(),
            not_before: 1_700_000_000,
            expires_at: 1_900_000_000,
            revocation_seq: 1,
        };
        let del_transcript = del_payload.transcript().unwrap();
        let (del_dsa_sig, del_slh_sig) = sign_dual_with_publisher_bundle_ctx(
            &root_bundle,
            &del_transcript,
            cowfs::oci_client::SIGNING_DOMAIN_DELEGATION_V4.as_bytes(),
        )
        .unwrap();
        let signed_del = SignedColdRootDelegationV4 {
            delegation: del_payload,
            signature: DualSignatureV4 {
                version: SIGNATURE_VERSION,
                domain: cowfs::oci_client::SIGNING_DOMAIN_DELEGATION_V4.to_owned(),
                mldsa: Detached {
                    format: "os.signature".into(),
                    version: SIGNATURE_VERSION,
                    alg: ALG_ML_DSA_87.to_owned(),
                    key: root_pks.dsa_kid_hex.clone(),
                    signature: URL_SAFE_NO_PAD.encode(&del_dsa_sig),
                },
                slh: Detached {
                    format: "os.signature".into(),
                    version: SIGNATURE_VERSION,
                    alg: ALG_SLH_DSA_SHA2_256S.to_owned(),
                    key: root_pks.slh_kid_hex.clone(),
                    signature: URL_SAFE_NO_PAD.encode(&del_slh_sig),
                },
            },
        };
        trust.delegations.push(signed_del);
        let trust_bytes = serde_json::to_vec(&trust).unwrap();
        let trust_sha = sha384_hex_local(&trust_bytes);
        let trust_path = base.join("os.trust.json");
        fs::write(&trust_path, &trust_bytes).unwrap();

        let mut revoked_trust = trust.clone();
        revoked_trust.revoked.insert(rel_pks.slh_kid_hex.clone());
        let revoked_trust_path = base.join("os.trust.revoked.json");
        fs::write(
            &revoked_trust_path,
            serde_json::to_vec(&revoked_trust).unwrap(),
        )
        .unwrap();

        let loaded_cat = load_sign_bundle(cat_path.to_str().unwrap()).unwrap();
        let meta_no_rel = PublishMetaArgs {
            scope: Some(CatalogScope::OfficialPublic),
            sign_key: Some(cat_path.to_str().unwrap().into()),
            ..Default::default()
        };
        assert!(
            load_oci_referrer_sign_bundle(&meta_no_rel, CatalogScope::OfficialPublic, &loaded_cat)
                .err()
                .expect("must reject missing --release-key")
                .contains("--release-key")
        );
        // Missing --trust fails closed.
        let meta_no_trust = PublishMetaArgs {
            release_key: Some(rel_path.to_str().unwrap().into()),
            ..meta_no_rel
        };
        assert!(
            load_oci_referrer_sign_bundle(&meta_no_trust, CatalogScope::OfficialPublic, &loaded_cat)
                .err()
                .expect("must reject missing --trust")
                .contains("--trust")
        );
        // Reusing catalog --sign-key fails closed.
        let meta_same_rel = PublishMetaArgs {
            release_key: Some(cat_path.to_str().unwrap().into()),
            trust: Some(trust_path.to_str().unwrap().into()),
            trust_sha384: Some(trust_sha.clone()),
            ..meta_no_trust
        };
        assert!(
            load_oci_referrer_sign_bundle(&meta_same_rel, CatalogScope::OfficialPublic, &loaded_cat)
                .err()
                .expect("must reject reusing catalog --sign-key as --release-key")
                .contains("distinct")
        );
        // Distinct unrelated key pair fails closed.
        let meta_unrelated = PublishMetaArgs {
            release_key: Some(other_path.to_str().unwrap().into()),
            ..meta_same_rel
        };
        assert!(
            load_oci_referrer_sign_bundle(&meta_unrelated, CatalogScope::OfficialPublic, &loaded_cat)
                .err()
                .expect("must reject unrelated release key")
                .contains("not authorized")
        );
        // Distinct second catalog-only ColdRootDelegationV4 key pair fails closed.
        let meta_del2 = PublishMetaArgs {
            release_key: Some(del2_path.to_str().unwrap().into()),
            ..meta_unrelated
        };
        assert!(
            load_oci_referrer_sign_bundle(&meta_del2, CatalogScope::OfficialPublic, &loaded_cat)
                .err()
                .expect("must reject catalog-only delegation key as release key")
                .contains("ColdRootDelegationV4")
        );
        // Revoked release key fails closed.
        let meta_revoked = PublishMetaArgs {
            release_key: Some(rel_path.to_str().unwrap().into()),
            trust: Some(revoked_trust_path.to_str().unwrap().into()),
            trust_sha384: None,
            ..meta_del2
        };
        assert!(
            load_oci_referrer_sign_bundle(&meta_revoked, CatalogScope::OfficialPublic, &loaded_cat)
                .err()
                .expect("must reject revoked release key")
                .contains("revoked")
        );
        // Wrong --trust-sha384 fails closed.
        let meta_bad_pin = PublishMetaArgs {
            trust: Some(trust_path.to_str().unwrap().into()),
            trust_sha384: Some("00".repeat(48)),
            ..meta_revoked
        };
        assert!(
            load_oci_referrer_sign_bundle(&meta_bad_pin, CatalogScope::OfficialPublic, &loaded_cat)
                .err()
                .expect("must reject bad --trust-sha384")
                .contains("SHA-384 mismatch")
        );
        // Valid authorized non-revoked release key passes with pinned trust!
        let meta_valid = PublishMetaArgs {
            trust_sha384: Some(trust_sha),
            ..meta_bad_pin
        };
        let (picked, pinned_trust) = load_oci_referrer_sign_bundle(
            &meta_valid,
            CatalogScope::OfficialPublic,
            &loaded_cat,
        )
        .unwrap();
        let pinned_trust = pinned_trust.expect("official_public must return pinned Trust");
        assert_eq!(picked.bundle.public_keys().dsa_kid_hex, rel_pks.dsa_kid_hex);
        assert_eq!(picked.bundle.public_keys().slh_kid_hex, rel_pks.slh_kid_hex);

        // `sign_and_attach_oci_signature_referrer` verifies the generated dual signature over the
        // exact manifest bytes BEFORE opening the device / attaching: revoked trust blocks attach.
        let fake_manifest =
            br#"{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json"}"#;
        let pushed_receipt = CowfsOciPushResp {
            repo: "official/root".into(),
            reference: "1.0.0".into(),
            manifest_digest: cowfs::oci_sha256(fake_manifest).to_prefixed(),
            media_type: "application/vnd.oci.image.manifest.v1+json".into(),
            shards: 1,
            packs_pushed: 1,
            bytes_pushed: 128,
            volume: Some("vol-official-1".into()),
            root_sha384: Some(head.clone()),
            manifest_size: Some(fake_manifest.len() as u64),
            manifest_bytes_b64: Some(BASE64_STD.encode(fake_manifest)),
        };
        let attach_err = with_mock_batch(
            |call| panic!("must not touch device when trust verification fails: {call:?}"),
            || {
                sign_and_attach_oci_signature_referrer(
                    "/dev/vd1",
                    &pushed_receipt,
                    Some("vol-official-1".into()),
                    &picked.bundle,
                    Some(&revoked_trust),
                )
            },
        )
        .unwrap_err();
        assert!(attach_err.contains("revoked"), "{attach_err}");

        // With active pinned trust, `sign_and_attach_oci_signature_referrer` attaches a valid
        // dual-signed v4 referrer that verifies cleanly under `Trust::verify_dual`.
        let ref_sig_dig = format!("sha256:{}", "ef".repeat(32));
        let ref_sig_dig_c = ref_sig_dig.clone();
        let captured_sig = std::sync::Arc::new(std::sync::Mutex::new(None::<String>));
        let captured_sig_c = captured_sig.clone();
        let attached_dig = with_mock_batch(
            move |call| match call {
                Call::Open { .. } => Ok(json!({ "fd": 11 })),
                Call::Ioctl { request, arg, .. } if *request == cowfs_ioctl::COWFS_IOC_OCI_PUSH => {
                    let req: CowfsOciPushReq = serde_json::from_value(arg.clone()).unwrap();
                    let attach = req.attach_signature.expect("attach_signature");
                    *captured_sig_c.lock().unwrap() = Some(attach.signature_json);
                    Ok(serde_json::to_value(CowfsOciPushResp {
                        repo: "official/root".into(),
                        reference: attach.subject_digest,
                        manifest_digest: ref_sig_dig_c.clone(),
                        media_type: "application/vnd.os.signature.v4+json".into(),
                        shards: 0,
                        packs_pushed: 0,
                        bytes_pushed: 64,
                        volume: Some("vol-official-1".into()),
                        root_sha384: None,
                        manifest_size: None,
                        manifest_bytes_b64: None,
                    })
                    .unwrap())
                }
                Call::Close { .. } => Ok(json!({})),
                other => Err(abi::Error::because(Errno::EINVAL, format!("{other:?}"))),
            },
            || {
                sign_and_attach_oci_signature_referrer(
                    "/dev/vd1",
                    &pushed_receipt,
                    Some("vol-official-1".into()),
                    &picked.bundle,
                    Some(&pinned_trust),
                )
            },
        )
        .unwrap();
        assert_eq!(attached_dig, ref_sig_dig);
        let sig_json = captured_sig.lock().unwrap().clone().unwrap();
        pinned_trust
            .verify_dual(
                SIGNING_DOMAIN_OCI_ARTIFACT_V4,
                fake_manifest,
                sig_json.as_bytes(),
            )
            .unwrap();

        let _ = fs::remove_dir_all(&base);
    }
}
