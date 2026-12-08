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
use abi::registry::{CowfsOciImportReq, CowfsOciImportResp};
use abi::sysroot::{CLOUD_CTL_DEVICE, CLOUD_CTL_IOCTL, CloudApiIoctlReq, CloudApiIoctlResp};
use abi::{Call, Errno};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use cowfs::oci_client::{
    ALG_ML_DSA_87, ALG_SLH_DSA_SHA2_256S, CATALOG_DDI_VERSION, CatalogDdiManifestV4, CatalogScope,
    DdiKind, Detached, DualSignatureV4, ENCRYPTION_MODE_ENCRYPTED,
    ENCRYPTION_MODE_PUBLIC_UNENCRYPTED, OFFICIAL_PUBLISHER, SIGNING_DOMAIN_CATALOG_DDI_V4,
    SIGNATURE_VERSION, SignedColdRootDelegationV4, Trust, catalog_ddi_v4_transcript,
    verify_catalog_ddi_v4, verify_official_catalog_ddi_v4,
};
use cowfs::oci_tar::{
    OciTarImportOptions, SetuidPolicy, SymlinkPolicy, compute_directory_tree_sha384,
    import_tar_to_directory_with_symlink,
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
      [--sign-key <BUNDLE_FILE>] [--manifest-out <PATH>] [--sig-out <PATH>]
      [--register] [--json]
  importctl pull-oci <CATALOG_ID_OR_REF>
      [--verify-pins] [--pin <PINS_OR_TRUST_JSON>] [--trust <TRUST_JSON>]
      [--trust-sha384 <96_HEX>] [--delegation <DELEGATION_JSON>]
      [--scope-org <ORG>] [--now <UNIX_SECS>]
      [--claim-org <ORG> --claim-ns <NS> --claim-slug <SLUG>] [--json]
  importctl push-snapshot <SNAPSHOT_OR_DIR>
      --kind rootfs|boot|sysext|confext|home
      --scope official_public|private|org
      --slug <SLUG> --version <VER> [--root-sha384 <96_HEX>]
      [--publisher <PUB>] [--org <ORG>]
      [--publisher-key-id <ID>] [--key-epoch <N>]
      [--volume-id <VOL>] [--tenant <TENANT>] [--oci-ref <REF>]
      [--delegation-id <ID>] [--description <TEXT>] [--arch <ARCH>]
      [--sign-key <BUNDLE_FILE>] [--manifest-out <PATH>] [--sig-out <PATH>]
      [--register] [--json]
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

#[derive(Clone, Debug, Deserialize)]
struct PublisherPinEntry {
    publisher_key_id: String,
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
) -> Result<(CatalogDdiManifestV4, String, String), String> {
    let manifest = CatalogDdiManifestV4::parse(manifest_bytes)
        .map_err(|e| format!("invalid CatalogDdiManifestV4: {e}"))?;
    if manifest.scope == CatalogScope::OfficialPublic {
        return Err(
            "official_public manifests MUST be verified against a pinned os.trust v4 anchor and cold-root delegation, not org publisher pins"
                .into(),
        );
    }
    let mut last_err: Option<String> = None;
    for pin in pins {
        if pin.publisher_key_id != manifest.publisher_key_id {
            continue;
        }
        if let (Some(exp_org), Some(pin_org)) = (expected_subject_org_id, pin.subject_org_id.as_deref())
            && pin_org != exp_org
        {
            continue;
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
            "no active independent publisher pin found for publisher_key_id '{}' (never trusting unpinned catalog metadata)",
            manifest.publisher_key_id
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
    let reply = os_posix::batch(&[call])
        .map_err(|e| abi::Error::because(Errno::EIO, e.to_string()))?;
    reply
        .results
        .into_iter()
        .next()
        .ok_or_else(|| abi::Error::from(Errno::EIO))?
        .into_result()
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
    let msg = resp
        .body
        .get("error")
        .and_then(Value::as_str)
        .unwrap_or("cloud request failed");
    Err(format!("HTTP {}: {msg}", resp.status))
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
    let publisher = match (scope, meta.publisher.as_deref(), meta.org.as_deref()) {
        (CatalogScope::OfficialPublic, Some(p), _) if p != OFFICIAL_PUBLISHER => {
            return Err("official_public scope strictly requires --publisher root".into());
        }
        (CatalogScope::OfficialPublic, _, _) => OFFICIAL_PUBLISHER.to_owned(),
        (CatalogScope::Org, Some(p), _) => p.to_owned(),
        (CatalogScope::Org, None, Some(o)) => o.to_owned(),
        (CatalogScope::Org, None, None) => {
            return Err("org scope requires --org <ORG> or --publisher <PUB>".into());
        }
        (CatalogScope::Private, Some(p), _) => p.to_owned(),
        (CatalogScope::Private, None, Some(o)) => o.to_owned(),
        (CatalogScope::Private, None, None) => "personal".to_owned(),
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

    let (entries_imported, uncompressed_bytes, diff_id, root_sha384, inodes_created, volume_out) =
        if target.starts_with("/dev/") {
            let resp = import_tar_into_cowfs_device(
                tar_path,
                &target,
                snapshot,
                meta.volume_id.clone(),
                strip_setuid,
            )?;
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
            let rep = import_tar_to_directory_with_symlink(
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
            "entries_imported": entries_imported,
            "inodes_created": inodes_created,
            "uncompressed_bytes": uncompressed_bytes,
            "diff_id": diff_id,
            "root_digest_sha384": root_sha384,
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

fn cmd_push_snapshot(args: &[String], as_json: bool) -> Result<String, String> {
    let Some(source) = args.first() else {
        return Err("usage: importctl push-snapshot <SNAPSHOT_OR_DIR> --kind <K> --scope <S> --slug <SLUG> --version <VER> [OPTIONS]".into());
    };
    if source.starts_with('-') {
        return Err(format!("expected snapshot or directory before flag '{source}'"));
    }
    let mut root_sha384: Option<String> = None;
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
            other => return Err(format!("unknown option '{other}'")),
        }
        i += 1;
    }

    let mut size_bytes: Option<u64> = None;
    let resolved_root = match root_sha384 {
        Some(r) => r,
        None => {
            let p = Path::new(source);
            if p.is_dir() {
                let (digest, _entries, bytes) = compute_directory_tree_sha384(p)
                    .map_err(|e| format!("cannot hash directory '{source}': {e:?}"))?;
                size_bytes = Some(bytes);
                digest
            } else {
                return Err(
                    "missing required --root-sha384 <96-hex> (or pass an existing directory path)"
                        .into(),
                );
            }
        }
    };
    if meta.volume_id.is_none() && !Path::new(source).is_dir() {
        let vol = source.split('@').next().unwrap_or(source);
        if !vol.is_empty() && !vol.contains('/') {
            meta.volume_id = Some(vol.to_owned());
        }
    }

    let (manifest_json, dual_sig, registered) =
        build_sign_and_maybe_register(&meta, &resolved_root, size_bytes)?;

    if as_json {
        let out = json!({
            "source": source,
            "root_digest_sha384": resolved_root,
            "manifest_json": manifest_json,
            "dual_signature": dual_sig,
            "registered": registered,
        });
        Ok(format!(
            "{}\n",
            serde_json::to_string_pretty(&out).unwrap_or_else(|_| "{}".into())
        ))
    } else {
        let mut msg = format!("prepared snapshot manifest for {source} (root={resolved_root})\n");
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
        verify_manifest_against_pins(&manifest_bytes, &dual_sig, &pins, None)?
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
) -> Result<(), String> {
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
    if let Some(enc) = item.get("encryption_mode").and_then(Value::as_str)
        && enc != expected_enc
    {
        return Err(format!(
            "catalog item encryption_mode '{enc}' violates scope policy (expected '{expected_enc}')"
        ));
    }
    Ok(())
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
    check_catalog_item_matches_manifest(&item, &manifest)?;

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
        let subject_org_id = item["publisher_org_id"].as_str();
        let mut last_err: Option<String> = None;
        let mut verified_pair: Option<(String, String)> = None;
        for pin in &pins {
            if pin.publisher_key_id != manifest.publisher_key_id {
                continue;
            }
            if let (Some(exp_org), Some(pin_org)) = (subject_org_id, pin.subject_org_id.as_deref())
                && pin_org != exp_org
            {
                continue;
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
                    "no active independent publisher pin matched publisher_key_id '{}' (refusing to trust catalog metadata)",
                    manifest.publisher_key_id
                )
            })
        })?
    };

    let catalog_id = item["id"].as_str().unwrap_or(id_or_ref);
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
            "scope": manifest.scope.as_str(),
            "kind": manifest.kind.as_str(),
            "slug": manifest.slug,
            "version": manifest.version,
            "root_digest_sha384": manifest.root_digest_sha384,
            "mldsa_kid_hex": dsa_kid,
            "slh_kid_hex": slh_kid,
            "item": item,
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

    thread_local! {
        static MOCK: RefCell<Option<MockFn>> = RefCell::new(None);
    }

    pub(super) fn mock_cloud_api(
        method: &str,
        path: &str,
        body: Option<Value>,
    ) -> Option<Result<CloudApiIoctlResp, String>> {
        MOCK.with(|cell| cell.borrow_mut().as_mut().map(|f| f(method, path, body)))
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
                            "scope": "org",
                            "kind": "rootfs",
                            "slug": "my-rootfs",
                            "version": "1.0.0",
                            "publisher_org_id": "org:acme",
                            "publisher_key_id": "pk-acme-1",
                            "key_epoch": 2,
                            "root_digest_sha384": root_hex,
                            "encryption_mode": "encrypted",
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
}
