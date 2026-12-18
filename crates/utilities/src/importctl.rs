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

#[path = "importctl_tar.rs"]
mod tar_ext;

use crate::sysrootctl::{format_cloud_ctl_open_error, url_encode_param, validate_segment};
use abi::boot::{compare_vpick_version, valid_ext_selector_slug, valid_vpick_version};
use abi::contract::cowfs_ioctl;
use abi::ext_ctl::{
    CONFEXT_SEARCH_DIRS, EXPECTED_EXTENSION_ARCH, ExtStatusResp, ExtensionClass, ExtensionRelease,
    ExtensionScope, SYSEXT_SEARCH_DIRS, parse_vpick_filename,
};
use abi::fs::{FileType as AbiFileType, OpenOptions as VfsOpenOptions, Timespec};
use abi::homed::{
    HomedListReq, HomedListResp, HomedRemoveReq, HomedRemoveResp, HomedUserState,
    valid_homed_username,
};
use os_utilities::homectl::{HomedBackend as _, OsHomedBackend};
use abi::registry::{
    CowfsOciAttachSig, CowfsOciImportReq, CowfsOciImportResp, CowfsOciPushReq, CowfsOciPushResp,
};
use abi::sysroot::{CLOUD_CTL_DEVICE, CLOUD_CTL_IOCTL, CloudApiIoctlReq, CloudApiIoctlResp};
use abi::volume::{CowfsFsckReq, CowfsFsckResp, CowfsInfoResp};
use abi::{Call, Errno};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as BASE64_STD, URL_SAFE_NO_PAD};
use cowfs::archive_pack::{
    CowPackEntry, CowPackEntryKind, CowPackLimits, CowPackOptions, SliceArchiveReader,
    open_archive_cowfs, pack_entries_to_cowpack_vec,
};
use cowfs::fs::CowFsConfig;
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
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Read as _};
#[cfg(not(target_os = "wasi"))]
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::{SystemTime, UNIX_EPOCH};
use vfs::{Cred, Filesystem as _};
use zeroize::Zeroizing;

/// Upper bound on raw archive bytes buffered into memory for directory extraction (`512 MiB`).
const MAX_RAW_ARCHIVE_READ_BYTES: u64 = 512 * 1024 * 1024;
/// Upper bound on offline signing bundle / pin / trust / manifest JSON files (`4 MiB`).
const MAX_META_FILE_BYTES: u64 = 4 * 1024 * 1024;
/// FIPS 204 ML-DSA-87 encoded public key length in bytes.
const ML_DSA_87_PUBLIC_KEY_LEN: usize = 2592;
/// FIPS 204 ML-DSA-87 encoded signature length in bytes (`#134` R5-H8).
const ML_DSA_87_SIG_LEN: usize = 4627;
/// FIPS 205 SLH-DSA-SHA2-256s encoded signature length in bytes (`#134` R5-H8).
const SLH_DSA_SHA2_256S_SIG_LEN: usize = 29_792;
/// Canonical signing domain / FIPS 204+205 context for `POST /api/cloud/catalog/stage-official-volume`.
const SIGNING_DOMAIN_OFFICIAL_STAGE_V4: &str = "os.catalog.official.stage.v4";
/// Canonical workspace tenant for `official_public` staging and registry pushes.
const OFFICIAL_STAGING_TENANT: &str = "org-personal-0";
const OFFICIAL_STAGING_MIN_TTL_SECS: u64 = 60;
const OFFICIAL_STAGING_MAX_TTL_SECS: u64 = 3600;
const OFFICIAL_STAGING_DEFAULT_TTL_SECS: u64 = 900;
/// Maximum catalog `volume_id` length (`crates/worker/src/catalog.rs:72`, `#1214`).
const MAX_CATALOG_VOLUME_ID_LEN: usize = 128;

const USAGE: &str = "\
Usage:
  importctl import-tar <TAR_OR_TGZ> [--target <DIR_OR_COWFS_DEV> | --class <CLASS> [--out <DIR>]]
      [--max-bytes N] [--max-inodes N] [--max-entries N]
      [--strip-setuid] [--rooted-symlinks] [--snapshot <SNAP>]
      [--class|--kind rootfs|boot|sysext|confext|home]
      [--scope official_public|private|org]
      [--slug|--name <SLUG>] [--version <VER>]
      [--publisher <PUB>] [--org <ORG>]
      [--publisher-key-id <ID>] [--key-epoch <N>]
      [--volume-id <VOL>] [--tenant <TENANT>] [--oci-ref <REF>]
      [--delegation-id <ID>] [--delegation <FILE>] [--description <TEXT>] [--arch <ARCH>]
      [--id <ID>] [--version-id <VER>] [--confext-level <LVL>] [--sysext-level <LVL>]
      [--scope-opt initrd|system|portable] [--reload-manager]
      [--sign-key <BUNDLE_FILE>] [--release-key <BUNDLE_FILE>]
      [--trust <TRUST_JSON>] [--trust-sha384 <96_HEX>]
      [--stage-official-volume] [--stage-revision <N>]
      [--stage-ttl-secs <60..=3600> | --stage-expires-at-ms <EPOCH_MS>]
      [--root-sha384 <96_HEX>] [--stage-timestamp-secs <EPOCH_SECS>] [--dry-run]
      [--manifest-out <PATH>] [--sig-out <PATH>]
      [--register] [--json]
  importctl build-confext <SRC_DIR> --name <NAME> --version <VER> --sign-key <BUNDLE>
      [--class confext|sysext] [--out <DIR>]
      [--id <ID>] [--version-id <VER>] [--confext-level <LVL>] [--sysext-level <LVL>]
      [--scope-opt initrd|system|portable]... [--reload-manager]
      [--scope private|org|official_public] [--org <ORG>] [--publisher <PUB>]
      [--publisher-key-id <ID>] [--key-epoch <N>] [--delegation <FILE>]
      [--description <TEXT>] [--json]
  importctl build-sysext <SRC_DIR> --name <NAME> --version <VER> --sign-key <BUNDLE> [OPTIONS]
  importctl list-images [--class=rootfs|boot|sysext|confext|home] [--json]
  importctl remove <NAME> --class=rootfs|boot|sysext|confext|home
      [--version <VER> | --all] [--dir <DIR>] [--json]
  importctl pull-oci <CATALOG_ID_OR_REF>
      [--class|--kind rootfs|boot|sysext|confext|home]
      [--raw-file <COWPACK>] [--out|--target <DIR>]
      [--verify-pins] [--pin <PINS_OR_TRUST_JSON>] [--trust <TRUST_JSON>]
      [--trust-sha384 <96_HEX>] [--delegation <DELEGATION_JSON>]
      [--scope-org <ORG>] [--now <UNIX_SECS>]
      [--claim-org <ORG> --claim-ns <NS> --claim-slug <SLUG>] [--json]
  importctl push-snapshot <COWFS_DEV[@SNAP]|COWPACK_FILE>
      --class|--kind rootfs|boot|sysext|confext|home
      --scope official_public|private|org
      --slug <SLUG> --version <VER> [--device <COWFS_DEV>] [--snapshot <SNAP>]
      [--archive] [--root-sha384 <96_HEX>]
      [--publisher <PUB>] [--org <ORG>]
      [--publisher-key-id <ID>] [--key-epoch <N>]
      [--volume-id <VOL>] [--tenant <TENANT>] [--oci-ref <REF>]
      [--delegation-id <ID>] [--description <TEXT>] [--arch <ARCH>]
      [--sign-key <BUNDLE_FILE>] [--release-key <BUNDLE_FILE>]
      [--trust <TRUST_JSON>] [--trust-sha384 <96_HEX>]
      [--stage-official-volume] [--stage-revision <N>]
      [--stage-ttl-secs <60..=3600> | --stage-expires-at-ms <EPOCH_MS>]
      [--manifest-out <PATH>] [--sig-out <PATH>]
      [--register] [--json]
  importctl stage-official-volume --volume-id <VOL> [--tenant org-personal-0]
      --delegation-id <ID> [--publisher-key-id <ID>] [--key-epoch <N>]
      --root-sha384 <96_HEX> --revision <N> --sign-key <BUNDLE_FILE>
      [--ttl-secs <60..=3600> | --expires-at-ms <EPOCH_MS>] [--json]
  importctl verify-manifest <MANIFEST_JSON> --sig <SIG_JSON> --pin <PINS_OR_TRUST_JSON>
      [--delegation <DELEGATION_JSON>] [--trust-sha384 <96_HEX>] [--now <UNIX_SECS>] [--json]
  importctl list [--scope official_public|private|org]
      [--class|--kind rootfs|boot|sysext|confext|home] [--org <ORG>] [--include-revoked] [--json]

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

/// Strip an optional `org:` prefix and validate a canonical organization/workspace slug matching
/// kernel `oci_bridge::validate_oci_ioctl_tenant` (`R5-M16`, `R6-M22`): lowercase `[a-z0-9-]` slug
/// (`abi::sysroot::valid_slug`) or canonical `personal-<u32>` without zero-padding.
fn canonical_org_slug(raw: &str, label: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    let slug = trimmed.strip_prefix("org:").unwrap_or(trimmed);
    let tenant = format!("org-{slug}");
    let valid = if slug.starts_with("personal-") {
        is_personal_workspace_slug(slug)
    } else {
        abi::sysroot::valid_slug(slug)
    };
    if !valid || !abi::boot::valid_bls_source_segment(&tenant) {
        return Err(format!("invalid organization slug '{raw}' for {label}"));
    }
    Ok(slug.to_owned())
}

fn is_personal_workspace_slug(slug: &str) -> bool {
    slug.strip_prefix("personal-")
        .is_some_and(|rest| rest.parse::<u32>().is_ok_and(|uid| uid.to_string() == rest))
}

fn valid_catalog_volume_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_CATALOG_VOLUME_ID_LEN
        && s != "."
        && s != ".."
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Canonical `pqc_common::encode_fields` framing: `u32_be(fields.len()) || (u32_be(f.len()) || f)*`.
fn encode_transcript_fields(fields: &[&[u8]]) -> Result<Vec<u8>, String> {
    let count = u32::try_from(fields.len()).map_err(|_| "transcript field count overflow".to_owned())?;
    let mut total = 4usize;
    for field in fields {
        let _ = u32::try_from(field.len()).map_err(|_| "transcript field length overflow".to_owned())?;
        total = total
            .checked_add(4)
            .and_then(|n| n.checked_add(field.len()))
            .ok_or_else(|| "transcript total length overflow".to_owned())?;
    }
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&count.to_be_bytes());
    for field in fields {
        out.extend_from_slice(&(field.len() as u32).to_be_bytes());
        out.extend_from_slice(field);
    }
    Ok(out)
}

/// Canonical `os.catalog.official.stage.v4` signing transcript (`#134` R5-H8 / `#1213`).
fn official_stage_v4_transcript(
    tenant: &str,
    volume_id: &str,
    expected_root_sha384: &str,
    delegation_id: &str,
    revision: u64,
    expires_at_ms: u64,
) -> Result<Vec<u8>, String> {
    let rev_be = revision.to_be_bytes();
    let exp_be = expires_at_ms.to_be_bytes();
    encode_transcript_fields(&[
        SIGNING_DOMAIN_OFFICIAL_STAGE_V4.as_bytes(),
        b"4",
        tenant.as_bytes(),
        volume_id.as_bytes(),
        expected_root_sha384.as_bytes(),
        delegation_id.as_bytes(),
        &rev_be,
        &exp_be,
    ])
}

struct ResolvedPublishIdentity {
    publisher: String,
    org_slug: Option<String>,
    workspace_tenant: String,
}

fn fetch_caller_personal_slug() -> Result<String, String> {
    let body = check_status(cloud_api("GET", "/api/cloud/context", None)?)
        .map_err(|e| format!("failed to resolve caller personal workspace via /api/cloud/context: {e}"))?;
    if body["signed_in"].as_bool() != Some(true) {
        return Err(
            "private scope requires an authenticated cloud session or explicit --org personal-<uid> / --publisher org:personal-<uid>"
                .into(),
        );
    }
    let uid = body["uid"]
        .as_u64()
        .and_then(|u| u32::try_from(u).ok())
        .ok_or_else(|| {
            "cloud context response missing valid numeric uid for private workspace".to_owned()
        })?;
    Ok(format!("personal-{uid}"))
}

/// Resolve canonical publisher ID, optional org slug, and registry workspace tenant ONCE across
/// preflight, OCI push, signature attachment, and catalog registration (`R5-H19`, `R5-M16`).
fn resolve_publish_identity(
    meta: &PublishMetaArgs,
    scope: CatalogScope,
    allow_cloud_lookup: bool,
) -> Result<ResolvedPublishIdentity, String> {
    match scope {
        CatalogScope::OfficialPublic => {
            if let Some(p) = meta.publisher.as_deref().map(str::trim).filter(|s| !s.is_empty())
                && p != OFFICIAL_PUBLISHER
            {
                return Err("official_public scope strictly requires --publisher root".into());
            }
            let official_org = OFFICIAL_STAGING_TENANT
                .strip_prefix("org-")
                .unwrap_or("personal-0");
            if let Some(raw_org) = meta.org.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                let slug = canonical_org_slug(raw_org, "--org")?;
                if slug != official_org {
                    return Err(format!(
                        "official_public scope rejects conflicting --org '{raw_org}' (only '{official_org}' or omitted is allowed)"
                    ));
                }
            }
            if let Some(t) = meta.tenant.as_deref().map(str::trim).filter(|s| !s.is_empty())
                && t != OFFICIAL_STAGING_TENANT
            {
                return Err(format!(
                    "official_public scope requires tenant '{OFFICIAL_STAGING_TENANT}', got '{t}'"
                ));
            }
            Ok(ResolvedPublishIdentity {
                publisher: OFFICIAL_PUBLISHER.to_owned(),
                org_slug: None,
                workspace_tenant: OFFICIAL_STAGING_TENANT.to_owned(),
            })
        }
        CatalogScope::Org => {
            let from_org = meta
                .org
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|raw| canonical_org_slug(raw, "--org"))
                .transpose()?;
            let from_pub = match meta.publisher.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                Some(p) => {
                    let rest = p.strip_prefix("org:").ok_or_else(|| {
                        format!("org scope --publisher '{p}' must use canonical 'org:<slug>' format")
                    })?;
                    Some(canonical_org_slug(rest, "--publisher")?)
                }
                None => None,
            };
            if let (Some(o), Some(p)) = (from_org.as_deref(), from_pub.as_deref())
                && o != p
            {
                return Err(format!(
                    "--org ('{o}') and --publisher ('org:{p}') disagree on organization slug"
                ));
            }
            let slug = from_org
                .or(from_pub)
                .ok_or_else(|| "org scope requires --org <ORG> or --publisher <PUB>".to_owned())?;
            let workspace_tenant = format!("org-{slug}");
            if let Some(t) = meta.tenant.as_deref().map(str::trim).filter(|s| !s.is_empty())
                && t != workspace_tenant
            {
                return Err(format!(
                    "--tenant '{t}' disagrees with organization slug '{slug}' (expected '{workspace_tenant}')"
                ));
            }
            Ok(ResolvedPublishIdentity {
                publisher: format!("org:{slug}"),
                org_slug: Some(slug),
                workspace_tenant,
            })
        }
        CatalogScope::Private => {
            let from_org = meta
                .org
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|raw| canonical_org_slug(raw, "--org"))
                .transpose()?;
            let from_pub = match meta.publisher.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                Some(p) => {
                    let rest = p.strip_prefix("org:").ok_or_else(|| {
                        format!(
                            "private scope --publisher '{p}' must use canonical 'org:personal-<uid>' format"
                        )
                    })?;
                    Some(canonical_org_slug(rest, "--publisher")?)
                }
                None => None,
            };
            let from_tenant = match meta.tenant.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                Some(t) => {
                    let rest = t.strip_prefix("org-").ok_or_else(|| {
                        format!(
                            "private scope --tenant '{t}' must use canonical 'org-personal-<uid>' format"
                        )
                    })?;
                    Some(canonical_org_slug(rest, "--tenant")?)
                }
                None => None,
            };
            let mut resolved: Option<String> = None;
            for cand in [from_org, from_pub, from_tenant].into_iter().flatten() {
                if let Some(prev) = resolved.as_deref()
                    && prev != cand
                {
                    return Err(format!(
                        "--org, --publisher, and --tenant disagree on private workspace ('{prev}' vs '{cand}')"
                    ));
                }
                resolved = Some(cand);
            }
            let slug = match resolved {
                Some(s) => s,
                None if allow_cloud_lookup => fetch_caller_personal_slug()?,
                None => {
                    return Err(
                        "private scope requires --org personal-<uid> or --publisher org:personal-<uid> (bare 'org:personal' is rejected by Worker)"
                            .into(),
                    );
                }
            };
            if !is_personal_workspace_slug(&slug) {
                return Err(format!(
                    "private scope workspace '{slug}' must use canonical 'personal-<uid>' format"
                ));
            }
            Ok(ResolvedPublishIdentity {
                publisher: format!("org:{slug}"),
                org_slug: Some(slug.clone()),
                workspace_tenant: format!("org-{slug}"),
            })
        }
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

fn parse_kind_strict_for(flag: &str, raw: &str) -> Result<DdiKind, String> {
    DdiKind::parse(raw).map_err(|_| {
        format!("unsupported {flag} '{raw}' (expected rootfs|boot|sysext|confext|home)")
    })
}

fn set_kind_or_class(slot: &mut Option<DdiKind>, flag: &str, raw: &str) -> Result<(), String> {
    let parsed = parse_kind_strict_for(flag, raw)?;
    if let Some(prev) = *slot
        && prev != parsed
    {
        return Err(format!(
            "conflicting --class/--kind values: '{}' vs '{}' ({flag})",
            prev.as_str(),
            parsed.as_str()
        ));
    }
    *slot = Some(parsed);
    Ok(())
}

fn split_eq_flag<'a>(
    args: &'a [String],
    idx: &mut usize,
    flag: &str,
) -> Result<Option<&'a str>, String> {
    let cur = args[*idx].as_str();
    if cur == flag {
        *idx += 1;
        let val = args
            .get(*idx)
            .map(String::as_str)
            .ok_or_else(|| format!("missing value for {flag}"))?;
        return Ok(Some(val));
    }
    if let Some(rest) = cur.strip_prefix(flag).and_then(|s| s.strip_prefix('=')) {
        return Ok(Some(rest));
    }
    Ok(None)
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

/// Parse an official-staging replay-fence revision within the exact SQLite signed-integer range
/// `1..=i64::MAX as u64` (`#134` R6-M9, matching Worker `catalog.rs`).
fn parse_stage_revision(flag: &str, raw: &str) -> Result<u64, String> {
    let v = parse_positive_u64(flag, raw)?;
    if v > i64::MAX as u64 {
        return Err(format!("{flag} must be between 1 and {} (got {v})", i64::MAX));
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

fn current_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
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
    let reply = os_posix::batch(&[call]).map_err(|e| {
        let errno = if e.kind() == std::io::ErrorKind::Unsupported {
            Errno::ENOSYS
        } else {
            os_posix::errno_of(&e).unwrap_or(Errno::EIO)
        };
        abi::Error::because(errno, e.to_string())
    })?;
    reply
        .results
        .into_iter()
        .next()
        .ok_or_else(|| abi::Error::from(Errno::EIO))?
        .into_result()
}

/// Run authoritative kernel `COWFS_IOC_FSCK` on an already-open descriptor (`#134` R5-H18).
fn fsck_cowfs_snapshot_on_fd(
    fd: u32,
    target_label: &str,
    expected_volume: Option<String>,
    snapshot: Option<String>,
    archive: bool,
) -> Result<CowfsFsckResp, String> {
    let req = CowfsFsckReq {
        volume: expected_volume,
        snapshot,
        archive,
    };
    let resp = batch_call(Call::Ioctl {
        fd: fd.into(),
        request: cowfs_ioctl::COWFS_IOC_FSCK,
        arg: serde_json::to_value(&req).map_err(|e| e.to_string())?,
    })
    .map_err(|e| format!("COWFS_IOC_FSCK failed on '{target_label}': {e}"))
    .and_then(|v| serde_json::from_value::<CowfsFsckResp>(v).map_err(|e| e.to_string()))?;
    if !resp.ok {
        return Err(format!(
            "cowfs Merkle fsck failed on '{target_label}': {}",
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

/// Inspect an already-open descriptor via `fstatat(fd, ".", AT_SYMLINK_NOFOLLOW)` to determine
/// whether it refers to a directory (`#134` R6-M21). Fails closed on unexpected stat errors rather
/// than trusting pathname prefixes such as `/dev/`.
fn fd_is_dir(fd: u32, target_label: &str) -> Result<bool, String> {
    match batch_call(Call::FstatAt {
        dirfd: fd.into(),
        path: ".".into(),
        nofollow: true,
    }) {
        Ok(val) => {
            let st: abi::Stat = serde_json::from_value(val)
                .map_err(|e| format!("invalid fstat response on '{target_label}': {e}"))?;
            Ok(st.is_dir())
        }
        Err(e) if e.errno == Errno::ENOTDIR => Ok(false),
        Err(e) => Err(format!("cannot fstat '{target_label}': {e}")),
    }
}

fn open_cowfs_target_ro(target_path: &str) -> Result<FdGuard, String> {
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
    Ok(FdGuard(fd))
}

fn fsck_mounted_cowfs_fd(
    opened: &OpenedMountedCowfs,
    target_path: &str,
    explicit_volume_id: Option<&str>,
    snapshot: Option<String>,
) -> Result<CowfsFsckResp, String> {
    if let Some(existing_vol) = explicit_volume_id
        && existing_vol != opened.info.volume
    {
        return Err(format!(
            "--volume-id '{existing_vol}' disagrees with mounted cowfs volume '{}' at '{target_path}'",
            opened.info.volume
        ));
    }
    let resp = fsck_cowfs_snapshot_on_fd(opened.fd.0, target_path, None, snapshot, false)?;
    if resp.volume != opened.info.volume {
        return Err(format!(
            "COWFS_IOC_FSCK volume '{}' disagrees with COWFS_IOC_INFO volume '{}' on '{target_path}'",
            resp.volume, opened.info.volume
        ));
    }
    Ok(resp)
}

/// Run authoritative kernel `COWFS_IOC_FSCK` against a `/dev/...` `os-cowfs` device or an
/// `OSCOWA1` `.cowpack` archive to compute & verify its authentic cowtree Merkle root head
/// (`#134` H9 / R6-M21). If the opened FD is a directory, always verify its identity via
/// `COWFS_IOC_INFO` and send `volume: None` instead of a sibling-volume selector.
fn fsck_cowfs_snapshot(
    target_path: &str,
    expected_volume: Option<String>,
    snapshot: Option<String>,
    archive: bool,
) -> Result<CowfsFsckResp, String> {
    let fd = open_cowfs_target_ro(target_path)?;
    if !archive && fd_is_dir(fd.0, target_path)? {
        let info = probe_cowfs_info_on_fd(fd.0, target_path)?.ok_or_else(|| {
            format!("cannot push plain host directory '{target_path}': not a mounted cowfs volume")
        })?;
        let opened = OpenedMountedCowfs { fd, info };
        return fsck_mounted_cowfs_fd(&opened, target_path, expected_volume.as_deref(), snapshot);
    }
    fsck_cowfs_snapshot_on_fd(fd.0, target_path, expected_volume, snapshot, archive)
}

#[allow(clippy::too_many_arguments)]
fn push_cowfs_packs_oci_on_fd(
    fd: u32,
    dev_label: &str,
    reference: &str,
    expected_volume: Option<String>,
    snapshot: Option<String>,
    expected_root_sha384: Option<String>,
    tenant: Option<String>,
    scope: CatalogScope,
) -> Result<CowfsOciPushResp, String> {
    let req = CowfsOciPushReq {
        reference: reference.to_owned(),
        volume: expected_volume,
        snapshot,
        tar: false,
        max_layers_per_shard: None,
        allow_public_unencrypted: scope == CatalogScope::OfficialPublic,
        expected_root_sha384,
        tenant,
        attach_signature: None,
    };
    batch_call(Call::Ioctl {
        fd: fd.into(),
        request: cowfs_ioctl::COWFS_IOC_OCI_PUSH,
        arg: serde_json::to_value(&req).map_err(|e| e.to_string())?,
    })
    .map_err(|e| format!("COWP snapshot upload (COWFS_IOC_OCI_PUSH) failed on '{dev_label}': {e}"))
    .and_then(|v| serde_json::from_value::<CowfsOciPushResp>(v).map_err(|e| e.to_string()))
}

/// Upload native `COWP` snapshot packs from an attached `/dev/...` `os-cowfs` device via
/// `COWFS_IOC_OCI_PUSH` (`#134` H9 / R2-H10 / R5-H19). `allow_public_unencrypted` is enabled
/// strictly for `official_public`; `private` and `org` snapshots always remain ZK-encrypted.
/// Validates `expected_volume` against the opened device inside the ioctl, carries the verified
/// target registry `tenant`, and returns the kernel receipt carrying the exact uploaded `volume`,
/// `root_sha384`, `manifest_digest`, and `manifest_bytes_b64`.
#[allow(clippy::too_many_arguments)]
fn push_cowfs_packs_oci(
    dev_path: &str,
    open_fd: Option<u32>,
    reference: &str,
    expected_volume: Option<String>,
    snapshot: Option<String>,
    expected_root_sha384: Option<String>,
    tenant: Option<String>,
    scope: CatalogScope,
) -> Result<CowfsOciPushResp, String> {
    if let Some(fd) = open_fd {
        return push_cowfs_packs_oci_on_fd(
            fd,
            dev_path,
            reference,
            expected_volume,
            snapshot,
            expected_root_sha384,
            tenant,
            scope,
        );
    }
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
    let res = push_cowfs_packs_oci_on_fd(
        fd,
        dev_path,
        reference,
        expected_volume,
        snapshot,
        expected_root_sha384,
        tenant,
        scope,
    );
    let _ = batch_call(Call::Close { fd: fd.into() });
    res
}

/// Dual-sign the exact uploaded OCI manifest/index bytes locally under `os.oci.artifact.v4`,
/// optionally verify the generated dual signature against a pinned `os.trust` bundle over those
/// exact bytes (`#134` R4-H14), and attach the mandatory `application/vnd.os.signature.v4+json`
/// referrer via `COWFS_IOC_OCI_PUSH` (`#134` R2-B3 / R5-H19). Private signing keys never cross
/// the ioctl boundary.
fn sign_and_attach_oci_signature_referrer(
    dev_path: &str,
    open_fd: Option<u32>,
    pushed: &CowfsOciPushResp,
    expected_volume: Option<String>,
    tenant: Option<String>,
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
    let req = CowfsOciPushReq {
        reference: pinned_ref,
        volume: expected_volume,
        snapshot: None,
        tar: false,
        max_layers_per_shard: None,
        allow_public_unencrypted: false,
        expected_root_sha384: None,
        tenant,
        attach_signature: Some(CowfsOciAttachSig {
            subject_digest: pushed.manifest_digest.clone(),
            subject_media_type: pushed.media_type.clone(),
            subject_size: manifest_bytes.len() as u64,
            signature_json: sig_json,
        }),
    };
    let (fd, must_close) = match open_fd {
        Some(existing) => (existing, false),
        None => {
            let opened = batch_call(Call::Open {
                path: dev_path.to_owned(),
                flags: abi::O_RDONLY,
                mode: 0,
                size: None,
                sha256: None,
                version: None,
            })
            .map_err(|e| {
                format!("cannot open cowfs device '{dev_path}' to attach OCI signature: {e}")
            })?;
            let fd = opened["fd"]
                .as_u64()
                .ok_or_else(|| "cowfs device open returned no fd".to_owned())?
                as u32;
            (fd, true)
        }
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
    if must_close {
        let _ = batch_call(Call::Close { fd: fd.into() });
    }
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
            "expected cowfs Merkle root ({exp}) disagrees with uploaded cowfs Merkle root ({root})"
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

/// Request a signed, bounded-TTL `official_public` volume staging grant via
/// `POST /api/cloud/catalog/stage-official-volume` (`#134` R4-H10 / R5-H8 / `#1213`) so a fresh
/// non-sysroot volume may seal its initial `PublicUnencrypted` head before catalog publication.
/// Dual-signs canonical transcript `os.catalog.official.stage.v4` with the delegation's publisher
/// keypair (`ML-DSA-87` + `SLH-DSA-SHA2-256s`).
#[allow(clippy::too_many_arguments)]
fn stage_official_public_volume(
    volume_id: &str,
    tenant: Option<&str>,
    delegation_id: &str,
    publisher_key_id: Option<&str>,
    key_epoch: Option<u32>,
    expected_root_sha384: &str,
    revision: u64,
    ttl_secs: Option<u64>,
    explicit_expires_at_ms: Option<u64>,
    bundle: &PublisherKeyBundle,
) -> Result<Value, String> {
    let volume_id = volume_id.trim();
    if !valid_catalog_volume_id(volume_id) || volume_id.starts_with("sr_") {
        return Err(format!(
            "stage-official-volume invalid --volume-id '{volume_id}' (must be 1..={MAX_CATALOG_VOLUME_ID_LEN} [A-Za-z0-9._-], not '.'/'..', not 'sr_*')"
        ));
    }
    if let Some(t) = tenant.map(str::trim).filter(|s| !s.is_empty())
        && t != OFFICIAL_STAGING_TENANT
    {
        return Err(format!(
            "stage-official-volume --tenant must be '{OFFICIAL_STAGING_TENANT}', got '{t}'"
        ));
    }
    let del_id = delegation_id.trim();
    if del_id.is_empty() {
        return Err("stage-official-volume requires a non-empty --delegation-id <ID>".into());
    }
    let pub_kid = publisher_key_id.map(str::trim).filter(|s| !s.is_empty());
    if let Some(epoch) = key_epoch
        && epoch == 0
    {
        return Err("--key-epoch must be >= 1".into());
    }
    let expected_root_sha384 = expected_root_sha384.trim();
    if !is_lower_hex_96(expected_root_sha384) || expected_root_sha384.bytes().all(|b| b == b'0') {
        return Err(format!(
            "stage-official-volume requires a non-zero lowercase 96-hex --root-sha384, got '{expected_root_sha384}'"
        ));
    }
    if revision == 0 || revision > i64::MAX as u64 {
        return Err(format!(
            "stage-official-volume --revision must be between 1 and {} (got {revision})",
            i64::MAX
        ));
    }
    if ttl_secs.is_some() && explicit_expires_at_ms.is_some() {
        return Err(
            "stage-official-volume accepts either --ttl-secs or --expires-at-ms, not both".into(),
        );
    }
    let now_ms = current_unix_ms();
    let min_exp_ms = now_ms
        .checked_add(OFFICIAL_STAGING_MIN_TTL_SECS * 1000)
        .ok_or_else(|| "staging expiry timestamp overflow".to_owned())?;
    let max_exp_ms = now_ms
        .checked_add(OFFICIAL_STAGING_MAX_TTL_SECS * 1000)
        .ok_or_else(|| "staging expiry timestamp overflow".to_owned())?;
    let expires_at_ms = match explicit_expires_at_ms {
        Some(exp) => {
            if exp < min_exp_ms || exp > max_exp_ms {
                return Err(format!(
                    "stage-official-volume --expires-at-ms ({exp}) must be between {min_exp_ms} and {max_exp_ms} (60..=3600s from now)"
                ));
            }
            exp
        }
        None => {
            let ttl = ttl_secs.unwrap_or(OFFICIAL_STAGING_DEFAULT_TTL_SECS);
            if !(OFFICIAL_STAGING_MIN_TTL_SECS..=OFFICIAL_STAGING_MAX_TTL_SECS).contains(&ttl) {
                return Err(format!(
                    "stage-official-volume TTL must be between {OFFICIAL_STAGING_MIN_TTL_SECS} and {OFFICIAL_STAGING_MAX_TTL_SECS} seconds, got {ttl}"
                ));
            }
            let delta_ms = ttl
                .checked_mul(1000)
                .ok_or_else(|| "staging TTL overflow".to_owned())?;
            now_ms
                .checked_add(delta_ms)
                .ok_or_else(|| "staging expiry timestamp overflow".to_owned())?
        }
    };
    let transcript = official_stage_v4_transcript(
        OFFICIAL_STAGING_TENANT,
        volume_id,
        expected_root_sha384,
        del_id,
        revision,
        expires_at_ms,
    )?;
    let (mldsa_sig, slh_sig) = sign_dual_with_publisher_bundle_ctx(
        bundle,
        &transcript,
        SIGNING_DOMAIN_OFFICIAL_STAGE_V4.as_bytes(),
    )?;
    if mldsa_sig.len() != ML_DSA_87_SIG_LEN || slh_sig.len() != SLH_DSA_SHA2_256S_SIG_LEN {
        return Err(format!(
            "unexpected dual signature lengths for os.catalog.official.stage.v4 (mldsa={}, slh={})",
            mldsa_sig.len(),
            slh_sig.len()
        ));
    }
    let mut req = json!({
        "volume_id": volume_id,
        "tenant": OFFICIAL_STAGING_TENANT,
        "delegation_id": del_id,
        "expected_root_sha384": expected_root_sha384,
        "revision": revision,
        "expires_at_ms": expires_at_ms,
        "mldsa_sig_b64": URL_SAFE_NO_PAD.encode(&mldsa_sig),
        "slh_sig_b64": URL_SAFE_NO_PAD.encode(&slh_sig),
    });
    if let Some(kid) = pub_kid {
        req["publisher_key_id"] = json!(kid);
    }
    if let Some(epoch) = key_epoch {
        req["key_epoch"] = json!(epoch);
    }
    let body = check_status(cloud_api(
        "POST",
        "/api/cloud/catalog/stage-official-volume",
        Some(req),
    )?)
    .map_err(|e| format!("failed to stage official_public volume '{volume_id}': {e}"))?;
    let resp_root_ok = body["expected_root_sha384"]
        .as_str()
        .is_some_and(|r| is_lower_hex_96(r) && ct_eq_str(r, expected_root_sha384));
    let resp_exp_ok = body["expires_at_ms"]
        .as_u64()
        .is_some_and(|exp| exp > 0 && exp <= expires_at_ms);
    if body["ok"].as_bool() != Some(true)
        || body["volume_id"].as_str() != Some(volume_id)
        || body["tenant"].as_str() != Some(OFFICIAL_STAGING_TENANT)
        || body["delegation_id"].as_str() != Some(del_id)
        || !resp_root_ok
        || body["revision"].as_u64() != Some(revision)
        || !resp_exp_ok
    {
        return Err(format!(
            "malformed stage-official-volume response for volume '{volume_id}': {body}"
        ));
    }
    Ok(body)
}

fn validate_no_orphan_stage_flags(meta: &PublishMetaArgs) -> Result<(), String> {
    if !meta.stage_official_volume {
        if meta.stage_ttl_secs.is_some() {
            return Err("--stage-ttl-secs requires --stage-official-volume".into());
        }
        if meta.stage_expires_at_ms.is_some() {
            return Err("--stage-expires-at-ms requires --stage-official-volume".into());
        }
        if meta.stage_revision.is_some() {
            return Err("--stage-revision requires --stage-official-volume".into());
        }
    }
    Ok(())
}

fn maybe_stage_official_volume_for_meta(
    meta: &PublishMetaArgs,
    volume_id: &str,
    expected_root_sha384: &str,
    preloaded_key: Option<&LoadedSignBundle>,
) -> Result<Option<String>, String> {
    validate_no_orphan_stage_flags(meta)?;
    if !meta.stage_official_volume {
        return Ok(None);
    }
    if meta.scope != Some(CatalogScope::OfficialPublic) {
        return Err("--stage-official-volume applies only to --scope official_public".into());
    }
    let _ = resolve_publish_identity(meta, CatalogScope::OfficialPublic, false)?;
    let del_id = meta
        .delegation_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or("--stage-official-volume requires --delegation-id <ID>")?;
    let owned_key;
    let key = match preloaded_key {
        Some(k) => k,
        None => {
            let sign_path = meta.sign_key.as_deref().ok_or(
                "--stage-official-volume requires --sign-key <BUNDLE_FILE> to dual-sign os.catalog.official.stage.v4",
            )?;
            owned_key = load_sign_bundle(sign_path)?;
            &owned_key
        }
    };
    let pub_kid = meta
        .publisher_key_id
        .as_deref()
        .or(key.publisher_key_id.as_deref());
    let key_epoch = meta.key_epoch.or(key.key_epoch);
    let revision = meta.stage_revision.unwrap_or(1);
    let body = stage_official_public_volume(
        volume_id,
        meta.tenant.as_deref(),
        del_id,
        pub_kid,
        key_epoch,
        expected_root_sha384,
        revision,
        meta.stage_ttl_secs,
        meta.stage_expires_at_ms,
        &key.bundle,
    )?;
    let staged_tenant = body["tenant"]
        .as_str()
        .ok_or_else(|| "stage-official-volume response missing tenant".to_owned())?;
    Ok(Some(staged_tenant.to_owned()))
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

struct FdGuard(u32);

impl Drop for FdGuard {
    fn drop(&mut self) {
        let _ = batch_call(Call::Close { fd: self.0.into() });
    }
}

fn open_archive_ro(tar_path: &str) -> Result<FdGuard, String> {
    let in_open = batch_call(Call::Open {
        path: tar_path.to_owned(),
        flags: abi::O_RDONLY,
        mode: 0,
        size: None,
        sha256: None,
        version: None,
    })
    .map_err(|e| format!("cannot open archive '{tar_path}': {e}"))?;
    let in_fd = in_open["fd"]
        .as_u64()
        .ok_or_else(|| "archive open returned no fd".to_owned())? as u32;
    Ok(FdGuard(in_fd))
}

#[allow(clippy::too_many_arguments)]
fn import_tar_into_cowfs_device(
    tar_path: &str,
    preopened_tar: Option<FdGuard>,
    dev_path: &str,
    snapshot_name: Option<String>,
    target_volume: Option<String>,
    strip_setuid: bool,
    expected_root_sha384: Option<String>,
    stage_timestamp_secs: Option<u64>,
    dry_run: bool,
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
    let dev_fd = FdGuard(
        dev_open["fd"]
            .as_u64()
            .ok_or_else(|| "device open returned no fd".to_owned())? as u32,
    );
    let in_fd = match preopened_tar {
        Some(g) => g,
        None => open_archive_ro(tar_path)?,
    };
    let req = CowfsOciImportReq {
        stream_fd: in_fd.0,
        snapshot_name,
        target_volume,
        strip_setuid,
        expected_diff_id: None,
        expected_root_sha384,
        stage_timestamp_secs,
        dry_run,
    };
    let res = batch_call(Call::Ioctl {
        fd: dev_fd.0.into(),
        request: cowfs_ioctl::COWFS_IOC_OCI_IMPORT,
        arg: serde_json::to_value(&req).map_err(|e| e.to_string())?,
    })
    .map_err(|e| format!("cowfs OCI import failed on '{dev_path}': {e}"))
    .and_then(|v| serde_json::from_value::<CowfsOciImportResp>(v).map_err(|e| e.to_string()));
    drop(in_fd);
    drop(dev_fd);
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
    stage_revision: Option<u64>,
    stage_ttl_secs: Option<u64>,
    stage_expires_at_ms: Option<u64>,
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
        "--kind" => {
            let v = take(i, "--kind")?;
            set_kind_or_class(&mut meta.kind, "--kind", &v)?;
        }
        s if s.starts_with("--kind=") => {
            set_kind_or_class(&mut meta.kind, "--kind", &s["--kind=".len()..])?;
        }
        "--class" => {
            let v = take(i, "--class")?;
            set_kind_or_class(&mut meta.kind, "--class", &v)?;
        }
        s if s.starts_with("--class=") => {
            set_kind_or_class(&mut meta.kind, "--class", &s["--class=".len()..])?;
        }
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
        "--stage-revision" => {
            let raw = take(i, "--stage-revision")?;
            meta.stage_revision = Some(parse_stage_revision("--stage-revision", &raw)?);
        }
        "--stage-ttl-secs" => {
            let raw = take(i, "--stage-ttl-secs")?;
            let n = parse_positive_u64("--stage-ttl-secs", &raw)?;
            if !(OFFICIAL_STAGING_MIN_TTL_SECS..=OFFICIAL_STAGING_MAX_TTL_SECS).contains(&n) {
                return Err(format!(
                    "--stage-ttl-secs must be between {OFFICIAL_STAGING_MIN_TTL_SECS} and {OFFICIAL_STAGING_MAX_TTL_SECS}, got {n}"
                ));
            }
            meta.stage_ttl_secs = Some(n);
        }
        "--stage-expires-at-ms" => {
            let raw = take(i, "--stage-expires-at-ms")?;
            meta.stage_expires_at_ms = Some(parse_positive_u64("--stage-expires-at-ms", &raw)?);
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
    let identity = resolve_publish_identity(meta, scope, meta.register)?;
    let publisher = identity.publisher;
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
        release_seq: None,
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
        if (scope == CatalogScope::Org || meta.org.is_some())
            && let Some(ref org_slug) = identity.org_slug
        {
            req["org"] = json!(org_slug);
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
    let mut out_dir: Option<String> = None;
    let mut delegation_path: Option<String> = None;
    let mut ext_rel_opts = ExtReleaseGenOpts::default();
    let mut max_bytes: Option<u64> = None;
    let mut max_inodes: Option<usize> = None;
    let mut max_entries: Option<usize> = None;
    let mut strip_setuid = false;
    let mut rooted_symlinks = false;
    let mut snapshot: Option<String> = None;
    let mut expected_import_root: Option<String> = None;
    let mut stage_timestamp_secs: Option<u64> = None;
    let mut dry_run = false;
    let mut meta = PublishMetaArgs::default();

    let mut i = 1;
    while i < args.len() {
        if parse_publish_flag(&mut meta, args, &mut i)? {
            i += 1;
            continue;
        }
        if parse_ext_release_flag(&mut ext_rel_opts, args, &mut i)? {
            i += 1;
            continue;
        }
        if let Some(v) = split_eq_flag(args, &mut i, "--target")? {
            target = Some(v.to_owned());
        } else if let Some(v) = split_eq_flag(args, &mut i, "--out")? {
            out_dir = Some(v.to_owned());
        } else if let Some(v) = split_eq_flag(args, &mut i, "--name")? {
            if let Some(ref existing) = meta.slug
                && existing != v
            {
                return Err(format!("conflicting --slug ('{existing}') and --name ('{v}')"));
            }
            meta.slug = Some(v.to_owned());
        } else if let Some(v) = split_eq_flag(args, &mut i, "--delegation")? {
            delegation_path = Some(v.to_owned());
        } else {
            match args[i].as_str() {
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
                "--root-sha384" => {
                    i += 1;
                    let raw = args.get(i).ok_or("missing value for --root-sha384")?;
                    if !is_lower_hex_96(raw) || raw.bytes().all(|b| b == b'0') {
                        return Err(
                            "--root-sha384 must be a non-zero 96-character lowercase hex SHA-384 digest"
                                .into(),
                        );
                    }
                    expected_import_root = Some(raw.clone());
                }
                "--stage-timestamp-secs" => {
                    i += 1;
                    let raw = args
                        .get(i)
                        .ok_or("missing value for --stage-timestamp-secs")?;
                    let secs = raw.parse::<u64>().map_err(|_| {
                        format!(
                            "--stage-timestamp-secs must be a non-negative integer, got '{raw}'"
                        )
                    })?;
                    stage_timestamp_secs = Some(secs);
                }
                "--dry-run" => dry_run = true,
                other => return Err(format!("unknown option '{other}'")),
            }
        }
        i += 1;
    }

    // Phase 4 (#135): When `--target` is omitted with `--class=<sysext|confext|rootfs|boot>`,
    // safely unpack the tar archive, validate extension policy for sysext/confext, pack a
    // deterministic `OSCOWA2\0` `.raw`, dual-sign `CatalogDdiManifestV4`, and stage the triad
    // atomically into the class's local `vpick` directory (or `--out <DIR>`).
    if target.is_none()
        && let Some(class) = meta.kind
    {
        if class == DdiKind::Home {
            return Err(
                "local vpick staging is not supported for --class=home (use 'homectl import' or pass --target)"
                    .into(),
            );
        }
        if meta.register || meta.stage_official_volume || dry_run {
            return Err(
                "omitting --target for local vpick staging cannot be combined with --register, --stage-official-volume, or --dry-run"
                    .into(),
            );
        }
        validate_no_orphan_stage_flags(&meta)?;
        return stage_tar_to_local_vpick(
            tar_path,
            class,
            &meta,
            &ext_rel_opts,
            out_dir.as_deref(),
            delegation_path.as_deref(),
            max_bytes,
            max_inodes,
            max_entries,
            strip_setuid,
            rooted_symlinks,
            as_json,
        );
    }
    if out_dir.is_some() || delegation_path.is_some() || ext_rel_opts.any_set() {
        return Err(
            "--out, --delegation, and extension-release flags apply only when staging to local vpick (omit --target with --class=<CLASS>)"
                .into(),
        );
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
    if expected_import_root.is_some() && !is_cowfs_dev {
        return Err("--root-sha384 applies only when importing into a /dev/... cowfs volume".into());
    }
    if stage_timestamp_secs.is_some() && !is_cowfs_dev {
        return Err(
            "--stage-timestamp-secs applies only when importing into a /dev/... cowfs volume"
                .into(),
        );
    }
    if dry_run && !is_cowfs_dev {
        return Err("--dry-run applies only when importing into a /dev/... cowfs volume".into());
    }
    if dry_run && (meta.stage_official_volume || wants_manifest) {
        return Err(
            "--dry-run cannot be combined with --stage-official-volume, --sign-key, --manifest-out, --sig-out, or --register"
                .into(),
        );
    }
    validate_no_orphan_stage_flags(&meta)?;
    let mut preopened_tar: Option<FdGuard> = None;
    let mut preloaded_key: Option<LoadedSignBundle> = None;
    if meta.stage_official_volume {
        if !is_cowfs_dev {
            return Err(
                "--stage-official-volume requires importing into a /dev/... cowfs volume".into(),
            );
        }
        if meta.scope != Some(CatalogScope::OfficialPublic) {
            return Err("--stage-official-volume applies only to --scope official_public".into());
        }
        let stage_vol = meta
            .volume_id
            .clone()
            .filter(|v| !v.trim().is_empty())
            .ok_or("--stage-official-volume requires --volume-id <VOL>")?;
        // R5-H8 / R5-M18 (#134): Never upsert an empty-root staging grant or stage before
        // validating signing keys and opening the local archive.
        let stage_root = expected_import_root.as_deref().ok_or(
            "--stage-official-volume with import-tar requires --root-sha384 <96_HEX> (signed staging grants require an explicit non-zero expected_root_sha384; refusing empty-root staging)",
        )?;
        let sign_path = meta.sign_key.as_deref().ok_or(
            "--stage-official-volume requires --sign-key <BUNDLE_FILE> to dual-sign os.catalog.official.stage.v4",
        )?;
        let loaded = load_sign_bundle(sign_path)?;
        if meta.register && meta.oci_ref.is_some() {
            let _ = load_oci_referrer_sign_bundle(&meta, CatalogScope::OfficialPublic, &loaded)?;
        }
        let tar_guard = open_archive_ro(tar_path)?;
        if let Some(staged_tenant) =
            maybe_stage_official_volume_for_meta(&meta, &stage_vol, stage_root, Some(&loaded))?
        {
            // R5-M19 (#134): Preserve the returned official tenant & volume so staging with
            // `--oci-ref` never silently downgrades to a registry-only publication.
            meta.tenant = Some(staged_tenant);
            meta.volume_id = Some(stage_vol);
        }
        preopened_tar = Some(tar_guard);
        preloaded_key = Some(loaded);
    }
    let (entries_imported, uncompressed_bytes, diff_id, root_sha384, inodes_created, volume_out) =
        if is_cowfs_dev {
            let resp = import_tar_into_cowfs_device(
                tar_path,
                preopened_tar,
                &target,
                snapshot.clone(),
                meta.volume_id.clone(),
                strip_setuid,
                expected_import_root.clone(),
                stage_timestamp_secs,
                dry_run,
            )?;
            if let Some(ref exp_root) = expected_import_root
                && !ct_eq_str(exp_root, &resp.root)
            {
                return Err(format!(
                    "--root-sha384 ({exp_root}) disagrees with imported cowfs Merkle root ({})",
                    resp.root
                ));
            }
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
            let loaded_key = match preloaded_key.take() {
                Some(k) => k,
                None => {
                    let sign_key_path = meta.sign_key.as_deref().ok_or(
                        "--register with --oci-ref requires --sign-key <bundle-file> for mandatory v4 dual signing and OCI signature referrer attachment",
                    )?;
                    load_sign_bundle(sign_key_path)?
                }
            };
            let (oci_referrer_key, referrer_trust) =
                load_oci_referrer_sign_bundle(&meta, scope, &loaded_key)?;
            // R5-H19 / R5-M16 (#134): Resolve canonical org slug & workspace tenant once for
            // preflight, OCI pack push, signature referrer attachment, and catalog registration.
            let identity = resolve_publish_identity(&meta, scope, true)?;
            if scope == CatalogScope::Private
                && meta.publisher.is_none()
                && meta.org.is_none()
                && meta.tenant.is_none()
            {
                meta.publisher = Some(identity.publisher.clone());
            }
            let expected_vol = meta
                .volume_id
                .clone()
                .or_else(|| volume_out.clone())
                .unwrap_or_default();
            let vol_filter = (!expected_vol.is_empty()).then_some(expected_vol.clone());
            // R4-H13 / R5-M19 (#134): When `--tenant` is supplied (or returned by staging)
            // alongside `--oci-ref`, run authoritative Worker backing preflight BEFORE pushing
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
                    identity.org_slug.as_deref(),
                    &root_sha384,
                    scope,
                )?;
                if verified_tenant != identity.workspace_tenant {
                    return Err(format!(
                        "backing remote cowfs volume '{vol_id}' resolved tenant '{verified_tenant}' disagrees with target workspace tenant '{}'",
                        identity.workspace_tenant
                    ));
                }
                Some((vol_id, verified_tenant))
            } else {
                None
            };
            let oci_tenant = preflight_vol_and_tenant
                .as_ref()
                .map(|(_, t)| t.clone())
                .unwrap_or_else(|| identity.workspace_tenant.clone());
            let pushed = push_cowfs_packs_oci(
                &target,
                None,
                raw_ref,
                vol_filter.clone(),
                snapshot.clone(),
                Some(root_sha384.clone()),
                Some(oci_tenant.clone()),
                scope,
            )?;
            let check_vol = if !expected_vol.is_empty() {
                expected_vol.as_str()
            } else {
                pushed.volume.as_deref().unwrap_or("")
            };
            let (uploaded_root, pinned_ref) =
                verified_push_receipt_root(&pushed, check_vol, Some(&root_sha384))?;
            let ref_dig = sign_and_attach_oci_signature_referrer(
                &target,
                None,
                &pushed,
                vol_filter,
                Some(oci_tenant),
                &oci_referrer_key.bundle,
                referrer_trust.as_ref(),
            )?;
            if let Some((vol_id, verified_tenant)) = preflight_vol_and_tenant {
                meta.volume_id = Some(vol_id);
                meta.tenant = Some(verified_tenant);
            } else {
                // R2-H11 / R3-H6 (#134): On digest-pinned registry-only publish (no explicit
                // `--tenant` or staging), omit BOTH `volume_id` and `tenant`.
                meta.volume_id = None;
                meta.tenant = None;
            }
            root_sha384 = uploaded_root;
            meta.oci_ref = Some(pinned_ref);
            referrer_digest = Some(ref_dig);
            push_resp = Some(pushed);
        } else if let Some(ref vol_id) = meta.volume_id.clone() {
            let org_for_preflight = match scope {
                CatalogScope::OfficialPublic => {
                    let _ = resolve_publish_identity(&meta, scope, false)?;
                    None
                }
                CatalogScope::Org => resolve_publish_identity(&meta, scope, false)?.org_slug,
                CatalogScope::Private => {
                    if meta.org.is_some() || meta.publisher.is_some() || meta.tenant.is_some() {
                        resolve_publish_identity(&meta, scope, false)?.org_slug
                    } else {
                        None
                    }
                }
            };
            let tenant = verify_remote_backing_volume_exists(
                vol_id,
                meta.tenant.as_deref(),
                org_for_preflight.as_deref(),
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
            "dry_run": dry_run,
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
        let verb = if dry_run { "dry-run verified" } else { "imported" };
        let mut msg = format!(
            "{verb} {entries_imported} entries ({uncompressed_bytes} bytes, root={root_sha384}) into {target}\n"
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

struct OpenedMountedCowfs {
    fd: FdGuard,
    info: CowfsInfoResp,
}

fn probe_cowfs_info_on_fd(fd: u32, path: &str) -> Result<Option<CowfsInfoResp>, String> {
    match batch_call(Call::Ioctl {
        fd: fd.into(),
        request: cowfs_ioctl::COWFS_IOC_INFO,
        arg: Value::Null,
    }) {
        Ok(val) => {
            let info: CowfsInfoResp = serde_json::from_value(val)
                .map_err(|e| format!("invalid COWFS_IOC_INFO response on '{path}': {e}"))?;
            if info.volume.trim().is_empty() {
                return Err(format!(
                    "COWFS_IOC_INFO returned empty volume identifier on '{path}'"
                ));
            }
            Ok(Some(info))
        }
        Err(e)
            if matches!(
                e.errno,
                Errno::ENOTTY | Errno::ENOSYS | Errno::EOPNOTSUPP | Errno::ENOTBLK
            ) =>
        {
            Ok(None)
        }
        Err(e) if matches!(e.errno, Errno::EACCES | Errno::EPERM) => {
            Err(format!("permission denied probing cowfs mount '{path}'; re-run with sudo"))
        }
        Err(e) => Err(format!("COWFS_IOC_INFO failed on '{path}': {e}")),
    }
}

/// Probe whether `path` is a mounted `FsType::Cowfs` directory (`#134` R5-H18 / R5-L7).
/// Keeps the opened `O_RDONLY | O_NOFOLLOW` descriptor and parsed `COWFS_IOC_INFO` volume ID so
/// the caller compares `info.volume` against `--volume-id` and runs `COWFS_IOC_FSCK` (and any
/// subsequent `COWFS_IOC_OCI_PUSH`) on that exact open descriptor with `volume: None`.
/// Real permission / I/O errors are propagated instead of being flattened to "plain host directory".
fn probe_mounted_cowfs_dir(path: &str) -> Result<Option<OpenedMountedCowfs>, String> {
    let opened = match batch_call(Call::Open {
        path: path.to_owned(),
        flags: abi::O_RDONLY | abi::O_NOFOLLOW,
        mode: 0,
        size: None,
        sha256: None,
        version: None,
    }) {
        Ok(v) => v,
        Err(e) if e.errno == Errno::ENOSYS => return Ok(None),
        Err(e) if matches!(e.errno, Errno::EACCES | Errno::EPERM) => {
            return Err(format!("permission denied on {path}; re-run with sudo"));
        }
        Err(e) => return Err(format!("cannot open directory '{path}': {e}")),
    };
    let fd = FdGuard(
        opened["fd"]
            .as_u64()
            .ok_or_else(|| format!("directory open returned no fd for '{path}'"))? as u32,
    );
    Ok(probe_cowfs_info_on_fd(fd.0, path)?.map(|info| OpenedMountedCowfs { fd, info }))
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

    // H9 / R4-H13 / R5-H18 / R5-L7 (#134): Never substitute a plain directory hash
    // (`compute_directory_tree_sha384`) or unchecked `--root-sha384` for an authentic `os-cowfs`
    // cowtree Merkle root head, and never discard the opened mounted FD / `COWFS_IOC_INFO` volume
    // identity. Real permission and I/O errors fail closed instead of mimicking a plain directory.
    let mounted_cowfs_source = if device.is_none() && !archive && !source.starts_with("/dev/") {
        if Path::new(source).is_dir() {
            if let Some(opened) = probe_mounted_cowfs_dir(source)? {
                Some((source.clone(), None, opened))
            } else {
                return Err(format!(
                    "cannot push plain host directory '{source}': directory tree hashes are NOT os-cowfs cowtree Merkle roots; import into a /dev/... cowfs volume first (e.g. `importctl import-tar <tar> --target /dev/vdN --snapshot <snap>`)"
                ));
            }
        } else if let Some((dir_part, snap_part)) = source.split_once('@')
            && !dir_part.is_empty()
            && !snap_part.is_empty()
            && Path::new(dir_part).is_dir()
        {
            probe_mounted_cowfs_dir(dir_part)?
                .map(|opened| (dir_part.to_owned(), Some(snap_part.to_owned()), opened))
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

    let (target_path, is_cowfs_dev, is_archive, mut mounted_cowfs) = if let Some((
        dir_path,
        snap_opt,
        opened,
    )) = mounted_cowfs_source
    {
        if snapshot.is_none() {
            snapshot = snap_opt;
        }
        (dir_path, true, false, Some(opened))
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
        (dev.clone(), true, false, None)
    } else if source.starts_with("/dev/") {
        if let Some((dev_part, snap_part)) = source.split_once('@') {
            if snapshot.is_none() && !snap_part.is_empty() {
                snapshot = Some(snap_part.to_owned());
            }
            (dev_part.to_owned(), true, false, None)
        } else {
            (source.clone(), true, false, None)
        }
    } else if archive || source.ends_with(".cowpack") {
        if meta.register {
            return Err(
                "cannot --register directly from a local .cowpack file without uploading COWP packs via a /dev/... cowfs device"
                    .into(),
            );
        }
        (source.clone(), false, true, None)
    } else {
        return Err(format!(
            "push-snapshot requires an attached /dev/... cowfs device (or --device /dev/vdN, or a .cowpack archive) to verify the authentic cowtree Merkle root and upload COWP packs; refusing unchecked metadata-only publish for '{source}'"
        ));
    };

    validate_no_orphan_stage_flags(&meta)?;
    let explicit_volume_id = meta.volume_id.clone();
    // R5-H18 / R6-M21 (#134): On a mounted cowfs directory (detected via `fstat` on the opened FD,
    // including when passed via `--device /dev/...` or a `/dev/...` symlink/mount), compare
    // `--volume-id` against the open FD's `COWFS_IOC_INFO` volume ID, issue `COWFS_IOC_FSCK` on
    // THAT SAME open FD with `volume: None` (so kernel checks the exact mounted RO head instead of
    // selecting a sibling volume), and retain that open FD for subsequent push/attach ioctls.
    let fsck = if let Some(ref opened) = mounted_cowfs {
        fsck_mounted_cowfs_fd(opened, &target_path, explicit_volume_id.as_deref(), snapshot.clone())?
    } else if !is_archive {
        let fd = open_cowfs_target_ro(&target_path)?;
        if fd_is_dir(fd.0, &target_path)? {
            let info = probe_cowfs_info_on_fd(fd.0, &target_path)?.ok_or_else(|| {
                format!(
                    "cannot push plain host directory '{target_path}': directory tree hashes are NOT os-cowfs cowtree Merkle roots; import into a /dev/... cowfs volume first (e.g. `importctl import-tar <tar> --target /dev/vdN --snapshot <snap>`)"
                )
            })?;
            let opened = OpenedMountedCowfs { fd, info };
            let resp = fsck_mounted_cowfs_fd(
                &opened,
                &target_path,
                explicit_volume_id.as_deref(),
                snapshot.clone(),
            )?;
            mounted_cowfs = Some(opened);
            resp
        } else {
            let selector_volume = if device.is_some() {
                explicit_volume_id.clone()
            } else {
                None
            };
            fsck_cowfs_snapshot_on_fd(fd.0, &target_path, selector_volume, snapshot.clone(), false)?
        }
    } else {
        fsck_cowfs_snapshot(&target_path, None, snapshot.clone(), true)?
    };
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
    let mounted_fd = mounted_cowfs.as_ref().map(|m| m.fd.0);
    if is_cowfs_dev {
        // R2-B3 / R4-H14 / R5-M18 (#134): Validate `--sign-key`, `--release-key`, and pinned
        // `--trust` BEFORE creating any staging grant or pushing any packs/manifests.
        let mut preloaded_oci_keys: Option<(LoadedSignBundle, LoadedSignBundle, Option<Trust>)> =
            if meta.oci_ref.is_some() {
                let sign_key_path = meta.sign_key.as_deref().ok_or(
                    "push-snapshot with --oci-ref requires --sign-key <bundle-file> to attach mandatory v4 dual-signed OCI signature referrer (os.oci.artifact.v4)",
                )?;
                let loaded_key = load_sign_bundle(sign_key_path)?;
                let (oci_referrer_key, referrer_trust) =
                    load_oci_referrer_sign_bundle(&meta, scope, &loaded_key)?;
                Some((loaded_key, oci_referrer_key, referrer_trust))
            } else {
                None
            };
        if meta.stage_official_volume {
            let stage_vol = meta
                .volume_id
                .clone()
                .filter(|v| !v.trim().is_empty())
                .unwrap_or_else(|| fsck.volume.clone());
            if let Some(staged_tenant) = maybe_stage_official_volume_for_meta(
                &meta,
                &stage_vol,
                &resolved_root,
                preloaded_oci_keys.as_ref().map(|(k, _, _)| k),
            )? {
                // R5-M19 (#134): Preserve returned official tenant & volume so staging with
                // `--oci-ref` triggers volume-backed verification and registers `(tenant, volume_id)`.
                meta.tenant = Some(staged_tenant);
                meta.volume_id = Some(stage_vol);
            }
        }
        let has_volume_backing = meta.tenant.is_some();
        if let Some(raw_ref) = meta.oci_ref.clone() {
            let (_, oci_referrer_key, referrer_trust) =
                preloaded_oci_keys.take().expect("validated above");
            // R5-H19 / R5-M16 (#134): Resolve canonical org slug & workspace tenant once for
            // preflight, OCI pack push, signature referrer attachment, and catalog registration.
            let identity = resolve_publish_identity(&meta, scope, true)?;
            if scope == CatalogScope::Private
                && meta.publisher.is_none()
                && meta.org.is_none()
                && meta.tenant.is_none()
            {
                meta.publisher = Some(identity.publisher.clone());
            }
            // R4-H13 / R5-M19 (#134): Run authoritative `POST /api/cloud/catalog/verify-backing`
            // preflight BEFORE pushing `--oci-ref` artifacts whenever `--tenant` (or staging)
            // requests volume-backed publication.
            let preflight_vol_and_tenant = if has_volume_backing {
                let vol_id = meta
                    .volume_id
                    .clone()
                    .filter(|v| !v.is_empty())
                    .or_else(|| (!fsck.volume.is_empty()).then_some(fsck.volume.clone()))
                    .ok_or("--oci-ref with --tenant requires a verified remote cowfs --volume-id")?;
                let verified_tenant = verify_remote_backing_volume_exists(
                    &vol_id,
                    meta.tenant.as_deref(),
                    identity.org_slug.as_deref(),
                    &resolved_root,
                    scope,
                )?;
                if verified_tenant != identity.workspace_tenant {
                    return Err(format!(
                        "backing remote cowfs volume '{vol_id}' resolved tenant '{verified_tenant}' disagrees with target workspace tenant '{}'",
                        identity.workspace_tenant
                    ));
                }
                Some((vol_id, verified_tenant))
            } else {
                None
            };
            // R5-H16 (#134): For volume-backed pushes, ALWAYS pin `expected_root_sha384` to the
            // preflighted `resolved_root` and require the upload receipt's returned root to equal
            // `resolved_root` BEFORE attaching the OCI signature referrer, so writable commit
            // drift fails with `ESTALE` / mismatch before leaving stray registry artifacts.
            let push_expected_root = if preflight_vol_and_tenant.is_some() {
                Some(resolved_root.clone())
            } else {
                root_sha384.clone()
            };
            let oci_tenant = preflight_vol_and_tenant
                .as_ref()
                .map(|(_, t)| t.clone())
                .unwrap_or_else(|| identity.workspace_tenant.clone());
            let pushed = push_cowfs_packs_oci(
                &target_path,
                mounted_fd,
                &raw_ref,
                Some(fsck.volume.clone()),
                snapshot.clone(),
                push_expected_root.clone(),
                Some(oci_tenant.clone()),
                scope,
            )?;
            // R2-H10 / R5-H16 (#134): Validate exact committed cowtree head returned by the push
            // receipt BEFORE attaching the OCI signature referrer!
            let (uploaded_root, pinned_ref) =
                verified_push_receipt_root(&pushed, &fsck.volume, push_expected_root.as_deref())?;
            let ref_dig = sign_and_attach_oci_signature_referrer(
                &target_path,
                mounted_fd,
                &pushed,
                Some(fsck.volume.clone()),
                Some(oci_tenant),
                &oci_referrer_key.bundle,
                referrer_trust.as_ref(),
            )?;
            if let Some((vol_id, verified_tenant)) = preflight_vol_and_tenant {
                meta.volume_id = Some(vol_id);
                meta.tenant = Some(verified_tenant);
            } else {
                // R2-H11 / R3-H6 (#134): On digest-pinned registry-only publish (no explicit
                // `--tenant` or staging), omit BOTH `volume_id` and `tenant` (`None`, never
                // `volume_id: Some` with `tenant: None` which Worker rejects with HTTP 400).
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
            let org_for_preflight = match scope {
                CatalogScope::OfficialPublic => {
                    let _ = resolve_publish_identity(&meta, scope, false)?;
                    None
                }
                CatalogScope::Org => resolve_publish_identity(&meta, scope, false)?.org_slug,
                CatalogScope::Private => {
                    if meta.org.is_some() || meta.publisher.is_some() || meta.tenant.is_some() {
                        resolve_publish_identity(&meta, scope, false)?.org_slug
                    } else {
                        None
                    }
                }
            };
            let tenant = verify_remote_backing_volume_exists(
                &vol_id,
                meta.tenant.as_deref(),
                org_for_preflight.as_deref(),
                &resolved_root,
                scope,
            )?;
            if meta.tenant.is_none() {
                meta.tenant = Some(tenant);
            }
        } else if !has_volume_backing {
            // Detached local manifest generation without `--tenant`: avoid emitting unpaired
            // `volume_id: Some` with `tenant: None`.
            meta.volume_id = None;
        } else if meta.volume_id.is_none() && !fsck.volume.is_empty() {
            meta.volume_id = Some(fsck.volume.clone());
        }
    } else {
        if meta.stage_official_volume
            || meta.stage_ttl_secs.is_some()
            || meta.stage_expires_at_ms.is_some()
            || meta.stage_revision.is_some()
        {
            return Err("--stage-official-volume requires an attached /dev/... cowfs device".into());
        }
        if meta.tenant.is_none() {
            meta.volume_id = None;
        }
    }
    drop(mounted_cowfs);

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
    let mut expected_class: Option<DdiKind> = None;
    let mut raw_file: Option<String> = None;
    let mut target_dir: Option<String> = None;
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
        if let Some(v) = split_eq_flag(args, &mut i, "--class")? {
            set_kind_or_class(&mut expected_class, "--class", v)?;
        } else if let Some(v) = split_eq_flag(args, &mut i, "--kind")? {
            set_kind_or_class(&mut expected_class, "--kind", v)?;
        } else if let Some(v) = split_eq_flag(args, &mut i, "--raw-file")? {
            raw_file = Some(v.to_owned());
        } else if let Some(v) = split_eq_flag(args, &mut i, "--out")? {
            if let Some(ref prev) = target_dir
                && prev != v
            {
                return Err(format!("conflicting --target ('{prev}') and --out ('{v}')"));
            }
            target_dir = Some(v.to_owned());
        } else if let Some(v) = split_eq_flag(args, &mut i, "--target")? {
            if let Some(ref prev) = target_dir
                && prev != v
            {
                return Err(format!("conflicting --out ('{prev}') and --target ('{v}')"));
            }
            target_dir = Some(v.to_owned());
        } else {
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
                    trust_sha384 =
                        Some(args.get(i).ok_or("missing value for --trust-sha384")?.clone());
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
    if let Some(exp_cls) = expected_class
        && manifest.kind != exp_cls
    {
        return Err(format!(
            "requested --class '{}' disagrees with signed manifest kind '{}'",
            exp_cls.as_str(),
            manifest.kind.as_str()
        ));
    }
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
    let (dsa_kid, slh_kid, verified_sig, verified_del_bytes): (
        String,
        String,
        DualSignatureV4,
        Option<Vec<u8>>,
    ) = if scope == CatalogScope::OfficialPublic {
        let trust_file = trust_path.as_deref().or(pin_path.as_deref()).ok_or(
            "official_public pull requires --trust <os.trust.json> (or --pin <os.trust.json>) for independent pinned verification",
        )?;
        let tbytes = read_file_capped(trust_file, MAX_META_FILE_BYTES)?;
        let trust = parse_pinned_trust(&tbytes, trust_sha384.as_deref())?;
        let (delegation, del_bytes): (SignedColdRootDelegationV4, Vec<u8>) =
            if let Some(dp) = delegation_path.as_deref() {
                let dbytes = read_file_capped(dp, MAX_META_FILE_BYTES)?;
                let parsed = SignedColdRootDelegationV4::parse(&dbytes)
                    .map_err(|e| format!("invalid delegation file: {e}"))?;
                (parsed, dbytes)
            } else if let Some(dj) = item["delegation_json"].as_str() {
                let parsed = SignedColdRootDelegationV4::parse(dj.as_bytes())
                    .map_err(|e| format!("invalid catalog delegation_json: {e}"))?;
                (parsed, dj.as_bytes().to_vec())
            } else {
                return Err(
                    "official_public entry missing delegation_json (pass --delegation <file>)"
                        .into(),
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
        (dk, sk, dual_sig, Some(del_bytes))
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
        let mut verified_pair: Option<(String, String, DualSignatureV4)> = None;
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
                    verified_pair = Some((dk, sk, dual_sig));
                    break;
                }
                Err(e) => last_err = Some(format!("dual-signature verification failed: {e}")),
            }
        }
        let (dk, sk, sig) = verified_pair.ok_or_else(|| {
            last_err.unwrap_or_else(|| {
                format!(
                    "no active independent publisher pin matched publisher '{}' / publisher_key_id '{}' (refusing to trust catalog metadata)",
                    manifest.publisher, manifest.publisher_key_id
                )
            })
        })?;
        (dk, sk, sig, None)
    };

    let staged_triad: Option<StagedTriadPaths> =
        if let Some(rf) = raw_file.as_deref() {
            let raw_bytes = read_file_capped(rf, MAX_RAW_ARCHIVE_READ_BYTES)?;
            let dest_dir = resolve_vpick_dest_dir(manifest.kind, &manifest.slug, target_dir.as_deref())?;
            Some(stage_verified_cowpack_triad(
                &manifest,
                manifest_json.as_bytes(),
                &verified_sig,
                verified_del_bytes.as_deref(),
                &raw_bytes,
                &dest_dir,
            )?)
        } else if let Some(b64) = item.get("archive_b64").and_then(Value::as_str)
            && (expected_class.is_some() || target_dir.is_some())
        {
            let max_b64_len = (MAX_RAW_ARCHIVE_READ_BYTES as usize)
                .div_ceil(3)
                .saturating_mul(4);
            if b64.len() > max_b64_len {
                return Err(format!(
                    "catalog archive_b64 exceeds maximum allowed size ({MAX_RAW_ARCHIVE_READ_BYTES} bytes)"
                ));
            }
            let raw_bytes = BASE64_STD
                .decode(b64.as_bytes())
                .map_err(|_| "invalid base64 in catalog archive_b64".to_string())?;
            let dest_dir = resolve_vpick_dest_dir(manifest.kind, &manifest.slug, target_dir.as_deref())?;
            Some(stage_verified_cowpack_triad(
                &manifest,
                manifest_json.as_bytes(),
                &verified_sig,
                verified_del_bytes.as_deref(),
                &raw_bytes,
                &dest_dir,
            )?)
        } else if expected_class.is_some() || target_dir.is_some() {
            return Err(
                "--class/--out requested local staging, but neither --raw-file nor catalog archive_b64 was provided"
                    .into(),
            );
        } else {
            None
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
            "staged": staged_triad,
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
        if let Some(ref st) = staged_triad {
            msg.push_str(&format!("staged verified triad at {}\n", st.raw_path));
        }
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
                set_kind_or_class(&mut kind, "--kind", raw)?;
            }
            s if s.starts_with("--kind=") => {
                set_kind_or_class(&mut kind, "--kind", &s["--kind=".len()..])?;
            }
            "--class" => {
                i += 1;
                let raw = args.get(i).ok_or("missing value for --class")?;
                set_kind_or_class(&mut kind, "--class", raw)?;
            }
            s if s.starts_with("--class=") => {
                set_kind_or_class(&mut kind, "--class", &s["--class=".len()..])?;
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
    let mut revision: Option<u64> = None;
    let mut ttl_secs: Option<u64> = None;
    let mut expires_at_ms: Option<u64> = None;
    let mut sign_key: Option<String> = None;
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
            "--revision" => {
                let raw = take(&mut i, "--revision")?;
                revision = Some(parse_stage_revision("--revision", &raw)?);
            }
            "--ttl-secs" => {
                let raw = take(&mut i, "--ttl-secs")?;
                ttl_secs = Some(parse_positive_u64("--ttl-secs", &raw)?);
            }
            "--expires-at-ms" => {
                let raw = take(&mut i, "--expires-at-ms")?;
                expires_at_ms = Some(parse_positive_u64("--expires-at-ms", &raw)?);
            }
            "--sign-key" => sign_key = Some(take(&mut i, "--sign-key")?),
            other => return Err(format!("unknown option '{other}'")),
        }
        i += 1;
    }
    let vol = volume_id.ok_or("stage-official-volume requires --volume-id <VOL>")?;
    let del_id = delegation_id.ok_or("stage-official-volume requires --delegation-id <ID>")?;
    let root = expected_root_sha384.ok_or("stage-official-volume requires --root-sha384 <96_HEX>")?;
    let rev = revision.ok_or("stage-official-volume requires --revision <N> (>= 1)")?;
    let sign_key_path = sign_key.ok_or(
        "stage-official-volume requires --sign-key <BUNDLE_FILE> to dual-sign os.catalog.official.stage.v4",
    )?;
    let loaded = load_sign_bundle(&sign_key_path)?;
    let pub_kid = publisher_key_id
        .as_deref()
        .or(loaded.publisher_key_id.as_deref());
    let epoch = key_epoch.or(loaded.key_epoch);
    let body = stage_official_public_volume(
        &vol,
        tenant.as_deref(),
        &del_id,
        pub_kid,
        epoch,
        &root,
        rev,
        ttl_secs,
        expires_at_ms,
        &loaded.bundle,
    )?;
    if as_json {
        serde_json::to_string_pretty(&body)
            .map(|s| format!("{s}\n"))
            .map_err(|e| e.to_string())
    } else {
        Ok(format!(
            "staged official_public volume '{}' in tenant '{}' (delegation={}, revision={}, expires_at_ms={})\n",
            body["volume_id"].as_str().unwrap_or(&vol),
            body["tenant"].as_str().unwrap_or(""),
            body["delegation_id"].as_str().unwrap_or(""),
            body["revision"].as_u64().unwrap_or(rev),
            body["expires_at_ms"].as_u64().unwrap_or(0),
        ))
    }
}

// ============================================================================
// Phase 4 (#135): Extension Tree Policy, `build-confext`/`build-sysext`,
// `list-images`, `remove`, and Local `vpick` Triad Staging
// ============================================================================

/// Default local writable store directories per DDI class.
const ROOTFS_LOCAL_DIR: &str = "/var/lib/machines";
const BOOT_LOCAL_DIR: &str = "/boot";
const HOME_LOCAL_DIR: &str = "/home";
const SYSEXT_LOCAL_DIR: &str = "/var/lib/extensions";
const CONFEXT_LOCAL_DIR: &str = "/var/lib/confexts";

use cowfs::oci_client::is_forbidden_extension_entry;

fn ext_parent(path: &str) -> &str {
    path.rsplit_once('/')
        .map_or("/", |(p, _)| if p.is_empty() { "/" } else { p })
}

fn extension_class_of(kind: DdiKind) -> Result<ExtensionClass, String> {
    match kind {
        DdiKind::Sysext => Ok(ExtensionClass::Sysext),
        DdiKind::Confext => Ok(ExtensionClass::Confext),
        other => Err(format!(
            "class '{}' is not an extension class (expected sysext|confext)",
            other.as_str()
        )),
    }
}

fn default_writable_store_dir(class: DdiKind) -> &'static str {
    match class {
        DdiKind::Sysext => SYSEXT_LOCAL_DIR,
        DdiKind::Confext => CONFEXT_LOCAL_DIR,
        DdiKind::Rootfs => ROOTFS_LOCAL_DIR,
        DdiKind::Boot => BOOT_LOCAL_DIR,
        DdiKind::App => abi::ext_ctl::APPS_SYSTEM_DIR,
        DdiKind::Home => HOME_LOCAL_DIR,
    }
}

fn search_dirs_for_class(class: DdiKind) -> &'static [&'static str] {
    match class {
        DdiKind::Sysext => SYSEXT_SEARCH_DIRS,
        DdiKind::Confext => CONFEXT_SEARCH_DIRS,
        DdiKind::Rootfs => &[ROOTFS_LOCAL_DIR],
        DdiKind::Boot => &[BOOT_LOCAL_DIR],
        DdiKind::App => &[abi::ext_ctl::APPS_SYSTEM_DIR],
        DdiKind::Home => &[HOME_LOCAL_DIR],
    }
}

fn validate_vpick_slug_and_version(name: &str, version: &str) -> Result<(), String> {
    if !valid_ext_selector_slug(name) {
        return Err(format!(
            "invalid image name '{name}' (expected lowercase [a-z0-9]([a-z0-9-]*[a-z0-9])?, max 64 bytes)"
        ));
    }
    if !valid_vpick_version(version) || version.contains('_') {
        return Err(format!(
            "invalid vpick version '{version}' (expected 1..=128 ASCII [A-Za-z0-9.+-~^], leading alnum, no '..' or '_')"
        ));
    }
    let raw_name = format!("{name}_{version}.raw");
    if parse_vpick_filename(&raw_name, name).as_deref() != Some(version) {
        return Err(format!(
            "version '{version}' does not produce a canonical vpick filename '{raw_name}'"
        ));
    }
    Ok(())
}

fn resolve_vpick_dest_dir(
    class: DdiKind,
    slug: &str,
    explicit_out: Option<&str>,
) -> Result<PathBuf, String> {
    if class == DdiKind::Home {
        return Err(
            "local vpick triad staging does not apply to class 'home' (use 'homectl import')"
                .into(),
        );
    }
    if !valid_ext_selector_slug(slug) {
        return Err(format!("invalid image slug '{slug}'"));
    }
    if let Some(dir) = explicit_out {
        if dir.is_empty() || dir.contains('\0') {
            return Err("invalid --out/--target directory path".into());
        }
        Ok(PathBuf::from(dir))
    } else {
        Ok(PathBuf::from(format!(
            "{}/{slug}.v",
            default_writable_store_dir(class)
        )))
    }
}

fn set_local_mode(path: &Path, mode: u32) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))
            .map_err(|e| format!("chmod {:04o} '{}' failed: {e}", mode, path.display()))
    }
    #[cfg(target_os = "wasi")]
    {
        os_posix::chmod(path, mode)
            .map_err(|e| format!("chmod {:04o} '{}' failed: {e}", mode, path.display()))
    }
    #[cfg(not(any(unix, target_os = "wasi")))]
    {
        let _ = (path, mode);
        Ok(())
    }
}

/// Ensure `dir` exists as a real non-symlink directory without modifying permissions on any
/// pre-existing directory (preserving `0o700` private dirs and sticky `0o1777` dirs such as
/// `/var/tmp`; only newly created directories receive `0o755`).
fn ensure_dir_0755_nofollow(dir: &Path) -> Result<(), String> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(format!(
                    "refusing to write into symlink or non-directory '{}'",
                    dir.display()
                ));
            }
            return Ok(());
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("cannot stat directory '{}': {e}", dir.display())),
    }
    if let Some(parent) = dir.parent()
        && !parent.as_os_str().is_empty()
        && parent != dir
    {
        ensure_dir_0755_nofollow(parent)?;
    }
    match fs::create_dir(dir) {
        Ok(()) => {
            let meta = fs::symlink_metadata(dir)
                .map_err(|e| format!("cannot stat directory '{}': {e}", dir.display()))?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(format!(
                    "refusing to write into symlink or non-directory '{}'",
                    dir.display()
                ));
            }
            set_local_mode(dir, 0o755)
        }
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            let meta = fs::symlink_metadata(dir)
                .map_err(|e| format!("cannot stat directory '{}': {e}", dir.display()))?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(format!(
                    "refusing to write into symlink or non-directory '{}'",
                    dir.display()
                ));
            }
            Ok(())
        }
        Err(e) => Err(format!("cannot create directory '{}': {e}", dir.display())),
    }
}

fn random_hex_8() -> Result<String, String> {
    let mut b = [0u8; 8];
    getrandom::fill(&mut b).map_err(|e| format!("CSPRNG unavailable: {e}"))?;
    let mut out = String::with_capacity(16);
    for byte in b {
        out.push_str(&format!("{byte:02x}"));
    }
    Ok(out)
}

#[cfg(target_os = "wasi")]
fn write_temp_file_wasi_atomic(tmp: &Path, bytes: &[u8], mode: u32) -> Result<(), String> {
    let abs_tmp = if tmp.is_absolute() {
        tmp.to_path_buf()
    } else {
        os_posix::getcwd()
            .map_err(|e| format!("cannot resolve working directory: {e}"))?
            .join(tmp)
    };
    let tmp_str = abs_tmp
        .to_str()
        .ok_or_else(|| "temporary path must be valid UTF-8".to_string())?;
    let mut open_reply = os_posix::batch(&[Call::Open {
        path: tmp_str.to_owned(),
        flags: abi::O_WRONLY | abi::O_CREAT | abi::O_EXCL | abi::O_NOFOLLOW,
        mode: (mode & 0o7777) as u16,
        size: None,
        sha256: None,
        version: None,
    }])
    .map_err(|e| format!("cannot create temp file '{tmp_str}': {e}"))?;
    let open_val = open_reply
        .results
        .remove(0)
        .into_result()
        .map_err(|e| format!("cannot create temp file '{tmp_str}': {e}"))?;
    let fd = open_val["fd"]
        .as_u64()
        .and_then(|n| u32::try_from(n).ok())
        .ok_or_else(|| format!("invalid file descriptor creating '{tmp_str}'"))?;

    let write_res: Result<(), String> = (|| {
        for (idx, chunk) in bytes.chunks(abi::INLINE_MAX as usize).enumerate() {
            let mut reply = os_posix::batch(&[Call::Pwrite {
                fd: fd.into(),
                index: idx as u64,
                data: chunk.to_vec().into(),
            }])
            .map_err(|e| format!("cannot write temp file '{tmp_str}': {e}"))?;
            let val = reply
                .results
                .remove(0)
                .into_result()
                .map_err(|e| format!("cannot write temp file '{tmp_str}': {e}"))?;
            if val["written"].as_u64() != Some(chunk.len() as u64) {
                return Err(format!("short write to temp file '{tmp_str}'"));
            }
        }
        Ok(())
    })();
    let close_res = os_posix::batch(&[Call::Close { fd: fd.into() }])
        .map_err(|e| format!("cannot close temp file '{tmp_str}': {e}"))
        .and_then(|mut reply| {
            reply
                .results
                .remove(0)
                .into_result()
                .map(|_| ())
                .map_err(|e| format!("cannot close temp file '{tmp_str}': {e}"))
        });
    if let Err(err) = write_res.and(close_res) {
        let _ = fs::remove_file(&abs_tmp);
        return Err(err);
    }
    Ok(())
}

fn write_file_atomic_mode(path: &Path, bytes: &[u8], mode: u32) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.is_file())
    {
        return Err(format!(
            "refusing to overwrite symlink or non-regular file '{}'",
            path.display()
        ));
    }
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("invalid target filename '{}'", path.display()))?;
    let tmp = path.with_file_name(format!(".{fname}.tmp.{}", random_hex_8()?));

    #[cfg(target_os = "wasi")]
    {
        write_temp_file_wasi_atomic(&tmp, bytes, mode)?;
    }
    #[cfg(not(target_os = "wasi"))]
    {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(mode);
        }
        let mut f = opts
            .open(&tmp)
            .map_err(|e| format!("cannot create temp file '{}': {e}", tmp.display()))?;
        if let Err(err) = set_local_mode(&tmp, mode) {
            drop(f);
            let _ = fs::remove_file(&tmp);
            return Err(err);
        }
        if let Err(e) = f.write_all(bytes).and_then(|()| f.flush()) {
            drop(f);
            let _ = fs::remove_file(&tmp);
            return Err(format!("cannot write temp file '{}': {e}", tmp.display()));
        }
        drop(f);
    }

    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("cannot install '{}': {e}", path.display()));
    }
    Ok(())
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct StagedTriadPaths {
    class: String,
    name: String,
    version: String,
    root_digest_sha384: String,
    raw_bytes: u64,
    dir: String,
    raw_path: String,
    manifest_path: String,
    sig_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    delegation_path: Option<String>,
}

struct TriadWriteSpec<'a> {
    dest_dir: &'a Path,
    class: DdiKind,
    name: &'a str,
    version: &'a str,
    root_digest_sha384: &'a str,
    raw_bytes: &'a [u8],
    raw_mode: u32,
    manifest_bytes: &'a [u8],
    sig: &'a DualSignatureV4,
    delegation_bytes: Option<&'a [u8]>,
}

fn write_triad_atomic(spec: &TriadWriteSpec<'_>) -> Result<StagedTriadPaths, String> {
    let TriadWriteSpec {
        dest_dir,
        class,
        name,
        version,
        root_digest_sha384,
        raw_bytes,
        raw_mode,
        manifest_bytes,
        sig,
        delegation_bytes,
    } = *spec;
    validate_vpick_slug_and_version(name, version)?;
    ensure_dir_0755_nofollow(dest_dir)?;
    let stem = format!("{name}_{version}");
    let raw_path = dest_dir.join(format!("{stem}.raw"));
    let manifest_path = dest_dir.join(format!("{stem}.manifest.json"));
    let sig_path = dest_dir.join(format!("{stem}.sig.json"));
    let del_path = dest_dir.join(format!("{stem}.delegation.json"));
    let sig_bytes = serde_json::to_vec_pretty(sig)
        .map_err(|e| format!("cannot encode dual signature JSON: {e}"))?;

    let is_replacement = match fs::symlink_metadata(&raw_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(format!(
                    "refusing to overwrite symlink or non-regular file '{}'",
                    raw_path.display()
                ));
            }
            true
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => false,
        Err(e) => return Err(format!("cannot stat '{}': {e}", raw_path.display())),
    };

    // Phase 4 R3 (R2-M28): On same-version replacement, install `.raw` BEFORE overwriting
    // `.manifest.json`/`.sig.json` so an I/O error writing the payload never leaves a mixed
    // new-metadata + old-archive triad on disk, and remove any stale `.delegation.json`.
    // On fresh creation, install companion metadata/signatures BEFORE publishing `.raw`.
    let delegation_path = if is_replacement {
        write_file_atomic_mode(&raw_path, raw_bytes, raw_mode)?;
        write_file_atomic_mode(&manifest_path, manifest_bytes, 0o644)?;
        write_file_atomic_mode(&sig_path, &sig_bytes, 0o644)?;
        if let Some(del) = delegation_bytes {
            write_file_atomic_mode(&del_path, del, 0o644)?;
            Some(del_path.to_string_lossy().into_owned())
        } else {
            let mut cleaned = Vec::new();
            let _ = unlink_regular_nofollow(&del_path, &mut cleaned)?;
            None
        }
    } else {
        write_file_atomic_mode(&manifest_path, manifest_bytes, 0o644)?;
        write_file_atomic_mode(&sig_path, &sig_bytes, 0o644)?;
        let dp = if let Some(del) = delegation_bytes {
            write_file_atomic_mode(&del_path, del, 0o644)?;
            Some(del_path.to_string_lossy().into_owned())
        } else {
            let mut cleaned = Vec::new();
            let _ = unlink_regular_nofollow(&del_path, &mut cleaned)?;
            None
        };
        write_file_atomic_mode(&raw_path, raw_bytes, raw_mode)?;
        dp
    };

    Ok(StagedTriadPaths {
        class: class.as_str().to_string(),
        name: name.to_string(),
        version: version.to_string(),
        root_digest_sha384: root_digest_sha384.to_string(),
        raw_bytes: raw_bytes.len() as u64,
        dir: dest_dir.to_string_lossy().into_owned(),
        raw_path: raw_path.to_string_lossy().into_owned(),
        manifest_path: manifest_path.to_string_lossy().into_owned(),
        sig_path: sig_path.to_string_lossy().into_owned(),
        delegation_path,
    })
}

#[derive(Default)]
struct ExtReleaseGenOpts {
    id: Option<String>,
    version_id: Option<String>,
    confext_level: Option<String>,
    sysext_level: Option<String>,
    scope_opts: Vec<ExtensionScope>,
    reload_manager: bool,
}

impl ExtReleaseGenOpts {
    fn any_set(&self) -> bool {
        self.id.is_some()
            || self.version_id.is_some()
            || self.confext_level.is_some()
            || self.sysext_level.is_some()
            || !self.scope_opts.is_empty()
            || self.reload_manager
    }
}

fn parse_scope_opt_tokens(out: &mut Vec<ExtensionScope>, raw: &str) -> Result<(), String> {
    let mut added = 0usize;
    for tok in raw.split([' ', ',']) {
        if tok.is_empty() {
            continue;
        }
        let sc = ExtensionScope::parse(tok).ok_or_else(|| {
            format!("invalid --scope-opt '{tok}' (expected initrd|system|portable)")
        })?;
        if !out.contains(&sc) {
            out.push(sc);
        }
        added += 1;
    }
    if added == 0 {
        return Err("--scope-opt requires at least one of initrd|system|portable".into());
    }
    Ok(())
}

fn parse_ext_release_flag(
    opts: &mut ExtReleaseGenOpts,
    args: &[String],
    i: &mut usize,
) -> Result<bool, String> {
    if let Some(v) = split_eq_flag(args, i, "--id")? {
        opts.id = Some(v.to_owned());
    } else if let Some(v) = split_eq_flag(args, i, "--version-id")? {
        opts.version_id = Some(v.to_owned());
    } else if let Some(v) = split_eq_flag(args, i, "--confext-level")? {
        opts.confext_level = Some(v.to_owned());
    } else if let Some(v) = split_eq_flag(args, i, "--sysext-level")? {
        opts.sysext_level = Some(v.to_owned());
    } else if let Some(v) = split_eq_flag(args, i, "--scope-opt")? {
        parse_scope_opt_tokens(&mut opts.scope_opts, v)?;
    } else if args[*i] == "--reload-manager" {
        opts.reload_manager = true;
    } else {
        return Ok(false);
    }
    Ok(true)
}

#[cfg(target_os = "wasi")]
fn read_path_xattrs_nofollow(
    path: &Path,
    limits: &CowPackLimits,
) -> Result<BTreeMap<String, Vec<u8>>, String> {
    let path_str = path.to_string_lossy().into_owned();
    let names_val = match batch_call(Call::Listxattr {
        path: path_str.clone(),
        nofollow: true,
    }) {
        Ok(v) => v,
        Err(e) if matches!(e.errno, Errno::EOPNOTSUPP | Errno::ENOSYS) => {
            return Ok(BTreeMap::new());
        }
        Err(e) => return Err(format!("listxattr '{path_str}' failed: {e}")),
    };
    let names: Vec<String> = serde_json::from_value(names_val)
        .map_err(|e| format!("invalid listxattr reply for '{path_str}': {e}"))?;
    if names.len() > limits.max_xattrs_per_inode {
        return Err(format!("'{path_str}' exceeds max xattrs per inode"));
    }
    let mut out = BTreeMap::new();
    for name in names {
        if !(name.starts_with("user.") || name.starts_with("trusted.")) {
            continue;
        }
        let val_json = batch_call(Call::Getxattr {
            path: path_str.clone(),
            name: name.clone(),
            nofollow: true,
        })
        .map_err(|e| format!("getxattr '{name}' on '{path_str}' failed: {e}"))?;
        let raw: abi::Bytes = serde_json::from_value(val_json)
            .map_err(|e| format!("invalid getxattr value for '{name}' on '{path_str}': {e}"))?;
        if raw.0.len() > limits.max_xattr_value_bytes {
            return Err(format!("xattr '{name}' on '{path_str}' exceeds max length"));
        }
        out.insert(name, raw.0);
    }
    Ok(out)
}

#[cfg(not(target_os = "wasi"))]
fn read_path_xattrs_nofollow(
    _path: &Path,
    _limits: &CowPackLimits,
) -> Result<BTreeMap<String, Vec<u8>>, String> {
    Ok(BTreeMap::new())
}

fn dir_identity(path: &Path, meta: &fs::Metadata) -> Result<(u64, u64), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let _ = path;
        Ok((meta.dev(), meta.ino()))
    }
    #[cfg(target_os = "wasi")]
    {
        let _ = meta;
        let st = os_posix::stat(path, false)
            .map_err(|e| format!("lstat '{}' failed: {e}", path.display()))?;
        Ok((0, st.ino))
    }
    #[cfg(not(any(unix, target_os = "wasi")))]
    {
        let _ = (path, meta);
        Ok((0, 0))
    }
}

fn entry_mode_and_whiteout(path: &Path, meta: &fs::Metadata) -> Result<(u16, bool, bool), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        let _ = path;
        let ft = meta.file_type();
        let mode = (meta.mode() & 0o7777) as u16;
        if ft.is_char_device() {
            return Ok((mode, meta.rdev() == 0, true));
        }
        if ft.is_block_device() || ft.is_fifo() || ft.is_socket() {
            return Ok((mode, false, true));
        }
        Ok((mode, false, false))
    }
    #[cfg(target_os = "wasi")]
    {
        let _ = meta;
        let st = os_posix::stat(path, false)
            .map_err(|e| format!("lstat '{}' failed: {e}", path.display()))?;
        let mode = (st.mode & 0o7777) as u16;
        let fmt = st.mode & abi::S_IFMT;
        if fmt == abi::S_IFCHR {
            return Ok((mode, st.rdev.as_deref() == Some("0:0"), true));
        }
        if !matches!(fmt, abi::S_IFDIR | abi::S_IFREG | abi::S_IFLNK) {
            return Ok((mode, false, true));
        }
        Ok((mode, false, false))
    }
    #[cfg(not(any(unix, target_os = "wasi")))]
    {
        let _ = path;
        Ok((if meta.is_dir() { 0o755 } else { 0o644 }, false, false))
    }
}

fn collect_dir_entries_for_cowpack(
    src_dir: &Path,
    limits: &CowPackLimits,
) -> Result<Vec<CowPackEntry>, String> {
    let root_meta = fs::symlink_metadata(src_dir)
        .map_err(|e| format!("cannot stat source directory '{}': {e}", src_dir.display()))?;
    if root_meta.file_type().is_symlink() {
        return Err(format!(
            "refusing symlink source directory '{}'",
            src_dir.display()
        ));
    }
    if !root_meta.is_dir() {
        return Err(format!(
            "source path '{}' is not a directory",
            src_dir.display()
        ));
    }

    let zero_time = Timespec { sec: 0, nsec: 0 };
    let mut visited_dirs: BTreeSet<(u64, u64)> = BTreeSet::new();
    let root_id = dir_identity(src_dir, &root_meta)?;
    if root_id != (0, 0) {
        visited_dirs.insert(root_id);
    }

    let mut entries: Vec<CowPackEntry> = Vec::new();
    let mut total_bytes: u64 = 0;
    let mut stack: Vec<(PathBuf, String, usize)> = vec![(src_dir.to_path_buf(), String::new(), 0)];

    while let Some((cur_dir, rel_prefix, depth)) = stack.pop() {
        let mut children: Vec<(String, PathBuf)> = Vec::new();
        let rd = fs::read_dir(&cur_dir)
            .map_err(|e| format!("cannot read directory '{}': {e}", cur_dir.display()))?;
        for item in rd {
            let item = item
                .map_err(|e| format!("directory iteration error in '{}': {e}", cur_dir.display()))?;
            let os_name = item.file_name();
            let name = os_name
                .to_str()
                .ok_or_else(|| format!("non-UTF-8 entry name inside '{}'", cur_dir.display()))?
                .to_owned();
            if name == "." || name == ".." {
                continue;
            }
            if name.is_empty() || name.contains(['/', '\0']) || name.len() > 255 {
                return Err(format!("invalid entry name '{name}'"));
            }
            children.push((name, item.path()));
        }
        children.sort_by(|a, b| a.0.cmp(&b.0));

        let mut subdirs = Vec::new();
        for (name, child_path) in children {
            let child_depth = depth
                .checked_add(1)
                .ok_or_else(|| "directory nesting depth overflow".to_string())?;
            if child_depth > limits.max_depth {
                return Err(format!(
                    "source tree exceeds maximum nesting depth ({})",
                    limits.max_depth
                ));
            }
            if (entries.len() as u64) + 2 > limits.max_inodes {
                return Err(format!(
                    "source tree exceeds maximum inode count ({})",
                    limits.max_inodes
                ));
            }
            let rel = if rel_prefix.is_empty() {
                name
            } else {
                format!("{rel_prefix}/{name}")
            };
            let meta = fs::symlink_metadata(&child_path)
                .map_err(|e| format!("cannot stat '{}': {e}", child_path.display()))?;
            let xattrs = read_path_xattrs_nofollow(&child_path, limits)?;
            for (xk, xv) in &xattrs {
                total_bytes = total_bytes
                    .checked_add((xk.len() + xv.len()) as u64)
                    .ok_or_else(|| "source tree total byte count overflow".to_string())?;
                if total_bytes > limits.max_total_bytes {
                    return Err(format!(
                        "source tree exceeds maximum total bytes ({})",
                        limits.max_total_bytes
                    ));
                }
            }
            let (mode, is_whiteout, is_special) = entry_mode_and_whiteout(&child_path, &meta)?;
            if mode & 0o6000 != 0 {
                return Err(format!(
                    "EPERM: setuid/setgid mode bits (0o{mode:04o}) are forbidden on extension entry '/{rel}'"
                ));
            }

            let kind = if is_whiteout {
                CowPackEntryKind::Whiteout
            } else if is_special {
                return Err(format!(
                    "unsupported special file '/{rel}' in source tree (only directories, regular files, symlinks, and 0:0 whiteouts are allowed)"
                ));
            } else if meta.file_type().is_symlink() {
                let target_pb = fs::read_link(&child_path)
                    .map_err(|e| format!("cannot readlink '{}': {e}", child_path.display()))?;
                let target = target_pb
                    .to_str()
                    .ok_or_else(|| format!("non-UTF-8 symlink target at '/{rel}'"))?
                    .to_owned();
                total_bytes = total_bytes
                    .checked_add(target.len() as u64)
                    .ok_or_else(|| "source tree total byte count overflow".to_string())?;
                if total_bytes > limits.max_total_bytes {
                    return Err(format!(
                        "source tree exceeds maximum total bytes ({})",
                        limits.max_total_bytes
                    ));
                }
                CowPackEntryKind::Symlink(target)
            } else if meta.is_dir() {
                let id = dir_identity(&child_path, &meta)?;
                if id != (0, 0) && !visited_dirs.insert(id) {
                    return Err(format!("directory cycle detected at '/{rel}'"));
                }
                subdirs.push((child_path, rel.clone(), child_depth));
                CowPackEntryKind::Directory
            } else if meta.is_file() {
                if meta.len() > limits.max_file_bytes {
                    return Err(format!(
                        "file '/{rel}' exceeds maximum file size ({} bytes)",
                        limits.max_file_bytes
                    ));
                }
                let data = read_file_capped(&child_path.to_string_lossy(), limits.max_file_bytes)?;
                total_bytes = total_bytes
                    .checked_add(data.len() as u64)
                    .ok_or_else(|| "source tree total byte count overflow".to_string())?;
                if total_bytes > limits.max_total_bytes {
                    return Err(format!(
                        "source tree exceeds maximum total bytes ({})",
                        limits.max_total_bytes
                    ));
                }
                CowPackEntryKind::File(data)
            } else {
                return Err(format!("unsupported entry type at '/{rel}'"));
            };

            entries.push(CowPackEntry {
                path: rel,
                kind,
                mode,
                uid: 0,
                gid: 0,
                mtime: zero_time,
                xattrs,
            });
        }
        for sd in subdirs.into_iter().rev() {
            stack.push(sd);
        }
    }

    entries.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(entries)
}

/// Defense-in-depth symlink target check (Phase 4 R2 H8): rejects symlinks that escape `/`,
/// resolve directly to `/`, or resolve to a protected ancestor (`/etc`, `/etc/os`, `/usr`, `/usr/lib`).
fn is_symlink_to_root_or_protected_ancestor(link_path: &str, target: &str) -> bool {
    if target.is_empty() || target.len() > 4096 || target.contains('\0') {
        return true;
    }
    let mut parts: Vec<&str> = if target.starts_with('/') {
        Vec::new()
    } else {
        ext_parent(link_path)
            .split('/')
            .filter(|s| !s.is_empty())
            .collect()
    };
    for seg in target.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if parts.pop().is_none() {
                    return true;
                }
            }
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        return true;
    }
    let resolved = format!("/{}", parts.join("/"));
    matches!(
        resolved.as_str(),
        "/" | "/etc" | "/etc/os" | "/usr" | "/usr/lib"
    )
}

fn validate_and_prepare_extension_entries(
    entries: &mut Vec<CowPackEntry>,
    class: DdiKind,
    name: &str,
    rel_opts: &ExtReleaseGenOpts,
) -> Result<(ExtensionRelease, bool), String> {
    let ext_class = extension_class_of(class)?;
    if !valid_ext_selector_slug(name) {
        return Err(format!("invalid extension name '{name}'"));
    }
    if ext_class == ExtensionClass::Confext && rel_opts.sysext_level.is_some() {
        return Err("--sysext-level cannot be used when building a confext".into());
    }
    if ext_class == ExtensionClass::Sysext && rel_opts.confext_level.is_some() {
        return Err("--confext-level cannot be used when building a sysext".into());
    }

    let expected_rel_abs = ext_class.release_file_path(name);
    let expected_rel_dir = ext_parent(&expected_rel_abs).to_string();
    let expected_rel_no_slash = expected_rel_abs.trim_start_matches('/').to_string();
    let mut existing_release: Option<Vec<u8>> = None;

    for entry in entries.iter() {
        let abs = if entry.path.starts_with('/') {
            entry.path.clone()
        } else {
            format!("/{}", entry.path)
        };
        if entry.mode & 0o6000 != 0 {
            return Err(format!(
                "EPERM: setuid/setgid mode bits (0o{:04o}) are forbidden on {} entry '{abs}'",
                entry.mode,
                class.as_str()
            ));
        }
        let is_dir = matches!(entry.kind, CowPackEntryKind::Directory);
        let sym_target = match &entry.kind {
            CowPackEntryKind::Symlink(t) => Some(t.as_str()),
            _ => None,
        };
        let is_opaque = entry
            .xattrs
            .get("trusted.overlay.opaque")
            .is_some_and(|v| v == b"y");

        if is_forbidden_extension_entry(&abs, class, is_dir, sym_target, is_opaque)
            || sym_target.is_some_and(|t| is_symlink_to_root_or_protected_ancestor(&abs, t))
        {
            return Err(format!(
                "forbidden {} entry '{abs}' rejected (must stay strictly under {} and must not touch protected paths, os-release, whiteouts, opaque protected dirs, or escaping symlinks)",
                class.as_str(),
                ext_class.hierarchies().join(" or ")
            ));
        }

        if ext_parent(&abs) == expected_rel_dir {
            let base = abs.rsplit('/').next().unwrap_or("");
            if base.starts_with("extension-release.") && abs != expected_rel_abs {
                return Err(format!(
                    "mismatched extension-release file '{abs}' (expected '{expected_rel_abs}')"
                ));
            }
        }
        if abs == expected_rel_abs {
            match &entry.kind {
                CowPackEntryKind::File(bytes) => existing_release = Some(bytes.clone()),
                _ => {
                    return Err(format!(
                        "'{expected_rel_abs}' must be a regular file (not a symlink, directory, or whiteout)"
                    ));
                }
            }
        }
    }

    if let Some(bytes) = existing_release {
        let parsed = ExtensionRelease::parse_bytes(&bytes)
            .map_err(|e| format!("invalid '{expected_rel_abs}': {e}"))?;
        if let Some(ref want_id) = rel_opts.id
            && &parsed.id != want_id
        {
            return Err(format!(
                "--id '{want_id}' conflicts with existing '{expected_rel_abs}' ID='{}'",
                parsed.id
            ));
        }
        if let Some(ref want_vid) = rel_opts.version_id
            && parsed.version_id.as_deref() != Some(want_vid.as_str())
        {
            return Err(format!(
                "--version-id '{want_vid}' conflicts with existing '{expected_rel_abs}' VERSION_ID={:?}",
                parsed.version_id
            ));
        }
        if let Some(ref want_cl) = rel_opts.confext_level
            && parsed.confext_level.as_deref() != Some(want_cl.as_str())
        {
            return Err(format!(
                "--confext-level '{want_cl}' conflicts with existing '{expected_rel_abs}' CONFEXT_LEVEL={:?}",
                parsed.confext_level
            ));
        }
        if let Some(ref want_sl) = rel_opts.sysext_level
            && parsed.sysext_level.as_deref() != Some(want_sl.as_str())
        {
            return Err(format!(
                "--sysext-level '{want_sl}' conflicts with existing '{expected_rel_abs}' SYSEXT_LEVEL={:?}",
                parsed.sysext_level
            ));
        }
        if !rel_opts.scope_opts.is_empty() {
            let want_set: BTreeSet<_> = rel_opts.scope_opts.iter().copied().collect();
            let have_set: BTreeSet<_> = parsed.sysext_scope.iter().copied().collect();
            if want_set != have_set {
                return Err(format!(
                    "--scope-opt conflicts with existing '{expected_rel_abs}' SYSEXT_SCOPE"
                ));
            }
        }
        if rel_opts.reload_manager && !parsed.extension_reload_manager {
            return Err(format!(
                "--reload-manager conflicts with existing '{expected_rel_abs}' EXTENSION_RELOAD_MANAGER=no"
            ));
        }
        return Ok((parsed, false));
    }

    let id = rel_opts.id.as_deref().unwrap_or("os");
    let level_pair = match ext_class {
        ExtensionClass::Confext => rel_opts
            .confext_level
            .as_deref()
            .map(|l| ("CONFEXT_LEVEL", l)),
        ExtensionClass::Sysext => rel_opts
            .sysext_level
            .as_deref()
            .map(|l| ("SYSEXT_LEVEL", l)),
    };
    let mut doc = String::new();
    doc.push_str(&format!("ID={id}\n"));
    if let Some((key, lvl)) = level_pair {
        doc.push_str(&format!("{key}={lvl}\n"));
        if let Some(ref vid) = rel_opts.version_id {
            doc.push_str(&format!("VERSION_ID={vid}\n"));
        }
    } else if let Some(ref vid) = rel_opts.version_id {
        doc.push_str(&format!("VERSION_ID={vid}\n"));
    } else if id != "_any" {
        doc.push_str("VERSION_ID=3\n");
    }
    let scopes: Vec<&str> = if rel_opts.scope_opts.is_empty() {
        vec!["system", "portable"]
    } else {
        rel_opts.scope_opts.iter().map(|s| s.as_str()).collect()
    };
    doc.push_str(&format!("SYSEXT_SCOPE=\"{}\"\n", scopes.join(" ")));
    doc.push_str(&format!("ARCHITECTURE={EXPECTED_EXTENSION_ARCH}\n"));
    if rel_opts.reload_manager {
        doc.push_str("EXTENSION_RELOAD_MANAGER=yes\n");
    }
    let parsed = ExtensionRelease::parse(&doc)
        .map_err(|e| format!("generated extension-release invalid: {e}"))?;
    entries.push(CowPackEntry {
        path: expected_rel_no_slash,
        kind: CowPackEntryKind::File(doc.into_bytes()),
        mode: 0o644,
        uid: 0,
        gid: 0,
        mtime: Timespec { sec: 0, nsec: 0 },
        xattrs: BTreeMap::new(),
    });
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    Ok((parsed, true))
}

/// Returns `true` when an archive entry (non-symlink, non-whiteout) is not world-readable
/// (`0o004` missing for files; `0o005` read+traverse incomplete for dirs — catching `0640`,
/// `0750`, `0600`, `0700`, etc.) so the written `.raw` archive must be restricted to `0o600`.
fn is_restricted_archive_mode(is_dir: bool, mode: u16) -> bool {
    if is_dir {
        (mode & 0o005) != 0o005
    } else {
        (mode & 0o004) == 0
    }
}

fn scan_cowpack_has_restricted_entry(
    raw_bytes: &[u8],
    class: DdiKind,
    slug: &str,
) -> Result<bool, String> {
    let reader = Rc::new(SliceArchiveReader(Rc::new(raw_bytes.to_vec())));
    let cowfs_fs = futures::executor::block_on(open_archive_cowfs(
        reader,
        format!("{}-{}", class.as_str(), slug),
        CowFsConfig::local_native(Rc::new(|| Timespec { sec: 0, nsec: 0 })),
    ))
    .map_err(|e| format!("cannot open OSCOWA2 archive for mode scan ({e:?})"))?;

    let cred = Cred::root();
    let root = cowfs_fs.root();
    let root_meta = futures::executor::block_on(cowfs_fs.metadata(&cred, &root))
        .map_err(|e| format!("cannot stat archive root ({e:?})"))?;
    if is_restricted_archive_mode(true, root_meta.mode) {
        return Ok(true);
    }
    let mut seen_dirs: BTreeSet<u64> = BTreeSet::from([root.node.ino]);
    let mut stack = vec![(root, String::new(), 0usize)];
    let limits = CowPackLimits::default();
    let mut seen_inodes: u64 = 1;

    while let Some((dir_handle, prefix, depth)) = stack.pop() {
        let mut dirents = futures::executor::block_on(cowfs_fs.read_dir(&cred, &dir_handle))
            .map_err(|e| format!("cannot read archive dir '{prefix}' ({e:?})"))?;
        dirents.sort_by(|a, b| a.name.cmp(&b.name));
        for de in dirents {
            if de.name == "." || de.name == ".." {
                continue;
            }
            let child_depth = depth + 1;
            if child_depth > limits.max_depth {
                return Err("archive directory depth exceeds limit".into());
            }
            seen_inodes = seen_inodes.saturating_add(1);
            if seen_inodes > limits.max_inodes {
                return Err("archive inode count exceeds limit".into());
            }
            let abs = if prefix.is_empty() {
                format!("/{}", de.name)
            } else {
                format!("{prefix}/{}", de.name)
            };
            let looked =
                futures::executor::block_on(cowfs_fs.lookup(&cred, &dir_handle, &de.name))
                    .map_err(|e| format!("cannot lookup '{abs}' in archive ({e:?})"))?;
            let meta = looked.metadata;
            if !matches!(
                meta.file_type,
                AbiFileType::Symlink | AbiFileType::CharDevice
            ) && is_restricted_archive_mode(meta.file_type == AbiFileType::Dir, meta.mode)
            {
                return Ok(true);
            }
            if meta.file_type == AbiFileType::Dir && seen_dirs.insert(looked.handle.node.ino) {
                stack.push((looked.handle, abs, child_depth));
            }
        }
    }
    Ok(false)
}

fn verify_cowpack_extension_contents_inner(
    raw_bytes: &[u8],
    class: DdiKind,
    slug: &str,
) -> Result<(ExtensionRelease, bool), String> {
    let ext_class = extension_class_of(class)?;
    let expected_rel_abs = ext_class.release_file_path(slug);
    let expected_rel_dir = ext_parent(&expected_rel_abs).to_string();
    let reader = Rc::new(SliceArchiveReader(Rc::new(raw_bytes.to_vec())));
    let cowfs_fs = futures::executor::block_on(open_archive_cowfs(
        reader,
        format!("{}-{}", class.as_str(), slug),
        CowFsConfig::local_native(Rc::new(|| Timespec { sec: 0, nsec: 0 })),
    ))
    .map_err(|e| format!("cannot open OSCOWA2 archive for extension verification ({e:?})"))?;

    let cred = Cred::root();
    let root = cowfs_fs.root();
    let mut seen_dirs: BTreeSet<u64> = BTreeSet::from([root.node.ino]);
    let mut found_hierarchies: BTreeSet<String> = BTreeSet::new();
    let mut stack = vec![(root, String::new(), 0usize)];
    let mut found_release: Option<Vec<u8>> = None;
    let limits = CowPackLimits::default();
    let mut seen_inodes: u64 = 1;
    let mut has_restricted_entry = false;

    while let Some((dir_handle, prefix, depth)) = stack.pop() {
        let mut dirents = futures::executor::block_on(cowfs_fs.read_dir(&cred, &dir_handle))
            .map_err(|e| format!("cannot read archive dir '{prefix}' ({e:?})"))?;
        dirents.sort_by(|a, b| a.name.cmp(&b.name));
        for de in dirents {
            if de.name == "." || de.name == ".." {
                continue;
            }
            let child_depth = depth + 1;
            if child_depth > limits.max_depth {
                return Err("archive directory depth exceeds limit".into());
            }
            seen_inodes = seen_inodes.saturating_add(1);
            if seen_inodes > limits.max_inodes {
                return Err("archive inode count exceeds limit".into());
            }
            let abs = if prefix.is_empty() {
                format!("/{}", de.name)
            } else {
                format!("{prefix}/{}", de.name)
            };
            let looked =
                futures::executor::block_on(cowfs_fs.lookup(&cred, &dir_handle, &de.name))
                    .map_err(|e| format!("cannot lookup '{abs}' in archive ({e:?})"))?;
            let meta = looked.metadata;
            if (meta.mode & 0o6000) != 0 {
                return Err(format!(
                    "archive contains forbidden setuid/setgid mode bits (0o{:04o}) at '{abs}'",
                    meta.mode & 0o7777
                ));
            }
            if !matches!(
                meta.file_type,
                AbiFileType::Symlink | AbiFileType::CharDevice
            ) && is_restricted_archive_mode(meta.file_type == AbiFileType::Dir, meta.mode)
            {
                has_restricted_entry = true;
            }
            let is_dir = meta.file_type == AbiFileType::Dir;
            let mut sym_target: Option<String> = None;
            let mut is_opaque = false;
            match meta.file_type {
                AbiFileType::File => {}
                AbiFileType::Dir => {
                    is_opaque = match futures::executor::block_on(cowfs_fs.getxattr(
                        &cred,
                        &looked.handle,
                        "trusted.overlay.opaque",
                    )) {
                        Ok(v) => v == b"y",
                        Err(Errno::ENODATA | Errno::ENOENT | Errno::EOPNOTSUPP | Errno::ENOSYS) => {
                            false
                        }
                        Err(e) => return Err(format!("cannot read xattr on '{abs}' ({e:?})")),
                    };
                    if prefix.is_empty() {
                        match (ext_class, abs.as_str()) {
                            (ExtensionClass::Sysext, "/usr" | "/opt")
                            | (ExtensionClass::Confext, "/etc") => {
                                found_hierarchies.insert(abs.clone());
                            }
                            _ => {
                                return Err(format!(
                                    "archive contains forbidden top-level directory '{abs}' for {}",
                                    class.as_str()
                                ));
                            }
                        }
                    }
                }
                AbiFileType::Symlink => {
                    sym_target = Some(
                        futures::executor::block_on(cowfs_fs.read_link(&cred, &looked.handle))
                            .map_err(|e| format!("cannot readlink '{abs}' in archive ({e:?})"))?,
                    );
                }
                AbiFileType::CharDevice => {
                    if meta.rdev.as_deref() != Some("0:0") {
                        return Err(format!(
                            "archive contains forbidden character device '{abs}' (rdev={:?})",
                            meta.rdev
                        ));
                    }
                }
                AbiFileType::Socket | AbiFileType::Fifo => {
                    return Err(format!(
                        "archive contains forbidden special file type {:?} at '{abs}'",
                        meta.file_type
                    ));
                }
            }
            if is_forbidden_extension_entry(&abs, class, is_dir, sym_target.as_deref(), is_opaque)
                || sym_target
                    .as_deref()
                    .is_some_and(|t| is_symlink_to_root_or_protected_ancestor(&abs, t))
            {
                return Err(format!("archive contains forbidden {} entry '{abs}'", class.as_str()));
            }
            if ext_parent(&abs) == expected_rel_dir {
                let base = abs.rsplit('/').next().unwrap_or("");
                if base.starts_with("extension-release.") && abs != expected_rel_abs {
                    return Err(format!(
                        "archive contains mismatched extension-release file '{abs}' (expected '{expected_rel_abs}')"
                    ));
                }
            }
            if abs == expected_rel_abs {
                if meta.file_type != AbiFileType::File {
                    return Err(format!("'{expected_rel_abs}' in archive is not a regular file"));
                }
                if meta.size > abi::ext_ctl::MAX_OS_RELEASE_BYTES as u64 {
                    return Err(format!("'{expected_rel_abs}' exceeds 64 KiB limit"));
                }
                let mut ro = VfsOpenOptions::new();
                ro.read(true);
                let oref = futures::executor::block_on(cowfs_fs.open(&cred, &looked.handle, &ro))
                    .map_err(|e| format!("cannot open '{expected_rel_abs}' ({e:?})"))?;
                let mut buf = vec![0u8; meta.size as usize];
                let mut off = 0usize;
                while off < buf.len() {
                    let n = futures::executor::block_on(cowfs_fs.read_at(
                        &oref,
                        &mut buf[off..],
                        off as u64,
                    ))
                    .map_err(|e| format!("cannot read '{expected_rel_abs}' ({e:?})"))?;
                    if n == 0 {
                        break;
                    }
                    off += n;
                }
                buf.truncate(off);
                found_release = Some(buf);
            }
            if is_dir {
                if !seen_dirs.insert(looked.handle.node.ino) {
                    return Err(format!("archive contains directory cycle at '{abs}'"));
                }
                stack.push((looked.handle, abs, child_depth));
            }
        }
    }

    if found_hierarchies.is_empty() {
        return Err(format!(
            "archive contains no permitted {} hierarchy directory",
            class.as_str()
        ));
    }
    let bytes = found_release
        .ok_or_else(|| format!("archive missing required '{expected_rel_abs}'"))?;
    let rel = ExtensionRelease::parse_bytes(&bytes)
        .map_err(|e| format!("invalid '{expected_rel_abs}' in archive: {e}"))?;
    Ok((rel, has_restricted_entry))
}

#[cfg(test)]
fn verify_cowpack_extension_contents(
    raw_bytes: &[u8],
    class: DdiKind,
    slug: &str,
) -> Result<ExtensionRelease, String> {
    verify_cowpack_extension_contents_inner(raw_bytes, class, slug).map(|(rel, _)| rel)
}

fn stage_verified_cowpack_triad(
    manifest: &CatalogDdiManifestV4,
    manifest_bytes: &[u8],
    sig: &DualSignatureV4,
    delegation_bytes: Option<&[u8]>,
    raw_bytes: &[u8],
    dest_dir: &Path,
) -> Result<StagedTriadPaths, String> {
    manifest
        .validate()
        .map_err(|e| format!("invalid manifest: {e}"))?;
    validate_vpick_slug_and_version(&manifest.slug, &manifest.version)?;
    if matches!(manifest.kind, DdiKind::Sysext | DdiKind::Confext)
        && manifest.architecture.as_deref() != Some(EXPECTED_EXTENSION_ARCH)
    {
        return Err(format!(
            "extension manifest architecture must be '{EXPECTED_EXTENSION_ARCH}'"
        ));
    }
    if manifest.scope != CatalogScope::OfficialPublic && delegation_bytes.is_some() {
        return Err(
            "cold-root delegation is not permitted for private/org local triad staging".into(),
        );
    }
    let reader = Rc::new(SliceArchiveReader(Rc::new(raw_bytes.to_vec())));
    let report = futures::executor::block_on(cowfs::verify_archive_file(
        reader,
        &format!("{}_{}.raw", manifest.slug, manifest.version),
    ))
    .map_err(|e| format!("OSCOWA2 archive verification failed ({e:?})"))?;
    if !ct_eq_str(&report.root, &manifest.root_digest_sha384) {
        return Err(format!(
            "OSCOWA2 root digest '{}' disagrees with signed manifest root_digest_sha384 '{}'",
            report.root, manifest.root_digest_sha384
        ));
    }
    let has_restricted_entry = if matches!(manifest.kind, DdiKind::Sysext | DdiKind::Confext) {
        verify_cowpack_extension_contents_inner(raw_bytes, manifest.kind, &manifest.slug)?.1
    } else {
        scan_cowpack_has_restricted_entry(raw_bytes, manifest.kind, &manifest.slug)?
    };
    let raw_mode = if manifest.scope == CatalogScope::Private || has_restricted_entry {
        0o600
    } else {
        0o644
    };
    write_triad_atomic(&TriadWriteSpec {
        dest_dir,
        class: manifest.kind,
        name: &manifest.slug,
        version: &manifest.version,
        root_digest_sha384: &manifest.root_digest_sha384,
        raw_bytes,
        raw_mode,
        manifest_bytes,
        sig,
        delegation_bytes,
    })
}

fn resolve_local_build_scope_and_identity(
    scope_opt: Option<CatalogScope>,
    org: Option<&str>,
    publisher: Option<&str>,
    has_delegation: bool,
) -> Result<(CatalogScope, ResolvedPublishIdentity), String> {
    let scope = if let Some(sc) = scope_opt {
        sc
    } else if has_delegation || publisher.map(str::trim) == Some(OFFICIAL_PUBLISHER) {
        CatalogScope::OfficialPublic
    } else if let Some(o) = org.map(str::trim).filter(|s| !s.is_empty()) {
        let slug = o.strip_prefix("org:").unwrap_or(o);
        if is_personal_workspace_slug(slug) {
            CatalogScope::Private
        } else {
            CatalogScope::Org
        }
    } else if let Some(p) = publisher.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(rest) = p.strip_prefix("org:") {
            if is_personal_workspace_slug(rest) {
                CatalogScope::Private
            } else {
                CatalogScope::Org
            }
        } else {
            CatalogScope::Org
        }
    } else {
        CatalogScope::Private
    };

    let mut meta = PublishMetaArgs {
        scope: Some(scope),
        org: org.map(str::to_owned),
        publisher: publisher.map(str::to_owned),
        ..PublishMetaArgs::default()
    };
    if scope == CatalogScope::Private && meta.org.is_none() && meta.publisher.is_none() {
        meta.org = Some("personal-0".to_string());
    }
    let identity = resolve_publish_identity(&meta, scope, false)?;
    Ok((scope, identity))
}

#[allow(clippy::too_many_arguments)]
fn build_and_stage_cowpack_from_entries(
    mut entries: Vec<CowPackEntry>,
    class: DdiKind,
    name: &str,
    version: &str,
    sign_key_path: &str,
    out_dir: Option<&str>,
    scope_opt: Option<CatalogScope>,
    org: Option<&str>,
    publisher: Option<&str>,
    publisher_key_id: Option<&str>,
    key_epoch: Option<u32>,
    delegation_path: Option<&str>,
    description: Option<&str>,
    arch_override: Option<&str>,
    rel_opts: &ExtReleaseGenOpts,
    as_json: bool,
) -> Result<String, String> {
    validate_vpick_slug_and_version(name, version)?;
    let is_ext = matches!(class, DdiKind::Sysext | DdiKind::Confext);
    let ext_release_info = if is_ext {
        Some(validate_and_prepare_extension_entries(
            &mut entries,
            class,
            name,
            rel_opts,
        )?)
    } else {
        if rel_opts.any_set() {
            return Err(format!(
                "extension-release flags only apply to sysext/confext (got --class={})",
                class.as_str()
            ));
        }
        None
    };

    let (scope, identity) = resolve_local_build_scope_and_identity(
        scope_opt,
        org,
        publisher,
        delegation_path.is_some(),
    )?;
    if scope != CatalogScope::OfficialPublic && delegation_path.is_some() {
        return Err(
            "--delegation is only permitted with --scope official_public (private/org extensions forbid cold-root delegations)"
                .into(),
        );
    }

    let loaded = load_sign_bundle(sign_key_path)?;
    let pubkeys = loaded.bundle.public_keys();
    let delegation_bytes = if let Some(dp) = delegation_path {
        let bytes = read_file_capped(dp, MAX_META_FILE_BYTES)?;
        let parsed = SignedColdRootDelegationV4::parse(&bytes)
            .map_err(|e| format!("invalid delegation file '{dp}': {e}"))?;
        if parsed.delegation.dsa_kid_hex != pubkeys.dsa_kid_hex
            || parsed.delegation.slh_kid_hex != pubkeys.slh_kid_hex
        {
            return Err(
                "signing key bundle public keys do not match --delegation dsa_kid_hex/slh_kid_hex"
                    .into(),
            );
        }
        Some(bytes)
    } else {
        None
    };

    let pack_opts = CowPackOptions {
        volume_uuid: format!("{}-{name}-{version}", class.as_str()),
        ..CowPackOptions::default()
    };
    let (raw_bytes, pack_res) = pack_entries_to_cowpack_vec(&entries, &pack_opts)
        .map_err(|e| format!("failed to pack OSCOWA2 archive ({e:?})"))?;
    let root_digest_sha384 = cowfs::digest_to_hex(&pack_res.root_digest);

    let effective_kid = publisher_key_id
        .map(str::to_owned)
        .or_else(|| loaded.publisher_key_id.clone())
        .unwrap_or_else(|| pubkeys.dsa_kid_hex[..24].to_owned());
    let effective_epoch = key_epoch.or(loaded.key_epoch).unwrap_or(1);
    let architecture = if is_ext {
        if let Some(a) = arch_override
            && a != EXPECTED_EXTENSION_ARCH
        {
            return Err(format!(
                "unsupported extension --arch '{a}' (must be '{EXPECTED_EXTENSION_ARCH}')"
            ));
        }
        Some(EXPECTED_EXTENSION_ARCH.to_string())
    } else {
        Some(
            arch_override
                .unwrap_or(EXPECTED_EXTENSION_ARCH)
                .to_string(),
        )
    };
    let encryption_mode = if scope == CatalogScope::OfficialPublic {
        ENCRYPTION_MODE_PUBLIC_UNENCRYPTED.to_owned()
    } else {
        ENCRYPTION_MODE_ENCRYPTED.to_owned()
    };

    let manifest = CatalogDdiManifestV4 {
        schema_version: CATALOG_DDI_VERSION,
        publisher: identity.publisher.clone(),
        scope,
        kind: class,
        slug: name.to_string(),
        version: version.to_string(),
        publisher_key_id: effective_kid.clone(),
        key_epoch: effective_epoch,
        root_digest_sha384: root_digest_sha384.clone(),
        encryption_mode: Some(encryption_mode),
        oci_ref: None,
        volume_id: None,
        tenant: None,
        description: description.map(str::to_owned),
        architecture,
        size_bytes: Some(raw_bytes.len() as u64),
        created_at: Some(current_unix_secs()),
        release_seq: None,
    };
    manifest
        .validate()
        .map_err(|e| format!("invalid catalog manifest: {e}"))?;
    let manifest_json =
        serde_json::to_string(&manifest).map_err(|e| format!("cannot encode manifest: {e}"))?;
    let dual_sig = sign_catalog_manifest_dual(&manifest_json, &loaded.bundle)?;

    let has_restricted_entry = entries.iter().any(|e| {
        !matches!(e.kind, CowPackEntryKind::Symlink(_) | CowPackEntryKind::Whiteout)
            && is_restricted_archive_mode(matches!(e.kind, CowPackEntryKind::Directory), e.mode)
    });
    let raw_mode = if scope == CatalogScope::Private || has_restricted_entry {
        0o600
    } else {
        0o644
    };
    let dest_dir = resolve_vpick_dest_dir(class, name, out_dir)?;
    let staged = write_triad_atomic(&TriadWriteSpec {
        dest_dir: &dest_dir,
        class,
        name,
        version,
        root_digest_sha384: &root_digest_sha384,
        raw_bytes: &raw_bytes,
        raw_mode,
        manifest_bytes: manifest_json.as_bytes(),
        sig: &dual_sig,
        delegation_bytes: delegation_bytes.as_deref(),
    })?;

    if as_json {
        let out = json!({
            "class": staged.class,
            "name": staged.name,
            "version": staged.version,
            "scope": scope.as_str(),
            "publisher": identity.publisher,
            "publisher_key_id": effective_kid,
            "key_epoch": effective_epoch,
            "root_digest_sha384": staged.root_digest_sha384,
            "raw_bytes": staged.raw_bytes,
            "inode_count": pack_res.inode_count,
            "allocated_bytes": pack_res.allocated_bytes,
            "dir": staged.dir,
            "raw_path": staged.raw_path,
            "manifest_path": staged.manifest_path,
            "sig_path": staged.sig_path,
            "delegation_path": staged.delegation_path,
            "extension_release_generated": ext_release_info.as_ref().map(|(_, g)| *g),
            "extension_release": ext_release_info.as_ref().map(|(r, _)| r),
            "mldsa_kid_hex": dual_sig.mldsa.key,
            "slh_kid_hex": dual_sig.slh.key,
        });
        Ok(format!(
            "{}\n",
            serde_json::to_string_pretty(&out).unwrap_or_else(|_| "{}".into())
        ))
    } else {
        let mut msg = format!(
            "built dual-signed {} {}_{} ({} bytes, {} inodes, root={})\n  raw:      {}\n  manifest: {}\n  sig:      {}\n",
            class.as_str(),
            name,
            version,
            staged.raw_bytes,
            pack_res.inode_count,
            root_digest_sha384,
            staged.raw_path,
            staged.manifest_path,
            staged.sig_path,
        );
        if let Some(ref dp) = staged.delegation_path {
            msg.push_str(&format!("  deleg:    {dp}\n"));
        }
        Ok(msg)
    }
}

fn cmd_build_ext(
    args: &[String],
    default_class: DdiKind,
    as_json: bool,
) -> Result<String, String> {
    let sub = if default_class == DdiKind::Sysext {
        "build-sysext"
    } else {
        "build-confext"
    };
    let Some(src_dir) = args.first() else {
        return Err(format!(
            "usage: importctl {sub} <SRC_DIR> --name <NAME> --version <VER> --sign-key <BUNDLE> [OPTIONS]"
        ));
    };
    if src_dir.starts_with('-') {
        return Err(format!("expected <SRC_DIR> before flag '{src_dir}'"));
    }

    let mut class_opt: Option<DdiKind> = None;
    let mut name: Option<String> = None;
    let mut version: Option<String> = None;
    let mut sign_key: Option<String> = None;
    let mut out_dir: Option<String> = None;
    let mut scope_opt: Option<CatalogScope> = None;
    let mut org: Option<String> = None;
    let mut publisher: Option<String> = None;
    let mut publisher_key_id: Option<String> = None;
    let mut key_epoch: Option<u32> = None;
    let mut delegation_path: Option<String> = None;
    let mut description: Option<String> = None;
    let mut rel_opts = ExtReleaseGenOpts::default();

    let mut i = 1;
    while i < args.len() {
        if parse_ext_release_flag(&mut rel_opts, args, &mut i)? {
            i += 1;
            continue;
        }
        if let Some(v) = split_eq_flag(args, &mut i, "--class")? {
            set_kind_or_class(&mut class_opt, "--class", v)?;
        } else if let Some(v) = split_eq_flag(args, &mut i, "--kind")? {
            set_kind_or_class(&mut class_opt, "--kind", v)?;
        } else if let Some(v) = split_eq_flag(args, &mut i, "--name")? {
            if let Some(ref prev) = name
                && prev != v
            {
                return Err(format!("conflicting --name/--slug ('{prev}' vs '{v}')"));
            }
            name = Some(v.to_owned());
        } else if let Some(v) = split_eq_flag(args, &mut i, "--slug")? {
            if let Some(ref prev) = name
                && prev != v
            {
                return Err(format!("conflicting --name/--slug ('{prev}' vs '{v}')"));
            }
            name = Some(v.to_owned());
        } else if let Some(v) = split_eq_flag(args, &mut i, "--version")? {
            version = Some(v.to_owned());
        } else if let Some(v) = split_eq_flag(args, &mut i, "--sign-key")? {
            sign_key = Some(v.to_owned());
        } else if let Some(v) = split_eq_flag(args, &mut i, "--out")? {
            out_dir = Some(v.to_owned());
        } else if let Some(v) = split_eq_flag(args, &mut i, "--scope")? {
            scope_opt = Some(parse_scope_strict(v)?);
        } else if let Some(v) = split_eq_flag(args, &mut i, "--org")? {
            org = Some(v.to_owned());
        } else if let Some(v) = split_eq_flag(args, &mut i, "--publisher")? {
            publisher = Some(v.to_owned());
        } else if let Some(v) = split_eq_flag(args, &mut i, "--publisher-key-id")? {
            publisher_key_id = Some(v.to_owned());
        } else if let Some(v) = split_eq_flag(args, &mut i, "--key-epoch")? {
            let n = v
                .parse::<u32>()
                .map_err(|_| format!("invalid --key-epoch '{v}'"))?;
            if n == 0 {
                return Err("--key-epoch must be >= 1".into());
            }
            key_epoch = Some(n);
        } else if let Some(v) = split_eq_flag(args, &mut i, "--delegation")? {
            delegation_path = Some(v.to_owned());
        } else if let Some(v) = split_eq_flag(args, &mut i, "--description")? {
            description = Some(v.to_owned());
        } else {
            return Err(format!("{sub}: unknown option '{}'", args[i]));
        }
        i += 1;
    }

    let class = class_opt.unwrap_or(default_class);
    let _ = extension_class_of(class)?;
    let name = name.ok_or_else(|| format!("{sub} requires --name <NAME>"))?;
    let version = version.ok_or_else(|| format!("{sub} requires --version <VER>"))?;
    let sign_key = sign_key.ok_or_else(|| format!("{sub} requires --sign-key <BUNDLE>"))?;

    let entries = collect_dir_entries_for_cowpack(Path::new(src_dir), &CowPackLimits::default())?;
    build_and_stage_cowpack_from_entries(
        entries,
        class,
        &name,
        &version,
        &sign_key,
        out_dir.as_deref(),
        scope_opt,
        org.as_deref(),
        publisher.as_deref(),
        publisher_key_id.as_deref(),
        key_epoch,
        delegation_path.as_deref(),
        description.as_deref(),
        None,
        &rel_opts,
        as_json,
    )
}

#[allow(clippy::too_many_arguments)]
fn stage_tar_to_local_vpick(
    tar_path: &str,
    class: DdiKind,
    meta: &PublishMetaArgs,
    rel_opts: &ExtReleaseGenOpts,
    out_dir: Option<&str>,
    delegation_path: Option<&str>,
    max_bytes: Option<u64>,
    max_inodes: Option<usize>,
    max_entries: Option<usize>,
    strip_setuid: bool,
    rooted_symlinks: bool,
    as_json: bool,
) -> Result<String, String> {
    let name = meta
        .slug
        .as_deref()
        .ok_or("local vpick import-tar requires --slug <NAME> (or --name <NAME>)")?;
    let version = meta
        .version
        .as_deref()
        .ok_or("local vpick import-tar requires --version <VER>")?;
    let sign_key = meta
        .sign_key
        .as_deref()
        .ok_or("local vpick import-tar requires --sign-key <BUNDLE> for mandatory v4 dual signing")?;
    validate_vpick_slug_and_version(name, version)?;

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
    let mut pack_limits = CowPackLimits::default();
    if let Some(b) = max_bytes {
        pack_limits.max_total_bytes = pack_limits.max_total_bytes.min(b);
        pack_limits.max_file_bytes = pack_limits.max_file_bytes.min(b);
    }
    if let Some(n) = max_inodes {
        pack_limits.max_inodes = pack_limits.max_inodes.min(n as u64);
    }
    let raw = read_file_capped(tar_path, MAX_RAW_ARCHIVE_READ_BYTES)?;
    // Phase 4 R2 H8 + M31: parse tar / tar.gz directly into CowPackEntry records in memory
    // (no temporary world-readable staging directory!), preserving valid OCI `.wh.<name>`
    // whiteouts and `.wh..wh..opq` opaque markers while rejecting whiteouts on protected paths.
    let entries = tar_ext::read_extension_tar_entries(&raw, class, &opts, &pack_limits)?;
    build_and_stage_cowpack_from_entries(
        entries,
        class,
        name,
        version,
        sign_key,
        out_dir,
        meta.scope,
        meta.org.as_deref(),
        meta.publisher.as_deref(),
        meta.publisher_key_id.as_deref(),
        meta.key_epoch,
        delegation_path,
        meta.description.as_deref(),
        meta.arch.as_deref(),
        rel_opts,
        as_json,
    )
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct LocalImageInfo {
    class: String,
    name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    version: Option<String>,
    source_dir: String,
    path: String,
    size_bytes: u64,
    has_manifest: bool,
    has_signature: bool,
    has_delegation: bool,
}

fn is_regular_file_nofollow(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
}

fn companion_flags(raw_path: &Path) -> (bool, bool, bool) {
    let Some(stem) = raw_path
        .file_name()
        .and_then(|n| n.to_str())
        .and_then(|s| s.strip_suffix(".raw"))
    else {
        return (false, false, false);
    };
    let manifest = is_regular_file_nofollow(&raw_path.with_file_name(format!("{stem}.manifest.json")));
    let sig = is_regular_file_nofollow(&raw_path.with_file_name(format!("{stem}.sig.json")));
    let deleg = is_regular_file_nofollow(&raw_path.with_file_name(format!("{stem}.delegation.json")));
    (manifest, sig, deleg)
}

fn scan_vpick_store_dir(class: DdiKind, dir: &Path, out: &mut Vec<LocalImageInfo>) {
    let Ok(dir_meta) = fs::symlink_metadata(dir) else {
        return;
    };
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    let mut names: Vec<(String, PathBuf)> = rd
        .filter_map(Result::ok)
        .filter_map(|e| e.file_name().to_str().map(|s| (s.to_owned(), e.path())))
        .filter(|(n, _)| !n.starts_with('.'))
        .collect();
    names.sort_by(|a, b| a.0.cmp(&b.0));

    let source_dir = dir.to_string_lossy().into_owned();
    for (entry_name, entry_path) in names {
        let Ok(meta) = fs::symlink_metadata(&entry_path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir()
            && let Some(slug) = entry_name.strip_suffix(".v")
            && valid_ext_selector_slug(slug)
            && let Ok(sub_rd) = fs::read_dir(&entry_path)
        {
            let mut sub_items: Vec<(String, PathBuf, u64)> = Vec::new();
            for se in sub_rd.filter_map(Result::ok) {
                let Some(fname) = se.file_name().to_str().map(str::to_owned) else {
                    continue;
                };
                if fname.starts_with('.') {
                    continue;
                }
                let sp = se.path();
                let Ok(smeta) = fs::symlink_metadata(&sp) else {
                    continue;
                };
                if smeta.file_type().is_symlink() || !smeta.is_file() {
                    continue;
                }
                if let Some(ver) = parse_vpick_filename(&fname, slug) {
                    sub_items.push((ver, sp, smeta.len()));
                }
            }
            sub_items.sort_by(|a, b| {
                compare_vpick_version(&b.0, &a.0).then_with(|| a.1.cmp(&b.1))
            });
            for (ver, sp, size_bytes) in sub_items {
                let (has_manifest, has_signature, has_delegation) = companion_flags(&sp);
                out.push(LocalImageInfo {
                    class: class.as_str().to_string(),
                    name: slug.to_string(),
                    version: (!ver.is_empty()).then_some(ver),
                    source_dir: source_dir.clone(),
                    path: sp.to_string_lossy().into_owned(),
                    size_bytes,
                    has_manifest,
                    has_signature,
                    has_delegation,
                });
            }
        } else if meta.is_file() {
            if let Some(slug) = entry_name.strip_suffix(".raw") {
                let (has_manifest, has_signature, has_delegation) = companion_flags(&entry_path);
                if valid_ext_selector_slug(slug) {
                    out.push(LocalImageInfo {
                        class: class.as_str().to_string(),
                        name: slug.to_string(),
                        version: None,
                        source_dir: source_dir.clone(),
                        path: entry_path.to_string_lossy().into_owned(),
                        size_bytes: meta.len(),
                        has_manifest,
                        has_signature,
                        has_delegation,
                    });
                } else if let Some((base_slug, _)) = slug.split_once('_')
                    && let Some(ver) = parse_vpick_filename(&entry_name, base_slug)
                {
                    out.push(LocalImageInfo {
                        class: class.as_str().to_string(),
                        name: base_slug.to_string(),
                        version: (!ver.is_empty()).then_some(ver),
                        source_dir: source_dir.clone(),
                        path: entry_path.to_string_lossy().into_owned(),
                        size_bytes: meta.len(),
                        has_manifest,
                        has_signature,
                        has_delegation,
                    });
                }
            } else if class == DdiKind::Boot
                && (entry_name.starts_with("vmlinuz-") || entry_name.starts_with("initramfs-"))
            {
                let has_sig = is_regular_file_nofollow(
                    &entry_path.with_file_name(format!("{entry_name}.sig.json")),
                );
                out.push(LocalImageInfo {
                    class: class.as_str().to_string(),
                    name: entry_name,
                    version: None,
                    source_dir: source_dir.clone(),
                    path: entry_path.to_string_lossy().into_owned(),
                    size_bytes: meta.len(),
                    has_manifest: false,
                    has_signature: has_sig,
                    has_delegation: false,
                });
            }
        }
    }
}

fn scan_home_store_dir(dir: &Path, out: &mut Vec<LocalImageInfo>) {
    let Ok(dir_meta) = fs::symlink_metadata(dir) else {
        return;
    };
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    let mut items: Vec<(String, PathBuf, u64)> = Vec::new();
    for entry in rd.filter_map(Result::ok) {
        let Some(fname) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        let Some(user) = fname.strip_suffix(".home") else {
            continue;
        };
        if !valid_homed_username(user) {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        items.push((user.to_string(), path, meta.len()));
    }
    items.sort_by(|a, b| a.0.cmp(&b.0));
    let source_dir = dir.to_string_lossy().into_owned();
    for (user, path, size_bytes) in items {
        out.push(LocalImageInfo {
            class: DdiKind::Home.as_str().to_string(),
            name: user,
            version: None,
            source_dir: source_dir.clone(),
            path: path.to_string_lossy().into_owned(),
            size_bytes,
            has_manifest: false,
            has_signature: false,
            has_delegation: false,
        });
    }
}

fn list_local_images_in(specs: &[(DdiKind, Vec<PathBuf>)]) -> Vec<LocalImageInfo> {
    let mut out = Vec::new();
    for (class, dirs) in specs {
        for dir in dirs {
            if *class == DdiKind::Home {
                scan_home_store_dir(dir, &mut out);
            } else {
                scan_vpick_store_dir(*class, dir, &mut out);
            }
        }
    }
    out
}

fn cmd_list_images(args: &[String], as_json: bool) -> Result<String, String> {
    let mut class_filter: Option<DdiKind> = None;
    let mut i = 0;
    while i < args.len() {
        if let Some(v) = split_eq_flag(args, &mut i, "--class")? {
            set_kind_or_class(&mut class_filter, "--class", v)?;
        } else if let Some(v) = split_eq_flag(args, &mut i, "--kind")? {
            set_kind_or_class(&mut class_filter, "--kind", v)?;
        } else {
            return Err(format!("list-images: unknown option '{}'", args[i]));
        }
        i += 1;
    }

    let classes: Vec<DdiKind> = match class_filter {
        Some(c) => vec![c],
        None => vec![
            DdiKind::Sysext,
            DdiKind::Confext,
            DdiKind::App,
            DdiKind::Rootfs,
            DdiKind::Boot,
            DdiKind::Home,
        ],
    };
    let specs: Vec<(DdiKind, Vec<PathBuf>)> = classes
        .into_iter()
        .map(|c| {
            (
                c,
                search_dirs_for_class(c)
                    .iter()
                    .map(PathBuf::from)
                    .collect(),
            )
        })
        .collect();
    let images = list_local_images_in(&specs);
    if as_json {
        let out = json!({ "images": images });
        Ok(format!(
            "{}\n",
            serde_json::to_string_pretty(&out).unwrap_or_else(|_| "{}".into())
        ))
    } else if images.is_empty() {
        Ok("(no local images found)\n".into())
    } else {
        let mut out = String::new();
        for img in &images {
            let ver = img.version.as_deref().unwrap_or("-");
            let triad = if img.class == "home" {
                "luks2"
            } else if img.has_manifest && img.has_signature {
                "signed"
            } else {
                "unsigned"
            };
            out.push_str(&format!(
                "{}\t{}\t{}\t{}\t{}B\t{}\n",
                img.class, img.name, ver, triad, img.size_bytes, img.path
            ));
        }
        Ok(out)
    }
}

fn unlink_regular_nofollow(path: &Path, removed: &mut Vec<String>) -> Result<bool, String> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "ELOOP: refusing to follow or remove symlink '{}'",
                    path.display()
                ));
            }
            if !meta.is_file() {
                return Err(format!(
                    "refusing to unlink non-regular file '{}'",
                    path.display()
                ));
            }
            fs::remove_file(path)
                .map_err(|e| format!("cannot remove '{}': {e}", path.display()))?;
            removed.push(path.to_string_lossy().into_owned());
            Ok(true)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("cannot stat '{}': {e}", path.display())),
    }
}

fn remove_triad_for_raw(raw_path: &Path, removed: &mut Vec<String>) -> Result<(), String> {
    let fname = raw_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("invalid raw path '{}'", raw_path.display()))?;
    let stem = fname
        .strip_suffix(".raw")
        .ok_or_else(|| format!("expected .raw filename, got '{fname}'"))?;
    unlink_regular_nofollow(raw_path, removed)?;
    for suffix in [".manifest.json", ".sig.json", ".delegation.json"] {
        let sibling = raw_path.with_file_name(format!("{stem}{suffix}"));
        let _ = unlink_regular_nofollow(&sibling, removed)?;
    }
    Ok(())
}

fn normalize_path_lexical(path: &Path) -> PathBuf {
    use std::path::Component;
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(path)
    } else {
        path.to_path_buf()
    };
    let mut out = PathBuf::new();
    for comp in abs.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !matches!(
                    out.components().next_back(),
                    None | Some(Component::RootDir | Component::Prefix(_))
                ) {
                    out.pop();
                }
            }
            Component::Normal(s) => out.push(s),
        }
    }
    out
}

/// Phase 4 R4 (`R3-M12`) + R5 (`R4-H6`): Canonicalize/normalize `--class=home` store directories
/// before deciding whether removal targets managed `/home` (catching `/home/`, `/./home`,
/// `/var/../home`, and symlinks pointing to `/home`) without ever falling through to lexical
/// comparison when both paths canonicalize to different targets or when `..` traverses a symlink
/// or missing component (`--dir /home/symlink_to_staging/..` or `--dir /home/missing/..`).
fn is_managed_home_dir(store_dir: &Path, default_home_dir: &Path) -> bool {
    match (
        fs::canonicalize(store_dir),
        fs::canonicalize(default_home_dir),
    ) {
        (Ok(c_store), Ok(c_def)) => c_store == c_def,
        // If one side exists and canonicalizes while the other fails (missing component, dangling
        // symlink, `..` over a missing/symlink component, etc.), never match managed `/home`.
        (Err(_), Ok(_)) | (Ok(_), Err(_)) => false,
        // Neither path exists on disk yet: only compare simple `.` / trailing-slash spellings;
        // never lexically collapse `..` over unverified or missing components.
        (Err(_), Err(_)) => {
            let has_parent_dir = |p: &Path| {
                p.components()
                    .any(|c| matches!(c, std::path::Component::ParentDir))
            };
            if has_parent_dir(store_dir) || has_parent_dir(default_home_dir) {
                return false;
            }
            normalize_path_lexical(store_dir) == normalize_path_lexical(default_home_dir)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn remove_local_image_with<F, H, R>(
    class: DdiKind,
    name: &str,
    version: Option<&str>,
    all: bool,
    store_dir: &Path,
    managed_home: bool,
    mut query_ext_status: F,
    mut query_homed_list: H,
    mut remove_homed: R,
) -> Result<(Vec<String>, bool), String>
where
    F: FnMut(ExtensionClass) -> io::Result<ExtStatusResp>,
    H: FnMut() -> io::Result<HomedListResp>,
    R: FnMut(&HomedRemoveReq) -> io::Result<HomedRemoveResp>,
{
    if version.is_some() && all {
        return Err("--version and --all are mutually exclusive".into());
    }
    if class == DdiKind::Home {
        if !valid_homed_username(name) {
            return Err(format!("invalid or reserved homed username '{name}'"));
        }
        if version.is_some() {
            return Err("--version is not applicable to --class=home".into());
        }
    } else {
        if !valid_ext_selector_slug(name) {
            return Err(format!(
                "invalid image name '{name}' (zero path traversal permitted)"
            ));
        }
        if let Some(v) = version {
            validate_vpick_slug_and_version(name, v)?;
        }
    }

    // Fail closed if the extension is currently merged (or if `/dev/ext-ctl` status cannot confirm
    // unmerged state).
    if matches!(class, DdiKind::Sysext | DdiKind::Confext) {
        let ext_class = extension_class_of(class)?;
        let status = query_ext_status(ext_class).map_err(|e| {
            format!(
                "cannot verify active {} status via /dev/ext-ctl (failing closed): {e}",
                ext_class.as_str()
            )
        })?;
        for active in &status.active {
            if active.name == name {
                let busy = match version {
                    Some(v) => active.version == v,
                    None => true,
                };
                if busy {
                    return Err(format!(
                        "EBUSY: {} '{}' (version '{}') is currently merged; run 'systemd-{} unmerge' or 'refresh' first",
                        ext_class.as_str(),
                        name,
                        active.version,
                        ext_class.as_str(),
                    ));
                }
            }
        }
    }

    // Phase 4 R3 (R2-M36) + R4 (R3-M12): For managed `--class=home` (default `/home`, including
    // alternate spellings like `/home/`, `/./home`, `/var/../home`, or symlinks to `/home`), route
    // removal atomically through `HOMED_IOC_REMOVE` under the kernel's `op_lock` (no
    // `HOMED_IOC_LIST` + `unlink` race window). For non-default `--dir <DIR>`, fail closed against
    // `HOMED_IOC_LIST` before unlinking the staging image.
    let effective_managed_home = class == DdiKind::Home
        && (managed_home
            || is_managed_home_dir(store_dir, Path::new(default_writable_store_dir(DdiKind::Home))));
    if class == DdiKind::Home && effective_managed_home {
        let resp = remove_homed(&HomedRemoveReq {
            user_name: name.to_owned(),
            purge_storage: true,
        })
        .map_err(|e| {
            if os_posix::errno_of(&e) == Some(Errno::EBUSY) || e.to_string().contains("EBUSY") {
                format!(
                    "EBUSY: home '{}' is currently active/mounted; run 'homectl deactivate {}' first ({e})",
                    name, name
                )
            } else {
                format!(
                    "cannot remove managed home '{}' via /dev/homed-ctl (failing closed): {e}",
                    name
                )
            }
        })?;
        let removed = if resp.removed_storage {
            vec![store_dir.join(format!("{name}.home")).to_string_lossy().into_owned()]
        } else {
            vec![format!("homed:{name}")]
        };
        return Ok((removed, false));
    }

    if class == DdiKind::Home {
        let listed = query_homed_list().map_err(|e| {
            format!(
                "cannot verify active homed session status via /dev/homed-ctl (failing closed): {e}"
            )
        })?;
        if let Some(active) = listed
            .users
            .iter()
            .find(|u| u.user_name == name && u.state == HomedUserState::Active)
        {
            return Err(format!(
                "EBUSY: home '{}' (uid {}) is currently active/mounted; run 'homectl deactivate {}' or 'homectl remove {} --purge' first",
                name, active.uid, name, name
            ));
        }
    }

    let store_meta = fs::symlink_metadata(store_dir)
        .map_err(|e| format!("cannot access store '{}': {e}", store_dir.display()))?;
    if store_meta.file_type().is_symlink() || !store_meta.is_dir() {
        return Err(format!(
            "ELOOP: store '{}' is a symlink or not a directory",
            store_dir.display()
        ));
    }

    let mut removed = Vec::new();
    if class == DdiKind::Home {
        let home_img = store_dir.join(format!("{name}.home"));
        if !unlink_regular_nofollow(&home_img, &mut removed)? {
            return Err(format!(
                "home image '{}' not found in '{}'",
                name,
                store_dir.display()
            ));
        }
        return Ok((removed, false));
    }

    let vdir = store_dir.join(format!("{name}.v"));
    let flat_raw = store_dir.join(format!("{name}.raw"));
    let mut candidates: Vec<(Option<String>, PathBuf)> = Vec::new();

    if let Ok(fm) = fs::symlink_metadata(&flat_raw) {
        if fm.file_type().is_symlink() {
            return Err(format!(
                "ELOOP: refusing to follow symlink '{}'",
                flat_raw.display()
            ));
        }
        if fm.is_file() {
            candidates.push((None, flat_raw));
        }
    }

    // M27: Also discover flat versioned `<name>_<version>.raw` artifacts in `store_dir` (e.g.
    // staged via `--out <DIR>`), rejecting symlinks with `ELOOP`.
    let flat_prefix = format!("{name}_");
    let store_rd = fs::read_dir(store_dir)
        .map_err(|e| format!("cannot read '{}': {e}", store_dir.display()))?;
    for entry in store_rd {
        let entry = entry.map_err(|e| format!("read_dir error: {e}"))?;
        let Some(fname) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if !fname.starts_with(&flat_prefix) || !fname.ends_with(".raw") {
            continue;
        }
        let p = entry.path();
        let em = fs::symlink_metadata(&p)
            .map_err(|e| format!("cannot stat '{}': {e}", p.display()))?;
        if em.file_type().is_symlink() {
            return Err(format!("ELOOP: refusing symlink '{}'", p.display()));
        }
        if em.is_file()
            && let Some(ver) = parse_vpick_filename(&fname, name)
        {
            candidates.push(((!ver.is_empty()).then_some(ver), p));
        }
    }

    let mut vdir_present = false;
    match fs::symlink_metadata(&vdir) {
        Ok(vm) => {
            if vm.file_type().is_symlink() {
                return Err(format!(
                    "ELOOP: refusing to follow symlink directory '{}'",
                    vdir.display()
                ));
            }
            if !vm.is_dir() {
                return Err(format!("'{}' is not a directory", vdir.display()));
            }
            vdir_present = true;
            let rd = fs::read_dir(&vdir)
                .map_err(|e| format!("cannot read '{}': {e}", vdir.display()))?;
            for entry in rd {
                let entry = entry.map_err(|e| format!("read_dir error: {e}"))?;
                let Some(fname) = entry.file_name().to_str().map(str::to_owned) else {
                    continue;
                };
                if fname.starts_with('.') {
                    continue;
                }
                let p = entry.path();
                let em = fs::symlink_metadata(&p)
                    .map_err(|e| format!("cannot stat '{}': {e}", p.display()))?;
                if em.file_type().is_symlink() {
                    return Err(format!("ELOOP: refusing symlink '{}'", p.display()));
                }
                if em.is_file()
                    && let Some(ver) = parse_vpick_filename(&fname, name)
                {
                    candidates.push(((!ver.is_empty()).then_some(ver), p));
                }
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("cannot stat '{}': {e}", vdir.display())),
    }

    let targets: Vec<PathBuf> = if let Some(want_ver) = version {
        candidates
            .into_iter()
            .filter(|(v, _)| v.as_deref() == Some(want_ver))
            .map(|(_, p)| p)
            .collect()
    } else if all || candidates.len() <= 1 {
        candidates.into_iter().map(|(_, p)| p).collect()
    } else {
        let vers: Vec<String> = candidates
            .iter()
            .map(|(v, _)| v.clone().unwrap_or_else(|| "<flat>".to_string()))
            .collect();
        return Err(format!(
            "multiple versions of '{}' exist ({}); pass --version <VER> or --all",
            name,
            vers.join(", ")
        ));
    };

    if targets.is_empty() {
        return Err(match version {
            Some(v) => format!(
                "{} '{}' version '{v}' not found in '{}'",
                class.as_str(),
                name,
                store_dir.display()
            ),
            None => format!(
                "{} '{}' not found in '{}'",
                class.as_str(),
                name,
                store_dir.display()
            ),
        });
    }

    for raw_path in targets {
        remove_triad_for_raw(&raw_path, &mut removed)?;
    }

    let mut removed_dir = false;
    if vdir_present
        && let Ok(mut rd) = fs::read_dir(&vdir)
        && rd.next().is_none()
    {
        fs::remove_dir(&vdir)
            .map_err(|e| format!("cannot remove empty directory '{}': {e}", vdir.display()))?;
        removed_dir = true;
    }

    Ok((removed, removed_dir))
}

fn cmd_remove(args: &[String], as_json: bool) -> Result<String, String> {
    let Some(name) = args.first() else {
        return Err(
            "usage: importctl remove <NAME> --class=<rootfs|boot|sysext|confext|home> [--version <VER> | --all] [--dir <DIR>] [--json]"
                .into(),
        );
    };
    if name.starts_with('-') {
        return Err(format!("expected image <NAME> before flag '{name}'"));
    }

    let mut class_opt: Option<DdiKind> = None;
    let mut version: Option<String> = None;
    let mut all = false;
    let mut custom_dir: Option<String> = None;
    let mut i = 1;
    while i < args.len() {
        if let Some(v) = split_eq_flag(args, &mut i, "--class")? {
            set_kind_or_class(&mut class_opt, "--class", v)?;
        } else if let Some(v) = split_eq_flag(args, &mut i, "--kind")? {
            set_kind_or_class(&mut class_opt, "--kind", v)?;
        } else if let Some(v) = split_eq_flag(args, &mut i, "--version")? {
            version = Some(v.to_owned());
        } else if let Some(v) = split_eq_flag(args, &mut i, "--dir")? {
            custom_dir = Some(v.to_owned());
        } else if args[i] == "--all" {
            all = true;
        } else {
            return Err(format!("remove: unknown option '{}'", args[i]));
        }
        i += 1;
    }

    let class = class_opt
        .ok_or("remove requires --class <rootfs|boot|sysext|confext|home>")?;
    let store_dir = PathBuf::from(
        custom_dir
            .as_deref()
            .unwrap_or_else(|| default_writable_store_dir(class)),
    );
    let managed_home = class == DdiKind::Home
        && (custom_dir.is_none()
            || is_managed_home_dir(&store_dir, Path::new(default_writable_store_dir(DdiKind::Home))));
    let (removed_files, removed_vdir) = remove_local_image_with(
        class,
        name,
        version.as_deref(),
        all,
        &store_dir,
        managed_home,
        os_utilities::sysext::query_status,
        || OsHomedBackend::new().list(&HomedListReq {}),
        |req| OsHomedBackend::new().remove(req),
    )?;

    if as_json {
        let out = json!({
            "class": class.as_str(),
            "name": name,
            "version": version,
            "all": all,
            "removed_files": removed_files,
            "removed_vdir": removed_vdir,
        });
        Ok(format!(
            "{}\n",
            serde_json::to_string_pretty(&out).unwrap_or_else(|_| "{}".into())
        ))
    } else {
        let mut msg = format!(
            "removed {} file(s) for {} '{}'\n",
            removed_files.len(),
            class.as_str(),
            name
        );
        if removed_vdir {
            msg.push_str(&format!("removed empty directory {}/{name}.v\n", store_dir.display()));
        }
        Ok(msg)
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
        "build-confext" => cmd_build_ext(&rest[1..], DdiKind::Confext, as_json),
        "build-sysext" => cmd_build_ext(&rest[1..], DdiKind::Sysext, as_json),
        "list-images" => cmd_list_images(&rest[1..], as_json),
        "remove" => cmd_remove(&rest[1..], as_json),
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

        let item_body = json!({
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
        });
        let pins_body = json!({
            "pins": [{
                "publisher_key_id": "pk-acme-1",
                "subject_org_id": "org:acme",
                "ml_dsa_87_pk_b64": good_pin_ml,
                "slh_dsa_sha2_256s_pk_b64": good_pin_slh,
                "revoked_at": null
            }]
        });
        let pulled = with_mock(
            {
                let item_body = item_body.clone();
                let pins_body = pins_body.clone();
                move |method, path, _body| match (method, path) {
                    ("GET", p) if p.starts_with("/api/cloud/catalog/") => Ok(CloudApiIoctlResp {
                        status: 200,
                        body: item_body.clone(),
                    }),
                    ("GET", "/api/cloud/trust/publisher-pins") => Ok(CloudApiIoctlResp {
                        status: 200,
                        body: pins_body.clone(),
                    }),
                    _ => Err(format!("unexpected call {method} {path}")),
                }
            },
            || run_inner(&sv(&["pull-oci", "ddi:acme:my-rootfs:1.0.0", "--verify-pins", "--json"])),
        )
        .unwrap();
        let pv: Value = serde_json::from_str(&pulled).unwrap();
        assert_eq!(pv["verified"], true);

        // R2-M31: `pull-oci --class=<CLASS>` without `--raw-file` and without `archive_b64`
        // MUST fail non-zero instead of exiting 0 with `"staged": null`.
        let (m31_err, m31_code) = with_mock(
            move |method, path, _body| match (method, path) {
                ("GET", p) if p.starts_with("/api/cloud/catalog/") => Ok(CloudApiIoctlResp {
                    status: 200,
                    body: item_body.clone(),
                }),
                ("GET", "/api/cloud/trust/publisher-pins") => Ok(CloudApiIoctlResp {
                    status: 200,
                    body: pins_body.clone(),
                }),
                _ => Err(format!("unexpected call {method} {path}")),
            },
            || {
                run_inner(&sv(&[
                    "pull-oci",
                    "ddi:acme:my-rootfs:1.0.0",
                    "--verify-pins",
                    "--class=rootfs",
                    "--json",
                ]))
            },
        )
        .unwrap_err();
        assert_ne!(m31_code, 0);
        assert!(
            m31_err.contains("archive_b64"),
            "R2-M31 expected archive_b64 error, got: {m31_err}"
        );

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
            release_seq: None,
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
                Call::FstatAt { .. } => Err(abi::Error::from(Errno::ENOTDIR)),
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
                    // R5-H19: verified target workspace tenant MUST reach both push & attach ioctls!
                    assert_eq!(req.tenant.as_deref(), Some("org-acme"));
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
                Call::FstatAt { .. } => Err(abi::Error::from(Errno::ENOTDIR)),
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
                Call::FstatAt { .. } => Err(abi::Error::from(Errno::ENOTDIR)),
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

        // 3. R4-H10 / R4-H13 / R5-H8: `stage-official-volume` subcommand emits exact `#1213`
        //    signed-coordinate JSON schema (no `ttl_secs`, mandatory `expected_root_sha384`,
        //    `revision`, `expires_at_ms`, and dual ML-DSA-87 + SLH-DSA-SHA2-256s signature over
        //    canonical 8-field `os.catalog.official.stage.v4` transcript).
        let head_stage = head.clone();
        let cat_pks = cat_bundle.public_keys();
        let stage_out = with_mock(
            move |method, path, body| {
                assert_eq!(method, "POST");
                assert_eq!(path, "/api/cloud/catalog/stage-official-volume");
                let b = body.unwrap();
                assert_eq!(b["volume_id"], "vol-official-fresh");
                assert_eq!(b["tenant"], "org-personal-0");
                assert_eq!(b["delegation_id"], "del-2026-01");
                assert_eq!(b["expected_root_sha384"], head_stage);
                assert_eq!(b["revision"], 1);
                assert!(b.get("ttl_secs").is_none(), "ttl_secs must not be sent: {b}");
                let exp_ms = b["expires_at_ms"].as_u64().expect("expires_at_ms u64");
                let mldsa_raw = URL_SAFE_NO_PAD
                    .decode(b["mldsa_sig_b64"].as_str().expect("mldsa_sig_b64"))
                    .expect("valid b64url mldsa");
                let slh_raw = URL_SAFE_NO_PAD
                    .decode(b["slh_sig_b64"].as_str().expect("slh_sig_b64"))
                    .expect("valid b64url slh");
                assert_eq!(mldsa_raw.len(), ML_DSA_87_SIG_LEN);
                assert_eq!(slh_raw.len(), SLH_DSA_SHA2_256S_SIG_LEN);
                // Independently assemble exact `u32_be(8) || (u32_be(len) || field)*` transcript.
                let fields: [&[u8]; 8] = [
                    b"os.catalog.official.stage.v4",
                    b"4",
                    b"org-personal-0",
                    b"vol-official-fresh",
                    head_stage.as_bytes(),
                    b"del-2026-01",
                    &1u64.to_be_bytes(),
                    &exp_ms.to_be_bytes(),
                ];
                let mut raw_tx = Vec::new();
                raw_tx.extend_from_slice(&8u32.to_be_bytes());
                for f in fields {
                    raw_tx.extend_from_slice(&(f.len() as u32).to_be_bytes());
                    raw_tx.extend_from_slice(f);
                }
                assert!(
                    pqc_auth::publisher_key::verify_dual_with_publisher_keys_ctx(
                        &cat_pks.ml_dsa_87_pk,
                        &cat_pks.slh_dsa_sha2_256s_pk,
                        &raw_tx,
                        b"os.catalog.official.stage.v4",
                        &mldsa_raw,
                        &slh_raw,
                    ),
                    "os.catalog.official.stage.v4 dual signature must verify against publisher keys"
                );
                Ok(CloudApiIoctlResp {
                    status: 200,
                    body: json!({
                        "ok": true,
                        "tenant": "org-personal-0",
                        "volume_id": "vol-official-fresh",
                        "delegation_id": "del-2026-01",
                        "expected_root_sha384": head_stage,
                        "revision": 1,
                        "expires_at_ms": exp_ms,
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
                    "--revision",
                    "1",
                    "--sign-key",
                    cat_path.to_str().unwrap(),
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
        assert_eq!(stage_json["revision"], 1);
        // Reject out-of-range TTL, zero revision, empty delegation, empty/zero root, sr_* volume,
        // `..`, wrong tenant, and both ttl_secs + expires_at_ms simultaneously.
        assert!(
            stage_official_public_volume(
                "v",
                None,
                "d",
                None,
                None,
                &head,
                1,
                Some(30),
                None,
                &cat_bundle,
            )
            .is_err()
        );
        assert!(
            stage_official_public_volume(
                "v",
                None,
                "d",
                None,
                None,
                &head,
                0,
                Some(600),
                None,
                &cat_bundle,
            )
            .is_err()
        );
        assert!(
            stage_official_public_volume(
                "v",
                None,
                "",
                None,
                None,
                &head,
                1,
                Some(600),
                None,
                &cat_bundle,
            )
            .is_err()
        );
        assert!(
            stage_official_public_volume(
                "v",
                None,
                "d",
                None,
                None,
                &"00".repeat(48),
                1,
                Some(600),
                None,
                &cat_bundle,
            )
            .is_err()
        );
        assert!(
            stage_official_public_volume(
                "sr_sysroot",
                None,
                "d",
                None,
                None,
                &head,
                1,
                Some(600),
                None,
                &cat_bundle,
            )
            .is_err()
        );
        assert!(
            stage_official_public_volume(
                "..",
                None,
                "d",
                None,
                None,
                &head,
                1,
                Some(600),
                None,
                &cat_bundle,
            )
            .is_err()
        );
        assert!(
            stage_official_public_volume(
                "v",
                Some("org-acme"),
                "d",
                None,
                None,
                &head,
                1,
                Some(600),
                None,
                &cat_bundle,
            )
            .is_err()
        );
        assert!(
            stage_official_public_volume(
                "v",
                None,
                "d",
                None,
                None,
                &head,
                1,
                Some(600),
                Some(current_unix_ms() + 600_000),
                &cat_bundle,
            )
            .is_err()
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
                    None,
                    &pushed_receipt,
                    Some("vol-official-1".into()),
                    Some("org-personal-0".into()),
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
                    assert_eq!(req.tenant.as_deref(), Some("org-personal-0"));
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
                    None,
                    &pushed_receipt,
                    Some("vol-official-1".into()),
                    Some("org-personal-0".into()),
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

    #[test]
    fn r5_h8_h16_h18_h19_cli_security_closures() {
        use abi::contract::{Durability, WriterModel};
        use std::sync::{
            Arc, Mutex,
            atomic::{AtomicUsize, Ordering},
        };

        let base = std::env::temp_dir().join(format!("importctl-r5-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let mnt_dir = base.join("mnt-cowfs");
        fs::create_dir_all(&mnt_dir).unwrap();

        let pub_bundle = PublisherKeyBundle::generate().unwrap();
        let rel_bundle = PublisherKeyBundle::generate().unwrap();
        let root_bundle = PublisherKeyBundle::generate().unwrap();
        let rel_pks = rel_bundle.public_keys();
        let root_pks = root_bundle.public_keys();
        let pub_key_path = base.join("pub.key.json");
        let rel_key_path = base.join("rel.key");
        fs::write(
            &pub_key_path,
            serde_json::to_vec(&json!({
                "publisher_key_id": "pk-r5",
                "key_epoch": 1,
                "offline_bundle_b64": URL_SAFE_NO_PAD.encode(pub_bundle.to_bytes().as_slice()),
            }))
            .unwrap(),
        )
        .unwrap();
        fs::write(&rel_key_path, URL_SAFE_NO_PAD.encode(rel_bundle.to_bytes())).unwrap();
        let mut trust = Trust::default();
        trust.add_root_mldsa_key(&root_pks.ml_dsa_87_pk).unwrap();
        trust.add_root_slh_key(&root_pks.slh_dsa_sha2_256s_pk).unwrap();
        trust.add_release_key(&rel_pks.ml_dsa_87_pk).unwrap();
        trust.add_release_slh_key(&rel_pks.slh_dsa_sha2_256s_pk).unwrap();
        let trust_bytes = serde_json::to_vec(&trust).unwrap();
        let trust_sha = sha384_hex_local(&trust_bytes);
        let trust_path = base.join("os.trust.json");
        fs::write(&trust_path, &trust_bytes).unwrap();

        let root_a = "1a".repeat(48);
        let root_b = "2b".repeat(48);
        let fake_manifest =
            br#"{"schemaVersion":2,"artifactType":"application/vnd.os.cowfs.snapshot.v1"}"#;
        let fake_digest = cowfs::oci_sha256(fake_manifest).to_prefixed();
        let fake_manifest_b64 = BASE64_STD.encode(fake_manifest);
        let ref_sig_digest = format!("sha256:{}", "cc".repeat(32));

        let mk_info = |vol: &str, root: &str| {
            serde_json::to_value(CowfsInfoResp {
                snapshot: None,
                format_version: 2,
                volume: vol.into(),
                root: root.into(),
                incarnation: 1,
                fence: 1,
                epoch: 2,
                writer_model: WriterModel::Fenced,
                durability: Durability::FencedCommit,
                read_only: true,
                parent_volume: None,
            })
            .unwrap()
        };
        let mk_fsck = |vol: &str, root: &str| {
            serde_json::to_value(CowfsFsckResp {
                ok: true,
                volume: vol.into(),
                format_version: 2,
                epoch: 2,
                root: root.into(),
                subvols_checked: 1,
                nodes_verified: 4,
                extents_verified: 2,
                packs_verified: 1,
                orphan_inodes: 0,
                errors: Vec::new(),
            })
            .unwrap()
        };

        // 1. R5-H16: Volume-backed `push-snapshot --oci-ref --tenant` (WITHOUT `--root-sha384`)
        //    pins `expected_root_sha384 = Some(resolved_root)` and rejects drifted push receipt
        //    BEFORE calling `sign_and_attach_oci_signature_referrer` (0 attach calls!).
        let push_calls = Arc::new(AtomicUsize::new(0));
        let push_calls_c = push_calls.clone();
        let ra = root_a.clone();
        let rb = root_b.clone();
        let fd_dig = fake_digest.clone();
        let fmb = fake_manifest_b64.clone();
        let ra_api = root_a.clone();
        let (drift_err, _) = with_mock_batch(
            move |call| match call {
                Call::Open { .. } => Ok(json!({ "fd": 21 })),
                Call::FstatAt { .. } => Err(abi::Error::from(Errno::ENOTDIR)),
                Call::Ioctl { request, .. } if *request == cowfs_ioctl::COWFS_IOC_FSCK => {
                    Ok(mk_fsck("vol-acme", &ra))
                }
                Call::Ioctl { request, arg, .. } if *request == cowfs_ioctl::COWFS_IOC_OCI_PUSH => {
                    let req: CowfsOciPushReq = serde_json::from_value(arg.clone()).unwrap();
                    let n = push_calls_c.fetch_add(1, Ordering::SeqCst);
                    assert_eq!(n, 0, "must NOT call attach_signature after receipt root mismatch");
                    assert!(req.attach_signature.is_none());
                    assert_eq!(req.expected_root_sha384.as_deref(), Some(ra.as_str()));
                    assert_eq!(req.tenant.as_deref(), Some("org-acme"));
                    Ok(serde_json::to_value(CowfsOciPushResp {
                        repo: "acme/app".into(),
                        reference: "1.0.0".into(),
                        manifest_digest: fd_dig.clone(),
                        media_type: "application/vnd.oci.image.manifest.v1+json".into(),
                        shards: 1,
                        packs_pushed: 1,
                        bytes_pushed: 512,
                        volume: Some("vol-acme".into()),
                        root_sha384: Some(rb.clone()),
                        manifest_size: Some(fake_manifest.len() as u64),
                        manifest_bytes_b64: Some(fmb.clone()),
                    })
                    .unwrap())
                }
                Call::Close { .. } => Ok(json!({})),
                other => Err(abi::Error::because(Errno::EINVAL, format!("{other:?}"))),
            },
            || {
                with_mock(
                    move |method, path, body| {
                        assert_eq!(method, "POST");
                        assert_eq!(path, "/api/cloud/catalog/verify-backing");
                        let b = body.unwrap();
                        assert_eq!(b["org"], "acme");
                        assert_eq!(b["tenant"], "org-acme");
                        Ok(CloudApiIoctlResp {
                            status: 200,
                            body: json!({
                                "ok": true,
                                "tenant": "org-acme",
                                "root_digest": ra_api,
                                "encryption_mode": "encrypted",
                                "zk_encrypted": true,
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
                            "org:acme",
                            "--slug",
                            "app",
                            "--version",
                            "1.0.0",
                            "--tenant",
                            "org-acme",
                            "--oci-ref",
                            "acme/app:1.0.0",
                            "--sign-key",
                            pub_key_path.to_str().unwrap(),
                            "--register",
                        ]))
                    },
                )
            },
        )
        .unwrap_err();
        assert_eq!(push_calls.load(Ordering::SeqCst), 1);
        assert!(drift_err.contains("disagrees with uploaded"), "{drift_err}");

        // 2. R5-H18 + R5-L7: Mounted cowfs dir keeps single open FD from `COWFS_IOC_INFO`, checks
        //    `--volume-id` against `info.volume`, sends `volume: None` to `COWFS_IOC_FSCK` on THAT
        //    SAME FD, reuses that FD for OCI push & referrer attach, and closes it once.
        let opens = Arc::new(AtomicUsize::new(0));
        let closes = Arc::new(AtomicUsize::new(0));
        let opens_c = opens.clone();
        let closes_c = closes.clone();
        let ra = root_a.clone();
        let fd_dig = fake_digest.clone();
        let fmb = fake_manifest_b64.clone();
        let rsd = ref_sig_digest.clone();
        let ra_api = root_a.clone();
        let push_tenants: Arc<Mutex<Vec<Option<String>>>> = Arc::new(Mutex::new(Vec::new()));
        let push_tenants_c = push_tenants.clone();
        let mnt_ok = with_mock_batch(
            move |call| match call {
                Call::Open { flags, .. } => {
                    assert_ne!(*flags & abi::O_NOFOLLOW, 0, "mounted probe must use O_NOFOLLOW");
                    let n = opens_c.fetch_add(1, Ordering::SeqCst);
                    assert_eq!(n, 0, "mounted cowfs dir must stay pinned on a single open FD");
                    Ok(json!({ "fd": 77 }))
                }
                Call::Ioctl { fd, request, .. } if *request == cowfs_ioctl::COWFS_IOC_INFO => {
                    assert_eq!(*fd, 77u32.into());
                    Ok(mk_info("vol-mounted", &ra))
                }
                Call::Ioctl { fd, request, arg } if *request == cowfs_ioctl::COWFS_IOC_FSCK => {
                    assert_eq!(*fd, 77u32.into());
                    let req: CowfsFsckReq = serde_json::from_value(arg.clone()).unwrap();
                    assert!(
                        req.volume.is_none(),
                        "mounted FSCK must pass volume: None to pin exact RO head, got {req:?}"
                    );
                    Ok(mk_fsck("vol-mounted", &ra))
                }
                Call::Ioctl { fd, request, arg } if *request == cowfs_ioctl::COWFS_IOC_OCI_PUSH => {
                    assert_eq!(*fd, 77u32.into());
                    let req: CowfsOciPushReq = serde_json::from_value(arg.clone()).unwrap();
                    push_tenants_c.lock().unwrap().push(req.tenant.clone());
                    if req.attach_signature.is_none() {
                        assert_eq!(req.expected_root_sha384.as_deref(), Some(ra.as_str()));
                        Ok(serde_json::to_value(CowfsOciPushResp {
                            repo: "acme/app".into(),
                            reference: "1.0.0".into(),
                            manifest_digest: fd_dig.clone(),
                            media_type: "application/vnd.oci.image.manifest.v1+json".into(),
                            shards: 1,
                            packs_pushed: 1,
                            bytes_pushed: 256,
                            volume: Some("vol-mounted".into()),
                            root_sha384: Some(ra.clone()),
                            manifest_size: Some(fake_manifest.len() as u64),
                            manifest_bytes_b64: Some(fmb.clone()),
                        })
                        .unwrap())
                    } else {
                        Ok(serde_json::to_value(CowfsOciPushResp {
                            repo: "acme/app".into(),
                            reference: fd_dig.clone(),
                            manifest_digest: rsd.clone(),
                            media_type: "application/vnd.os.signature.v4+json".into(),
                            shards: 0,
                            packs_pushed: 0,
                            bytes_pushed: 64,
                            volume: Some("vol-mounted".into()),
                            root_sha384: None,
                            manifest_size: None,
                            manifest_bytes_b64: None,
                        })
                        .unwrap())
                    }
                }
                Call::Close { fd } => {
                    assert_eq!(*fd, 77u32.into());
                    closes_c.fetch_add(1, Ordering::SeqCst);
                    Ok(json!({}))
                }
                other => Err(abi::Error::because(Errno::EINVAL, format!("{other:?}"))),
            },
            || {
                // Also exercises R5-M16: `--publisher org:acme` alone (no `--org`) passes
                // canonical `"org": "acme"` to BOTH `verify-backing` and `POST /api/cloud/catalog`!
                with_mock(
                    move |method, path, body| {
                        assert_eq!(method, "POST");
                        let b = body.unwrap();
                        assert_eq!(b["org"], "acme", "canonical org slug required on {path}: {b}");
                        if path == "/api/cloud/catalog/verify-backing" {
                            Ok(CloudApiIoctlResp {
                                status: 200,
                                body: json!({
                                    "ok": true,
                                    "tenant": "org-acme",
                                    "root_digest": ra_api,
                                    "encryption_mode": "encrypted",
                                    "zk_encrypted": true,
                                }),
                            })
                        } else if path == "/api/cloud/catalog" {
                            assert_eq!(b["publisher"], "org:acme");
                            assert_eq!(b["tenant"], "org-acme");
                            assert_eq!(b["volume_id"], "vol-mounted");
                            Ok(CloudApiIoctlResp {
                                status: 201,
                                body: json!({ "item": { "id": "ddi:acme:app:2.0.0" } }),
                            })
                        } else {
                            panic!("unexpected API call {method} {path}");
                        }
                    },
                    || {
                        run_inner(&sv(&[
                            "push-snapshot",
                            mnt_dir.to_str().unwrap(),
                            "--kind",
                            "rootfs",
                            "--scope",
                            "org",
                            "--publisher",
                            "org:acme",
                            "--slug",
                            "app",
                            "--version",
                            "2.0.0",
                            "--tenant",
                            "org-acme",
                            "--volume-id",
                            "vol-mounted",
                            "--oci-ref",
                            "acme/app:2.0.0",
                            "--sign-key",
                            pub_key_path.to_str().unwrap(),
                            "--register",
                            "--json",
                        ]))
                    },
                )
            },
        )
        .unwrap();
        assert!(mnt_ok.contains("ddi:acme:app:2.0.0"));
        assert_eq!(opens.load(Ordering::SeqCst), 1);
        assert_eq!(closes.load(Ordering::SeqCst), 1);
        assert_eq!(
            *push_tenants.lock().unwrap(),
            vec![Some("org-acme".to_owned()), Some("org-acme".to_owned())]
        );

        // Mismatched `--volume-id` on mounted cowfs dir fails BEFORE `COWFS_IOC_FSCK`!
        let ra = root_a.clone();
        let (vol_mismatch_err, _) = with_mock_batch(
            move |call| match call {
                Call::Open { .. } => Ok(json!({ "fd": 78 })),
                Call::Ioctl { request, .. } if *request == cowfs_ioctl::COWFS_IOC_INFO => {
                    Ok(mk_info("vol-mounted", &ra))
                }
                Call::Ioctl { request, .. } if *request == cowfs_ioctl::COWFS_IOC_FSCK => {
                    panic!("must NOT run FSCK when --volume-id disagrees with COWFS_IOC_INFO");
                }
                Call::Close { .. } => Ok(json!({})),
                other => Err(abi::Error::because(Errno::EINVAL, format!("{other:?}"))),
            },
            || {
                run_inner(&sv(&[
                    "push-snapshot",
                    mnt_dir.to_str().unwrap(),
                    "--kind",
                    "rootfs",
                    "--scope",
                    "org",
                    "--org",
                    "acme",
                    "--slug",
                    "app",
                    "--version",
                    "2.0.1",
                    "--volume-id",
                    "vol-sibling",
                ]))
            },
        )
        .unwrap_err();
        assert!(vol_mismatch_err.contains("disagrees with mounted cowfs volume"), "{vol_mismatch_err}");

        // R5-L7: Permission and I/O errors during `probe_mounted_cowfs_dir` propagate (NOT "plain host directory").
        let eacces = with_mock_batch(
            |_| Err(abi::Error::from(Errno::EACCES)),
            || probe_mounted_cowfs_dir(mnt_dir.to_str().unwrap()),
        )
        .err()
        .expect("EACCES must propagate");
        assert!(eacces.contains("permission denied"), "{eacces}");
        let eio = with_mock_batch(
            |call| match call {
                Call::Open { .. } => Ok(json!({ "fd": 79 })),
                Call::Ioctl { request, .. } if *request == cowfs_ioctl::COWFS_IOC_INFO => {
                    Err(abi::Error::from(Errno::EIO))
                }
                Call::Close { .. } => Ok(json!({})),
                other => Err(abi::Error::because(Errno::EINVAL, format!("{other:?}"))),
            },
            || probe_mounted_cowfs_dir(mnt_dir.to_str().unwrap()),
        )
        .err()
        .expect("EIO must propagate");
        assert!(eio.contains("COWFS_IOC_INFO failed"), "{eio}");
        let enotty = with_mock_batch(
            |call| match call {
                Call::Open { .. } => Ok(json!({ "fd": 80 })),
                Call::Ioctl { request, .. } if *request == cowfs_ioctl::COWFS_IOC_INFO => {
                    Err(abi::Error::from(Errno::ENOTTY))
                }
                Call::Close { .. } => Ok(json!({})),
                other => Err(abi::Error::because(Errno::EINVAL, format!("{other:?}"))),
            },
            || probe_mounted_cowfs_dir(mnt_dir.to_str().unwrap()),
        )
        .unwrap();
        assert!(enotty.is_none());

        // 3. R5-H19 + `#1204` line 200: Private registry-only publish with BOTH `--org` and
        //    `--publisher` omitted resolves `personal-42` via `/api/cloud/context`, populates
        //    `tenant: Some("org-personal-42")` on both push & attach, and signs `org:personal-42`.
        let ra = root_a.clone();
        let fd_dig = fake_digest.clone();
        let fmb = fake_manifest_b64.clone();
        let rsd = ref_sig_digest.clone();
        let ctx_calls = Arc::new(AtomicUsize::new(0));
        let ctx_calls_c = ctx_calls.clone();
        let priv_tenants: Arc<Mutex<Vec<Option<String>>>> = Arc::new(Mutex::new(Vec::new()));
        let priv_tenants_c = priv_tenants.clone();
        let priv_out = with_mock_batch(
            move |call| match call {
                Call::Open { .. } => Ok(json!({ "fd": 81 })),
                Call::FstatAt { .. } => Err(abi::Error::from(Errno::ENOTDIR)),
                Call::Ioctl { request, .. } if *request == cowfs_ioctl::COWFS_IOC_FSCK => {
                    Ok(mk_fsck("vol-priv", &ra))
                }
                Call::Ioctl { request, arg, .. } if *request == cowfs_ioctl::COWFS_IOC_OCI_PUSH => {
                    let req: CowfsOciPushReq = serde_json::from_value(arg.clone()).unwrap();
                    priv_tenants_c.lock().unwrap().push(req.tenant.clone());
                    if req.attach_signature.is_none() {
                        Ok(serde_json::to_value(CowfsOciPushResp {
                            repo: "me/priv".into(),
                            reference: "1.0.0".into(),
                            manifest_digest: fd_dig.clone(),
                            media_type: "application/vnd.oci.image.manifest.v1+json".into(),
                            shards: 1,
                            packs_pushed: 1,
                            bytes_pushed: 128,
                            volume: Some("vol-priv".into()),
                            root_sha384: Some(ra.clone()),
                            manifest_size: Some(fake_manifest.len() as u64),
                            manifest_bytes_b64: Some(fmb.clone()),
                        })
                        .unwrap())
                    } else {
                        Ok(serde_json::to_value(CowfsOciPushResp {
                            repo: "me/priv".into(),
                            reference: fd_dig.clone(),
                            manifest_digest: rsd.clone(),
                            media_type: "application/vnd.os.signature.v4+json".into(),
                            shards: 0,
                            packs_pushed: 0,
                            bytes_pushed: 64,
                            volume: Some("vol-priv".into()),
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
                with_mock(
                    move |method, path, body| match (method, path) {
                        ("GET", "/api/cloud/context") => {
                            ctx_calls_c.fetch_add(1, Ordering::SeqCst);
                            Ok(CloudApiIoctlResp {
                                status: 200,
                                body: json!({ "signed_in": true, "uid": 42 }),
                            })
                        }
                        ("POST", "/api/cloud/catalog") => {
                            let b = body.unwrap();
                            assert_eq!(b["publisher"], "org:personal-42");
                            assert!(b.get("tenant").is_none());
                            assert!(b.get("volume_id").is_none());
                            Ok(CloudApiIoctlResp {
                                status: 201,
                                body: json!({ "item": { "id": "ddi:personal-42:priv:1.0.0" } }),
                            })
                        }
                        _ => panic!("unexpected call {method} {path}"),
                    },
                    || {
                        run_inner(&sv(&[
                            "push-snapshot",
                            "/dev/vd1",
                            "--kind",
                            "rootfs",
                            "--scope",
                            "private",
                            "--slug",
                            "priv",
                            "--version",
                            "1.0.0",
                            "--oci-ref",
                            "me/priv:1.0.0",
                            "--sign-key",
                            pub_key_path.to_str().unwrap(),
                            "--register",
                            "--json",
                        ]))
                    },
                )
            },
        )
        .unwrap();
        assert!(priv_out.contains("ddi:personal-42:priv:1.0.0"));
        assert_eq!(ctx_calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            *priv_tenants.lock().unwrap(),
            vec![
                Some("org-personal-42".to_owned()),
                Some("org-personal-42".to_owned()),
            ]
        );

        // 4. R5-M16: conflicting `--org` and `--publisher` fails closed.
        let conflict_meta = PublishMetaArgs {
            org: Some("acme".into()),
            publisher: Some("org:beta".into()),
            ..Default::default()
        };
        assert!(resolve_publish_identity(&conflict_meta, CatalogScope::Org, false).is_err());

        // 5. R5-M18: `import-tar --stage-official-volume` without `--root-sha384` fails closed
        //    with ZERO staging HTTP calls.
        let (no_root_stage_err, _) = with_mock(
            |m, p, _| panic!("must NOT call {m} {p} without --root-sha384"),
            || {
                run_inner(&sv(&[
                    "import-tar",
                    "/tmp/missing.tar",
                    "--target",
                    "/dev/vd1",
                    "--scope",
                    "official_public",
                    "--volume-id",
                    "vol-official-1",
                    "--delegation-id",
                    "del-1",
                    "--sign-key",
                    pub_key_path.to_str().unwrap(),
                    "--stage-official-volume",
                ]))
            },
        )
        .unwrap_err();
        assert!(no_root_stage_err.contains("--root-sha384"), "{no_root_stage_err}");

        // Missing archive with `--root-sha384` ALSO fails BEFORE staging HTTP call (`R5-M18`).
        let (missing_tar_err, _) = with_mock_batch(
            |call| match call {
                Call::Open { .. } => Err(abi::Error::from(Errno::ENOENT)),
                other => Err(abi::Error::because(Errno::EINVAL, format!("{other:?}"))),
            },
            || {
                with_mock(
                    |m, p, _| panic!("must NOT call {m} {p} when archive cannot be opened"),
                    || {
                        run_inner(&sv(&[
                            "import-tar",
                            "/tmp/missing.tar",
                            "--target",
                            "/dev/vd1",
                            "--scope",
                            "official_public",
                            "--volume-id",
                            "vol-official-1",
                            "--delegation-id",
                            "del-1",
                            "--root-sha384",
                            &root_a,
                            "--sign-key",
                            pub_key_path.to_str().unwrap(),
                            "--stage-official-volume",
                        ]))
                    },
                )
            },
        )
        .unwrap_err();
        assert!(missing_tar_err.contains("cannot open archive"), "{missing_tar_err}");

        // 6. R5-M19 + R5-H8 + R5-H19: `push-snapshot --stage-official-volume --oci-ref` WITHOUT
        //    explicit `--tenant` preserves returned `org-personal-0` tenant & volume ID, runs
        //    `verify-backing`, pins `expected_root_sha384`, sets `tenant: "org-personal-0"` on both
        //    push and signature attach, and registers `(tenant, volume_id)` on the manifest!
        let ra = root_a.clone();
        let fd_dig = fake_digest.clone();
        let fmb = fake_manifest_b64.clone();
        let rsd = ref_sig_digest.clone();
        let ra_api = root_a.clone();
        let off_tenants: Arc<Mutex<Vec<Option<String>>>> = Arc::new(Mutex::new(Vec::new()));
        let off_tenants_c = off_tenants.clone();
        let api_seq: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let api_seq_c = api_seq.clone();
        let off_out = with_mock_batch(
            move |call| match call {
                Call::Open { .. } => Ok(json!({ "fd": 82 })),
                Call::FstatAt { .. } => Err(abi::Error::from(Errno::ENOTDIR)),
                Call::Ioctl { request, .. } if *request == cowfs_ioctl::COWFS_IOC_FSCK => {
                    Ok(mk_fsck("vol-official-staged", &ra))
                }
                Call::Ioctl { request, arg, .. } if *request == cowfs_ioctl::COWFS_IOC_OCI_PUSH => {
                    let req: CowfsOciPushReq = serde_json::from_value(arg.clone()).unwrap();
                    off_tenants_c.lock().unwrap().push(req.tenant.clone());
                    if req.attach_signature.is_none() {
                        assert_eq!(req.expected_root_sha384.as_deref(), Some(ra.as_str()));
                        assert!(req.allow_public_unencrypted);
                        Ok(serde_json::to_value(CowfsOciPushResp {
                            repo: "official/base".into(),
                            reference: "1.0.0".into(),
                            manifest_digest: fd_dig.clone(),
                            media_type: "application/vnd.oci.image.manifest.v1+json".into(),
                            shards: 1,
                            packs_pushed: 1,
                            bytes_pushed: 1024,
                            volume: Some("vol-official-staged".into()),
                            root_sha384: Some(ra.clone()),
                            manifest_size: Some(fake_manifest.len() as u64),
                            manifest_bytes_b64: Some(fmb.clone()),
                        })
                        .unwrap())
                    } else {
                        Ok(serde_json::to_value(CowfsOciPushResp {
                            repo: "official/base".into(),
                            reference: fd_dig.clone(),
                            manifest_digest: rsd.clone(),
                            media_type: "application/vnd.os.signature.v4+json".into(),
                            shards: 0,
                            packs_pushed: 0,
                            bytes_pushed: 64,
                            volume: Some("vol-official-staged".into()),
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
                with_mock(
                    move |method, path, body| {
                        assert_eq!(method, "POST");
                        api_seq_c.lock().unwrap().push(path.to_owned());
                        let b = body.unwrap();
                        match path {
                            "/api/cloud/catalog/stage-official-volume" => {
                                assert_eq!(b["volume_id"], "vol-official-staged");
                                assert_eq!(b["revision"], 3);
                                assert_eq!(b["expected_root_sha384"], ra_api);
                                assert!(b.get("ttl_secs").is_none());
                                Ok(CloudApiIoctlResp {
                                    status: 200,
                                    body: json!({
                                        "ok": true,
                                        "tenant": "org-personal-0",
                                        "volume_id": "vol-official-staged",
                                        "delegation_id": "del-off-1",
                                        "expected_root_sha384": ra_api,
                                        "revision": 3,
                                        "expires_at_ms": b["expires_at_ms"],
                                    }),
                                })
                            }
                            "/api/cloud/catalog/verify-backing" => {
                                assert_eq!(b["tenant"], "org-personal-0");
                                assert_eq!(b["volume_id"], "vol-official-staged");
                                Ok(CloudApiIoctlResp {
                                    status: 200,
                                    body: json!({
                                        "ok": true,
                                        "tenant": "org-personal-0",
                                        "root_digest": ra_api,
                                        "encryption_mode": "public_unencrypted",
                                        "zk_encrypted": false,
                                    }),
                                })
                            }
                            "/api/cloud/catalog" => {
                                assert_eq!(b["tenant"], "org-personal-0");
                                assert_eq!(b["volume_id"], "vol-official-staged");
                                assert_eq!(b["publisher"], "root");
                                Ok(CloudApiIoctlResp {
                                    status: 201,
                                    body: json!({
                                        "item": { "id": "ddi:official_public:base:1.0.0" }
                                    }),
                                })
                            }
                            _ => panic!("unexpected path {path}"),
                        }
                    },
                    || {
                        run_inner(&sv(&[
                            "push-snapshot",
                            "/dev/vd1",
                            "--kind",
                            "rootfs",
                            "--scope",
                            "official_public",
                            "--slug",
                            "base",
                            "--version",
                            "1.0.0",
                            "--delegation-id",
                            "del-off-1",
                            "--stage-official-volume",
                            "--stage-revision",
                            "3",
                            "--oci-ref",
                            "official/base:1.0.0",
                            "--sign-key",
                            pub_key_path.to_str().unwrap(),
                            "--release-key",
                            rel_key_path.to_str().unwrap(),
                            "--trust",
                            trust_path.to_str().unwrap(),
                            "--trust-sha384",
                            &trust_sha,
                            "--register",
                            "--json",
                        ]))
                    },
                )
            },
        )
        .unwrap();
        assert!(off_out.contains("ddi:official_public:base:1.0.0"));
        assert_eq!(
            *api_seq.lock().unwrap(),
            vec![
                "/api/cloud/catalog/stage-official-volume",
                "/api/cloud/catalog/verify-backing",
                "/api/cloud/catalog",
            ]
        );
        assert_eq!(
            *off_tenants.lock().unwrap(),
            vec![
                Some("org-personal-0".to_owned()),
                Some("org-personal-0".to_owned()),
            ]
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn r6_h16_m9_m21_m22_cli_closures() {
        use abi::contract::{Durability, WriterModel};
        use std::sync::{
            Arc, Mutex,
            atomic::{AtomicUsize, Ordering},
        };

        let root_a = "1a".repeat(48);

        // 1. R6-H16: `import-tar` passes `expected_root_sha384`, `stage_timestamp_secs`, and
        //    `dry_run` inside `CowfsOciImportReq`, rejects `--dry-run` combined with staging/manifest,
        //    and surfaces pre-commit kernel `ESTALE`.
        let captured_req: Arc<Mutex<Option<CowfsOciImportReq>>> = Arc::new(Mutex::new(None));
        let cap_c = captured_req.clone();
        let ra = root_a.clone();
        let dry_out = with_mock_batch(
            move |call| match call {
                Call::Open { path, .. } if path == "/dev/vd1" => Ok(json!({ "fd": 41 })),
                Call::Open { path, .. } if path == "/tmp/app.tgz" => Ok(json!({ "fd": 42 })),
                Call::Ioctl { request, arg, .. }
                    if *request == cowfs_ioctl::COWFS_IOC_OCI_IMPORT =>
                {
                    let req: CowfsOciImportReq = serde_json::from_value(arg.clone()).unwrap();
                    *cap_c.lock().unwrap() = Some(req);
                    Ok(serde_json::to_value(CowfsOciImportResp {
                        volume: "vol-off-1".into(),
                        root: ra.clone(),
                        epoch: 0,
                        snapshot: None,
                        diff_id: format!("sha256:{}", "dd".repeat(32)),
                        entries_imported: 2,
                        uncompressed_bytes: 1024,
                    })
                    .unwrap())
                }
                Call::Close { .. } => Ok(json!({})),
                other => Err(abi::Error::because(Errno::EINVAL, format!("{other:?}"))),
            },
            || {
                run_inner(&sv(&[
                    "import-tar",
                    "/tmp/app.tgz",
                    "--target",
                    "/dev/vd1",
                    "--volume-id",
                    "vol-off-1",
                    "--root-sha384",
                    &root_a,
                    "--stage-timestamp-secs",
                    "1700000000",
                    "--dry-run",
                    "--json",
                ]))
            },
        )
        .unwrap();
        assert!(dry_out.contains(r#""dry_run": true"#), "{dry_out}");
        let sent = captured_req.lock().unwrap().clone().unwrap();
        assert_eq!(sent.expected_root_sha384.as_deref(), Some(root_a.as_str()));
        assert_eq!(sent.stage_timestamp_secs, Some(1_700_000_000));
        assert!(sent.dry_run);

        let (stale_err, _) = with_mock_batch(
            |call| match call {
                Call::Open { path, .. } if path == "/dev/vd1" => Ok(json!({ "fd": 43 })),
                Call::Open { path, .. } if path == "/tmp/app.tgz" => Ok(json!({ "fd": 44 })),
                Call::Ioctl { request, .. } if *request == cowfs_ioctl::COWFS_IOC_OCI_IMPORT => {
                    Err(abi::Error::from(Errno::ESTALE))
                }
                Call::Close { .. } => Ok(json!({})),
                other => Err(abi::Error::because(Errno::EINVAL, format!("{other:?}"))),
            },
            || {
                run_inner(&sv(&[
                    "import-tar",
                    "/tmp/app.tgz",
                    "--target",
                    "/dev/vd1",
                    "--root-sha384",
                    &root_a,
                ]))
            },
        )
        .unwrap_err();
        assert!(stale_err.contains("cowfs OCI import failed"), "{stale_err}");

        let (dry_combo_err, _) = run_inner(&sv(&[
            "import-tar",
            "/tmp/app.tgz",
            "--target",
            "/dev/vd1",
            "--scope",
            "official_public",
            "--volume-id",
            "vol-off-1",
            "--delegation-id",
            "del-1",
            "--root-sha384",
            &root_a,
            "--stage-official-volume",
            "--dry-run",
        ]))
        .unwrap_err();
        assert!(dry_combo_err.contains("--dry-run"), "{dry_combo_err}");

        // 2. R6-M9: reject `--stage-revision` / `--revision` == 0 or > i64::MAX.
        let max_ok = i64::MAX.to_string();
        let over_max = (i64::MAX as u64 + 1).to_string();
        assert_eq!(
            parse_stage_revision("--stage-revision", &max_ok).unwrap(),
            i64::MAX as u64
        );
        assert!(parse_stage_revision("--stage-revision", "0").is_err());
        assert!(parse_stage_revision("--stage-revision", &over_max).is_err());
        let (rev_zero_err, _) = run_inner(&sv(&[
            "stage-official-volume",
            "--volume-id",
            "vol-1",
            "--delegation-id",
            "del-1",
            "--root-sha384",
            &root_a,
            "--revision",
            "0",
            "--sign-key",
            "/tmp/none.key",
        ]))
        .unwrap_err();
        assert!(rev_zero_err.contains("--revision"), "{rev_zero_err}");
        let (rev_hi_err, _) = run_inner(&sv(&[
            "stage-official-volume",
            "--volume-id",
            "vol-1",
            "--delegation-id",
            "del-1",
            "--root-sha384",
            &root_a,
            "--revision",
            &over_max,
            "--sign-key",
            "/tmp/none.key",
        ]))
        .unwrap_err();
        assert!(rev_hi_err.contains(&max_ok), "{rev_hi_err}");
        let bundle = PublisherKeyBundle::generate().unwrap();
        assert!(
            stage_official_public_volume(
                "vol-1",
                None,
                "del-1",
                None,
                None,
                &root_a,
                0,
                Some(300),
                None,
                &bundle,
            )
            .is_err()
        );
        assert!(
            stage_official_public_volume(
                "vol-1",
                None,
                "del-1",
                None,
                None,
                &root_a,
                i64::MAX as u64 + 1,
                Some(300),
                None,
                &bundle,
            )
            .is_err()
        );

        // 3. R6-M21: `--device /dev/...` opening a mounted CowFS directory FD is detected via
        //    `fstat` (`Call::FstatAt(fd, ".", nofollow=true)` returning `S_IFDIR`), rejects a
        //    sibling volume selector BEFORE calling `COWFS_IOC_FSCK`, and sends `volume: None`
        //    when `--volume-id` matches `COWFS_IOC_INFO` on the retained FD.
        let dir_stat = serde_json::to_value(abi::Stat {
            mode: abi::S_IFDIR | 0o755,
            ..abi::Stat::default()
        })
        .unwrap();
        let mk_info = |vol: &str, root: &str| {
            serde_json::to_value(CowfsInfoResp {
                snapshot: None,
                format_version: 2,
                volume: vol.into(),
                root: root.into(),
                incarnation: 1,
                fence: 1,
                epoch: 2,
                writer_model: WriterModel::Fenced,
                durability: Durability::FencedCommit,
                read_only: true,
                parent_volume: None,
            })
            .unwrap()
        };
        let mk_fsck = |vol: &str, root: &str| {
            serde_json::to_value(CowfsFsckResp {
                ok: true,
                volume: vol.into(),
                format_version: 2,
                epoch: 2,
                root: root.into(),
                subvols_checked: 1,
                nodes_verified: 4,
                extents_verified: 2,
                packs_verified: 1,
                orphan_inodes: 0,
                errors: Vec::new(),
            })
            .unwrap()
        };

        let ds = dir_stat.clone();
        let ra = root_a.clone();
        let fsck_hits = Arc::new(AtomicUsize::new(0));
        let fh_c = fsck_hits.clone();
        let (sib_err, _) = with_mock_batch(
            move |call| match call {
                Call::Open { path, .. } if path == "/dev/cowfs-mnt" => Ok(json!({ "fd": 51 })),
                Call::FstatAt {
                    dirfd: abi::FdRef::Fd(51),
                    path,
                    nofollow: true,
                } if path == "." => Ok(ds.clone()),
                Call::Ioctl {
                    fd: abi::FdRef::Fd(51),
                    request,
                    ..
                } if *request == cowfs_ioctl::COWFS_IOC_INFO => Ok(mk_info("vol-mounted", &ra)),
                Call::Ioctl { request, .. } if *request == cowfs_ioctl::COWFS_IOC_FSCK => {
                    fh_c.fetch_add(1, Ordering::SeqCst);
                    panic!("must NOT run fsck with sibling selector on directory FD");
                }
                Call::Close { .. } => Ok(json!({})),
                other => Err(abi::Error::because(Errno::EINVAL, format!("{other:?}"))),
            },
            || {
                run_inner(&sv(&[
                    "push-snapshot",
                    "vol-sibling",
                    "--device",
                    "/dev/cowfs-mnt",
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
            },
        )
        .unwrap_err();
        assert!(sib_err.contains("disagrees with mounted cowfs volume"), "{sib_err}");
        assert_eq!(fsck_hits.load(Ordering::SeqCst), 0);

        let ds = dir_stat;
        let ra = root_a.clone();
        let seen_fsck_vol: Arc<Mutex<Option<Option<String>>>> = Arc::new(Mutex::new(None));
        let sfv_c = seen_fsck_vol.clone();
        let _ok_dir = with_mock_batch(
            move |call| match call {
                Call::Open { path, .. } if path == "/dev/cowfs-mnt" => Ok(json!({ "fd": 52 })),
                Call::FstatAt {
                    dirfd: abi::FdRef::Fd(52),
                    path,
                    nofollow: true,
                } if path == "." => Ok(ds.clone()),
                Call::Ioctl {
                    fd: abi::FdRef::Fd(52),
                    request,
                    ..
                } if *request == cowfs_ioctl::COWFS_IOC_INFO => Ok(mk_info("vol-mounted", &ra)),
                Call::Ioctl {
                    fd: abi::FdRef::Fd(52),
                    request,
                    arg,
                } if *request == cowfs_ioctl::COWFS_IOC_FSCK => {
                    let req: CowfsFsckReq = serde_json::from_value(arg.clone()).unwrap();
                    *sfv_c.lock().unwrap() = Some(req.volume);
                    Ok(mk_fsck("vol-mounted", &ra))
                }
                Call::Close { .. } => Ok(json!({})),
                other => Err(abi::Error::because(Errno::EINVAL, format!("{other:?}"))),
            },
            || {
                run_inner(&sv(&[
                    "push-snapshot",
                    "vol-mounted",
                    "--device",
                    "/dev/cowfs-mnt",
                    "--kind",
                    "rootfs",
                    "--scope",
                    "org",
                    "--org",
                    "acme",
                    "--publisher-key-id",
                    "pk-1",
                    "--slug",
                    "app",
                    "--version",
                    "1.0.0",
                ]))
            },
        )
        .unwrap();
        assert_eq!(*seen_fsck_vol.lock().unwrap(), Some(None));

        // Real char device (`ENOTDIR` on `FstatAt`) still forwards explicit `--device` volume selector.
        let ra = root_a;
        let dev_fsck_vol: Arc<Mutex<Option<Option<String>>>> = Arc::new(Mutex::new(None));
        let dfv_c = dev_fsck_vol.clone();
        let _ok_dev = with_mock_batch(
            move |call| match call {
                Call::Open { path, .. } if path == "/dev/vd1" => Ok(json!({ "fd": 53 })),
                Call::FstatAt {
                    dirfd: abi::FdRef::Fd(53),
                    path,
                    nofollow: true,
                } if path == "." => Err(abi::Error::from(Errno::ENOTDIR)),
                Call::Ioctl {
                    fd: abi::FdRef::Fd(53),
                    request,
                    arg,
                } if *request == cowfs_ioctl::COWFS_IOC_FSCK => {
                    let req: CowfsFsckReq = serde_json::from_value(arg.clone()).unwrap();
                    *dfv_c.lock().unwrap() = Some(req.volume);
                    Ok(mk_fsck("vol-sibling", &ra))
                }
                Call::Close { .. } => Ok(json!({})),
                other => Err(abi::Error::because(Errno::EINVAL, format!("{other:?}"))),
            },
            || {
                run_inner(&sv(&[
                    "push-snapshot",
                    "vol-sibling",
                    "--device",
                    "/dev/vd1",
                    "--kind",
                    "rootfs",
                    "--scope",
                    "org",
                    "--org",
                    "acme",
                    "--publisher-key-id",
                    "pk-1",
                    "--slug",
                    "app",
                    "--version",
                    "1.0.0",
                ]))
            },
        )
        .unwrap();
        assert_eq!(
            *dev_fsck_vol.lock().unwrap(),
            Some(Some("vol-sibling".to_owned()))
        );

        // 4. R6-M22: reject conflicting `--org` under `--scope official_public`, and align slug /
        //    personal-UID validation strictly with kernel `oci_bridge::validate_oci_ioctl_tenant`.
        for bad in [
            "Acme",
            "my_org",
            "org.dot",
            "-acme",
            "acme-",
            "personal-",
            "personal-00",
            "personal-01",
            "personal-foo",
            "personal-4294967296",
            "org:Acme",
            "org:personal-00",
        ] {
            assert!(
                canonical_org_slug(bad, "--org").is_err(),
                "must reject invalid slug '{bad}'"
            );
        }
        for (raw, want) in [
            ("acme", "acme"),
            ("org:acme-1", "acme-1"),
            ("personal-0", "personal-0"),
            ("org:personal-42", "personal-42"),
        ] {
            assert_eq!(canonical_org_slug(raw, "--org").unwrap(), want);
        }

        let bad_off = PublishMetaArgs {
            org: Some("acme".into()),
            ..PublishMetaArgs::default()
        };
        let Err(bad_off_err) =
            resolve_publish_identity(&bad_off, CatalogScope::OfficialPublic, false)
        else {
            panic!("expected conflicting --org error");
        };
        assert!(bad_off_err.contains("conflicting --org"), "{bad_off_err}");
        let bad_off_uid = PublishMetaArgs {
            org: Some("personal-1".into()),
            ..PublishMetaArgs::default()
        };
        assert!(resolve_publish_identity(&bad_off_uid, CatalogScope::OfficialPublic, false).is_err());
        let ok_off_org = PublishMetaArgs {
            org: Some("personal-0".into()),
            ..PublishMetaArgs::default()
        };
        let resolved_off =
            resolve_publish_identity(&ok_off_org, CatalogScope::OfficialPublic, false).unwrap();
        assert_eq!(resolved_off.workspace_tenant, OFFICIAL_STAGING_TENANT);
        assert!(resolved_off.org_slug.is_none());
    }

    fn make_phase4_temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "os-importctl-p4-{label}-{}",
            random_hex_8().unwrap()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_test_publisher_bundle(dir: &Path) -> (PathBuf, String, String) {
        let generated = pqc_auth::generate_publisher_key_offline().unwrap();
        let path = dir.join("publisher.bundle.json");
        let doc = json!({
            "publisher_key_id": "test-local-key",
            "key_epoch": 1,
            "offline_bundle_b64": generated.offline_bundle_b64,
        });
        fs::write(&path, serde_json::to_vec(&doc).unwrap()).unwrap();
        (
            path,
            generated.ml_dsa_87_pk_b64.clone(),
            generated.slh_dsa_sha2_256s_pk_b64.clone(),
        )
    }

    fn write_ustar_entry(buf: &mut Vec<u8>, name: &str, data: &[u8], mode: u32, typeflag: u8) {
        let mut hdr = [0u8; 512];
        let nb = name.as_bytes();
        hdr[..nb.len()].copy_from_slice(nb);
        hdr[100..108].copy_from_slice(format!("{mode:07o}\0").as_bytes());
        hdr[108..116].copy_from_slice(b"0000000\0");
        hdr[116..124].copy_from_slice(b"0000000\0");
        hdr[124..136].copy_from_slice(format!("{:011o}\0", data.len()).as_bytes());
        hdr[136..148].copy_from_slice(b"00000000000\0");
        hdr[148..156].copy_from_slice(b"        ");
        hdr[156] = typeflag;
        hdr[257..263].copy_from_slice(b"ustar\0");
        hdr[263..265].copy_from_slice(b"00");
        let cksum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
        hdr[148..156].copy_from_slice(format!("{cksum:06o}\0 ").as_bytes());
        buf.extend_from_slice(&hdr);
        buf.extend_from_slice(data);
        let pad = (512 - (data.len() % 512)) % 512;
        buf.extend(std::iter::repeat_n(0u8, pad));
    }

    #[test]
    fn phase4_class_alias_accepts_matching_and_rejects_conflict() {
        let mut slot = None;
        set_kind_or_class(&mut slot, "--class", "confext").unwrap();
        set_kind_or_class(&mut slot, "--kind", "confext").unwrap();
        assert_eq!(slot, Some(DdiKind::Confext));

        let err = set_kind_or_class(&mut slot, "--class", "sysext").unwrap_err();
        assert!(err.contains("conflicting"), "err={err}");

        let mut meta = PublishMetaArgs::default();
        let args: Vec<String> = ["--class=sysext", "--kind", "confext"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        let mut i = 0;
        assert!(parse_publish_flag(&mut meta, &args, &mut i).unwrap());
        assert_eq!(meta.kind, Some(DdiKind::Sysext));
        i += 1;
        let err2 = parse_publish_flag(&mut meta, &args, &mut i).unwrap_err();
        assert!(err2.contains("conflicting"), "err2={err2}");
    }

    #[test]
    fn phase4_extension_entry_policy_blocks_protected_whiteouts_opaque_and_escaping_symlinks() {
        // Confext allowed paths.
        assert!(!is_forbidden_extension_entry("/etc", DdiKind::Confext, true, None, false));
        assert!(!is_forbidden_extension_entry("/etc/demo.conf", DdiKind::Confext, false, None, false));
        assert!(!is_forbidden_extension_entry("/etc/crypttab", DdiKind::Confext, false, None, false));
        assert!(!is_forbidden_extension_entry("/etc/fstab", DdiKind::Confext, false, None, false));
        assert!(!is_forbidden_extension_entry("/etc/sub", DdiKind::Confext, true, None, true));

        // Paths outside /etc rejected for confext.
        for bad in ["/usr/bin/foo", "/opt/foo", "/var/foo", "/root/foo"] {
            assert!(
                is_forbidden_extension_entry(bad, DdiKind::Confext, false, None, false),
                "confext must reject {bad}"
            );
        }

        // All protected paths rejected (regular file, dir, whiteout char 0:0, .wh. marker).
        for prot in [
            "/etc/os-release",
            "/etc/initrd-release",
            "/etc/os-trust",
            "/etc/os/homed-keys",
            "/etc/os/homed-keys/evil.json",
            "/etc/passwd",
            "/etc/group",
            "/etc/shadow",
            "/etc/gshadow",
            "/etc/sudoers",
            "/etc/sudoers.d/wheel",
        ] {
            assert!(
                is_forbidden_extension_entry(prot, DdiKind::Confext, false, None, false),
                "must reject {prot}"
            );
        }
        assert!(is_forbidden_extension_entry(
            "/usr/lib/os-release",
            DdiKind::Sysext,
            false,
            None,
            false
        ));
        assert!(is_forbidden_extension_entry(
            "/usr/lib/initrd-release",
            DdiKind::Sysext,
            false,
            None,
            false
        ));

        // Whiteouts targeting protected paths or protected ancestors.
        for wh in [
            "/etc/.wh.os-release",
            "/etc/.wh.passwd",
            "/etc/.wh.os",
            "/etc/os/.wh.homed-keys",
            "/etc/.wh..wh..opq",
            "/etc/os/.wh..wh..opq",
        ] {
            assert!(
                is_forbidden_extension_entry(wh, DdiKind::Confext, false, None, false),
                "must reject whiteout/opaque {wh}"
            );
        }
        assert!(is_forbidden_extension_entry(
            "/usr/.wh.lib",
            DdiKind::Sysext,
            false,
            None,
            false
        ));

        // 0:0 char-dev whiteout replacing protected ancestor directory.
        assert!(is_forbidden_extension_entry("/etc/os", DdiKind::Confext, false, None, false));
        assert!(is_forbidden_extension_entry("/etc", DdiKind::Confext, false, None, false));
        assert!(is_forbidden_extension_entry("/usr/lib", DdiKind::Sysext, false, None, false));

        // Opaque dir xattr on /etc, /etc/os, /usr, /usr/lib rejected.
        assert!(is_forbidden_extension_entry("/etc", DdiKind::Confext, true, None, true));
        assert!(is_forbidden_extension_entry("/etc/os", DdiKind::Confext, true, None, true));
        assert!(is_forbidden_extension_entry("/usr", DdiKind::Sysext, true, None, true));
        assert!(is_forbidden_extension_entry("/usr/lib", DdiKind::Sysext, true, None, true));

        // Escaping symlinks and symlinks pointing at protected targets rejected.
        assert!(is_forbidden_extension_entry(
            "/etc/link",
            DdiKind::Confext,
            false,
            Some("../../etc/shadow"),
            false
        ));
        assert!(is_forbidden_extension_entry(
            "/etc/link",
            DdiKind::Confext,
            false,
            Some("/etc/os-release"),
            false
        ));
        assert!(is_forbidden_extension_entry(
            "/etc/link",
            DdiKind::Confext,
            false,
            Some("/usr/bin/sh"),
            false
        ));
        // Safe relative symlink inside /etc is accepted.
        assert!(!is_forbidden_extension_entry(
            "/etc/link",
            DdiKind::Confext,
            false,
            Some("demo.conf"),
            false
        ));

        // validate_and_prepare_extension_entries rejects opaque /etc xattr and 0:0 whiteout on
        // /etc/passwd and /etc/os, validates existing extension-release, and catches conflicts.
        let zero = Timespec { sec: 0, nsec: 0 };
        let mut opaque_etc = vec![CowPackEntry {
            path: "etc".into(),
            kind: CowPackEntryKind::Directory,
            mode: 0o755,
            uid: 0,
            gid: 0,
            mtime: zero,
            xattrs: BTreeMap::from([("trusted.overlay.opaque".into(), b"y".to_vec())]),
        }];
        assert!(
            validate_and_prepare_extension_entries(
                &mut opaque_etc,
                DdiKind::Confext,
                "demo",
                &ExtReleaseGenOpts::default()
            )
            .is_err()
        );

        let mut wh_passwd = vec![CowPackEntry {
            path: "etc/passwd".into(),
            kind: CowPackEntryKind::Whiteout,
            mode: 0o644,
            uid: 0,
            gid: 0,
            mtime: zero,
            xattrs: BTreeMap::new(),
        }];
        assert!(
            validate_and_prepare_extension_entries(
                &mut wh_passwd,
                DdiKind::Confext,
                "demo",
                &ExtReleaseGenOpts::default()
            )
            .is_err()
        );

        let mut wh_etc_os = vec![CowPackEntry {
            path: "etc/os".into(),
            kind: CowPackEntryKind::Whiteout,
            mode: 0o644,
            uid: 0,
            gid: 0,
            mtime: zero,
            xattrs: BTreeMap::new(),
        }];
        assert!(
            validate_and_prepare_extension_entries(
                &mut wh_etc_os,
                DdiKind::Confext,
                "demo",
                &ExtReleaseGenOpts::default()
            )
            .is_err()
        );

        // Existing valid extension-release is accepted; conflicting --version-id rejected;
        // mismatched extension-release.<other> rejected.
        let mut with_rel = vec![CowPackEntry {
            path: "usr/lib/extension-release.d/extension-release.tools".into(),
            kind: CowPackEntryKind::File(
                b"ID=os\nVERSION_ID=3\nARCHITECTURE=wasm32\n".to_vec(),
            ),
            mode: 0o644,
            uid: 0,
            gid: 0,
            mtime: zero,
            xattrs: BTreeMap::new(),
        }];
        let (parsed_rel, generated) = validate_and_prepare_extension_entries(
            &mut with_rel,
            DdiKind::Sysext,
            "tools",
            &ExtReleaseGenOpts::default(),
        )
        .unwrap();
        assert!(!generated);
        assert_eq!(parsed_rel.version_id.as_deref(), Some("3"));
        assert!(
            validate_and_prepare_extension_entries(
                &mut with_rel,
                DdiKind::Sysext,
                "tools",
                &ExtReleaseGenOpts {
                    version_id: Some("9".into()),
                    ..ExtReleaseGenOpts::default()
                }
            )
            .is_err()
        );
        assert!(
            validate_and_prepare_extension_entries(
                &mut with_rel,
                DdiKind::Sysext,
                "other",
                &ExtReleaseGenOpts::default()
            )
            .is_err()
        );

        // Underscore in vpick version rejected to match parse_vpick_filename strictly.
        assert!(validate_vpick_slug_and_version("demo", "1.0_bad").is_err());
        assert!(validate_vpick_slug_and_version("demo", "1.0.0~rc1").is_ok());

        // --delegation rejected for private/org build-confext.
        let del_err = build_and_stage_cowpack_from_entries(
            Vec::new(),
            DdiKind::Confext,
            "demo",
            "1.0.0",
            "/nonexistent",
            None,
            Some(CatalogScope::Private),
            Some("personal-0"),
            None,
            None,
            None,
            Some("/some/deleg.json"),
            None,
            None,
            &ExtReleaseGenOpts::default(),
            false,
        )
        .unwrap_err();
        assert!(del_err.contains("official_public"), "del_err={del_err}");
    }

    #[test]
    fn phase4_build_confext_list_images_remove_ebusy_and_vpick_tar_and_oci_staging() {
        let root = make_phase4_temp_dir("roundtrip");
        let (bundle_path, mldsa_pk_b64, slh_pk_b64) = write_test_publisher_bundle(&root);
        let src_v1 = root.join("src-v1");
        fs::create_dir_all(src_v1.join("etc/demo.d")).unwrap();
        fs::write(src_v1.join("etc/demo.d/10-net.conf"), b"mode=strict\n").unwrap();

        let store = root.join("confexts");
        let out_vdir = store.join("netcfg.v");
        let build_args: Vec<String> = [
            "build-confext",
            src_v1.to_str().unwrap(),
            "--name",
            "netcfg",
            "--version",
            "1.0.0",
            "--sign-key",
            bundle_path.to_str().unwrap(),
            "--out",
            out_vdir.to_str().unwrap(),
            "--scope-opt",
            "initrd,system",
            "--reload-manager",
            "--json",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        let build_out = run_inner(&build_args).unwrap();
        let bjson: Value = serde_json::from_str(&build_out).unwrap();
        assert_eq!(bjson["class"], "confext");
        assert_eq!(bjson["name"], "netcfg");
        assert_eq!(bjson["version"], "1.0.0");
        assert_eq!(bjson["extension_release_generated"], true);
        let root_hex = bjson["root_digest_sha384"].as_str().unwrap();
        assert_eq!(root_hex.len(), 96);

        // Verify raw `.cowpack` magic, full Merkle check, generated extension-release, and dual sig.
        let raw_bytes = fs::read(out_vdir.join("netcfg_1.0.0.raw")).unwrap();
        assert_eq!(&raw_bytes[..8], b"OSCOWA2\0");
        let manifest_bytes = fs::read(out_vdir.join("netcfg_1.0.0.manifest.json")).unwrap();
        let sig_bytes = fs::read(out_vdir.join("netcfg_1.0.0.sig.json")).unwrap();
        let sig = DualSignatureV4::parse(&sig_bytes).unwrap();
        let mldsa_pk = URL_SAFE_NO_PAD.decode(&mldsa_pk_b64).unwrap();
        let slh_pk = URL_SAFE_NO_PAD.decode(&slh_pk_b64).unwrap();
        let (verified_manifest, _, _) =
            verify_catalog_ddi_v4(&manifest_bytes, &sig, &mldsa_pk, &slh_pk).unwrap();
        assert_eq!(verified_manifest.kind, DdiKind::Confext);
        assert_eq!(verified_manifest.architecture.as_deref(), Some("wasm32"));
        assert_eq!(verified_manifest.root_digest_sha384, root_hex);

        let ext_rel =
            verify_cowpack_extension_contents(&raw_bytes, DdiKind::Confext, "netcfg").unwrap();
        assert_eq!(ext_rel.id, "os");
        assert_eq!(ext_rel.version_id.as_deref(), Some("3"));
        assert_eq!(ext_rel.architecture, "wasm32");
        assert!(ext_rel.extension_reload_manager);
        assert_eq!(
            ext_rel.sysext_scope,
            vec![ExtensionScope::Initrd, ExtensionScope::System]
        );

        // Build v1 again into a second dir and prove deterministic identical root digest & bytes.
        let det_dir = root.join("det");
        let det_args: Vec<String> = [
            "build-confext",
            src_v1.to_str().unwrap(),
            "--name=netcfg",
            "--version=1.0.0",
            &format!("--sign-key={}", bundle_path.to_str().unwrap()),
            &format!("--out={}", det_dir.to_str().unwrap()),
            "--scope-opt=initrd system",
            "--reload-manager",
            "--json",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        let det_out = run_inner(&det_args).unwrap();
        let djson: Value = serde_json::from_str(&det_out).unwrap();
        assert_eq!(djson["root_digest_sha384"].as_str().unwrap(), root_hex);
        assert_eq!(fs::read(det_dir.join("netcfg_1.0.0.raw")).unwrap(), raw_bytes);

        // Reject forbidden /etc/os-release inside build-confext.
        let bad_src = root.join("src-bad");
        fs::create_dir_all(bad_src.join("etc")).unwrap();
        fs::write(bad_src.join("etc/os-release"), b"ID=spoof\nVERSION_ID=9\n").unwrap();
        let bad_args: Vec<String> = [
            "build-confext",
            bad_src.to_str().unwrap(),
            "--name",
            "spoof",
            "--version",
            "1.0.0",
            "--sign-key",
            bundle_path.to_str().unwrap(),
            "--out",
            root.join("bad-out").to_str().unwrap(),
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        let (bad_err, _) = run_inner(&bad_args).unwrap_err();
        assert!(bad_err.contains("forbidden"), "bad_err={bad_err}");

        // Reject files outside /etc in build-confext.
        let outside_src = root.join("src-outside");
        fs::create_dir_all(outside_src.join("usr/bin")).unwrap();
        fs::write(outside_src.join("usr/bin/x"), b"hi").unwrap();
        let out_args: Vec<String> = [
            "build-confext",
            outside_src.to_str().unwrap(),
            "--name",
            "outside",
            "--version",
            "1.0.0",
            "--sign-key",
            bundle_path.to_str().unwrap(),
            "--out",
            root.join("bad-out2").to_str().unwrap(),
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        assert!(run_inner(&out_args).is_err());

        // Stage verified triad (pull-oci helper) succeeds for authentic bytes, rejects tampered bytes.
        let staged_oci_dir = root.join("oci-staged");
        stage_verified_cowpack_triad(
            &verified_manifest,
            &manifest_bytes,
            &sig,
            None,
            &raw_bytes,
            &staged_oci_dir,
        )
        .unwrap();
        assert!(staged_oci_dir.join("netcfg_1.0.0.raw").is_file());
        let mut tampered = raw_bytes.clone();
        tampered[20] ^= 0xff;
        assert!(
            stage_verified_cowpack_triad(
                &verified_manifest,
                &manifest_bytes,
                &sig,
                None,
                &tampered,
                &root.join("oci-tampered"),
            )
            .is_err()
        );

        // import-tar with --class=confext and omitted --target stages v2.0.0 triad into --out.
        let mut tar_bytes = Vec::new();
        write_ustar_entry(&mut tar_bytes, "etc/", &[], 0o755, b'5');
        write_ustar_entry(&mut tar_bytes, "etc/from-tar.conf", b"ok=1\n", 0o644, b'0');
        tar_bytes.extend(std::iter::repeat_n(0u8, 1024));
        let tar_path = root.join("ext.tar");
        fs::write(&tar_path, &tar_bytes).unwrap();
        let tar_args: Vec<String> = [
            "import-tar",
            tar_path.to_str().unwrap(),
            "--class=confext",
            "--name",
            "netcfg",
            "--version",
            "2.0.0",
            "--sign-key",
            bundle_path.to_str().unwrap(),
            "--out",
            out_vdir.to_str().unwrap(),
            "--json",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        let tar_out = run_inner(&tar_args).unwrap();
        let tjson: Value = serde_json::from_str(&tar_out).unwrap();
        assert_eq!(tjson["version"], "2.0.0");

        // list-images sees both v2.0.0 and v1.0.0 sorted descending, plus a .home image.
        let homes = root.join("homes");
        fs::create_dir_all(&homes).unwrap();
        fs::write(homes.join("alice.home"), b"fake-home").unwrap();
        let listed = list_local_images_in(&[
            (DdiKind::Confext, vec![store.clone()]),
            (DdiKind::Home, vec![homes]),
        ]);
        assert_eq!(listed.len(), 3);
        assert_eq!(listed[0].version.as_deref(), Some("2.0.0"));
        assert_eq!(listed[1].version.as_deref(), Some("1.0.0"));
        assert!(listed[0].has_manifest && listed[0].has_signature);
        assert_eq!(listed[2].class, "home");
        assert_eq!(listed[2].name, "alice");

        let no_homed = || Ok(HomedListResp::default());
        let no_homed_rm = |_: &HomedRemoveReq| -> io::Result<HomedRemoveResp> { unreachable!() };

        // remove rejects path traversal.
        assert!(
            remove_local_image_with(
                DdiKind::Confext,
                "../evil",
                None,
                true,
                &store,
                false,
                |_| unreachable!(),
                no_homed,
                no_homed_rm,
            )
            .is_err()
        );

        // remove fails closed with EBUSY when extension is currently merged.
        let busy_err = remove_local_image_with(
            DdiKind::Confext,
            "netcfg",
            Some("2.0.0"),
            false,
            &store,
            false,
            |cls| {
                Ok(ExtStatusResp {
                    class: cls,
                    merged: true,
                    hierarchies: vec!["/etc".into()],
                    volatile: false,
                    active: vec![abi::ext_ctl::ActiveExtInfo {
                        name: "netcfg".into(),
                        version: "2.0.0".into(),
                        path: out_vdir.join("netcfg_2.0.0.raw").to_string_lossy().into(),
                        source_dir: store.to_string_lossy().into(),
                        hierarchies: vec!["/etc".into()],
                        scope: vec![ExtensionScope::System],
                        reload_manager: false,
                        root_digest_sha384: "a".repeat(96),
                        publisher: "org:personal-0".into(),
                    }],
                    host_os_release: None,
                })
            },
            no_homed,
            no_homed_rm,
        )
        .unwrap_err();
        assert!(busy_err.contains("EBUSY"), "busy_err={busy_err}");

        // remove fails closed when multiple versions exist without --version or --all.
        let unmerged_status = |cls| {
            Ok(ExtStatusResp {
                class: cls,
                merged: false,
                hierarchies: vec!["/etc".into()],
                volatile: false,
                active: vec![],
                host_os_release: None,
            })
        };
        assert!(
            remove_local_image_with(
                DdiKind::Confext,
                "netcfg",
                None,
                false,
                &store,
                false,
                unmerged_status,
                no_homed,
                no_homed_rm,
            )
            .is_err()
        );

        // Removing v1.0.0 deletes its triad while keeping netcfg.v/ for v2.0.0.
        let (rem1, rdir1) = remove_local_image_with(
            DdiKind::Confext,
            "netcfg",
            Some("1.0.0"),
            false,
            &store,
            false,
            unmerged_status,
            no_homed,
            no_homed_rm,
        )
        .unwrap();
        assert_eq!(rem1.len(), 3);
        assert!(!rdir1);
        assert!(out_vdir.is_dir());

        // Removing --all deletes v2.0.0 triad AND empty netcfg.v/.
        let (rem2, rdir2) = remove_local_image_with(
            DdiKind::Confext,
            "netcfg",
            None,
            true,
            &store,
            false,
            unmerged_status,
            no_homed,
            no_homed_rm,
        )
        .unwrap();
        assert_eq!(rem2.len(), 3);
        assert!(rdir2);
        assert!(!out_vdir.exists());

        // M27: removing flat versioned `<name>_<version>.raw` staged via `--out <dir>` succeeds.
        let (rem_flat, _) = remove_local_image_with(
            DdiKind::Confext,
            "netcfg",
            Some("1.0.0"),
            false,
            &det_dir,
            false,
            unmerged_status,
            no_homed,
            no_homed_rm,
        )
        .unwrap();
        assert_eq!(rem_flat.len(), 3);
        assert!(!det_dir.join("netcfg_1.0.0.raw").exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn h8_rejects_setuid_special_nodes_and_preserves_valid_oci_tar_whiteouts() {
        let root = std::env::temp_dir().join(format!(
            "os-importctl-h8-{}",
            random_hex_8().unwrap()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();

        let (bundle_path, _mldsa_pk_b64, _slh_pk_b64) = write_test_publisher_bundle(&root);
        let zero = Timespec { sec: 0, nsec: 0 };

        // 1. validate_and_prepare_extension_entries rejects S_ISUID (04755) and S_ISGID (02755).
        for bad_mode in [0o4755u16, 0o2755u16, 0o6755u16] {
            let mut entries = vec![CowPackEntry {
                path: "usr/bin/helper".into(),
                kind: CowPackEntryKind::File(b"bin".to_vec()),
                mode: bad_mode,
                uid: 0,
                gid: 0,
                mtime: zero,
                xattrs: BTreeMap::new(),
            }];
            let err = validate_and_prepare_extension_entries(
                &mut entries,
                DdiKind::Sysext,
                "tools",
                &ExtReleaseGenOpts::default(),
            )
            .unwrap_err();
            assert!(
                err.contains("setuid/setgid"),
                "expected setuid/setgid rejection for mode {bad_mode:04o}, got: {err}"
            );
        }

        // 2. Symlink resolving to "/" or protected ancestor is rejected.
        for (link_path, target) in [
            ("etc/esc-root", ".."),
            ("etc/esc-abs-root", "/"),
            ("etc/sub/esc-etc", ".."),
            ("etc/esc-etc-os", "/etc/os"),
        ] {
            let mut entries = vec![CowPackEntry {
                path: link_path.into(),
                kind: CowPackEntryKind::Symlink(target.into()),
                mode: 0o777,
                uid: 0,
                gid: 0,
                mtime: zero,
                xattrs: BTreeMap::new(),
            }];
            assert!(
                validate_and_prepare_extension_entries(
                    &mut entries,
                    DdiKind::Confext,
                    "demo",
                    &ExtReleaseGenOpts::default(),
                )
                .is_err(),
                "symlink {link_path} -> {target} must be rejected"
            );
        }

        // 3. verify_cowpack_extension_contents rejects setuid, non-0:0 char device, FIFO, and socket
        //    even inside an already-packed OSCOWA2 archive!
        let packed_suid = pack_entries_to_cowpack_vec(
            &[
                CowPackEntry {
                    path: "usr".into(),
                    kind: CowPackEntryKind::Directory,
                    mode: 0o755,
                    uid: 0,
                    gid: 0,
                    mtime: zero,
                    xattrs: BTreeMap::new(),
                },
                CowPackEntry {
                    path: "usr/lib/extension-release.d/extension-release.suid".into(),
                    kind: CowPackEntryKind::File(
                        b"ID=os\nVERSION_ID=3\nARCHITECTURE=wasm32\n".to_vec(),
                    ),
                    mode: 0o644,
                    uid: 0,
                    gid: 0,
                    mtime: zero,
                    xattrs: BTreeMap::new(),
                },
                CowPackEntry {
                    path: "usr/bin/suidbin".into(),
                    kind: CowPackEntryKind::File(b"x".to_vec()),
                    mode: 0o4755,
                    uid: 0,
                    gid: 0,
                    mtime: zero,
                    xattrs: BTreeMap::new(),
                },
            ],
            &CowPackOptions {
                allow_setid_bits: true,
                ..CowPackOptions::default()
            },
        )
        .unwrap();
        let suid_err =
            verify_cowpack_extension_contents(&packed_suid.0, DdiKind::Sysext, "suid").unwrap_err();
        assert!(
            suid_err.contains("setuid/setgid"),
            "expected verify_cowpack setuid rejection, got: {suid_err}"
        );

        // Build an OSCOWA2 archive containing a non-0:0 char device via in-memory CowFs + export_archive_pack.
        {
            use cowfs::archive_pack::export_archive_pack;
            use cowfs::fs::{CowFs, CowFsOpenMode};
            use cowfs::send_recv::VecSink;
            use cowtree::memory::{MemoryHeadStore, MemoryPackStore};
            use cowtree::store::{VolumeId, WriterMode};
            let heads = Rc::new(MemoryHeadStore::new());
            let packs = Rc::new(MemoryPackStore::new());
            let vol = VolumeId("h8-bad-dev".into());
            futures::executor::block_on(CowFs::format_volume(
                &*heads,
                &*packs,
                vol.clone(),
                0,
                0,
                0o755,
                zero,
            ))
            .unwrap();
            let fs = futures::executor::block_on(CowFs::open(
                Rc::clone(&heads),
                Rc::clone(&packs),
                vol.clone(),
                CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                CowFsConfig::local_native(Rc::new(|| Timespec { sec: 0, nsec: 0 })),
            ))
            .unwrap();
            let cred = Cred::root();
            let root_h = fs.root();
            let etc = futures::executor::block_on(fs.mkdir(&cred, &root_h, "etc", 0o755)).unwrap();
            let extd = futures::executor::block_on(fs.mkdir(
                &cred,
                &etc.handle,
                "extension-release.d",
                0o755,
            ))
            .unwrap();
            let mut wo = VfsOpenOptions::new();
            wo.write(true).create(true);
            let rel_f = futures::executor::block_on(fs.create(
                &cred,
                &extd.handle,
                "extension-release.baddev",
                0o644,
                &wo,
            ))
            .unwrap();
            futures::executor::block_on(fs.write_at(
                &rel_f.1,
                b"ID=os\nVERSION_ID=3\nARCHITECTURE=wasm32\n",
                vfs::WriteAt::Offset(0),
            ))
            .unwrap();
            futures::executor::block_on(fs.mknod(
                &cred,
                &etc.handle,
                "fake-ctl",
                0o666,
                "homed-ctl",
            ))
            .unwrap();
            let head = futures::executor::block_on(fs.commit_tx_group()).unwrap();
            let mut sink = VecSink(Vec::new());
            futures::executor::block_on(export_archive_pack(
                &*heads,
                &*packs,
                &vol,
                "baddev",
                head.root,
                &mut sink,
            ))
            .unwrap();
            let buf = sink.0;
            let dev_err = verify_cowpack_extension_contents(&buf, DdiKind::Confext, "baddev")
                .unwrap_err();
            assert!(
                dev_err.contains("character device"),
                "expected non-0:0 char device rejection, got: {dev_err}"
            );
        }

        // 4. import-tar --class=confext preserves valid OCI `.wh.<name>` and `.wh..wh..opq`,
        //    and rejects whiteouts targeting protected paths (`/etc/.wh.os-release`, `/etc/.wh..wh..opq`).
        let mut good_tar = Vec::new();
        write_ustar_entry(&mut good_tar, "etc/", &[], 0o755, b'5');
        write_ustar_entry(&mut good_tar, "etc/.wh.obsolete.conf", &[], 0o644, b'0');
        write_ustar_entry(&mut good_tar, "etc/sub/", &[], 0o755, b'5');
        write_ustar_entry(&mut good_tar, "etc/sub/.wh..wh..opq", &[], 0o644, b'0');
        write_ustar_entry(&mut good_tar, "etc/sub/new.conf", b"fresh=1\n", 0o644, b'0');
        good_tar.extend(std::iter::repeat_n(0u8, 1024));
        let good_tar_path = root.join("good-wh.tar");
        fs::write(&good_tar_path, &good_tar).unwrap();
        let out_wh = root.join("wh-out");
        let good_args: Vec<String> = [
            "import-tar",
            good_tar_path.to_str().unwrap(),
            "--class=confext",
            "--name",
            "whdemo",
            "--version",
            "1.0.0",
            "--sign-key",
            bundle_path.to_str().unwrap(),
            "--out",
            out_wh.to_str().unwrap(),
            "--json",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        run_inner(&good_args).unwrap();

        // Open the packed .raw archive and verify BOTH the 0:0 whiteout AND trusted.overlay.opaque survived!
        let packed_raw = fs::read(out_wh.join("whdemo_1.0.0.raw")).unwrap();
        verify_cowpack_extension_contents(&packed_raw, DdiKind::Confext, "whdemo").unwrap();
        let reader = Rc::new(SliceArchiveReader(Rc::new(packed_raw)));
        let cfs = futures::executor::block_on(open_archive_cowfs(
            reader,
            "wh-verify".into(),
            CowFsConfig::local_native(Rc::new(|| Timespec { sec: 0, nsec: 0 })),
        ))
        .unwrap();
        let cred = Cred::root();
        let etc_h = futures::executor::block_on(cfs.lookup(&cred, &cfs.root(), "etc"))
            .unwrap()
            .handle;
        let wh_node = futures::executor::block_on(cfs.lookup(&cred, &etc_h, "obsolete.conf"))
            .unwrap();
        assert_eq!(wh_node.metadata.file_type, AbiFileType::CharDevice);
        assert_eq!(wh_node.metadata.rdev.as_deref(), Some("0:0"));
        let sub_h = futures::executor::block_on(cfs.lookup(&cred, &etc_h, "sub"))
            .unwrap()
            .handle;
        let opq = futures::executor::block_on(cfs.getxattr(&cred, &sub_h, "trusted.overlay.opaque"))
            .unwrap();
        assert_eq!(opq, b"y");

        // Protected-path whiteouts and opaque `/etc` in tar MUST be rejected!
        for bad_entry_path in [
            "etc/.wh.os-release",
            "etc/.wh.passwd",
            "etc/.wh.os",
            "etc/.wh..wh..opq",
        ] {
            let mut bad_tar = Vec::new();
            write_ustar_entry(&mut bad_tar, "etc/", &[], 0o755, b'5');
            write_ustar_entry(&mut bad_tar, bad_entry_path, &[], 0o644, b'0');
            bad_tar.extend(std::iter::repeat_n(0u8, 1024));
            let p = root.join("bad-wh.tar");
            fs::write(&p, &bad_tar).unwrap();
            let args: Vec<String> = [
                "import-tar",
                p.to_str().unwrap(),
                "--class=confext",
                "--name",
                "badwh",
                "--version",
                "1.0.0",
                "--sign-key",
                bundle_path.to_str().unwrap(),
                "--out",
                root.join("bad-wh-out").to_str().unwrap(),
            ]
            .into_iter()
            .map(str::to_owned)
            .collect();
            assert!(
                run_inner(&args).is_err(),
                "hostile tar whiteout '{bad_entry_path}' must be rejected"
            );
        }

        // Setuid tar entry rejected by default, allowed (stripped) with --strip-setuid.
        let mut suid_tar = Vec::new();
        write_ustar_entry(&mut suid_tar, "usr/", &[], 0o755, b'5');
        write_ustar_entry(&mut suid_tar, "usr/bin/", &[], 0o755, b'5');
        write_ustar_entry(&mut suid_tar, "usr/bin/app", b"hi", 0o4755, b'0');
        suid_tar.extend(std::iter::repeat_n(0u8, 1024));
        let suid_tar_path = root.join("suid.tar");
        fs::write(&suid_tar_path, &suid_tar).unwrap();
        let suid_reject_args: Vec<String> = [
            "import-tar",
            suid_tar_path.to_str().unwrap(),
            "--class=sysext",
            "--name",
            "suidtar",
            "--version",
            "1.0.0",
            "--sign-key",
            bundle_path.to_str().unwrap(),
            "--out",
            root.join("suid-tar-out").to_str().unwrap(),
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        assert!(run_inner(&suid_reject_args).is_err());

        // Real flate2-compressed `.tar.gz` generated by `export_cowfs_oci_tar_layer` decodes cleanly!
        {
            use cowfs::fs::{CowFs, CowFsOpenMode};
            use cowfs::oci_tar::{OciTarExportOptions, export_cowfs_oci_tar_layer};
            use cowtree::memory::{MemoryHeadStore, MemoryPackStore};
            use cowtree::store::{VolumeId, WriterMode};
            let heads = Rc::new(MemoryHeadStore::new());
            let packs = Rc::new(MemoryPackStore::new());
            let vol = VolumeId("h8-gz".into());
            futures::executor::block_on(CowFs::format_volume(
                &*heads,
                &*packs,
                vol.clone(),
                0,
                0,
                0o755,
                zero,
            ))
            .unwrap();
            let fs = futures::executor::block_on(CowFs::open(
                Rc::clone(&heads),
                Rc::clone(&packs),
                vol,
                CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                CowFsConfig::local_native(Rc::new(|| Timespec { sec: 0, nsec: 0 })),
            ))
            .unwrap();
            let cred = Cred::root();
            let etc = futures::executor::block_on(fs.mkdir(&cred, &fs.root(), "etc", 0o755)).unwrap();
            let mut wo = VfsOpenOptions::new();
            wo.write(true).create(true);
            let f = futures::executor::block_on(fs.create(&cred, &etc.handle, "gz.conf", 0o644, &wo))
                .unwrap();
            let body = "repeated-gzip-dynamic-huffman-payload-0123456789\n".repeat(120);
            futures::executor::block_on(fs.write_at(
                &f.1,
                body.as_bytes(),
                vfs::WriteAt::Offset(0),
            ))
            .unwrap();
            futures::executor::block_on(fs.commit_tx_group()).unwrap();
            let exported = futures::executor::block_on(export_cowfs_oci_tar_layer(
                &fs,
                &OciTarExportOptions {
                    compress: true,
                    ..OciTarExportOptions::default()
                },
            ))
            .unwrap();
            let gz_path = root.join("ext.tar.gz");
            fs::write(&gz_path, &exported.bytes).unwrap();
            let gz_out = root.join("gz-out");
            let gz_args: Vec<String> = [
                "import-tar",
                gz_path.to_str().unwrap(),
                "--class=confext",
                "--name",
                "gzdemo",
                "--version",
                "1.0.0",
                "--sign-key",
                bundle_path.to_str().unwrap(),
                "--out",
                gz_out.to_str().unwrap(),
                "--json",
            ]
            .into_iter()
            .map(str::to_owned)
            .collect();
            run_inner(&gz_args).unwrap();
            let gz_raw = fs::read(gz_out.join("gzdemo_1.0.0.raw")).unwrap();
            verify_cowpack_extension_contents(&gz_raw, DdiKind::Confext, "gzdemo").unwrap();
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn h12_remove_home_queries_homed_ctl_fail_closed_and_returns_ebusy_when_active() {
        let root = std::env::temp_dir().join(format!(
            "os-importctl-h12-{}",
            random_hex_8().unwrap()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let home_file = root.join("alice.home");
        fs::write(&home_file, b"luks2-home-image").unwrap();

        let make_summary = |state: HomedUserState| abi::homed::HomedUserSummary {
            user_name: "alice".into(),
            uid: 60001,
            gid: 60001,
            real_name: "Alice".into(),
            home_directory: "/home/alice".into(),
            shell: "/bin/sh".into(),
            member_of: vec![],
            storage_kind: "luks2".into(),
            state,
            revision: 1,
            signer_key_id: "0".repeat(96),
        };

        // 1. Custom `--dir` non-managed home: Active home -> EBUSY, file untouched!
        let err_busy = remove_local_image_with(
            DdiKind::Home,
            "alice",
            None,
            false,
            &root,
            false,
            |_| unreachable!(),
            || {
                Ok(HomedListResp {
                    users: vec![make_summary(HomedUserState::Active)],
                })
            },
            |_| unreachable!(),
        )
        .unwrap_err();
        assert!(err_busy.contains("EBUSY"), "err_busy={err_busy}");
        assert!(home_file.exists(), "active home image must not be unlinked");

        // 2. `/dev/homed-ctl` error -> fail closed, file untouched!
        let err_ctl = remove_local_image_with(
            DdiKind::Home,
            "alice",
            None,
            false,
            &root,
            false,
            |_| unreachable!(),
            || Err(io::Error::new(io::ErrorKind::PermissionDenied, "EACCES")),
            |_| unreachable!(),
        )
        .unwrap_err();
        assert!(err_ctl.contains("failing closed"), "err_ctl={err_ctl}");
        assert!(home_file.exists(), "home image must not be unlinked on ctl error");

        // 3. Managed `/home` (R2-M36): routes atomically through `HOMED_IOC_REMOVE` without
        //    calling `HOMED_IOC_LIST` or direct `unlink`.
        let mut saw_remove_req: Option<HomedRemoveReq> = None;
        let err_managed_busy = remove_local_image_with(
            DdiKind::Home,
            "alice",
            None,
            false,
            Path::new("/home"),
            true,
            |_| unreachable!(),
            || unreachable!("managed home removal must not do list-then-unlink"),
            |_| Err(io::Error::other("EBUSY: active")),
        )
        .unwrap_err();
        assert!(err_managed_busy.contains("EBUSY"), "err={err_managed_busy}");

        let (managed_removed, _) = remove_local_image_with(
            DdiKind::Home,
            "alice",
            None,
            false,
            Path::new("/home"),
            true,
            |_| unreachable!(),
            || unreachable!("managed home removal must not do list-then-unlink"),
            |req| {
                saw_remove_req = Some(req.clone());
                Ok(HomedRemoveResp {
                    user_name: req.user_name.clone(),
                    removed_storage: true,
                })
            },
        )
        .unwrap();
        assert_eq!(
            saw_remove_req,
            Some(HomedRemoveReq {
                user_name: "alice".into(),
                purge_storage: true,
            })
        );
        assert_eq!(managed_removed, vec!["/home/alice.home".to_string()]);

        // 4. Custom `--dir` inactive home -> succeeds and unlinks `<dir>/alice.home`!
        let (removed, _) = remove_local_image_with(
            DdiKind::Home,
            "alice",
            None,
            false,
            &root,
            false,
            |_| unreachable!(),
            || {
                Ok(HomedListResp {
                    users: vec![make_summary(HomedUserState::Inactive)],
                })
            },
            |_| unreachable!(),
        )
        .unwrap();
        assert_eq!(removed.len(), 1);
        assert!(!home_file.exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn r2_h16_m27_m28_m31_m34_hardening() {
        use std::os::unix::fs::PermissionsExt as _;

        let root = std::env::temp_dir().join(format!(
            "os-importctl-r3-{}",
            random_hex_8().unwrap()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let (bundle_path, _mldsa_pk_b64, _slh_pk_b64) = write_test_publisher_bundle(&root);

        // 1. R2-H16: Pre-existing 0o700 `--out` dir keeps 0o700 (never chmodded to 0o755), and
        //    private scope / 0o600-containing archives produce 0o600 `.raw` while org public-mode
        //    archives produce 0o644 `.raw`.
        let priv_out = root.join("priv-out");
        fs::create_dir(&priv_out).unwrap();
        fs::set_permissions(&priv_out, fs::Permissions::from_mode(0o700)).unwrap();

        let src_sec = root.join("src-sec");
        fs::create_dir_all(src_sec.join("etc/keys")).unwrap();
        fs::write(src_sec.join("etc/keys/disk.key"), b"secret-key-material").unwrap();
        fs::set_permissions(
            src_sec.join("etc/keys/disk.key"),
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();

        run_inner(&sv(&[
            "build-confext",
            src_sec.to_str().unwrap(),
            "--name",
            "secbox",
            "--version",
            "1.0.0",
            "--scope",
            "org",
            "--org",
            "acme",
            "--sign-key",
            bundle_path.to_str().unwrap(),
            "--out",
            priv_out.to_str().unwrap(),
            "--json",
        ]))
        .unwrap();
        assert_eq!(
            fs::symlink_metadata(&priv_out).unwrap().permissions().mode() & 0o7777,
            0o700,
            "R2-H16: pre-existing 0o700 --out dir must not be widened to 0o755"
        );
        assert_eq!(
            fs::symlink_metadata(priv_out.join("secbox_1.0.0.raw"))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o600,
            "R2-H16: archive containing 0o600 secret file must be written 0o600"
        );

        // Private scope with 0o644 contents still writes `.raw` as 0o600.
        let src_pub = root.join("src-pub");
        fs::create_dir_all(src_pub.join("etc/app")).unwrap();
        fs::write(src_pub.join("etc/app/a.conf"), b"k=v\n").unwrap();
        fs::set_permissions(
            src_pub.join("etc/app/a.conf"),
            fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        let priv_scope_out = root.join("priv-scope-out");
        run_inner(&sv(&[
            "build-confext",
            src_pub.to_str().unwrap(),
            "--name",
            "privext",
            "--version",
            "1.0.0",
            "--scope",
            "private",
            "--sign-key",
            bundle_path.to_str().unwrap(),
            "--out",
            priv_scope_out.to_str().unwrap(),
            "--json",
        ]))
        .unwrap();
        assert_eq!(
            fs::symlink_metadata(priv_scope_out.join("privext_1.0.0.raw"))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o600,
            "R2-H16: --scope private .raw must be 0o600"
        );

        // Org scope with only world-readable files writes `.raw` as 0o644.
        let org_out = root.join("org-out");
        run_inner(&sv(&[
            "build-confext",
            src_pub.to_str().unwrap(),
            "--name",
            "orgext",
            "--version",
            "1.0.0",
            "--scope",
            "org",
            "--org",
            "acme",
            "--sign-key",
            bundle_path.to_str().unwrap(),
            "--out",
            org_out.to_str().unwrap(),
            "--json",
        ]))
        .unwrap();
        assert_eq!(
            fs::symlink_metadata(org_out.join("orgext_1.0.0.raw"))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o644
        );

        // 2. R2-M28: Same-version replacement cleans stale `.delegation.json`.
        let stale_del = org_out.join("orgext_1.0.0.delegation.json");
        fs::write(&stale_del, b"{\"stale\":true}").unwrap();
        assert!(stale_del.exists());
        run_inner(&sv(&[
            "build-confext",
            src_pub.to_str().unwrap(),
            "--name",
            "orgext",
            "--version",
            "1.0.0",
            "--scope",
            "org",
            "--org",
            "acme",
            "--sign-key",
            bundle_path.to_str().unwrap(),
            "--out",
            org_out.to_str().unwrap(),
            "--json",
        ]))
        .unwrap();
        assert!(
            !stale_del.exists(),
            "R2-M28: stale .delegation.json must be removed on same-version replacement"
        );

        // 3. R2-M27: `.wh..wh..opq` appearing AFTER same-layer entries preserves those entries,
        //    and Rootfs/Boot tars allow whiteouts (extension-only check scoped to Sysext/Confext).
        let mut opq_after_tar = Vec::new();
        write_ustar_entry(&mut opq_after_tar, "etc/app/", &[], 0o755, b'5');
        write_ustar_entry(&mut opq_after_tar, "etc/app/first.conf", b"keep=1\n", 0o644, b'0');
        write_ustar_entry(&mut opq_after_tar, "etc/app/.wh..wh..opq", &[], 0o644, b'0');
        write_ustar_entry(&mut opq_after_tar, "etc/app/second.conf", b"keep=2\n", 0o644, b'0');
        opq_after_tar.extend(std::iter::repeat_n(0u8, 1024));
        let opq_entries = tar_ext::read_extension_tar_entries(
            &opq_after_tar,
            DdiKind::Confext,
            &OciTarImportOptions::default(),
            &CowPackLimits::default(),
        )
        .unwrap();
        assert!(
            opq_entries.iter().any(|e| e.path == "etc/app/first.conf"),
            "R2-M27: same-layer file before .wh..wh..opq must be preserved"
        );
        assert!(
            opq_entries.iter().any(|e| e.path == "etc/app/second.conf"),
            "R2-M27: same-layer file after .wh..wh..opq must be preserved"
        );
        let app_dir = opq_entries.iter().find(|e| e.path == "etc/app").unwrap();
        assert_eq!(
            app_dir.xattrs.get("trusted.overlay.opaque").map(Vec::as_slice),
            Some(&b"y"[..])
        );

        let mut rootfs_wh_tar = Vec::new();
        write_ustar_entry(&mut rootfs_wh_tar, "var/cache/", &[], 0o755, b'5');
        write_ustar_entry(&mut rootfs_wh_tar, "var/cache/.wh.old", &[], 0o644, b'0');
        write_ustar_entry(&mut rootfs_wh_tar, "var/cache/.wh..wh..opq", &[], 0o644, b'0');
        rootfs_wh_tar.extend(std::iter::repeat_n(0u8, 1024));
        for kind in [DdiKind::Rootfs, DdiKind::Boot] {
            let entries = tar_ext::read_extension_tar_entries(
                &rootfs_wh_tar,
                kind,
                &OciTarImportOptions::default(),
                &CowPackLimits::default(),
            )
            .unwrap();
            assert!(
                entries
                    .iter()
                    .any(|e| e.path == "var/cache/old" && matches!(e.kind, CowPackEntryKind::Whiteout)),
                "R2-M27: {kind:?} whiteouts must not be rejected by extension-only root check"
            );
        }

        // 4. R2-M34: Crafted PAX record length causing `pos + rec_len` overflow fails cleanly
        //    without panicking (both with a following entry and as a dangling PAX header).
        let mut overflow_tar = Vec::new();
        let pax_payload = format!("6 a=b\n{} c=d\n", usize::MAX);
        write_ustar_entry(
            &mut overflow_tar,
            "PaxHeader",
            pax_payload.as_bytes(),
            0o644,
            b'x',
        );
        write_ustar_entry(&mut overflow_tar, "etc/app/after.conf", b"ok\n", 0o644, b'0');
        overflow_tar.extend(std::iter::repeat_n(0u8, 1024));
        let pax_err = tar_ext::read_extension_tar_entries(
            &overflow_tar,
            DdiKind::Confext,
            &OciTarImportOptions::default(),
            &CowPackLimits::default(),
        )
        .unwrap_err();
        assert!(
            pax_err.contains("PAX record length out of bounds"),
            "R2-M34: unexpected pax_err={pax_err}"
        );
        let mut dangling_pax_tar = Vec::new();
        write_ustar_entry(
            &mut dangling_pax_tar,
            "PaxHeader",
            pax_payload.as_bytes(),
            0o644,
            b'x',
        );
        dangling_pax_tar.extend(std::iter::repeat_n(0u8, 1024));
        assert!(
            tar_ext::read_extension_tar_entries(
                &dangling_pax_tar,
                DdiKind::Confext,
                &OciTarImportOptions::default(),
                &CowPackLimits::default(),
            )
            .is_err(),
            "R2-M34: dangling PAX header must fail closed"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn r4_h12_and_m12_restricted_modes_and_canonical_home_remove() {
        use std::os::unix::fs::PermissionsExt as _;

        let root = std::env::temp_dir().join(format!(
            "os-importctl-r4-{}",
            random_hex_8().unwrap()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let (bundle_path, _, _) = write_test_publisher_bundle(&root);
        let loaded = load_sign_bundle(bundle_path.to_str().unwrap()).unwrap();

        // 1. R3-H12 predicate: catches 0640/0750/0600/0700/0751/0754 while allowing 0644/0755.
        assert!(is_restricted_archive_mode(false, 0o640));
        assert!(is_restricted_archive_mode(false, 0o600));
        assert!(!is_restricted_archive_mode(false, 0o644));
        assert!(!is_restricted_archive_mode(false, 0o755));
        assert!(is_restricted_archive_mode(true, 0o750));
        assert!(is_restricted_archive_mode(true, 0o700));
        assert!(is_restricted_archive_mode(true, 0o751));
        assert!(is_restricted_archive_mode(true, 0o754));
        assert!(!is_restricted_archive_mode(true, 0o755));

        // 2. Local build with 0640 file OR 0750 dir -> `.raw` gets 0o600 even under --scope org!
        let src_0640 = root.join("src-0640");
        fs::create_dir_all(src_0640.join("etc/app")).unwrap();
        fs::write(src_0640.join("etc/app/group.key"), b"group-secret").unwrap();
        fs::set_permissions(
            src_0640.join("etc/app/group.key"),
            fs::Permissions::from_mode(0o640),
        )
        .unwrap();
        let out_0640 = root.join("out-0640");
        run_inner(&sv(&[
            "build-confext",
            src_0640.to_str().unwrap(),
            "--name",
            "grpfile",
            "--version",
            "1.0.0",
            "--scope",
            "org",
            "--org",
            "acme",
            "--sign-key",
            bundle_path.to_str().unwrap(),
            "--out",
            out_0640.to_str().unwrap(),
            "--json",
        ]))
        .unwrap();
        assert_eq!(
            fs::symlink_metadata(out_0640.join("grpfile_1.0.0.raw"))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o600,
            "R3-H12: local build containing 0640 file must write .raw as 0600"
        );

        let src_0750 = root.join("src-0750");
        fs::create_dir_all(src_0750.join("etc/privdir")).unwrap();
        fs::set_permissions(
            src_0750.join("etc/privdir"),
            fs::Permissions::from_mode(0o750),
        )
        .unwrap();
        fs::write(src_0750.join("etc/privdir/a.conf"), b"x=1\n").unwrap();
        fs::set_permissions(
            src_0750.join("etc/privdir/a.conf"),
            fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        let out_0750 = root.join("out-0750");
        run_inner(&sv(&[
            "build-confext",
            src_0750.to_str().unwrap(),
            "--name",
            "grpdir",
            "--version",
            "1.0.0",
            "--scope",
            "org",
            "--org",
            "acme",
            "--sign-key",
            bundle_path.to_str().unwrap(),
            "--out",
            out_0750.to_str().unwrap(),
            "--json",
        ]))
        .unwrap();
        assert_eq!(
            fs::symlink_metadata(out_0750.join("grpdir_1.0.0.raw"))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o600,
            "R3-H12: local build containing 0750 dir must write .raw as 0600"
        );

        // 3. Pulled `rootfs` & `boot` archives MUST be scanned (not hardcoded false!), so inner
        //    0600/0640/0750 entries yield 0o600 `.raw` while world-readable ones yield 0o644.
        let stage_pulled = |kind: DdiKind, slug: &str, entries: Vec<CowPackEntry>, out: &Path| {
            let (raw_bytes, pack_res) =
                pack_entries_to_cowpack_vec(&entries, &CowPackOptions::default()).unwrap();
            let root_digest = cowfs::digest_to_hex(&pack_res.root_digest);
            let manifest = CatalogDdiManifestV4 {
                schema_version: CATALOG_DDI_VERSION,
                publisher: "org:acme".into(),
                scope: CatalogScope::Org,
                kind,
                slug: slug.into(),
                version: "1.0.0".into(),
                publisher_key_id: loaded.publisher_key_id.clone().unwrap_or_else(|| "k1".into()),
                key_epoch: 1,
                root_digest_sha384: root_digest,
                encryption_mode: Some(ENCRYPTION_MODE_ENCRYPTED.into()),
                oci_ref: None,
                volume_id: None,
                tenant: None,
                description: None,
                architecture: Some(EXPECTED_EXTENSION_ARCH.into()),
                size_bytes: Some(raw_bytes.len() as u64),
                created_at: Some(1_700_000_000),
                release_seq: None,
            };
            let manifest_json = serde_json::to_string(&manifest).unwrap();
            let sig = sign_catalog_manifest_dual(&manifest_json, &loaded.bundle).unwrap();
            stage_verified_cowpack_triad(
                &manifest,
                manifest_json.as_bytes(),
                &sig,
                None,
                &raw_bytes,
                out,
            )
            .unwrap()
        };

        let ts = Timespec { sec: 0, nsec: 0 };
        let rootfs_secret_entries = vec![
            CowPackEntry {
                path: "etc".into(),
                kind: CowPackEntryKind::Directory,
                mode: 0o755,
                uid: 0,
                gid: 0,
                mtime: ts,
                xattrs: BTreeMap::new(),
            },
            CowPackEntry {
                path: "etc/shadow".into(),
                kind: CowPackEntryKind::File(b"root:*:0:0:99999:7:::\n".to_vec()),
                mode: 0o640,
                uid: 0,
                gid: 0,
                mtime: ts,
                xattrs: BTreeMap::new(),
            },
        ];
        let pulled_rootfs = stage_pulled(
            DdiKind::Rootfs,
            "secroot",
            rootfs_secret_entries,
            &root.join("pulled-rootfs-sec"),
        );
        assert_eq!(
            fs::symlink_metadata(&pulled_rootfs.raw_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o600,
            "R3-H12: pulled rootfs containing 0640 file must be written 0600"
        );

        let boot_secret_entries = vec![
            CowPackEntry {
                path: "boot".into(),
                kind: CowPackEntryKind::Directory,
                mode: 0o700,
                uid: 0,
                gid: 0,
                mtime: ts,
                xattrs: BTreeMap::new(),
            },
            CowPackEntry {
                path: "boot/secret.key".into(),
                kind: CowPackEntryKind::File(b"boot-secret".to_vec()),
                mode: 0o600,
                uid: 0,
                gid: 0,
                mtime: ts,
                xattrs: BTreeMap::new(),
            },
        ];
        let pulled_boot = stage_pulled(
            DdiKind::Boot,
            "secboot",
            boot_secret_entries,
            &root.join("pulled-boot-sec"),
        );
        assert_eq!(
            fs::symlink_metadata(&pulled_boot.raw_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o600,
            "R3-H12: pulled boot archive containing 0700/0600 entries must be written 0600"
        );

        let rootfs_public_entries = vec![
            CowPackEntry {
                path: "usr".into(),
                kind: CowPackEntryKind::Directory,
                mode: 0o755,
                uid: 0,
                gid: 0,
                mtime: ts,
                xattrs: BTreeMap::new(),
            },
            CowPackEntry {
                path: "usr/readme.txt".into(),
                kind: CowPackEntryKind::File(b"public\n".to_vec()),
                mode: 0o644,
                uid: 0,
                gid: 0,
                mtime: ts,
                xattrs: BTreeMap::new(),
            },
        ];
        let pulled_pub_rootfs = stage_pulled(
            DdiKind::Rootfs,
            "pubroot",
            rootfs_public_entries,
            &root.join("pulled-rootfs-pub"),
        );
        assert_eq!(
            fs::symlink_metadata(&pulled_pub_rootfs.raw_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o644,
            "R3-H12: pulled org rootfs with only world-readable entries stays 0644"
        );

        // 4. R3-M12: Canonicalized/normalized alternate spellings of `/home` route through
        //    `HOMED_IOC_REMOVE` rather than falling back to `HOMED_IOC_LIST` + direct `unlink`.
        let default_home = Path::new("/home");
        for spelling in ["/home/", "/./home", "/var/../home", "/home/."] {
            assert!(
                is_managed_home_dir(Path::new(spelling), default_home),
                "R3-M12: '{spelling}' must match managed /home"
            );
            let mut routed = false;
            let (removed, _) = remove_local_image_with(
                DdiKind::Home,
                "alice",
                None,
                false,
                Path::new(spelling),
                false,
                |_| unreachable!(),
                || unreachable!("R3-M12: '{spelling}' must route through HOMED_IOC_REMOVE"),
                |req| {
                    routed = true;
                    Ok(HomedRemoveResp {
                        user_name: req.user_name.clone(),
                        removed_storage: true,
                    })
                },
            )
            .unwrap();
            assert!(routed);
            assert!(!removed.is_empty());
        }
        let target_home = root.join("real-home");
        let link_home = root.join("link-home");
        fs::create_dir_all(&target_home).unwrap();
        std::os::unix::fs::symlink(&target_home, &link_home).unwrap();
        assert!(
            is_managed_home_dir(&link_home, &target_home),
            "R3-M12: symlink to managed home dir must match via canonicalize"
        );
        assert!(!is_managed_home_dir(&root.join("other-home"), &target_home));

        // 5. R4-H6: `is_managed_home_dir` MUST NOT fall through to lexical matching when
        //    canonicalize yields a different directory (`--dir /home/symlink_to_staging/..`)
        //    or when `store_dir` does not exist (`--dir /home/missing/..`, dangling symlink).
        let staging_dir = root.join("staging");
        let staging_sub = staging_dir.join("sub");
        fs::create_dir_all(&staging_sub).unwrap();
        let symlink_to_staging = target_home.join("symlink_to_staging");
        std::os::unix::fs::symlink(&staging_sub, &symlink_to_staging).unwrap();
        let symlink_dotdot = symlink_to_staging.join("..");
        assert!(
            !is_managed_home_dir(&symlink_dotdot, &target_home),
            "R4-H6: symlink_to_staging/.. resolves to staging dir and MUST NOT match managed home"
        );

        let real_sub = target_home.join("real-sub");
        fs::create_dir_all(&real_sub).unwrap();
        assert!(
            is_managed_home_dir(&real_sub.join(".."), &target_home),
            "real_sub/.. legitimately canonicalizes to managed home"
        );

        let missing_dotdot = target_home.join("missing").join("..");
        assert!(
            !is_managed_home_dir(&missing_dotdot, &target_home),
            "R4-H6: missing/.. MUST NOT lexically match managed home"
        );

        let dangling_link = target_home.join("dangling_symlink");
        std::os::unix::fs::symlink(root.join("does-not-exist/sub"), &dangling_link).unwrap();
        assert!(
            !is_managed_home_dir(&dangling_link.join(".."), &target_home),
            "R4-H6: dangling_symlink/.. MUST NOT lexically match managed home"
        );

        let nonexistent_home = root.join("nonexistent-home");
        assert!(
            !is_managed_home_dir(&nonexistent_home.join("missing").join(".."), &nonexistent_home),
            "R4-H6: nonexistent-home/missing/.. MUST NOT lexically collapse .."
        );
        assert!(
            is_managed_home_dir(&nonexistent_home.join("."), &nonexistent_home),
            "nonexistent-home/. still matches nonexistent-home without .. traversal"
        );

        // End-to-end `remove_local_image_with`: `/home/missing-r4-h6/..` MUST NOT route to
        // `HOMED_IOC_REMOVE { purge_storage: true }`!
        let mut queried_list = false;
        let err = remove_local_image_with(
            DdiKind::Home,
            "alice",
            None,
            false,
            Path::new("/home/nonexistent-r4-h6-staging/.."),
            false,
            |_| unreachable!(),
            || {
                queried_list = true;
                Ok(HomedListResp { users: vec![] })
            },
            |_| unreachable!("R4-H6: /home/nonexistent/.. must NEVER invoke HOMED_IOC_REMOVE"),
        )
        .unwrap_err();
        assert!(
            queried_list && err.contains("cannot access store"),
            "R4-H6: expected store access failure after HOMED_IOC_LIST check, got: {err}"
        );

        // End-to-end `remove_local_image_with`: custom staging dir via symlink/.. only removes
        // the staging copy and never invokes `HOMED_IOC_REMOVE` or touches `target_home/alice.home`.
        let staged_alice = staging_dir.join("alice.home");
        let managed_alice = target_home.join("alice.home");
        fs::write(&staged_alice, b"staged").unwrap();
        fs::write(&managed_alice, b"managed").unwrap();
        let (removed_staged, _) = remove_local_image_with(
            DdiKind::Home,
            "alice",
            None,
            false,
            &symlink_dotdot,
            false,
            |_| unreachable!(),
            || Ok(HomedListResp { users: vec![] }),
            |_| unreachable!("R4-H6: staging symlink/.. must NEVER invoke HOMED_IOC_REMOVE"),
        )
        .unwrap();
        assert_eq!(removed_staged.len(), 1);
        assert!(!staged_alice.exists(), "staged copy should be removed");
        assert!(managed_alice.exists(), "managed home image must remain intact");

        let _ = fs::remove_dir_all(&root);
    }
}
