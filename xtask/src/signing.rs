//! Shared Pure-PQC dual-signature key management, monotonic release-sequence locking,
//! and retained-release-preserving `/boot` staging helpers used by `main`, `dev`, and `deploy`.

use crate::{Result, package};
use os_image::{
    ALG_ML_DSA_87, ALG_SLH_DSA_SHA2_256S, Image, Kind, ML_DSA_87_SEED_LEN, Node, Release,
    SIGNING_DOMAIN_IMAGE_V4, SIGNING_DOMAIN_KERNEL_V4, SIGNING_DOMAIN_RELEASE_V4,
    SLH_DSA_SHA2_256S_SECRET_KEY_LEN, Trust, TrustKeyEntry, TrustRotationRecord, b64url_encode,
    key_id_hex, mldsa87_public_key_from_seed, parse_trust_rotations, sha384_hex, sign_dual_v4,
    slh_dsa_keygen, slh_dsa_public_key_from_secret, unhex,
};
use serde::{Deserialize, Serialize};
use slh_dsa::signature::rand_core::{Infallible, TryCryptoRng, TryRng};
use std::collections::BTreeSet;
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};

pub struct OsUrandomRng(fs::File);

impl OsUrandomRng {
    pub fn open() -> Result<Self> {
        Ok(Self(fs::File::open("/dev/urandom")?))
    }
}

impl TryRng for OsUrandomRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> std::result::Result<u32, Self::Error> {
        let mut b = [0u8; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> std::result::Result<u64, Self::Error> {
        let mut b = [0u8; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> std::result::Result<(), Self::Error> {
        self.0
            .read_exact(dst)
            .expect("failed to read cryptographic randomness from /dev/urandom");
        Ok(())
    }
}

impl TryCryptoRng for OsUrandomRng {}

pub fn random_bytes(len: usize) -> Result<Vec<u8>> {
    let mut rng = OsUrandomRng::open()?;
    let mut out = vec![0u8; len];
    rng.try_fill_bytes(&mut out).unwrap();
    Ok(out)
}

pub fn ensure_private_dir(path: &Path) -> Result<()> {
    fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

pub fn write_secret_file(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

pub fn replace_secret_file(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_file_name(format!(
        ".{}.tmp-{}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("secret"),
        std::process::id()
    ));
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let res: Result<()> = (|| {
        let mut file = opts.open(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(&tmp, path)?;
        Ok(())
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res
}

pub fn load_mldsa87_seed(path: &Path) -> Result<[u8; ML_DSA_87_SEED_LEN]> {
    let mut bytes = fs::read(path)?;
    let seed: [u8; ML_DSA_87_SEED_LEN] = if bytes.len() == ML_DSA_87_SEED_LEN {
        bytes.as_slice().try_into()?
    } else {
        unhex(std::str::from_utf8(&bytes)?.trim())?
    };
    bytes.fill(0);
    Ok(seed)
}

pub fn load_slh_dsa_sk(path: &Path) -> Result<[u8; SLH_DSA_SHA2_256S_SECRET_KEY_LEN]> {
    let mut bytes = fs::read(path)?;
    let sk: [u8; SLH_DSA_SHA2_256S_SECRET_KEY_LEN] =
        if bytes.len() == SLH_DSA_SHA2_256S_SECRET_KEY_LEN {
            bytes.as_slice().try_into()?
        } else {
            unhex(std::str::from_utf8(&bytes)?.trim())?
        };
    bytes.fill(0);
    Ok(sk)
}

pub fn ensure_rotatable_trust(trust: &Trust) -> Result<()> {
    let has_mldsa = trust
        .root_mldsa_keys
        .keys()
        .any(|k| !trust.revoked.contains(k));
    if !has_mldsa {
        return Err(
            "trust anchor must include at least one non-revoked root_mldsa_keys entry (pass --root-mldsa-key-file or a rotatable --trust-in)"
                .into(),
        );
    }
    let has_slh = trust
        .root_slh_keys
        .keys()
        .any(|k| !trust.revoked.contains(k));
    if !has_slh {
        return Err(
            "trust anchor must include at least one non-revoked root_slh_keys entry (pass --root-slh-key-file or a rotatable --trust-in)"
                .into(),
        );
    }
    Ok(())
}

/// Enforce `MANIFEST_MAX` (4 MiB) on BOTH the standalone `trust-rotations.json` file AND the
/// combined `/boot/entries` JSON envelope so clients and the Worker never reject a published history.
pub fn check_rotation_bundle_size(
    records: &[TrustRotationRecord],
    next_trust: &Trust,
    raw_next: &[u8],
) -> Result<Vec<u8>> {
    let rotations_bytes = serde_json::to_vec(records)?;
    if rotations_bytes.len() > os_image::MANIFEST_MAX {
        return Err(format!(
            "trust-rotations.json serialized size ({} bytes) exceeds MANIFEST_MAX ({} bytes); prune obsolete history before rotating",
            rotations_bytes.len(),
            os_image::MANIFEST_MAX
        )
        .into());
    }
    let entries_preview = serde_json::json!({
        "format": "os.boot",
        "version": os_image::RELEASE_VERSION,
        "default": "0".repeat(96),
        "protocol": os_image::PROTOCOL,
        "schema": os_image::SCHEMA,
        "trust": next_trust,
        "trust_b64": b64url_encode(raw_next),
        "trust_rotations": records,
    });
    let entries_bytes = serde_json::to_vec(&entries_preview)?;
    if entries_bytes.len() > os_image::MANIFEST_MAX {
        return Err(format!(
            "/boot/entries serialized size with trust-rotations.json ({} bytes) exceeds MANIFEST_MAX ({} bytes); prune obsolete history before rotating",
            entries_bytes.len(),
            os_image::MANIFEST_MAX
        )
        .into());
    }
    Ok(rotations_bytes)
}

pub fn generate_key_file(alg: &str, out: &Path) -> Result<(Vec<u8>, String)> {
    let mut rng = OsUrandomRng::open()?;
    match alg {
        ALG_ML_DSA_87 => {
            let mut seed = [0u8; ML_DSA_87_SEED_LEN];
            rng.try_fill_bytes(&mut seed).unwrap();
            write_secret_file(out, &seed)?;
            let pk = mldsa87_public_key_from_seed(&seed);
            seed.fill(0);
            let kid = key_id_hex(ALG_ML_DSA_87, &pk);
            Ok((pk, kid))
        }
        ALG_SLH_DSA_SHA2_256S => {
            let mut sk = slh_dsa_keygen(&mut rng);
            write_secret_file(out, &sk)?;
            let pk = slh_dsa_public_key_from_secret(&sk)?;
            sk.fill(0);
            let kid = key_id_hex(ALG_SLH_DSA_SHA2_256S, &pk);
            Ok((pk, kid))
        }
        other => Err(format!(
            "unsupported --alg {other} (expected {ALG_ML_DSA_87} or {ALG_SLH_DSA_SHA2_256S})"
        )
        .into()),
    }
}

#[derive(Clone, Debug)]
pub struct DualKeyset {
    pub root_mldsa: PathBuf,
    pub root_slh: PathBuf,
    pub release_mldsa: PathBuf,
    pub release_slh: PathBuf,
    pub trust_json: PathBuf,
    pub trust_sha384: String,
    pub newly_generated: bool,
}

/// Ensure a cohesive dual-PQC signing keyset exists in `dir` (`0700` dir, `0600` private keys).
pub fn ensure_dual_keyset(dir: &Path) -> Result<DualKeyset> {
    ensure_private_dir(dir)?;
    let root_mldsa = dir.join("root.mldsa.seed");
    let root_slh = dir.join("root.slh.sk");
    let release_mldsa = dir.join("release.mldsa.seed");
    let release_slh = dir.join("release.slh.sk");
    let trust_json = dir.join("trust.json");
    let trust_pin_file = dir.join("trust.sha384");

    if release_mldsa.is_file() && release_slh.is_file() && trust_json.is_file() {
        let raw_trust = fs::read(&trust_json)?;
        let parsed = Trust::parse(&raw_trust)?;
        ensure_rotatable_trust(&parsed)?;
        let trust_sha384 = sha384_hex(&raw_trust);
        package::replace(&trust_pin_file, format!("{trust_sha384}\n").as_bytes())?;
        return Ok(DualKeyset {
            root_mldsa,
            root_slh,
            release_mldsa,
            release_slh,
            trust_json,
            trust_sha384,
            newly_generated: false,
        });
    }

    if root_mldsa.exists()
        || root_slh.exists()
        || release_mldsa.exists()
        || release_slh.exists()
        || trust_json.exists()
    {
        return Err(format!(
            "partial or inconsistent signing keyset in {}; inspect or use a fresh directory",
            dir.display()
        )
        .into());
    }

    let (root_ml_pk, _) = generate_key_file(ALG_ML_DSA_87, &root_mldsa)?;
    let (root_slh_pk, _) = generate_key_file(ALG_SLH_DSA_SHA2_256S, &root_slh)?;
    let (rel_ml_pk, _) = generate_key_file(ALG_ML_DSA_87, &release_mldsa)?;
    let (rel_slh_pk, _) = generate_key_file(ALG_SLH_DSA_SHA2_256S, &release_slh)?;

    let mut trust = Trust::default();
    let (rk_ml, re_ml) = TrustKeyEntry::new(ALG_ML_DSA_87, &root_ml_pk)?;
    trust.root_mldsa_keys.insert(rk_ml, re_ml);
    let (rk_slh, re_slh) = TrustKeyEntry::new(ALG_SLH_DSA_SHA2_256S, &root_slh_pk)?;
    trust.root_slh_keys.insert(rk_slh, re_slh);
    let (lk_ml, le_ml) = TrustKeyEntry::new(ALG_ML_DSA_87, &rel_ml_pk)?;
    trust.release_keys.insert(lk_ml, le_ml);
    let (lk_slh, le_slh) = TrustKeyEntry::new(ALG_SLH_DSA_SHA2_256S, &rel_slh_pk)?;
    trust.release_slh_keys.insert(lk_slh, le_slh);
    ensure_rotatable_trust(&trust)?;

    let raw_trust = serde_json::to_vec(&trust)?;
    let trust_sha384 = sha384_hex(&raw_trust);
    package::replace(&trust_json, &raw_trust)?;
    package::replace(&trust_pin_file, format!("{trust_sha384}\n").as_bytes())?;

    Ok(DualKeyset {
        root_mldsa,
        root_slh,
        release_mldsa,
        release_slh,
        trust_json,
        trust_sha384,
        newly_generated: true,
    })
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseSeqState {
    pub release_seq: u64,
    #[serde(default)]
    pub last_release_id: String,
}

/// Exclusive file lock guarding monotonic `release-state.json` allocation against concurrent
/// invocations and failing closed on corrupt JSON or sequence regression.
pub struct ReleaseSeqLock {
    lock_path: PathBuf,
    state_path: PathBuf,
    previous: ReleaseSeqState,
}

impl ReleaseSeqLock {
    pub fn acquire(state_dir: &Path) -> Result<Self> {
        ensure_private_dir(state_dir)?;
        let lock_path = state_dir.join(".release-state.lock");
        let state_path = state_dir.join("release-state.json");
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut lf = opts.open(&lock_path).map_err(|err| {
            if err.kind() == ErrorKind::AlreadyExists {
                format!(
                    "release sequence lock already held at {} (another release/dev staging process may be running)",
                    lock_path.display()
                )
            } else {
                format!("failed to acquire {}: {err}", lock_path.display())
            }
        })?;
        let _ = writeln!(lf, "{}", std::process::id());
        let previous = match fs::read(&state_path) {
            Ok(bytes) => serde_json::from_slice::<ReleaseSeqState>(&bytes).map_err(|err| {
                format!(
                    "corrupt release sequence state at {} ({err}); refusing to reset monotonic release_seq to 1",
                    state_path.display()
                )
            })?,
            Err(err) if err.kind() == ErrorKind::NotFound => ReleaseSeqState::default(),
            Err(err) => {
                let _ = fs::remove_file(&lock_path);
                return Err(err.into());
            }
        };
        Ok(Self {
            lock_path,
            state_path,
            previous,
        })
    }

    pub fn next_seq(&self, explicit: Option<u64>) -> Result<u64> {
        let min_next = self.previous.release_seq.saturating_add(1).max(1);
        match explicit {
            Some(seq) => {
                if seq <= self.previous.release_seq {
                    return Err(format!(
                        "refusing --release-seq {seq}: must strictly exceed recorded high-water mark {} in {}",
                        self.previous.release_seq,
                        self.state_path.display()
                    )
                    .into());
                }
                if seq > 9_007_199_254_740_991 {
                    return Err(format!("--release-seq out of JS safe integer range: {seq}").into());
                }
                Ok(seq)
            }
            None => Ok(min_next),
        }
    }

    pub fn commit(&self, release_seq: u64, release_id: &str) -> Result<()> {
        let next = ReleaseSeqState {
            release_seq,
            last_release_id: release_id.to_string(),
        };
        replace_secret_file(&self.state_path, &serde_json::to_vec_pretty(&next)?)
    }
}

impl Drop for ReleaseSeqLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.lock_path);
    }
}

pub struct SignBundleOutcome {
    pub release_id: String,
    pub trust_sha384: String,
    pub trust_bytes: Vec<u8>,
}

#[allow(clippy::too_many_arguments)]
pub fn sign_bundle(
    bundle: &Path,
    key_file: &Path,
    slh_key_file: &Path,
    trust_in: Option<&Path>,
    root_mldsa_key_file: Option<&Path>,
    root_slh_key_file: Option<&Path>,
    min_release_seq: Option<u64>,
    now: Option<u64>,
) -> Result<SignBundleOutcome> {
    if trust_in.is_some()
        && (root_mldsa_key_file.is_some()
            || root_slh_key_file.is_some()
            || min_release_seq.is_some())
    {
        return Err(
            "--trust-in is strictly read-only and cannot be combined with --root-mldsa-key-file, --root-slh-key-file, or --min-release-seq (use `xtask rotate` for key or floor updates)"
                .into(),
        );
    }
    let id = package::verify(bundle, None)?;
    let mut release_seed = load_mldsa87_seed(key_file)?;
    let mut release_slh_sk = match load_slh_dsa_sk(slh_key_file) {
        Ok(sk) => sk,
        Err(e) => {
            release_seed.fill(0);
            return Err(e);
        }
    };
    let release_pk = mldsa87_public_key_from_seed(&release_seed);
    let release_slh_pk = match slh_dsa_public_key_from_secret(&release_slh_sk) {
        Ok(pk) => pk,
        Err(e) => {
            release_seed.fill(0);
            release_slh_sk.fill(0);
            return Err(e.into());
        }
    };
    let release_bytes = fs::read(bundle.join("release.json"))?;
    let release = Release::parse(&release_bytes)?;
    let (rel_kid, rel_entry) = TrustKeyEntry::new(ALG_ML_DSA_87, &release_pk)?;
    let (rel_slh_kid, rel_slh_entry) =
        TrustKeyEntry::new(ALG_SLH_DSA_SHA2_256S, &release_slh_pk)?;

    let (trust, trust_bytes) = if let Some(trust_in_path) = trust_in {
        let orig_bytes = match fs::read(trust_in_path) {
            Ok(b) => b,
            Err(e) => {
                release_seed.fill(0);
                release_slh_sk.fill(0);
                return Err(e.into());
            }
        };
        let orig_trust = match Trust::parse(&orig_bytes) {
            Ok(t) => t,
            Err(e) => {
                release_seed.fill(0);
                release_slh_sk.fill(0);
                return Err(e.into());
            }
        };
        if orig_trust.revoked.contains(&rel_kid) || orig_trust.revoked.contains(&rel_slh_kid) {
            release_seed.fill(0);
            release_slh_sk.fill(0);
            return Err("release signing key is revoked in --trust-in".into());
        }
        let direct_pair = orig_trust.release_keys.get(&rel_kid) == Some(&rel_entry)
            && orig_trust.release_slh_keys.get(&rel_slh_kid) == Some(&rel_slh_entry);
        let delegated_pair = if !direct_pair {
            let ts = now.unwrap_or_else(|| {
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0)
            });
            orig_trust.delegations.iter().any(|d| {
                d.delegation.dsa_kid_hex == rel_kid
                    && d.delegation.slh_kid_hex == rel_slh_kid
                    && d.verify_cold_root_delegation_v4(&orig_trust, ts).is_ok()
            })
        } else {
            false
        };
        if !direct_pair && !delegated_pair {
            release_seed.fill(0);
            release_slh_sk.fill(0);
            return Err(
                "release dual signing keypair (ML-DSA-87 + SLH-DSA-SHA2-256s) is not provisioned in --trust-in release_keys/release_slh_keys or active delegations (add keys via `xtask rotate`)"
                    .into(),
            );
        }
        if let Err(err) = ensure_rotatable_trust(&orig_trust) {
            release_seed.fill(0);
            release_slh_sk.fill(0);
            return Err(err);
        }
        (orig_trust, orig_bytes)
    } else {
        let Some(root_mldsa_path) = root_mldsa_key_file else {
            release_seed.fill(0);
            release_slh_sk.fill(0);
            return Err(
                "creating a fresh rotatable trust anchor requires --root-mldsa-key-file and --root-slh-key-file (or pass --trust-in PUBLIC_TRUST_JSON)"
                    .into(),
            );
        };
        let Some(root_slh_path) = root_slh_key_file else {
            release_seed.fill(0);
            release_slh_sk.fill(0);
            return Err(
                "creating a fresh rotatable trust anchor requires --root-mldsa-key-file and --root-slh-key-file (or pass --trust-in PUBLIC_TRUST_JSON)"
                    .into(),
            );
        };
        let mut trust = Trust {
            min_release_seq: min_release_seq.unwrap_or(0),
            ..Trust::default()
        };
        trust.release_keys.insert(rel_kid, rel_entry);
        trust.release_slh_keys.insert(rel_slh_kid, rel_slh_entry);
        let mut root_seed = load_mldsa87_seed(root_mldsa_path)?;
        let root_pk = mldsa87_public_key_from_seed(&root_seed);
        root_seed.fill(0);
        let (kid, entry) = TrustKeyEntry::new(ALG_ML_DSA_87, &root_pk)?;
        trust.root_mldsa_keys.insert(kid, entry);
        let mut root_sk = load_slh_dsa_sk(root_slh_path)?;
        let root_pk = slh_dsa_public_key_from_secret(&root_sk)?;
        root_sk.fill(0);
        let (kid, entry) = TrustKeyEntry::new(ALG_SLH_DSA_SHA2_256S, &root_pk)?;
        trust.root_slh_keys.insert(kid, entry);
        if let Err(err) = ensure_rotatable_trust(&trust) {
            release_seed.fill(0);
            release_slh_sk.fill(0);
            return Err(err);
        }
        let bytes = serde_json::to_vec(&trust)?;
        (trust, bytes)
    };

    if let Err(err) = trust.check_release_seq(&release) {
        release_seed.fill(0);
        release_slh_sk.fill(0);
        return Err(err.into());
    }

    let sign_fn = |domain: &str, data: &[u8]| -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(&sign_dual_v4(
            domain,
            data,
            &release_seed,
            &release_slh_sk,
        )?)?)
    };
    let sign_all: Result<()> = (|| {
        for image in release.images() {
            let data = fs::read(bundle.join(format!("images/{image}.json")))?;
            Image::parse(&data)?;
            package::replace(
                &bundle.join(format!("images/{image}.sig")),
                &sign_fn(SIGNING_DOMAIN_IMAGE_V4, &data)?,
            )?;
        }
        package::replace(
            &bundle.join(format!("releases/{id}/signature.json")),
            &sign_fn(SIGNING_DOMAIN_RELEASE_V4, &release_bytes)?,
        )?;
        let kernel_bytes = fs::read(bundle.join(format!("releases/{id}/kernel.json")))?;
        package::replace(
            &bundle.join(format!("releases/{id}/kernel.sig")),
            &sign_fn(SIGNING_DOMAIN_KERNEL_V4, &kernel_bytes)?,
        )?;
        let initramfs_desc_bytes = fs::read(bundle.join(format!("releases/{id}/initramfs.json")))?;
        package::replace(
            &bundle.join(format!("releases/{id}/initramfs.sig")),
            &sign_fn(SIGNING_DOMAIN_KERNEL_V4, &initramfs_desc_bytes)?,
        )?;
        Ok(())
    })();
    release_seed.fill(0);
    release_slh_sk.fill(0);
    sign_all?;

    let trust_sha384 = sha384_hex(&trust_bytes);
    package::replace(&bundle.join("publisher.json"), &trust_bytes)?;
    package::verify_at(bundle, Some(&trust), now)?;
    Ok(SignBundleOutcome {
        release_id: id,
        trust_sha384,
        trust_bytes,
    })
}

fn copy_immutable_checked(src: &Path, dst: &Path) -> Result<()> {
    let bytes = fs::read(src).map_err(|e| format!("reading {}: {e}", src.display()))?;
    if dst.exists() {
        let existing = fs::read(dst).map_err(|e| format!("reading {}: {e}", dst.display()))?;
        if existing != bytes {
            return Err(format!("immutable release artifact collision at {}", dst.display()).into());
        }
        return Ok(());
    }
    package::replace(dst, &bytes)
}

/// Merge ONLY the allowlisted verified artifacts of `src_bundle` into `target_boot`, preserving
/// all previously retained `releases/<old_id>/`, `images/`, `blobs/`, and `trust-rotations.json`
/// so active Worker releases and rollback targets are never broken during deployment.
pub fn merge_verified_boot_bundle(
    src_bundle: &Path,
    target_boot: &Path,
    trust_bytes: &[u8],
) -> Result<String> {
    let trust = Trust::parse(trust_bytes)?;
    let release_id = package::verify_at(src_bundle, Some(&trust), None)?;
    let release_bytes = fs::read(src_bundle.join("release.json"))?;
    let release = Release::parse(&release_bytes)?;

    fs::create_dir_all(target_boot.join("blobs"))?;
    fs::create_dir_all(target_boot.join("images"))?;
    fs::create_dir_all(target_boot.join(format!("releases/{release_id}")))?;

    // 1. Copy content-addressed images, signatures, referenced blobs, and Kind::Boot release assets.
    let mut needed_blobs: BTreeSet<String> = BTreeSet::new();
    for img_id in release.images() {
        let img_json_rel = format!("images/{img_id}.json");
        let img_sig_rel = format!("images/{img_id}.sig");
        let raw_img = fs::read(src_bundle.join(&img_json_rel))?;
        let img = Image::parse(&raw_img)?;
        for entry in &img.entries {
            if let Node::File { sha384, .. } = &entry.node {
                needed_blobs.insert(sha384.clone());
                if img.kind == Kind::Boot {
                    let asset_rel = format!("releases/{release_id}/assets{}", entry.path);
                    copy_immutable_checked(
                        &src_bundle.join(&asset_rel),
                        &target_boot.join(&asset_rel),
                    )?;
                }
            }
        }
        copy_immutable_checked(
            &src_bundle.join(&img_json_rel),
            &target_boot.join(&img_json_rel),
        )?;
        copy_immutable_checked(
            &src_bundle.join(&img_sig_rel),
            &target_boot.join(&img_sig_rel),
        )?;
    }
    for blob_id in needed_blobs {
        let rel = format!("blobs/{blob_id}");
        copy_immutable_checked(&src_bundle.join(&rel), &target_boot.join(&rel))?;
    }

    // 2. Copy verified per-release descriptors & signatures (including optional recovery-manifest.json).
    for rel_file in [
        "manifest.json",
        "signature.json",
        "kernel.json",
        "kernel.sig",
        "initramfs.json",
        "initramfs.sig",
        "recovery-manifest.json",
    ] {
        let rel = format!("releases/{release_id}/{rel_file}");
        let src_path = src_bundle.join(&rel);
        if src_path.is_file() {
            copy_immutable_checked(&src_path, &target_boot.join(&rel))?;
        }
    }
    let root_recovery = src_bundle.join("recovery-manifest.json");
    if root_recovery.is_file() {
        package::replace(
            &target_boot.join("recovery-manifest.json"),
            &fs::read(&root_recovery)?,
        )?;
    }

    // 3. Preserve or validate-and-update `trust-rotations.json`.
    let src_rotations = src_bundle.join("trust-rotations.json");
    if src_rotations.is_file() {
        let rot_bytes = fs::read(&src_rotations)?;
        parse_trust_rotations(&rot_bytes)?;
        package::replace(&target_boot.join("trust-rotations.json"), &rot_bytes)?;
    }

    // 4. Atomically update top-level pointers last (only after all blobs/images/release files exist).
    package::replace(&target_boot.join("publisher.json"), trust_bytes)?;
    package::replace(&target_boot.join("trust.json"), trust_bytes)?;
    package::replace(&target_boot.join("release.json"), &release_bytes)?;

    package::verify_at(target_boot, Some(&trust), None)?;
    Ok(release_id)
}

/// Assemble, dual-sign, verify, and merge `/boot` (preserving previously retained releases and
/// `trust-rotations.json`) into `target_boot`.
pub fn stage_signed_boot_into(
    dist_dir: &Path,
    target_boot: &Path,
    keyset: &DualKeyset,
    release_name: &str,
    release_seq: u64,
) -> Result<SignBundleOutcome> {
    static STAGE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let canon_dist = fs::canonicalize(dist_dir)?;
    let stage_base = match crate::paths::os_root() {
        Ok(os_dir) if !os_dir.starts_with(&canon_dist) => os_dir,
        _ => canon_dist
            .parent()
            .ok_or("cannot determine parent directory for boot staging")?
            .to_path_buf(),
    };
    let staging = stage_base.join(format!(
        ".boot-staging-{}-{}",
        std::process::id(),
        STAGE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    if staging.starts_with(&canon_dist) {
        return Err(format!(
            "boot staging directory {} must not overlap assets directory {}",
            staging.display(),
            canon_dist.display()
        )
        .into());
    }
    if staging.exists() {
        fs::remove_dir_all(&staging)?;
    }
    let res: Result<SignBundleOutcome> = (|| {
        package::boot_with_options(
            dist_dir,
            &staging,
            release_name,
            &[],
            &[],
            Some(release_seq),
            false,
        )?;
        let signed = sign_bundle(
            &staging,
            &keyset.release_mldsa,
            &keyset.release_slh,
            Some(&keyset.trust_json),
            None,
            None,
            None,
            None,
        )?;
        merge_verified_boot_bundle(&staging, target_boot, &signed.trust_bytes)?;
        let _ = fs::remove_dir_all(&staging);
        Ok(signed)
    })();
    if res.is_err() {
        let _ = fs::remove_dir_all(&staging);
    }
    res
}

/// Return the recorded `build.record.sha384` from `boot_dir`'s `Kind::Boot` image provenance, if valid.
pub fn boot_recorded_build_sha384(boot_dir: &Path) -> Option<String> {
    let release_bytes = fs::read(boot_dir.join("release.json")).ok()?;
    let release = Release::parse(&release_bytes).ok()?;
    let img_bytes = fs::read(boot_dir.join(format!("images/{}.json", release.boot))).ok()?;
    let img = Image::parse(&img_bytes).ok()?;
    img.provenance.get("build.record.sha384").cloned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn release_seq_lock_fails_closed_on_corrupt_state_and_regression() {
        let dir = std::env::temp_dir().join(format!(
            "os-xtask-seq-lock-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        {
            let lock = ReleaseSeqLock::acquire(&dir).unwrap();
            assert_eq!(lock.next_seq(None).unwrap(), 1);
            assert_eq!(lock.next_seq(Some(5)).unwrap(), 5);
            // Concurrent lock fails closed while held.
            assert!(ReleaseSeqLock::acquire(&dir).is_err());
            lock.commit(5, "rel-5").unwrap();
        }

        {
            let lock = ReleaseSeqLock::acquire(&dir).unwrap();
            assert_eq!(lock.next_seq(None).unwrap(), 6);
            assert!(lock.next_seq(Some(5)).is_err(), "regression to 5 must fail");
            assert!(lock.next_seq(Some(4)).is_err(), "regression to 4 must fail");
            assert_eq!(lock.next_seq(Some(7)).unwrap(), 7);
        }

        // Corrupt state file must fail closed instead of silently resetting to 1.
        fs::write(dir.join("release-state.json"), b"{not valid json").unwrap();
        let err = ReleaseSeqLock::acquire(&dir).err().expect("corrupt JSON must fail");
        assert!(err.to_string().contains("corrupt release sequence state"));

        let _ = fs::remove_dir_all(&dir);
    }
}
