//! Shared Wave E client-side zero-knowledge volume encryption helpers for `cowfs re-encrypt` and
//! `cowfsck` (`crates/utilities/src/`).
//!
//! Portable across native Unix hosts and `wasm32-wasip1`:
//! - Enforces strict owner-only (`0600` / `0400`, no symlinks, regular files only) permissions on
//!   private key files before reading secret seeds or DEKs.
//! - Creates output key/keyring/update files atomically with `0600` permissions.
//! - Zeroizes every `ML-KEM-1024` seed, `ML-DSA-87` seed, and 32-byte `VolumeDek` on drop.
//! - Parses `GET /api/volumes/members-keys?volume=<id>` responses matching the canonical Wave E
//!   contract (`members` for DEK wrapping; `granters` for verifying active and historical
//!   pre-revocation `DekWrapV2` signatures).

use abi::fs::Timespec;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use cowfs::reencrypt::reencrypt_volume_tree;
use cowtree::store::CommitOutcome;
use cowtree::{
    CommitRequest, HeadStore, KEY_EPOCH_INITIAL, KeyEpoch, KeyEpochUpdate, LineageKeyring,
    MAX_DEK_WRAPS_PER_UPDATE, PackStore, StoredDekWrap, VolumeCryptoContext, VolumeDek, VolumeId,
    WriterMode, digest_to_hex, generate_lineage_id, lineage_id_from_hex, lineage_id_to_hex, sha384,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Maximum size of a private key or DEK wrap JSON file read from disk (`256 KiB`).
const MAX_KEY_FILE_BYTES: usize = 256 * 1024;
/// Maximum size of a recipients / `members-keys` directory JSON file (`4 MiB`).
const MAX_DIRECTORY_FILE_BYTES: usize = 4 * 1024 * 1024;

/// Decoded caller PQC key bundle (`ML-KEM-1024` + `ML-DSA-87`), scrubbed from memory on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub(crate) struct CallerKeyBundle {
    pub kem_seed: [u8; pqc_auth::ML_KEM_1024_SEED_LEN],
    pub dsa_seed: [u8; pqc_auth::ML_DSA_87_SEED_LEN],
    #[zeroize(skip)]
    pub kem_pk: Vec<u8>,
    #[zeroize(skip)]
    pub dsa_pk: Vec<u8>,
    #[zeroize(skip)]
    pub kem_kid_hex: String,
    #[zeroize(skip)]
    pub dsa_kid_hex: String,
}

impl CallerKeyBundle {
    pub(crate) fn from_seeds(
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
}

/// Active member entry returned by `GET /api/volumes/members-keys?volume=<id>`.
#[derive(Clone, Debug, Deserialize)]
pub(crate) struct MemberKeyRecord {
    #[allow(dead_code)]
    #[serde(default)]
    pub uid: Option<u64>,
    #[serde(default)]
    pub user_id: Option<String>,
    #[allow(dead_code)]
    #[serde(default)]
    pub principal_kind: Option<String>,
    pub ml_kem_1024_pk_b64: String,
    #[serde(default)]
    pub kem_kid_hex: Option<String>,
    #[serde(default)]
    pub ml_dsa_87_pk_b64: Option<String>,
    #[serde(default)]
    pub dsa_kid_hex: Option<String>,
}

/// Signing-only granter entry returned by `GET /api/volumes/members-keys?volume=<id>`
/// (includes both `active: true` and historical/revoked `active: false` granters so remaining
/// members can verify pre-revocation `DekWrapV2` wraps before rekeying/re-encrypting).
#[derive(Clone, Debug, Deserialize)]
pub(crate) struct GranterKeyRecord {
    #[allow(dead_code)]
    #[serde(default)]
    pub uid: Option<u64>,
    #[allow(dead_code)]
    #[serde(default)]
    pub user_id: Option<String>,
    #[allow(dead_code)]
    #[serde(default)]
    pub principal_kind: Option<String>,
    pub ml_dsa_87_pk_b64: String,
    #[serde(default)]
    pub dsa_kid_hex: Option<String>,
    #[allow(dead_code)]
    #[serde(default)]
    pub active: Option<bool>,
}

/// Wire response schema of `GET /api/volumes/members-keys?volume=<id>`.
#[derive(Clone, Debug, Deserialize)]
pub(crate) struct MembersKeysDirectory {
    #[allow(dead_code)]
    #[serde(default)]
    pub volume: Option<String>,
    #[allow(dead_code)]
    #[serde(default)]
    pub tenant: Option<String>,
    #[serde(default)]
    pub members: Vec<MemberKeyRecord>,
    #[serde(default)]
    pub granters: Vec<GranterKeyRecord>,
}

/// Verified recipient `ML-KEM-1024` encapsulation key ready for `wrap_volume_dek_v2`.
#[derive(Clone, Debug)]
#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
pub(crate) struct RecipientKemKey {
    pub kem_pk: Vec<u8>,
    pub kem_kid_hex: String,
    #[allow(dead_code)]
    pub label: Option<String>,
}

/// JSON summary printed by `cowfs re-encrypt --json` (NEVER includes raw DEKs or secret seeds).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
pub(crate) struct ReencryptCliReport {
    pub volume: String,
    pub epoch: u64,
    pub old_root: String,
    pub new_root: String,
    pub new_lineage_id: String,
    pub new_key_epoch: KeyEpoch,
    pub nodes_rewritten: usize,
    pub blocks_rewritten: usize,
    pub packs_written: usize,
    pub granter_kid_hex: String,
    pub recipient_kids: Vec<String>,
    pub dek_commit_b64: String,
    pub sealed_keyring_bytes: usize,
}

#[derive(Deserialize)]
struct RawDekFile {
    origin_lineage_id: String,
    key_epoch: KeyEpoch,
    dek_b64: String,
}

fn decode_b64url_exact_len(b64: &str, expected: usize, label: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    let raw = Zeroizing::new(
        URL_SAFE_NO_PAD
            .decode(b64.trim())
            .map_err(|_| format!("invalid canonical unpadded base64url for {label}"))?,
    );
    if raw.len() != expected {
        return Err(format!(
            "invalid {label} length: expected {expected} bytes, got {}",
            raw.len()
        ));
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

/// Strictly check owner-only permissions (`0600` or `0400`, no group/other/exec bits, regular file,
/// no symlink) and read up to `MAX_KEY_FILE_BYTES` into a `Zeroizing<Vec<u8>>`.
pub(crate) fn read_private_file_0600(path: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true).custom_flags(libc_o_nofollow());
        let file = opts
            .open(path)
            .map_err(|e| format!("cannot open private key file '{path}': {e}"))?;
        let meta = file
            .metadata()
            .map_err(|e| format!("cannot stat private key file '{path}': {e}"))?;
        if !meta.file_type().is_file() {
            return Err(format!(
                "private key file '{path}' must be a regular file (refusing special file/symlink)"
            ));
        }
        let perms = meta.mode() & 0o7777;
        if perms & 0o7177 != 0 {
            return Err(format!(
                "insecure permissions {:04o} on private key file '{path}' (expected 0600 or 0400)",
                perms
            ));
        }
        read_bounded_zeroizing(file, MAX_KEY_FILE_BYTES, path)
    }
    #[cfg(target_os = "wasi")]
    {
        let st = os_posix::stat(Path::new(path), false)
            .map_err(|e| format!("cannot stat private key file '{path}': {e}"))?;
        if (st.mode & abi::S_IFMT) != abi::S_IFREG {
            return Err(format!(
                "private key file '{path}' must be a regular file (refusing symlink/special file)"
            ));
        }
        let perms = st.mode & 0o7777;
        if perms & 0o7177 != 0 {
            return Err(format!(
                "insecure permissions {:04o} on private key file '{path}' (expected 0600 or 0400)",
                perms
            ));
        }
        let file = std::fs::File::open(path)
            .map_err(|e| format!("cannot open private key file '{path}': {e}"))?;
        read_bounded_zeroizing(file, MAX_KEY_FILE_BYTES, path)
    }
    #[cfg(not(any(unix, target_os = "wasi")))]
    {
        let _ = path;
        Err("0600 private key file permission checks require Unix or WASI".into())
    }
}

#[cfg(unix)]
fn libc_o_nofollow() -> i32 {
    #[cfg(target_os = "linux")]
    {
        0o400_000
    }
    #[cfg(not(target_os = "linux"))]
    {
        0x0100
    }
}

fn read_bounded_zeroizing(
    file: std::fs::File,
    max_bytes: usize,
    path: &str,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut buf = Zeroizing::new(Vec::new());
    file.take((max_bytes + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read '{path}': {e}"))?;
    if buf.len() > max_bytes {
        return Err(format!(
            "file '{path}' exceeds maximum allowed size ({max_bytes} bytes)"
        ));
    }
    Ok(buf)
}

fn read_public_file_bounded(path: &str, max_bytes: usize) -> Result<Vec<u8>, String> {
    let file =
        std::fs::File::open(path).map_err(|e| format!("cannot open file '{path}': {e}"))?;
    let mut buf = Vec::new();
    file.take((max_bytes + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read file '{path}': {e}"))?;
    if buf.len() > max_bytes {
        return Err(format!(
            "file '{path}' exceeds maximum allowed size ({max_bytes} bytes)"
        ));
    }
    Ok(buf)
}

/// Atomically create a new file with mode `0600` (`O_CREAT | O_EXCL` on Unix, restricted umask
/// `0177` on WASI), fsync its contents, and fsync its parent directory (on Unix). Never clobbers
/// an existing file unless `overwrite` is explicitly requested (in which case a `0600` sibling
/// file is written, synced, renamed, and the parent directory is synced).
#[cfg(test)]
pub(crate) fn write_private_file_0600(
    path: &str,
    bytes: &[u8],
    overwrite: bool,
) -> Result<(), String> {
    let staged = DurablePrivateOutput::stage_before_commit(path, bytes, overwrite)?;
    staged.finalize_after_commit()
}

#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
struct CommittedPrivateOutput {
    final_path: PathBuf,
    #[cfg(unix)]
    written_dev_ino: (u64, u64),
    #[cfg(unix)]
    parent_dev_ino: (u64, u64),
}

#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
struct OutputPathIdentity {
    canonical_dir_entry: (PathBuf, std::ffi::OsString),
    resolved_dir_entry: (PathBuf, std::ffi::OsString),
    #[cfg(unix)]
    parent_dev_ino: (u64, u64),
    #[cfg(unix)]
    resolved_parent_dev_ino: Option<(u64, u64)>,
    #[cfg(unix)]
    link_dev_ino: Option<(u64, u64)>,
    #[cfg(unix)]
    target_dev_ino: Option<(u64, u64)>,
}

#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
fn lexical_normalize(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push(comp.as_os_str());
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        out
    }
}

#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
fn split_output_entry(path: &Path) -> Result<(&Path, std::ffi::OsString), String> {
    let raw = path.to_string_lossy();
    if raw.is_empty() || raw.contains('\0') {
        return Err(format!("invalid output path '{raw}'"));
    }
    if raw.ends_with('/')
        || (std::path::MAIN_SEPARATOR != '/' && raw.ends_with(std::path::MAIN_SEPARATOR))
    {
        return Err(format!(
            "output path '{raw}' must refer to a regular file, not a directory"
        ));
    }
    let fname = path
        .file_name()
        .filter(|n| !n.is_empty())
        .map(std::ffi::OsStr::to_os_string)
        .ok_or_else(|| format!("invalid output path '{raw}'"))?;
    Ok((parent_dir_or_dot(path), fname))
}

#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
fn canonicalize_parent_dir(parent: &Path) -> Result<PathBuf, String> {
    #[cfg(unix)]
    {
        std::fs::canonicalize(parent).map_err(|e| {
            format!(
                "cannot resolve parent directory '{}': {e}",
                parent.display()
            )
        })
    }
    #[cfg(not(unix))]
    {
        Ok(std::fs::canonicalize(parent).unwrap_or_else(|_| lexical_normalize(parent)))
    }
}

#[cfg(unix)]
fn dir_dev_ino(dir: &Path) -> Result<(u64, u64), String> {
    use std::os::unix::fs::MetadataExt as _;
    let f = std::fs::File::open(dir)
        .map_err(|e| format!("cannot open parent directory '{}': {e}", dir.display()))?;
    let meta = f
        .metadata()
        .map_err(|e| format!("cannot stat parent directory '{}': {e}", dir.display()))?;
    if !meta.is_dir() {
        return Err(format!("parent path '{}' is not a directory", dir.display()));
    }
    Ok((meta.dev(), meta.ino()))
}

#[cfg(unix)]
fn probe_entry_dev_ino_nofollow(path: &Path) -> Result<Option<(u64, u64)>, String> {
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
    let lmeta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot stat output path '{}': {e}", path.display())),
    };
    if lmeta.is_dir() {
        return Err(format!("cannot overwrite directory '{}'", path.display()));
    }
    if lmeta.file_type().is_symlink() {
        return Ok(Some((lmeta.dev(), lmeta.ino())));
    }
    match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc_o_nofollow())
        .open(path)
    {
        Ok(f) => {
            let fmeta = f
                .metadata()
                .map_err(|e| format!("cannot stat output file '{}': {e}", path.display()))?;
            Ok(Some((fmeta.dev(), fmeta.ino())))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(_) => Ok(Some((lmeta.dev(), lmeta.ino()))),
    }
}

#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
fn resolve_entry_following_symlinks(
    canon_parent: &Path,
    fname: &std::ffi::OsStr,
) -> Result<(PathBuf, std::ffi::OsString), String> {
    const MAX_SYMLINK_HOPS: usize = 40;
    let mut cur_parent = canon_parent.to_path_buf();
    let mut cur_fname = fname.to_os_string();
    for _ in 0..MAX_SYMLINK_HOPS {
        let candidate = cur_parent.join(&cur_fname);
        let meta = match std::fs::symlink_metadata(&candidate) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok((cur_parent, cur_fname));
            }
            Err(e) => {
                return Err(format!(
                    "cannot inspect output path '{}': {e}",
                    candidate.display()
                ));
            }
        };
        if !meta.file_type().is_symlink() {
            return Ok((cur_parent, cur_fname));
        }
        let link_target = std::fs::read_link(&candidate).map_err(|e| {
            format!(
                "cannot read symlink target for '{}': {e}",
                candidate.display()
            )
        })?;
        let next = if link_target.is_absolute() {
            link_target
        } else {
            cur_parent.join(link_target)
        };
        let (next_parent, next_fname) = split_output_entry(&next)?;
        cur_parent = std::fs::canonicalize(next_parent)
            .unwrap_or_else(|_| lexical_normalize(next_parent));
        cur_fname = next_fname;
    }
    Err(format!(
        "too many levels of symbolic links resolving '{}'",
        canon_parent.join(fname).display()
    ))
}

#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
fn inspect_output_path(path: &Path) -> Result<OutputPathIdentity, String> {
    let (parent, fname) = split_output_entry(path)?;
    let canon_parent = canonicalize_parent_dir(parent)?;
    let resolved_dir_entry = resolve_entry_following_symlinks(&canon_parent, &fname)?;
    #[cfg(unix)]
    let (parent_dev_ino, resolved_parent_dev_ino, link_dev_ino, target_dev_ino) = {
        use std::os::unix::fs::MetadataExt as _;
        let p_id = dir_dev_ino(&canon_parent)?;
        let rp_id = dir_dev_ino(&resolved_dir_entry.0).ok();
        let l_id = probe_entry_dev_ino_nofollow(path)?;
        let t_id = match std::fs::metadata(path) {
            Ok(m) => {
                if m.is_dir() {
                    return Err(format!("cannot overwrite directory '{}'", path.display()));
                }
                Some((m.dev(), m.ino()))
            }
            Err(_) => None,
        };
        (p_id, rp_id, l_id, t_id)
    };
    Ok(OutputPathIdentity {
        canonical_dir_entry: (canon_parent, fname),
        resolved_dir_entry,
        #[cfg(unix)]
        parent_dev_ino,
        #[cfg(unix)]
        resolved_parent_dev_ino,
        #[cfg(unix)]
        link_dev_ino,
        #[cfg(unix)]
        target_dev_ino,
    })
}

/// Reject `--out-update` and `--out-keyring` when they resolve to the same directory entry,
/// symlink target (including dangling symlinks), or hardlinked inode — even under `--force`
/// (Wave E B1).
#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
fn ensure_distinct_output_paths(upd_path: &str, kr_path: &str) -> Result<(), String> {
    let a = Path::new(upd_path);
    let b = Path::new(kr_path);
    if a == b {
        return Err("--out-update and --out-keyring must reference distinct paths".into());
    }
    let id_a = inspect_output_path(a)?;
    let id_b = inspect_output_path(b)?;
    let same_entry = id_a.canonical_dir_entry == id_b.canonical_dir_entry
        || id_a.resolved_dir_entry == id_b.resolved_dir_entry
        || id_a.canonical_dir_entry == id_b.resolved_dir_entry
        || id_a.resolved_dir_entry == id_b.canonical_dir_entry;
    if same_entry {
        return Err(
            "--out-update and --out-keyring must reference distinct directory entries \
             (canonical/symlink path collision)"
                .into(),
        );
    }
    #[cfg(unix)]
    {
        let same_parent_entry = (id_a.parent_dev_ino == id_b.parent_dev_ino
            && id_a.canonical_dir_entry.1 == id_b.canonical_dir_entry.1)
            || (id_a.resolved_parent_dev_ino.is_some()
                && id_a.resolved_parent_dev_ino == id_b.resolved_parent_dev_ino
                && id_a.resolved_dir_entry.1 == id_b.resolved_dir_entry.1)
            || (id_a.resolved_parent_dev_ino == Some(id_b.parent_dev_ino)
                && id_a.resolved_dir_entry.1 == id_b.canonical_dir_entry.1)
            || (id_b.resolved_parent_dev_ino == Some(id_a.parent_dev_ino)
                && id_b.resolved_dir_entry.1 == id_a.canonical_dir_entry.1);
        if same_parent_entry {
            return Err(
                "--out-update and --out-keyring must reference distinct directory entries \
                 (same parent device/inode and filename)"
                    .into(),
            );
        }
        let a_inodes = [id_a.link_dev_ino, id_a.target_dev_ino];
        let b_inodes = [id_b.link_dev_ino, id_b.target_dev_ino];
        for ai in a_inodes.into_iter().flatten() {
            for bi in b_inodes.into_iter().flatten() {
                if ai == bi {
                    return Err(
                        "--out-update and --out-keyring resolve to the same file \
                         (hardlink/symlink device/inode collision)"
                            .into(),
                    );
                }
            }
        }
    }
    Ok(())
}

/// Durably written & synced `0600` private output file staged BEFORE committing a new volume head
/// so recovery wrap manifests can never be lost on `EEXIST`, disk-full, or crash during publication.
#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
struct DurablePrivateOutput {
    written_path: PathBuf,
    final_path: PathBuf,
    needs_rename: bool,
    armed: bool,
    #[cfg(unix)]
    written_dev_ino: (u64, u64),
    #[cfg(unix)]
    parent_dev_ino: (u64, u64),
}

#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
impl DurablePrivateOutput {
    fn stage_before_commit(path: &str, bytes: &[u8], allow_overwrite: bool) -> Result<Self, String> {
        let target = PathBuf::from(path);
        let (parent, fname_os) = split_output_entry(&target)?;
        #[cfg(unix)]
        let parent_dev_ino = dir_dev_ino(parent)?;
        if !allow_overwrite {
            let mut f = create_new_0600(&target)?;
            if let Err(e) = f.write_all(bytes).and_then(|_| f.sync_all()) {
                drop(f);
                let _ = std::fs::remove_file(&target);
                return Err(format!("cannot write private file '{path}': {e}"));
            }
            #[cfg(unix)]
            let written_dev_ino = {
                use std::os::unix::fs::MetadataExt as _;
                let m = f.metadata().map_err(|e| {
                    let _ = std::fs::remove_file(&target);
                    format!("cannot stat private file '{path}': {e}")
                })?;
                (m.dev(), m.ino())
            };
            drop(f);
            if let Err(e) = sync_parent_dir(&target) {
                let _ = std::fs::remove_file(&target);
                return Err(e);
            }
            return Ok(Self {
                written_path: target.clone(),
                final_path: target,
                needs_rename: false,
                armed: true,
                #[cfg(unix)]
                written_dev_ino,
                #[cfg(unix)]
                parent_dev_ino,
            });
        }
        if let Ok(meta) = std::fs::symlink_metadata(&target)
            && meta.is_dir()
        {
            return Err(format!("cannot overwrite directory '{path}'"));
        }
        let fname = fname_os
            .to_str()
            .ok_or_else(|| format!("invalid output path '{path}'"))?;
        let mut rand = [0u8; 8];
        getrandom::fill(&mut rand).map_err(|e| format!("CSPRNG unavailable: {e}"))?;
        let mut suffix = String::with_capacity(16);
        for b in rand {
            suffix.push_str(&format!("{b:02x}"));
        }
        let tmp = parent.join(format!(".{fname}.tmp.{suffix}"));
        let mut f = create_new_0600(&tmp)?;
        if let Err(e) = f.write_all(bytes).and_then(|_| f.sync_all()) {
            drop(f);
            let _ = std::fs::remove_file(&tmp);
            return Err(format!("cannot write staging file for '{path}': {e}"));
        }
        #[cfg(unix)]
        let written_dev_ino = {
            use std::os::unix::fs::MetadataExt as _;
            let m = f.metadata().map_err(|e| {
                let _ = std::fs::remove_file(&tmp);
                format!("cannot stat staging file for '{path}': {e}")
            })?;
            (m.dev(), m.ino())
        };
        drop(f);
        if let Err(e) = sync_parent_dir(&tmp) {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
        Ok(Self {
            written_path: tmp,
            final_path: target,
            needs_rename: true,
            armed: true,
            #[cfg(unix)]
            written_dev_ino,
            #[cfg(unix)]
            parent_dev_ino,
        })
    }

    #[cfg(test)]
    fn finalize_after_commit(self) -> Result<(), String> {
        self.finalize_after_commit_with_guard(None).map(|_| ())
    }

    fn finalize_after_commit_with_guard(
        mut self,
        prior_committed: Option<&CommittedPrivateOutput>,
    ) -> Result<CommittedPrivateOutput, String> {
        self.armed = false;
        if let Some(prior) = prior_committed {
            let mut collision_reason: Option<String> = None;
            if let (Some(a), Some(b)) = (prior.final_path.to_str(), self.final_path.to_str())
                && let Err(e) = ensure_distinct_output_paths(a, b)
            {
                collision_reason = Some(e);
            }
            #[cfg(unix)]
            if collision_reason.is_none() {
                use std::os::unix::fs::MetadataExt as _;
                let same_parent = self.parent_dev_ino == prior.parent_dev_ino
                    && self.final_path.file_name() == prior.final_path.file_name();
                let target_l_id = probe_entry_dev_ino_nofollow(&self.final_path).ok().flatten();
                let target_f_id = std::fs::metadata(&self.final_path)
                    .ok()
                    .map(|m| (m.dev(), m.ino()));
                if same_parent
                    || target_l_id == Some(prior.written_dev_ino)
                    || target_f_id == Some(prior.written_dev_ino)
                    || self.written_dev_ino == prior.written_dev_ino
                {
                    collision_reason = Some(
                        "--out-update and --out-keyring collided before post-commit rename".into(),
                    );
                }
            }
            if let Some(reason) = collision_reason {
                return Err(format!(
                    "refusing to rename '{}' over committed '{}' (durable staged copy preserved at '{}'): {reason}",
                    self.final_path.display(),
                    prior.final_path.display(),
                    self.written_path.display()
                ));
            }
        }
        if self.needs_rename {
            if let Err(e) = std::fs::rename(&self.written_path, &self.final_path) {
                return Err(format!(
                    "cannot commit private file '{}' (durable copy preserved at '{}'): {e}",
                    self.final_path.display(),
                    self.written_path.display()
                ));
            }
            sync_parent_dir(&self.final_path)?;
        }
        Ok(CommittedPrivateOutput {
            final_path: self.final_path.clone(),
            #[cfg(unix)]
            written_dev_ino: self.written_dev_ino,
            #[cfg(unix)]
            parent_dev_ino: self.parent_dev_ino,
        })
    }

    fn keep_on_uncertain(mut self) -> PathBuf {
        self.armed = false;
        self.written_path.clone()
    }

    fn remove_on_abort(mut self) {
        self.armed = false;
        let _ = std::fs::remove_file(&self.written_path);
        let _ = sync_parent_dir(&self.written_path);
    }
}

impl Drop for DurablePrivateOutput {
    fn drop(&mut self) {
        if self.armed {
            let _ = std::fs::remove_file(&self.written_path);
            let _ = sync_parent_dir(&self.written_path);
        }
    }
}

#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
fn parent_dir_or_dot(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
fn sync_parent_dir(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        let parent = parent_dir_or_dot(path);
        let dir = std::fs::File::open(parent).map_err(|e| {
            format!(
                "cannot open parent directory '{}' for fsync: {e}",
                parent.display()
            )
        })?;
        dir.sync_all().map_err(|e| {
            format!(
                "cannot fsync parent directory '{}': {e}",
                parent.display()
            )
        })
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(())
    }
}

#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
fn create_new_0600(path: &Path) -> Result<std::fs::File, String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| format!("cannot create 0600 file '{}': {e}", path.display()))
    }
    #[cfg(target_os = "wasi")]
    {
        let prev = os_posix::umask(0o177);
        let res = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(|e| format!("cannot create 0600 file '{}': {e}", path.display()));
        os_posix::umask(prev);
        res
    }
    #[cfg(not(any(unix, target_os = "wasi")))]
    {
        let _ = path;
        Err("0600 file creation requires Unix or WASI".into())
    }
}

/// Load a caller's `ML-KEM-1024` + `ML-DSA-87` key bundle from a `0600` JSON file.
///
/// Accepts:
/// 1. `pqc_auth::SaGeneratedKeypair` JSON (directly or with extra metadata like `sa_email`).
/// 2. Direct seed bundle `{ "ml_kem_1024_seed_b64": "...", "ml_dsa_87_seed_b64": "..." }`
///    (optionally also asserting `ml_kem_1024_pk_b64` and `ml_dsa_87_pk_b64`).
pub(crate) fn load_caller_key_bundle_0600(path: &str) -> Result<CallerKeyBundle, String> {
    let raw_bytes = read_private_file_0600(path)?;
    let raw_str = Zeroizing::new(
        String::from_utf8(raw_bytes.to_vec())
            .map_err(|_| format!("key bundle '{path}' is not valid UTF-8"))?,
    );
    let val: serde_json::Value = serde_json::from_str(&raw_str)
        .map_err(|e| format!("invalid JSON in key bundle '{path}': {e}"))?;

    let (kem_seed_b64, dsa_seed_b64, expected_kem_pk_b64, expected_dsa_pk_b64) =
        if let Some(priv_jwk) = val.get("private_jwk") {
            let dsa_b64 = priv_jwk
                .get("priv")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| format!("key bundle '{path}' missing private_jwk.priv"))?;
            let kem_b64 = val
                .get("kem_seed_b64")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| format!("key bundle '{path}' missing kem_seed_b64"))?;
            let exp_kem = val
                .get("kem_public_key_b64")
                .and_then(serde_json::Value::as_str);
            let exp_dsa = priv_jwk.get("pub").and_then(serde_json::Value::as_str);
            (kem_b64, dsa_b64, exp_kem, exp_dsa)
        } else {
            let kem_b64 = val
                .get("ml_kem_1024_seed_b64")
                .or_else(|| val.get("kem_seed_b64"))
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| format!("key bundle '{path}' missing ml_kem_1024_seed_b64"))?;
            let dsa_b64 = val
                .get("ml_dsa_87_seed_b64")
                .or_else(|| val.get("dsa_seed_b64"))
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| format!("key bundle '{path}' missing ml_dsa_87_seed_b64"))?;
            let exp_kem = val
                .get("ml_kem_1024_pk_b64")
                .or_else(|| val.get("kem_public_key_b64"))
                .and_then(serde_json::Value::as_str);
            let exp_dsa = val
                .get("ml_dsa_87_pk_b64")
                .or_else(|| val.get("dsa_public_key_b64"))
                .and_then(serde_json::Value::as_str);
            (kem_b64, dsa_b64, exp_kem, exp_dsa)
        };

    let kem_vec =
        decode_b64url_exact_len(kem_seed_b64, pqc_auth::ML_KEM_1024_SEED_LEN, "ml_kem_1024_seed")?;
    let dsa_vec =
        decode_b64url_exact_len(dsa_seed_b64, pqc_auth::ML_DSA_87_SEED_LEN, "ml_dsa_87_seed")?;
    let mut kem_seed = Zeroizing::new([0u8; pqc_auth::ML_KEM_1024_SEED_LEN]);
    let mut dsa_seed = Zeroizing::new([0u8; pqc_auth::ML_DSA_87_SEED_LEN]);
    kem_seed.copy_from_slice(&kem_vec);
    dsa_seed.copy_from_slice(&dsa_vec);

    let bundle = CallerKeyBundle::from_seeds(*kem_seed, *dsa_seed);
    if let Some(exp_b64) = expected_kem_pk_b64 {
        let exp = decode_b64url_exact_len(
            exp_b64,
            pqc_auth::ML_KEM_1024_PUBLIC_KEY_LEN,
            "ml_kem_1024_pk",
        )?;
        if !ct_eq(&bundle.kem_pk, &exp) {
            return Err(format!(
                "key bundle '{path}': ml_kem_1024_seed does not match ml_kem_1024_pk"
            ));
        }
    }
    if let Some(exp_b64) = expected_dsa_pk_b64 {
        let exp = decode_b64url_exact_len(
            exp_b64,
            pqc_auth::ML_DSA_87_PUBLIC_KEY_LEN,
            "ml_dsa_87_pk",
        )?;
        if !ct_eq(&bundle.dsa_pk, &exp) {
            return Err(format!(
                "key bundle '{path}': ml_dsa_87_seed does not match ml_dsa_87_pk"
            ));
        }
    }
    Ok(bundle)
}

/// Parse an explicit recipient `ML-KEM-1024` public key from a file path (raw 1568 bytes,
/// base64url text, or JSON object with `ml_kem_1024_pk_b64` / `kem_public_key_b64`) or an inline
/// canonical base64url string.
pub(crate) fn parse_recipient_ek_spec(spec: &str) -> Result<RecipientKemKey, String> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err("empty recipient ML-KEM-1024 public key".into());
    }
    let pk_bytes = if Path::new(trimmed).exists() {
        let raw = read_public_file_bounded(trimmed, MAX_KEY_FILE_BYTES)?;
        if raw.len() == pqc_auth::ML_KEM_1024_PUBLIC_KEY_LEN {
            raw
        } else {
            let text = String::from_utf8(raw)
                .map_err(|_| format!("invalid ML-KEM-1024 public key file '{trimmed}'"))?;
            let t = text.trim();
            if t.starts_with('{') {
                let v: serde_json::Value = serde_json::from_str(t)
                    .map_err(|e| format!("invalid recipient JSON '{trimmed}': {e}"))?;
                let b64 = v
                    .get("ml_kem_1024_pk_b64")
                    .or_else(|| v.get("kem_public_key_b64"))
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| {
                        format!(
                            "recipient JSON '{trimmed}' missing ml_kem_1024_pk_b64 / kem_public_key_b64"
                        )
                    })?;
                let pk = decode_b64url_exact_len(
                    b64,
                    pqc_auth::ML_KEM_1024_PUBLIC_KEY_LEN,
                    "ml_kem_1024_pk",
                )?
                .to_vec();
                if let Some(kid) = v.get("kem_kid_hex").and_then(serde_json::Value::as_str) {
                    let computed = pqc_auth::volume_key_id_hex(&pk);
                    if computed != kid {
                        return Err(format!(
                            "recipient '{trimmed}': kem_kid_hex mismatch (expected {computed}, got {kid})"
                        ));
                    }
                }
                pk
            } else {
                decode_b64url_exact_len(
                    t,
                    pqc_auth::ML_KEM_1024_PUBLIC_KEY_LEN,
                    "ml_kem_1024_pk",
                )?
                .to_vec()
            }
        }
    } else {
        decode_b64url_exact_len(
            trimmed,
            pqc_auth::ML_KEM_1024_PUBLIC_KEY_LEN,
            "ml_kem_1024_pk",
        )?
        .to_vec()
    };
    let kem_kid_hex = pqc_auth::volume_key_id_hex(&pk_bytes);
    Ok(RecipientKemKey {
        kem_pk: pk_bytes,
        kem_kid_hex,
        label: None,
    })
}

/// Parsed `(active_recipients, all_granters_by_dsa_kid_hex)` from `GET /api/volumes/members-keys`.
pub(crate) type ParsedMembersKeys = (Vec<RecipientKemKey>, HashMap<String, Vec<u8>>);

/// Parse a `GET /api/volumes/members-keys?volume=<id>` JSON document into:
/// - `members`: verified active `ML-KEM-1024` recipients (NEVER includes `granters`!)
/// - `granters`: map `dsa_kid_hex -> ml_dsa_87_pk` covering both active members and historical /
///   revoked `granters` for verifying pre-revocation `DekWrapV2` signatures.
pub(crate) fn parse_members_keys_json(json_bytes: &[u8]) -> Result<ParsedMembersKeys, String> {
    let dir: MembersKeysDirectory = serde_json::from_slice(json_bytes)
        .map_err(|e| format!("invalid members-keys directory JSON: {e}"))?;
    let mut recipients = Vec::with_capacity(dir.members.len());
    let mut seen_kids = HashSet::with_capacity(dir.members.len());
    let mut granters: HashMap<String, Vec<u8>> = HashMap::new();

    for m in dir.members {
        let kem_pk = decode_b64url_exact_len(
            &m.ml_kem_1024_pk_b64,
            pqc_auth::ML_KEM_1024_PUBLIC_KEY_LEN,
            "member.ml_kem_1024_pk_b64",
        )?
        .to_vec();
        let computed_kem_kid = pqc_auth::volume_key_id_hex(&kem_pk);
        if let Some(ref declared) = m.kem_kid_hex
            && declared != &computed_kem_kid
        {
            return Err(format!(
                "member kem_kid_hex mismatch: declared {declared}, computed {computed_kem_kid}"
            ));
        }
        if !seen_kids.insert(computed_kem_kid.clone()) {
            return Err(format!("duplicate member kem_kid_hex {computed_kem_kid}"));
        }
        if let Some(ref dsa_b64) = m.ml_dsa_87_pk_b64 {
            let dsa_pk = decode_b64url_exact_len(
                dsa_b64,
                pqc_auth::ML_DSA_87_PUBLIC_KEY_LEN,
                "member.ml_dsa_87_pk_b64",
            )?
            .to_vec();
            let computed_dsa_kid = pqc_auth::volume_key_id_hex(&dsa_pk);
            if let Some(ref declared) = m.dsa_kid_hex
                && declared != &computed_dsa_kid
            {
                return Err(format!(
                    "member dsa_kid_hex mismatch: declared {declared}, computed {computed_dsa_kid}"
                ));
            }
            granters.insert(computed_dsa_kid, dsa_pk);
        }
        recipients.push(RecipientKemKey {
            kem_pk,
            kem_kid_hex: computed_kem_kid,
            label: m.user_id,
        });
    }

    for g in dir.granters {
        let dsa_pk = decode_b64url_exact_len(
            &g.ml_dsa_87_pk_b64,
            pqc_auth::ML_DSA_87_PUBLIC_KEY_LEN,
            "granter.ml_dsa_87_pk_b64",
        )?
        .to_vec();
        let computed_dsa_kid = pqc_auth::volume_key_id_hex(&dsa_pk);
        if let Some(ref declared) = g.dsa_kid_hex
            && declared != &computed_dsa_kid
        {
            return Err(format!(
                "granter dsa_kid_hex mismatch: declared {declared}, computed {computed_dsa_kid}"
            ));
        }
        granters.insert(computed_dsa_kid, dsa_pk);
    }

    Ok((recipients, granters))
}

pub(crate) fn load_members_keys_file(path: &str) -> Result<ParsedMembersKeys, String> {
    let raw = read_public_file_bounded(path, MAX_DIRECTORY_FILE_BYTES)?;
    parse_members_keys_json(&raw)
}

pub(crate) fn parse_granter_vk_spec(spec: &str) -> Result<(String, Vec<u8>), String> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err("empty granter ML-DSA-87 public key".into());
    }
    let pk = if Path::new(trimmed).exists() {
        let raw = read_public_file_bounded(trimmed, MAX_KEY_FILE_BYTES)?;
        if raw.len() == pqc_auth::ML_DSA_87_PUBLIC_KEY_LEN {
            raw
        } else {
            let text = String::from_utf8(raw)
                .map_err(|_| format!("invalid ML-DSA-87 public key file '{trimmed}'"))?;
            let t = text.trim();
            if t.starts_with('{') {
                let v: serde_json::Value = serde_json::from_str(t)
                    .map_err(|e| format!("invalid granter JSON '{trimmed}': {e}"))?;
                let b64 = v
                    .get("ml_dsa_87_pk_b64")
                    .or_else(|| v.get("pub"))
                    .or_else(|| v.get("public_jwk").and_then(|j| j.get("pub")))
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| format!("granter JSON '{trimmed}' missing ML-DSA-87 public key"))?;
                decode_b64url_exact_len(b64, pqc_auth::ML_DSA_87_PUBLIC_KEY_LEN, "ml_dsa_87_pk")?
                    .to_vec()
            } else {
                decode_b64url_exact_len(t, pqc_auth::ML_DSA_87_PUBLIC_KEY_LEN, "ml_dsa_87_pk")?
                    .to_vec()
            }
        }
    } else {
        decode_b64url_exact_len(trimmed, pqc_auth::ML_DSA_87_PUBLIC_KEY_LEN, "ml_dsa_87_pk")?
            .to_vec()
    };
    let kid = pqc_auth::volume_key_id_hex(&pk);
    Ok((kid, pk))
}

/// Unwrap a `DekWrapV2` (or `StoredDekWrap` / `KeyEpochUpdate` JSON) file using the caller's
/// `ML-KEM-1024` seed after verifying the granter's `ML-DSA-87` signature, optionally opening a
/// `COWK` v2 sealed `LineageKeyring`, and returning a read-only `VolumeCryptoContext`.
pub(crate) fn open_crypto_from_wrap_file(
    wrap_path: &str,
    caller: &CallerKeyBundle,
    granters: &HashMap<String, Vec<u8>>,
    keyring_path: Option<&str>,
) -> Result<VolumeCryptoContext, String> {
    let raw = read_public_file_bounded(wrap_path, MAX_DIRECTORY_FILE_BYTES)?;
    let (wrap, embedded_keyring): (pqc_auth::DekWrapV2, Option<Vec<u8>>) =
        if let Ok(w) = serde_json::from_slice::<pqc_auth::DekWrapV2>(&raw) {
            (w, None)
        } else if let Ok(sw) = serde_json::from_slice::<StoredDekWrap>(&raw) {
            sw.validate()
                .map_err(|e| format!("invalid StoredDekWrap in '{wrap_path}': {e:?}"))?;
            let w: pqc_auth::DekWrapV2 = serde_json::from_str(&sw.wrap_json)
                .map_err(|e| format!("invalid wrap_json in '{wrap_path}': {e}"))?;
            if w.recipient_kid_hex != sw.recipient_kid_hex
                || w.granter_kid_hex != sw.granter_kid_hex
                || w.origin_lineage_id_hex != lineage_id_to_hex(&sw.origin_lineage_id)
                || w.key_epoch != sw.key_epoch
            {
                return Err(format!("StoredDekWrap metadata mismatch in '{wrap_path}'"));
            }
            (w, None)
        } else if let Ok(upd) = serde_json::from_slice::<KeyEpochUpdate>(&raw) {
            upd.validate()
                .map_err(|e| format!("invalid KeyEpochUpdate in '{wrap_path}': {e:?}"))?;
            let sw = upd
                .wraps
                .iter()
                .find(|w| w.recipient_kid_hex == caller.kem_kid_hex)
                .ok_or_else(|| {
                    format!(
                        "KeyEpochUpdate '{wrap_path}' contains no wrap for caller kem_kid_hex {}",
                        caller.kem_kid_hex
                    )
                })?;
            let w: pqc_auth::DekWrapV2 = serde_json::from_str(&sw.wrap_json)
                .map_err(|e| format!("invalid wrap_json in '{wrap_path}': {e}"))?;
            let kr_opt = (!upd.sealed_keyring.is_empty()).then_some(upd.sealed_keyring);
            (w, kr_opt)
        } else {
            return Err(format!(
                "file '{wrap_path}' is not a valid DekWrapV2, StoredDekWrap, or KeyEpochUpdate JSON"
            ));
        };

    let lineage = lineage_id_from_hex(&wrap.origin_lineage_id_hex)
        .map_err(|_| "invalid origin_lineage_id_hex in DekWrapV2".to_string())?;
    let granter_vk = granters
        .get(&wrap.granter_kid_hex)
        .or_else(|| (wrap.granter_kid_hex == caller.dsa_kid_hex).then_some(&caller.dsa_pk))
        .ok_or_else(|| {
            format!(
                "untrusted/unknown granter_kid_hex {} (pass --granter-vk or --recipients-file with granters)",
                wrap.granter_kid_hex
            )
        })?;
    let dek_bytes = pqc_auth::unwrap_volume_dek_v2(
        &wrap,
        lineage.as_bytes(),
        wrap.key_epoch,
        &caller.kem_seed,
        &caller.kem_pk,
        granter_vk,
    )?;
    let dek = VolumeDek::from_zeroizing(dek_bytes);

    let sealed_bytes = match keyring_path {
        Some(p) => Some(read_public_file_bounded(p, MAX_KEY_FILE_BYTES)?),
        None => embedded_keyring,
    };
    let mut keyring = if let Some(ref sealed) = sealed_bytes {
        LineageKeyring::open_keyring(sealed, lineage, wrap.key_epoch, &dek)
            .map_err(|e| format!("failed to open COWK v2 sealed LineageKeyring: {e:?}"))?
    } else {
        LineageKeyring::new()
    };
    keyring
        .insert(lineage, wrap.key_epoch, dek)
        .map_err(|e| format!("failed to insert DEK into LineageKeyring: {e:?}"))?;
    VolumeCryptoContext::encrypted_ro_with_hint(lineage, wrap.key_epoch, Arc::new(keyring))
        .map_err(|e| format!("failed to construct encrypted RO crypto context: {e:?}"))
}

/// Load a raw `0600` DEK JSON file `{ origin_lineage_id, key_epoch, dek_b64 }` (optionally opening
/// a `COWK` v2 sealed `LineageKeyring`) into a read-only `VolumeCryptoContext`.
pub(crate) fn open_crypto_from_dek_file_0600(
    dek_path: &str,
    keyring_path: Option<&str>,
) -> Result<VolumeCryptoContext, String> {
    let raw = read_private_file_0600(dek_path)?;
    let parsed: RawDekFile = serde_json::from_slice(&raw)
        .map_err(|e| format!("invalid DEK file JSON '{dek_path}': {e}"))?;
    let lineage = lineage_id_from_hex(&parsed.origin_lineage_id)
        .map_err(|_| format!("invalid origin_lineage_id in '{dek_path}'"))?;
    if lineage.is_zero() || parsed.key_epoch < KEY_EPOCH_INITIAL {
        return Err(format!("invalid lineage or key_epoch in '{dek_path}'"));
    }
    let dek_vec = decode_b64url_exact_len(&parsed.dek_b64, VolumeDek::LEN, "dek_b64")?;
    let mut dek_arr = Zeroizing::new([0u8; VolumeDek::LEN]);
    dek_arr.copy_from_slice(&dek_vec);
    let dek = VolumeDek::from_zeroizing(dek_arr);

    let mut keyring = if let Some(p) = keyring_path {
        let sealed = read_public_file_bounded(p, MAX_KEY_FILE_BYTES)?;
        LineageKeyring::open_keyring(&sealed, lineage, parsed.key_epoch, &dek)
            .map_err(|e| format!("failed to open COWK v2 sealed keyring '{p}': {e:?}"))?
    } else {
        LineageKeyring::new()
    };
    keyring
        .insert(lineage, parsed.key_epoch, dek)
        .map_err(|e| format!("failed to insert DEK into keyring: {e:?}"))?;
    VolumeCryptoContext::encrypted_ro_with_hint(lineage, parsed.key_epoch, Arc::new(keyring))
        .map_err(|e| format!("failed to construct encrypted RO crypto context: {e:?}"))
}

/// Optional durable output files written and fsynced (along with their parent directories)
/// strictly **BEFORE** publishing the rewritten volume head.
#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
pub(crate) struct ReencryptOutputs<'a> {
    pub out_update: &'a str,
    pub out_keyring: Option<&'a str>,
    pub allow_overwrite: bool,
}

/// Re-encrypt every reachable node and block of `volume` under a brand-new CSPRNG
/// `(new_lineage_id, key_epoch = 1, new_dek)` for full historical erasure after revocation.
///
/// Wraps `new_dek` with `pqc_auth::wrap_volume_dek_v2` for every recipient in `recipients`, signed
/// by `caller.dsa_seed`, builds a fresh sealed `COWK` v2 `LineageKeyring` containing **ONLY**
/// `(new_lineage_id, 1) -> new_dek`, durably persists and fsyncs `outputs` (when provided) BEFORE
/// touching the live volume head, and drops/zeroizes all DEK material before head publication.
#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
#[allow(clippy::too_many_arguments)]
pub(crate) async fn execute_reencrypt_durable<H: HeadStore, P: PackStore>(
    head_store: &H,
    pack_store: &P,
    volume: &VolumeId,
    source_crypto: &VolumeCryptoContext,
    caller: &CallerKeyBundle,
    recipients: &[RecipientKemKey],
    now: Timespec,
    outputs: Option<ReencryptOutputs<'_>>,
) -> Result<(ReencryptCliReport, KeyEpochUpdate), String> {
    if recipients.is_empty() {
        return Err("re-encrypt requires at least one explicit ML-KEM-1024 recipient key".into());
    }
    if recipients.len() > MAX_DEK_WRAPS_PER_UPDATE {
        return Err(format!(
            "too many recipients ({}; max {MAX_DEK_WRAPS_PER_UPDATE})",
            recipients.len()
        ));
    }
    let mut seen = HashSet::with_capacity(recipients.len());
    for r in recipients {
        if r.kem_pk.len() != pqc_auth::ML_KEM_1024_PUBLIC_KEY_LEN {
            return Err(format!(
                "invalid recipient ML-KEM-1024 public key length {}",
                r.kem_pk.len()
            ));
        }
        let kid = pqc_auth::volume_key_id_hex(&r.kem_pk);
        if kid != r.kem_kid_hex {
            return Err(format!(
                "recipient kem_kid_hex mismatch: expected {kid}, got {}",
                r.kem_kid_hex
            ));
        }
        if !seen.insert(kid) {
            return Err(format!("duplicate recipient kem_kid_hex {}", r.kem_kid_hex));
        }
    }

    let new_lineage_id =
        generate_lineage_id().map_err(|e| format!("failed to generate lineage id: {e:?}"))?;
    let new_dek =
        VolumeDek::generate().map_err(|e| format!("failed to generate CSPRNG volume DEK: {e:?}"))?;
    let new_epoch = KEY_EPOCH_INITIAL;

    // Pre-wrap and validate every recipient's ML-KEM-1024 encapsulation key BEFORE rewriting or
    // committing the volume head so a malformed FIPS 203 recipient key aborts cleanly without
    // modifying the volume!
    let mut wraps = Vec::with_capacity(recipients.len());
    let mut recipient_kids = Vec::with_capacity(recipients.len());
    let mut expected_commit: Option<String> = None;
    for r in recipients {
        let wrap = pqc_auth::wrap_volume_dek_v2(
            new_lineage_id.as_bytes(),
            new_epoch,
            new_dek.as_bytes(),
            &r.kem_pk,
            &caller.dsa_seed,
        )?;
        match &expected_commit {
            Some(c) if c != &wrap.dek_commit_b64 => {
                return Err("internal error: non-uniform dek_commit_b64 across wraps".into());
            }
            None => expected_commit = Some(wrap.dek_commit_b64.clone()),
            _ => {}
        }
        let wrap_json =
            serde_json::to_string(&wrap).map_err(|e| format!("serialize DekWrapV2: {e}"))?;
        recipient_kids.push(wrap.recipient_kid_hex.clone());
        wraps.push(StoredDekWrap {
            recipient_kid_hex: wrap.recipient_kid_hex,
            granter_kid_hex: wrap.granter_kid_hex,
            origin_lineage_id: new_lineage_id,
            key_epoch: new_epoch,
            wrap_json,
        });
    }

    // Build a fresh LineageKeyring containing ONLY `(new_lineage_id, 1) -> new_dek` so zero
    // historical keys are carried forward after member revocation.
    let mut fresh_keyring = LineageKeyring::new();
    fresh_keyring
        .insert(new_lineage_id, new_epoch, new_dek.clone())
        .map_err(|e| format!("insert new DEK into fresh LineageKeyring: {e:?}"))?;
    let sealed_keyring = fresh_keyring
        .seal_keyring(new_lineage_id, new_epoch, &new_dek)
        .map_err(|e| format!("seal fresh COWK v2 LineageKeyring: {e:?}"))?;
    drop(fresh_keyring);

    let update = KeyEpochUpdate {
        origin_lineage_id: new_lineage_id,
        new_key_epoch: new_epoch,
        wraps,
        sealed_keyring,
    };
    update
        .validate()
        .map_err(|e| format!("KeyEpochUpdate validation failed: {e:?}"))?;

    // Durably create (O_CREAT | O_EXCL, mode 0600), write, fsync, and parent-dir fsync
    // `--out-update` (and optional `--out-keyring`) strictly BEFORE acquiring leases, writing
    // packs, or publishing the new volume head (Wave E B1).
    let (staged_update, staged_keyring) = if let Some(out) = outputs {
        if let Some(kr_path) = out.out_keyring {
            ensure_distinct_output_paths(out.out_update, kr_path)?;
        }
        let upd_bytes = serde_json::to_vec_pretty(&update)
            .map_err(|e| format!("serialize KeyEpochUpdate: {e}"))?;
        let upd_file = DurablePrivateOutput::stage_before_commit(
            out.out_update,
            &upd_bytes,
            out.allow_overwrite,
        )?;
        let kr_file = match out.out_keyring {
            Some(kr_path) => Some(DurablePrivateOutput::stage_before_commit(
                kr_path,
                &update.sealed_keyring,
                out.allow_overwrite,
            )?),
            None => None,
        };
        (Some(upd_file), kr_file)
    } else {
        (None, None)
    };

    let lease = head_store
        .acquire_writer(volume, WriterMode::Exclusive)
        .await
        .map_err(|e| format!("acquire exclusive writer lease on '{}': {e:?}", volume.0))?;
    let tree_res = reencrypt_volume_tree(
        head_store,
        pack_store,
        lease.head.root,
        source_crypto,
        new_lineage_id,
        &new_dek,
        now,
    )
    .await;
    // `new_dek` is automatically zeroized when dropped here, before head publication!
    drop(new_dek);

    let tree = match tree_res {
        Ok(t) => t,
        Err(e) => {
            let _ = head_store.release_writer(lease).await;
            return Err(format!(
                "reencrypt_volume_tree failed for '{}': {e:?}",
                volume.0
            ));
        }
    };

    let mut op_seed = Vec::with_capacity(128);
    op_seed.extend_from_slice(b"os-cowfs-reencrypt-v2\0");
    op_seed.extend_from_slice(&(lease.volume.0.len() as u32).to_be_bytes());
    op_seed.extend_from_slice(lease.volume.0.as_bytes());
    op_seed.extend_from_slice(&lease.incarnation.to_be_bytes());
    op_seed.extend_from_slice(&lease.fence.to_be_bytes());
    op_seed.extend_from_slice(&lease.head.epoch.to_be_bytes());
    op_seed.extend_from_slice(new_lineage_id.as_slice());
    op_seed.extend_from_slice(tree.new_root.as_slice());
    let mut op_id = [0u8; 16];
    op_id.copy_from_slice(&sha384(&op_seed)[..16]);

    let mut req = CommitRequest {
        op_id,
        volume: lease.volume.clone(),
        expected_incarnation: lease.incarnation,
        expected_fence: lease.fence,
        expected_epoch: lease.head.epoch,
        new_root: tree.new_root,
        put_nodes: tree.put_nodes,
        put_packs: tree.put_packs,
        put_blocks: tree.put_blocks,
        committed_at: now,
    };
    if let Err(e) = head_store.prepare_publication(&mut req).await {
        let _ = head_store.release_writer(lease).await;
        return Err(format!(
            "prepare_publication failed for '{}': {e:?}",
            volume.0
        ));
    }

    let outcome = head_store.publish_commit(&req, false).await;
    let _ = head_store.release_writer(lease).await;

    let committed = match outcome {
        CommitOutcome::Committed(head) => {
            let committed_upd = if let Some(f) = staged_update {
                Some(f.finalize_after_commit_with_guard(None)?)
            } else {
                None
            };
            if let Some(f) = staged_keyring {
                f.finalize_after_commit_with_guard(committed_upd.as_ref())?;
            }
            head
        }
        CommitOutcome::Aborted(e) => {
            if let Some(f) = staged_update {
                f.remove_on_abort();
            }
            if let Some(f) = staged_keyring {
                f.remove_on_abort();
            }
            return Err(format!(
                "reencrypt commit aborted for '{}': {e:?} (live head unchanged)",
                volume.0
            ));
        }
        CommitOutcome::Uncertain => {
            let kept_upd = staged_update.map(DurablePrivateOutput::keep_on_uncertain);
            let kept_kr = staged_keyring.map(DurablePrivateOutput::keep_on_uncertain);
            let detail = match (kept_upd, kept_kr) {
                (Some(u), Some(k)) => format!(
                    "KEEP durable recovery files '{}' and '{}' until head status is verified",
                    u.display(),
                    k.display()
                ),
                (Some(u), None) => format!(
                    "KEEP durable recovery file '{}' until head status is verified",
                    u.display()
                ),
                (None, Some(k)) => format!(
                    "KEEP durable keyring file '{}' until head status is verified",
                    k.display()
                ),
                (None, None) => "verify head status before retrying".into(),
            };
            return Err(format!(
                "reencrypt commit status for '{}' is ambiguous (may have committed); WARNING: {detail}",
                volume.0
            ));
        }
    };

    let rep = tree.report;
    let report = ReencryptCliReport {
        volume: committed.volume.0,
        epoch: committed.epoch,
        old_root: digest_to_hex(&rep.old_root),
        new_root: digest_to_hex(&rep.new_root),
        new_lineage_id: lineage_id_to_hex(&rep.new_lineage_id),
        new_key_epoch: rep.new_key_epoch,
        nodes_rewritten: rep.nodes_rewritten,
        blocks_rewritten: rep.blocks_rewritten,
        packs_written: rep.packs_written,
        granter_kid_hex: caller.dsa_kid_hex.clone(),
        recipient_kids,
        dek_commit_b64: expected_commit.unwrap_or_default(),
        sealed_keyring_bytes: update.sealed_keyring.len(),
    };
    Ok((report, update))
}

#[cfg(test)]
pub(crate) async fn execute_reencrypt<H: HeadStore, P: PackStore>(
    head_store: &H,
    pack_store: &P,
    volume: &VolumeId,
    source_crypto: &VolumeCryptoContext,
    caller: &CallerKeyBundle,
    recipients: &[RecipientKemKey],
    now: Timespec,
) -> Result<(ReencryptCliReport, KeyEpochUpdate), String> {
    execute_reencrypt_durable(
        head_store,
        pack_store,
        volume,
        source_crypto,
        caller,
        recipients,
        now,
        None,
    )
    .await
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn current_timespec() -> Timespec {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| Timespec {
            sec: d.as_secs(),
            nsec: d.subsec_nanos(),
        })
        .unwrap_or(Timespec {
            sec: 1_700_000_000,
            nsec: 0,
        })
}

#[cfg(not(target_arch = "wasm32"))]
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_reencrypt_native_store(
    store_dir: &str,
    volume: &VolumeId,
    source_crypto: &VolumeCryptoContext,
    caller: &CallerKeyBundle,
    recipients: &[RecipientKemKey],
    out_update: &str,
    out_keyring: Option<&str>,
    allow_overwrite: bool,
) -> Result<(ReencryptCliReport, KeyEpochUpdate), String> {
    let hs = cowfs::native_sqlite::NativeSqliteHeadStore::open(Path::new(store_dir))
        .map_err(|e| format!("open head store '{store_dir}': {e:?}"))?;
    let ps = cowfs::native_sqlite::NativePackStore::open(Path::new(store_dir))
        .map_err(|e| format!("open pack store '{store_dir}': {e:?}"))?;
    futures::executor::block_on(execute_reencrypt_durable(
        &hs,
        &ps,
        volume,
        source_crypto,
        caller,
        recipients,
        current_timespec(),
        Some(ReencryptOutputs {
            out_update,
            out_keyring,
            allow_overwrite,
        }),
    ))
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn run_fsck_native_store(
    store_dir: &str,
    volume: &VolumeId,
    snapshot: Option<&str>,
    crypto: Option<&VolumeCryptoContext>,
    zero_knowledge: bool,
) -> io::Result<abi::volume::CowfsFsckResp> {
    let hs = cowfs::native_sqlite::NativeSqliteHeadStore::open(Path::new(store_dir))
        .map_err(|e| io::Error::other(format!("open head store '{store_dir}': {e:?}")))?;
    let ps = cowfs::native_sqlite::NativePackStore::open(Path::new(store_dir))
        .map_err(|e| io::Error::other(format!("open pack store '{store_dir}': {e:?}")))?;
    futures::executor::block_on(async move {
        let (root, report) = if let Some(snap) = snapshot {
            if zero_knowledge {
                let (head, pin) = hs
                    .pin_ro_root(volume, Some(snap))
                    .await
                    .map_err(|e| errno_to_io(e, "pin snapshot"))?;
                let rep = cowfs::fsck::verify_root_reachable_zk(
                    &hs,
                    &ps,
                    &head.volume.0,
                    head.epoch,
                    head.root,
                )
                .await;
                let _ = hs.unpin_ro_root(pin).await;
                (head.root, rep.map_err(|e| errno_to_io(e, "zk fsck"))?)
            } else {
                cowfs::fsck::verify_snapshot_with_crypto(&hs, &ps, volume, snap, crypto)
                    .await
                    .map_err(|e| errno_to_io(e, "snapshot fsck"))?
            }
        } else {
            let head = hs
                .read_head(volume)
                .await
                .map_err(|e| errno_to_io(e, "read head"))?;
            let rep = if zero_knowledge {
                cowfs::fsck::verify_volume_zk(&hs, &ps, volume)
                    .await
                    .map_err(|e| errno_to_io(e, "zk fsck"))?
            } else {
                cowfs::fsck::verify_volume_with_crypto(&hs, &ps, volume, crypto)
                    .await
                    .map_err(|e| errno_to_io(e, "fsck"))?
            };
            (head.root, rep)
        };
        Ok(abi::volume::CowfsFsckResp {
            ok: report.ok,
            volume: report.volume,
            format_version: cowtree::COWFS_FORMAT_VERSION,
            epoch: report.epoch,
            root: digest_to_hex(&root),
            subvols_checked: report.subvols_checked,
            nodes_verified: report.nodes_verified,
            extents_verified: report.extents_verified,
            packs_verified: report.packs_verified,
            orphan_inodes: report.orphan_inodes,
            errors: report.errors,
        })
    })
}

#[allow(dead_code)]
fn errno_to_io(errno: abi::Errno, detail: &str) -> io::Error {
    let kind = match errno {
        abi::Errno::EPERM | abi::Errno::EACCES => io::ErrorKind::PermissionDenied,
        abi::Errno::ENOENT => io::ErrorKind::NotFound,
        abi::Errno::EINVAL => io::ErrorKind::InvalidInput,
        _ => io::ErrorKind::Other,
    };
    io::Error::new(
        kind,
        os_posix::OsCallError(abi::Error::because(errno, detail)),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use abi::fs::{OpenOptions, WriteAt};
    use cowfs::{CowFs, CowFsConfig, CowFsOpenMode};
    use cowtree::memory::{MemoryHeadStore, MemoryPackStore};
    use std::rc::Rc;
    use vfs::{Cred, Filesystem};

    fn test_clock() -> cowfs::CowFsClock {
        Rc::new(|| Timespec {
            sec: 1_700_123_456,
            nsec: 0,
        })
    }

    fn fresh_bundle() -> CallerKeyBundle {
        let mut kem = [0u8; pqc_auth::ML_KEM_1024_SEED_LEN];
        let mut dsa = [0u8; pqc_auth::ML_DSA_87_SEED_LEN];
        getrandom::fill(&mut kem).unwrap();
        getrandom::fill(&mut dsa).unwrap();
        CallerKeyBundle::from_seeds(kem, dsa)
    }

    #[test]
    fn reencrypt_rewrites_history_wraps_for_remaining_recipients_and_seals_fresh_keyring() {
        vfs::now_or_never(async {
            let hs = Rc::new(MemoryHeadStore::new());
            let ps = Rc::new(MemoryPackStore::new());
            let vol = VolumeId("vol-reenc-cli".into());
            let now = (test_clock())();

            let lin1 = generate_lineage_id().unwrap();
            let dek1 = VolumeDek::generate().unwrap();
            let mut kr1 = LineageKeyring::new();
            kr1.insert(lin1, 1, dek1.clone()).unwrap();
            let c1 = VolumeCryptoContext::encrypted_rw(lin1, 1, Arc::new(kr1)).unwrap();

            CowFs::format_volume_with_crypto(
                &*hs,
                &*ps,
                vol.clone(),
                0,
                0,
                0o755,
                now,
                None,
                Some(&c1),
            )
            .await
            .unwrap();
            let fs = CowFs::open(
                hs.clone(),
                ps.clone(),
                vol.clone(),
                CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                CowFsConfig::local_native(test_clock()).with_crypto(c1),
            )
            .await
            .unwrap();
            let cred = Cred::root();
            let rh = fs.root();
            let mut wopts = OpenOptions::new();
            wopts.write(true).create(true);
            let (_, fh) = fs.create(&cred, &rh, "ledger.txt", 0o600, &wopts).await.unwrap();
            fs.write_at(&fh, b"epoch-1-inline-secret", WriteAt::Offset(0))
                .await
                .unwrap();
            fs.release(&fh).await.unwrap();
            let (_, fb) = fs.create(&cred, &rh, "blob.bin", 0o600, &wopts).await.unwrap();
            let blob_data = vec![0x9bu8; 80 * 1024];
            fs.write_at(&fb, &blob_data, WriteAt::Offset(0)).await.unwrap();
            fs.release(&fb).await.unwrap();
            fs.commit_tx_group().await.unwrap();

            // Rotate to epoch 2 so source tree spans multiple epochs.
            let dek2 = VolumeDek::generate().unwrap();
            let mut kr2 = LineageKeyring::new();
            kr2.insert(lin1, 1, dek1).unwrap();
            kr2.insert(lin1, 2, dek2).unwrap();
            let c2 = VolumeCryptoContext::encrypted_rw(lin1, 2, Arc::new(kr2)).unwrap();
            fs.set_crypto(c2.clone());
            let (_, f2) = fs.create(&cred, &rh, "e2.txt", 0o600, &wopts).await.unwrap();
            fs.write_at(&f2, b"epoch-2-secret", WriteAt::Offset(0)).await.unwrap();
            fs.release(&f2).await.unwrap();
            fs.commit_tx_group().await.unwrap();
            fs.close_clean().await.unwrap();

            let alice = fresh_bundle();
            let bob = fresh_bundle();
            let revoked = fresh_bundle();
            let recipients = vec![
                RecipientKemKey {
                    kem_pk: alice.kem_pk.clone(),
                    kem_kid_hex: alice.kem_kid_hex.clone(),
                    label: Some("alice".into()),
                },
                RecipientKemKey {
                    kem_pk: bob.kem_pk.clone(),
                    kem_kid_hex: bob.kem_kid_hex.clone(),
                    label: Some("bob".into()),
                },
            ];

            let (report, update) =
                execute_reencrypt(&*hs, &*ps, &vol, &c2, &alice, &recipients, now)
                    .await
                    .unwrap();
            assert_eq!(report.new_key_epoch, 1);
            assert_ne!(report.new_lineage_id, lineage_id_to_hex(&lin1));
            assert_eq!(update.wraps.len(), 2);
            assert!(
                !update
                    .wraps
                    .iter()
                    .any(|w| w.recipient_kid_hex == revoked.kem_kid_hex),
                "revoked user must receive no wrap"
            );

            // Old keyring can NO LONGER open the re-encrypted volume!
            assert_eq!(
                CowFs::open(
                    hs.clone(),
                    ps.clone(),
                    vol.clone(),
                    CowFsOpenMode::ReadOnly,
                    CowFsConfig::local_native(test_clock()).with_crypto(c2),
                )
                .await
                .err(),
                Some(abi::Errno::EACCES)
            );

            // Bob unwraps his signed DekWrapV2, verifies Alice's ML-DSA-87 signature, opens the
            // fresh sealed COWK v2 LineageKeyring (confirming ZERO old epochs retained!), runs
            // authenticated fsck, and reads all files cleanly!
            let bob_sw = update
                .wraps
                .iter()
                .find(|w| w.recipient_kid_hex == bob.kem_kid_hex)
                .unwrap();
            let bob_wrap: pqc_auth::DekWrapV2 = serde_json::from_str(&bob_sw.wrap_json).unwrap();
            let bob_dek_bytes = pqc_auth::unwrap_volume_dek_v2(
                &bob_wrap,
                update.origin_lineage_id.as_bytes(),
                1,
                &bob.kem_seed,
                &bob.kem_pk,
                &alice.dsa_pk,
            )
            .unwrap();
            let bob_dek = VolumeDek::from_zeroizing(bob_dek_bytes);
            let opened_kr = LineageKeyring::open_keyring(
                &update.sealed_keyring,
                update.origin_lineage_id,
                1,
                &bob_dek,
            )
            .unwrap();
            assert_eq!(opened_kr.len(), 1, "fresh keyring must drop all old epochs");
            assert!(opened_kr.get(&lin1, 1).is_none());
            assert!(opened_kr.get(&lin1, 2).is_none());
            assert!(opened_kr.get(&update.origin_lineage_id, 1).is_some());

            let bob_ctx = VolumeCryptoContext::encrypted_ro(Arc::new(opened_kr));
            let new_root_dig = cowtree::digest_from_hex(&report.new_root).unwrap();
            // Verify the newly committed re-encrypted root directly via authenticated fsck
            // (`MemoryHeadStore::commit_head` preserves the pre-reencrypt `head.encryption`
            // lineage until the server/caller installs the new `KeyEpochUpdate` metadata).
            let fsck_auth = cowfs::fsck::verify_root_reachable_with_crypto(
                &*hs,
                &*ps,
                &vol.0,
                report.epoch,
                new_root_dig,
                Some(&bob_ctx),
            )
            .await
            .unwrap();
            assert!(fsck_auth.ok, "auth fsck failed: {:?}", fsck_auth.errors);
            let fsck_zk =
                cowfs::fsck::verify_root_reachable_zk(&*hs, &*ps, &vol.0, report.epoch, new_root_dig)
                    .await
                    .unwrap();
            assert!(fsck_zk.ok, "zk fsck failed: {:?}", fsck_zk.errors);

            let ro = CowFs::open(
                hs,
                ps,
                vol,
                CowFsOpenMode::ReadOnly,
                CowFsConfig::local_native(test_clock()).with_crypto(bob_ctx),
            )
            .await
            .unwrap();
            let mut ropts = OpenOptions::new();
            ropts.read(true);
            let e = ro.lookup(&cred, &ro.root(), "blob.bin").await.unwrap();
            let h = ro.open(&cred, &e.handle, &ropts).await.unwrap();
            let mut out = vec![0u8; blob_data.len()];
            let n = ro.read_at(&h, &mut out, 0).await.unwrap();
            assert_eq!(&out[..n], blob_data.as_slice());
            ro.release(&h).await.unwrap();
        })
        .unwrap();
    }

    #[test]
    fn members_keys_parser_excludes_granters_from_recipients_and_verifies_kids() {
        let active = fresh_bundle();
        let former = fresh_bundle();
        let doc = serde_json::json!({
            "volume": "v1",
            "tenant": "org-acme",
            "members": [{
                "uid": 1000,
                "user_id": "alice",
                "principal_kind": "user",
                "key_version": 2,
                "ml_kem_1024_pk_b64": URL_SAFE_NO_PAD.encode(&active.kem_pk),
                "kem_kid_hex": active.kem_kid_hex,
                "ml_dsa_87_pk_b64": URL_SAFE_NO_PAD.encode(&active.dsa_pk),
                "dsa_kid_hex": active.dsa_kid_hex
            }],
            "granters": [{
                "user_id": "former-admin",
                "principal_kind": "user",
                "ml_dsa_87_pk_b64": URL_SAFE_NO_PAD.encode(&former.dsa_pk),
                "dsa_kid_hex": former.dsa_kid_hex,
                "active": false
            }]
        });
        let (recips, granters) = parse_members_keys_json(doc.to_string().as_bytes()).unwrap();
        assert_eq!(recips.len(), 1);
        assert_eq!(recips[0].kem_kid_hex, active.kem_kid_hex);
        assert!(granters.contains_key(&active.dsa_kid_hex));
        assert!(granters.contains_key(&former.dsa_kid_hex));

        // Tampered kem_kid_hex is rejected.
        let mut bad = doc;
        bad["members"][0]["kem_kid_hex"] = serde_json::json!("0".repeat(96));
        assert!(parse_members_keys_json(bad.to_string().as_bytes()).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn private_key_file_enforces_0600_and_rejects_symlinks_and_native_cli_roundtrip() {
        use std::os::unix::fs::PermissionsExt;
        let mut r = [0u8; 8];
        getrandom::fill(&mut r).unwrap();
        let dir = std::env::temp_dir().join(format!(
            "cowfs-reenc-test-{}",
            r.iter().map(|b| format!("{b:02x}")).collect::<String>()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let kp = pqc_auth::generate_sa_keypair().unwrap();
        let key_path = dir.join("caller.json");
        let kp_bytes = serde_json::to_vec(&kp).unwrap();
        write_private_file_0600(key_path.to_str().unwrap(), &kp_bytes, false).unwrap();
        assert_eq!(
            std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        // Clean 0600 loads fine.
        let loaded = load_caller_key_bundle_0600(key_path.to_str().unwrap()).unwrap();
        assert_eq!(loaded.kem_kid_hex, pqc_auth::volume_key_id_hex(&loaded.kem_pk));

        // Symlink to 0600 key is rejected.
        let link_path = dir.join("caller-link.json");
        std::os::unix::fs::symlink(&key_path, &link_path).unwrap();
        assert!(load_caller_key_bundle_0600(link_path.to_str().unwrap()).is_err());

        // Overly permissive 0644 / 0640 key is rejected.
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(load_caller_key_bundle_0600(key_path.to_str().unwrap()).is_err());
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o640)).unwrap();
        assert!(load_caller_key_bundle_0600(key_path.to_str().unwrap()).is_err());
        // Restore 0600 and test native SQLite store re-encrypt + cowfsck (ZK & authenticated).
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();

        let store_dir = dir.join("store");
        std::fs::create_dir_all(&store_dir).unwrap();
        let hs = cowfs::native_sqlite::NativeSqliteHeadStore::open(&store_dir).unwrap();
        let ps = cowfs::native_sqlite::NativePackStore::open(&store_dir).unwrap();
        let vol = VolumeId("sqlite-vol".into());
        futures::executor::block_on(CowFs::format_volume(
            &hs,
            &ps,
            vol.clone(),
            0,
            0,
            0o755,
            current_timespec(),
        ))
        .unwrap();
        drop(hs);
        drop(ps);

        let out_upd = dir.join("update.json");
        let recips = vec![RecipientKemKey {
            kem_pk: loaded.kem_pk.clone(),
            kem_kid_hex: loaded.kem_kid_hex.clone(),
            label: None,
        }];
        let (rep, _upd) = run_reencrypt_native_store(
            store_dir.to_str().unwrap(),
            &vol,
            &VolumeCryptoContext::public_unencrypted(),
            &loaded,
            &recips,
            out_upd.to_str().unwrap(),
            None,
            false,
        )
        .unwrap();
        assert_eq!(rep.new_key_epoch, 1);
        assert_eq!(
            std::fs::metadata(&out_upd).unwrap().permissions().mode() & 0o777,
            0o600
        );

        // Native store ZK fsck succeeds without DEK!
        let zk = run_fsck_native_store(store_dir.to_str().unwrap(), &vol, None, None, true).unwrap();
        assert!(zk.ok, "zk fsck failed: {:?}", zk.errors);

        // Native store authenticated fsck using written KeyEpochUpdate succeeds!
        let auth_ctx =
            open_crypto_from_wrap_file(out_upd.to_str().unwrap(), &loaded, &HashMap::new(), None)
                .unwrap();
        let auth = run_fsck_native_store(
            store_dir.to_str().unwrap(),
            &vol,
            None,
            Some(&auth_ctx),
            false,
        )
        .unwrap();
        assert!(auth.ok, "auth fsck failed: {:?}", auth.errors);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn reencrypt_leaves_head_unchanged_when_out_update_exists_unwritable_or_commit_fails() {
        use std::os::unix::fs::PermissionsExt;
        let mut r = [0u8; 8];
        getrandom::fill(&mut r).unwrap();
        let dir = std::env::temp_dir().join(format!(
            "cowfs-reenc-b1-{}",
            r.iter().map(|b| format!("{b:02x}")).collect::<String>()
        ));
        let store_dir = dir.join("store");
        std::fs::create_dir_all(&store_dir).unwrap();

        let caller = fresh_bundle();
        let recips = vec![RecipientKemKey {
            kem_pk: caller.kem_pk.clone(),
            kem_kid_hex: caller.kem_kid_hex.clone(),
            label: Some("owner".into()),
        }];
        let vol = VolumeId("b1-vol".into());
        let hs = cowfs::native_sqlite::NativeSqliteHeadStore::open(&store_dir).unwrap();
        let ps = cowfs::native_sqlite::NativePackStore::open(&store_dir).unwrap();
        let orig_head = futures::executor::block_on(CowFs::format_volume(
            &hs,
            &ps,
            vol.clone(),
            0,
            0,
            0o755,
            current_timespec(),
        ))
        .unwrap();

        // 1. Existing `--out-update` MUST abort before touching the live head or existing file.
        let existing_upd = dir.join("existing-update.json");
        std::fs::write(&existing_upd, b"preserve-old-recovery-keys").unwrap();
        let err_exists = run_reencrypt_native_store(
            store_dir.to_str().unwrap(),
            &vol,
            &VolumeCryptoContext::public_unencrypted(),
            &caller,
            &recips,
            existing_upd.to_str().unwrap(),
            None,
            false,
        )
        .unwrap_err();
        assert!(
            err_exists.contains("cannot create 0600 file"),
            "unexpected error for existing out-update: {err_exists}"
        );
        assert_eq!(
            std::fs::read(&existing_upd).unwrap(),
            b"preserve-old-recovery-keys"
        );
        let head_after_exists = futures::executor::block_on(hs.read_head(&vol)).unwrap();
        assert_eq!(head_after_exists.root, orig_head.root);
        assert_eq!(head_after_exists.epoch, orig_head.epoch);

        // 2. Unwritable / nonexistent parent directory MUST abort before touching the live head.
        let missing_upd = dir.join("no-such-dir").join("update.json");
        assert!(
            run_reencrypt_native_store(
                store_dir.to_str().unwrap(),
                &vol,
                &VolumeCryptoContext::public_unencrypted(),
                &caller,
                &recips,
                missing_upd.to_str().unwrap(),
                None,
                false,
            )
            .is_err()
        );
        let head_after_missing = futures::executor::block_on(hs.read_head(&vol)).unwrap();
        assert_eq!(head_after_missing.root, orig_head.root);
        assert_eq!(head_after_missing.epoch, orig_head.epoch);

        let ro_dir = dir.join("readonly");
        std::fs::create_dir_all(&ro_dir).unwrap();
        std::fs::set_permissions(&ro_dir, std::fs::Permissions::from_mode(0o555)).unwrap();
        let ro_upd = ro_dir.join("update.json");
        // Skip only if DAC mode 0555 does not block file creation (e.g. root/CAP_DAC_OVERRIDE).
        let probe = ro_dir.join(".probe");
        let ro_enforced = match std::fs::File::create(&probe) {
            Ok(f) => {
                drop(f);
                let _ = std::fs::remove_file(&probe);
                false
            }
            Err(_) => true,
        };
        if ro_enforced {
            assert!(
                run_reencrypt_native_store(
                    store_dir.to_str().unwrap(),
                    &vol,
                    &VolumeCryptoContext::public_unencrypted(),
                    &caller,
                    &recips,
                    ro_upd.to_str().unwrap(),
                    None,
                    false,
                )
                .is_err()
            );
            assert!(!ro_upd.exists());
            let head_after_ro = futures::executor::block_on(hs.read_head(&vol)).unwrap();
            assert_eq!(head_after_ro.root, orig_head.root);
            assert_eq!(head_after_ro.epoch, orig_head.epoch);
        }
        std::fs::set_permissions(&ro_dir, std::fs::Permissions::from_mode(0o755)).unwrap();

        // 3. Definite pre-commit abort (`ESTALE`) removes staged `--out-update` and keeps head intact.
        let aborted_upd = dir.join("aborted.json");
        hs.fail_next_commit(abi::Errno::ESTALE);
        let err_abort = futures::executor::block_on(execute_reencrypt_durable(
            &hs,
            &ps,
            &vol,
            &VolumeCryptoContext::public_unencrypted(),
            &caller,
            &recips,
            current_timespec(),
            Some(ReencryptOutputs {
                out_update: aborted_upd.to_str().unwrap(),
                out_keyring: None,
                allow_overwrite: false,
            }),
        ))
        .unwrap_err();
        assert!(err_abort.contains("aborted"), "unexpected error: {err_abort}");
        assert!(
            !aborted_upd.exists(),
            "definite pre-commit failure must remove staged out-update"
        );
        let head_after_abort = futures::executor::block_on(hs.read_head(&vol)).unwrap();
        assert_eq!(head_after_abort.root, orig_head.root);
        assert_eq!(head_after_abort.epoch, orig_head.epoch);

        // 4. Ambiguous commit outcome (`EIO` -> `CommitOutcome::Uncertain`) MUST KEEP the durable
        //    recovery manifest on disk and warn with its path!
        let uncertain_upd = dir.join("uncertain.json");
        hs.fail_next_commit(abi::Errno::EIO);
        let err_unc = futures::executor::block_on(execute_reencrypt_durable(
            &hs,
            &ps,
            &vol,
            &VolumeCryptoContext::public_unencrypted(),
            &caller,
            &recips,
            current_timespec(),
            Some(ReencryptOutputs {
                out_update: uncertain_upd.to_str().unwrap(),
                out_keyring: None,
                allow_overwrite: false,
            }),
        ))
        .unwrap_err();
        assert!(
            err_unc.contains(uncertain_upd.to_str().unwrap()),
            "ambiguous error must warn with recovery path: {err_unc}"
        );
        assert!(
            uncertain_upd.exists(),
            "ambiguous commit failure must preserve durable recovery manifest"
        );
        assert_eq!(
            std::fs::metadata(&uncertain_upd).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let parsed: KeyEpochUpdate =
            serde_json::from_slice(&std::fs::read(&uncertain_upd).unwrap()).unwrap();
        parsed.validate().unwrap();

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn reencrypt_rejects_colliding_output_paths_under_force() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let mut r = [0u8; 8];
        getrandom::fill(&mut r).unwrap();
        let dir = std::env::temp_dir().join(format!(
            "cowfs-reenc-b1-collide-{}",
            r.iter().map(|b| format!("{b:02x}")).collect::<String>()
        ));
        let store_dir = dir.join("store");
        let sub_dir = dir.join("sub");
        std::fs::create_dir_all(&store_dir).unwrap();
        std::fs::create_dir_all(&sub_dir).unwrap();

        let caller = fresh_bundle();
        let recips = vec![RecipientKemKey {
            kem_pk: caller.kem_pk.clone(),
            kem_kid_hex: caller.kem_kid_hex.clone(),
            label: Some("owner".into()),
        }];
        let vol = VolumeId("b1-collide-vol".into());
        let hs = cowfs::native_sqlite::NativeSqliteHeadStore::open(&store_dir).unwrap();
        let ps = cowfs::native_sqlite::NativePackStore::open(&store_dir).unwrap();
        let orig_head = futures::executor::block_on(CowFs::format_volume(
            &hs,
            &ps,
            vol.clone(),
            0,
            0,
            0o755,
            current_timespec(),
        ))
        .unwrap();

        let assert_rejected = |label: &str, upd: &Path, kr: &Path| {
            let err = run_reencrypt_native_store(
                store_dir.to_str().unwrap(),
                &vol,
                &VolumeCryptoContext::public_unencrypted(),
                &caller,
                &recips,
                upd.to_str().unwrap(),
                Some(kr.to_str().unwrap()),
                true, // --force!
            )
            .unwrap_err();
            assert!(
                err.contains("distinct") || err.contains("same file") || err.contains("collision"),
                "{label}: unexpected error: {err}"
            );
            let head_now = futures::executor::block_on(hs.read_head(&vol)).unwrap();
            assert_eq!(head_now.root, orig_head.root, "{label}: head mutated");
            assert_eq!(head_now.epoch, orig_head.epoch, "{label}: epoch mutated");
        };

        // 1. Non-canonical dot-dot path (`./sub/../out.json` vs `out.json`), even when absent.
        let nonexist_out = dir.join("new-out.json");
        let dotdot_nonexist = dir.join(".").join("sub").join("..").join("new-out.json");
        assert_rejected("dotdot nonexistent", &nonexist_out, &dotdot_nonexist);
        assert!(!nonexist_out.exists());

        // 2. Existing file via dot-dot path (`dir/sub/../out.json` vs `dir/out.json`).
        let existing_out = dir.join("out.json");
        std::fs::write(&existing_out, b"keep-me").unwrap();
        let dotdot_existing = dir.join("sub").join("..").join("out.json");
        assert_rejected("dotdot existing", &existing_out, &dotdot_existing);
        assert_eq!(std::fs::read(&existing_out).unwrap(), b"keep-me");

        // 3. Directory symlink (`dir-link/out.json` vs `dir/out.json`).
        let dir_link = dir.join("dir-link");
        symlink(&dir, &dir_link).unwrap();
        assert_rejected("dir symlink", &existing_out, &dir_link.join("out.json"));
        assert_eq!(std::fs::read(&existing_out).unwrap(), b"keep-me");

        // 4. Symlink to existing file (`sym.json -> out.json` vs `out.json`, both orders).
        let file_sym = dir.join("sym.json");
        symlink(&existing_out, &file_sym).unwrap();
        assert_rejected("file symlink (upd, sym)", &existing_out, &file_sym);
        assert_rejected("file symlink (sym, upd)", &file_sym, &existing_out);
        assert_eq!(std::fs::read(&existing_out).unwrap(), b"keep-me");

        // 5. Dangling symlink (`dangling.json -> ./sub/../absent.json` vs `absent.json`).
        let absent = dir.join("absent.json");
        let dangling = dir.join("dangling.json");
        symlink(Path::new("./sub/../absent.json"), &dangling).unwrap();
        assert_rejected("dangling symlink", &absent, &dangling);
        assert_rejected("dangling symlink reversed", &dangling, &absent);

        // 6. Hardlink (`hard.json` -> same inode as `out.json`, both orders).
        let hard = dir.join("hard.json");
        std::fs::hard_link(&existing_out, &hard).unwrap();
        assert_rejected("hardlink (upd, hard)", &existing_out, &hard);
        assert_rejected("hardlink (hard, upd)", &hard, &existing_out);
        assert_eq!(std::fs::read(&existing_out).unwrap(), b"keep-me");

        // 7. Symlink pointing to a hardlink (`sym-hard.json -> hard.json` vs `out.json`).
        let sym_hard = dir.join("sym-hard.json");
        symlink(&hard, &sym_hard).unwrap();
        assert_rejected("symlink to hardlink", &existing_out, &sym_hard);
        assert_eq!(std::fs::read(&existing_out).unwrap(), b"keep-me");

        // 8. Positive control: distinct paths under `--force` overwrite cleanly and preserve both!
        let distinct_upd = dir.join("real-update.json");
        let distinct_kr = dir.join("real-keyring.bin");
        std::fs::write(&distinct_upd, b"old-upd").unwrap();
        std::fs::write(&distinct_kr, b"old-kr").unwrap();
        let (rep, upd) = run_reencrypt_native_store(
            store_dir.to_str().unwrap(),
            &vol,
            &VolumeCryptoContext::public_unencrypted(),
            &caller,
            &recips,
            distinct_upd.to_str().unwrap(),
            Some(distinct_kr.to_str().unwrap()),
            true,
        )
        .unwrap();
        assert_eq!(rep.new_key_epoch, 1);
        assert_eq!(
            std::fs::metadata(&distinct_upd).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(&distinct_kr).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let parsed_upd: KeyEpochUpdate =
            serde_json::from_slice(&std::fs::read(&distinct_upd).unwrap()).unwrap();
        assert_eq!(parsed_upd, upd);
        assert_eq!(std::fs::read(&distinct_kr).unwrap(), upd.sealed_keyring);
        let auth_ctx = open_crypto_from_wrap_file(
            distinct_upd.to_str().unwrap(),
            &caller,
            &HashMap::new(),
            Some(distinct_kr.to_str().unwrap()),
        )
        .unwrap();
        let auth = run_fsck_native_store(
            store_dir.to_str().unwrap(),
            &vol,
            None,
            Some(&auth_ctx),
            false,
        )
        .unwrap();
        assert!(auth.ok, "auth fsck failed: {:?}", auth.errors);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
