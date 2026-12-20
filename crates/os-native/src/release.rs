//! Stage 0 verified Release v3 (pure-PQC CNSA 2.0) offline bundle loader and zero-whole-blob-buffering
//! `LocalFileBlobStore` (`pread(2)` + per-chunk SHA-384 verification before exposing any byte).

use abi::Errno;
use os_image::{
    Composition, Image, Kind, Node, Release, SIGNING_DOMAIN_IMAGE_V4, SIGNING_DOMAIN_KERNEL_V4,
    SIGNING_DOMAIN_RELEASE_V4, Trust,
};

fn current_unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
use sha2::{Digest, Sha384};
use std::collections::HashMap;
use std::fs::{self, File};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use vfs::BoxFuture;
use vfs::imagefs::{BlobStore, ChunkManifest, ImageEntry, ImageNodeKind};

/// On-disk Release v3 blob store backed by `pread(2)` with per-chunk SHA-384 verification.
#[derive(Clone, Debug)]
pub struct LocalFileBlobStore {
    blobs_dir: PathBuf,
}

impl LocalFileBlobStore {
    pub fn new(bundle_dir: impl AsRef<Path>) -> Self {
        Self {
            blobs_dir: bundle_dir.as_ref().join("blobs"),
        }
    }

    pub fn blob_path(&self, sha384: &str) -> Result<PathBuf, Errno> {
        if sha384.len() != 96
            || !sha384
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(Errno::EINVAL);
        }
        Ok(self.blobs_dir.join(sha384))
    }

    /// Synchronously read and chunk-verify a complete blob from disk against its manifest.
    pub fn read_verified_whole(
        &self,
        sha384: &str,
        size: u64,
        chunk_size: u32,
        chunks: &[String],
    ) -> Result<Vec<u8>, Errno> {
        if size == 0 {
            if sha384 != os_image::EMPTY_SHA384 || !chunks.is_empty() {
                return Err(Errno::EIO);
            }
            return Ok(Vec::new());
        }
        let manifest = ChunkManifest {
            sha384: sha384.to_string(),
            size,
            chunk_size,
            chunks: chunks.to_vec(),
        };
        let mut out = vec![0u8; usize::try_from(size).map_err(|_| Errno::EFBIG)?];
        let got = self.read_verified_sync(sha384, &manifest, 0, &mut out)?;
        if got != out.len() {
            return Err(Errno::EIO);
        }
        Ok(out)
    }

    fn read_verified_sync(
        &self,
        blob_id: &str,
        manifest: &ChunkManifest,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, Errno> {
        if buf.is_empty() || offset >= manifest.size {
            return Ok(0);
        }
        let cs = u64::from(manifest.chunk_size);
        if cs == 0
            || !manifest.chunk_size.is_power_of_two()
            || !(os_image::CHUNK_SIZE_MIN..=os_image::CHUNK_SIZE_MAX).contains(&manifest.chunk_size)
        {
            return Err(Errno::EINVAL);
        }
        let path = self.blob_path(blob_id)?;
        let file = File::open(&path).map_err(|e| crate::errno::io_err_to_abi(&e))?;
        let total_want =
            usize::try_from(manifest.size - offset).map_or(buf.len(), |rem| rem.min(buf.len()));
        let end_off = offset.checked_add(total_want as u64).ok_or(Errno::EINVAL)?;
        let first_chunk = usize::try_from(offset / cs).map_err(|_| Errno::EINVAL)?;
        let last_chunk = usize::try_from((end_off - 1) / cs).map_err(|_| Errno::EINVAL)?;
        if last_chunk >= manifest.chunks.len() {
            return Err(Errno::EINVAL);
        }

        let mut dst = 0usize;
        let mut chunk_buf = Vec::new();
        for idx in first_chunk..=last_chunk {
            let c_start = (idx as u64).checked_mul(cs).ok_or(Errno::EINVAL)?;
            let expected_len = usize::try_from(manifest.size.saturating_sub(c_start).min(cs))
                .map_err(|_| Errno::EINVAL)?;
            chunk_buf.resize(expected_len, 0);
            if let Err(err) = file.read_exact_at(&mut chunk_buf, c_start) {
                buf[..dst].fill(0);
                return Err(crate::errno::io_err_to_abi(&err));
            }
            let actual = os_image::hex(&Sha384::digest(&chunk_buf));
            if actual != manifest.chunks[idx] {
                buf[..dst].fill(0);
                return Err(Errno::EIO);
            }
            let copy_start = offset.saturating_sub(c_start) as usize;
            let copy_end = (end_off - c_start).min(expected_len as u64) as usize;
            let take = copy_end - copy_start;
            buf[dst..dst + take].copy_from_slice(&chunk_buf[copy_start..copy_end]);
            dst += take;
        }
        Ok(dst)
    }
}

impl BlobStore for LocalFileBlobStore {
    fn read_at<'a>(
        &'a self,
        blob_id: &'a str,
        offset: u64,
        buf: &'a mut [u8],
    ) -> BoxFuture<'a, usize> {
        self.read_verified_at(blob_id, None, offset, buf)
    }

    fn read_verified_at<'a>(
        &'a self,
        blob_id: &'a str,
        manifest: Option<&'a ChunkManifest>,
        offset: u64,
        buf: &'a mut [u8],
    ) -> BoxFuture<'a, usize> {
        Box::pin(async move {
            let Some(m) = manifest else {
                // Fail closed: Release v3 reads MUST always carry a verified ChunkManifest.
                return Err(Errno::EIO);
            };
            self.read_verified_sync(blob_id, m, offset, buf)
        })
    }
}

/// Verified `.rv1` sidecar manifest entry indexed by raw `.wasm` SHA-384 digest.
#[derive(Clone, Debug)]
pub struct VerifiedSidecar {
    pub path: String,
    pub sha384: String,
    pub size: u64,
    pub chunk_size: u32,
    pub chunks: Vec<String>,
}

/// Cryptographically verified Release v3 offline bundle ready for Stage 0 -> Stage 1 -> Stage 2.
#[derive(Clone, Debug)]
pub struct VerifiedReleaseBundle {
    pub bundle_dir: PathBuf,
    pub release_id: String,
    pub signer_key: Option<String>,
    pub trust: Option<Trust>,
    /// Exact raw bytes of the verified external `Trust` anchor JSON (used for chained
    /// `Trust::verify_rotation` updates via `BOOT_IOC_SYNC_SECURITY_STATE`).
    pub trust_raw: Option<Vec<u8>>,
    pub release: Release,
    pub boot: Image,
    pub initramfs: Image,
    /// Verified SHA-384 manifest digest of `self.initramfs` (matches `self.release.initramfs`).
    pub initramfs_sha384: String,
    pub root_template: Image,
    pub base: Image,
    pub extensions: Vec<Image>,
    pub blobs: LocalFileBlobStore,
    /// Optional raw `WasmKernelDescriptor` JSON bytes (`releases/<id>/kernel.json`).
    pub kernel_descriptor_raw: Option<Vec<u8>>,
    /// Optional detached `os.kernel.v3` signature bytes (`releases/<id>/kernel.sig`).
    pub kernel_signature_raw: Option<Vec<u8>>,
    /// Optional raw `os.wasm.initramfs` descriptor JSON bytes (`releases/<id>/initramfs.json`).
    pub initramfs_descriptor_raw: Option<Vec<u8>>,
    /// Optional detached `os.kernel.v3` signature bytes (`releases/<id>/initramfs.sig`).
    pub initramfs_signature_raw: Option<Vec<u8>>,
    /// Verified SHA-384 digest of `releases/<id>/initramfs.json` (`release.initramfs_descriptor_sha384`).
    pub initramfs_descriptor_sha384: Option<String>,
    /// Map from raw `.wasm` SHA-384 -> verified `.wasm.rv1` sidecar entry in `Kind::Boot`.
    pub rv1_by_raw_sha384: HashMap<String, VerifiedSidecar>,
}

fn extract_release_initramfs_descriptor_sha384(release_bytes: &[u8]) -> Result<Option<String>, String> {
    let val: serde_json::Value = os_image::parse(release_bytes)
        .map_err(|e| format!("invalid Release v3 manifest JSON: {e}"))?;
    let Some(raw_val) = val.get("initramfs_descriptor_sha384") else {
        return Ok(None);
    };
    let s = raw_val
        .as_str()
        .filter(|s| abi::boot::is_lower_hex_sha384(s))
        .ok_or_else(|| "invalid release.initramfs_descriptor_sha384".to_string())?;
    Ok(Some(s.to_string()))
}

fn verify_initramfs_descriptor_bytes(
    init_raw: &[u8],
    init_sig: Option<&[u8]>,
    trust: Option<&Trust>,
    expected_initramfs_sha384: &str,
    expected_descriptor_sha384: Option<&str>,
) -> Result<String, String> {
    if let Some(trust) = trust {
        let sig = init_sig.ok_or_else(|| "missing initramfs descriptor signature".to_string())?;
        trust
            .verify_dual_at(SIGNING_DOMAIN_KERNEL_V4, init_raw, sig, current_unix_secs())
            .map_err(|e| format!("initramfs descriptor signature verification failed: {e}"))?;
    }
    let init_desc = abi::boot::parse_kernel_descriptor(init_raw)
        .map_err(|e| format!("invalid initramfs descriptor: {e}"))?;
    init_desc
        .validate_initramfs_binding(expected_initramfs_sha384)
        .map_err(|e| format!("initramfs descriptor binding mismatch: {e}"))?;
    let actual_desc_sha = os_image::digest(init_raw);
    if let Some(expected_desc) = expected_descriptor_sha384
        && actual_desc_sha != expected_desc
    {
        return Err(
            "initramfs descriptor binding mismatch: digest does not match release.initramfs_descriptor_sha384"
                .into(),
        );
    }
    Ok(expected_descriptor_sha384
        .map(str::to_owned)
        .unwrap_or(actual_desc_sha))
}

fn read_regular(path: &Path) -> Result<Vec<u8>, String> {
    let meta =
        fs::symlink_metadata(path).map_err(|e| format!("cannot stat {}: {e}", path.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!("expected regular file: {}", path.display()));
    }
    fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))
}

/// Resolve the configured anchor before reading it, including symlinked ancestors, returning
/// both the parsed [`Trust`] and its exact raw JSON bytes for chained rotation verification.
pub fn load_external_trust_with_raw(bundle: &Path, path: &Path) -> Result<(Trust, Vec<u8>), String> {
    let candidate = fs::canonicalize(bundle).map_err(|e| format!("resolve bundle: {e}"))?;
    let anchor =
        fs::canonicalize(path).map_err(|e| format!("resolve --trust {}: {e}", path.display()))?;
    // A symlink inside the bundle can point out of it as well as into it.
    // Reject any supplied ancestor controlled by the candidate's directory.
    for component in path.ancestors() {
        let component = if component.as_os_str().is_empty() {
            Path::new(".")
        } else {
            component
        };
        if fs::canonicalize(component)
            .map_err(|e| format!("resolve --trust path: {e}"))?
            .starts_with(&candidate)
        {
            return Err(
                "--trust must point to an external trust anchor outside the candidate bundle"
                    .into(),
            );
        }
    }
    let raw = read_regular(&anchor)?;
    let trust = Trust::parse(&raw).map_err(|e| format!("parse --trust: {e}"))?;
    let has_release_pair = !trust.release_keys.is_empty() && !trust.release_slh_keys.is_empty();
    if !has_release_pair {
        return Err(
            "--trust must contain active dual (ML-DSA-87 + SLH-DSA-SHA2-256s) release keys"
                .into(),
        );
    }
    Ok((trust, raw))
}

/// Resolve the configured anchor before reading it, including symlinked ancestors.
pub fn load_external_trust(bundle: &Path, path: &Path) -> Result<Trust, String> {
    load_external_trust_with_raw(bundle, path).map(|(trust, _)| trust)
}

impl VerifiedReleaseBundle {
    /// Load and cryptographically verify a local Release v3 bundle directory completely offline.
    ///
    /// Signed releases require trust supplied independently of the candidate directory.
    pub fn load(
        bundle_dir: impl AsRef<Path>,
        trust_override: Option<&Trust>,
        allow_unsigned_dev: bool,
    ) -> Result<Self, String> {
        let dir = bundle_dir.as_ref();
        if trust_override.is_none() && !allow_unsigned_dev {
            return Err("signed boot requires an external trust anchor (--trust); in-bundle publisher.json is never trusted".into());
        }

        let release_bytes = read_regular(&dir.join("release.json"))?;
        let release_id = os_image::digest(&release_bytes);
        let manifest_path = dir.join(format!("releases/{release_id}/manifest.json"));
        if manifest_path.exists() && read_regular(&manifest_path)? != release_bytes {
            return Err("release.json does not match releases/<id>/manifest.json".into());
        }

        let now = current_unix_secs();
        let signer_key = if let Some(trust) = trust_override {
            let sig_bytes =
                read_regular(&dir.join(format!("releases/{release_id}/signature.json")))?;
            let (signer, _slh_signer) = trust
                .verify_dual_at(SIGNING_DOMAIN_RELEASE_V4, &release_bytes, &sig_bytes, now)
                .map_err(|e| format!("release signature verification failed: {e}"))?;
            Some(signer)
        } else {
            None
        };

        let release = Release::parse(&release_bytes)
            .map_err(|e| format!("invalid Release v4 manifest: {e}"))?;
        let release_initramfs_desc_sha =
            extract_release_initramfs_descriptor_sha384(&release_bytes)?;
        if let Some(trust) = trust_override {
            trust
                .check_release_seq(&release)
                .map_err(|e| format!("release sequence policy failed: {e}"))?;
        }

        let kernel_path = dir.join(format!("releases/{release_id}/kernel.json"));
        let kernel_sig_path = dir.join(format!("releases/{release_id}/kernel.sig"));
        let (kernel_descriptor_raw, kernel_signature_raw) = if let Some(trust) = trust_override {
            let kernel_raw = read_regular(&kernel_path)?;
            let kernel_sig = read_regular(&kernel_sig_path)?;
            trust
                .verify_dual_at(SIGNING_DOMAIN_KERNEL_V4, &kernel_raw, &kernel_sig, now)
                .map_err(|e| format!("kernel descriptor signature verification failed: {e}"))?;
            let kernel_desc = abi::boot::parse_kernel_descriptor(&kernel_raw)
                .map_err(|e| format!("invalid kernel descriptor: {e}"))?;
            if !kernel_desc.is_bootable_kernel() || kernel_desc.architecture != "wasm32" {
                return Err("kernel descriptor kind/architecture mismatch".into());
            }
            release
                .verify_kernel_descriptor_binding(
                    &kernel_raw,
                    &kernel_desc.sha384,
                    kernel_desc.initramfs_sha384.as_deref(),
                )
                .map_err(|e| format!("kernel descriptor binding mismatch: {e}"))?;
            (Some(kernel_raw), Some(kernel_sig))
        } else if kernel_path.exists() {
            let kernel_raw = read_regular(&kernel_path)?;
            let kernel_desc = abi::boot::parse_kernel_descriptor(&kernel_raw)
                .map_err(|e| format!("invalid kernel descriptor: {e}"))?;
            if !kernel_desc.is_bootable_kernel() || kernel_desc.architecture != "wasm32" {
                return Err("kernel descriptor kind/architecture mismatch".into());
            }
            release
                .verify_kernel_descriptor_binding(
                    &kernel_raw,
                    &kernel_desc.sha384,
                    kernel_desc.initramfs_sha384.as_deref(),
                )
                .map_err(|e| format!("kernel descriptor binding mismatch: {e}"))?;
            let kernel_sig = if kernel_sig_path.exists() {
                Some(read_regular(&kernel_sig_path)?)
            } else {
                None
            };
            (Some(kernel_raw), kernel_sig)
        } else {
            (None, None)
        };

        let initramfs_desc_path = dir.join(format!("releases/{release_id}/initramfs.json"));
        let initramfs_sig_path = dir.join(format!("releases/{release_id}/initramfs.sig"));
        let (initramfs_descriptor_raw, initramfs_signature_raw, initramfs_descriptor_sha384) =
            if let Some(trust) = trust_override {
                let init_raw = read_regular(&initramfs_desc_path)?;
                let init_sig = read_regular(&initramfs_sig_path)?;
                let desc_sha = verify_initramfs_descriptor_bytes(
                    &init_raw,
                    Some(&init_sig),
                    Some(trust),
                    &release.initramfs,
                    release_initramfs_desc_sha.as_deref(),
                )?;
                (Some(init_raw), Some(init_sig), Some(desc_sha))
            } else if initramfs_desc_path.exists() {
                let init_raw = read_regular(&initramfs_desc_path)?;
                let desc_sha = verify_initramfs_descriptor_bytes(
                    &init_raw,
                    None,
                    None,
                    &release.initramfs,
                    release_initramfs_desc_sha.as_deref(),
                )?;
                let init_sig = if initramfs_sig_path.exists() {
                    Some(read_regular(&initramfs_sig_path)?)
                } else {
                    None
                };
                (Some(init_raw), init_sig, Some(desc_sha))
            } else {
                (None, None, release_initramfs_desc_sha)
            };

        let expected_ids: Vec<&str> = release.images().collect();
        let mut parsed_images = Vec::with_capacity(expected_ids.len());
        for (idx, expected_id) in expected_ids.iter().enumerate() {
            let img_bytes = read_regular(&dir.join(format!("images/{expected_id}.json")))?;
            if os_image::digest(&img_bytes) != *expected_id {
                return Err(format!("image digest mismatch for {expected_id}"));
            }
            if let Some(trust) = trust_override {
                let img_sig = read_regular(&dir.join(format!("images/{expected_id}.sig")))?;
                trust
                    .verify_dual_at(SIGNING_DOMAIN_IMAGE_V4, &img_bytes, &img_sig, now)
                    .map_err(|e| {
                        format!("image signature verification failed ({expected_id}): {e}")
                    })?;
            }
            let img = Image::parse(&img_bytes)
                .map_err(|e| format!("invalid image {expected_id}: {e}"))?;
            let expected_kind = match idx {
                0 => Kind::Boot,
                1 => Kind::Initramfs,
                2 => Kind::RootTemplate,
                3 => Kind::Base,
                n if n < 4 + release.sysext.len() => Kind::Sysext,
                _ => Kind::Confext,
            };
            if img.kind != expected_kind {
                return Err(format!(
                    "image {expected_id} kind mismatch: expected {expected_kind:?}, got {:?}",
                    img.kind
                ));
            }
            parsed_images.push(img);
        }

        let mut iter = parsed_images.into_iter();
        let boot = iter.next().ok_or("missing boot image")?;
        let initramfs = iter.next().ok_or("missing initramfs image")?;
        let root_template = iter.next().ok_or("missing root_template image")?;
        let base = iter.next().ok_or("missing base image")?;
        let extensions: Vec<Image> = iter.collect();

        release
            .verify_boot_loader(&boot)
            .map_err(|e| format!("boot loader verification failed: {e}"))?;
        Composition::standalone(&initramfs)
            .map_err(|e| format!("initramfs composition invalid: {e}"))?;
        Composition::standalone(&root_template)
            .map_err(|e| format!("root_template composition invalid: {e}"))?;
        Composition::new(&base, &extensions)
            .map_err(|e| format!("base + extensions composition invalid: {e}"))?;

        let blobs = LocalFileBlobStore::new(dir);

        // Index verified `.wasm.rv1` sidecars shipped in `Kind::Boot` by the raw `.wasm` SHA-384.
        let mut boot_files: HashMap<&str, (&str, u64, u32, &[String])> = HashMap::new();
        for entry in &boot.entries {
            if let Node::File {
                sha384,
                size,
                chunk_size,
                chunks,
            } = &entry.node
            {
                boot_files.insert(
                    entry.path.as_str(),
                    (sha384.as_str(), *size, *chunk_size, chunks.as_slice()),
                );
            }
        }
        let mut rv1_by_raw_sha384 = HashMap::new();
        for (&path, &(raw_sha, _, _, _)) in &boot_files {
            if path.ends_with(".wasm") {
                let rv1_path = format!("{path}.rv1");
                if let Some(&(rv1_sha, rv1_size, rv1_cs, rv1_chunks)) =
                    boot_files.get(rv1_path.as_str())
                {
                    rv1_by_raw_sha384.insert(
                        raw_sha.to_string(),
                        VerifiedSidecar {
                            path: rv1_path,
                            sha384: rv1_sha.to_string(),
                            size: rv1_size,
                            chunk_size: rv1_cs,
                            chunks: rv1_chunks.to_vec(),
                        },
                    );
                }
            }
        }

        let initramfs_sha384 = release.initramfs.clone();
        let trust_raw = trust_override.and_then(|t| serde_json::to_vec(t).ok());
        Ok(Self {
            bundle_dir: dir.to_path_buf(),
            release_id,
            signer_key,
            trust: trust_override.cloned(),
            trust_raw,
            release,
            boot,
            initramfs,
            initramfs_sha384,
            root_template,
            base,
            extensions,
            blobs,
            kernel_descriptor_raw,
            kernel_signature_raw,
            initramfs_descriptor_raw,
            initramfs_signature_raw,
            initramfs_descriptor_sha384,
            rv1_by_raw_sha384,
        })
    }

    pub fn load_rv1_for_raw_sha384(&self, raw_sha384: &str) -> Result<Option<Vec<u8>>, Errno> {
        let Some(sc) = self.rv1_by_raw_sha384.get(raw_sha384) else {
            return Ok(None);
        };
        let bytes =
            self.blobs
                .read_verified_whole(&sc.sha384, sc.size, sc.chunk_size, &sc.chunks)?;
        Ok(Some(bytes))
    }
}

/// Convert a verified `os_image::Image` into `os_vfs::imagefs::ImageEntry` records.
pub fn image_to_vfs_entries(img: &Image) -> Vec<ImageEntry> {
    img.entries
        .iter()
        .map(|entry| {
            let node = match &entry.node {
                Node::Directory => ImageNodeKind::Directory,
                Node::File {
                    sha384,
                    size,
                    chunk_size,
                    chunks,
                } => ImageNodeKind::File {
                    blob_id: sha384.clone(),
                    size: *size,
                    chunk_size: Some(*chunk_size),
                    chunks: chunks.clone(),
                },
                Node::Symlink { target } => ImageNodeKind::Symlink {
                    target: target.clone(),
                },
            };
            ImageEntry {
                path: entry.path.clone(),
                uid: entry.uid,
                gid: entry.gid,
                mode: entry.mode,
                node,
            }
        })
        .collect()
}

/// Compose `Kind::Base` + `Kind::Sysext`/`Kind::Confext` into `os_vfs::imagefs::ImageEntry` records.
pub fn compose_system_image_entries(
    base: &Image,
    extensions: &[Image],
) -> Result<Vec<ImageEntry>, String> {
    let comp = Composition::new(base, extensions).map_err(|e| e.to_string())?;
    let entries = comp
        .entries
        .into_values()
        .map(|entry| {
            let node = match entry.node {
                Node::Directory => ImageNodeKind::Directory,
                Node::File {
                    sha384,
                    size,
                    chunk_size,
                    chunks,
                } => ImageNodeKind::File {
                    blob_id: sha384,
                    size,
                    chunk_size: Some(chunk_size),
                    chunks,
                },
                Node::Symlink { target } => ImageNodeKind::Symlink { target },
            };
            ImageEntry {
                path: entry.path,
                uid: entry.uid,
                gid: entry.gid,
                mode: entry.mode,
                node,
            }
        })
        .collect();
    Ok(entries)
}

#[cfg(test)]
pub(crate) fn test_slh_secret_key(tag: u8) -> [u8; os_image::SLH_DSA_SHA2_256S_SECRET_KEY_LEN] {
    use slh_dsa::signature::rand_core::{Infallible, TryCryptoRng, TryRng};
    struct Drbg {
        seed: [u8; 32],
        counter: u64,
        buf: [u8; 48],
        pos: usize,
    }
    impl Drbg {
        fn refill(&mut self) {
            let mut h = Sha384::new();
            h.update(b"os-native-test-slh-drbg-v1");
            h.update(self.seed);
            h.update(self.counter.to_be_bytes());
            self.counter += 1;
            self.buf.copy_from_slice(&h.finalize());
            self.pos = 0;
        }
    }
    impl TryRng for Drbg {
        type Error = Infallible;
        fn try_next_u32(&mut self) -> Result<u32, Infallible> {
            let mut b = [0u8; 4];
            self.try_fill_bytes(&mut b)?;
            Ok(u32::from_le_bytes(b))
        }
        fn try_next_u64(&mut self) -> Result<u64, Infallible> {
            let mut b = [0u8; 8];
            self.try_fill_bytes(&mut b)?;
            Ok(u64::from_le_bytes(b))
        }
        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
            let mut off = 0;
            while off < dst.len() {
                if self.pos >= self.buf.len() {
                    self.refill();
                }
                let take = (dst.len() - off).min(self.buf.len() - self.pos);
                dst[off..off + take].copy_from_slice(&self.buf[self.pos..self.pos + take]);
                self.pos += take;
                off += take;
            }
            Ok(())
        }
    }
    impl TryCryptoRng for Drbg {}
    let mut drbg = Drbg {
        seed: [tag; 32],
        counter: 0,
        buf: [0u8; 48],
        pos: 48,
    };
    os_image::slh_dsa_keygen(&mut drbg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use os_image::{Entry, LoaderMeta, Range};
    use std::collections::BTreeMap;

    #[test]
    fn signed_bundle_requires_independent_publisher_trust_and_signed_kernel() {
        let dir = std::env::temp_dir().join(crate::dev_backend::new_uuid_v4());
        let bundle = dir.join("candidate");
        fs::create_dir_all(bundle.join("images")).unwrap();
        let release_seed = [7u8; 32];
        let release_slh_sk = test_slh_secret_key(7);
        let release_pk = os_image::mldsa87_public_key_from_seed(&release_seed);
        let release_slh_pk = os_image::slh_dsa_public_key_from_secret(&release_slh_sk).unwrap();
        let mut trust = Trust {
            epoch: 1,
            min_release_seq: 1,
            ..Trust::default()
        };
        let key_id = trust.add_release_key(&release_pk).unwrap();
        trust.add_release_slh_key(&release_slh_pk).unwrap();
        let sign = |domain, bytes: &[u8]| {
            serde_json::to_vec(
                &os_image::sign_dual_v4(domain, bytes, &release_seed, &release_slh_sk).unwrap(),
            )
            .unwrap()
        };
        let image = |kind, dirs: &[&str], files: &[&str]| {
            let mut entries: Vec<_> = dirs
                .iter()
                .map(|path| (*path, Node::Directory))
                .chain(files.iter().map(|path| {
                    (
                        *path,
                        Node::File {
                            sha384: os_image::EMPTY_SHA384.into(),
                            size: 0,
                            chunk_size: os_image::CHUNK_SIZE_DEFAULT,
                            chunks: vec![],
                        },
                    )
                }))
                .map(|(path, node)| Entry {
                    path: path.into(),
                    uid: 0,
                    gid: 0,
                    mode: 0o755,
                    node,
                })
                .collect();
            entries.sort_by(|a, b| a.path.cmp(&b.path));
            let bytes = serde_json::to_vec(&Image {
                format: "os.image".into(),
                version: os_image::IMAGE_VERSION,
                kind,
                name: "test".into(),
                revision: "1".into(),
                abi: os_image::ABI,
                features: vec![],
                level: os_image::LEVEL,
                provenance: BTreeMap::new(),
                entries,
            })
            .unwrap();
            let id = os_image::digest(&bytes);
            fs::write(bundle.join(format!("images/{id}.json")), &bytes).unwrap();
            fs::write(
                bundle.join(format!("images/{id}.sig")),
                sign(SIGNING_DOMAIN_IMAGE_V4, &bytes),
            )
            .unwrap();
            id
        };
        let range = |value| Range {
            min: value,
            max: value,
        };
        let boot_id = image(
            Kind::Boot,
            &["/"],
            &[
                "/index.html",
                "/client-kernel.js",
                "/client_kernel_bg.wasm",
                "/pqc-verify.js",
                "/pqc_verify_bg.wasm",
            ],
        );
        let initramfs_id = image(
            Kind::Initramfs,
            &["/", "/bin"],
            Release::REQUIRED_INITRAMFS_BINS,
        );
        let root_template_id = image(
            Kind::RootTemplate,
            &["/", "/etc", "/var", "/root"],
            &["/etc/passwd", "/etc/group"],
        );
        let base_id = image(Kind::Base, &["/"], &[]);
        let kernel_bytes = serde_json::to_vec(&abi::boot::default_kernel_descriptor_with_digests(
            "3.0.0-os",
            os_image::EMPTY_SHA384,
            &initramfs_id,
        ))
        .unwrap();
        let kernel_sig = sign(SIGNING_DOMAIN_KERNEL_V4, &kernel_bytes);
        let initramfs_desc_bytes = serde_json::to_vec(
            &abi::boot::default_initramfs_descriptor_with_digest("3.0.0-os", &initramfs_id),
        )
        .unwrap();
        let initramfs_desc_sig = sign(SIGNING_DOMAIN_KERNEL_V4, &initramfs_desc_bytes);
        let make_release = |release_seq: Option<u64>, kernel_raw: &[u8], init_desc_raw: &[u8]| {
            let release = Release {
                format: "os.release".into(),
                version: os_image::RELEASE_VERSION,
                name: "candidate".into(),
                loader: LoaderMeta {
                    entry: "/index.html".into(),
                    client_kernel_js: "/client-kernel.js".into(),
                    client_kernel_wasm: "/client_kernel_bg.wasm".into(),
                    client_kernel_sha384: os_image::EMPTY_SHA384.into(),
                    pqc_verify_js: "/pqc-verify.js".into(),
                    pqc_verify_wasm: "/pqc_verify_bg.wasm".into(),
                    pqc_verify_sha384: os_image::EMPTY_SHA384.into(),
                    host_adapter: range(os_image::HOST_ADAPTER),
                },
                kernel_descriptor_sha384: os_image::digest(kernel_raw),
                initramfs_descriptor_sha384: os_image::digest(init_desc_raw),
                boot: boot_id.clone(),
                initramfs: initramfs_id.clone(),
                root_template: root_template_id.clone(),
                base: base_id.clone(),
                sysext: vec![],
                confext: vec![],
                protocol: range(os_image::PROTOCOL),
                schema: range(os_image::SCHEMA),
                release_seq,
                provenance: BTreeMap::new(),
            };
            let bytes = serde_json::to_vec(&release).unwrap();
            let id = os_image::digest(&bytes);
            let rel_dir = bundle.join("releases").join(&id);
            fs::create_dir_all(&rel_dir).unwrap();
            fs::write(
                rel_dir.join("signature.json"),
                sign(SIGNING_DOMAIN_RELEASE_V4, &bytes),
            )
            .unwrap();
            fs::write(rel_dir.join("kernel.json"), kernel_raw).unwrap();
            fs::write(
                rel_dir.join("kernel.sig"),
                sign(SIGNING_DOMAIN_KERNEL_V4, kernel_raw),
            )
            .unwrap();
            fs::write(rel_dir.join("initramfs.json"), init_desc_raw).unwrap();
            fs::write(
                rel_dir.join("initramfs.sig"),
                sign(SIGNING_DOMAIN_KERNEL_V4, init_desc_raw),
            )
            .unwrap();
            fs::write(bundle.join("release.json"), &bytes).unwrap();
            rel_dir
        };
        let _ = make_release(Some(1), &kernel_bytes, &initramfs_desc_bytes);

        let publisher = bundle.join("publisher.json");
        let bytes = serde_json::to_vec(&trust).unwrap();
        fs::write(&publisher, &bytes).unwrap();
        let external = dir.join("trust.json");
        fs::write(&external, &bytes).unwrap();
        let loaded_trust = load_external_trust(&bundle, &external).unwrap();
        let verified = VerifiedReleaseBundle::load(&bundle, Some(&loaded_trust), false).unwrap();
        assert_eq!(verified.signer_key.as_ref(), Some(&key_id));
        assert_eq!(verified.initramfs_sha384, initramfs_id);
        assert!(verified.kernel_descriptor_raw.is_some());
        assert!(verified.kernel_signature_raw.is_some());
        assert!(verified.initramfs_descriptor_raw.is_some());
        assert!(verified.initramfs_signature_raw.is_some());
        assert_eq!(
            verified.initramfs_descriptor_sha384.as_deref(),
            Some(os_image::digest(&initramfs_desc_bytes).as_str())
        );

        // H1: Raising min_release_seq to 2 while keeping the SAME publisher key retires seq=1!
        let mut raised_trust = loaded_trust.clone();
        raised_trust.epoch = 2;
        raised_trust.min_release_seq = 2;
        assert!(
            VerifiedReleaseBundle::load(&bundle, Some(&raised_trust), false)
                .unwrap_err()
                .contains("release sequence policy failed")
        );

        // H1: Missing release_seq fails when min_release_seq > 0!
        let _unseq_dir = make_release(None, &kernel_bytes, &initramfs_desc_bytes);
        assert!(
            VerifiedReleaseBundle::load(&bundle, Some(&loaded_trust), false)
                .unwrap_err()
                .contains("release sequence policy failed")
        );
        // Restore sequenced release.json
        let release_dir = make_release(Some(1), &kernel_bytes, &initramfs_desc_bytes);

        // H2: Transplanting a validly signed kernel.json for a DIFFERENT initramfs MUST fail closed!
        let transplanted_kernel =
            serde_json::to_vec(&abi::boot::default_kernel_descriptor_with_digests(
                "3.0.0-os",
                os_image::EMPTY_SHA384,
                &os_image::digest(b"other-initramfs"),
            ))
            .unwrap();
        fs::write(release_dir.join("kernel.json"), &transplanted_kernel).unwrap();
        fs::write(
            release_dir.join("kernel.sig"),
            sign(SIGNING_DOMAIN_KERNEL_V4, &transplanted_kernel),
        )
        .unwrap();
        assert!(
            VerifiedReleaseBundle::load(&bundle, Some(&loaded_trust), false)
                .unwrap_err()
                .contains("kernel descriptor binding mismatch")
        );
        fs::write(release_dir.join("kernel.json"), &kernel_bytes).unwrap();
        fs::write(release_dir.join("kernel.sig"), &kernel_sig).unwrap();

        // H2: Tampered initramfs.sig or transplanted signed initramfs.json MUST fail closed!
        let mut bad_isig = initramfs_desc_sig.clone();
        bad_isig[10] ^= 0x01;
        fs::write(release_dir.join("initramfs.sig"), &bad_isig).unwrap();
        assert!(
            VerifiedReleaseBundle::load(&bundle, Some(&loaded_trust), false)
                .unwrap_err()
                .contains("initramfs descriptor signature")
        );
        let transplanted_initrd = serde_json::to_vec(
            &abi::boot::default_initramfs_descriptor_with_digest(
                "3.0.0-os",
                &os_image::digest(b"other-initramfs"),
            ),
        )
        .unwrap();
        fs::write(release_dir.join("initramfs.json"), &transplanted_initrd).unwrap();
        fs::write(
            release_dir.join("initramfs.sig"),
            sign(SIGNING_DOMAIN_KERNEL_V4, &transplanted_initrd),
        )
        .unwrap();
        assert!(
            VerifiedReleaseBundle::load(&bundle, Some(&loaded_trust), false)
                .unwrap_err()
                .contains("initramfs descriptor binding mismatch")
        );
        fs::write(release_dir.join("initramfs.json"), &initramfs_desc_bytes).unwrap();
        fs::write(release_dir.join("initramfs.sig"), &initramfs_desc_sig).unwrap();
        // Mismatched initramfs_descriptor_sha384 binding fails closed too!
        assert!(
            verify_initramfs_descriptor_bytes(
                &initramfs_desc_bytes,
                Some(&initramfs_desc_sig),
                Some(&loaded_trust),
                &initramfs_id,
                Some(&os_image::digest(b"other-initramfs-desc")),
            )
            .unwrap_err()
            .contains("initramfs_descriptor_sha384")
        );

        // Tampered kernel.sig must fail closed.
        let mut bad_ksig = kernel_sig.clone();
        bad_ksig[10] ^= 0x01;
        fs::write(release_dir.join("kernel.sig"), &bad_ksig).unwrap();
        assert!(
            VerifiedReleaseBundle::load(&bundle, Some(&loaded_trust), false)
                .unwrap_err()
                .contains("kernel descriptor signature")
        );
        fs::write(release_dir.join("kernel.sig"), &kernel_sig).unwrap();

        assert!(
            VerifiedReleaseBundle::load(&bundle, None, false)
                .unwrap_err()
                .contains("--trust")
        );
        let alias = dir.join("linked-publisher");
        std::os::unix::fs::symlink(&publisher, &alias).unwrap();
        std::os::unix::fs::symlink(&dir, bundle.join("external")).unwrap();
        for path in [&publisher, &alias, &bundle.join("external/trust.json")] {
            assert!(
                load_external_trust(&bundle, path)
                    .unwrap_err()
                    .contains("outside")
            );
        }
        fs::remove_dir_all(dir).unwrap();
    }
}
