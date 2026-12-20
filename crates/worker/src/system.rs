//! Shared immutable generations. Publisher verification and operator authorization are
//! separate checks. Bulk content verification runs in the outer Worker, never in the DO.
use crate::{
    api::Reply,
    auth,
    db::{Db, int, text, transact},
};
use abi::{Errno, Error};
use os_core::permissions::Node;
use os_image::{Composition, Image, Kind, Release, Trust, TrustRotationRecord};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    rc::Rc,
};
use worker::{Env, Method, Request, Response, State};

pub use abi::system::{CONTROL, DEVICE};
const INO: u64 = 2 << 40;
const STRIDE: u64 = 1 << 20;
const GENERATIONS_MAX: usize = 32;
const VERIFIED_META_CACHE_MAX: usize = 16;
const REQUIRED_BOOT_RESOURCES: &[&str] = &[
    "/index.html",
    "/client-kernel.js",
    "/client_kernel_bg.wasm",
    "/pqc-verify.js",
    "/pqc_verify_bg.wasm",
    "/wasi-process.js",
    "/pkg/frontend.js",
    "/pkg/frontend_bg.wasm",
];
type Result<T> = std::result::Result<T, Error>;
fn invalid(e: impl std::fmt::Display) -> Error {
    Error::because(Errno::EINVAL, e.to_string())
}
fn io(e: impl std::fmt::Display) -> Error {
    Error::because(Errno::EIO, e.to_string())
}
fn current_unix_secs() -> u64 {
    #[cfg(target_arch = "wasm32")]
    {
        worker::Date::now().as_millis() / 1000
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }
}

#[derive(Clone, Default)]
struct LoadedTrust {
    pin: Option<String>,
    raw_bytes: Vec<u8>,
    trust: Trust,
}

#[derive(Clone)]
struct CachedBootFiles {
    files: BTreeMap<String, String>,
}

#[derive(Clone)]
struct CachedKernelSidecar {
    kernel_raw: Vec<u8>,
    kernel_sig: Vec<u8>,
    initramfs_raw: Vec<u8>,
    initramfs_sig: Vec<u8>,
}

thread_local! {
    static TRUST: RefCell<LoadedTrust> = RefCell::new(LoadedTrust::default());
    static BOOT_FILES_CACHE: RefCell<BTreeMap<(String, String), CachedBootFiles>> = const { RefCell::new(BTreeMap::new()) };
    static KERNEL_SIDECAR_CACHE: RefCell<BTreeMap<(String, String), CachedKernelSidecar>> = const { RefCell::new(BTreeMap::new()) };
    static STAGED_DEFAULT_CACHE: RefCell<BTreeSet<(String, String)>> = const { RefCell::new(BTreeSet::new()) };
    static CURRENT_STAGED_DEFAULT: RefCell<Option<(String, String)>> = const { RefCell::new(None) };
}

fn clear_verified_meta_caches() {
    BOOT_FILES_CACHE.with(|c| c.borrow_mut().clear());
    KERNEL_SIDECAR_CACHE.with(|c| c.borrow_mut().clear());
    STAGED_DEFAULT_CACHE.with(|c| c.borrow_mut().clear());
    CURRENT_STAGED_DEFAULT.with(|c| *c.borrow_mut() = None);
}

fn is_verified_staged_boot_pin(id: &str) -> bool {
    let active_pin = TRUST.with(|t| t.borrow().pin.clone());
    let Some(pin) = active_pin else {
        return false;
    };
    CURRENT_STAGED_DEFAULT.with(|c| {
        c.borrow()
            .as_ref()
            .is_some_and(|(cached_pin, cached_id)| cached_pin == &pin && cached_id == id)
    })
}

/// Refresh the isolate's currently verified staged-`ASSETS` boot release pointer for `X-OS-Release`
/// requests on fresh deployments before any authority release has been activated.
pub async fn refresh_staged_default(env: &Env) {
    if resolve_staged_default(env).await.is_err() {
        CURRENT_STAGED_DEFAULT.with(|c| *c.borrow_mut() = None);
    }
}

/// Append `chunk` into `out`, failing closed with `Errno::E2BIG` BEFORE allocating past `max_bytes`.
fn append_bounded_chunk(out: &mut Vec<u8>, chunk: &[u8], max_bytes: usize) -> Result<()> {
    if chunk.len() > max_bytes.saturating_sub(out.len()) {
        return Err(Errno::E2BIG.into());
    }
    out.extend_from_slice(chunk);
    Ok(())
}

async fn read_response_bounded(response: &mut Response, max_bytes: usize) -> Result<Vec<u8>> {
    if response
        .headers()
        .get("Content-Length")
        .ok()
        .flatten()
        .and_then(|v| v.parse::<u64>().ok())
        .is_some_and(|len| len > max_bytes as u64)
    {
        return Err(Errno::E2BIG.into());
    }
    use futures_util::StreamExt;
    let mut out = Vec::new();
    let mut stream = response.stream().map_err(io)?;
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(io)?;
        append_bounded_chunk(&mut out, &chunk, max_bytes)?;
    }
    Ok(out)
}

async fn read_r2_object_bounded(
    obj: worker::Object,
    max_bytes: usize,
) -> worker::Result<Vec<u8>> {
    if obj.size() > max_bytes as u64 {
        return Err(worker::Error::RustError(
            "metadata object exceeds MANIFEST_MAX".into(),
        ));
    }
    let Some(body) = obj.body() else {
        return Err(worker::Error::RustError("missing R2 object body".into()));
    };
    use futures_util::StreamExt;
    let mut out = Vec::new();
    let mut stream = body.stream()?;
    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        append_bounded_chunk(&mut out, &chunk, max_bytes)
            .map_err(|_| worker::Error::RustError("metadata object exceeds MANIFEST_MAX".into()))?;
    }
    Ok(out)
}

/// Verify raw `os.trust` v3 bytes against a pinned 96-hex SHA-384 digest BEFORE parsing JSON.
pub(crate) fn verify_trust_bytes_against_pin(
    raw_bytes: &[u8],
    expected_sha384: &str,
) -> std::result::Result<Trust, os_image::Error> {
    os_image::unhex::<48>(expected_sha384)?;
    if raw_bytes.len() > os_image::MANIFEST_MAX {
        return Err(os_image::Error("trust bundle too large".into()));
    }
    if os_image::sha384_hex(raw_bytes) != expected_sha384 {
        return Err(os_image::Error(
            "pinned OS_IMAGE_TRUST_SHA384 digest mismatch".into(),
        ));
    }
    Trust::parse(raw_bytes)
}

async fn fetch_trust_bytes(env: &Env) -> worker::Result<Vec<u8>> {
    if let Ok(assets) = env.assets("ASSETS")
        && let Ok(req) = Request::new("https://assets/boot/trust.json", Method::Get)
        && let Ok(mut resp) = assets.fetch_request(req).await
        && resp.status_code() == 200
    {
        return read_response_bounded(&mut resp, os_image::MANIFEST_MAX)
            .await
            .map_err(|e| worker::Error::RustError(e.to_string()));
    }
    if let Ok(bucket) = env.bucket("FILES")
        && let Ok(Some(obj)) = bucket.get("boot/trust.json").execute().await
    {
        return read_r2_object_bounded(obj, os_image::MANIFEST_MAX).await;
    }
    Err(worker::Error::RustError(
        "pinned /boot/trust.json unavailable in ASSETS or FILES bucket".into(),
    ))
}

async fn fetch_trust_rotations(env: &Env) -> worker::Result<Option<Vec<TrustRotationRecord>>> {
    let raw = if let Ok(assets) = env.assets("ASSETS")
        && let Ok(req) = Request::new("https://assets/boot/trust-rotations.json", Method::Get)
        && let Ok(mut resp) = assets.fetch_request(req).await
        && resp.status_code() == 200
    {
        Some(
            read_response_bounded(&mut resp, os_image::MANIFEST_MAX)
                .await
                .map_err(|e| worker::Error::RustError(e.to_string()))?,
        )
    } else if let Ok(bucket) = env.bucket("FILES")
        && let Ok(Some(obj)) = bucket.get("boot/trust-rotations.json").execute().await
    {
        Some(read_r2_object_bounded(obj, os_image::MANIFEST_MAX).await?)
    } else {
        None
    };
    let Some(bytes) = raw else {
        return Ok(None);
    };
    let records = os_image::parse_trust_rotations(&bytes)
        .map_err(|e| worker::Error::RustError(format!("invalid /boot/trust-rotations.json: {e}")))?;
    if records.is_empty() {
        Ok(None)
    } else {
        Ok(Some(records))
    }
}

/// Configure the pure-PQC `os.trust` v3 anchor from compact 96-hex `OS_IMAGE_TRUST_SHA384` env var
/// (avoiding Cloudflare's 5 KB env var cap by fetching `/boot/trust.json` from `ASSETS` or R2
/// `FILES` and verifying its exact SHA-384 digest BEFORE parsing).
pub async fn configure(env: &Env) -> worker::Result<()> {
    let expected = match env.var("OS_IMAGE_TRUST_SHA384") {
        Ok(value) => {
            let trimmed = value.to_string().trim().to_string();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed)
            }
        }
        Err(_) => None,
    };
    let Some(expected_sha384) = expected else {
        TRUST.with(|v| *v.borrow_mut() = LoadedTrust::default());
        clear_verified_meta_caches();
        return Ok(());
    };
    os_image::unhex::<48>(&expected_sha384)
        .map_err(|e| worker::Error::RustError(format!("invalid OS_IMAGE_TRUST_SHA384: {e}")))?;
    let cached = TRUST.with(|v| v.borrow().pin.as_deref() == Some(expected_sha384.as_str()));
    if cached {
        return Ok(());
    }
    let raw_bytes = fetch_trust_bytes(env).await?;
    let trust = verify_trust_bytes_against_pin(&raw_bytes, &expected_sha384)
        .map_err(|e| worker::Error::RustError(e.to_string()))?;
    TRUST.with(|v| {
        *v.borrow_mut() = LoadedTrust {
            pin: Some(expected_sha384),
            raw_bytes,
            trust,
        };
    });
    clear_verified_meta_caches();
    Ok(())
}
pub fn schema(sql: &worker::SqlStorage) -> worker::Result<()> {
    sql.exec("CREATE TABLE IF NOT EXISTS system_releases(id TEXT PRIMARY KEY, ordinal INTEGER UNIQUE NOT NULL, package TEXT NOT NULL, state TEXT NOT NULL, ticket TEXT, expires INTEGER NOT NULL, approved INTEGER NOT NULL DEFAULT 0, pending TEXT)", None)?;
    Ok(())
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Signed {
    bytes: String,
    signature: String,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Package {
    release: Signed,
    kernel: Signed,
    initramfs: Signed,
    images: Vec<Signed>,
}
struct Verified {
    images: Vec<Image>,
    composition: Composition,
}
impl Package {
    fn verify(&self, id: &str) -> Result<Verified> {
        TRUST.with(|t| self.verify_with_trust(id, &t.borrow().trust))
    }

    fn verify_with_trust(&self, id: &str, trust: &Trust) -> Result<Verified> {
        if os_image::digest(self.release.bytes.as_bytes()) != id {
            return Err(invalid("release digest mismatch"));
        }
        let release = Release::parse(self.release.bytes.as_bytes()).map_err(invalid)?;
        let now = current_unix_secs();
        trust
            .verify_dual_at(
                os_image::SIGNING_DOMAIN_RELEASE_V4,
                self.release.bytes.as_bytes(),
                self.release.signature.as_bytes(),
                now,
            )
            .map_err(invalid)?;
        trust.check_release_seq(&release).map_err(invalid)?;
        trust
            .verify_dual_at(
                os_image::SIGNING_DOMAIN_KERNEL_V4,
                self.kernel.bytes.as_bytes(),
                self.kernel.signature.as_bytes(),
                now,
            )
            .map_err(invalid)?;
        let kernel_desc =
            abi::boot::parse_kernel_descriptor(self.kernel.bytes.as_bytes()).map_err(invalid)?;
        if !kernel_desc.is_bootable_kernel() || kernel_desc.architecture != "wasm32" {
            return Err(invalid("kernel descriptor kind/architecture mismatch"));
        }
        release
            .verify_kernel_descriptor_binding(
                self.kernel.bytes.as_bytes(),
                &kernel_desc.sha384,
                kernel_desc.initramfs_sha384.as_deref(),
            )
            .map_err(invalid)?;
        trust
            .verify_dual_at(
                os_image::SIGNING_DOMAIN_KERNEL_V4,
                self.initramfs.bytes.as_bytes(),
                self.initramfs.signature.as_bytes(),
                now,
            )
            .map_err(invalid)?;
        let initramfs_desc =
            abi::boot::parse_kernel_descriptor(self.initramfs.bytes.as_bytes()).map_err(invalid)?;
        release
            .verify_initramfs_descriptor_binding(
                self.initramfs.bytes.as_bytes(),
                &initramfs_desc.kind,
                &initramfs_desc.architecture,
                &initramfs_desc.sha384,
            )
            .map_err(invalid)?;
        if self.images.len() != release.images().count() {
            return Err(invalid("release image count mismatch"));
        }
        let mut images = Vec::new();
        for (id, signed) in release.images().zip(&self.images) {
            if os_image::digest(signed.bytes.as_bytes()) != id {
                return Err(invalid("image digest mismatch"));
            }
            trust
                .verify_dual_at(
                    os_image::SIGNING_DOMAIN_IMAGE_V4,
                    signed.bytes.as_bytes(),
                    signed.signature.as_bytes(),
                    now,
                )
                .map_err(invalid)?;
            images.push(Image::parse(signed.bytes.as_bytes()).map_err(invalid)?);
        }
        for (i, image) in images.iter().enumerate() {
            let kind = match i {
                0 => Kind::Boot,
                1 => Kind::Initramfs,
                2 => Kind::RootTemplate,
                3 => Kind::Base,
                n if n < 4 + release.sysext.len() => Kind::Sysext,
                _ => Kind::Confext,
            };
            if image.kind != kind {
                return Err(invalid("release image kind mismatch"));
            }
        }
        release.verify_boot_loader(&images[0]).map_err(invalid)?;
        Composition::standalone(&images[1]).map_err(invalid)?;
        Composition::standalone(&images[2]).map_err(invalid)?;
        let composition = Composition::new(&images[3], &images[4..]).map_err(invalid)?;
        // Early boot has a fixed protocol entry point. An incomplete generation cannot
        // become the default just because a publisher signed its manifest.
        for &required in REQUIRED_BOOT_RESOURCES {
            if !images[0]
                .entries
                .iter()
                .any(|e| e.path == required && matches!(e.node, os_image::Node::File { .. }))
            {
                return Err(invalid(format!("boot resource missing: {required}")));
            }
        }
        for path in ["/usr/bin/init", "/usr/bin/supervise", "/usr/bin/sh"] {
            let resolved = composition.resolve(path).map_err(invalid)?;
            if !composition.entries.get(&resolved).is_some_and(|e| {
                e.mode & 0o111 != 0 && matches!(e.node, os_image::Node::File { .. })
            }) {
                return Err(invalid("required boot executable is missing"));
            }
        }
        Ok(Verified {
            images,
            composition,
        })
    }
}
#[derive(Deserialize)]
struct Stored {
    id: String,
    ordinal: u64,
    package: String,
    state: String,
    ticket: Option<String>,
    expires: u64,
    approved: u32,
    pending: Option<String>,
}
fn stored(db: &Db, id: &str) -> Option<Stored> {
    db.rows("SELECT id, ordinal, package, state, ticket, expires, approved, pending FROM system_releases WHERE id = ?", vec![text(id)]).pop()
}
fn verified(row: &Stored) -> Result<Verified> {
    let package: Package = os_image::parse(row.package.as_bytes()).map_err(invalid)?;
    package.verify(&row.id)
}

pub struct Mounted {
    pub id: String,
    entries: BTreeMap<String, Node>,
}
pub fn select(db: &mut Db, id: Option<&str>) -> Result<()> {
    let Some(id) = id else {
        db.image = None;
        return Ok(());
    };
    if db.image.as_ref().is_some_and(|v| v.id == id) {
        return Ok(());
    }
    os_image::unhex::<48>(id).map_err(invalid)?;
    let existing = stored(db, id);
    let Some(row) = existing else {
        // On a fresh deployment with no authority-activated release (`system.active` absent and no
        // staged/unapproved `system_releases` row for `id`), allow the verified staged `ASSETS`
        // boot release ID carried in `X-OS-Release` without mounting an unapproved image onto the
        // authority filesystem. Any unknown, unverified, or authority-managed release still fails
        // closed with `ESTALE`.
        if db.meta("system.active").is_none() && is_verified_staged_boot_pin(id) {
            db.image = None;
            return Ok(());
        }
        return Err(Errno::ESTALE.into());
    };
    if row.state != "verified" || row.approved == 0 {
        return Err(Errno::ESTALE.into());
    }
    let view = verified(&row)?;
    let mut entries = BTreeMap::new();
    for (index, entry) in view.composition.entries.values().enumerate() {
        let node = match &entry.node {
            os_image::Node::Directory => Node::directory(entry.uid, entry.gid, entry.mode),
            os_image::Node::Symlink { target } => Node::symlink(entry.uid, entry.gid, target),
            os_image::Node::File { sha384, size, .. } => Node::file(
                entry.uid,
                entry.gid,
                entry.mode,
                format!("image:{sha384}:{size}"),
                *size,
            ),
        };
        let mut node = Node {
            ino: INO + row.ordinal * STRIDE + index as u64,
            mode: entry.mode,
            links: 1,
            ..node
        };
        if node.directory {
            node.links = 2 + view
                .composition
                .entries
                .values()
                .filter(|e| {
                    os_image::parent(&e.path) == entry.path
                        && e.path != entry.path
                        && matches!(e.node, os_image::Node::Directory)
                })
                .count() as u32;
        }
        entries.insert(entry.path.clone(), node);
    }
    db.image = Some(Rc::new(Mounted {
        id: id.into(),
        entries,
    }));
    Ok(())
}
impl Mounted {
    pub fn node(&self, path: &str) -> Option<Node> {
        self.entries.get(path).cloned()
    }
    pub fn by_ino(&self, ino: u64) -> Option<Node> {
        self.entries.values().find(|n| n.ino == ino).cloned()
    }
    pub fn path_of(&self, ino: u64) -> Option<String> {
        self.entries
            .iter()
            .find(|(_, n)| n.ino == ino)
            .map(|(p, _)| p.clone())
    }
    pub fn owns(&self, path: &str) -> bool {
        // Merge-point metadata is immutable; unclaimed children remain mutable.
        if matches!(path, "/" | "/etc" | "/opt") {
            return self.entries.contains_key(path);
        }
        self.entries.contains_key(path)
            || os_image::below(path, "/usr")
            || os_image::below(path, "/sys")
            || self.entries.iter().any(|(p, n)| {
                n.directory && p != "/" && p != "/etc" && p != "/opt" && os_image::below(path, p)
            })
    }
    pub fn children(&self, path: &str) -> Vec<(String, Node)> {
        self.entries
            .iter()
            .filter(|(p, _)| *p != path && os_image::parent(p) == path)
            .map(|(p, n)| (p.clone(), n.clone()))
            .collect()
    }
}
pub fn immutable_inode(ino: u64) -> bool {
    (INO..INO + (GENERATIONS_MAX as u64 + 1) * STRIDE).contains(&ino)
}
pub fn owns(db: &Db, path: &str) -> bool {
    db.image.as_ref().is_some_and(|v| v.owns(path))
}
pub fn owns_descendant(db: &Db, path: &str) -> bool {
    let prefix = format!("{}/", path.trim_end_matches('/'));
    db.image.as_ref().is_some_and(|v| {
        "/usr".starts_with(&prefix)
            || "/sys".starts_with(&prefix)
            || v.entries.keys().any(|p| p.starts_with(&prefix))
    })
}
pub fn asset(content: &str) -> Option<String> {
    if let Some((hash, _)) = content
        .strip_prefix("image:")
        .and_then(|s| s.split_once(':'))
    {
        os_image::unhex::<48>(hash).ok()?;
        return Some(format!("/boot/blobs/{hash}"));
    }
    crate::usr::asset(content).map(str::to_string)
}
pub fn size(content: &str) -> u64 {
    content
        .strip_prefix("image:")
        .and_then(|s| s.split_once(':'))
        .and_then(|(_, s)| s.parse().ok())
        .unwrap_or_else(|| crate::usr::size(content))
}
pub fn authorize(db: &mut Db, session: &crate::sys::Session, fd: u32) -> Result<()> {
    let acting = session.of(db)?;
    let sid = acting.sid.ok_or(Errno::EBADF)?;
    crate::fds::yours(
        db,
        &sid,
        fd,
        acting.credential.as_ref().map(|c| c.owner()).as_deref(),
    )?;
    let device = crate::dev::request(db, &sid, fd)?.ok_or(Errno::ENOTTY)?;
    if device.node.rdev.as_deref() != Some("system") || device.flags & abi::O_PATH != 0 {
        return Err(Errno::ENOTTY.into());
    }
    if acting.process.cred.id != 0 || !device.writes() {
        return Err(Errno::EPERM.into());
    }
    Ok(())
}
async fn metadata(env: &Env, path: &str) -> Result<String> {
    let mut response = env
        .assets("ASSETS")
        .map_err(io)?
        .fetch_request(Request::new(&format!("https://assets{path}"), Method::Get).map_err(io)?)
        .await
        .map_err(io)?;
    if response.status_code() == 404 {
        return Err(Errno::ENOENT.into());
    }
    if response.status_code() != 200 {
        return Err(Error::because(
            Errno::EIO,
            format!("asset {path} returned HTTP {}", response.status_code()),
        ));
    }
    let bytes = read_response_bounded(&mut response, os_image::MANIFEST_MAX).await?;
    String::from_utf8(bytes).map_err(invalid)
}
// Manifests contain filesystem names, not URL syntax. Encode each component once,
// including literal percent signs, fragments and query delimiters.
fn asset_url(path: &str) -> String {
    format!(
        "https://assets{}",
        path.split('/')
            .map(|part| {
                js_sys::encode_uri_component(part)
                    .as_string()
                    .unwrap_or_default()
            })
            .collect::<Vec<_>>()
            .join("/")
    )
}

fn asset_path(encoded: &str) -> Result<String> {
    let mut parts = Vec::new();
    for part in encoded.split('/') {
        let decoded = js_sys::decode_uri_component(part)
            .map_err(|_| invalid("invalid asset path encoding"))?
            .as_string()
            .ok_or_else(|| invalid("invalid asset path"))?;
        if decoded.contains('/') || decoded.contains('\\') {
            return Err(invalid("encoded asset path separator"));
        }
        parts.push(decoded);
    }
    let path = parts.join("/");
    if !os_image::valid_path(&path) {
        return Err(invalid("invalid asset path"));
    }
    Ok(path)
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Content {
    path: String,
    sha384: String,
    size: u64,
    chunk_size: u32,
    chunks: Vec<String>,
    wasm: bool,
}

/// Build the outer-Worker content verification plan across every image in a release.
///
/// Validates EVERY distinct `(path, size, chunk_size, chunks)` layout for shared blobs (never
/// dropping a later declaration's chunk layout), fails closed on conflicting sizes for the same
/// SHA-384 blob, and merges executable (`wasm`) requirements across all references to a blob.
fn build_content_plan(id: &str, images: &[Image]) -> Result<Vec<Content>> {
    let mut size_by_sha384: BTreeMap<String, u64> = BTreeMap::new();
    let mut wasm_required_by_path: BTreeSet<String> = BTreeSet::new();
    let mut plan: BTreeMap<(String, u64, u32, Vec<String>), Content> = BTreeMap::new();

    for image in images {
        for entry in &image.entries {
            if let os_image::Node::File {
                sha384,
                size,
                chunk_size,
                chunks,
            } = &entry.node
            {
                if let Some(&prev_size) = size_by_sha384.get(sha384) {
                    if prev_size != *size {
                        return Err(invalid("conflicting blob size across release images"));
                    }
                } else {
                    size_by_sha384.insert(sha384.clone(), *size);
                }

                let wasm = entry.path.ends_with(".wasm")
                    || (matches!(image.kind, Kind::Base | Kind::Initramfs)
                        && entry.mode & 0o111 != 0);

                let blob_path = format!("/boot/blobs/{sha384}");
                if wasm {
                    wasm_required_by_path.insert(blob_path.clone());
                }
                let blob_key = (blob_path.clone(), *size, *chunk_size, chunks.clone());
                plan.entry(blob_key)
                    .and_modify(|existing| existing.wasm |= wasm)
                    .or_insert(Content {
                        path: blob_path,
                        sha384: sha384.clone(),
                        size: *size,
                        chunk_size: *chunk_size,
                        chunks: chunks.clone(),
                        wasm,
                    });

                if image.kind == Kind::Boot {
                    let asset_path = format!("/boot/releases/{id}/assets{}", entry.path);
                    if wasm {
                        wasm_required_by_path.insert(asset_path.clone());
                    }
                    let asset_key = (asset_path.clone(), *size, *chunk_size, chunks.clone());
                    plan.entry(asset_key)
                        .and_modify(|existing| existing.wasm |= wasm)
                        .or_insert(Content {
                            path: asset_path,
                            sha384: sha384.clone(),
                            size: *size,
                            chunk_size: *chunk_size,
                            chunks: chunks.clone(),
                            wasm,
                        });
                }
            } else if image.kind == Kind::Boot
                && matches!(entry.node, os_image::Node::Symlink { .. })
            {
                return Err(invalid("boot assets cannot contain symlinks"));
            }
        }
    }

    let mut out: Vec<Content> = plan.into_values().collect();
    for item in &mut out {
        if wasm_required_by_path.contains(&item.path) {
            item.wasm = true;
        }
    }
    Ok(out)
}

pub async fn stage(
    env: &Env,
    state: &State,
    session: Rc<crate::sys::Session>,
    fd: u32,
    arg: Value,
) -> Result<Value> {
    let id = arg["id"].as_str().ok_or(Errno::EINVAL)?.to_string();
    os_image::unhex::<48>(&id).map_err(invalid)?;
    let checking = session.clone();
    transact(state, move |db| (authorize(db, &checking, fd), false)).map_err(io)??;
    let release = Signed {
        bytes: metadata(env, &format!("/boot/releases/{id}/manifest.json")).await?,
        signature: metadata(env, &format!("/boot/releases/{id}/signature.json")).await?,
    };
    let kernel = Signed {
        bytes: metadata(env, &format!("/boot/releases/{id}/kernel.json")).await?,
        signature: metadata(env, &format!("/boot/releases/{id}/kernel.sig")).await?,
    };
    let initramfs = Signed {
        bytes: metadata(env, &format!("/boot/releases/{id}/initramfs.json")).await?,
        signature: metadata(env, &format!("/boot/releases/{id}/initramfs.sig")).await?,
    };
    let parsed = Release::parse(release.bytes.as_bytes()).map_err(invalid)?;
    let mut package = Package {
        release,
        kernel,
        initramfs,
        images: Vec::new(),
    };
    for hash in parsed.images() {
        package.images.push(Signed {
            bytes: metadata(env, &format!("/boot/images/{hash}.json")).await?,
            signature: metadata(env, &format!("/boot/images/{hash}.sig")).await?,
        });
    }
    let verified_package = package.verify(&id)?;
    let package = serde_json::to_string(&package).map_err(invalid)?;
    // SQLite rows and pending verification plans have a bounded deployment footprint.
    if package.len() > os_image::MANIFEST_MAX {
        return Err(Errno::E2BIG.into());
    }
    let content = build_content_plan(&id, &verified_package.images)?;
    let ticket = auth::random_token();
    transact(state, move |db| {
        let result = (|| {
            authorize(db, &session, fd)?;
            let existing = stored(db, &id);
            if let Some(row) = &existing && row.approved != 0 {
                if row.package == package && verified(row).is_ok() { return Ok(json!({"id":id,"state":row.state,"approved":true})); }
                // Key rotation re-signs the same immutable bytes. Keep the approved
                // generation readable until this replacement proof is fully checked.
                db.run("UPDATE system_releases SET pending=?,ticket=?,expires=? WHERE id=?", vec![text(&package),text(&auth::token_hash(&ticket)),int(auth::now()+600),text(&id)]);
                return Ok(json!({"_os_prepare":{"id":id,"ticket":ticket,"content":content}}));
            }
            #[derive(Deserialize)] struct Count { n: u64 }
            let count = db.rows::<Count>("SELECT COUNT(*) AS n FROM system_releases", vec![]).pop().map_or(0, |r| r.n);
            if existing.is_none() && count >= GENERATIONS_MAX as u64 { return Err(Errno::ENOSPC.into()); }
            let ordinal = existing.map_or(count + 1, |r| r.ordinal);
            db.run("INSERT OR REPLACE INTO system_releases(id,ordinal,package,state,ticket,expires,approved) VALUES(?,?,?,'staging',?,?,0)", vec![text(&id), int(ordinal), text(&package), text(&auth::token_hash(&ticket)), int(auth::now() + 600)]);
            Ok(json!({"_os_prepare":{"id":id,"ticket":ticket,"content":content}}))
        })();
        let commit = result.is_ok(); (result, commit)
    }).map_err(io)?
}
pub fn control(
    db: &mut Db,
    process: &kernel::Process,
    device: crate::dev::Request,
    op: u32,
    arg: Value,
) -> Result<Value> {
    if op != CONTROL {
        return Err(Errno::ENOTTY.into());
    }
    if arg["op"] == "status" {
        return status(db);
    }
    if process.cred.id != 0 || !device.writes() {
        return Err(Errno::EPERM.into());
    }
    let operation = arg["op"].as_str().unwrap_or_default();
    if !matches!(operation, "activate" | "rollback") {
        return Err(Errno::EINVAL.into());
    }
    let id = arg["id"].as_str().ok_or(Errno::EINVAL)?;
    let active = db.meta("system.active");
    if arg.get("expected").is_none() || arg["expected"].as_str() != active.as_deref() {
        return Err(Errno::ESTALE.into());
    }
    let row = stored(db, id)
        .filter(|r| r.state == "verified")
        .ok_or(Errno::EBUSY)?;
    if operation == "rollback" && row.approved == 0 {
        return Err(Errno::EPERM.into());
    }
    let view = verified(&row)?;
    validate_mount(db, &view.composition)?;
    db.run(
        "UPDATE system_releases SET approved = 1 WHERE id = ?",
        vec![text(id)],
    );
    if let Some(active) = active {
        db.set_meta("system.previous", &active);
    }
    db.set_meta("system.active", id);
    status(db)
}
fn validate_mount(db: &Db, composition: &Composition) -> Result<()> {
    for entry in composition.entries.values() {
        let Some(existing) = db.persisted_node(&entry.path) else {
            continue;
        };
        if let os_image::Node::Symlink { target } = &entry.node
            && matches!(entry.path.as_str(), "/bin" | "/sbin" | "/lib" | "/lib64")
            && existing.link.as_deref() == Some(target.as_str())
            && existing.owner == entry.uid
            && existing.group == entry.gid
            && existing.acl.is_none()
            && existing.default_acl.is_none()
        {
            continue;
        }
        let mode_matches = existing.mode == entry.mode
            || (entry.path == "/sys"
                && matches!(existing.mode, 0o555 | 0o755)
                && matches!(entry.mode, 0o555 | 0o755));
        if !matches!(entry.node, os_image::Node::Directory)
            || !existing.directory
            || existing.owner != entry.uid
            || existing.group != entry.gid
            || !mode_matches
            || existing.acl.is_some()
            || existing.default_acl.is_some()
        {
            return Err(Error::because(
                Errno::EEXIST,
                format!("image conflicts with mutable state: {}", entry.path),
            ));
        }
        if !matches!(entry.path.as_str(), "/" | "/etc" | "/opt")
            && db.persisted_descendant(&entry.path)
        {
            return Err(Error::because(
                Errno::EEXIST,
                "image would hide mutable directory contents",
            ));
        }
    }
    Ok(())
}
pub fn status(db: &Db) -> Result<Value> {
    let releases: Vec<Stored> = db.rows("SELECT id,ordinal,package,state,ticket,expires,approved,pending FROM system_releases ORDER BY ordinal", vec![]);
    Ok(
        json!({"active":db.meta("system.active"),"previous":db.meta("system.previous"),"protocol":os_image::PROTOCOL,"schema":os_image::SCHEMA,"releases":releases.iter().map(|r| json!({"id":r.id,"state":r.state,"approved":r.approved != 0,"trusted":verified(r).is_ok()})).collect::<Vec<_>>()}),
    )
}
fn build_boot_entries_payload(
    default_id: Option<String>,
    trust: &Trust,
    raw_trust_bytes: &[u8],
    trust_rotations: Option<&[TrustRotationRecord]>,
) -> Value {
    let raw = if raw_trust_bytes.is_empty() {
        serde_json::to_vec(trust).unwrap_or_default()
    } else {
        raw_trust_bytes.to_vec()
    };
    let mut payload = json!({
        "format": "os.boot",
        "version": os_image::RELEASE_VERSION,
        "default": default_id,
        "protocol": os_image::PROTOCOL,
        "schema": os_image::SCHEMA,
        "trust": trust,
        "trust_b64": os_image::b64url_encode(&raw),
    });
    if let Some(rotations) = trust_rotations
        && !rotations.is_empty()
        && let Ok(val) = serde_json::to_value(rotations)
    {
        payload["trust_rotations"] = val;
    }
    payload
}

pub async fn internal(req: &mut Request, env: &Env, state: &State) -> worker::Result<Reply> {
    if req.path() == "/internal/boot" {
        configure(env).await?;
        return transact(state, |db| {
            // H4/C4: Always publish current trust head even when the previously active release
            // no longer verifies (revoked publisher key or raised min_release_seq), setting
            // `default: null` instead of failing `/boot/entries` with 503.
            let (default_id, active_unhealthy) = match db.meta("system.active") {
                Some(id) => match stored(db, &id).and_then(|row| verified(&row).ok()) {
                    Some(_) => (Some(id), false),
                    None => (None, true),
                },
                None => (None, false),
            };
            let mut payload = TRUST.with(|t| {
                let guard = t.borrow();
                build_boot_entries_payload(default_id, &guard.trust, &guard.raw_bytes, None)
            });
            if active_unhealthy {
                payload["_active_unhealthy"] = Value::Bool(true);
            }
            (Reply::ok(payload), false)
        });
    }
    let body: Value = req.json().await?;
    transact(state, move |db| {
        let result = (|| {
            let id = body["id"].as_str().ok_or(Errno::EINVAL)?;
            let ticket = body["ticket"].as_str().ok_or(Errno::EPERM)?;
            let row = stored(db, id).ok_or(Errno::ENOENT)?;
            if (row.state != "staging" && row.pending.is_none())
                || row.expires < auth::now()
                || row.ticket.as_deref() != Some(&auth::token_hash(ticket))
            {
                return Err(Errno::ESTALE.into());
            }
            let candidate = row.pending.as_deref().unwrap_or(&row.package);
            let package: Package = os_image::parse(candidate.as_bytes()).map_err(invalid)?;
            package.verify(id)?;
            if body["inspect"] == true {
                return Ok(json!({"pending":true}));
            }
            let state = if body["ok"] == true || row.approved != 0 {
                "verified"
            } else {
                "failed"
            };
            let package = if body["ok"] == true {
                candidate
            } else {
                &row.package
            };
            db.run(
                "UPDATE system_releases SET state=?,package=?,ticket=NULL,pending=NULL WHERE id=?",
                vec![text(state), text(package), text(id)],
            );
            Ok(json!({"id":id,"state":state}))
        })();
        let commit = result.is_ok();
        (
            match result {
                Ok(v) => Reply::ok(v),
                Err(e) => crate::api::errno_reply(&e),
            },
            commit,
        )
    })
}

// Outer Worker only: hash streams with bounded buffering. The authority never receives
// file bytes. A private, short-lived ticket can finish only its pending preparation.
pub async fn finish_preparation(env: &Env, mut response: Response) -> worker::Result<Response> {
    if response.status_code() != 200 {
        return Ok(response);
    }
    let mut body: Value = response.json().await?;
    let Some(results) = body["results"].as_array_mut() else {
        return Response::from_json(&body);
    };
    for result in results {
        let Some(plan) = result["ok"].get("_os_prepare").cloned() else {
            continue;
        };
        let probe = json!({"id":plan["id"],"ticket":plan["ticket"],"inspect":true});
        let mut init = worker::RequestInit::new();
        init.with_method(Method::Post)
            .with_body(Some(probe.to_string().into()));
        let checked = env
            .durable_object("AUTHORITY")?
            .id_from_name("filesystem")?
            .get_stub()?
            .fetch_with_request(Request::new_with_init(
                "https://authority/internal/system-prepared",
                &init,
            )?)
            .await?;
        if checked.status_code() != 200 {
            *result = json!({"err":{"errno":"ESTALE","detail":"release preparation expired or was revoked"}});
            continue;
        }
        let checked = check_content(env, &plan).await;
        let request = json!({"id":plan["id"],"ticket":plan["ticket"],"ok":checked.is_ok()});
        let mut init = worker::RequestInit::new();
        init.with_method(Method::Post)
            .with_body(Some(request.to_string().into()));
        let mut finished = env
            .durable_object("AUTHORITY")?
            .id_from_name("filesystem")?
            .get_stub()?
            .fetch_with_request(Request::new_with_init(
                "https://authority/internal/system-prepared",
                &init,
            )?)
            .await?;
        *result = match checked {
            Ok(()) if finished.status_code() == 200 => {
                json!({"ok":finished.json::<Value>().await?})
            }
            Ok(()) => {
                json!({"err":{"errno":"EIO","detail":"release preparation expired or was revoked"}})
            }
            Err(error) => json!({"err":{"errno":"EIO","detail":error.to_string()}}),
        };
    }
    let headers = response.headers().clone();
    Ok(Response::from_json(&body)?.with_headers(headers))
}
async fn check_content(env: &Env, plan: &Value) -> worker::Result<()> {
    use futures_util::StreamExt;
    use sha2::{Digest, Sha384};
    let entries: Vec<Content> = serde_json::from_value(plan["content"].clone())?;
    for entry in entries {
        if !os_image::valid_chunk_size(entry.chunk_size) {
            return Err(worker::Error::RustError("invalid chunk size".into()));
        }
        let mut response = env
            .assets("ASSETS")?
            .fetch_request(Request::new(&asset_url(&entry.path), Method::Get)?)
            .await?;
        if response.status_code() != 200 {
            return Err(worker::Error::RustError(
                "release content unavailable".into(),
            ));
        }
        let mut stream = response.stream()?;
        let mut hash = Sha384::new();
        let mut chunk_hash = Sha384::new();
        let mut chunk_filled = 0usize;
        let mut chunk_index = 0usize;
        let chunk_size = entry.chunk_size as usize;
        let mut size = 0u64;
        let mut prefix = Vec::new();
        while let Some(chunk) = stream.next().await {
            let bytes = chunk?;
            size = size
                .checked_add(bytes.len() as u64)
                .ok_or_else(|| worker::Error::RustError("release content overflow".into()))?;
            if size > entry.size {
                return Err(worker::Error::RustError(
                    "release content length mismatch".into(),
                ));
            }
            if prefix.len() < 8 {
                prefix.extend_from_slice(&bytes[..bytes.len().min(8 - prefix.len())]);
            }
            hash.update(&bytes);
            let mut slice = bytes.as_slice();
            while !slice.is_empty() {
                let take = slice.len().min(chunk_size - chunk_filled);
                chunk_hash.update(&slice[..take]);
                chunk_filled += take;
                slice = &slice[take..];
                if chunk_filled == chunk_size {
                    let expected = entry.chunks.get(chunk_index).ok_or_else(|| {
                        worker::Error::RustError("chunk index out of range".into())
                    })?;
                    if os_image::hex(&chunk_hash.finalize_reset()) != *expected {
                        return Err(worker::Error::RustError(
                            "release chunk digest mismatch".into(),
                        ));
                    }
                    chunk_filled = 0;
                    chunk_index += 1;
                }
            }
        }
        if chunk_filled > 0 {
            let expected = entry
                .chunks
                .get(chunk_index)
                .ok_or_else(|| worker::Error::RustError("chunk index out of range".into()))?;
            if os_image::hex(&chunk_hash.finalize()) != *expected {
                return Err(worker::Error::RustError(
                    "release chunk digest mismatch".into(),
                ));
            }
            chunk_index += 1;
        }
        if size != entry.size
            || chunk_index != entry.chunks.len()
            || os_image::hex(&hash.finalize()) != entry.sha384
            || (entry.wasm && prefix != b"\0asm\x01\0\0\0")
        {
            return Err(worker::Error::RustError(
                "release content integrity/boot format check failed".into(),
            ));
        }
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum KernelSidecarKind {
    KernelDescriptor,
    KernelSignature,
    InitramfsDescriptor,
    InitramfsSignature,
}

fn parse_kernel_sidecar_route(path: &str) -> Option<(&str, KernelSidecarKind)> {
    let rest = path.strip_prefix("/boot/releases/")?;
    let (id, file) = rest.split_once('/')?;
    os_image::unhex::<48>(id).ok()?;
    match file {
        "kernel.json" => Some((id, KernelSidecarKind::KernelDescriptor)),
        "kernel.sig" => Some((id, KernelSidecarKind::KernelSignature)),
        "initramfs.json" => Some((id, KernelSidecarKind::InitramfsDescriptor)),
        "initramfs.sig" => Some((id, KernelSidecarKind::InitramfsSignature)),
        _ => None,
    }
}

#[derive(Clone)]
struct StagedDefaultBundle {
    release_bytes: Vec<u8>,
    manifest_bytes: Vec<u8>,
    release_sig: Vec<u8>,
    kernel_bytes: Vec<u8>,
    kernel_sig: Vec<u8>,
    initramfs_bytes: Vec<u8>,
    initramfs_sig: Vec<u8>,
    boot_image_bytes: Vec<u8>,
    boot_image_sig: Vec<u8>,
}

enum StagedDefaultResolution {
    Absent,
    Verified(String),
    Invalid,
}

fn verify_staged_default_bundle(
    bundle: &StagedDefaultBundle,
    trust: &Trust,
    now: u64,
) -> Result<(String, CachedBootFiles, CachedKernelSidecar)> {
    let id = os_image::digest(&bundle.release_bytes);
    if bundle.manifest_bytes != bundle.release_bytes
        || os_image::digest(&bundle.manifest_bytes) != id
    {
        return Err(invalid("staged release manifest mismatch"));
    }
    let release = Release::parse(&bundle.release_bytes).map_err(invalid)?;
    trust
        .verify_dual_at(
            os_image::SIGNING_DOMAIN_RELEASE_V4,
            &bundle.release_bytes,
            &bundle.release_sig,
            now,
        )
        .map_err(invalid)?;
    trust.check_release_seq(&release).map_err(invalid)?;

    let kernel_desc =
        abi::boot::parse_kernel_descriptor(&bundle.kernel_bytes).map_err(invalid)?;
    if !kernel_desc.is_bootable_kernel() || kernel_desc.architecture != "wasm32" {
        return Err(invalid("kernel descriptor kind/architecture mismatch"));
    }
    release
        .verify_kernel_descriptor_binding(
            &bundle.kernel_bytes,
            &kernel_desc.sha384,
            kernel_desc.initramfs_sha384.as_deref(),
        )
        .map_err(invalid)?;
    trust
        .verify_dual_at(
            os_image::SIGNING_DOMAIN_KERNEL_V4,
            &bundle.kernel_bytes,
            &bundle.kernel_sig,
            now,
        )
        .map_err(invalid)?;

    let initramfs_desc =
        abi::boot::parse_kernel_descriptor(&bundle.initramfs_bytes).map_err(invalid)?;
    release
        .verify_initramfs_descriptor_binding(
            &bundle.initramfs_bytes,
            &initramfs_desc.kind,
            &initramfs_desc.architecture,
            &initramfs_desc.sha384,
        )
        .map_err(invalid)?;
    trust
        .verify_dual_at(
            os_image::SIGNING_DOMAIN_KERNEL_V4,
            &bundle.initramfs_bytes,
            &bundle.initramfs_sig,
            now,
        )
        .map_err(invalid)?;

    if os_image::digest(&bundle.boot_image_bytes) != release.boot {
        return Err(invalid("boot manifest digest mismatch"));
    }
    trust
        .verify_dual_at(
            os_image::SIGNING_DOMAIN_IMAGE_V4,
            &bundle.boot_image_bytes,
            &bundle.boot_image_sig,
            now,
        )
        .map_err(invalid)?;
    let boot_image = Image::parse(&bundle.boot_image_bytes).map_err(invalid)?;
    if boot_image.kind != Kind::Boot {
        return Err(invalid("boot image kind mismatch"));
    }
    release.verify_boot_loader(&boot_image).map_err(invalid)?;
    if boot_image
        .entries
        .iter()
        .any(|e| matches!(e.node, os_image::Node::Symlink { .. }))
    {
        return Err(invalid("boot assets cannot contain symlinks"));
    }
    for &required in REQUIRED_BOOT_RESOURCES {
        if !boot_image
            .entries
            .iter()
            .any(|e| e.path == required && matches!(e.node, os_image::Node::File { .. }))
        {
            return Err(invalid(format!("boot resource missing: {required}")));
        }
    }
    let mut files = BTreeMap::new();
    for e in boot_image.entries {
        if let os_image::Node::File { sha384, .. } = e.node {
            files.insert(e.path, sha384);
        }
    }
    let sidecar = CachedKernelSidecar {
        kernel_raw: bundle.kernel_bytes.clone(),
        kernel_sig: bundle.kernel_sig.clone(),
        initramfs_raw: bundle.initramfs_bytes.clone(),
        initramfs_sig: bundle.initramfs_sig.clone(),
    };
    Ok((id, CachedBootFiles { files }, sidecar))
}

fn apply_staged_default_to_boot_entry(
    entry: &mut Value,
    active_unhealthy: bool,
    staged: StagedDefaultResolution,
) -> bool {
    if active_unhealthy {
        return true;
    }
    if entry["default"].as_str().is_some() {
        return false;
    }
    match staged {
        StagedDefaultResolution::Verified(id) => {
            entry["default"] = Value::String(id);
            false
        }
        StagedDefaultResolution::Absent => false,
        StagedDefaultResolution::Invalid => true,
    }
}

async fn resolve_staged_default(env: &Env) -> worker::Result<StagedDefaultResolution> {
    configure(env).await?;
    let Some(pin) = TRUST.with(|t| t.borrow().pin.clone()) else {
        CURRENT_STAGED_DEFAULT.with(|c| *c.borrow_mut() = None);
        return Ok(StagedDefaultResolution::Absent);
    };
    // Always read the mutable `/boot/release.json` pointer before checking the verification cache
    // so asset restaging or pointer invalidation under the same trust pin is observed immediately.
    let release_text = match metadata(env, "/boot/release.json").await {
        Ok(text) => text,
        Err(e) if e.errno == Errno::ENOENT => {
            CURRENT_STAGED_DEFAULT.with(|c| *c.borrow_mut() = None);
            return Ok(StagedDefaultResolution::Absent);
        }
        Err(e) => {
            CURRENT_STAGED_DEFAULT.with(|c| *c.borrow_mut() = None);
            worker::console_error!("staged /boot/release.json fetch failed: {e}");
            return Ok(StagedDefaultResolution::Invalid);
        }
    };
    let id = os_image::digest(release_text.as_bytes());
    let cache_key = (pin.clone(), id.clone());
    if STAGED_DEFAULT_CACHE.with(|c| c.borrow().contains(&cache_key)) {
        CURRENT_STAGED_DEFAULT.with(|c| *c.borrow_mut() = Some(cache_key));
        return Ok(StagedDefaultResolution::Verified(id));
    }
    let verified: Result<(String, CachedBootFiles, CachedKernelSidecar)> = async {
        let manifest_text = metadata(env, &format!("/boot/releases/{id}/manifest.json")).await?;
        if manifest_text.as_bytes() != release_text.as_bytes() {
            return Err(invalid("staged release manifest mismatch"));
        }
        let release_parsed = Release::parse(release_text.as_bytes()).map_err(invalid)?;
        let release_sig = metadata(env, &format!("/boot/releases/{id}/signature.json")).await?;
        let kernel_text = metadata(env, &format!("/boot/releases/{id}/kernel.json")).await?;
        let kernel_sig = metadata(env, &format!("/boot/releases/{id}/kernel.sig")).await?;
        let initramfs_text = metadata(env, &format!("/boot/releases/{id}/initramfs.json")).await?;
        let initramfs_sig = metadata(env, &format!("/boot/releases/{id}/initramfs.sig")).await?;
        let boot_image_text =
            metadata(env, &format!("/boot/images/{}.json", release_parsed.boot)).await?;
        let boot_image_sig =
            metadata(env, &format!("/boot/images/{}.sig", release_parsed.boot)).await?;
        let bundle = StagedDefaultBundle {
            release_bytes: release_text.into_bytes(),
            manifest_bytes: manifest_text.into_bytes(),
            release_sig: release_sig.into_bytes(),
            kernel_bytes: kernel_text.into_bytes(),
            kernel_sig: kernel_sig.into_bytes(),
            initramfs_bytes: initramfs_text.into_bytes(),
            initramfs_sig: initramfs_sig.into_bytes(),
            boot_image_bytes: boot_image_text.into_bytes(),
            boot_image_sig: boot_image_sig.into_bytes(),
        };
        let now = current_unix_secs();
        TRUST.with(|t| verify_staged_default_bundle(&bundle, &t.borrow().trust, now))
    }
    .await;
    match verified {
        Ok((verified_id, boot_files, sidecar)) => {
            let key = (pin.clone(), verified_id.clone());
            STAGED_DEFAULT_CACHE.with(|c| {
                let mut set = c.borrow_mut();
                if set.len() >= VERIFIED_META_CACHE_MAX {
                    set.clear();
                }
                set.insert(key.clone());
            });
            CURRENT_STAGED_DEFAULT.with(|c| *c.borrow_mut() = Some(key));
            BOOT_FILES_CACHE.with(|c| {
                let mut map = c.borrow_mut();
                if map.len() >= VERIFIED_META_CACHE_MAX {
                    map.clear();
                }
                map.insert((pin.clone(), verified_id.clone()), boot_files);
            });
            KERNEL_SIDECAR_CACHE.with(|c| {
                let mut map = c.borrow_mut();
                if map.len() >= VERIFIED_META_CACHE_MAX {
                    map.clear();
                }
                map.insert((pin, verified_id.clone()), sidecar);
            });
            Ok(StagedDefaultResolution::Verified(verified_id))
        }
        Err(e) => {
            CURRENT_STAGED_DEFAULT.with(|c| *c.borrow_mut() = None);
            worker::console_error!("staged /boot/release.json verification failed: {e}");
            Ok(StagedDefaultResolution::Invalid)
        }
    }
}

/// Pre-VFS boot views. Their policy is the authority's; the Worker only makes the
/// immutable bytes obtainable. Recovery keeps account authentication available.
pub async fn route(req: Request, env: &Env) -> worker::Result<Response> {
    let url = req.url()?;
    let path = url.path();
    if path.starts_with("/boot/blobs/")
        || (path.starts_with("/boot/releases/") && path.contains("/assets/"))
    {
        return checked_asset(req, env).await;
    }
    if parse_kernel_sidecar_route(path).is_some() {
        return checked_kernel_sidecar(req, env).await;
    }
    if path == "/boot/entries"
        || matches!(
            path,
            "/" | "/index.html"
                | "/login"
                | "/login.html"
                | "/shell"
                | "/shell.html"
                | "/console"
                | "/console.html"
        )
    {
        if url.query_pairs().any(|(k, v)| k == "recovery" && v == "1") {
            return legacy_asset(req, env).await;
        }
        let mut entry_resp = env
            .durable_object("AUTHORITY")?
            .id_from_name("filesystem")?
            .get_stub()?
            .fetch_with_request(Request::new(
                "https://authority/internal/boot",
                Method::Get,
            )?)
            .await?;
        if entry_resp.status_code() != 200 {
            return Ok(Response::from_html("<!doctype html><title>OS recovery</title><h1>The selected release cannot boot</h1><p>Its trust or compatibility check failed. Use recovery to inspect or roll back the release.</p><a href=\"/?recovery=1\">Open recovery</a>")?.with_status(503));
        }
        let mut entry: Value = entry_resp.json().await?;
        let active_unhealthy = entry
            .as_object_mut()
            .and_then(|obj| obj.remove("_active_unhealthy"))
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let effective_unhealthy = if entry["default"].is_null() && !active_unhealthy {
            let staged = resolve_staged_default(env).await?;
            apply_staged_default_to_boot_entry(&mut entry, active_unhealthy, staged)
        } else {
            active_unhealthy
        };
        if path == "/boot/entries" {
            if let Some(rotations) = fetch_trust_rotations(env).await? {
                entry["trust_rotations"] = serde_json::to_value(&rotations)
                    .map_err(|e| worker::Error::RustError(e.to_string()))?;
            }
            let mut response = Response::from_json(&entry)?;
            response.headers_mut().set("Cache-Control", "no-store")?;
            return Ok(response);
        }
        if effective_unhealthy {
            return Ok(Response::from_html("<!doctype html><title>OS recovery</title><h1>The selected release cannot boot</h1><p>Its trust or compatibility check failed. Use recovery to inspect or roll back the release.</p><a href=\"/?recovery=1\">Open recovery</a>")?.with_status(503));
        }
        if let Some(id) = entry["default"].as_str() {
            let page = match path {
                "/" | "/index.html" => "index.html",
                "/shell" | "/shell.html" => "shell.html",
                "/console" | "/console.html" => "console.html",
                _ => "login.html",
            };
            let mut target = url.clone();
            target.set_path(&format!("/boot/releases/{id}/assets/{page}"));
            let mut response = Response::empty()?.with_status(307);
            response.headers_mut().set("Location", target.as_str())?;
            response.headers_mut().set("Cache-Control", "no-store")?;
            // Browsers apply opener policy to redirects too. Keep an OS popup in
            // its owner's isolated browsing-context group during release selection.
            response
                .headers_mut()
                .set("Cross-Origin-Opener-Policy", "same-origin")?;
            response
                .headers_mut()
                .set("Cross-Origin-Embedder-Policy", "require-corp")?;
            return Ok(response);
        }
    }
    legacy_asset(req, env).await
}

async fn legacy_asset(req: Request, env: &Env) -> worker::Result<Response> {
    let mut url = req.url()?;
    let page = match url.path() {
        "/" => Some("/index.html"),
        "/login" => Some("/login.html"),
        "/shell" => Some("/shell.html"),
        "/console" => Some("/console.html"),
        _ => None,
    };
    if let Some(page) = page {
        url.set_path(page);
        return env
            .assets("ASSETS")?
            .fetch_request(Request::new(url.as_str(), req.method())?)
            .await;
    }
    env.assets("ASSETS")?.fetch_request(req).await
}

/// Serve `/boot/releases/<id>/{kernel,initramfs}.{json,sig}` only after verifying the release
/// signature, `min_release_seq` floor, `kernel_descriptor_sha384` + `initramfs_descriptor_sha384`
/// + artifact digest bindings, and `os.kernel.v3` signatures against pinned `TRUST`.
async fn checked_kernel_sidecar(req: Request, env: &Env) -> worker::Result<Response> {
    let url = req.url()?;
    let path = url.path().to_string();
    let Some((id, kind)) = parse_kernel_sidecar_route(&path) else {
        return crate::files::error_response("invalid kernel sidecar path", 400);
    };
    configure(env).await?;
    let pin = TRUST.with(|t| t.borrow().pin.clone());
    let cached = pin.as_ref().and_then(|p| {
        KERNEL_SIDECAR_CACHE.with(|c| c.borrow().get(&(p.clone(), id.to_string())).cloned())
    });
    let sidecar = if let Some(hit) = cached {
        hit
    } else {
        let verified: Result<CachedKernelSidecar> = async {
            let release_text = metadata(env, &format!("/boot/releases/{id}/manifest.json")).await?;
            let release_sig = metadata(env, &format!("/boot/releases/{id}/signature.json")).await?;
            if os_image::digest(release_text.as_bytes()) != id {
                return Err(invalid("release digest mismatch"));
            }
            let release = Release::parse(release_text.as_bytes()).map_err(invalid)?;
            let now = current_unix_secs();
            TRUST
                .with(|t| {
                    let trust = &t.borrow().trust;
                    trust.verify_dual_at(
                        os_image::SIGNING_DOMAIN_RELEASE_V4,
                        release_text.as_bytes(),
                        release_sig.as_bytes(),
                        now,
                    )?;
                    trust.check_release_seq(&release)
                })
                .map_err(invalid)?;
            let kernel_text = metadata(env, &format!("/boot/releases/{id}/kernel.json")).await?;
            let kernel_sig = metadata(env, &format!("/boot/releases/{id}/kernel.sig")).await?;
            let kernel_desc =
                abi::boot::parse_kernel_descriptor(kernel_text.as_bytes()).map_err(invalid)?;
            if !kernel_desc.is_bootable_kernel() || kernel_desc.architecture != "wasm32" {
                return Err(invalid("kernel descriptor kind/architecture mismatch"));
            }
            release
                .verify_kernel_descriptor_binding(
                    kernel_text.as_bytes(),
                    &kernel_desc.sha384,
                    kernel_desc.initramfs_sha384.as_deref(),
                )
                .map_err(invalid)?;
            TRUST
                .with(|t| {
                    t.borrow().trust.verify_dual_at(
                        os_image::SIGNING_DOMAIN_KERNEL_V4,
                        kernel_text.as_bytes(),
                        kernel_sig.as_bytes(),
                        now,
                    )
                })
                .map_err(invalid)?;
            let initramfs_text =
                metadata(env, &format!("/boot/releases/{id}/initramfs.json")).await?;
            let initramfs_sig =
                metadata(env, &format!("/boot/releases/{id}/initramfs.sig")).await?;
            let initramfs_desc =
                abi::boot::parse_kernel_descriptor(initramfs_text.as_bytes()).map_err(invalid)?;
            release
                .verify_initramfs_descriptor_binding(
                    initramfs_text.as_bytes(),
                    &initramfs_desc.kind,
                    &initramfs_desc.architecture,
                    &initramfs_desc.sha384,
                )
                .map_err(invalid)?;
            TRUST
                .with(|t| {
                    t.borrow().trust.verify_dual_at(
                        os_image::SIGNING_DOMAIN_KERNEL_V4,
                        initramfs_text.as_bytes(),
                        initramfs_sig.as_bytes(),
                        now,
                    )
                })
                .map_err(invalid)?;
            Ok(CachedKernelSidecar {
                kernel_raw: kernel_text.into_bytes(),
                kernel_sig: kernel_sig.into_bytes(),
                initramfs_raw: initramfs_text.into_bytes(),
                initramfs_sig: initramfs_sig.into_bytes(),
            })
        }
        .await;
        match verified {
            Ok(entry) => {
                if let Some(p) = pin {
                    KERNEL_SIDECAR_CACHE.with(|c| {
                        let mut map = c.borrow_mut();
                        if map.len() >= VERIFIED_META_CACHE_MAX {
                            map.clear();
                        }
                        map.insert((p, id.to_string()), entry.clone());
                    });
                }
                entry
            }
            Err(e) if e.errno == Errno::ENOENT => {
                return crate::files::error_response("release descriptor sidecar not found", 404);
            }
            Err(e) => return crate::files::error_response(&e.to_string(), 409),
        }
    };
    let bytes = match kind {
        KernelSidecarKind::KernelDescriptor => sidecar.kernel_raw,
        KernelSidecarKind::KernelSignature => sidecar.kernel_sig,
        KernelSidecarKind::InitramfsDescriptor => sidecar.initramfs_raw,
        KernelSidecarKind::InitramfsSignature => sidecar.initramfs_sig,
    };
    let digest = os_image::digest(&bytes);
    let etag = format!("\"{digest}\"");
    let headers = worker::Headers::new();
    headers.set("Content-Type", "application/json; charset=utf-8")?;
    headers.set("Cache-Control", "no-cache, no-transform")?;
    headers.set("ETag", &etag)?;
    headers.set("Content-Length", &bytes.len().to_string())?;
    if req.headers().get("If-None-Match")?.as_deref() == Some(&etag) {
        return Ok(Response::empty()?.with_status(304).with_headers(headers));
    }
    let body = if req.method() == Method::Head {
        Response::empty()?
    } else {
        Response::from_bytes(bytes)?
    };
    Ok(body.with_status(200).with_headers(headers))
}

/// Verify before returning any bytes, also after a deployment accidentally replaces an
/// immutable path. Range and conditional responses are applied only after integrity.
pub async fn checked_asset(req: Request, env: &Env) -> worker::Result<Response> {
    let url = req.url()?;
    let path = url.path();
    let expected = if let Some(hash) = path.strip_prefix("/boot/blobs/") {
        os_image::unhex::<48>(hash).map_err(|e| worker::Error::RustError(e.to_string()))?;
        hash.to_string()
    } else {
        configure(env).await?;
        let (id, file) = path
            .strip_prefix("/boot/releases/")
            .and_then(|s| s.split_once("/assets"))
            .ok_or_else(|| worker::Error::RustError("invalid boot asset path".into()))?;
        os_image::unhex::<48>(id).map_err(|e| worker::Error::RustError(e.to_string()))?;
        let checked = async {
            let file = asset_path(file)?;
            let pin = TRUST.with(|t| t.borrow().pin.clone());
            if let Some(ref p) = pin
                && let Some(cached) = BOOT_FILES_CACHE
                    .with(|c| c.borrow().get(&(p.clone(), id.to_string())).cloned())
            {
                return cached
                    .files
                    .get(&file)
                    .cloned()
                    .ok_or_else(|| Errno::ENOENT.into());
            }
            let release = metadata(env, &format!("/boot/releases/{id}/manifest.json")).await?;
            let signature = metadata(env, &format!("/boot/releases/{id}/signature.json")).await?;
            if os_image::digest(release.as_bytes()) != id {
                return Err(invalid("release digest mismatch"));
            }
            let release_parsed = Release::parse(release.as_bytes()).map_err(invalid)?;
            let now = current_unix_secs();
            TRUST
                .with(|t| {
                    let trust = &t.borrow().trust;
                    trust.verify_dual_at(
                        os_image::SIGNING_DOMAIN_RELEASE_V4,
                        release.as_bytes(),
                        signature.as_bytes(),
                        now,
                    )?;
                    trust.check_release_seq(&release_parsed)
                })
                .map_err(invalid)?;
            let image = metadata(env, &format!("/boot/images/{}.json", release_parsed.boot)).await?;
            let signature =
                metadata(env, &format!("/boot/images/{}.sig", release_parsed.boot)).await?;
            if os_image::digest(image.as_bytes()) != release_parsed.boot {
                return Err(invalid("boot manifest digest mismatch"));
            }
            TRUST
                .with(|t| {
                    t.borrow().trust.verify_dual_at(
                        os_image::SIGNING_DOMAIN_IMAGE_V4,
                        image.as_bytes(),
                        signature.as_bytes(),
                        now,
                    )
                })
                .map_err(invalid)?;
            let image = Image::parse(image.as_bytes()).map_err(invalid)?;
            if image.kind != Kind::Boot {
                return Err(invalid("boot image kind mismatch"));
            }
            release_parsed.verify_boot_loader(&image).map_err(invalid)?;
            let mut files = BTreeMap::new();
            for e in image.entries {
                if let os_image::Node::File { sha384, .. } = e.node {
                    files.insert(e.path, sha384);
                }
            }
            let found = files.get(&file).cloned();
            if let Some(p) = pin {
                BOOT_FILES_CACHE.with(|c| {
                    let mut map = c.borrow_mut();
                    if map.len() >= VERIFIED_META_CACHE_MAX {
                        map.clear();
                    }
                    map.insert((p, id.to_string()), CachedBootFiles { files });
                });
            }
            found.ok_or_else(|| Errno::ENOENT.into())
        }
        .await;
        match checked {
            Ok(hash) => hash,
            Err(e) => return crate::files::error_response(&e.to_string(), 409),
        }
    };
    let mut response = env
        .assets("ASSETS")?
        .fetch_request(Request::new(&format!("https://assets{path}"), Method::Get)?)
        .await?;
    if response.status_code() != 200 {
        return Ok(response);
    }
    let bytes = response.bytes().await?;
    if os_image::digest(&bytes) != expected {
        return crate::files::error_response("immutable artifact digest mismatch", 409);
    }
    let headers = worker::Headers::new();
    for (name, value) in response.headers().entries() {
        if !matches!(
            name.to_ascii_lowercase().as_str(),
            "content-length" | "content-encoding" | "etag" | "cache-control"
        ) {
            headers.set(&name, &value)?;
        }
    }
    // Revalidate revocation on each request; retain immutable bytes without promising a
    // year of cached execution after an operator revokes a publisher. `no-transform`
    // prevents intermediaries from gzip-splicing partial 206 range responses.
    headers.set("Cache-Control", "no-cache, no-transform")?;
    let etag = format!("\"{expected}\"");
    headers.set("ETag", &etag)?;
    headers.set("Accept-Ranges", "bytes")?;
    if req.headers().get("If-None-Match")?.as_deref() == Some(&etag) {
        return Ok(Response::empty()?.with_status(304).with_headers(headers));
    }
    let range = req.headers().get("Range")?;
    let if_range = req.headers().get("If-Range")?;
    let range = range.filter(|_| if_range.as_ref().is_none_or(|value| value == &etag));
    let (start, end, status) = if let Some(range) = range {
        match os_core::byte_range(&range, bytes.len() as u64) {
            Some((a, b)) => {
                headers.set("Content-Range", &format!("bytes {a}-{b}/{}", bytes.len()))?;
                (a as usize, b as usize + 1, 206)
            }
            None => return Ok(Response::empty()?.with_status(416)),
        }
    } else {
        (0, bytes.len(), 200)
    };
    headers.set("Content-Length", &(end - start).to_string())?;
    let body = if req.method() == Method::Head {
        Response::empty()?
    } else {
        Response::from_bytes(bytes[start..end].to_vec())?
    };
    Ok(body.with_status(status).with_headers(headers))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_trust_bytes_against_pin_enforces_sha384_before_parse() {
        let seed = [0x11u8; 32];
        let pk = os_image::mldsa87_public_key_from_seed(&seed);
        let mut trust = Trust::default();
        trust.add_release_key(&pk).unwrap();
        let raw = serde_json::to_vec(&trust).unwrap();
        let pin = os_image::sha384_hex(&raw);

        // Matching 96-hex SHA-384 pin succeeds.
        let parsed = verify_trust_bytes_against_pin(&raw, &pin).unwrap();
        assert_eq!(parsed, trust);

        // Mismatched pin fails BEFORE JSON parsing even on non-JSON input.
        let err = verify_trust_bytes_against_pin(b"not-json-at-all", &pin).unwrap_err();
        assert!(err.0.contains("digest mismatch"), "got: {err}");

        // Legacy 64-hex pin is rejected.
        let err64 = verify_trust_bytes_against_pin(&raw, &"a".repeat(64)).unwrap_err();
        assert!(err64.0.contains("hex"), "got: {err64}");

        // Valid SHA-384 pin over invalid Trust v3 JSON fails strict Trust parse.
        let bad_bytes = br#"{"format":"os.trust","version":2}"#;
        let bad_pin = os_image::sha384_hex(bad_bytes);
        assert!(verify_trust_bytes_against_pin(bad_bytes, &bad_pin).is_err());
    }

    #[test]
    fn append_bounded_chunk_enforces_limit_before_allocating_overflow() {
        let mut buf = Vec::new();
        append_bounded_chunk(&mut buf, b"hello", 8).unwrap();
        append_bounded_chunk(&mut buf, b"123", 8).unwrap();
        assert_eq!(buf, b"hello123");
        let err = append_bounded_chunk(&mut buf, b"!", 8).unwrap_err();
        assert_eq!(err.errno, Errno::E2BIG);
        assert_eq!(buf.len(), 8);
    }

    #[test]
    fn parse_kernel_sidecar_route_matches_strict_v3_paths_only() {
        let id = os_image::digest(b"release-v3");
        assert_eq!(
            parse_kernel_sidecar_route(&format!("/boot/releases/{id}/kernel.json")),
            Some((id.as_str(), KernelSidecarKind::KernelDescriptor))
        );
        assert_eq!(
            parse_kernel_sidecar_route(&format!("/boot/releases/{id}/kernel.sig")),
            Some((id.as_str(), KernelSidecarKind::KernelSignature))
        );
        assert_eq!(
            parse_kernel_sidecar_route(&format!("/boot/releases/{id}/initramfs.json")),
            Some((id.as_str(), KernelSidecarKind::InitramfsDescriptor))
        );
        assert_eq!(
            parse_kernel_sidecar_route(&format!("/boot/releases/{id}/initramfs.sig")),
            Some((id.as_str(), KernelSidecarKind::InitramfsSignature))
        );
        assert_eq!(
            parse_kernel_sidecar_route(&format!("/boot/releases/{id}/assets/kernel.json")),
            None
        );
        assert_eq!(
            parse_kernel_sidecar_route(&format!("/boot/releases/{id}/assets/initramfs.json")),
            None
        );
        assert_eq!(
            parse_kernel_sidecar_route(&format!("/boot/releases/{}/kernel.json", "a".repeat(64))),
            None
        );
        assert_eq!(
            parse_kernel_sidecar_route(&format!("/boot/releases/{}/initramfs.json", "a".repeat(64))),
            None
        );
        assert_eq!(
            parse_kernel_sidecar_route(&format!("/boot/releases/{id}/manifest.json")),
            None
        );
    }

    fn test_dual_signer(tag: u8) -> (pqc_auth::publisher_key::PublisherKeyBundle, Trust) {
        let bundle = pqc_auth::publisher_key::PublisherKeyBundle {
            ml_dsa_87_seed: [tag; 32],
            slh_dsa_sk_seed: [tag.wrapping_add(1); 32],
            slh_dsa_sk_prf: [tag.wrapping_add(2); 32],
            slh_dsa_pk_seed: [tag.wrapping_add(3); 32],
        };
        let pks = bundle.public_keys();
        let mut trust = Trust::default();
        trust.add_release_key(&pks.ml_dsa_87_pk).unwrap();
        trust.add_release_slh_key(&pks.slh_dsa_sha2_256s_pk).unwrap();
        (bundle, trust)
    }

    fn sign_dual_json(
        bundle: &pqc_auth::publisher_key::PublisherKeyBundle,
        domain: &str,
        bytes: &[u8],
    ) -> String {
        let pks = bundle.public_keys();
        let (ml, slh) = pqc_auth::publisher_key::sign_dual_with_publisher_bundle_ctx(
            bundle,
            bytes,
            domain.as_bytes(),
        )
        .unwrap();
        serde_json::to_string(&os_image::DualSignatureV4 {
            version: os_image::SIGNATURE_VERSION,
            domain: domain.to_string(),
            mldsa: os_image::Detached {
                format: "os.signature".into(),
                version: os_image::SIGNATURE_VERSION,
                alg: os_image::ALG_ML_DSA_87.into(),
                key: pks.dsa_kid_hex,
                signature: os_image::b64url_encode(&ml),
            },
            slh: os_image::Detached {
                format: "os.signature".into(),
                version: os_image::SIGNATURE_VERSION,
                alg: os_image::ALG_SLH_DSA_SHA2_256S.into(),
                key: pks.slh_kid_hex,
                signature: os_image::b64url_encode(&slh),
            },
        })
        .unwrap()
    }

    fn make_signed_test_package(
        tag: u8,
        release_seq: Option<u64>,
    ) -> (
        String,
        Package,
        Release,
        Trust,
        pqc_auth::publisher_key::PublisherKeyBundle,
    ) {
        let (bundle, trust) = test_dual_signer(tag);
        let sign_str = |domain: &str, bytes: &[u8]| -> String { sign_dual_json(&bundle, domain, bytes) };
        let mk_entry = |path: &str, mode: u16, node: os_image::Node| os_image::Entry {
            path: path.into(),
            uid: 0,
            gid: 0,
            mode,
            node,
        };
        let mk_file = |path: &str, mode: u16, bytes: &[u8]| {
            mk_entry(
                path,
                mode,
                os_image::Node::File {
                    sha384: os_image::digest(bytes),
                    size: bytes.len() as u64,
                    chunk_size: os_image::CHUNK_SIZE_DEFAULT,
                    chunks: os_image::chunk_digests(bytes, os_image::CHUNK_SIZE_DEFAULT).unwrap(),
                },
            )
        };
        let mk_img = |kind: Kind, mut entries: Vec<os_image::Entry>| -> (String, Signed) {
            entries.sort_by(|a, b| a.path.cmp(&b.path));
            let img = Image {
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
            };
            let raw = serde_json::to_string(&img).unwrap();
            let id = os_image::digest(raw.as_bytes());
            let sig = sign_str(os_image::SIGNING_DOMAIN_IMAGE_V4, raw.as_bytes());
            (
                id,
                Signed {
                    bytes: raw,
                    signature: sig,
                },
            )
        };

        let kernel_wasm = b"\0asm\x01\0\0\0kernel";
        let pqc_wasm = b"\0asm\x01\0\0\0pqc";
        let (boot_id, boot_signed) = mk_img(
            Kind::Boot,
            vec![
                mk_entry("/", 0o755, os_image::Node::Directory),
                mk_entry("/pkg", 0o755, os_image::Node::Directory),
                mk_file("/index.html", 0o644, b"<html></html>"),
                mk_file("/client-kernel.js", 0o644, b"// k"),
                mk_file("/client_kernel_bg.wasm", 0o644, kernel_wasm),
                mk_file("/pqc-verify.js", 0o644, b"// p"),
                mk_file("/pqc_verify_bg.wasm", 0o644, pqc_wasm),
                mk_file("/wasi-process.js", 0o644, b"// w"),
                mk_file("/pkg/frontend.js", 0o644, b"// f"),
                mk_file("/pkg/frontend_bg.wasm", 0o644, b"\0asm\x01\0\0\0fe"),
            ],
        );
        let (initramfs_id, initramfs_signed) = mk_img(
            Kind::Initramfs,
            vec![
                mk_entry("/", 0o755, os_image::Node::Directory),
                mk_entry("/bin", 0o755, os_image::Node::Directory),
                mk_file("/init", 0o755, b"\0asm\x01\0\0\0early"),
                mk_file("/bin/mount", 0o755, b"\0asm\x01\0\0\0m"),
                mk_file("/bin/switch_root", 0o755, b"\0asm\x01\0\0\0sr"),
                mk_file("/bin/cowfsck", 0o755, b"\0asm\x01\0\0\0fsck"),
                mk_file("/bin/sh", 0o755, b"\0asm\x01\0\0\0sh"),
            ],
        );
        let (root_tpl_id, root_tpl_signed) = mk_img(
            Kind::RootTemplate,
            vec![
                mk_entry("/", 0o755, os_image::Node::Directory),
                mk_entry("/etc", 0o755, os_image::Node::Directory),
                mk_entry("/var", 0o755, os_image::Node::Directory),
                mk_entry("/root", 0o700, os_image::Node::Directory),
                mk_file("/etc/passwd", 0o644, b"root:x:0:0:root:/root:/bin/sh\n"),
                mk_file("/etc/group", 0o644, b"root:x:0:\n"),
            ],
        );
        let (base_id, base_signed) = mk_img(
            Kind::Base,
            vec![
                mk_entry("/", 0o755, os_image::Node::Directory),
                mk_entry("/usr", 0o755, os_image::Node::Directory),
                mk_entry("/usr/bin", 0o755, os_image::Node::Directory),
                mk_file("/usr/bin/init", 0o755, b"\0asm\x01\0\0\0init"),
                mk_file("/usr/bin/supervise", 0o755, b"\0asm\x01\0\0\0sup"),
                mk_file("/usr/bin/sh", 0o755, b"\0asm\x01\0\0\0dash"),
            ],
        );

        let kernel_desc = abi::boot::default_kernel_descriptor_with_digests(
            "3.0.0-os",
            &os_image::digest(kernel_wasm),
            &initramfs_id,
        );
        let kernel_json = serde_json::to_string(&kernel_desc).unwrap();
        let kernel_sig = sign_str(os_image::SIGNING_DOMAIN_KERNEL_V4, kernel_json.as_bytes());
        let initramfs_desc =
            abi::boot::default_initramfs_descriptor_with_digest("3.0.0-os", &initramfs_id);
        let initramfs_json = serde_json::to_string(&initramfs_desc).unwrap();
        let initramfs_sig = sign_str(
            os_image::SIGNING_DOMAIN_KERNEL_V4,
            initramfs_json.as_bytes(),
        );

        let range = |v| os_image::Range { min: v, max: v };
        let release = Release {
            format: "os.release".into(),
            version: os_image::RELEASE_VERSION,
            name: "worker-test".into(),
            loader: os_image::LoaderMeta {
                entry: "/index.html".into(),
                client_kernel_js: "/client-kernel.js".into(),
                client_kernel_wasm: "/client_kernel_bg.wasm".into(),
                client_kernel_sha384: os_image::digest(kernel_wasm),
                pqc_verify_js: "/pqc-verify.js".into(),
                pqc_verify_wasm: "/pqc_verify_bg.wasm".into(),
                pqc_verify_sha384: os_image::digest(pqc_wasm),
                host_adapter: range(os_image::HOST_ADAPTER),
            },
            kernel_descriptor_sha384: os_image::digest(kernel_json.as_bytes()),
            initramfs_descriptor_sha384: os_image::digest(initramfs_json.as_bytes()),
            boot: boot_id,
            initramfs: initramfs_id,
            root_template: root_tpl_id,
            base: base_id,
            sysext: vec![],
            confext: vec![],
            protocol: range(os_image::PROTOCOL),
            schema: range(os_image::SCHEMA),
            release_seq,
            provenance: BTreeMap::new(),
        };
        let release_json = serde_json::to_string(&release).unwrap();
        let release_id = os_image::digest(release_json.as_bytes());
        let release_sig = sign_str(
            os_image::SIGNING_DOMAIN_RELEASE_V4,
            release_json.as_bytes(),
        );
        let pkg = Package {
            release: Signed {
                bytes: release_json,
                signature: release_sig,
            },
            kernel: Signed {
                bytes: kernel_json,
                signature: kernel_sig,
            },
            initramfs: Signed {
                bytes: initramfs_json,
                signature: initramfs_sig,
            },
            images: vec![boot_signed, initramfs_signed, root_tpl_signed, base_signed],
        };
        (release_id, pkg, release, trust, bundle)
    }

    #[test]
    fn package_verify_enforces_min_release_seq_and_kernel_binding() {
        let (id_seq1, pkg_seq1, release, mut trust, bundle) = make_signed_test_package(0x33, Some(1));
        trust.min_release_seq = 1;
        assert!(pkg_seq1.verify_with_trust(&id_seq1, &trust).is_ok());

        // Single-sig v3 detached payload is strictly rejected (zero downgrade!).
        let mut downgraded = pkg_seq1.clone();
        let v3_single = os_image::sign_mldsa87(
            os_image::SIGNING_DOMAIN_RELEASE_V4,
            downgraded.release.bytes.as_bytes(),
            &bundle.ml_dsa_87_seed,
        )
        .unwrap();
        downgraded.release.signature = serde_json::to_string(&v3_single).unwrap();
        assert!(downgraded.verify_with_trust(&id_seq1, &trust).is_err());

        // H1: Raising min_release_seq to 2 while keeping the SAME publisher key retires seq=1.
        let mut raised = trust.clone();
        raised.min_release_seq = 2;
        assert!(pkg_seq1.verify_with_trust(&id_seq1, &raised).is_err());

        // H1: Missing release_seq fails when floor > 0.
        let (id_unseq, pkg_unseq, _, _, _) = make_signed_test_package(0x33, None);
        assert!(pkg_unseq.verify_with_trust(&id_unseq, &trust).is_err());

        // H2: Transplanting a validly signed kernel.json for a different initramfs fails closed.
        let mut transplanted = pkg_seq1.clone();
        let alt_kernel = serde_json::to_string(&abi::boot::default_kernel_descriptor_with_digests(
            "3.0.0-os",
            &release.loader.client_kernel_sha384,
            &os_image::digest(b"different-initramfs"),
        ))
        .unwrap();
        transplanted.kernel = Signed {
            signature: sign_dual_json(
                &bundle,
                os_image::SIGNING_DOMAIN_KERNEL_V4,
                alt_kernel.as_bytes(),
            ),
            bytes: alt_kernel,
        };
        assert!(transplanted.verify_with_trust(&id_seq1, &trust).is_err());

        // F1 / H2: Transplanting a validly signed initramfs.json for a different initramfs
        // or swapping kernel.json into initramfs.json fails closed.
        let mut transplanted_initrd = pkg_seq1.clone();
        let alt_initrd = serde_json::to_string(
            &abi::boot::default_initramfs_descriptor_with_digest(
                "3.0.0-os",
                &os_image::digest(b"different-initramfs"),
            ),
        )
        .unwrap();
        transplanted_initrd.initramfs = Signed {
            signature: sign_dual_json(
                &bundle,
                os_image::SIGNING_DOMAIN_KERNEL_V4,
                alt_initrd.as_bytes(),
            ),
            bytes: alt_initrd,
        };
        assert!(
            transplanted_initrd
                .verify_with_trust(&id_seq1, &trust)
                .is_err()
        );

        let mut swapped_kind = pkg_seq1.clone();
        swapped_kind.initramfs = pkg_seq1.kernel.clone();
        assert!(swapped_kind.verify_with_trust(&id_seq1, &trust).is_err());

        let mut bad_initrd_sig = pkg_seq1;
        bad_initrd_sig.initramfs.signature = "{}".into();
        assert!(bad_initrd_sig.verify_with_trust(&id_seq1, &trust).is_err());
    }

    #[test]
    fn boot_entries_payload_preserves_trust_and_rotations_when_default_null() {
        let seed = [0x44u8; 32];
        let mut trust = Trust {
            epoch: 2,
            min_release_seq: 2,
            ..Trust::default()
        };
        trust
            .add_release_key(&os_image::mldsa87_public_key_from_seed(&seed))
            .unwrap();
        let raw_trust = serde_json::to_vec(&trust).unwrap();
        let fake_sig = os_image::RotationSignatures {
            format: "os.rotation-signatures".into(),
            version: os_image::ROTATION_VERSION,
            mldsa: os_image::Detached {
                format: "os.signature".into(),
                version: os_image::SIGNATURE_VERSION,
                alg: os_image::ALG_ML_DSA_87.into(),
                key: os_image::digest(b"ml"),
                signature: "AA".into(),
            },
            slh: os_image::Detached {
                format: "os.signature".into(),
                version: os_image::SIGNATURE_VERSION,
                alg: os_image::ALG_SLH_DSA_SHA2_256S.into(),
                key: os_image::digest(b"slh"),
                signature: "AA".into(),
            },
        };
        let rot = TrustRotationRecord {
            payload_b64: os_image::b64url_encode(b"payload"),
            signature: fake_sig,
        };
        let payload = build_boot_entries_payload(None, &trust, &raw_trust, Some(&[rot]));
        assert_eq!(payload["format"], "os.boot");
        assert_eq!(payload["version"], os_image::RELEASE_VERSION);
        assert!(payload["default"].is_null());
        assert_eq!(payload["trust_b64"], os_image::b64url_encode(&raw_trust));
        assert_eq!(payload["trust"]["epoch"], 2);
        assert_eq!(payload["trust_rotations"].as_array().unwrap().len(), 1);
        assert!(payload["trust_rotations"][0]["payload_b64"].is_string());
        assert!(payload["trust_rotations"][0]["signature"].is_object());
    }

    #[test]
    fn build_content_plan_validates_every_distinct_shared_blob_layout_and_merges_wasm() {
        let payload = vec![0x42u8; os_image::CHUNK_SIZE_MIN as usize + 512];
        let sha = os_image::digest(&payload);
        let chunks_256k =
            os_image::chunk_digests(&payload, os_image::CHUNK_SIZE_DEFAULT).unwrap();
        let chunks_64k = os_image::chunk_digests(&payload, os_image::CHUNK_SIZE_MIN).unwrap();

        let boot_img = Image {
            format: "os.image".into(),
            version: os_image::IMAGE_VERSION,
            kind: Kind::Boot,
            name: "boot".into(),
            revision: "1".into(),
            abi: os_image::ABI,
            features: vec![],
            level: os_image::LEVEL,
            provenance: BTreeMap::new(),
            entries: vec![
                os_image::Entry {
                    path: "/".into(),
                    uid: 0,
                    gid: 0,
                    mode: 0o755,
                    node: os_image::Node::Directory,
                },
                os_image::Entry {
                    path: "/data.bin".into(),
                    uid: 0,
                    gid: 0,
                    mode: 0o644,
                    node: os_image::Node::File {
                        sha384: sha.clone(),
                        size: payload.len() as u64,
                        chunk_size: os_image::CHUNK_SIZE_DEFAULT,
                        chunks: chunks_256k.clone(),
                    },
                },
            ],
        };
        let base_img = Image {
            format: "os.image".into(),
            version: os_image::IMAGE_VERSION,
            kind: Kind::Base,
            name: "base".into(),
            revision: "1".into(),
            abi: os_image::ABI,
            features: vec![],
            level: os_image::LEVEL,
            provenance: BTreeMap::new(),
            entries: vec![
                os_image::Entry {
                    path: "/".into(),
                    uid: 0,
                    gid: 0,
                    mode: 0o755,
                    node: os_image::Node::Directory,
                },
                os_image::Entry {
                    path: "/usr".into(),
                    uid: 0,
                    gid: 0,
                    mode: 0o755,
                    node: os_image::Node::Directory,
                },
                os_image::Entry {
                    path: "/usr/bin".into(),
                    uid: 0,
                    gid: 0,
                    mode: 0o755,
                    node: os_image::Node::Directory,
                },
                os_image::Entry {
                    path: "/usr/bin/shared-exec".into(),
                    uid: 0,
                    gid: 0,
                    mode: 0o755,
                    node: os_image::Node::File {
                        sha384: sha.clone(),
                        size: payload.len() as u64,
                        chunk_size: os_image::CHUNK_SIZE_MIN,
                        chunks: chunks_64k.clone(),
                    },
                },
            ],
        };

        let rel_id = os_image::digest(b"rel");
        let plan = build_content_plan(&rel_id, &[boot_img.clone(), base_img]).unwrap();
        let blob_path = format!("/boot/blobs/{sha}");
        let blob_items: Vec<&Content> = plan.iter().filter(|c| c.path == blob_path).collect();
        // BOTH distinct chunk layouts (256 KiB and 64 KiB) MUST be retained for validation!
        assert_eq!(blob_items.len(), 2);
        assert!(blob_items.iter().any(|c| c.chunk_size == os_image::CHUNK_SIZE_DEFAULT && c.chunks == chunks_256k));
        assert!(blob_items.iter().any(|c| c.chunk_size == os_image::CHUNK_SIZE_MIN && c.chunks == chunks_64k));
        // Executable requirement from Base (`mode 0o755`) MUST merge onto the shared blob!
        assert!(blob_items.iter().all(|c| c.wasm));

        // Conflicting size for the same SHA-384 blob MUST fail closed.
        let bad_base = Image {
            format: "os.image".into(),
            version: os_image::IMAGE_VERSION,
            kind: Kind::Base,
            name: "bad".into(),
            revision: "1".into(),
            abi: os_image::ABI,
            features: vec![],
            level: os_image::LEVEL,
            provenance: BTreeMap::new(),
            entries: vec![os_image::Entry {
                path: "/usr/bin/conflict".into(),
                uid: 0,
                gid: 0,
                mode: 0o755,
                node: os_image::Node::File {
                    sha384: sha,
                    size: payload.len() as u64 + 1,
                    chunk_size: os_image::CHUNK_SIZE_DEFAULT,
                    chunks: chunks_256k,
                },
            }],
        };
        assert!(build_content_plan(&rel_id, &[boot_img, bad_base]).is_err());
    }

    fn staged_bundle_from_package(pkg: &Package) -> StagedDefaultBundle {
        StagedDefaultBundle {
            release_bytes: pkg.release.bytes.as_bytes().to_vec(),
            manifest_bytes: pkg.release.bytes.as_bytes().to_vec(),
            release_sig: pkg.release.signature.as_bytes().to_vec(),
            kernel_bytes: pkg.kernel.bytes.as_bytes().to_vec(),
            kernel_sig: pkg.kernel.signature.as_bytes().to_vec(),
            initramfs_bytes: pkg.initramfs.bytes.as_bytes().to_vec(),
            initramfs_sig: pkg.initramfs.signature.as_bytes().to_vec(),
            boot_image_bytes: pkg.images[0].bytes.as_bytes().to_vec(),
            boot_image_sig: pkg.images[0].signature.as_bytes().to_vec(),
        }
    }

    #[test]
    fn staged_default_bundle_verifies_and_resolves_when_authority_has_no_active() {
        let (id, pkg, _release, mut trust, _bundle) = make_signed_test_package(0x55, Some(2));
        trust.min_release_seq = 2;
        let raw_trust = serde_json::to_vec(&trust).unwrap();
        let staged_bundle = staged_bundle_from_package(&pkg);

        let (verified_id, boot_files, sidecar) =
            verify_staged_default_bundle(&staged_bundle, &trust, 1_700_000_000)
                .expect("dual-signed staged release bundle must verify");
        assert_eq!(verified_id, id);
        for &required in REQUIRED_BOOT_RESOURCES {
            assert!(
                boot_files.files.contains_key(required),
                "verified staged boot files must include {required}"
            );
        }
        assert_eq!(sidecar.kernel_raw, staged_bundle.kernel_bytes);
        assert_eq!(sidecar.initramfs_raw, staged_bundle.initramfs_bytes);

        let mut entry = build_boot_entries_payload(None, &trust, &raw_trust, None);
        assert!(entry["default"].is_null());
        let unhealthy = apply_staged_default_to_boot_entry(
            &mut entry,
            false,
            StagedDefaultResolution::Verified(verified_id.clone()),
        );
        assert!(!unhealthy);
        assert_eq!(entry["default"], verified_id);
        assert_eq!(entry["trust_b64"], os_image::b64url_encode(&raw_trust));
    }

    #[test]
    fn staged_default_respects_authority_active_and_never_bypasses_unhealthy() {
        let (_bundle, trust) = test_dual_signer(0x56);
        let staged_id = os_image::digest(b"verified-staged-release");
        let raw_trust = serde_json::to_vec(&trust).unwrap();
        let explicit_active_id = os_image::digest(b"explicit-authority-active-release");

        // 1. Explicit AUTHORITY `system.active` MUST take precedence over staged `/boot/release.json`.
        let mut entry_active =
            build_boot_entries_payload(Some(explicit_active_id.clone()), &trust, &raw_trust, None);
        let unhealthy = apply_staged_default_to_boot_entry(
            &mut entry_active,
            false,
            StagedDefaultResolution::Verified(staged_id.clone()),
        );
        assert!(!unhealthy);
        assert_eq!(entry_active["default"], explicit_active_id);

        // 2. `active_unhealthy == true` MUST NEVER be bypassed by staged `/boot/release.json`.
        let mut entry_unhealthy = build_boot_entries_payload(None, &trust, &raw_trust, None);
        let unhealthy = apply_staged_default_to_boot_entry(
            &mut entry_unhealthy,
            true,
            StagedDefaultResolution::Verified(staged_id),
        );
        assert!(unhealthy, "active_unhealthy must remain true (503 recovery)");
        assert!(entry_unhealthy["default"].is_null());

        // 3. Absent `/boot/release.json` (ENOENT or unpinned trust) cleanly keeps `default: null` & healthy.
        let mut entry_absent = build_boot_entries_payload(None, &trust, &raw_trust, None);
        let unhealthy = apply_staged_default_to_boot_entry(
            &mut entry_absent,
            false,
            StagedDefaultResolution::Absent,
        );
        assert!(!unhealthy);
        assert!(entry_absent["default"].is_null());

        // 4. Present-but-invalid staged `/boot/release.json` under pinned trust keeps `default: null`
        //    and marks HTML routes unhealthy (503 recovery, never silent legacy downgrade).
        let mut entry_invalid = build_boot_entries_payload(None, &trust, &raw_trust, None);
        let unhealthy = apply_staged_default_to_boot_entry(
            &mut entry_invalid,
            false,
            StagedDefaultResolution::Invalid,
        );
        assert!(unhealthy);
        assert!(entry_invalid["default"].is_null());
    }

    #[test]
    fn staged_default_bundle_rejects_tampered_unsigned_revoked_and_rolled_back() {
        let (_id, pkg, _release, mut trust, bundle) = make_signed_test_package(0x57, Some(2));
        trust.min_release_seq = 2;
        let valid = staged_bundle_from_package(&pkg);
        let now = 1_700_000_000;

        // 1. Mismatched `/boot/release.json` vs `/boot/releases/<id>/manifest.json`.
        let mut mismatched = valid.clone();
        mismatched.manifest_bytes.push(b' ');
        assert!(verify_staged_default_bundle(&mismatched, &trust, now).is_err());

        // 2. Single-sig v3 downgrade / unsigned release signature.
        let mut downgraded = valid.clone();
        let single_sig = os_image::sign_mldsa87(
            os_image::SIGNING_DOMAIN_RELEASE_V4,
            &downgraded.release_bytes,
            &bundle.ml_dsa_87_seed,
        )
        .unwrap();
        downgraded.release_sig = serde_json::to_vec(&single_sig).unwrap();
        assert!(verify_staged_default_bundle(&downgraded, &trust, now).is_err());

        let mut unsigned = valid.clone();
        unsigned.release_sig = b"{}".to_vec();
        assert!(verify_staged_default_bundle(&unsigned, &trust, now).is_err());

        // 3. Revoked publisher key (ML-DSA or SLH-DSA).
        let pks = bundle.public_keys();
        let mut revoked_ml = trust.clone();
        revoked_ml.revoked.insert(pks.dsa_kid_hex.clone());
        assert!(verify_staged_default_bundle(&valid, &revoked_ml, now).is_err());

        let mut revoked_slh = trust.clone();
        revoked_slh.revoked.insert(pks.slh_kid_hex.clone());
        assert!(verify_staged_default_bundle(&valid, &revoked_slh, now).is_err());

        // 4. Rolled-back release_seq (< min_release_seq) or missing release_seq when floor > 0.
        let mut higher_floor = trust.clone();
        higher_floor.min_release_seq = 3;
        assert!(verify_staged_default_bundle(&valid, &higher_floor, now).is_err());

        let (_id_unseq, pkg_unseq, _, _, _) = make_signed_test_package(0x57, None);
        let unseq_bundle = staged_bundle_from_package(&pkg_unseq);
        assert!(verify_staged_default_bundle(&unseq_bundle, &trust, now).is_err());

        // 5. Tampered kernel descriptor, initramfs descriptor, or boot image manifest.
        let mut bad_kernel = valid.clone();
        bad_kernel.kernel_bytes.push(b' ');
        assert!(verify_staged_default_bundle(&bad_kernel, &trust, now).is_err());

        let mut bad_initrd = valid.clone();
        bad_initrd.initramfs_bytes.push(b' ');
        assert!(verify_staged_default_bundle(&bad_initrd, &trust, now).is_err());

        let mut bad_boot = valid.clone();
        bad_boot.boot_image_bytes.push(b' ');
        assert!(verify_staged_default_bundle(&bad_boot, &trust, now).is_err());

        // 6. Empty/unpinned default Trust rejects any staged bundle.
        assert!(verify_staged_default_bundle(&valid, &Trust::default(), now).is_err());
    }

    #[test]
    fn select_allows_verified_staged_boot_pin_only_when_no_authority_release_exists() {
        let (_bundle, trust) = test_dual_signer(0x58);
        let raw_trust = serde_json::to_vec(&trust).unwrap();
        let pin = os_image::sha384_hex(&raw_trust);
        let staged_id = os_image::digest(b"verified-staged-boot-release");
        let other_id = os_image::digest(b"other-unverified-release");

        TRUST.with(|t| {
            *t.borrow_mut() = LoadedTrust {
                pin: Some(pin.clone()),
                raw_bytes: raw_trust,
                trust,
            };
        });
        CURRENT_STAGED_DEFAULT.with(|c| *c.borrow_mut() = Some((pin.clone(), staged_id.clone())));

        let mut db = Db::test_authority();
        db.run(
            "CREATE TABLE IF NOT EXISTS system_releases(id TEXT PRIMARY KEY, ordinal INTEGER UNIQUE NOT NULL, package TEXT NOT NULL, state TEXT NOT NULL, ticket TEXT, expires INTEGER NOT NULL, approved INTEGER NOT NULL DEFAULT 0, pending TEXT)",
            vec![],
        );
        // 1. Fresh authority (`system.active` absent, no `system_releases` row): verified staged
        //    boot pin succeeds without mounting an unapproved image (`db.image` remains `None`).
        select(&mut db, Some(&staged_id))
            .expect("verified staged boot pin must be accepted on fresh authority");
        assert!(db.image.is_none());

        // 2. Arbitrary / unverified 96-hex ID still fails closed with ESTALE.
        assert_eq!(select(&mut db, Some(&other_id)).unwrap_err().errno, Errno::ESTALE);

        // 3. Unapproved row in `system_releases` for the SAME ID MUST fail closed with ESTALE
        //    (never weakening the authority approval requirement).
        db.run(
            "INSERT INTO system_releases(id,ordinal,package,state,ticket,expires,approved) VALUES(?,1,'{}','staging',NULL,0,0)",
            vec![text(&staged_id)],
        );
        assert_eq!(select(&mut db, Some(&staged_id)).unwrap_err().errno, Errno::ESTALE);
        db.run("DELETE FROM system_releases WHERE id=?", vec![text(&staged_id)]);

        // 4. Once `system.active` is explicitly set, staged boot pin MUST NOT bypass ESTALE.
        db.set_meta("system.active", &other_id);
        assert_eq!(select(&mut db, Some(&staged_id)).unwrap_err().errno, Errno::ESTALE);

        // Clean up thread-local state so other tests remain isolated.
        TRUST.with(|t| *t.borrow_mut() = LoadedTrust::default());
        clear_verified_meta_caches();
    }
}
