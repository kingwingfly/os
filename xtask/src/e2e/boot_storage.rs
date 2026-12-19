//! Browser-only and live-Worker Boot & Storage E2E suites ported from Playwright:
//! - `linux-boot-crypttab`: LUKS2 `cryptsetup`, Stage 1 `/etc/crypttab` + `/etc/fstab`
//!   auto-unlock/auto-mount, BLS/oneshot, Settings boot/crypt UI, and `/console.html` Stage 0
//!   keyboard menu.
//! - `offline-boot-release`: In-process signed Release v2 zero-network offline `/console.html`
//!   CowFS boot + persistence + `switch_root` invariants (`B-01..03, B-08`), `WEB-R3-P1-02`
//!   failing valid-WASM Stage 1 `/init` (`stage1_recovery`), and Release v2 upgrade +
//!   crash-before-healthy auto-rollback + authorized `minReleaseSeq` rollback (`WEB-R3-P1-01`).
//! - `cowfs-tools-offline`: Offline OPFS WASI `mkfs.cowfs` / `subvol` / `snapshot` / `fork` /
//!   `send | receive` / `send --archive` + `losetup` + `cowfsck --archive` (`C-01..09`) and
//!   multi-tab `ForkOnBusy` root isolation & recovery (`B-04..07`).
//! - `worker-storage-uploads`: Live Worker `/api/pwrite` chunked streaming / SHA-256 /
//!   `EBUSY` / resume / unlink invalidation, browser Files `Upload` filechooser + resume/cancel,
//!   live `/api/fs/data` + `/api/file` Range `io.max` pacing, and `/api/sys` cookie/CSRF/Range
//!   invariants.

use super::common::{
    ExecOpts, POLL, READY, SignedReleaseV2, SuiteContext, api_cloudfs_put,
    api_create_personal_cloudfs_claim, api_delete_cloudfs_claim, api_login, api_register_user,
    attach_cloudfs_claim, browser_cloud_login, build_signed_release_v2_with_options,
    build_valid_wasi_exit1_wasm, cloud_sign_in, exec_cmd, exec_cmd_ok, files_frame, no_exceptions,
    page_call, page_put, settings_frame, terminal_frame, unique_suffix, wait_for_desktop_ready,
    wait_visible,
};
use super::suites::Suite;
use crate::cdp::{
    Browser, BrowserConfig, CdpError, HttpClient, HttpResponse, OpaqueFrame, Page, Result,
    server::StaticServer,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use os_image::{
    CHUNK_SIZE_DEFAULT, Image, Release, SIGNING_DOMAIN_IMAGE_V4, SIGNING_DOMAIN_KERNEL_V4,
    SIGNING_DOMAIN_RELEASE_V4, Trust, b64url_encode, digest, sign_dual_v4, sign_trust_rotation,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha384};
use std::fs;
use std::io;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

const O_WRONLY: u32 = 0o1;
const O_CREAT: u32 = 0o100;
const O_EXCL: u32 = 0o200;
const O_TRUNC: u32 = 0o1000;
const CHUNK_SIZE: usize = 8 * 1024 * 1024;
const FICLONE: u64 = 0x4004_9409;

pub fn suites() -> Vec<Suite> {
    vec![
        Suite {
            name: "linux-boot-crypttab",
            run: linux_boot_crypttab,
        },
        Suite {
            name: "offline-boot-release",
            run: offline_boot_release,
        },
        Suite {
            name: "cowfs-tools-offline",
            run: cowfs_tools_offline,
        },
        Suite {
            name: "worker-storage-uploads",
            run: worker_storage_uploads,
        },
    ]
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Result<Self> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        loop {
            let serial = NEXT.fetch_add(1, Ordering::Relaxed);
            let path =
                std::env::temp_dir().join(format!("{prefix}-{}-{serial}", std::process::id()));
            match fs::DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => return Ok(Self(path)),
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(err.into()),
            }
        }
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn fail(msg: impl Into<String>) -> CdpError {
    CdpError::Message(msg.into())
}

fn check(cond: bool, msg: impl Into<String>) -> Result<()> {
    if cond { Ok(()) } else { Err(fail(msg)) }
}

fn parse_json(text: &str, label: &str) -> Result<Value> {
    serde_json::from_str(text)
        .map_err(|err| fail(format!("invalid JSON for {label}: {err} ({text})")))
}

fn sha384_hex(bytes: &[u8]) -> String {
    os_image::hex(&Sha384::digest(bytes))
}

fn resolve_dist_dir(ctx: &SuiteContext<'_>) -> Result<PathBuf> {
    if ctx.dist_dir.join("client_kernel_bg.wasm").is_file() {
        return Ok(ctx.dist_dir.to_path_buf());
    }
    if let Ok(env_dist) = std::env::var("OS_DIST_DIR") {
        let p = PathBuf::from(env_dist);
        if p.join("client_kernel_bg.wasm").is_file() {
            return Ok(p);
        }
    }
    Err(fail(format!(
        "built dist/client_kernel_bg.wasm not found in {} (or OS_DIST_DIR)",
        ctx.dist_dir.display()
    )))
}

fn sign_detached(domain: &str, data: &[u8], key_seed: [u8; 32]) -> Result<Vec<u8>> {
    let slh_sk = super::common::derive_release_slh_sk(key_seed);
    let dual = sign_dual_v4(domain, data, &key_seed, &slh_sk)
        .map_err(|e| fail(format!("sign_dual_v4: {e}")))?;
    serde_json::to_vec(&dual).map_err(|e| fail(format!("serialize dual sig: {e}")))
}

fn link_release_assets(bundle_dir: &Path, base_id: &str, new_id: &str) -> Result<()> {
    let new_dir = bundle_dir.join(format!("releases/{new_id}"));
    fs::create_dir_all(&new_dir)?;
    let link = new_dir.join("assets");
    if !link.exists() {
        std::os::unix::fs::symlink(format!("../{base_id}/assets"), &link)?;
    }
    for kfile in ["kernel.json", "kernel.sig", "initramfs.json", "initramfs.sig"] {
        let src = bundle_dir.join(format!("releases/{base_id}/{kfile}"));
        let dst = new_dir.join(kfile);
        if src.is_file() && !dst.exists() {
            fs::copy(&src, &dst)?;
        }
    }
    Ok(())
}

/// Derive a second signed Release v3 generation (e.g. `release_seq = 2`) with a genuinely
/// distinct `Kind::Initramfs` image manifest digest and updated/resigned `kernel.{json,sig}` and
/// `initramfs.{json,sig}` descriptors so upgrades exercise real ESP descriptor replacement (F3).
fn derive_sequenced_release(
    bundle_dir: &Path,
    base: &SignedReleaseV2,
    new_name: &str,
    release_seq: u64,
    key_seed: [u8; 32],
) -> Result<SignedReleaseV2> {
    let raw = fs::read(bundle_dir.join(format!("releases/{}/manifest.json", base.release_id)))?;
    let mut manifest: Value =
        serde_json::from_slice(&raw).map_err(|e| fail(format!("parse base release: {e}")))?;

    // Derive a distinct signed Kind::Initramfs image (changing revision keeps all binaries valid
    // while giving Release B a genuinely different initramfs SHA-384 from Release A).
    let base_initramfs_id = manifest["initramfs"]
        .as_str()
        .ok_or_else(|| fail("base release missing initramfs image id"))?
        .to_owned();
    let raw_img = fs::read(bundle_dir.join(format!("images/{base_initramfs_id}.json")))?;
    let mut img: Value = serde_json::from_slice(&raw_img)
        .map_err(|e| fail(format!("parse base initramfs image: {e}")))?;
    img["revision"] = json!(format!("{new_name}-seq-{release_seq}"));
    let new_img_bytes =
        serde_json::to_vec(&img).map_err(|e| fail(format!("encode derived initramfs: {e}")))?;
    Image::parse(&new_img_bytes)
        .map_err(|e| fail(format!("validate derived initramfs: {e}")))?;
    let new_img_id = digest(&new_img_bytes);
    check(
        new_img_id != base_initramfs_id,
        "derived release must have a genuinely distinct initramfs digest",
    )?;
    fs::write(
        bundle_dir.join(format!("images/{new_img_id}.json")),
        &new_img_bytes,
    )?;
    let new_img_sig = sign_detached(SIGNING_DOMAIN_IMAGE_V4, &new_img_bytes, key_seed)?;
    fs::write(
        bundle_dir.join(format!("images/{new_img_id}.sig")),
        &new_img_sig,
    )?;

    manifest["name"] = json!(new_name);
    manifest["release_seq"] = json!(release_seq);
    manifest["initramfs"] = json!(new_img_id);

    let base_kernel_path = bundle_dir.join(format!("releases/{}/kernel.json", base.release_id));
    let new_kernel_pair = if base_kernel_path.is_file() {
        let raw_kernel = fs::read(&base_kernel_path)?;
        let mut kernel_val: Value = serde_json::from_slice(&raw_kernel)
            .map_err(|e| fail(format!("parse base kernel.json: {e}")))?;
        kernel_val["version"] = json!(new_name);
        kernel_val["initramfs_sha384"] = json!(new_img_id);
        let kernel_bytes = serde_json::to_vec(&kernel_val)
            .map_err(|e| fail(format!("encode derived kernel.json: {e}")))?;
        let kernel_sig = sign_detached(SIGNING_DOMAIN_KERNEL_V4, &kernel_bytes, key_seed)?;
        if manifest.get("kernel_descriptor_sha384").is_some() {
            manifest["kernel_descriptor_sha384"] = json!(digest(&kernel_bytes));
        }
        Some((kernel_bytes, kernel_sig))
    } else {
        None
    };

    let base_initramfs_desc_path =
        bundle_dir.join(format!("releases/{}/initramfs.json", base.release_id));
    let new_initramfs_desc_pair = if base_initramfs_desc_path.is_file() {
        let raw_init_desc = fs::read(&base_initramfs_desc_path)?;
        let mut init_desc_val: Value = serde_json::from_slice(&raw_init_desc)
            .map_err(|e| fail(format!("parse base initramfs.json: {e}")))?;
        init_desc_val["version"] = json!(new_name);
        init_desc_val["sha384"] = json!(new_img_id);
        let init_desc_bytes = serde_json::to_vec(&init_desc_val)
            .map_err(|e| fail(format!("encode derived initramfs.json: {e}")))?;
        let init_desc_sig = sign_detached(SIGNING_DOMAIN_KERNEL_V4, &init_desc_bytes, key_seed)?;
        if manifest.get("initramfs_descriptor_sha384").is_some() {
            manifest["initramfs_descriptor_sha384"] = json!(digest(&init_desc_bytes));
        }
        Some((init_desc_bytes, init_desc_sig))
    } else {
        None
    };

    let bytes = serde_json::to_vec(&manifest).map_err(|e| fail(format!("encode release: {e}")))?;
    Release::parse(&bytes).map_err(|e| fail(format!("validate derived release: {e}")))?;
    let new_id = digest(&bytes);
    link_release_assets(bundle_dir, &base.release_id, &new_id)?;
    if let Some((kernel_bytes, kernel_sig)) = new_kernel_pair {
        fs::write(
            bundle_dir.join(format!("releases/{new_id}/kernel.json")),
            &kernel_bytes,
        )?;
        fs::write(
            bundle_dir.join(format!("releases/{new_id}/kernel.sig")),
            &kernel_sig,
        )?;
    }
    if let Some((init_desc_bytes, init_desc_sig)) = new_initramfs_desc_pair {
        fs::write(
            bundle_dir.join(format!("releases/{new_id}/initramfs.json")),
            &init_desc_bytes,
        )?;
        fs::write(
            bundle_dir.join(format!("releases/{new_id}/initramfs.sig")),
            &init_desc_sig,
        )?;
    }
    fs::write(
        bundle_dir.join(format!("releases/{new_id}/manifest.json")),
        &bytes,
    )?;
    let sig = sign_detached(SIGNING_DOMAIN_RELEASE_V4, &bytes, key_seed)?;
    fs::write(
        bundle_dir.join(format!("releases/{new_id}/signature.json")),
        &sig,
    )?;
    Ok(SignedReleaseV2 {
        release_id: new_id,
        key_id: base.key_id.clone(),
        trust_json: base.trust_json.clone(),
        raw_trust_bytes: base.raw_trust_bytes.clone(),
        root_mldsa_seed: base.root_mldsa_seed,
        root_slh_sk: base.root_slh_sk,
    })
}

/// Derive a signed Release v3 bundle whose Stage 1 initramfs `/init` is replaced with a minimal
/// valid-WASM binary that calls `proc_exit(1)` (WEB-R3-P1-02), while Stage 2 `/usr/bin/init` stays valid.
fn derive_bad_stage1_init_release(
    bundle_dir: &Path,
    base: &SignedReleaseV2,
    key_seed: [u8; 32],
) -> Result<SignedReleaseV2> {
    let bad_wasm = build_valid_wasi_exit1_wasm();
    let bad_sha = digest(&bad_wasm);
    let blob_path = bundle_dir.join("blobs").join(&bad_sha);
    if !blob_path.exists() {
        fs::write(&blob_path, &bad_wasm)?;
    }

    let raw_rel =
        fs::read(bundle_dir.join(format!("releases/{}/manifest.json", base.release_id)))?;
    let mut manifest: Value =
        serde_json::from_slice(&raw_rel).map_err(|e| fail(format!("parse base release: {e}")))?;
    let initramfs_id = manifest["initramfs"]
        .as_str()
        .ok_or_else(|| fail("base release missing initramfs image id"))?
        .to_owned();

    let raw_img = fs::read(bundle_dir.join(format!("images/{initramfs_id}.json")))?;
    let mut img: Value =
        serde_json::from_slice(&raw_img).map_err(|e| fail(format!("parse initramfs image: {e}")))?;
    let entries = img["entries"]
        .as_array_mut()
        .ok_or_else(|| fail("initramfs image missing entries"))?;
    let mut replaced = false;
    for entry in entries.iter_mut() {
        if entry["path"] == "/init" {
            entry["node"] = json!({
                "type": "file",
                "sha384": bad_sha,
                "size": bad_wasm.len(),
                "chunk_size": CHUNK_SIZE_DEFAULT,
                "chunks": [bad_sha],
            });
            replaced = true;
            break;
        }
    }
    check(replaced, "initramfs image had no /init entry to replace")?;

    let bad_img_bytes =
        serde_json::to_vec(&img).map_err(|e| fail(format!("encode bad initramfs: {e}")))?;
    Image::parse(&bad_img_bytes).map_err(|e| fail(format!("validate bad initramfs: {e}")))?;
    let bad_img_id = digest(&bad_img_bytes);
    fs::write(
        bundle_dir.join(format!("images/{bad_img_id}.json")),
        &bad_img_bytes,
    )?;
    let img_sig = sign_detached(SIGNING_DOMAIN_IMAGE_V4, &bad_img_bytes, key_seed)?;
    fs::write(bundle_dir.join(format!("images/{bad_img_id}.sig")), &img_sig)?;

    manifest["name"] = json!("bad-stage1-init");
    manifest["initramfs"] = json!(bad_img_id);
    if let Some(obj) = manifest.as_object_mut() {
        obj.remove("release_seq");
    }
    let base_kernel_path = bundle_dir.join(format!("releases/{}/kernel.json", base.release_id));
    let bad_kernel_pair = if base_kernel_path.is_file() {
        let raw_kernel = fs::read(&base_kernel_path)?;
        let mut kernel_val: Value = serde_json::from_slice(&raw_kernel)
            .map_err(|e| fail(format!("parse base kernel.json: {e}")))?;
        kernel_val["initramfs_sha384"] = json!(bad_img_id);
        let kernel_bytes = serde_json::to_vec(&kernel_val)
            .map_err(|e| fail(format!("encode bad kernel.json: {e}")))?;
        let kernel_sig = sign_detached(SIGNING_DOMAIN_KERNEL_V4, &kernel_bytes, key_seed)?;
        if manifest.get("kernel_descriptor_sha384").is_some() {
            manifest["kernel_descriptor_sha384"] = json!(digest(&kernel_bytes));
        }
        Some((kernel_bytes, kernel_sig))
    } else {
        None
    };
    let base_initramfs_desc_path =
        bundle_dir.join(format!("releases/{}/initramfs.json", base.release_id));
    let bad_initramfs_desc_pair = if base_initramfs_desc_path.is_file() {
        let raw_init_desc = fs::read(&base_initramfs_desc_path)?;
        let mut init_desc_val: Value = serde_json::from_slice(&raw_init_desc)
            .map_err(|e| fail(format!("parse base initramfs.json: {e}")))?;
        init_desc_val["sha384"] = json!(bad_img_id);
        let init_desc_bytes = serde_json::to_vec(&init_desc_val)
            .map_err(|e| fail(format!("encode bad initramfs.json: {e}")))?;
        let init_desc_sig = sign_detached(SIGNING_DOMAIN_KERNEL_V4, &init_desc_bytes, key_seed)?;
        if manifest.get("initramfs_descriptor_sha384").is_some() {
            manifest["initramfs_descriptor_sha384"] = json!(digest(&init_desc_bytes));
        }
        Some((init_desc_bytes, init_desc_sig))
    } else {
        None
    };
    let bad_rel_bytes =
        serde_json::to_vec(&manifest).map_err(|e| fail(format!("encode bad release: {e}")))?;
    Release::parse(&bad_rel_bytes).map_err(|e| fail(format!("validate bad release: {e}")))?;
    let bad_rel_id = digest(&bad_rel_bytes);
    link_release_assets(bundle_dir, &base.release_id, &bad_rel_id)?;
    if let Some((kernel_bytes, kernel_sig)) = bad_kernel_pair {
        fs::write(
            bundle_dir.join(format!("releases/{bad_rel_id}/kernel.json")),
            &kernel_bytes,
        )?;
        fs::write(
            bundle_dir.join(format!("releases/{bad_rel_id}/kernel.sig")),
            &kernel_sig,
        )?;
    }
    if let Some((init_desc_bytes, init_desc_sig)) = bad_initramfs_desc_pair {
        fs::write(
            bundle_dir.join(format!("releases/{bad_rel_id}/initramfs.json")),
            &init_desc_bytes,
        )?;
        fs::write(
            bundle_dir.join(format!("releases/{bad_rel_id}/initramfs.sig")),
            &init_desc_sig,
        )?;
    }
    fs::write(
        bundle_dir.join(format!("releases/{bad_rel_id}/manifest.json")),
        &bad_rel_bytes,
    )?;
    let rel_sig = sign_detached(SIGNING_DOMAIN_RELEASE_V4, &bad_rel_bytes, key_seed)?;
    fs::write(
        bundle_dir.join(format!("releases/{bad_rel_id}/signature.json")),
        &rel_sig,
    )?;

    Ok(SignedReleaseV2 {
        release_id: bad_rel_id,
        key_id: base.key_id.clone(),
        trust_json: base.trust_json.clone(),
        raw_trust_bytes: base.raw_trust_bytes.clone(),
        root_mldsa_seed: base.root_mldsa_seed,
        root_slh_sk: base.root_slh_sk,
    })
}

fn no_sw_page_exceptions(page: &Page<'_>) -> Result<()> {
    let unexpected_setup: Vec<String> = page
        .setup_errors()
        .into_iter()
        .filter(|e| !e.contains("timed out waiting for Runtime.enable"))
        .collect();
    if !unexpected_setup.is_empty() {
        return Err(fail(format!(
            "CDP target setup errors: {unexpected_setup:?}"
        )));
    }
    let exceptions = page.exceptions();
    if !exceptions.is_empty() {
        return Err(fail(format!("uncaught page exceptions: {exceptions:?}")));
    }
    Ok(())
}

fn evaluate_long_async(page: &Page<'_>, timeout: Duration, async_expr: &str) -> Result<Value> {
    static NEXT_EVAL: AtomicU64 = AtomicU64::new(0);
    let key = format!("__osLongEval_{}", NEXT_EVAL.fetch_add(1, Ordering::Relaxed));
    page.evaluate(&format!(
        r#"(() => {{
            const slot = {{ done: false, ok: false, value: null, error: null }};
            window[{key}] = slot;
            Promise.resolve().then(() => ({expr})).then(
                v => {{ slot.ok = true; slot.value = v; slot.done = true; }},
                e => {{ slot.error = String(e?.stack || e?.message || e); slot.done = true; }},
            );
        }})()"#,
        key = json!(key),
        expr = async_expr,
    ))?;
    page.wait_for(timeout, POLL, &format!("window[{}]?.done === true", json!(key)))?;
    let res = page.evaluate(&format!(
        "(() => {{ const r = window[{k}]; delete window[{k}]; return r; }})()",
        k = json!(key),
    ))?;
    if res["ok"] == true {
        Ok(res["value"].clone())
    } else {
        Err(fail(format!(
            "async browser evaluation failed: {}",
            res["error"].as_str().unwrap_or("unknown error")
        )))
    }
}

fn install_release_v2(page: &Page<'_>, origin: &str, release_id: &str) -> Result<Value> {
    page.navigate(&format!("{origin}/offline-boot.html"))?;
    page.wait_for(READY, POLL, "Boolean(window.osOffline?.installer)")?;
    let res = evaluate_long_async(
        page,
        Duration::from_secs(120),
        &format!(
            r#"(async () => {{
                await window.osOffline.registerOfflineServiceWorker('/offline-sw.js');
                const result = await window.osOffline.installer.install({id});
                return {{
                    releaseId: result.releaseId,
                    active: result.state.active,
                    activeBootVerified: result.state.activeBootVerified,
                    pinnedBlobs: result.pinnedBlobs,
                    pinnedBootAssets: result.pinnedBootAssets,
                    state: result.state,
                }};
            }})()"#,
            id = json!(release_id)
        ),
    )?;
    page.wait_for(READY, POLL, "Boolean(navigator.serviceWorker.controller)")?;
    Ok(res)
}

fn wait_standalone_boot(page: &Page<'_>) -> Result<Value> {
    page.wait_for(READY, POLL, "Boolean(window.__osStandaloneBoot)")?;
    page.evaluate("window.__osStandaloneBoot")
}

fn boot_standalone_console(page: &Page<'_>, url: &str) -> Result<Value> {
    page.navigate(url)?;
    wait_standalone_boot(page)
}

fn close_clean_standalone(page: &Page<'_>) -> Result<Value> {
    page.evaluate_async("window.osStandaloneConsole.closeClean()")
}

fn wait_frame_contains(frame: &OpaqueFrame<'_>, selector: &str, needle: &str) -> Result<()> {
    let pred = format!(
        "(document.querySelector({sel})?.textContent || '').includes({needle})",
        sel = json!(selector),
        needle = json!(needle),
    );
    frame.wait_for(READY, POLL, &pred)
}

fn wait_frame_not_contains(frame: &OpaqueFrame<'_>, selector: &str, needle: &str) -> Result<()> {
    let pred = format!(
        "!(document.querySelector({sel})?.textContent || '').includes({needle})",
        sel = json!(selector),
        needle = json!(needle),
    );
    frame.wait_for(READY, POLL, &pred)
}

fn wait_cmd_stdout_contains(page: &Page<'_>, argv: &[&str], needle: &str) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let r = exec_cmd(page, argv, ExecOpts::default())?;
        if r.status == 0 && r.stdout.contains(needle) {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(fail(format!(
                "timed out waiting for {argv:?} stdout to contain {needle:?}; last status={} stdout={:?} stderr={:?}",
                r.status, r.stdout, r.stderr
            )));
        }
        thread::sleep(POLL);
    }
}

fn pread_bytes(page: &Page<'_>, path: &str, offset: u64, count: usize, sudo: bool) -> Result<Vec<u8>> {
    let reply = page_call(
        page,
        json!({"pread": {"path": path, "offset": offset, "count": count}}),
        sudo,
    )?;
    let b64 = reply["data"]
        .as_str()
        .ok_or_else(|| fail(format!("pread({path}) missing base64 data: {reply}")))?;
    STANDARD
        .decode(b64)
        .map_err(|err| fail(format!("decode pread({path}) base64: {err}")))
}

fn set_select_value(frame: &OpaqueFrame<'_>, selector: &str, value: &str) -> Result<()> {
    frame.evaluate(&format!(
        r#"(() => {{
            const s = document.querySelector({sel});
            if (!s) throw new Error('missing select ' + {sel});
            s.value = {val};
            s.dispatchEvent(new Event('change', {{ bubbles: true }}));
        }})()"#,
        sel = json!(selector),
        val = json!(value),
    ))?;
    Ok(())
}

// ============================================================================
// Suite 1: linux-boot-crypttab
// ============================================================================

fn linux_boot_crypttab(ctx: &SuiteContext<'_>) -> Result<()> {
    let (page, url) = (ctx.page, ctx.base_url);
    let sudo = ExecOpts {
        sudo: true,
        ..ExecOpts::default()
    };

    page.set_viewport(1280, 800, false, 1.0)?;
    page.navigate(&format!("{url}/"))?;
    wait_for_desktop_ready(page)?;

    // 1. Seeded Linux /boot ESP, BLS entries, /etc/fstab, /etc/crypttab, /proc/cmdline.
    for path in [
        "/boot/loader/loader.conf",
        "/boot/loader/entries/os-local.conf",
        "/boot/vmlinuz-os-wasm",
        "/boot/initramfs-os.img",
        "/etc/fstab",
        "/etc/crypttab",
        "/proc/cmdline",
        "/run/os/boot-entry.json",
    ] {
        exec_cmd_ok(page, &["stat", path], ExecOpts::default())?;
    }
    let cmdline = exec_cmd_ok(page, &["cat", "/proc/cmdline"], ExecOpts::default())?.stdout;
    check(
        cmdline.contains("root=cowfs:UUID=")
            && cmdline.split_whitespace().any(|t| t == "ro")
            && !cmdline.split_whitespace().any(|t| t == "rw"),
        format!("unexpected /proc/cmdline (expected ro Amutable default): {cmdline:?}"),
    )?;
    let boot_mnt = parse_json(
        &exec_cmd_ok(page, &["findmnt", "-M", "/boot", "-J"], ExecOpts::default())?.stdout,
        "findmnt /boot",
    )?;
    let boot_src = boot_mnt["filesystems"][0]["source"]
        .as_str()
        .unwrap_or_default();
    check(
        boot_mnt["filesystems"][0]["fstype"] == "cowfs" && boot_src.contains("os-esp-boot-v1"),
        format!("/boot must mount independent ESP os-esp-boot-v1: {boot_mnt}"),
    )?;

    let boot_status = parse_json(
        &exec_cmd_ok(page, &["bootctl", "status", "--json"], ExecOpts::default())?.stdout,
        "bootctl status",
    )?;
    check(
        boot_status["default_entry"] == "os-local.conf"
            && boot_status["active"]["entry_id"] == "os-local.conf"
            && boot_status["active"]["kernel"]["architecture"] == "wasm32",
        format!("unexpected bootctl status: {boot_status}"),
    )?;

    let listed = parse_json(
        &exec_cmd_ok(page, &["bootctl", "list", "--json"], ExecOpts::default())?.stdout,
        "bootctl list",
    )?;
    check(
        listed["entries"].as_array().is_some_and(|arr| {
            arr.iter().any(|e| {
                e["id"] == "os-local.conf"
                    && e["is_default"] == true
                    && e["is_selected"] == true
                    && e["kernel_valid"] == true
            })
        }),
        format!("os-local.conf missing from bootctl list: {listed}"),
    )?;

    let menu_snap = page.evaluate_async("window.os.bootMenuInspect()")?;
    check(
        menu_snap["active"]["entry_id"] == "os-local.conf"
            && menu_snap["fstab"]
                .as_array()
                .is_some_and(|a| a.iter().any(|f| f["file"] == "/")),
        format!("unexpected bootMenuInspect: {menu_snap}"),
    )?;

    // 2. Non-root EPERM on bootctl & cryptsetup (dropped to `nobody`) + bootctl remove guards.
    for cmd_str in [
        "bootctl add os-unpriv --title Unprivileged --linux /vmlinuz-os-wasm",
        "bootctl set-default os-local.conf",
        "bootctl remove os-local.conf",
    ] {
        let r = exec_cmd(
            page,
            &["su", "-s", "/bin/sh", "nobody", "-c", cmd_str],
            ExecOpts::default(),
        )?;
        check(
            r.status != 0 && r.stderr.to_ascii_lowercase().contains("permission denied"),
            format!("expected non-root `{cmd_str}` EPERM, got {r:?}"),
        )?;
    }

    exec_cmd_ok(
        page,
        &[
            "bootctl",
            "add",
            "os-temp",
            "--title",
            "Temporary Kernel",
            "--linux",
            "/vmlinuz-os-wasm",
            "--options",
            "root=cowfs:UUID=auto ro",
        ],
        sudo.clone(),
    )?;
    exec_cmd_ok(page, &["bootctl", "remove", "os-temp"], sudo.clone())?;
    check(
        exec_cmd(
            page,
            &["stat", "/boot/loader/entries/os-temp.conf"],
            ExecOpts::default(),
        )?
        .status
            != 0,
        "os-temp.conf should be removed",
    )?;
    let rm_sole = exec_cmd(page, &["bootctl", "remove", "os-local"], sudo.clone())?;
    check(
        rm_sole.status != 0
            && rm_sole
                .stderr
                .to_ascii_lowercase()
                .contains("sole remaining"),
        format!("expected sole-entry refusal, got {rm_sole:?}"),
    )?;

    for (cmd_str, stdin) in [
        (
            "cryptsetup luksFormat /var/lib/unpriv.img --size 2M --hash sha512 --key-size 512 --key-file - --pbkdf pbkdf2 --pbkdf-force-iterations 1000",
            "nope",
        ),
        (
            "cryptsetup open /var/lib/unpriv.img unpriv --key-file -",
            "nope",
        ),
        ("cryptsetup close unpriv", ""),
    ] {
        let r = exec_cmd(
            page,
            &["su", "-s", "/bin/sh", "nobody", "-c", cmd_str],
            ExecOpts {
                sudo: false,
                stdin,
                ..ExecOpts::default()
            },
        )?;
        check(
            r.status != 0 && r.stderr.to_ascii_lowercase().contains("permission denied"),
            format!("expected non-root `{cmd_str}` EPERM, got {r:?}"),
        )?;
    }

    // 3. Full LUKS2 cryptsetup lifecycle: verify strict RO /etc refuses direct write, keep working
    //    keyfile under /var/lib/vault.key (0600), and verify dm-crypt + zero active-keys.json.
    let ro_etc_key = exec_cmd(
        page,
        &[
            "sh",
            "-c",
            "printf 'denied' > /etc/cryptsetup-keys.d/vault.key",
        ],
        sudo.clone(),
    )?;
    check(
        ro_etc_key.status != 0,
        format!("direct write to strict RO /etc/cryptsetup-keys.d/vault.key must fail: {ro_etc_key:?}"),
    )?;
    exec_cmd_ok(
        page,
        &[
            "sh",
            "-c",
            "mkdir -p /var/lib && printf 'super-secret-luks-key-125' > /var/lib/vault.key && chmod 600 /var/lib/vault.key",
        ],
        sudo.clone(),
    )?;
    exec_cmd_ok(
        page,
        &[
            "cryptsetup",
            "luksFormat",
            "/var/lib/vault.img",
            "--size",
            "2M",
            "--hash",
            "sha512",
            "--key-size",
            "512",
            "--key-file",
            "/var/lib/vault.key",
            "--label",
            "vault",
            "--pbkdf",
            "pbkdf2",
            "--pbkdf-force-iterations",
            "1000",
            "--batch-mode",
        ],
        sudo.clone(),
    )?;
    exec_cmd_ok(
        page,
        &["cryptsetup", "isLuks", "/var/lib/vault.img"],
        sudo.clone(),
    )?;
    let dump = parse_json(
        &exec_cmd_ok(
            page,
            &["cryptsetup", "luksDump", "/var/lib/vault.img", "--json"],
            sudo.clone(),
        )?
        .stdout,
        "luksDump",
    )?;
    check(
        dump["version"] == 2
            && dump["cipher"] == "aes-xts-plain64"
            && dump["key_bits"] == 512
            && dump["sector_size"] == 512
            && dump["label"] == "vault"
            && dump["data_offset"] == 1_048_576,
        format!("unexpected luksDump: {dump}"),
    )?;

    exec_cmd_ok(
        page,
        &[
            "cryptsetup",
            "open",
            "/var/lib/vault.img",
            "vault",
            "--key-file",
            "/var/lib/vault.key",
        ],
        sudo.clone(),
    )?;
    let dm_name = exec_cmd_ok(page, &["cat", "/sys/block/dm-0/dm/name"], ExecOpts::default())?
        .stdout
        .trim()
        .to_owned();
    check(dm_name == "vault", format!("expected dm-0 name vault, got {dm_name:?}"))?;

    // Secret keyfiles (e.g. active-keys.json) must NEVER exist under /run/crypttab.
    exec_cmd_ok(
        page,
        &[
            "sh",
            "-c",
            "test ! -e /run/crypttab/active-keys.json && (test ! -d /run/crypttab || ! ls /run/crypttab | grep -qi key)",
        ],
        sudo.clone(),
    )?;

    let payload = "TOP_SECRET_LUKS2_PAYLOAD_42";
    exec_cmd_ok(
        page,
        &["sh", "-c", &format!("printf '{payload}' > /dev/mapper/vault")],
        sudo.clone(),
    )?;
    let read_back = pread_bytes(page, "/dev/mapper/vault", 0, payload.len(), true)?;
    check(
        read_back == payload.as_bytes(),
        format!("dm-crypt plaintext mismatch: {read_back:?}"),
    )?;

    let st_json = parse_json(
        &exec_cmd_ok(
            page,
            &["cryptsetup", "status", "vault", "--json"],
            sudo.clone(),
        )?
        .stdout,
        "cryptsetup status",
    )?;
    check(
        st_json["active"] == true
            && st_json["mapping"]["type_name"] == "LUKS2"
            && st_json["mapping"]["device_path"] == "/dev/mapper/vault"
            && st_json["mapping"]["backing_path"] == "/var/lib/vault.img"
            && st_json["mapping"]["cipher"] == "aes-xts-plain64"
            && st_json["mapping"]["key_bits"] == 512
            && st_json["mapping"]["sector_size"] == 512
            && st_json["mapping"]["data_offset"] == 1_048_576
            && st_json["mapping"]["data_size"] == 1_048_576,
        format!("unexpected cryptsetup status: {st_json}"),
    )?;

    // Backing file sector 0 (offset 1 MiB) MUST contain ciphertext, NEVER plaintext.
    let raw_sector = pread_bytes(page, "/var/lib/vault.img", 1_048_576, 512, true)?;
    check(
        raw_sector.len() == 512
            && !raw_sector
                .windows(payload.len())
                .any(|w| w == payload.as_bytes())
            && raw_sector.iter().any(|&b| b != 0),
        "backing LUKS2 sector leaked plaintext or was all zeros",
    )?;

    exec_cmd_ok(page, &["cryptsetup", "close", "vault"], sudo.clone())?;
    check(
        exec_cmd(page, &["stat", "/dev/mapper/vault"], sudo.clone())?.status != 0,
        "/dev/mapper/vault should not exist after close",
    )?;

    // 4. Stdin-keyed (`--key-file -`) LUKS2 + wrong passphrase + reopen + keyslot tamper check.
    let stdin_ok = ExecOpts {
        sudo: true,
        stdin: "correct-pass-125",
        ..ExecOpts::default()
    };
    exec_cmd_ok(
        page,
        &[
            "cryptsetup",
            "luksFormat",
            "/var/lib/pass-vault.img",
            "--size",
            "2M",
            "--hash",
            "sha512",
            "--key-size",
            "512",
            "--key-file",
            "-",
            "--pbkdf",
            "pbkdf2",
            "--pbkdf-force-iterations",
            "1000",
            "--batch-mode",
        ],
        stdin_ok.clone(),
    )?;
    exec_cmd_ok(
        page,
        &[
            "cryptsetup",
            "open",
            "/var/lib/pass-vault.img",
            "passvault",
            "--key-file",
            "-",
        ],
        stdin_ok.clone(),
    )?;
    let pass_secret = "PASSPHRASE_SECRET_125";
    exec_cmd_ok(
        page,
        &[
            "sh",
            "-c",
            &format!("printf '{pass_secret}' > /dev/mapper/passvault"),
        ],
        sudo.clone(),
    )?;
    exec_cmd_ok(page, &["cryptsetup", "close", "passvault"], sudo.clone())?;

    let wrong = exec_cmd(
        page,
        &[
            "cryptsetup",
            "open",
            "/var/lib/pass-vault.img",
            "passvault",
            "--key-file",
            "-",
        ],
        ExecOpts {
            sudo: true,
            stdin: "wrong-pass-999",
            ..ExecOpts::default()
        },
    )?;
    let wrong_low = wrong.stderr.to_ascii_lowercase();
    check(
        wrong.status != 0
            && (wrong_low.contains("no key available") || wrong_low.contains("passphrase")),
        format!("wrong passphrase must fail: {wrong:?}"),
    )?;
    check(
        exec_cmd(page, &["stat", "/dev/mapper/passvault"], sudo.clone())?.status != 0,
        "/dev/mapper/passvault must not exist after wrong passphrase",
    )?;

    exec_cmd_ok(
        page,
        &[
            "cryptsetup",
            "open",
            "/var/lib/pass-vault.img",
            "passvault",
            "--key-file",
            "-",
        ],
        stdin_ok.clone(),
    )?;
    let pass_read = pread_bytes(page, "/dev/mapper/passvault", 0, pass_secret.len(), true)?;
    check(
        pass_read == pass_secret.as_bytes(),
        format!("reopen plaintext mismatch: {pass_read:?}"),
    )?;
    exec_cmd_ok(page, &["cryptsetup", "close", "passvault"], sudo.clone())?;

    // 1-byte tamper in LUKS2 keyslot area (offset 32768) must reject open.
    let vault_len = 2 * 1024 * 1024usize;
    let mut tampered = Vec::with_capacity(vault_len);
    while tampered.len() < vault_len {
        let want = (vault_len - tampered.len()).min(256 * 1024);
        let chunk = pread_bytes(
            page,
            "/var/lib/pass-vault.img",
            tampered.len() as u64,
            want,
            true,
        )?;
        if chunk.is_empty() {
            break;
        }
        tampered.extend_from_slice(&chunk);
    }
    check(
        tampered.len() == vault_len,
        format!("expected 2 MiB vault image, read {}", tampered.len()),
    )?;
    tampered[32_768] ^= 0xff;
    page_put(
        page,
        "/var/lib/pass-vault-tampered.img",
        &tampered,
        0o600,
        true,
        true,
    )?;
    let open_tampered = exec_cmd(
        page,
        &[
            "cryptsetup",
            "open",
            "/var/lib/pass-vault-tampered.img",
            "tamperedvault",
            "--key-file",
            "-",
        ],
        stdin_ok,
    )?;
    check(
        open_tampered.status != 0,
        format!("tampered LUKS2 keyslot must be rejected: {open_tampered:?}"),
    )?;
    check(
        exec_cmd(page, &["stat", "/dev/mapper/tamperedvault"], sudo.clone())?.status != 0,
        "/dev/mapper/tamperedvault must not exist after tampered open",
    )?;

    // 5. Verify direct `/etc/{crypttab,fstab}` appends return EROFS on strict RO `/etc`, then
    //    supply them via a dual-signed `confext` DDI (`vault-boot`, merged live via
    //    `systemd-confext refresh` AND staged in `os-custom.conf.extra.d/` for Stage 1 `/.extra/`).
    let ro_ct = exec_cmd(
        page,
        &["sh", "-c", "printf '# nope\\n' >> /etc/crypttab"],
        sudo.clone(),
    )?;
    check(
        ro_ct.status != 0,
        format!("direct append to strict RO /etc/crypttab must fail: {ro_ct:?}"),
    )?;

    let fstab_list = parse_json(
        &exec_cmd_ok(
            page,
            &["findmnt", "--fstab", "--list", "-J"],
            ExecOpts::default(),
        )?
        .stdout,
        "findmnt --fstab",
    )?;
    check(
        fstab_list["filesystems"].as_array().is_some_and(|fs| {
            fs.iter().any(|f| f["target"] == "/") && fs.iter().any(|f| f["target"] == "/tmp")
        }),
        format!("expected / and /tmp in /etc/fstab: {fstab_list}"),
    )?;

    let pub_key = crate::e2e::common::enroll_local_publisher_pin_and_reboot(
        page,
        url,
        "/var/tmp/vault-boot-pub.key",
        "e2e-vault-boot-key",
        "org:personal-0",
    )?;
    exec_cmd_ok(
        page,
        &[
            "sh",
            "-c",
            concat!(
                "rm -rf /var/tmp/vault-confext-src && ",
                "mkdir -p /var/tmp/vault-confext-src/etc/cryptsetup-keys.d ",
                "/var/tmp/fstab-auto /var/tmp/fstab-manual /var/tmp/fstab-netdev /var/tmp/fstab-broken-nofail && ",
                "cp /var/lib/vault.key /var/tmp/vault-confext-src/etc/cryptsetup-keys.d/vault.key && ",
                "chmod 700 /var/tmp/vault-confext-src/etc/cryptsetup-keys.d && ",
                "chmod 600 /var/tmp/vault-confext-src/etc/cryptsetup-keys.d/vault.key && ",
                "cat /etc/crypttab > /var/tmp/vault-confext-src/etc/crypttab && ",
                "printf 'vault /var/lib/vault.img /etc/cryptsetup-keys.d/vault.key luks\\n' >> /var/tmp/vault-confext-src/etc/crypttab && ",
                "chmod 600 /var/tmp/vault-confext-src/etc/crypttab && ",
                "cat /etc/fstab > /var/tmp/vault-confext-src/etc/fstab && ",
                "printf 'tmpfs /var/tmp/fstab-auto tmpfs rw,nosuid,nodev 0 0\\n' >> /var/tmp/vault-confext-src/etc/fstab && ",
                "printf 'tmpfs /var/tmp/fstab-manual tmpfs rw,noauto 0 0\\n' >> /var/tmp/vault-confext-src/etc/fstab && ",
                "printf 'tmpfs /var/tmp/fstab-netdev tmpfs rw,_netdev 0 0\\n' >> /var/tmp/vault-confext-src/etc/fstab && ",
                "printf 'bogus /var/tmp/fstab-broken-nofail bogusfs rw,nofail 0 0\\n' >> /var/tmp/vault-confext-src/etc/fstab && ",
                "chmod 644 /var/tmp/vault-confext-src/etc/fstab"
            ),
        ],
        sudo.clone(),
    )?;
    let _ = crate::e2e::common::build_signed_confext(
        page,
        "/var/tmp/vault-confext-src",
        "vault-boot",
        "1.0.0",
        &pub_key,
        None,
        true,
        Some("os-custom.conf"),
    )?;
    exec_cmd_ok(page, &["systemd-confext", "refresh", "--json"], sudo.clone())?;

    exec_cmd_ok(page, &["mount", "-a", "-O", "no_netdev"], sudo.clone())?;
    let auto_mnt = parse_json(
        &exec_cmd_ok(
            page,
            &["findmnt", "-M", "/var/tmp/fstab-auto", "-J"],
            ExecOpts::default(),
        )?
        .stdout,
        "findmnt auto",
    )?;
    check(
        auto_mnt["filesystems"][0]["fstype"] == "tmpfs",
        format!("expected /var/tmp/fstab-auto tmpfs: {auto_mnt}"),
    )?;
    for unmounted in [
        "/var/tmp/fstab-manual",
        "/var/tmp/fstab-netdev",
        "/var/tmp/fstab-broken-nofail",
    ] {
        check(
            exec_cmd(page, &["findmnt", "-M", unmounted, "-J"], ExecOpts::default())?.status != 0,
            format!("{unmounted} should not be mounted by mount -a -O no_netdev"),
        )?;
    }

    exec_cmd_ok(page, &["mount", "-a", "-O", "_netdev"], sudo.clone())?;
    exec_cmd_ok(
        page,
        &["findmnt", "-M", "/var/tmp/fstab-netdev", "-J"],
        ExecOpts::default(),
    )?;
    check(
        exec_cmd(
            page,
            &["findmnt", "-M", "/var/tmp/fstab-manual", "-J"],
            ExecOpts::default(),
        )?
        .status
            != 0,
        "noauto must still be skipped by _netdev",
    )?;
    exec_cmd_ok(page, &["mount", "/var/tmp/fstab-manual"], sudo.clone())?;
    exec_cmd_ok(
        page,
        &["findmnt", "-M", "/var/tmp/fstab-manual", "-J"],
        ExecOpts::default(),
    )?;

    // Negative check: raw `\0asm` bytes without a JSON `WasmKernelDescriptor` fail closed
    // (`kernel_valid: false` in bootctl and ENOEXEC in Stage 1).
    exec_cmd_ok(
        page,
        &[
            "sh",
            "-c",
            "printf '\\000asm\\001\\000\\000\\000' > /boot/vmlinuz-custom-wasm",
        ],
        sudo.clone(),
    )?;
    exec_cmd_ok(
        page,
        &[
            "bootctl",
            "add",
            "os-custom",
            "--title",
            "Custom WASM Kernel",
            "--linux",
            "/vmlinuz-custom-wasm",
            "--version",
            "3.0.0",
            "--options",
            "root=cowfs:UUID=auto ro custom_kernel=1",
        ],
        sudo.clone(),
    )?;
    let raw_list = parse_json(
        &exec_cmd_ok(page, &["bootctl", "list", "--json"], ExecOpts::default())?.stdout,
        "bootctl list after raw wasm kernel",
    )?;
    let raw_custom = raw_list["entries"]
        .as_array()
        .and_then(|arr| arr.iter().find(|e| e["id"] == "os-custom.conf"))
        .cloned()
        .unwrap_or_default();
    check(
        raw_custom["kernel_valid"] == false,
        format!("raw \\0asm kernel must fail closed (kernel_valid=false): {raw_custom}"),
    )?;

    // Install a valid JSON `WasmKernelDescriptor` (and detached `.sig` if present) + oneshot + timeout 3.
    exec_cmd_ok(
        page,
        &[
            "sh",
            "-c",
            "cp /boot/vmlinuz-os-wasm /boot/vmlinuz-custom-wasm && if [ -f /boot/vmlinuz-os-wasm.sig ]; then cp /boot/vmlinuz-os-wasm.sig /boot/vmlinuz-custom-wasm.sig; fi",
        ],
        sudo.clone(),
    )?;
    let valid_list = parse_json(
        &exec_cmd_ok(page, &["bootctl", "list", "--json"], ExecOpts::default())?.stdout,
        "bootctl list after valid json kernel descriptor",
    )?;
    let valid_custom = valid_list["entries"]
        .as_array()
        .and_then(|arr| arr.iter().find(|e| e["id"] == "os-custom.conf"))
        .cloned()
        .unwrap_or_default();
    check(
        valid_custom["kernel_valid"] == true,
        format!("valid JSON WasmKernelDescriptor must report kernel_valid=true: {valid_custom}"),
    )?;
    exec_cmd_ok(
        page,
        &["bootctl", "set-oneshot", "os-custom.conf"],
        sudo.clone(),
    )?;
    exec_cmd_ok(page, &["bootctl", "set-timeout", "3"], sudo.clone())?;

    // Check Settings -> System before reload.
    page.evaluate_async("window.os.openSettings('system')")?;
    let sframe = settings_frame(page)?;
    sframe.click_selector("#settings-tab-system")?;
    sframe.wait_for(
        READY,
        POLL,
        r#"document.querySelector('#settings-tab-system')?.getAttribute('aria-selected') === 'true' && document.querySelector('[data-view="system"]')?.hidden === false"#,
    )?;
    wait_frame_contains(&sframe, "[data-boot-cmdline]", "root=cowfs:UUID=")?;
    wait_frame_contains(&sframe, "[data-boot-timeout-badge]", "timeout: 3s")?;
    wait_frame_contains(&sframe, "[data-boot-entries-list]", "os-local.conf")?;
    wait_frame_contains(&sframe, "[data-boot-entries-list]", "Custom WASM Kernel")?;
    wait_frame_contains(&sframe, "[data-boot-entries-list]", "One-Shot")?;
    wait_frame_contains(&sframe, "[data-boot-fstab-list]", "/")?;

    // 6. Clean reload: Stage 1 consumes oneshot, auto-unlocks /etc/crypttab, and PID 1 auto-mounts /etc/fstab!
    page.evaluate_async("window.os.closeCleanRoot()")?;
    page.reload()?;
    wait_for_desktop_ready(page)?;

    let post_cmdline = exec_cmd_ok(page, &["cat", "/proc/cmdline"], ExecOpts::default())?.stdout;
    check(
        post_cmdline.contains("custom_kernel=1"),
        format!("oneshot cmdline missing custom_kernel=1: {post_cmdline:?}"),
    )?;
    let post_status = parse_json(
        &exec_cmd_ok(page, &["bootctl", "status", "--json"], ExecOpts::default())?.stdout,
        "post-reload bootctl status",
    )?;
    check(
        post_status["active"]["entry_id"] == "os-custom.conf"
            && post_status["active"]["oneshot_used"] == true
            && post_status["active"]["linux"] == "/boot/vmlinuz-custom-wasm"
            && post_status["oneshot"].is_null(),
        format!("unexpected post-oneshot status: {post_status}"),
    )?;

    // /etc/crypttab auto-unlocked /dev/mapper/vault!
    let recovered = pread_bytes(page, "/dev/mapper/vault", 0, payload.len(), true)?;
    check(
        recovered == payload.as_bytes(),
        format!("Stage 1 crypttab auto-unlock payload mismatch: {recovered:?}"),
    )?;
    let post_crypt = parse_json(
        &exec_cmd_ok(
            page,
            &["cryptsetup", "status", "vault", "--json"],
            sudo.clone(),
        )?
        .stdout,
        "post-reload cryptsetup status",
    )?;
    check(
        post_crypt["active"] == true && post_crypt["mapping"]["type_name"] == "LUKS2",
        format!("unexpected post-reload cryptsetup status: {post_crypt}"),
    )?;

    // /etc/fstab (from signed confext) auto-mounted /var/tmp/fstab-auto while leaving noauto, _netdev, and broken nofail unmounted.
    let reboot_auto = parse_json(
        &exec_cmd_ok(
            page,
            &["findmnt", "-M", "/var/tmp/fstab-auto", "-J"],
            ExecOpts::default(),
        )?
        .stdout,
        "post-reload findmnt auto",
    )?;
    check(
        reboot_auto["filesystems"][0]["fstype"] == "tmpfs",
        format!("expected /var/tmp/fstab-auto tmpfs after reload: {reboot_auto}"),
    )?;
    for unmounted in [
        "/var/tmp/fstab-manual",
        "/var/tmp/fstab-netdev",
        "/var/tmp/fstab-broken-nofail",
    ] {
        check(
            exec_cmd(page, &["findmnt", "-M", unmounted, "-J"], ExecOpts::default())?.status != 0,
            format!("{unmounted} should remain unmounted after reload"),
        )?;
    }

    // 7. Settings Boot & Crypt UI controls (Unlocked vault, Set Default, Save Timeout, Boot Once / Clear One-Shot).
    page.evaluate_async("window.os.openSettings('system')")?;
    let sframe = settings_frame(page)?;
    sframe.click_selector("#settings-tab-system")?;
    sframe.wait_for(
        READY,
        POLL,
        r#"document.querySelector('#settings-tab-system')?.getAttribute('aria-selected') === 'true' && document.querySelector('[data-view="system"]')?.hidden === false"#,
    )?;
    wait_frame_contains(&sframe, "[data-boot-crypt-list]", "/dev/mapper/vault")?;
    wait_frame_contains(&sframe, "[data-boot-crypt-list]", "Unlocked")?;
    let click_boot_set_default_settled = |selector: &str| -> Result<()> {
        let deadline = Instant::now() + READY;
        let visible_pred = format!(
            r#"(() => {{
                const e = document.querySelector({sel});
                if (!e || !e.isConnected) return false;
                const r = e.getBoundingClientRect();
                return r.width > 0 && r.height > 0;
            }})()"#,
            sel = json!(selector)
        );
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(CdpError::Timeout(format!(
                    "timed out waiting to click settled selector {selector}"
                )));
            }
            sframe.wait_for(remaining, POLL, &visible_pred)?;
            // Brief settle pause across Settings boot-list re-renders before clicking (`#1179`).
            thread::sleep(Duration::from_millis(50));
            match sframe.click_selector(selector) {
                Ok(()) => return Ok(()),
                Err(err) => {
                    let msg = err.to_string();
                    let transient = msg.contains("empty bounds")
                        || msg.contains("not found")
                        || msg.contains("no element")
                        || msg.contains("missing");
                    if transient && Instant::now() < deadline {
                        thread::sleep(POLL);
                        continue;
                    }
                    return Err(err);
                }
            }
        }
    };
    click_boot_set_default_settled(r#"[data-boot-set-default="local:os-custom.conf"]"#)?;
    wait_cmd_stdout_contains(page, &["cat", "/boot/loader/loader.conf"], "default os-custom.conf")?;

    click_boot_set_default_settled(r#"[data-boot-set-default="local:os-local.conf"]"#)?;
    sframe.wait_for(
        READY,
        POLL,
        r#"document.querySelector('[data-boot-set-default="local:os-local.conf"]') === null && document.querySelector('[data-boot-timeout-apply]')?.disabled === false"#,
    )?;
    wait_cmd_stdout_contains(page, &["cat", "/boot/loader/loader.conf"], "default os-local.conf")?;

    for (val, badge, conf_line) in [
        ("5", "timeout: 5s", "timeout 5"),
        ("menu-force", "timeout: menu-force", "timeout menu-force"),
        ("0", "timeout: 0s", "timeout 0"),
    ] {
        set_select_value(&sframe, "[data-boot-timeout-select]", val)?;
        sframe.click_selector("[data-boot-timeout-apply]")?;
        wait_frame_contains(&sframe, "[data-boot-timeout-badge]", badge)?;
        sframe.wait_for(
            READY,
            POLL,
            "document.querySelector('[data-boot-timeout-apply]')?.disabled === false",
        )?;
        wait_cmd_stdout_contains(page, &["cat", "/boot/loader/loader.conf"], conf_line)?;
    }

    sframe.click_selector(r#"[data-boot-set-oneshot="local:os-custom.conf"]"#)?;
    wait_frame_contains(&sframe, "[data-boot-entries-list]", "One-Shot")?;
    wait_cmd_stdout_contains(page, &["cat", "/boot/loader/oneshot"], "os-custom.conf")?;
    sframe.click_selector(r#"[data-boot-set-oneshot=""]"#)?;
    wait_frame_not_contains(&sframe, "[data-boot-entries-list]", "One-Shot")?;
    check(
        exec_cmd(page, &["stat", "/boot/loader/oneshot"], ExecOpts::default())?.status != 0,
        "Clear One-Shot must remove /boot/loader/oneshot",
    )?;

    // 8. Stage 0 failure guard (volume_missing -> Boot Local OS recovery).
    page.evaluate_async("window.os.closeCleanRoot()")?;
    page.navigate(&format!(
        "{url}/?cmdline=root%3Dcowfs%3AUUID%3Ddoes-not-exist-128%20rw%20os.usr%3Dcurrent%20init%3D%2Fusr%2Fbin%2Finit"
    ))?;
    wait_visible(page, "[data-stage0-menu]")?;
    wait_visible(page, r#"[data-stage0-failure="volume_missing"]"#)?;
    page.click_selector("[data-stage0-boot-local]")?;
    page.wait_for(
        READY,
        POLL,
        "document.querySelector('[data-stage0-menu]') === null",
    )?;
    wait_for_desktop_ready(page)?;
    no_exceptions(page)?;

    // 9. /console.html Stage 0 keyboard menu (ArrowDown, ArrowUp, d, e live edit, Enter reboot, Esc close).
    let dist_dir = resolve_dist_dir(ctx)?;
    let work = TempDir::new("os-e2e-stage0-kbd")?;
    let bundle_dir = work.path().join("bundle");
    let rel = build_signed_release_v2_with_options(
        &dist_dir,
        &bundle_dir,
        "stage0-menu",
        None,
        &[],
        &[],
        [73u8; 32],
    )?;
    let server = StaticServer::start_release_v2(
        &dist_dir,
        &bundle_dir,
        &rel.release_id,
        rel.trust_json.clone(),
    )?;
    let s0_origin = server.url();

    let kbd_ctx = ctx.browser.new_context()?;
    let kbd_page = kbd_ctx.new_page()?;
    install_release_v2(&kbd_page, &s0_origin, &rel.release_id)?;

    let boot1 = boot_standalone_console(&kbd_page, &format!("{s0_origin}/console.html?standalone=1"))?;
    check(
        boot1["error"].is_null() && boot1["status"]["stage"] == "stage2",
        format!("standalone /console.html boot1 failed: {boot1}"),
    )?;

    let prep = kbd_page.evaluate_async(
        r#"(async () => {
            const c = window.osStandaloneConsole;
            const hasSig = await c.exec("test -f /boot/vmlinuz-os-wasm.sig");
            const hasInitrdSig = await c.exec("test -f /boot/initramfs-os.img.sig");
            const initrdText = await c.readText('/boot/initramfs-os.img');
            // Negative B2 checks: custom kernel WITHOUT .sig and TAMPERED custom kernel with copied .sig
            const mkUnsigned = await c.exec("sudo cp /boot/vmlinuz-os-wasm /boot/vmlinuz-unsigned-wasm");
            const addUnsigned = await c.exec("sudo bootctl add os-unsigned --title 'Unsigned Kernel' --linux /vmlinuz-unsigned-wasm --version 3.1.0 --options 'root=cowfs:UUID=auto rw unsigned_kernel=1'");
            const mkTampered = await c.exec("sudo sh -c 'cp /boot/vmlinuz-os-wasm /boot/vmlinuz-tampered-wasm && printf \" \" >> /boot/vmlinuz-tampered-wasm && cp /boot/vmlinuz-os-wasm.sig /boot/vmlinuz-tampered-wasm.sig'");
            const addTampered = await c.exec("sudo bootctl add os-tampered --title 'Tampered Kernel' --linux /vmlinuz-tampered-wasm --version 3.1.0 --options 'root=cowfs:UUID=auto rw tampered_kernel=1'");
            // Positive B2 check: copy BOTH vmlinuz-os-wasm AND its .sig sidecar (and initramfs-os.img + .sig if copied)
            const mk = await c.exec("sudo cp /boot/vmlinuz-os-wasm /boot/vmlinuz-alt-wasm && sudo cp /boot/vmlinuz-os-wasm.sig /boot/vmlinuz-alt-wasm.sig && sudo cp /boot/initramfs-os.img /boot/initramfs-alt.img && sudo cp /boot/initramfs-os.img.sig /boot/initramfs-alt.img.sig");
            const add = await c.exec("sudo bootctl add os-alt --title 'Alt Stage0 Kernel' --linux /vmlinuz-alt-wasm --initrd /initramfs-alt.img --version 3.1.0 --options 'root=cowfs:UUID=auto rw alt_entry=1'");
            await c.syncFs();
            return { hasSig, hasInitrdSig, initrdText, mkUnsigned, addUnsigned, mkTampered, addTampered, mk, add };
        })()"#,
    )?;
    for key in [
        "hasSig",
        "hasInitrdSig",
        "mkUnsigned",
        "addUnsigned",
        "mkTampered",
        "addTampered",
        "mk",
        "add",
    ] {
        check(
            prep[key]["code"] == 0,
            format!("console stage0 prep {key} failed: {prep}"),
        )?;
    }
    let initrd_desc: Value = parse_json(
        prep["initrdText"].as_str().unwrap_or_default(),
        "ESP initramfs-os.img descriptor",
    )?;
    check(
        initrd_desc["kind"] == "os.wasm.initramfs"
            && initrd_desc["sha384"]
                .as_str()
                .is_some_and(|s| s.len() == 96 && s != abi::boot::EMPTY_SHA384),
        format!("ESP initramfs-os.img must carry real release.initramfs digest: {initrd_desc}"),
    )?;

    // Negative B2 checks on standalone boot: unsigned & tampered kernel descriptors MUST fail closed into stage1_recovery!
    let neg_unsigned = kbd_page.evaluate_async(
        "window.osStandaloneConsole.rebootWithBootEntry('os-unsigned.conf')",
    )?;
    check(
        neg_unsigned["status"]["stage"] == "stage1_recovery",
        format!("unsigned custom kernel descriptor MUST NOT boot (expected stage1_recovery): {neg_unsigned}"),
    )?;
    let neg_tampered = kbd_page.evaluate_async(
        "window.osStandaloneConsole.rebootWithBootEntry('os-tampered.conf')",
    )?;
    check(
        neg_tampered["status"]["stage"] == "stage1_recovery",
        format!("tampered custom kernel descriptor MUST NOT boot (expected stage1_recovery): {neg_tampered}"),
    )?;
    // Recover back to valid signed default entry, clean up negative entries so keyboard index order is deterministic, and set menu-force.
    let recovered_local = kbd_page.evaluate_async(
        "window.osStandaloneConsole.rebootWithBootEntry('os-local.conf')",
    )?;
    check(
        recovered_local["status"]["stage"] == "stage2",
        format!("recovery reboot into signed os-local.conf failed: {recovered_local}"),
    )?;
    let prep_menu = kbd_page.evaluate_async(
        r#"(async () => {
            const c = window.osStandaloneConsole;
            const rm1 = await c.exec("sudo bootctl remove os-unsigned");
            const rm2 = await c.exec("sudo bootctl remove os-tampered");
            const to = await c.exec('sudo bootctl set-timeout menu-force');
            await c.syncFs();
            return { rm1, rm2, to };
        })()"#,
    )?;
    for key in ["rm1", "rm2", "to"] {
        check(
            prep_menu[key]["code"] == 0,
            format!("console stage0 prep_menu {key} failed: {prep_menu}"),
        )?;
    }

    close_clean_standalone(&kbd_page)?;
    kbd_page.reload()?;
    let boot2 = wait_standalone_boot(&kbd_page)?;
    check(
        boot2["error"].is_null() && boot2["status"]["stage"] == "stage2",
        format!("standalone /console.html boot2 failed: {boot2}"),
    )?;

    wait_visible(&kbd_page, "[data-stage0-boot-menu]")?;
    kbd_page.wait_for(
        READY,
        POLL,
        r#"document.querySelector('[data-active-bls-entry]')?.getAttribute('data-active-bls-entry') === 'os-local.conf'
           && document.querySelector('[data-bls-entry-id="local:os-local.conf"]')?.getAttribute('data-bls-selected') === '1'"#,
    )?;

    // ArrowDown -> os-alt.conf, ArrowUp -> os-local.conf, ArrowDown -> os-alt.conf.
    kbd_page.press_key("ArrowDown", "ArrowDown", 40)?;
    kbd_page.wait_for(
        READY,
        POLL,
        r#"document.querySelector('[data-bls-entry-id="local:os-alt.conf"]')?.getAttribute('data-bls-selected') === '1'
           && document.querySelector('[data-bls-entry-id="local:os-local.conf"]')?.getAttribute('data-bls-selected') === '0'"#,
    )?;
    kbd_page.press_key("ArrowUp", "ArrowUp", 38)?;
    kbd_page.wait_for(
        READY,
        POLL,
        r#"document.querySelector('[data-bls-entry-id="local:os-local.conf"]')?.getAttribute('data-bls-selected') === '1'"#,
    )?;
    kbd_page.press_key("ArrowDown", "ArrowDown", 40)?;
    kbd_page.wait_for(
        READY,
        POLL,
        r#"document.querySelector('[data-bls-entry-id="local:os-alt.conf"]')?.getAttribute('data-bls-selected') === '1'"#,
    )?;

    // `d` sets selected entry as default in /boot/loader/loader.conf.
    kbd_page.press_key("d", "KeyD", 68)?;
    kbd_page.wait_for(
        READY,
        POLL,
        r#"(document.querySelector('[data-stage0-boot-menu]')?.textContent || '').includes('Default: local:os-alt.conf')"#,
    )?;
    let loader_text = kbd_page
        .evaluate_async("window.osStandaloneConsole.readText('/boot/loader/loader.conf')")?;
    check(
        loader_text
            .as_str()
            .is_some_and(|s| s.contains("default os-alt.conf")),
        format!("loader.conf missing default os-alt.conf: {loader_text}"),
    )?;

    // `setSelectedAsDefault` preserves selection on `local:os-alt.conf` via `preferredQualifiedId`
    // (`console-window.js`), so confirm `local:os-alt.conf` remains selected before pressing `e`!
    kbd_page.wait_for(
        READY,
        POLL,
        r#"document.querySelector('[data-bls-entry-id="local:os-alt.conf"]')?.getAttribute('data-bls-selected') === '1'"#,
    )?;
    kbd_page.press_key("e", "KeyE", 69)?;
    kbd_page.wait_for(
        READY,
        POLL,
        "document.activeElement?.matches?.('[data-boot-menu-cmdline]') === true",
    )?;
    kbd_page.fill_input(
        "[data-boot-menu-cmdline]",
        "root=cowfs:UUID=auto rw alt_entry=1 stage0_live_edit=42",
    )?;
    kbd_page.press_key("Enter", "Enter", 13)?;

    kbd_page.wait_for(
        READY,
        POLL,
        r#"document.querySelector('[data-stage0-boot-menu]') === null
           && document.querySelector('[data-active-bls-entry]')?.getAttribute('data-active-bls-entry') === 'os-alt.conf'"#,
    )?;
    let edited_cmdline = kbd_page
        .evaluate_async("window.osStandaloneConsole.readText('/proc/cmdline')")?;
    check(
        edited_cmdline.as_str().map(str::trim)
            == Some(
                "BOOT_IMAGE=/boot/vmlinuz-alt-wasm root=cowfs:UUID=auto rw alt_entry=1 stage0_live_edit=42",
            ),
        format!("unexpected live-edited /proc/cmdline: {edited_cmdline}"),
    )?;

    // Toolbar button re-opens menu; Escape closes it cleanly.
    kbd_page.click_selector(r#"[data-action="boot-menu"]"#)?;
    wait_visible(&kbd_page, "[data-stage0-boot-menu]")?;
    kbd_page.press_key("Escape", "Escape", 27)?;
    kbd_page.wait_for(
        READY,
        POLL,
        "document.querySelector('[data-stage0-boot-menu]') === null",
    )?;

    let _ = close_clean_standalone(&kbd_page);
    no_sw_page_exceptions(&kbd_page)?;

    // 10. Normal desktop (`boot_cowfs_root`) B2 check under signed Release v3:
    //     valid custom descriptor + `.sig` boots via oneshot; unsigned custom descriptor (no `.sig`)
    //     fails closed into Stage 0 menu (`not_bootable`) and recovers to signed `os-local.conf`.
    let desk_ctx = ctx.browser.new_context()?;
    let desk_page = desk_ctx.new_page()?;
    install_release_v2(&desk_page, &s0_origin, &rel.release_id)?;
    desk_page.navigate(&format!("{s0_origin}/"))?;
    wait_for_desktop_ready(&desk_page)?;
    exec_cmd_ok(
        &desk_page,
        &["test", "-f", "/boot/vmlinuz-os-wasm.sig"],
        ExecOpts::default(),
    )?;
    exec_cmd_ok(
        &desk_page,
        &["test", "-f", "/boot/initramfs-os.img.sig"],
        ExecOpts::default(),
    )?;
    exec_cmd_ok(
        &desk_page,
        &[
            "sh",
            "-c",
            "cp /boot/vmlinuz-os-wasm /boot/vmlinuz-custom-wasm && cp /boot/vmlinuz-os-wasm.sig /boot/vmlinuz-custom-wasm.sig && cp /boot/initramfs-os.img /boot/initramfs-custom.img && cp /boot/initramfs-os.img.sig /boot/initramfs-custom.img.sig && cp /boot/vmlinuz-os-wasm /boot/vmlinuz-unsigned-wasm",
        ],
        sudo.clone(),
    )?;
    exec_cmd_ok(
        &desk_page,
        &[
            "bootctl",
            "add",
            "os-custom",
            "--title",
            "Signed Custom Desktop Kernel",
            "--linux",
            "/vmlinuz-custom-wasm",
            "--initrd",
            "/initramfs-custom.img",
            "--version",
            "3.1.0",
            "--options",
            "root=cowfs:UUID=auto rw signed_custom=1",
        ],
        sudo.clone(),
    )?;
    exec_cmd_ok(
        &desk_page,
        &[
            "bootctl",
            "add",
            "os-unsigned",
            "--title",
            "Unsigned Desktop Kernel",
            "--linux",
            "/vmlinuz-unsigned-wasm",
            "--version",
            "3.1.0",
            "--options",
            "root=cowfs:UUID=auto rw unsigned_custom=1",
        ],
        sudo.clone(),
    )?;
    // Positive: signed custom entry + .sig boots to Stage 2 desktop.
    exec_cmd_ok(
        &desk_page,
        &["bootctl", "set-oneshot", "os-custom.conf"],
        sudo.clone(),
    )?;
    desk_page.evaluate_async("window.os.closeCleanRoot()")?;
    desk_page.reload()?;
    wait_for_desktop_ready(&desk_page)?;
    let signed_desk_status = parse_json(
        &exec_cmd_ok(
            &desk_page,
            &["bootctl", "status", "--json"],
            ExecOpts::default(),
        )?
        .stdout,
        "signed desktop post-oneshot status",
    )?;
    check(
        signed_desk_status["active"]["entry_id"] == "os-custom.conf"
            && signed_desk_status["active"]["linux"] == "/boot/vmlinuz-custom-wasm",
        format!("signed custom desktop kernel did not boot: {signed_desk_status}"),
    )?;
    // Negative: unsigned custom descriptor (NO .sig) MUST NOT boot; falls to Stage 0 menu and recovers via default os-local.conf.
    exec_cmd_ok(
        &desk_page,
        &["bootctl", "set-oneshot", "os-unsigned.conf"],
        sudo.clone(),
    )?;
    desk_page.evaluate_async("window.os.closeCleanRoot()")?;
    desk_page.reload()?;
    wait_visible(&desk_page, "[data-stage0-menu]")?;
    wait_visible(&desk_page, r#"[data-stage0-failure="not_bootable"]"#)?;
    desk_page.click_selector("[data-stage0-boot-local]")?;
    desk_page.wait_for(
        READY,
        POLL,
        "document.querySelector('[data-stage0-menu]') === null",
    )?;
    wait_for_desktop_ready(&desk_page)?;
    let recovered_desk_status = parse_json(
        &exec_cmd_ok(
            &desk_page,
            &["bootctl", "status", "--json"],
            ExecOpts::default(),
        )?
        .stdout,
        "recovered signed desktop status",
    )?;
    check(
        recovered_desk_status["active"]["entry_id"] == "os-local.conf",
        format!("expected recovery to os-local.conf after unsigned kernel rejection: {recovered_desk_status}"),
    )?;
    no_sw_page_exceptions(&desk_page)?;
    drop(server);
    Ok(())
}

// ============================================================================
// Suite 2: offline-boot-release
// ============================================================================

fn offline_boot_release(ctx: &SuiteContext<'_>) -> Result<()> {
    let dist_dir = resolve_dist_dir(ctx)?;
    let work = TempDir::new("os-e2e-offline-release")?;
    let bundle_dir = work.path().join("bundle");
    let key_seed = [71u8; 32];
    let rel_a = build_signed_release_v2_with_options(
        &dist_dir,
        &bundle_dir,
        "gen-a",
        Some(1),
        &[],
        &[],
        key_seed,
    )?;
    let bad_rel = derive_bad_stage1_init_release(&bundle_dir, &rel_a, key_seed)?;
    let rel_b = derive_sequenced_release(&bundle_dir, &rel_a, "gen-b", 2, key_seed)?;
    let rel_c = derive_sequenced_release(&bundle_dir, &rel_b, "gen-c", 3, key_seed)?;
    let rel_initramfs_id = |id: &str| -> Result<String> {
        let raw = fs::read(bundle_dir.join(format!("releases/{id}/manifest.json")))?;
        let val: Value =
            serde_json::from_slice(&raw).map_err(|e| fail(format!("parse manifest {id}: {e}")))?;
        val["initramfs"]
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| fail(format!("release {id} missing initramfs")))
    };
    let initramfs_a = rel_initramfs_id(&rel_a.release_id)?;
    let initramfs_b = rel_initramfs_id(&rel_b.release_id)?;
    let initramfs_c = rel_initramfs_id(&rel_c.release_id)?;
    check(
        rel_a.release_id != rel_b.release_id
            && rel_b.release_id != rel_c.release_id
            && rel_a.release_id != bad_rel.release_id
            && initramfs_a != initramfs_b
            && initramfs_b != initramfs_c,
        "derived releases must have distinct IDs and genuinely distinct initramfs digests",
    )?;

    // --- Phase 1: B-01..03 & B-08 zero-network offline /console.html boot + persistence ---
    {
        let rel = &rel_a;
        let server = StaticServer::start_release_v2(
            &dist_dir,
            &bundle_dir,
            &rel.release_id,
            rel.trust_json.clone(),
        )?;
        let origin = server.url();

        // Dedicated disk-backed profile avoids Chromium's RAM-capped incognito quota.
        let browser = Browser::launch(BrowserConfig::default())?;
        let page = browser.new_default_page()?;
        let inst = install_release_v2(&page, &origin, &rel.release_id)?;
        check(
            inst["releaseId"] == rel.release_id
                && inst["active"] == rel.release_id
                && inst["pinnedBlobs"].as_u64().unwrap_or(0) > 0,
            format!("unexpected Release v2 install result: {inst}"),
        )?;

        // Sever network completely: clear cookies and shut down the loopback HTTP server so
        // outbound network access is physically impossible (ECONNREFUSED on any uncached fetch).
        page.clear_cookies()?;
        drop(server);

        let boot1 = boot_standalone_console(&page, &format!("{origin}/console.html"))?;
        // Phase 4 Amutable root seeding commits RootTemplate + layout stamp + @var/@home/@root
        // subvolumes (base_epoch == 5 vs Phase 3's 1); assert >= 1 here and verify strict
        // monotonicity across suspend flush, sync, and cold reload below.
        let boot1_base_epoch = boot1["status"]["mounted_root"]["base_epoch"]
            .as_u64()
            .unwrap_or(0);
        check(
            boot1["error"].is_null()
                && boot1["status"]["stage"] == "stage2"
                && boot1["releaseId"] == rel.release_id
                && boot1["status"]["mounted_root"]["first_boot_seeded"] == true
                && boot1_base_epoch >= 1
                && boot1["bootProfile"]["root"]["cow_fs"]["volume_uuid"]
                    == boot1["status"]["mounted_root"]["volume_uuid"]
                && boot1["pagerStats"]["totalNetworkFetches"] == 0
                && boot1["status"]["pid1"]["pid"] == 1
                && boot1["status"]["pid1"]["path"] == "/usr/bin/init"
                && boot1["status"]["stage1_reclaimed_entries"]
                    .as_u64()
                    .unwrap_or(0)
                    > 0
                && boot1["status"]["stage1_tmpfs_dropped"] == true,
            format!("unexpected offline boot1: {boot1}"),
        )?;

        let cproc = &boot1["status"]["console_proc"];
        check(
            cproc["pid"].as_u64().unwrap_or(0) > 1
                && cproc["ppid"] == 1
                && cproc["uid"] == 0
                && cproc["user"] == "root"
                && cproc["tty"] == "/dev/pts/0",
            format!("unexpected console_proc: {cproc}"),
        )?;

        let inspect = evaluate_long_async(
            &page,
            Duration::from_secs(90),
            r#"(async () => {
                const c = window.osStandaloneConsole;
                const shadowSt = await c.stat('/etc/shadow', false);
                const sudoersSt = await c.stat('/etc/sudoers', false);
                const passwdText = await c.readText('/etc/passwd');
                const shadowText = await c.readText('/etc/shadow', { sudo: true });
                const sudoersText = await c.readText('/etc/sudoers', { sudo: true });
                let motdWriteErrno = null;
                try { await c.writeFile('/etc/motd', 'denied\n', 0o644); } catch (e) { motdWriteErrno = e.errno ?? e.message; }
                let motdSudoWriteErrno = null;
                try { await c.writeFile('/etc/motd', 'denied-sudo\n', 0o644, { sudo: true }); } catch (e) { motdSudoWriteErrno = e.errno ?? e.message; }
                let legacyHomeUserErrno = null;
                try { await c.stat('/home/user', false); } catch (e) { legacyHomeUserErrno = e.errno ?? e.message; }

                const rootDirSt = await c.stat('/root', false);
                const sfRoot = await c.statfs('/');
                const mounts = await c.readText('/proc/mounts');
                const mountinfo = await c.readText('/proc/self/mountinfo');
                const devEntries = await c.readdir('/dev');
                const runRoot = JSON.parse(await c.readText('/run/os/root'));
                const runProfile = JSON.parse(await c.readText('/run/os/boot-profile.json'));
                const bootHealthyText = await c.readText('/run/os/boot-healthy');

                await c.writeFile('/home/notes.txt', 'persisted across offline reboot\n', 0o644);
                const suspendHead = await c.flushForSuspend();
                await c.writeFile('/home/after-suspend.txt', 'writable-after-bfcache\n', 0o644);
                const syncedHead = await c.syncFs();

                let markerErrno = null;
                try { await c.stat('/initramfs_marker', false); } catch (e) { markerErrno = e.errno ?? e.message; }
                let nonPid1Errno = null;
                try { await c.switchRootAttempt(99, '/sysroot', '/usr/bin/init'); } catch (e) { nonPid1Errno = e.errno ?? e.message; }
                let cowfsRootErrno = null;
                try { await c.switchRootAttempt(1, '/sysroot', '/usr/bin/init'); } catch (e) { cowfsRootErrno = e.errno ?? e.message; }

                const uname = await c.exec('uname');
                const idOut = await c.exec('id');
                const fsck = await c.exec('sudo cowfsck /dev/vd0');
                return {
                    shadowMode: shadowSt.mode & 0o7777,
                    shadowUid: shadowSt.uid,
                    shadowGid: shadowSt.gid,
                    passwdText,
                    shadowText,
                    sudoersMode: sudoersSt.mode & 0o7777,
                    sudoersUid: sudoersSt.uid,
                    sudoersGid: sudoersSt.gid,
                    motdWriteErrno,
                    motdSudoWriteErrno,
                    legacyHomeUserErrno,
                    sudoersText,
                    rootDirMode: rootDirSt.mode & 0o7777,
                    rootDirUid: rootDirSt.uid,
                    rootDirGid: rootDirSt.gid,
                    rootMagic: sfRoot.f_type,
                    mounts,
                    mountinfo,
                    devEntries,
                    runRoot,
                    runProfile,
                    bootHealthyText,
                    suspendEpoch: suspendHead?.epoch ?? 0,
                    syncedEpoch: syncedHead.epoch,
                    markerErrno,
                    nonPid1Errno,
                    cowfsRootErrno,
                    uname,
                    idOut,
                    fsck,
                };
            })()"#,
        )?;

        let vol_uuid = &boot1["status"]["mounted_root"]["volume_uuid"];
        let mounts = inspect["mounts"].as_str().unwrap_or_default();
        let mountinfo = inspect["mountinfo"].as_str().unwrap_or_default();
        let dev: Vec<&str> = inspect["devEntries"]
            .as_array()
            .map(|a| a.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();

        check(
            inspect["shadowMode"] == 0o600
                && inspect["shadowUid"] == 0
                && inspect["shadowGid"] == 0
                && inspect["passwdText"]
                    .as_str()
                    .is_some_and(|s| s.contains("root:x:0:0:") && !s.contains("user:x:1000:"))
                && inspect["shadowText"]
                    .as_str()
                    .is_some_and(|s| s.contains("root::0:0:99999:7:::") && !s.contains("\nuser:"))
                && inspect["sudoersMode"] == 0o440
                && inspect["sudoersUid"] == 0
                && inspect["sudoersGid"] == 0
                && inspect["motdWriteErrno"] == "EROFS"
                && inspect["motdSudoWriteErrno"] == "EROFS"
                && inspect["legacyHomeUserErrno"] == "ENOENT"
                && inspect["sudoersText"]
                    .as_str()
                    .is_some_and(|s| s.contains("%wheel ALL=(ALL:ALL) NOPASSWD: ALL"))
                && inspect["bootHealthyText"]
                    .as_str()
                    .is_some_and(|s| s.contains("healthy"))
                && inspect["suspendEpoch"].as_u64().unwrap_or(0) > boot1_base_epoch
                && inspect["syncedEpoch"].as_u64().unwrap_or(0)
                    > inspect["suspendEpoch"].as_u64().unwrap_or(0)
                && inspect["rootDirMode"] == 0o700
                && inspect["rootDirUid"] == 0
                && inspect["rootDirGid"] == 0
                && inspect["rootMagic"] == 0x4f53_4357u64
                && mounts.contains(" / cowfs ")
                && mounts.contains(" /usr image ro,nodev")
                && mounts.contains(" /tmp tmpfs ")
                && !mountinfo.contains("initramfs-usr")
                && dev.contains(&"vd0")
                && dev.contains(&"null")
                && !dev.contains(&"archive")
                && !dev.contains(&"media")
                && !dev.contains(&"snd")
                && &inspect["runRoot"]["volume_uuid"] == vol_uuid
                && &inspect["runProfile"]["root"]["cow_fs"]["volume_uuid"] == vol_uuid
                && inspect["markerErrno"] == "ENOENT"
                && inspect["nonPid1Errno"] == "EPERM"
                && inspect["cowfsRootErrno"] == "EINVAL"
                && inspect["uname"]["code"] == 0
                && inspect["idOut"]["code"] == 0
                && inspect["idOut"]["output"]
                    .as_str()
                    .is_some_and(|s| s.contains("uid=0(root)"))
                && inspect["fsck"]["code"] == 0,
            format!("B-02/03/08 invariants failed: {inspect}"),
        )?;

        let closed = close_clean_standalone(&page)?;
        check(
            closed["retained"] == true && closed["pruned"] == false,
            format!("unexpected closeClean: {closed}"),
        )?;

        // Cold offline reload preserves edits without re-seeding.
        page.reload()?;
        let boot2 = wait_standalone_boot(&page)?;
        check(
            boot2["error"].is_null()
                && boot2["status"]["stage"] == "stage2"
                && &boot2["status"]["mounted_root"]["volume_uuid"] == vol_uuid
                && boot2["status"]["mounted_root"]["first_boot_seeded"] == false
                && boot2["status"]["mounted_root"]["base_epoch"]
                    .as_u64()
                    .unwrap_or(0)
                    >= inspect["syncedEpoch"].as_u64().unwrap_or(0),
            format!("unexpected offline boot2: {boot2}"),
        )?;
        let persisted = page.evaluate_async(
            r#"(async () => ({
                notes: await window.osStandaloneConsole.readText('/home/notes.txt'),
                after: await window.osStandaloneConsole.readText('/home/after-suspend.txt'),
            }))()"#,
        )?;
        check(
            persisted["notes"] == "persisted across offline reboot\n"
                && persisted["after"] == "writable-after-bfcache\n",
            format!("offline persistence mismatch: {persisted}"),
        )?;
        let _ = close_clean_standalone(&page);
        no_sw_page_exceptions(&page)?;
    }

    // --- Phase 2: WEB-R3-P1-02 broken valid-WASM Stage 1 /init exiting 1 -> stage1_recovery ---
    {
        let bad_srv = StaticServer::start_release_v2(
            &dist_dir,
            &bundle_dir,
            &bad_rel.release_id,
            bad_rel.trust_json.clone(),
        )?;
        let bad_origin = bad_srv.url();

        let browser = Browser::launch(BrowserConfig::default())?;
        let page = browser.new_default_page()?;
        install_release_v2(&page, &bad_origin, &bad_rel.release_id)?;

        page.navigate(&format!("{bad_origin}/"))?;
        page.wait_for(READY, POLL, "typeof window.os?.bootStatus === 'function'")?;
        check(
            page.evaluate("window.crossOriginIsolated")? == true,
            "expected crossOriginIsolated on signed desktop boot",
        )?;
        let status = page.evaluate_async("window.os.bootStatus()")?;
        check(
            status["stage"] == "stage1_recovery"
                && status["recovery"]["reason"]["kind"] == "stage1_init_failed"
                && status["boot_healthy"] == false,
            format!("WEB-R3-P1-02 broken /init did not trigger stage1_recovery: {status}"),
        )?;

        page.navigate(&format!("{bad_origin}/offline-boot.html"))?;
        page.wait_for(READY, POLL, "Boolean(window.osOffline?.installer)")?;
        let state = page.evaluate_async("window.osOffline.installer.getState()")?;
        check(
            state["active"] == bad_rel.release_id
                && state["activeBootVerified"] == false
                && state["generations"][&bad_rel.release_id]["healthy"] != true,
            format!("broken generation must not be marked healthy: {state}"),
        )?;
        drop(bad_srv);
    }

    // --- Phase 3: Release v3 upgrade + crash-before-healthy auto-rollback + dual-signed trust rotation ---
    {
        let mut trust_v1 = Trust::parse(&rel_a.raw_trust_bytes)
            .map_err(|e| fail(format!("parse trust_v1: {e}")))?;
        trust_v1.epoch = 1;
        trust_v1.min_release_seq = 1;
        let trust_v1_bytes = serde_json::to_vec(&trust_v1)
            .map_err(|e| fail(format!("serialize trust_v1: {e}")))?;
        let trust_v1_json: Value = serde_json::from_slice(&trust_v1_bytes)
            .map_err(|e| fail(format!("trust_v1 json: {e}")))?;

        let mut trust_v2 = trust_v1.clone();
        trust_v2.epoch = 2;
        trust_v2.min_release_seq = 1;
        let trust_v2_bytes = serde_json::to_vec(&trust_v2)
            .map_err(|e| fail(format!("serialize trust_v2: {e}")))?;
        let trust_v2_json: Value = serde_json::from_slice(&trust_v2_bytes)
            .map_err(|e| fail(format!("trust_v2 json: {e}")))?;
        let (rot_payload_bytes, rot_sig_bytes) = sign_trust_rotation(
            &trust_v1_bytes,
            &trust_v2_bytes,
            &rel_a.root_mldsa_seed,
            &rel_a.root_slh_sk,
        )
        .map_err(|e| fail(format!("sign_trust_rotation v1->v2: {e}")))?;
        let rot_sig_json: Value = serde_json::from_slice(&rot_sig_bytes)
            .map_err(|e| fail(format!("parse rot sig json: {e}")))?;

        let mut trust_v3 = trust_v2.clone();
        trust_v3.epoch = 3;
        trust_v3.min_release_seq = 1;
        let trust_v3_bytes = serde_json::to_vec(&trust_v3)
            .map_err(|e| fail(format!("serialize trust_v3: {e}")))?;
        let trust_v3_json: Value = serde_json::from_slice(&trust_v3_bytes)
            .map_err(|e| fail(format!("trust_v3 json: {e}")))?;
        let (rot_payload_v3_bytes, rot_sig_v3_bytes) = sign_trust_rotation(
            &trust_v2_bytes,
            &trust_v3_bytes,
            &rel_a.root_mldsa_seed,
            &rel_a.root_slh_sk,
        )
        .map_err(|e| fail(format!("sign_trust_rotation v2->v3: {e}")))?;
        let rot_sig_v3_json: Value = serde_json::from_slice(&rot_sig_v3_bytes)
            .map_err(|e| fail(format!("parse rot v3 sig json: {e}")))?;

        let server = StaticServer::start_release_v2(
            &dist_dir,
            &bundle_dir,
            &rel_a.release_id,
            trust_v1_json.clone(),
        )?;
        let entries_body = |default_id: &str,
                            trust: &Value,
                            trust_raw: &[u8],
                            rotations: Option<Value>|
         -> Vec<u8> {
            let mut obj = json!({
                "format": "os.boot",
                "version": os_image::RELEASE_VERSION,
                "default": default_id,
                "protocol": os_image::PROTOCOL,
                "schema": os_image::SCHEMA,
                "trust": trust,
                "trust_b64": b64url_encode(trust_raw),
            });
            if let Some(rots) = rotations {
                obj["trust_rotations"] = rots;
            }
            obj.to_string().into_bytes()
        };
        server.set_route_override(
            "/boot/entries",
            200,
            "application/json; charset=utf-8",
            entries_body(&rel_a.release_id, &trust_v1_json, &trust_v1_bytes, None),
        );
        let origin = server.url();

        // Use a dedicated non-incognito disk-backed Chromium profile for multi-generation
        // upgrades so CacheStorage + OPFS for >= 2 releases stay well within origin quota
        // (Chromium incognito contexts cap storage in RAM).
        let browser_a = Browser::launch(BrowserConfig::default())?;
        let page = browser_a.new_default_page()?;

        // 1. Install generation A (seq 1) + verify Stage 1 check alone does NOT mark healthy.
        let inst_a = install_release_v2(&page, &origin, &rel_a.release_id)?;
        check(
            inst_a["active"] == rel_a.release_id && inst_a["activeBootVerified"] == false,
            format!("unexpected gen-a install: {inst_a}"),
        )?;

        let stage1_only = evaluate_long_async(
            &page,
            Duration::from_secs(90),
            r#"(async () => {
                const res = await window.osOffline.runStage1Check({ verifyAllBlobs: true, verifyCache: true });
                await window.osOffline.installer.abortOfflineBoot(res.releaseId);
                return res;
            })()"#,
        )?;
        check(
            stage1_only["status"] == "stage1-verified"
                && stage1_only["releaseId"] == rel_a.release_id
                && stage1_only["state"]["activeBootVerified"] == false
                && stage1_only["stage1"]["stage"] == 1
                && stage1_only["stage1"]["kind"] == "initramfs",
            format!("unexpected Stage 1 check result: {stage1_only}"),
        )?;

        // Boot generation A via /console.html -> PID 1 writes /run/os/boot-healthy -> marks A healthy!
        let boot_a = boot_standalone_console(&page, &format!("{origin}/console.html"))?;
        let state_a = page.evaluate_async(
            r#"(async () => {
                const c = window.osStandaloneConsole;
                const initrdA = JSON.parse(await c.readText('/boot/initramfs-os.img'));
                const hasInitrdSigA = await c.exec("test -f /boot/initramfs-os.img.sig");
                const addKeep = await c.exec("sudo bootctl add os-user-keep --title 'Keep User Entry' --linux /vmlinuz-os-wasm --version 1.0.0 --options 'root=cowfs:UUID=auto rw keep=1'");
                await c.syncFs();
                return {
                    href: location.href,
                    state: await c.installer.getState(),
                    initrdA,
                    hasInitrdSigA,
                    addKeep,
                };
            })()"#,
        )?;
        check(
            boot_a["error"].is_null()
                && boot_a["releaseId"] == rel_a.release_id
                && boot_a["status"]["stage"] == "stage2"
                && state_a["href"]
                    .as_str()
                    .is_some_and(|h| h.contains(&format!("/boot/releases/{}/assets/console.html", rel_a.release_id)))
                && state_a["state"]["activeBootVerified"] == true
                && state_a["state"]["generations"][&rel_a.release_id]["healthy"] == true
                && state_a["state"]["trustRoot"]["minReleaseSeq"] == 1
                && state_a["initrdA"]["sha384"] == initramfs_a
                && state_a["hasInitrdSigA"]["code"] == 0
                && state_a["addKeep"]["code"] == 0,
            format!("gen-a boot failed to mark healthy: boot={boot_a} state={state_a}"),
        )?;
        let _ = close_clean_standalone(&page);

        // 2. Upgrade to generation B (seq 2, genuinely DIFFERENT initramfs & kernel descriptors!):
        //    dual-signed trust rotation advances epoch 1 -> 2, ratcheting minReleaseSeq = 2,
        //    and boots cleanly against Release A's existing ESP (F3) while preserving os-user-keep.conf!
        server.set_active_release(&rel_b.release_id, trust_v2_json.clone());
        server.set_route_override(
            "/boot/entries",
            200,
            "application/json; charset=utf-8",
            entries_body(
                &rel_b.release_id,
                &trust_v2_json,
                &trust_v2_bytes,
                Some(json!([{
                    "payload_b64": b64url_encode(&rot_payload_bytes),
                    "signature": rot_sig_json,
                }])),
            ),
        );
        page.navigate(&format!("{origin}/offline-boot.html"))?;
        page.wait_for(READY, POLL, "Boolean(window.osOffline?.installer)")?;
        let state_b = evaluate_long_async(
            &page,
            Duration::from_secs(120),
            &format!(
                r#"(async () => {{
                    await window.osOffline.installer.install({id});
                    return window.osOffline.installer.getState();
                }})()"#,
                id = json!(rel_b.release_id)
            ),
        )?;
        check(
            state_b["active"] == rel_b.release_id
                && state_b["previous"] == rel_a.release_id
                && state_b["activeBootVerified"] == false
                && state_b["trustRoot"]["minReleaseSeq"] == 2,
            format!("unexpected state after installing gen-b: {state_b}"),
        )?;

        let boot_b = boot_standalone_console(&page, &format!("{origin}/console.html"))?;
        let state_b_live = page.evaluate_async(
            r#"(async () => {
                const c = window.osStandaloneConsole;
                const initrdB = JSON.parse(await c.readText('/boot/initramfs-os.img'));
                const hasInitrdSigB = await c.exec("test -f /boot/initramfs-os.img.sig");
                const keptEntry = await c.readText('/boot/loader/entries/os-user-keep.conf');
                return {
                    state: await c.installer.getState(),
                    initrdB,
                    hasInitrdSigB,
                    keptEntry,
                };
            })()"#,
        )?;
        check(
            boot_b["error"].is_null()
                && boot_b["releaseId"] == rel_b.release_id
                && boot_b["status"]["stage"] == "stage2"
                && state_b_live["state"]["active"] == rel_b.release_id
                && state_b_live["state"]["activeBootVerified"] == true
                && state_b_live["state"]["generations"][&rel_b.release_id]["healthy"] == true
                && state_b_live["initrdB"]["sha384"] == initramfs_b
                && state_b_live["hasInitrdSigB"]["code"] == 0
                && state_b_live["keptEntry"]
                    .as_str()
                    .is_some_and(|s| s.contains("Keep User Entry")),
            format!("F3 ESP upgrade to gen-b failed: boot={boot_b} live={state_b_live}"),
        )?;
        let _ = close_clean_standalone(&page);
        no_sw_page_exceptions(&page)?;
        drop(page);
        drop(browser_a);

        // 3. Fresh non-incognito disk-backed profile: boot healthy generation B (seq 2, trust
        //    epoch 2), install generation C (seq 3, distinct initramfs) via chained
        //    `[v1->v2, v2->v3]` rotation (also exercising H5 intermediate-head suffix
        //    resumption), sever network, simulate crash before PID 1 markBootHealthy ->
        //    auto-rollback to healthy generation B!
        server.set_route_override(
            "/boot/entries",
            200,
            "application/json; charset=utf-8",
            entries_body(&rel_b.release_id, &trust_v2_json, &trust_v2_bytes, None),
        );
        let browser_b = Browser::launch(BrowserConfig::default())?;
        let page = browser_b.new_default_page()?;
        let inst_b2 = install_release_v2(&page, &origin, &rel_b.release_id)?;
        check(
            inst_b2["active"] == rel_b.release_id && inst_b2["activeBootVerified"] == false,
            format!("unexpected gen-b fresh install: {inst_b2}"),
        )?;
        let boot_b2 = boot_standalone_console(&page, &format!("{origin}/console.html"))?;
        check(
            boot_b2["error"].is_null()
                && boot_b2["releaseId"] == rel_b.release_id
                && boot_b2["status"]["stage"] == "stage2",
            format!("gen-b fresh boot failed to mark healthy: {boot_b2}"),
        )?;
        let _ = close_clean_standalone(&page);

        server.set_active_release(&rel_c.release_id, trust_v3_json.clone());
        server.set_route_override(
            "/boot/entries",
            200,
            "application/json; charset=utf-8",
            entries_body(
                &rel_c.release_id,
                &trust_v3_json,
                &trust_v3_bytes,
                Some(json!([
                    {
                        "payload_b64": b64url_encode(&rot_payload_bytes),
                        "signature": rot_sig_json,
                    },
                    {
                        "payload_b64": b64url_encode(&rot_payload_v3_bytes),
                        "signature": rot_sig_v3_json,
                    },
                ])),
            ),
        );
        page.navigate(&format!("{origin}/offline-boot.html"))?;
        page.wait_for(READY, POLL, "Boolean(window.osOffline?.installer)")?;
        let state_c = evaluate_long_async(
            &page,
            Duration::from_secs(120),
            &format!(
                r#"(async () => {{
                    await window.osOffline.installer.install({id});
                    return window.osOffline.installer.getState();
                }})()"#,
                id = json!(rel_c.release_id)
            ),
        )?;
        check(
            state_c["active"] == rel_c.release_id
                && state_c["previous"] == rel_b.release_id
                && state_c["activeBootVerified"] == false
                && state_c["trustRoot"]["minReleaseSeq"] == 3,
            format!("unexpected state after installing gen-c: {state_c}"),
        )?;

        page.clear_cookies()?;
        drop(server);

        let crashed_c = evaluate_long_async(
            &page,
            Duration::from_secs(90),
            r#"(async () => {
                const res = await window.osOffline.runStage1Check({ verifyAllBlobs: true, verifyCache: true });
                await window.osOffline.installer.abortOfflineBoot(res.releaseId);
                return { releaseId: res.releaseId, state: await window.osOffline.installer.getState() };
            })()"#,
        )?;
        check(
            crashed_c["releaseId"] == rel_c.release_id
                && crashed_c["state"]["activeBootVerified"] == false
                && crashed_c["state"]["bootAttempts"].as_u64().unwrap_or(0) >= 1,
            format!("unexpected crashed_c state: {crashed_c}"),
        )?;

        // 4. Next offline navigation to /console.html auto-rolls back to healthy B (seq 2 < minReleaseSeq 3)!
        let rolled = boot_standalone_console(&page, &format!("{origin}/console.html"))?;
        let rolled_state = page.evaluate_async("window.osStandaloneConsole.installer.getState()")?;
        check(
            rolled["error"].is_null()
                && rolled["releaseId"] == rel_b.release_id
                && rolled["status"]["stage"] == "stage2"
                && rolled_state["active"] == rel_b.release_id
                && rolled_state["activeBootVerified"] == true
                && rolled_state["trustRoot"]["minReleaseSeq"] == 3,
            format!("authorized minReleaseSeq rollback to gen-b failed: boot={rolled} state={rolled_state}"),
        )?;

        // 5. Verify SW serves bounded 206 OPFS Range slice offline + F2-02 Cache Storage tamper fails 409!
        let first_blob = rolled_state["generations"][&rel_b.release_id]["blobs"][0]
            .as_str()
            .ok_or_else(|| fail(format!("missing blob in rolled_state: {rolled_state}")))?
            .to_owned();
        let range_check = page.evaluate_async(&format!(
            r#"(async () => {{
                const res = await fetch('/boot/blobs/' + {sha}, {{
                    headers: {{ Range: 'bytes=0-7', 'If-Range': '"' + {sha} + '"' }},
                }});
                const buf = new Uint8Array(await res.arrayBuffer());
                return {{ status: res.status, contentRange: res.headers.get('Content-Range'), len: buf.byteLength }};
            }})()"#,
            sha = json!(first_blob)
        ))?;
        check(
            range_check["status"] == 206
                && range_check["len"] == 8
                && range_check["contentRange"]
                    .as_str()
                    .is_some_and(|s| s.starts_with("bytes 0-7/")),
            format!("unexpected offline SW OPFS range response: {range_check}"),
        )?;

        // F2-02: tamper client_kernel_bg.wasm in Cache Storage -> SW refuses with 409!
        let tamper_status = page.evaluate_async(&format!(
            r#"(async () => {{
                const id = {id};
                const cache = await caches.open('os-release-v3:' + id);
                const bad = new Uint8Array([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0xff]);
                await cache.put('/boot/releases/' + id + '/assets/client_kernel_bg.wasm', new Response(bad, {{
                    status: 200,
                    headers: {{
                        'Content-Type': 'application/wasm',
                        'Cross-Origin-Opener-Policy': 'same-origin',
                        'Cross-Origin-Embedder-Policy': 'require-corp',
                        'Cross-Origin-Resource-Policy': 'same-origin',
                    }},
                }}));
                const swRes = await fetch('/boot/releases/' + id + '/assets/client_kernel_bg.wasm', {{ cache: 'no-store' }});
                return swRes.status;
            }})()"#,
            id = json!(rel_b.release_id)
        ))?;
        check(
            tamper_status == 409,
            format!("expected SW 409 on tampered Cache Storage wasm, got {tamper_status}"),
        )?;

        let _ = close_clean_standalone(&page);
        no_sw_page_exceptions(&page)?;
    }

    Ok(())
}

// ============================================================================
// Suite 3: cowfs-tools-offline
// ============================================================================

fn cowfs_tools_offline(ctx: &SuiteContext<'_>) -> Result<()> {
    let dist_dir = resolve_dist_dir(ctx)?;
    let work = TempDir::new("os-e2e-cowfs-tools")?;
    let bundle_dir = work.path().join("bundle");
    let rel = build_signed_release_v2_with_options(
        &dist_dir,
        &bundle_dir,
        "standalone",
        None,
        &[],
        &[],
        [79u8; 32],
    )?;
    let server = StaticServer::start_release_v2(
        &dist_dir,
        &bundle_dir,
        &rel.release_id,
        rel.trust_json.clone(),
    )?;
    let origin = server.url();

    // Install signed Release v2 into two isolated browser contexts, then shut down the loopback
    // HTTP server completely so BOTH offline phases run with zero possible network access.
    let bctx1 = ctx.browser.new_context()?;
    let page1 = bctx1.new_page()?;
    install_release_v2(&page1, &origin, &rel.release_id)?;
    bctx1.clear_cookies()?;

    let bctx2 = ctx.browser.new_context()?;
    let tab1 = bctx2.new_page()?;
    install_release_v2(&tab1, &origin, &rel.release_id)?;
    bctx2.clear_cookies()?;

    drop(server);

    // --- Phase 1: Offline OPFS WASI mkfs.cowfs / subvol / snapshot / fork / send|receive / archive / losetup / cowfsck ---
    {
        let page = page1;
        let boot = boot_standalone_console(&page, &format!("{origin}/console.html"))?;
        check(
            boot["error"].is_null() && boot["status"]["stage"] == "stage2",
            format!("cowfs-tools boot failed: {boot}"),
        )?;

        let res = evaluate_long_async(
            &page,
            Duration::from_secs(180),
            r#"(async () => {
                const c = window.osStandaloneConsole;
                const log = [];
                const run = async cmd => {
                    const r = await c.exec(cmd);
                    const entry = { cmd, code: r.code, output: r.output ?? '' };
                    log.push(entry);
                    return entry;
                };
                const must = async (label, fn) => {
                    try { return await fn(); }
                    catch (err) { throw new Error(label + ': ' + (err?.errno ?? err?.message ?? String(err)) + '\nlog=' + JSON.stringify(log)); }
                };

                const devEntries = await must('readdir /dev', () => c.readdir('/dev'));

                // Provision an unprivileged `homed` user (`cowuser`, uid 60010) so non-root EPERM
                // checks (`mkNonRoot`, `deniedStream`, `deniedArchive`, `loNonRoot`) exercise real
                // non-root privilege checks rather than Phase 4's default `root` console session.
                await must('write /var/tmp/cowuser.pw', () => c.writeFile('/var/tmp/cowuser.pw', 'cowfs-e2e-pass\n', 0o600));
                const homedKeygen = await run('homectl keygen --out /var/tmp/cowfs-e2e.key --label cowfs-e2e --force --json');
                const homedEnroll = await run('homectl enroll-signer /var/tmp/cowfs-e2e.key.pub.json --json');
                const homedCreate = await run('homectl create cowuser --storage=luks2 --uid 60010 --image-size-mib 4 --signer-key /var/tmp/cowfs-e2e.key --password-file /var/tmp/cowuser.pw --pbkdf-memory 47104 --pbkdf-force-iterations 1 --pbkdf-parallel 1 --activate --json');

                // C-02: mkfs.cowfs permissions, non-block refusal, mounted refusal, format, EEXIST, symlink, -f reformat.
                const mkNonRoot = await run("su -s /bin/sh cowuser -c 'mkfs.cowfs /dev/vd1'");
                const mkDir = await run('sudo mkfs.cowfs /tmp');
                const mkMounted = await run('sudo mkfs.cowfs /dev/vd0');
                const mkOk = await run('sudo mkfs.cowfs --label data-vol --json /dev/vd1');
                const mkExist = await run('sudo mkfs.cowfs /dev/vd1');
                const symlinkFormat = await run('ln -s /dev/vd1 /tmp/device-link && sudo mkfs.cowfs -f /tmp/device-link');
                const mkForce = await run('sudo mkfs.cowfs -f --label data-v2 --json /dev/vd1');

                // C-03: mount /dev/vd1, subvol create/list/delete, EBUSY guards, unmounting @ keeps sub1 alive.
                const mntPrep = await run('sudo mkdir -p /mnt/data /mnt/subdata /mnt/replica /mnt/pkg /mnt/fork1');
                const mntVd1 = await run('sudo mount -t cowfs /dev/vd1 /mnt/data');
                const svCreate = await run('sudo cowfs subvol create /mnt/data sub1');
                const svList = await run('cowfs subvol list --json /mnt/data');
                const heldExclusive = await run('sudo mount -t cowfs -o rw,excl /dev/vd1 /mnt/replica');
                const svDelRoot = await run('sudo cowfs subvol delete /mnt/data @');
                const mntSub1 = await run('sudo mount -t cowfs -o subvol=sub1 /dev/vd1 /mnt/subdata');
                const deniedStream = await run("su -s /bin/sh cowuser -c 'cowfs send -o /tmp/denied /mnt/subdata @'");
                const deniedArchive = await run("su -s /bin/sh cowuser -c 'cowfs send --archive -o /tmp/denied /mnt/subdata @'");
                const subWrite = await run('sudo sh -c "echo in-root > /mnt/data/root.txt && echo in-sub1 > /mnt/subdata/sub.txt"');
                const subCheck = await run('cat /mnt/data/root.txt && cat /mnt/subdata/sub.txt && test ! -e /mnt/data/sub.txt');
                const svDelSub1Busy = await run('sudo cowfs subvol delete /mnt/data sub1');
                const umntDataFirst = await run('sudo umount /mnt/data');
                const subStillAlive = await run('sudo sh -c "echo alive-after-root-umount > /mnt/subdata/alive.txt" && cat /mnt/subdata/sub.txt && cat /mnt/subdata/alive.txt');
                const umntSub1 = await run('sudo umount /mnt/subdata');
                const remntVd1 = await run('sudo mount -t cowfs /dev/vd1 /mnt/data');
                const svDelSub1 = await run('sudo cowfs subvol delete /mnt/data sub1');

                // Unattached volume:<id> fails ENODEV.
                const unattachedInfo = await run('cowfs info volume:nonexistent-vol');
                const unattachedSend = await run('sudo cowfs send volume:nonexistent-vol snapA');

                // C-04: Multi-block > 64 KiB payload + snapshots + atomic send + fork isolation + pinned RO refresh.
                const bigPayload = new Uint8Array(72 * 1024);
                for (let i = 0; i < bigPayload.length; i++) bigPayload[i] = ((i * 13) ^ (i >> 5) ^ (i >> 16)) & 0xff;
                await must('write /tmp/big.bin', () => c.writeFile('/tmp/big.bin', bigPayload, 0o644));
                const cpBig = await run('sudo cp /tmp/big.bin /mnt/data/big.bin');
                const seedA = await run("sudo sh -c 'for i in 01 02 03 04 05 06 07 08 09 10 11 12; do echo payload-$i > /mnt/data/f$i.txt; done'");
                const snapA = await run('sudo cowfs snapshot create --json /mnt/data snapA');
                const backup = '/tmp/backup.stream';
                const atomicSend = await run('sudo cowfs send -o ' + backup + ' /mnt/data snapA');
                const backupBefore = await c.readFile(backup);
                const badSendMissing = await run('sudo cowfs send -o ' + backup + ' /mnt/data missing');
                const badSendCombo = await run('sudo cowfs send --archive --parent snapA -o ' + backup + ' /mnt/data snapA');
                const backupAfter = await c.readFile(backup);
                const backupKept = backupAfter.length === backupBefore.length && backupBefore.every((v, i) => v === backupAfter[i]);
                const snapList = await run('cowfs snapshot list --json /mnt/data');
                const fsckSnapA = await run('cowfsck --snapshot snapA --json /mnt/data');
                const rollbackDir = await run('sudo cowfsck --rollback snapA --json /mnt/data');

                const forkMain = await run('sudo cowfs fork --snapshot snapA --json /mnt/data vol-fork1');
                const forkEph = await run('sudo cowfs fork --ephemeral --snapshot snapA --json /mnt/data vol-fork-eph');
                const mntFork1 = await run('sudo mount -t cowfs volume:vol-fork1 /mnt/fork1');
                const forkWrite = await run('sudo sh -c "echo only-in-fork > /mnt/fork1/fork-only.txt"');
                const forkIsolated = await run('cat /mnt/fork1/fork-only.txt && test ! -e /mnt/data/fork-only.txt');
                const umntFork1 = await run('sudo umount /mnt/fork1');

                const pinnedMount = await run('sudo mount -t cowfs -o ro /dev/vd1 /mnt/replica');
                const modB = await run('sudo sh -c "echo updated-in-B > /mnt/data/f05.txt"');
                const snapB = await run('sudo cowfs snapshot create --json /mnt/data snapB');
                const pinnedFile = await run('cat /mnt/replica/f05.txt');
                const refreshed = await run('sudo mount -o remount,ro,refresh /dev/vd1 /mnt/replica');
                const refreshedFile = await run('cat /mnt/replica/f05.txt');
                const unmountPin = await run('sudo umount /mnt/replica');

                // C-05 & C-06: Pipe full send|receive, incremental send, missing parent ENOENT, bit-flip EIO, RO replica verification.
                const pipeFull = await run('sudo cowfs send /mnt/data snapA | sudo cowfs receive --volume vol-replica --snapshot snapA --json /dev/vd1');
                const sendFullB = await run('sudo cowfs send -v /mnt/data snapB > /tmp/full-b.stream');
                const sendIncAB = await run('sudo cowfs send --parent snapA /mnt/data snapB > /tmp/inc-ab.stream');
                const fullBStat = await must('stat full-b.stream', () => c.stat('/tmp/full-b.stream', false));
                const incABStat = await must('stat inc-ab.stream', () => c.stat('/tmp/inc-ab.stream', false));

                const recvMissingParent = await run('sudo cowfs receive --volume vol-no-parent /dev/vd1 < /tmp/inc-ab.stream');
                const origStream = await must('readFile full-b.stream', () => c.readFile('/tmp/full-b.stream'));
                const badStream = new Uint8Array(origStream);
                badStream[Math.floor(badStream.length / 2)] ^= 0x01;
                await must('writeFile corrupt.stream', () => c.writeFile('/tmp/corrupt.stream', badStream, 0o644));
                const recvCorrupt = await run('sudo cowfs receive --volume vol-corrupt /dev/vd1 < /tmp/corrupt.stream');
                const fsckCorruptVol = await run('sudo cowfsck volume:vol-corrupt');

                const recvIncOk = await run('sudo cowfs receive --volume vol-replica --name snapB --json /dev/vd1 < /tmp/inc-ab.stream');
                const mntReplica = await run('sudo mount -t cowfs -o ro volume:vol-replica /mnt/replica');
                const mkForceRoVol = await run('sudo mkfs.cowfs --force volume:vol-replica');
                const replicaCopy = await run('cp /mnt/replica/f05.txt /tmp/replica-f05.txt && cp /mnt/replica/big.bin /tmp/replica-big.bin');
                const replicaText = await must('readText replica-f05.txt', () => c.readText('/tmp/replica-f05.txt'));
                const replicaBig = await must('readFile replica-big.bin', () => c.readFile('/tmp/replica-big.bin'));
                let replicaBigMatch = replicaBig.length === bigPayload.length;
                for (let i = 0; replicaBigMatch && i < bigPayload.length; i++) {
                    if (replicaBig[i] !== bigPayload[i]) replicaBigMatch = false;
                }
                const umntReplica = await run('sudo umount /mnt/replica');

                // C-07, C-08, C-09: send --archive, cowfsck --archive, losetup, RO /dev/loop0 mount, corrupt .cowpack exit 4.
                const sendArchive = await run('sudo cowfs send --archive -o /tmp/release.cowpack /mnt/data snapB');
                const fsckArchiveOk = await run('cowfsck --archive --json /tmp/release.cowpack');
                const loNonRoot = await run("su -s /bin/sh cowuser -c 'losetup -f'");
                const loAttach = await run('sudo losetup -f --show /tmp/release.cowpack');
                const loList = await run('sudo losetup -a -J');
                const mkLoop = await run('sudo mkfs.cowfs /dev/loop0');
                const mntLoopRw = await run('sudo mount -t cowfs /dev/loop0 /mnt/pkg');
                const mntLoopRo = await run('sudo mount -t cowfs -o ro /dev/loop0 /mnt/pkg');
                const pkgCopy = await run('cp /mnt/pkg/f05.txt /tmp/pkg-f05.txt && cp /mnt/pkg/big.bin /tmp/pkg-big.bin');
                const pkgF05 = await must('readText pkg-f05.txt', () => c.readText('/tmp/pkg-f05.txt'));
                const pkgBig = await must('readFile pkg-big.bin', () => c.readFile('/tmp/pkg-big.bin'));
                let pkgBigMatch = pkgBig.length === bigPayload.length;
                for (let i = 0; pkgBigMatch && i < bigPayload.length; i++) {
                    if (pkgBig[i] !== bigPayload[i]) pkgBigMatch = false;
                }
                const pkgWriteFail = await run('sudo sh -c "echo nope > /mnt/pkg/forbidden.txt"');
                const loDetachBusy = await run('sudo losetup -d /dev/loop0');
                const fsckLoop = await run('sudo cowfsck --json /dev/loop0');
                const umntPkg = await run('sudo umount /mnt/pkg');
                const loDetachOk = await run('sudo losetup -d /dev/loop0');

                const snapDelA = await run('sudo cowfs snapshot delete --json /mnt/data snapA');
                const snapListAfterDel = await run('cowfs snapshot list --json /mnt/data');
                const gcRun = await run('sudo cowfs gc --grace 0 --json /mnt/data');
                const umntData = await run('sudo umount /mnt/data');

                const mntVd1Ro = await run('sudo mount -t cowfs -o ro /dev/vd1 /mnt/data');
                const mkForceRoDev = await run('sudo mkfs.cowfs --force /dev/vd1');
                const umntVd1Ro = await run('sudo umount /mnt/data');
                const mkForceAfterRoUmnt = await run('sudo mkfs.cowfs --force --json /dev/vd1');

                const archBytes = await must('readFile release.cowpack', () => c.readFile('/tmp/release.cowpack'));
                const badArch = new Uint8Array(archBytes);
                badArch[32] ^= 0x01;
                await must('writeFile corrupt.cowpack', () => c.writeFile('/tmp/corrupt.cowpack', badArch, 0o644));
                const fsckArchiveBad = await run('cowfsck --archive /tmp/corrupt.cowpack');

                return {
                    devEntries, homedKeygen, homedEnroll, homedCreate,
                    mkNonRoot, mkDir, mkMounted, mkOk, mkExist, symlinkFormat, mkForce,
                    mntPrep, mntVd1, svCreate, svList, heldExclusive, svDelRoot, mntSub1,
                    deniedStream, deniedArchive, subWrite, subCheck, svDelSub1Busy, umntDataFirst,
                    subStillAlive, umntSub1, remntVd1, svDelSub1, unattachedInfo, unattachedSend,
                    cpBig, seedA, snapA, atomicSend, badSendMissing, badSendCombo, backupKept,
                    snapList, fsckSnapA, rollbackDir, forkMain, forkEph, mntFork1, forkWrite,
                    forkIsolated, umntFork1, pinnedMount, modB, snapB, pinnedFile, refreshed,
                    refreshedFile, unmountPin, pipeFull, sendFullB, sendIncAB,
                    fullBSize: fullBStat.size, incABSize: incABStat.size,
                    recvMissingParent, recvCorrupt, fsckCorruptVol, recvIncOk, mntReplica,
                    mkForceRoVol, replicaCopy, replicaText, replicaBigMatch, umntReplica,
                    sendArchive, fsckArchiveOk, loNonRoot, loAttach, loList, mkLoop, mntLoopRw,
                    mntLoopRo, pkgCopy, pkgF05, pkgBigMatch, pkgWriteFail, loDetachBusy, fsckLoop,
                    umntPkg, loDetachOk, snapDelA, snapListAfterDel, gcRun, umntData,
                    mntVd1Ro, mkForceRoDev, umntVd1Ro, mkForceAfterRoUmnt, fsckArchiveBad,
                };
            })()"#,
        )?;

        let dev: Vec<&str> = res["devEntries"]
            .as_array()
            .map(|a| a.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        check(
            dev.contains(&"vd0")
                && dev.contains(&"vd1")
                && dev.contains(&"loop-control")
                && !dev.contains(&"loop0"),
            format!("unexpected /dev entries: {dev:?}"),
        )?;

        let ok_code = |key: &str| -> Result<()> {
            check(
                res[key]["code"] == 0,
                format!("cowfs-tools {key} failed: {}", res[key]),
            )
        };
        let err_out = |key: &str, needles: &[&str]| -> Result<()> {
            let out = res[key]["output"]
                .as_str()
                .unwrap_or_default()
                .to_ascii_lowercase();
            check(
                res[key]["code"] != 0
                    && needles
                        .iter()
                        .any(|n| out.contains(&n.to_ascii_lowercase())),
                format!(
                    "cowfs-tools {key} expected non-zero + one of {needles:?}, got {}",
                    res[key]
                ),
            )
        };

        // C-02
        ok_code("homedKeygen")?;
        ok_code("homedEnroll")?;
        ok_code("homedCreate")?;
        err_out("mkNonRoot", &["EPERM", "Operation not permitted"])?;
        err_out("mkDir", &["ENOTBLK", "Block device required"])?;
        err_out("mkMounted", &["EBUSY", "Device or resource busy"])?;
        ok_code("mkOk")?;
        check(
            parse_json(res["mkOk"]["output"].as_str().unwrap_or_default(), "mkOk")?["incarnation"] == 1,
            format!("expected incarnation 1: {}", res["mkOk"]),
        )?;
        err_out("mkExist", &["EEXIST", "File exists"])?;
        check(
            res["symlinkFormat"]["output"]
                .as_str()
                .is_some_and(|s| s.contains("ENOTBLK") || s.contains("Block device required")),
            format!("symlinkFormat must fail ENOTBLK: {}", res["symlinkFormat"]),
        )?;
        ok_code("mkForce")?;
        check(
            parse_json(res["mkForce"]["output"].as_str().unwrap_or_default(), "mkForce")?["incarnation"] == 2,
            format!("expected incarnation 2: {}", res["mkForce"]),
        )?;

        // C-03
        for k in [
            "mntPrep",
            "mntVd1",
            "svCreate",
            "mntSub1",
            "subWrite",
            "subCheck",
            "umntDataFirst",
            "subStillAlive",
            "umntSub1",
            "remntVd1",
            "svDelSub1",
        ] {
            ok_code(k)?;
        }
        let sv_json = parse_json(res["svList"]["output"].as_str().unwrap_or_default(), "svList")?;
        let sv_names: Vec<&str> = sv_json["subvols"]
            .as_array()
            .map(|a| a.iter().filter_map(|s| s["name"].as_str()).collect())
            .unwrap_or_default();
        check(
            sv_names.contains(&"@") && sv_names.contains(&"sub1"),
            format!("unexpected subvols: {sv_names:?}"),
        )?;
        err_out("heldExclusive", &["EBUSY", "Device or resource busy"])?;
        err_out("svDelRoot", &["EBUSY", "Device or resource busy"])?;
        err_out("deniedStream", &["EPERM", "Operation not permitted"])?;
        err_out("deniedArchive", &["EPERM", "Operation not permitted"])?;
        err_out("svDelSub1Busy", &["EBUSY", "Device or resource busy"])?;
        check(
            res["subStillAlive"]["output"]
                .as_str()
                .is_some_and(|s| s.contains("alive-after-root-umount")),
            format!("sub1 did not survive @ umount: {}", res["subStillAlive"]),
        )?;
        err_out("unattachedInfo", &["ENODEV", "No such device"])?;
        err_out("unattachedSend", &["ENODEV", "No such device"])?;

        // C-04
        for k in [
            "cpBig",
            "seedA",
            "snapA",
            "atomicSend",
            "fsckSnapA",
            "rollbackDir",
            "forkMain",
            "forkEph",
            "mntFork1",
            "forkWrite",
            "forkIsolated",
            "umntFork1",
            "pinnedMount",
            "modB",
            "snapB",
            "refreshed",
            "unmountPin",
        ] {
            ok_code(k)?;
        }
        check(
            res["badSendMissing"]["code"] != 0
                && res["badSendCombo"]["code"] != 0
                && res["backupKept"] == true
                && res["pinnedFile"]["output"]
                    .as_str()
                    .is_some_and(|s| s.contains("payload-05"))
                && res["refreshedFile"]["output"]
                    .as_str()
                    .is_some_and(|s| s.contains("updated-in-B")),
            format!(
                "C-04 backup/pinned checks failed: backupKept={} pinned={} refreshed={}",
                res["backupKept"], res["pinnedFile"], res["refreshedFile"]
            ),
        )?;

        // C-05 & C-06
        ok_code("pipeFull")?;
        check(
            parse_json(res["pipeFull"]["output"].as_str().unwrap_or_default(), "pipeFull")?
                ["blocks_received"]
                .as_u64()
                .unwrap_or(0)
                >= 2,
            format!("expected >=2 blocks_received: {}", res["pipeFull"]),
        )?;
        ok_code("sendFullB")?;
        ok_code("sendIncAB")?;
        check(
            res["incABSize"].as_u64().unwrap_or(u64::MAX) < res["fullBSize"].as_u64().unwrap_or(0),
            format!(
                "incremental stream ({}) must be smaller than full ({})",
                res["incABSize"], res["fullBSize"]
            ),
        )?;
        err_out("recvMissingParent", &["ENOENT", "No such file"])?;
        err_out("recvCorrupt", &["EIO", "Input/output error"])?;
        check(
            res["fsckCorruptVol"]["code"] == 8,
            format!("expected cowfsck exit 8 on missing corrupt vol: {}", res["fsckCorruptVol"]),
        )?;
        ok_code("recvIncOk")?;
        let inc_json = parse_json(res["recvIncOk"]["output"].as_str().unwrap_or_default(), "recvIncOk")?;
        check(
            inc_json["blocks_received"] == 0 && inc_json["snapshot"] == "snapB",
            format!("unexpected incremental receive summary: {inc_json}"),
        )?;
        ok_code("mntReplica")?;
        err_out("mkForceRoVol", &["EBUSY", "Device or resource busy"])?;
        ok_code("replicaCopy")?;
        check(
            res["replicaText"] == "updated-in-B\n" && res["replicaBigMatch"] == true,
            format!(
                "replica data mismatch: text={} bigMatch={}",
                res["replicaText"], res["replicaBigMatch"]
            ),
        )?;
        ok_code("umntReplica")?;

        // C-07, C-08, C-09
        ok_code("sendArchive")?;
        ok_code("fsckArchiveOk")?;
        err_out("loNonRoot", &["EPERM", "Operation not permitted"])?;
        ok_code("loAttach")?;
        check(
            res["loAttach"]["output"].as_str().map(str::trim) == Some("/dev/loop0"),
            format!("expected /dev/loop0: {}", res["loAttach"]),
        )?;
        let lo_json = parse_json(res["loList"]["output"].as_str().unwrap_or_default(), "loList")?;
        check(
            lo_json["loopdevices"][0]["archive_format"] == "cowpack-v2"
                && lo_json["loopdevices"][0]["read_only"] == true,
            format!("unexpected losetup -a -J: {lo_json}"),
        )?;
        check(
            res["mkLoop"]["code"] != 0 && res["mntLoopRw"]["code"] != 0,
            format!("mkfs/rw mount on RO loop0 must fail: mk={} rw={}", res["mkLoop"], res["mntLoopRw"]),
        )?;
        ok_code("mntLoopRo")?;
        ok_code("pkgCopy")?;
        check(
            res["pkgF05"] == "updated-in-B\n"
                && res["pkgBigMatch"] == true
                && res["pkgWriteFail"]["code"] != 0,
            format!(
                "loop0 archive mount mismatch: f05={} big={} write={}",
                res["pkgF05"], res["pkgBigMatch"], res["pkgWriteFail"]
            ),
        )?;
        err_out("loDetachBusy", &["EBUSY", "Device or resource busy"])?;
        ok_code("fsckLoop")?;
        ok_code("umntPkg")?;
        ok_code("loDetachOk")?;
        ok_code("snapDelA")?;
        ok_code("gcRun")?;
        ok_code("umntData")?;
        ok_code("mntVd1Ro")?;
        err_out("mkForceRoDev", &["EBUSY", "Device or resource busy"])?;
        ok_code("umntVd1Ro")?;
        ok_code("mkForceAfterRoUmnt")?;
        check(
            parse_json(
                res["mkForceAfterRoUmnt"]["output"].as_str().unwrap_or_default(),
                "mkForceAfterRoUmnt",
            )?["incarnation"]
                == 3,
            format!("expected incarnation 3: {}", res["mkForceAfterRoUmnt"]),
        )?;
        check(
            res["fsckArchiveBad"]["code"] == 4,
            format!("corrupt .cowpack must exit 4: {}", res["fsckArchiveBad"]),
        )?;

        let _ = close_clean_standalone(&page);
        no_sw_page_exceptions(&page)?;
    }
    drop(bctx1);

    // --- Phase 2: Multi-tab ForkOnBusy root isolation, pruning/retention, & recovery (B-04..07) ---
    {
        let bctx = &bctx2;
        let boot1 = boot_standalone_console(&tab1, &format!("{origin}/console.html"))?;
        check(
            boot1["status"]["stage"] == "stage2",
            format!("ForkOnBusy tab1 boot failed: {boot1}"),
        )?;
        let primary_uuid = tab1
            .evaluate_async(
                r#"(async () => {
                    await window.osStandaloneConsole.writeFile('/home/tab1.txt', 'from-tab-1\n', 0o644);
                    await window.osStandaloneConsole.syncFs();
                    return window.__osStandaloneBoot.status.mounted_root.volume_uuid;
                })()"#,
            )?
            .as_str()
            .ok_or_else(|| fail("missing primary_uuid"))?
            .to_owned();

        // B-04: Tab 2 opens while Tab 1 holds Web Lock -> ephemeral ForkOnBusy, pruned on clean close.
        let tab2 = bctx.new_page()?;
        let _ = boot_standalone_console(&tab2, &format!("{origin}/console.html"))?;
        let fork1 = tab2.evaluate_async(
            r#"(async () => {
                const boot = window.__osStandaloneBoot;
                return {
                    stage: boot.status.stage,
                    volumeUuid: boot.status.mounted_root.volume_uuid,
                    forkedFrom: boot.status.mounted_root.forked_from,
                    ephemeral: boot.status.mounted_root.ephemeral_if_unmodified,
                    text: await window.osStandaloneConsole.readText('/home/tab1.txt'),
                    bannerVisible: Boolean(document.querySelector('[data-fork-banner]')),
                };
            })()"#,
        )?;
        check(
            fork1["stage"] == "stage2"
                && fork1["volumeUuid"] != primary_uuid
                && fork1["forkedFrom"] == primary_uuid
                && fork1["ephemeral"] == true
                && fork1["text"] == "from-tab-1\n"
                && fork1["bannerVisible"] == true,
            format!("B-04 ForkOnBusy tab2 mismatch: {fork1}"),
        )?;

        let prune_res = close_clean_standalone(&tab2)?;
        check(
            prune_res["pruned"] == true && prune_res["retained"] == false,
            format!("unmodified fork must prune on clean close: {prune_res}"),
        )?;
        drop(tab2);

        let vols_after_prune = tab1.evaluate_async("window.osStandaloneConsole.listVolumes()")?;
        let pruned_ids: Vec<&str> = vols_after_prune
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|v| v["volume"].as_str())
                    .filter(|&id| id != "os-esp-boot-v1")
                    .collect()
            })
            .unwrap_or_default();
        check(
            pruned_ids == vec![primary_uuid.as_str()],
            format!("expected only primary root volume after prune: {vols_after_prune}"),
        )?;

        // B-05: Tab 2B writes in fork -> isolated from Tab 1, retained on clean close, bootable by Tab 3.
        let tab2b = bctx.new_page()?;
        let _ = boot_standalone_console(&tab2b, &format!("{origin}/console.html"))?;
        let fork2_uuid = tab2b
            .evaluate_async(
                r#"(async () => {
                    await window.osStandaloneConsole.writeFile('/home/fork-only.txt', 'fork-isolated\n', 0o644);
                    await window.osStandaloneConsole.syncFs();
                    return window.__osStandaloneBoot.status.mounted_root.volume_uuid;
                })()"#,
            )?
            .as_str()
            .ok_or_else(|| fail("missing fork2_uuid"))?
            .to_owned();
        check(fork2_uuid != primary_uuid, "fork2 must have distinct UUID")?;

        let tab1_isolation = tab1.evaluate_async(
            r#"(async () => {
                try { await window.osStandaloneConsole.stat('/home/fork-only.txt', false); return 'exists'; }
                catch (e) { return e.errno ?? 'err'; }
            })()"#,
        )?;
        check(
            tab1_isolation == "ENOENT",
            format!("Tab 1 must not see Tab 2B fork write: {tab1_isolation}"),
        )?;

        let retain_res = close_clean_standalone(&tab2b)?;
        check(
            retain_res["retained"] == true && retain_res["pruned"] == false,
            format!("modified fork must be retained: {retain_res}"),
        )?;
        drop(tab2b);

        let vols_after_retain = tab1.evaluate_async("window.osStandaloneConsole.listVolumes()")?;
        let retained_entry = vols_after_retain
            .as_array()
            .and_then(|a| a.iter().find(|v| v["volume"] == fork2_uuid));
        check(
            retained_entry.is_some_and(|e| {
                e["modified"] == true
                    && e["ephemeral_if_unmodified"] == false
                    && e["parent_volume"] == primary_uuid
            }),
            format!("retained fork metadata mismatch: {vols_after_retain}"),
        )?;

        // Tab 3 boots directly into retained fork UUID.
        tab1.evaluate_async(&format!(
            "window.osStandaloneConsole.bootProfileStore.setVolumeUuid({})",
            json!(fork2_uuid)
        ))?;
        let tab3 = bctx.new_page()?;
        let _ = boot_standalone_console(&tab3, &format!("{origin}/console.html"))?;
        let fork3_text =
            tab3.evaluate_async("window.osStandaloneConsole.readText('/home/fork-only.txt')")?;
        check(
            fork3_text == "fork-isolated\n",
            format!("Tab 3 failed to read retained fork file: {fork3_text}"),
        )?;
        let _ = close_clean_standalone(&tab3);
        drop(tab3);

        // B-06 & B-07: Restore BootProfile to primary, test Exclusive EBUSY, incompatible format_version, and corrupt node snapshot rollback.
        tab1.evaluate_async(&format!(
            r#"(async () => {{
                await window.osStandaloneConsole.bootProfileStore.setVolumeUuid({uuid});
                await window.osStandaloneConsole.writeFile('/home/precious.txt', 'safe-baseline\n', 0o644);
                await window.osStandaloneConsole.syncFs();
                await window.osStandaloneConsole.snapshot('good');
                await window.osStandaloneConsole.bootProfileStore.setWriterMode('exclusive');
            }})()"#,
            uuid = json!(primary_uuid)
        ))?;

        let tab_busy = bctx.new_page()?;
        let busy_boot = boot_standalone_console(&tab_busy, &format!("{origin}/console.html"))?;
        let busy_ui = tab_busy.evaluate(
            "({ hasChooser: Boolean(document.querySelector('[data-recovery-chooser]')), hasForkBtn: Boolean(document.querySelector('[data-recovery-fork]')) })",
        )?;
        check(
            busy_boot["status"]["stage"] == "stage1_recovery"
                && busy_boot["status"]["recovery"]["reason"]["kind"] == "volume_busy"
                && busy_ui["hasChooser"] == true
                && busy_ui["hasForkBtn"] == true,
            format!("Exclusive EBUSY recovery mismatch: boot={busy_boot} ui={busy_ui}"),
        )?;
        drop(tab_busy);

        tab1.evaluate_async(
            r#"(async () => {
                await window.osStandaloneConsole.bootProfileStore.setWriterMode('fork_on_busy');
                await window.osStandaloneConsole.writeFile('/home/post-snap.txt', 'later-write\n', 0o644);
                await window.osStandaloneConsole.syncFs();
                await window.osStandaloneConsole.closeClean();
            })()"#,
        )?;

        // B-06: format_version = 99 -> incompatible_format (EPROTONOSUPPORT), zero wipe!
        tab1.evaluate_async(
            r#"(async () => {
                const db = await new Promise((res, rej) => { const r = indexedDB.open('os-cowfs-v1'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
                await new Promise((res, rej) => { const tx = db.transaction(['meta'], 'readwrite', { durability: 'strict' }); tx.objectStore('meta').put(99, 'format_version'); tx.oncomplete = () => res(); tx.onerror = () => rej(tx.error); });
                db.close();
            })()"#,
        )?;
        tab1.reload()?;
        let ver_boot = wait_standalone_boot(&tab1)?;
        check(
            ver_boot["status"]["stage"] == "stage1_recovery"
                && ver_boot["status"]["recovery"]["reason"]["kind"] == "incompatible_format"
                && ver_boot["status"]["recovery"]["reason"]["found_version"] == 99
                && ver_boot["status"]["recovery"]["message"]
                    .as_str()
                    .is_some_and(|m| m.contains("EPROTONOSUPPORT")),
            format!("B-06 format_version refusal mismatch: {ver_boot}"),
        )?;

        // Restore format_version = COWFS_FORMAT_VERSION (2) and corrupt root B+tree node -> Stage 1 cowfsck recovery -> click rollback!
        tab1.evaluate_async(&format!(
            r#"(async () => {{
                const db = await new Promise((res, rej) => {{ const r = indexedDB.open('os-cowfs-v1'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); }});
                await new Promise((res, rej) => {{ const tx = db.transaction(['meta'], 'readwrite', {{ durability: 'strict' }}); tx.objectStore('meta').put({fmt_ver}, 'format_version'); tx.oncomplete = () => res(); tx.onerror = () => rej(tx.error); }});
                const head = await new Promise((res, rej) => {{ const tx = db.transaction(['heads'], 'readonly'); const req = tx.objectStore('heads').get({uuid}); req.onsuccess = () => res(req.result); req.onerror = () => rej(req.error); }});
                const rootHex = typeof head.root === 'string' ? head.root : Array.from(head.root, b => b.toString(16).padStart(2, '0')).join('');
                await new Promise((res, rej) => {{
                    const tx = db.transaction(['nodes'], 'readwrite', {{ durability: 'strict' }});
                    const store = tx.objectStore('nodes');
                    const g = store.get(rootHex);
                    g.onsuccess = () => {{
                        const copy = new Uint8Array(g.result.bytes);
                        copy[0] ^= 0x01;
                        store.put({{ digest: rootHex, bytes: copy }});
                    }};
                    tx.oncomplete = () => res();
                    tx.onerror = () => rej(tx.error);
                }});
                db.close();
            }})()"#,
            fmt_ver = cowtree::COWFS_FORMAT_VERSION,
            uuid = json!(primary_uuid)
        ))?;

        tab1.reload()?;
        let corrupt_boot = wait_standalone_boot(&tab1)?;
        check(
            corrupt_boot["status"]["stage"] == "stage1_recovery"
                && corrupt_boot["status"]["recovery"]["reason"]["kind"] == "corrupt_volume"
                && corrupt_boot["status"]["recovery"]["available_snapshots"]
                    .as_array()
                    .is_some_and(|a| a.iter().any(|s| s == "good")),
            format!("B-07 corrupt volume recovery mismatch: {corrupt_boot}"),
        )?;

        tab1.click_selector(r#"[data-rollback-snapshot="good"]"#)?;
        tab1.wait_for(
            READY,
            POLL,
            "document.querySelector('[data-boot-stage]')?.getAttribute('data-boot-stage') === 'stage2'",
        )?;
        let recovered = tab1.evaluate_async(
            r#"(async () => {
                const precious = await window.osStandaloneConsole.readText('/home/precious.txt');
                let postSnapErrno = null;
                try { await window.osStandaloneConsole.stat('/home/post-snap.txt', false); }
                catch (e) { postSnapErrno = e.errno ?? 'err'; }
                const status = await window.osStandaloneConsole.status();
                await window.osStandaloneConsole.closeClean();
                return { precious, postSnapErrno, volumeUuid: status.mounted_root.volume_uuid };
            })()"#,
        )?;
        check(
            recovered["precious"] == "safe-baseline\n"
                && recovered["postSnapErrno"] == "ENOENT"
                && recovered["volumeUuid"] != primary_uuid,
            format!("B-07 rollback recovery mismatch: {recovered}"),
        )?;
        no_sw_page_exceptions(&tab1)?;
    }

    Ok(())
}

// ============================================================================
// Suite 4: worker-storage-uploads (live Worker only; skips under --dist)
// ============================================================================

fn url_encode_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len() + 16);
    for b in path.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn file_url(path: &str) -> String {
    format!("/api/file?path={}", url_encode_path(path))
}

fn open_read_token_url(client: &mut HttpClient, path: &str) -> Result<(u64, String)> {
    let opened = http_call(client, json!({"open": {"path": path, "flags": 0}}))?;
    let fd = opened["fd"]
        .as_u64()
        .ok_or_else(|| fail(format!("missing read fd for {path}: {opened}")))?;
    let tok = opened["token"]
        .as_str()
        .ok_or_else(|| fail(format!("missing read token for {path}: {opened}")))?;
    Ok((fd, format!("/api/file?token={tok}")))
}

fn token_get(client: &mut HttpClient, path: &str, headers: &[(&str, &str)]) -> Result<HttpResponse> {
    let (fd, url) = open_read_token_url(client, path)?;
    let resp = client.get(&url, headers);
    let _ = http_call(client, json!({"close": {"fd": fd}}));
    resp
}

fn token_head(client: &mut HttpClient, path: &str, headers: &[(&str, &str)]) -> Result<HttpResponse> {
    let (fd, url) = open_read_token_url(client, path)?;
    let resp = client.head(&url, headers);
    let _ = http_call(client, json!({"close": {"fd": fd}}));
    resp
}

fn http_root_client(ctx: &SuiteContext<'_>, _password: &str) -> Result<HttpClient> {
    let mut client = ctx.http_client()?;
    let login = ctx.login_root(&mut client)?;
    check(
        login.status == 200,
        format!("root login failed ({}): {}", login.status, login.text()),
    )?;
    Ok(client)
}

fn http_sys(client: &mut HttpClient, calls: Value, extra: Option<Value>) -> Result<Vec<Value>> {
    let mut body = json!({ "calls": calls });
    if let Some(Value::Object(map)) = extra
        && let Some(obj) = body.as_object_mut()
    {
        for (k, v) in map {
            obj.insert(k, v);
        }
    }
    let resp = client.post_json("/api/sys", &[], &body)?;
    check(
        resp.status == 200,
        format!("/api/sys returned {}: {}", resp.status, resp.text()),
    )?;
    let parsed = resp.json()?;
    parsed["results"]
        .as_array()
        .cloned()
        .ok_or_else(|| fail(format!("missing results in /api/sys: {parsed}")))
}

fn http_sys_one(client: &mut HttpClient, call: Value) -> Result<Value> {
    let results = http_sys(client, json!([call]), None)?;
    results
        .into_iter()
        .next()
        .ok_or_else(|| fail("empty /api/sys batch"))
}

fn http_call(client: &mut HttpClient, call: Value) -> Result<Value> {
    let first = http_sys_one(client, call)?;
    if let Some(ok) = first.get("ok") {
        Ok(ok.clone())
    } else {
        Err(fail(format!("syscall failed: {first}")))
    }
}

fn http_errno(client: &mut HttpClient, call: Value) -> Result<Option<String>> {
    let first = http_sys_one(client, call)?;
    Ok(first
        .get("err")
        .and_then(|e| e["errno"].as_str())
        .map(str::to_owned))
}

fn http_mkdirp(client: &mut HttpClient, path: &str) -> Result<()> {
    let parts: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    if parts.is_empty() {
        return Ok(());
    }
    let mut calls = Vec::with_capacity(parts.len());
    let mut cur = String::new();
    for part in parts {
        cur.push('/');
        cur.push_str(part);
        calls.push(json!({"mkdir": {"path": cur, "mode": 0o777}}));
    }
    let results = http_sys(client, Value::Array(calls), None)?;
    for r in results {
        if let Some(err) = r.get("err")
            && err["errno"] != "EEXIST"
        {
            return Err(fail(format!("mkdir -p {path} failed: {err}")));
        }
    }
    Ok(())
}

fn http_rmrf(client: &mut HttpClient, path: &str) -> Result<()> {
    let found = http_sys_one(client, json!({"lstat": {"path": path}}))?;
    if let Some(err) = found.get("err") {
        if err["errno"] == "ENOENT" {
            return Ok(());
        }
        return Err(fail(format!("rmrf lstat({path}): {err}")));
    }
    let mode = found["ok"]["mode"].as_u64().unwrap_or(0);
    if (mode & 0o170000) != 0o040000 {
        let _ = http_errno(client, json!({"unlink": {"path": path}}))?;
        return Ok(());
    }
    if let Ok(entries) = http_call(client, json!({"getdents": {"path": path}}))
        && let Some(arr) = entries.as_array()
    {
        let base = path.trim_end_matches('/');
        for entry in arr {
            if let Some(name) = entry["name"].as_str() {
                let _ = http_rmrf(client, &format!("{base}/{name}"));
            }
        }
    }
    let _ = http_errno(client, json!({"rmdir": {"path": path}}))?;
    Ok(())
}

fn http_put_file(client: &mut HttpClient, path: &str, data: &[u8], overwrite: bool) -> Result<Value> {
    let flags = O_WRONLY | O_CREAT | if overwrite { O_TRUNC } else { O_EXCL };
    let opened = http_call(
        client,
        json!({"open": {"path": path, "flags": flags, "mode": 0o666, "size": data.len()}}),
    )?;
    let fd = opened["fd"]
        .as_u64()
        .ok_or_else(|| fail(format!("missing fd on open: {opened}")))?;
    let chunk = opened["chunk_size"].as_u64().unwrap_or(CHUNK_SIZE as u64) as usize;
    let mut idx = 0usize;
    while idx * chunk < data.len() {
        let end = ((idx + 1) * chunk).min(data.len());
        let resp = client.put_bytes(
            &format!("/api/pwrite?fd={fd}&index={idx}"),
            &[("Content-Type", "application/octet-stream")],
            &data[idx * chunk..end],
        )?;
        check(
            resp.status == 200,
            format!("pwrite {path} chunk {idx} failed ({}): {}", resp.status, resp.text()),
        )?;
        idx += 1;
    }
    http_call(client, json!({"close": {"fd": fd}}))
}

fn http_listing(client: &mut HttpClient, path: &str) -> Result<Vec<(String, Option<u64>)>> {
    let entries = http_call(client, json!({"getdents": {"path": path}}))?;
    let mut out = Vec::new();
    if let Some(arr) = entries.as_array() {
        for e in arr {
            let name = e["name"].as_str().unwrap_or_default().to_owned();
            let uploaded = e["stat"]["writing"]["received"].as_u64();
            out.push((name, uploaded));
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

fn http_descriptors(client: &mut HttpClient) -> Result<Vec<Value>> {
    let links = http_call(client, json!({"getdents": {"path": "/proc/self/fd"}}))?;
    let arr = links.as_array().cloned().unwrap_or_default();
    if arr.is_empty() {
        return Ok(Vec::new());
    }
    let calls: Vec<Value> = arr
        .iter()
        .map(|l| {
            let name = l["name"].as_str().unwrap_or_default();
            json!({"pread": {"path": format!("/proc/self/fdinfo/{name}"), "count": 4096}})
        })
        .collect();
    let infos = http_sys(client, Value::Array(calls), None)?;
    let mut out = Vec::with_capacity(arr.len());
    for (link, info_res) in arr.iter().zip(infos.iter()) {
        let b64 = info_res["ok"]["data"].as_str().unwrap_or_default();
        let raw = STANDARD.decode(b64).unwrap_or_default();
        let text = String::from_utf8_lossy(&raw);
        let mut size = 0u64;
        let mut received = 0u64;
        let mut created = false;
        for line in text.lines() {
            if let Some((k, v)) = line.split_once(":\t") {
                match k {
                    "size" => size = v.parse().unwrap_or(0),
                    "received" => received = v.parse().unwrap_or(0),
                    "created" => created = v == "1",
                    _ => {}
                }
            }
        }
        let fd: u64 = link["name"]
            .as_str()
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        out.push(json!({
            "fd": fd,
            "path": link["stat"]["link"],
            "size": size,
            "received": received,
            "created": created,
        }));
    }
    Ok(out)
}

fn pwrite_chunk(
    client: &mut HttpClient,
    fd: u64,
    index: usize,
    bytes: &[u8],
    sha: &str,
) -> Result<HttpResponse> {
    client.put_bytes(
        &format!("/api/pwrite?fd={fd}&index={index}"),
        &[
            ("X-Chunk-SHA384", sha),
            ("Content-Type", "application/octet-stream"),
        ],
        bytes,
    )
}

fn build_chunked_bytes() -> Vec<u8> {
    let len = CHUNK_SIZE * 2 + CHUNK_SIZE / 2;
    let mut bytes = vec![0u8; len];
    for (i, chunk) in bytes.as_chunks_mut::<4>().0.iter_mut().enumerate() {
        *chunk = ((i * 4) as u32).to_le_bytes();
    }
    bytes
}

fn worker_storage_uploads(ctx: &SuiteContext<'_>) -> Result<()> {
    if !ctx.is_worker {
        eprintln!(
            "SKIP worker-storage-uploads (requires live Worker --url, skipping under --dist)"
        );
        return Ok(());
    }
    let root_pw = ctx.root_password()?;
    let tag = unique_suffix();

    // --- Part A: Live Worker /api/pwrite slow streaming, replace visibility, SHA-256, EBUSY, resume, unlink ---
    {
        let mut admin = http_root_client(ctx, &root_pw)?;
        let mut reader = http_root_client(ctx, &root_pw)?;
        let mut other = http_root_client(ctx, &root_pw)?;
        let storage_base = format!("/srv/storage-{tag}");
        let uploads_base = format!("/srv/uploads-{tag}");

        let part_a = (|| -> Result<()> {
            // A1. Slow streaming write does not block listings/reads; download follows writer to completion.
            http_mkdirp(&mut admin, &storage_base)?;
            http_put_file(
                &mut admin,
                &format!("{storage_base}/ready.txt"),
                b"already here",
                false,
            )?;
            let slow_parts: usize = 12;
            let part_len: usize = 64 * 1024;
            let slow_total = slow_parts * part_len;
            let opened_slow = http_call(
                &mut admin,
                json!({"open": {"path": format!("{storage_base}/slow.bin"), "flags": O_WRONLY | O_CREAT | O_EXCL, "mode": 0o666, "size": slow_total}}),
            )?;
            let slow_fd = opened_slow["fd"].as_u64().ok_or_else(|| fail("missing slow fd"))?;
            let admin_cookie = admin
                .cookie_header()
                .ok_or_else(|| fail("missing admin session cookie"))?;
            let base_url = ctx.base_url.to_owned();
            let slow_path = format!("{storage_base}/slow.bin");
            let other_cookie = other
                .cookie_header()
                .ok_or_else(|| fail("missing other session cookie"))?;

            let started = Instant::now();
            let (done_status, done_at, listed_at, read_at, follow_status, follow_len, follow_at) =
                thread::scope(|scope| -> Result<_> {
                    let writer_handle = scope.spawn(|| -> Result<(u16, Instant)> {
                        let mut c = HttpClient::new(&base_url)?
                            .with_default_header("Origin", &base_url)
                            .with_default_header("Cookie", &admin_cookie);
                        let piece = vec![b'x'; part_len];
                        let pieces: Vec<&[u8]> = vec![piece.as_slice(); slow_parts];
                        let resp = c.put_stream_slow(
                            &format!("/api/pwrite?fd={slow_fd}&index=0"),
                            &[],
                            &pieces,
                            Duration::from_millis(120),
                        )?;
                        Ok((resp.status, Instant::now()))
                    });

                    thread::sleep(Duration::from_millis(300));
                    let names: Vec<String> = http_listing(&mut other, &storage_base)?
                        .into_iter()
                        .map(|(n, _)| n)
                        .collect();
                    let listed_at = Instant::now();
                    check(
                        names.contains(&"ready.txt".to_owned())
                            && names.contains(&"slow.bin".to_owned()),
                        format!("slow write blocked or hid listing: {names:?}"),
                    )?;
                    let ready = token_get(&mut other, &format!("{storage_base}/ready.txt"), &[])?;
                    let read_at = Instant::now();
                    check(ready.text() == "already here", "ready.txt mismatch")?;
                    let slow_path_url = file_url(&slow_path);
                    let head_slow = other.head(&slow_path_url, &[])?;
                    check(
                        head_slow.status == 200
                            && head_slow.header("x-upload-state") == Some("uploading"),
                        format!(
                            "expected uploading state on slow.bin ({}): {:?}",
                            head_slow.status, head_slow.headers
                        ),
                    )?;

                    // `fds::open` intentionally omits a read token while `!File::complete`, so
                    // mid-upload streaming reads follow the `/srv/...` path directly.
                    let follow_base = base_url.clone();
                    let follow_cookie = other_cookie.clone();
                    let follow_url = slow_path_url.clone();
                    let follow_handle = scope.spawn(move || -> Result<(u16, usize, Instant)> {
                        let mut c = HttpClient::new(&follow_base)?
                            .with_default_header("Origin", &follow_base)
                            .with_default_header("Cookie", &follow_cookie)
                            .with_timeout(Duration::from_secs(60));
                        let r = c.get(&follow_url, &[("Accept-Encoding", "identity")])?;
                        Ok((r.status, r.body.len(), Instant::now()))
                    });

                    let (w_status, w_at) = writer_handle
                        .join()
                        .map_err(|_| fail("slow writer thread panicked"))??;
                    let closed = http_call(&mut admin, json!({"close": {"fd": slow_fd}}))?;
                    check(
                        closed["size"] == slow_total && closed["created"] == true,
                        format!("unexpected slow close: {closed}"),
                    )?;
                    let (f_status, f_len, f_at) = follow_handle
                        .join()
                        .map_err(|_| fail("follow reader thread panicked"))??;
                    Ok((w_status, w_at, listed_at, read_at, f_status, f_len, f_at))
                })?;

            check(
                done_status == 200
                    && listed_at < done_at
                    && read_at < done_at
                    && done_at.duration_since(started) >= Duration::from_millis(900)
                    && follow_status == 200
                    && follow_len == slow_total
                    && follow_at + Duration::from_millis(50) >= done_at,
                format!(
                    "slow streaming assertions failed: status={done_status} follow={follow_status} len={follow_len}"
                ),
            )?;
            let head_done = token_head(&mut other, &slow_path, &[])?;
            check(
                head_done.header("content-length") == Some(&slow_total.to_string()),
                format!("unexpected Content-Length after slow upload: {:?}", head_done.headers),
            )?;

            // A2. Interrupted write commits nothing; atomic replace keeps old content until close; ESTALE on stale version.
            let broken_fd = http_call(
                &mut admin,
                json!({"open": {"path": format!("{storage_base}/broken.bin"), "flags": O_WRONLY | O_CREAT | O_EXCL, "mode": 0o666, "size": 1_000_000}}),
            )?["fd"]
                .as_u64()
                .ok_or_else(|| fail("missing broken fd"))?;
            admin.put_stream_abort(
                &format!("/api/pwrite?fd={broken_fd}&index=0"),
                &[],
                1_000_000,
                &vec![0u8; 1000],
                Duration::from_millis(200),
            )?;
            thread::sleep(Duration::from_millis(350));
            let broken_list = http_listing(&mut other, &storage_base)?;
            check(
                broken_list
                    .iter()
                    .any(|(n, up)| n == "broken.bin" && *up == Some(0)),
                format!("interrupted upload should report 0 uploaded: {broken_list:?}"),
            )?;
            check(
                http_errno(&mut admin, json!({"close": {"fd": broken_fd}}))?.as_deref() == Some("EIO"),
                "closing interrupted upload must return EIO",
            )?;
            check(
                http_errno(
                    &mut admin,
                    json!({"unlink": {"path": format!("{storage_base}/broken.bin")}}),
                )?
                .is_none(),
                "unlink broken.bin must succeed",
            )?;

            let a_path = format!("{storage_base}/a.txt");
            http_put_file(&mut admin, &a_path, b"old", false)?;
            check(
                http_errno(
                    &mut admin,
                    json!({"open": {"path": a_path, "flags": O_WRONLY | O_CREAT | O_EXCL, "mode": 0o666, "size": 3}}),
                )?
                .as_deref()
                    == Some("EEXIST"),
                "O_EXCL must fail EEXIST",
            )?;
            let etag = token_head(&mut other, &a_path, &[])?
                .header("etag")
                .ok_or_else(|| fail("missing ETag on a.txt"))?
                .to_owned();
            let rep_fd = http_call(
                &mut admin,
                json!({"open": {"path": a_path, "flags": O_WRONLY | O_TRUNC, "mode": 0o666, "size": 6, "version": etag}}),
            )?["fd"]
                .as_u64()
                .ok_or_else(|| fail("missing replace fd"))?;
            let rep_resp = admin.put_bytes(&format!("/api/pwrite?fd={rep_fd}&index=0"), &[], b"new!!!")?;
            check(rep_resp.status == 200, "replace pwrite failed")?;
            check(
                token_get(&mut other, &a_path, &[])?.text() == "old",
                "replaced file must show old content before close",
            )?;
            let rep_closed = http_call(&mut admin, json!({"close": {"fd": rep_fd}}))?;
            check(
                rep_closed["size"] == 6 && rep_closed["created"] != true,
                format!("unexpected replace close: {rep_closed}"),
            )?;
            check(
                token_get(&mut other, &a_path, &[])?.text() == "new!!!",
                "replaced file must show new content after close",
            )?;
            check(
                http_errno(
                    &mut admin,
                    json!({"open": {"path": a_path, "flags": O_WRONLY | O_TRUNC, "mode": 0o666, "size": 1, "version": etag}}),
                )?
                .as_deref()
                    == Some("ESTALE"),
                "stale version open must return ESTALE",
            )?;

            // A3. Chunked 20 MiB SHA-384 verification, EBUSY, cross-session resume, late chunk 409, unlink invalidation.
            http_mkdirp(&mut admin, &uploads_base)?;
            let data_path = format!("{uploads_base}/data.bin");
            let bytes = build_chunked_bytes();
            let parts: Vec<&[u8]> = bytes.chunks(CHUNK_SIZE).collect();
            let whole_sha = sha384_hex(&bytes);
            let shas: Vec<String> = parts.iter().map(|p| sha384_hex(p)).collect();

            let open_data = |client: &mut HttpClient| -> Result<Value> {
                http_sys_one(
                    client,
                    json!({"open": {"path": data_path, "flags": O_WRONLY | O_CREAT, "mode": 0o666, "size": bytes.len(), "sha256": whole_sha}}),
                )
            };

            let opened = open_data(&mut admin)?;
            check(
                opened["ok"]["created"] == true && opened["ok"]["chunk_size"] == CHUNK_SIZE,
                format!("unexpected chunked open: {opened}"),
            )?;
            let fd = opened["ok"]["fd"].as_u64().ok_or_else(|| fail("missing fd"))?;

            // Wrong SHA, wrong length, out-of-range index -> 400.
            check(
                pwrite_chunk(&mut admin, fd, 0, parts[0], &shas[1])?.status == 400,
                "wrong X-Chunk-SHA384 must return 400",
            )?;
            check(
                pwrite_chunk(&mut admin, fd, 2, parts[1], &shas[1])?.status == 400,
                "oversized final chunk must return 400",
            )?;
            check(
                pwrite_chunk(&mut admin, fd, 3, parts[0], &shas[0])?.status == 400,
                "out-of-bounds chunk index must return 400",
            )?;

            // Valid chunk 0 -> 200; idempotent retry -> 200; conflicting content -> 409; foreign session -> 409 EBADF.
            check(pwrite_chunk(&mut admin, fd, 0, parts[0], &shas[0])?.status == 200, "chunk 0 failed")?;
            check(pwrite_chunk(&mut admin, fd, 0, parts[0], &shas[0])?.status == 200, "idempotent chunk 0 failed")?;
            check(pwrite_chunk(&mut admin, fd, 0, parts[1], &shas[1])?.status == 409, "conflicting chunk 0 must return 409")?;
            let foreign = pwrite_chunk(&mut other, fd, 1, parts[1], &shas[1])?;
            check(
                foreign.status == 409 && foreign.json()?["errno"] == "EBADF",
                format!("foreign pwrite must return 409 EBADF: {}", foreign.status),
            )?;

            let fds = http_descriptors(&mut admin)?;
            check(
                fds.len() == 1
                    && fds[0]["fd"] == fd
                    && fds[0]["path"] == data_path
                    && fds[0]["received"] == CHUNK_SIZE,
                format!("unexpected /proc/self/fdinfo: {fds:?}"),
            )?;

            // Incomplete chunked uploads have no read token (`!File::complete`), so mid-upload
            // HEAD/Range reads use `/api/file?path=/srv/...`.
            let data_path_url = file_url(&data_path);
            let head_up = reader.head(&data_path_url, &[])?;
            check(
                head_up.status == 200
                    && head_up.header("x-upload-state") == Some("uploading")
                    && head_up.header("content-length") == Some(&bytes.len().to_string()),
                format!(
                    "unexpected HEAD during chunked upload ({}): {:?}",
                    head_up.status, head_up.headers
                ),
            )?;
            // R4 H6 / R5 M5: Unverified prefix bytes of a digest-bound upload stay withheld until
            // close verifies the whole-file SHA-384 (HEAD reports 200 uploading; GET fails fast with 409 EBUSY).
            let range0 = reader.get(&data_path_url, &[("Range", "bytes=0-15")])?;
            check(
                range0.status == 409 && range0.json()?["errno"] == "EBUSY",
                format!(
                    "mid-upload Range GET on digest-bound file must return 409 EBUSY, got {}",
                    range0.status
                ),
            )?;

            // Concurrent writer refused EBUSY while admin session is active.
            let _ = http_sys(&mut admin, json!([]), None)?;
            let refused = open_data(&mut other)?;
            check(
                refused["err"]["errno"] == "EBUSY"
                    && refused["err"]["detail"]
                        .as_str()
                        .is_some_and(|d| d.contains("another tab or device")),
                format!("concurrent open must fail EBUSY: {refused}"),
            )?;

            // Close unfinished (EIO), resume from `other`, verify old fd returns 409 EBADF.
            check(
                http_errno(&mut admin, json!({"close": {"fd": fd}}))?.as_deref() == Some("EIO"),
                "unfinished close must return EIO",
            )?;
            let resumed1 = open_data(&mut other)?;
            check(
                resumed1["ok"]["resumed"] == true && resumed1["ok"]["committed"] == json!([0]),
                format!("unexpected resume1: {resumed1}"),
            )?;
            let fd2 = resumed1["ok"]["fd"].as_u64().ok_or_else(|| fail("missing fd2"))?;
            let stopped = pwrite_chunk(&mut admin, fd, 2, parts[2], &shas[2])?;
            check(
                stopped.status == 409 && stopped.json()?["errno"] == "EBADF",
                "closed fd must return 409 EBADF",
            )?;

            // Upload chunk 2, close (EIO), reopen (committed: [0, 2]), upload chunk 1, close -> complete!
            check(pwrite_chunk(&mut other, fd2, 2, parts[2], &shas[2])?.status == 200, "chunk 2 failed")?;
            let list_mid = http_listing(&mut reader, &uploads_base)?;
            check(
                list_mid
                    .iter()
                    .any(|(n, up)| n == "data.bin" && *up == Some((CHUNK_SIZE + parts[2].len()) as u64)),
                format!("mid-upload listing mismatch: {list_mid:?}"),
            )?;
            check(
                http_errno(&mut other, json!({"close": {"fd": fd2}}))?.as_deref() == Some("EIO"),
                "second unfinished close must return EIO",
            )?;
            let resumed2 = open_data(&mut other)?;
            check(
                resumed2["ok"]["committed"] == json!([0, 2]),
                format!("unexpected resume2: {resumed2}"),
            )?;
            let fd3 = resumed2["ok"]["fd"].as_u64().ok_or_else(|| fail("missing fd3"))?;
            check(pwrite_chunk(&mut other, fd3, 1, parts[1], &shas[1])?.status == 200, "chunk 1 failed")?;
            let closed_ok = http_call(&mut other, json!({"close": {"fd": fd3}}))?;
            check(
                closed_ok["path"] == data_path
                    && closed_ok["size"] == bytes.len()
                    && closed_ok["created"] == true,
                format!("unexpected final close: {closed_ok}"),
            )?;
            check(
                pwrite_chunk(&mut other, fd3, 1, parts[0], &shas[0])?.status == 409,
                "late chunk after close must return 409",
            )?;
            let downloaded = token_get(&mut reader, &data_path, &[("Accept-Encoding", "identity")])?;
            check(
                downloaded.status == 200 && downloaded.body == bytes,
                "downloaded chunked file content mismatch",
            )?;
            check(
                token_head(&mut reader, &data_path, &[])?.header("x-upload-state").is_none(),
                "x-upload-state must clear after close",
            )?;

            // Unlink invalidation: unlinking an in-progress file invalidates writer's fd (409).
            let gone_path = format!("{uploads_base}/gone.bin");
            let gone_fd = http_call(
                &mut admin,
                json!({"open": {"path": gone_path, "flags": O_WRONLY | O_CREAT, "mode": 0o666, "size": 10}}),
            )?["fd"]
                .as_u64()
                .ok_or_else(|| fail("missing gone fd"))?;
            check(
                http_errno(&mut other, json!({"unlink": {"path": gone_path}}))?.is_none(),
                "unlink gone.bin failed",
            )?;
            let ten = [0u8; 10];
            check(
                pwrite_chunk(&mut admin, gone_fd, 0, &ten, &sha384_hex(&ten))?.status == 409,
                "pwrite after unlink must return 409",
            )?;

            Ok(())
        })();

        let _ = http_rmrf(&mut admin, &storage_base);
        let _ = http_rmrf(&mut admin, &uploads_base);
        part_a?;
    }

    // --- Part B: Browser Files `Upload` filechooser + interrupted resume + cancel + media types ---
    {
        let mut admin = http_root_client(ctx, &root_pw)?;
        let folder = format!("/browser-uploads-{tag}");
        let cloud_folder = format!("/mnt/cloud{folder}");
        let fixture_dir = TempDir::new("os-e2e-upload-files")?;
        let data_bytes = build_chunked_bytes();
        let data_file = fixture_dir.path().join("data.log");
        fs::write(&data_file, &data_bytes)?;
        let cancel_file = fixture_dir.path().join("other.log");
        fs::write(&cancel_file, &data_bytes[..CHUNK_SIZE + 5])?;
        let aac_file = fixture_dir.path().join("tone.aac");
        fs::write(&aac_file, [0xFFu8, 0xF1, 0x50, 0x80, 0x00, 0x1F, 0xFC])?;

        let claim_slug = format!("up-{}", &tag[..tag.len().min(16)]);
        let up_claim = api_create_personal_cloudfs_claim(&mut admin, &claim_slug)?;
        let up_gen = up_claim.gen_string();

        let part_b = (|| -> Result<()> {
            let page = ctx.page;
            page.set_viewport(1280, 800, false, 1.0)?;
            page.navigate(&format!("{}/", ctx.base_url))?;
            wait_for_desktop_ready(page)?;
            cloud_sign_in(page, "root", &root_pw, None)?;
            attach_cloudfs_claim(page, &up_claim, Some("/mnt/cloud"))?;

            let focus_surface = |app_id: &str| -> Result<()> {
                let titlebar = format!(r#".surface[data-app-id="{app_id}"] > .titlebar"#);
                page.click_selector(&titlebar)?;
                page.wait_for(
                    READY,
                    POLL,
                    &format!(
                        r#"(() => {{
                            const s = document.querySelector('.surface[data-app-id={id}]');
                            const sh = s?.querySelector('.focus-shield');
                            return s?.dataset.focused === 'true' && (!sh || sh.hidden);
                        }})()"#,
                        id = json!(app_id)
                    ),
                )
            };

            let focus_term_input = |term: &crate::cdp::OpaqueFrame<'_>| -> Result<()> {
                let deadline = Instant::now() + READY;
                loop {
                    focus_surface("terminal")?;
                    let _ = term.click_selector("#viewport");
                    if term
                        .evaluate("document.activeElement?.id === 'term-input'")?
                        .as_bool()
                        .unwrap_or(false)
                    {
                        return Ok(());
                    }
                    if Instant::now() >= deadline {
                        return Err(CdpError::Timeout(
                            "timed out focusing #term-input in terminal iframe".into(),
                        ));
                    }
                    thread::sleep(Duration::from_millis(120));
                }
            };

            let run_term = |cmd: &str, wait: bool| -> Result<()> {
                let term = terminal_frame(page)?;
                let before = term
                    .evaluate("Number(document.querySelector('#viewport')?.dataset.promptSeq || '0')")?
                    .as_u64()
                    .unwrap_or(0);
                focus_term_input(&term)?;
                term.fill_input("#term-input", cmd)?;
                page.press_key("Enter", "Enter", 13)?;
                if wait {
                    term.wait_for(
                        READY,
                        POLL,
                        &format!(
                            "document.querySelector('#viewport')?.dataset.state === 'idle' && Number(document.querySelector('#viewport')?.dataset.promptSeq || '0') > {before}"
                        ),
                    )?;
                }
                Ok(())
            };

            run_term(&format!("mkdir {cloud_folder}"), true)?;
            run_term(&format!("cd {cloud_folder}"), true)?;

            let fframe = files_frame(page)?;
            focus_surface("files")?;
            fframe.click_selector("input.location")?;
            fframe.wait_for(
                READY,
                POLL,
                "document.activeElement?.matches?.('input.location') === true",
            )?;
            fframe.fill_input("input.location", &cloud_folder)?;
            page.press_key("Enter", "Enter", 13)?;
            fframe.wait_for(
                READY,
                POLL,
                &format!(
                    "document.querySelector('input.location')?.value === {}",
                    json!(cloud_folder)
                ),
            )?;

            page.set_intercept_file_chooser(true)?;

            let choose_file = |path: &Path| -> Result<()> {
                fframe.wait_for(
                    READY,
                    POLL,
                    "document.querySelector('button.files-upload')?.disabled === false",
                )?;
                fframe.click_selector("button.files-upload")?;
                page.wait_for_file_chooser_and_accept(&[path], READY)
            };

            // Install deterministic in-page XHR hook for `/api/pwrite?...` (cloud uploads use XHR on main page).
            page.evaluate(
                r#"(() => {
                    const origOpen = XMLHttpRequest.prototype.open;
                    const origSend = XMLHttpRequest.prototype.send;
                    const origAbort = XMLHttpRequest.prototype.abort;
                    window.__pwriteHook = { mode: 'drop2', sent: [], origOpen, origSend, origAbort };
                    XMLHttpRequest.prototype.open = function (method, url, ...rest) {
                        this.__pwriteUrl = String(url);
                        return origOpen.call(this, method, url, ...rest);
                    };
                    XMLHttpRequest.prototype.abort = function () {
                        this.__pwriteAborted = true;
                        if (this.__pwriteTimer) {
                            clearTimeout(this.__pwriteTimer);
                            this.__pwriteTimer = null;
                            this.onabort?.();
                            return;
                        }
                        return origAbort.call(this);
                    };
                    XMLHttpRequest.prototype.send = function (body) {
                        const hook = window.__pwriteHook;
                        const u = this.__pwriteUrl || '';
                        if (hook && u.includes('/api/pwrite?')) {
                            const idx = Number(new URL(u, location.origin).searchParams.get('index'));
                            if (hook.mode === 'drop2' && idx === 2) {
                                setTimeout(() => { if (!this.__pwriteAborted) this.onerror?.(new ProgressEvent('error')); }, 10);
                                return;
                            }
                            if (hook.mode === 'slow') {
                                this.__pwriteTimer = setTimeout(() => {
                                    this.__pwriteTimer = null;
                                    if (this.__pwriteAborted) return;
                                    hook.sent.push(idx);
                                    origSend.call(this, body);
                                }, 1500);
                                return;
                            }
                            hook.sent.push(idx);
                        }
                        return origSend.call(this, body);
                    };
                })()"#,
            )?;

            // 1. Drop chunk 2 -> client stops with resume prompt; re-choosing sends ONLY chunk 2!
            let hook_result = (|| -> Result<()> {
                choose_file(&data_file)?;
                wait_frame_contains(
                    &fframe,
                    ".file-progress pre",
                    "choose the same file again to resume",
                )?;
                let mut first_sent: Vec<u64> = page
                    .evaluate("window.__pwriteHook.sent.slice()")?
                    .as_array()
                    .map(|a| a.iter().filter_map(Value::as_u64).collect())
                    .unwrap_or_default();
                first_sent.sort_unstable();
                check(
                    first_sent == vec![0, 1],
                    format!("expected chunks [0, 1] sent before drop, got {first_sent:?}"),
                )?;
                wait_frame_contains(&fframe, ".files", "data.log")?;

                page.evaluate("window.__pwriteHook.mode = 'pass'; window.__pwriteHook.sent = [];")?;
                choose_file(&data_file)?;
                wait_frame_contains(&fframe, ".file-progress pre", "✓ data.log (resumed)")?;
                let resumed_sent: Vec<u64> = page
                    .evaluate("window.__pwriteHook.sent.slice()")?
                    .as_array()
                    .map(|a| a.iter().filter_map(Value::as_u64).collect())
                    .unwrap_or_default();
                check(
                    resumed_sent == vec![2],
                    format!("expected ONLY chunk [2] sent on resume, got {resumed_sent:?}"),
                )?;

                let stored = admin.get(
                    &file_url(&format!("{folder}/data.log")),
                    &[
                        ("Accept-Encoding", "identity"),
                        ("X-OS-Sysroot", &up_claim.sysroot_id),
                        ("X-OS-Sysroot-Generation", &up_gen),
                    ],
                )?;
                check(
                    stored.status == 200 && stored.body == data_bytes,
                    "resumed browser upload content mismatch",
                )?;

                // 2. Slow chunk 0, click Cancel -> removes partial file!
                page.evaluate("window.__pwriteHook.mode = 'slow'; window.__pwriteHook.sent = [];")?;
                choose_file(&cancel_file)?;
                wait_frame_contains(&fframe, ".file-progress pre", "↑ other.log")?;
                fframe.wait_for(
                    READY,
                    POLL,
                    "document.querySelector('.file-progress button.progress-action')?.textContent?.trim() === 'Cancel'",
                )?;
                fframe.click_selector(".file-progress button.progress-action")?;
                wait_frame_contains(
                    &fframe,
                    ".file-progress pre",
                    "other.log: Upload cancelled",
                )?;
                Ok(())
            })();

            let _ = page.evaluate(
                r#"(() => {
                    const h = window.__pwriteHook;
                    if (!h) return;
                    XMLHttpRequest.prototype.open = h.origOpen;
                    XMLHttpRequest.prototype.send = h.origSend;
                    XMLHttpRequest.prototype.abort = h.origAbort;
                    delete window.__pwriteHook;
                })()"#,
            );
            hook_result?;

            // Wait for partial file to be removed from directory listing.
            let deadline = Instant::now() + Duration::from_secs(15);
            loop {
                let names_out = exec_cmd_ok(page, &["/usr/bin/ls", "-1", &cloud_folder], ExecOpts::default())?;
                let names: Vec<String> = names_out
                    .stdout
                    .lines()
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty())
                    .collect();
                if names == vec!["data.log".to_owned()] {
                    break;
                }
                if Instant::now() >= deadline {
                    return Err(fail(format!(
                        "cancelled partial upload remained in listing: {names:?}"
                    )));
                }
                thread::sleep(POLL);
            }

            // 3. Upload audio/aac file -> served with exact Content-Type.
            choose_file(&aac_file)?;
            wait_frame_contains(&fframe, ".file-progress pre", "✓ tone.aac")?;
            let aac_head = admin.head(
                &file_url(&format!("{folder}/tone.aac")),
                &[
                    ("X-OS-Sysroot", &up_claim.sysroot_id),
                    ("X-OS-Sysroot-Generation", &up_gen),
                ],
            )?;
            check(
                aac_head.header("content-type") == Some("audio/aac"),
                format!("expected audio/aac Content-Type, got {:?}", aac_head.headers),
            )?;

            page.set_intercept_file_chooser(false)?;

            // Terminal upload waits until Ctrl+C if chooser never opens.
            page.evaluate("HTMLInputElement.prototype.click = function () {};")?;
            run_term("upload", false)?;
            let tframe = terminal_frame(page)?;
            tframe.wait_for(
                READY,
                POLL,
                "document.querySelector('#viewport')?.dataset.state === 'busy'",
            )?;
            focus_term_input(&tframe)?;
            page.press_key_chord("c", "KeyC", 67, 2)?;
            tframe.wait_for(
                READY,
                POLL,
                "document.querySelector('#viewport')?.dataset.state === 'idle'",
            )?;
            no_exceptions(page)?;
            Ok(())
        })();

        let _ = api_delete_cloudfs_claim(&mut admin, &up_claim);
        let _ = http_rmrf(&mut admin, &folder);
        part_b?;
    }

    // --- Part C: Live /api/fs/data + /api/file Range io.max pacing (rbps/wbps) ---
    {
        let mut admin = http_root_client(ctx, &root_pw)?;
        let io_slug = format!("io-{}", &tag[..tag.len().min(16)]);
        let io_claim = api_create_personal_cloudfs_claim(&mut admin, &io_slug)?;
        let io_sr_id = io_claim.sysroot_id.clone();
        let io_gen_str = io_claim.gen_string();
        let io_file = format!("/tmp/io-{tag}");
        let io_out = format!("{io_file}-out");

        let part_c = (|| -> Result<()> {
            api_cloudfs_put(&mut admin, &io_claim, &io_file, &vec![b'x'; 1000], 0o644)?;

            let io_ctx = ctx.browser.new_context()?;
            let io_page = io_ctx.new_page()?;
            io_page.navigate(&format!("{}/login", ctx.base_url))?;
            io_page.wait_for(READY, POLL, "document.readyState === 'complete'")?;
            browser_cloud_login(&io_page, "root", &root_pw)?;

            let outcome = evaluate_long_async(
                &io_page,
                Duration::from_secs(90),
                &format!(
                    r#"(async () => {{
                    const origin = location.origin;
                    const srId = {io_sr_id};
                    const srGen = {io_gen_str};
                    const claimHdrs = {{ 'X-OS-Sysroot': srId, 'X-OS-Sysroot-Generation': srGen }};

                    const worker = new Worker('/client-kernel.js?io-e2e-' + Date.now());
                    const pending = new Map();
                    let nextId = 0;
                    worker.onmessage = ({{ data }}) => {{
                        if (data?.id != null && pending.has(data.id)) {{
                            pending.get(data.id)(data);
                            pending.delete(data.id);
                        }}
                    }};
                    const call = (type, args = {{}}) => new Promise(resolve => {{
                        const id = ++nextId;
                        pending.set(id, resolve);
                        worker.postMessage({{ v: 2, id, type, args }});
                    }});
                    const val = async (type, args = {{}}) => {{
                        const r = await call(type, args);
                        if (r?.err) throw new Error(type + ': ' + (r.err.detail || r.err.errno));
                        return r.ok;
                    }};
                    const fsRpc = async (cred, session, fsCall, instId) => {{
                        const r = await fetch('/api/fs', {{
                            method: 'POST',
                            headers: {{ 'Content-Type': 'application/json', Origin: origin, 'X-OS-Instance': instId, ...claimHdrs }},
                            body: JSON.stringify({{ version: 2, credential: cred, session, call: fsCall }}),
                        }});
                        return {{ ok: r.ok, status: r.status, body: await r.json() }};
                    }};

                    const cgPath = '/user/io-e2e-' + {tag};
                    let p = null, fsSession = null, readOpen = null, writeOpen = null, instId = null;
                    try {{
                        await val('init');
                        await val('machine_init_leave');
                        await val('cloud_sign_in', {{
                            cloudUser: 'root', cloudUid: 0, cloudGid: 0, cloudGroups: [0],
                            scope: {{ cloud_fs: true, devices: [], containers: false, relay: false }},
                        }});
                        instId = await val('instance_id');
                        await val('cgroup_create', {{ path: cgPath }});
                        p = await val('exec', {{
                            path: '/usr/bin/sleep', argv: ['sleep', '60'], cwd: '/', env: [],
                            runtime: 'resources-v1', cgroup: cgPath, remote: true,
                        }});
                        await val('cgroup_set', {{ path: cgPath, key: 'io.max', value: 'rbps=1000 wbps=0' }});

                        const conn = await fsRpc(p.token, null, 'connect', instId);
                        if (!conn.ok) throw new Error('fs connect: ' + JSON.stringify(conn));
                        fsSession = conn.body.session;
                        const walked = await fsRpc(p.token, fsSession, {{ walk: {{ dir: conn.body.root, names: ['tmp', {file_name}] }} }}, instId);
                        if (!walked.ok) throw new Error('fs walk: ' + JSON.stringify(walked));
                        const guestHandle = walked.body.entries[0].handle;
                        const fileHandle = walked.body.entries[1].handle;
                        const opened = await fsRpc(p.token, fsSession, {{
                            open: {{
                                ticket: 'io-read-' + {tag},
                                handle: fileHandle,
                                options: {{ read: true, write: false, append: false, append_implies_write: false, truncate: false, create: false, create_new: false, exec: false, path: false }},
                            }},
                        }}, instId);
                        if (!opened.ok) throw new Error('fs open: ' + JSON.stringify(opened));
                        readOpen = opened.body;

                        const started = Date.now();
                        const dataRead = await fetch('/api/fs/data', {{
                            method: 'POST',
                            headers: {{
                                Origin: origin,
                                'X-OS-Instance': instId,
                                ...claimHdrs,
                                'X-OS-Filesystem': JSON.stringify({{
                                    version: 2, credential: p.token, pid: p.pid, session: fsSession,
                                    open: readOpen, operation: {{ read: {{ offset: 0, length: 100 }} }},
                                }}),
                            }},
                        }});
                        const dataReadLen = (await dataRead.arrayBuffer()).byteLength;

                        const rangeHeaders = {{ 'X-Process-Token': p.token, 'X-OS-Instance': instId, Range: 'bytes=0-199', ...claimHdrs }};
                        const ranged = await Promise.all([0, 1, 2].map(async () => {{
                            const r = await fetch('/api/file?path=' + encodeURIComponent({io_file}), {{ headers: rangeHeaders }});
                            return {{ status: r.status, len: (await r.arrayBuffer()).byteLength }};
                        }}));
                        const elapsedMs = Date.now() - started;

                        const missingInst = await fetch('/api/file?path=' + encodeURIComponent({io_file}), {{
                            headers: {{ 'X-Process-Token': p.token, Range: 'bytes=0-1', ...claimHdrs }},
                        }});

                        const created = await fsRpc(p.token, fsSession, {{
                            create: {{
                                ticket: 'io-write-' + {tag},
                                dir: guestHandle,
                                name: {out_name},
                                mode: 0o600,
                                umask: 0o022,
                                options: {{ read: false, write: true, append: false, append_implies_write: false, truncate: false, create: true, create_new: true, exec: false, path: false }},
                            }},
                        }}, instId);
                        if (!created.ok) throw new Error('fs create: ' + JSON.stringify(created));
                        writeOpen = created.body[1];

                        const doWrite = () => fetch('/api/fs/data', {{
                            method: 'POST',
                            headers: {{
                                Origin: origin,
                                'X-OS-Instance': instId,
                                ...claimHdrs,
                                'X-OS-Filesystem': JSON.stringify({{
                                    version: 2, credential: p.token, pid: p.pid, session: fsSession,
                                    open: writeOpen, operation: {{ write: {{ at: {{ offset: 0 }}, length: 1 }} }},
                                }}),
                            }},
                            body: 'x',
                        }});
                        const deniedStatus = (await doWrite()).status;
                        const deniedSize = (await (await fetch('/api/file?path=' + encodeURIComponent({io_out}), {{ headers: claimHdrs }})).arrayBuffer()).byteLength;

                        await val('cgroup_set', {{ path: cgPath, key: 'io.max', value: 'rbps=max wbps=1000' }});
                        const okWriteStatus = (await doWrite()).status;
                        await fsRpc(p.token, fsSession, {{ release: {{ open: writeOpen }} }}, instId);
                        writeOpen = null;
                        const committedText = await (await fetch('/api/file?path=' + encodeURIComponent({io_out}), {{ headers: claimHdrs }})).text();

                        const badErrnos = [];
                        for (const bad of ['garbage', 'rbps=-1', 'rbps=1 rbps=2', 'riops=-1']) {{
                            const r = await call('cgroup_set', {{ path: cgPath, key: 'io.max', value: bad }});
                            badErrnos.push(r?.err?.errno ?? null);
                        }}
                        // Confirm newly implemented `riops` / `wiops` cgroup v2 controls are accepted too.
                        await val('cgroup_set', {{ path: cgPath, key: 'io.max', value: 'riops=1 wiops=1' }});
                        await val('cgroup_set', {{ path: cgPath, key: 'io.max', value: 'max' }});
                        const unlimited = await fetch('/api/file?path=' + encodeURIComponent({io_file}), {{
                            headers: {{ 'X-Process-Token': p.token, 'X-OS-Instance': instId, Range: 'bytes=0-1', ...claimHdrs }},
                        }});
                        const unlimitedLen = (await unlimited.arrayBuffer()).byteLength;

                        return {{
                            tokenOk: /^[0-9a-f]{{64}}$/.test(p.token),
                            dataReadOk: dataRead.ok,
                            dataReadLen,
                            ranged,
                            elapsedMs,
                            missingInstOk: missingInst.ok,
                            deniedStatus,
                            deniedSize,
                            okWriteStatus,
                            committedText,
                            badErrnos,
                            unlimitedStatus: unlimited.status,
                            unlimitedLen,
                        }};
                    }} finally {{
                        if (writeOpen && fsSession && p) await fsRpc(p.token, fsSession, {{ release: {{ open: writeOpen }} }}, instId).catch(() => {{}});
                        if (readOpen && fsSession && p) await fsRpc(p.token, fsSession, {{ release: {{ open: readOpen }} }}, instId).catch(() => {{}});
                        if (fsSession && p) await fsRpc(p.token, fsSession, 'disconnect', instId).catch(() => {{}});
                        if (p) {{
                            await call('exit', {{ pid: p.pid, status: 0 }});
                            await call('wait', {{ pid: p.pid }});
                        }}
                        await call('cgroup_remove', {{ path: cgPath }});
                        worker.terminate();
                    }}
                }})()"#,
                tag = json!(tag),
                io_sr_id = json!(io_sr_id),
                io_gen_str = json!(io_gen_str),
                io_file = json!(io_file),
                io_out = json!(io_out),
                file_name = json!(format!("io-{tag}")),
                out_name = json!(format!("io-{tag}-out")),
            ))?;

            check(
                outcome["tokenOk"] == true
                    && outcome["dataReadOk"] == true
                    && outcome["dataReadLen"] == 100
                    && outcome["ranged"]
                        == json!([
                            {"status": 206, "len": 200},
                            {"status": 206, "len": 200},
                            {"status": 206, "len": 200}
                        ])
                    && outcome["elapsedMs"].as_u64().unwrap_or(0) >= 650
                    && outcome["missingInstOk"] == false
                    && outcome["deniedStatus"] == 429
                    && outcome["deniedSize"] == 0
                    && outcome["okWriteStatus"] == 200
                    && outcome["committedText"] == "x"
                    && outcome["badErrnos"] == json!(["EINVAL", "EINVAL", "EINVAL", "EINVAL"])
                    && outcome["unlimitedStatus"] == 206
                    && outcome["unlimitedLen"] == 2,
                format!("live io.max pacing assertions failed: {outcome}"),
            )?;
            no_exceptions(&io_page)?;
            Ok(())
        })();

        let _ = api_delete_cloudfs_claim(&mut admin, &io_claim);
        part_c?;
    }

    // --- Part D: Live /api/sys cookie isolation, CSRF Origin, read-token Range, batch & ServiceAuth invariants ---
    {
        let mut root = http_root_client(ctx, &root_pw)?;
        let sys_base = format!("/sys-{tag}");
        let ann_user = format!("sysann{tag}");
        let ann_pw = format!("sys-pass-{tag}-secret");

        let part_d = (|| -> Result<()> {
            // D1. CSRF / Origin enforcement + retired X-Registry refusal.
            let mut csrf_client = HttpClient::new(ctx.base_url)?
                .with_default_header("CF-Connecting-IP", format!("csrf-{tag}"));
            let bad_origin = csrf_client.post_json(
                "/api/sys",
                &[("Origin", "https://evil.example")],
                &json!({"calls": ["getcreds"]}),
            )?;
            check(
                bad_origin.status == 403,
                format!("cross-origin /api/sys must return 403, got {}", bad_origin.status),
            )?;
            let missing_origin = csrf_client.post_json(
                "/api/sys",
                &[],
                &json!({"calls": ["getcreds"]}),
            )?;
            check(
                missing_origin.status == 403,
                format!("missing Origin on /api/sys must return 403, got {}", missing_origin.status),
            )?;
            let retired_registry = root.post_json(
                "/api/sys",
                &[("X-Registry", "1")],
                &json!({"calls": [{"proc_init": {"boot": "retired"}}]}),
            )?;
            check(
                retired_registry.status == 403,
                format!("retired X-Registry must return 403, got {}", retired_registry.status),
            )?;

            // D2. Batch size limit (257 -> 400) & unknown syscall -> 400.
            let over_batch = root.post_json(
                "/api/sys",
                &[],
                &json!({"calls": vec!["getcreds"; 257]}),
            )?;
            check(over_batch.status == 400, format!("257-call batch must return 400, got {}", over_batch.status))?;
            let bad_call = root.post_json(
                "/api/sys",
                &[],
                &json!({"calls": [{"frobnicate": {}}]}),
            )?;
            check(bad_call.status == 400, format!("unknown call must return 400, got {}", bad_call.status))?;

            // D3. Register non-wheel user `ann`: un-reauthenticated sudo denied (EACCES,
            // Phase 2 self step-up `pqcSudo`), retired /api/sys sudo call -> ENOSYS.
            let mut ann = ctx.http_client()?;
            let reg = api_register_user(&mut ann, &ann_user, &ann_pw, true)?;
            check(
                reg.status == 200 || reg.status == 201,
                format!("register {ann_user} failed ({}): {}", reg.status, reg.text()),
            )?;
            if ann.cookie_header().is_none() {
                let lg = api_login(&mut ann, &ann_user, &ann_pw)?;
                check(lg.status == 200, format!("login {ann_user} failed: {}", lg.status))?;
            }
            let sudo_refused = http_sys(&mut ann, json!([{"stat": {"path": "/"}}]), Some(json!({"sudo": true})))?;
            let sudo_detail = sudo_refused[0]["err"]["detail"].as_str().unwrap_or("");
            check(
                sudo_refused[0]["err"]["errno"] == "EACCES"
                    && sudo_detail.contains("reauthentication"),
                format!(
                    "un-reauthenticated sudo must fail EACCES with reauthentication detail: {sudo_refused:?}"
                ),
            )?;
            let retired_sudo = http_sys_one(
                &mut ann,
                json!({"sudo": {"password": ann_pw, "revoke": false}}),
            )?;
            check(
                retired_sudo["err"]["errno"] == "ENOSYS",
                format!("retired /api/sys sudo must fail ENOSYS: {retired_sudo}"),
            )?;

            // D4. Two unauthenticated guest cookie sessions get isolated fd tables (`fd: 3` each).
            let fds_dir = format!("{sys_base}/fds");
            http_mkdirp(&mut root, &fds_dir)?;
            http_call(&mut root, json!({"chmod": {"path": sys_base, "mode": 0o1777}}))?;
            http_call(&mut root, json!({"chmod": {"path": fds_dir, "mode": 0o1777}}))?;

            let mut g1 = ctx.http_client()?;
            let mut g2 = ctx.http_client()?;
            let g1_creds = http_call(&mut g1, json!("getcreds"))?;
            check(
                g1_creds["user"]
                    .as_str()
                    .is_some_and(|u| u.starts_with("guest-"))
                    && g1_creds["signed_in"] == false
                    && g1.cookie_header().is_some(),
                format!("expected guest cookie session: {g1_creds}"),
            )?;
            let o1 = http_call(
                &mut g1,
                json!({"open": {"path": format!("{fds_dir}/one.txt"), "flags": O_WRONLY | O_CREAT, "mode": 0o644, "size": 3}}),
            )?;
            let o2 = http_call(
                &mut g2,
                json!({"open": {"path": format!("{fds_dir}/two.txt"), "flags": O_WRONLY | O_CREAT, "mode": 0o644, "size": 3}}),
            )?;
            check(
                o1["fd"] == 3 && o2["fd"] == 3,
                format!("guest sessions should have independent fd 3: o1={o1} o2={o2}"),
            )?;
            check(
                g2.put_bytes("/api/pwrite?fd=3&index=0", &[], b"two")?.status == 200
                    && g1.put_bytes("/api/pwrite?fd=3&index=0", &[], b"one")?.status == 200,
                "guest pwrite fd=3 failed",
            )?;
            http_call(&mut g1, json!({"close": {"fd": 3}}))?;
            check(
                http_errno(&mut g1, json!({"close": {"fd": 3}}))?.as_deref() == Some("EBADF"),
                "double close must return EBADF",
            )?;
            http_call(&mut g2, json!({"close": {"fd": 3}}))?;
            check(
                token_get(&mut root, &format!("{fds_dir}/one.txt"), &[])?.text() == "one"
                    && token_get(&mut root, &format!("{fds_dir}/two.txt"), &[])?.text() == "two",
                "guest isolated writes content mismatch",
            )?;

            // D5. Read token + HTTP Range 206 + cross-session & post-close refusal + batch {ref:0} + FICLONE.
            let played_path = format!("{sys_base}/played.txt");
            let played_text = "a file a player reads in many ranges\n";
            let batch_res = http_sys(
                &mut ann,
                json!([
                    {"open": {"path": played_path, "flags": O_WRONLY | O_CREAT | O_TRUNC, "mode": 0o644}},
                    {"pwrite": {"fd": {"ref": 0}, "index": 0, "data": STANDARD.encode(played_text)}},
                    {"close": {"fd": {"ref": 0}}},
                ]),
                None,
            )?;
            check(
                batch_res[1]["ok"]["committed"] == 0 && batch_res[2]["ok"]["size"] == played_text.len(),
                format!("inline batch write failed: {batch_res:?}"),
            )?;

            let opened_r = http_call(&mut ann, json!({"open": {"path": played_path, "flags": 0}}))?;
            let read_tok = opened_r["token"]
                .as_str()
                .ok_or_else(|| fail(format!("missing read token: {opened_r}")))?
                .to_owned();
            check(
                read_tok.len() == 64 && read_tok.bytes().all(|b| b.is_ascii_hexdigit()),
                format!("invalid read token format: {read_tok}"),
            )?;
            let tok_url = format!("/api/file?token={read_tok}");
            let ranged = ann.get(&tok_url, &[("Range", "bytes=2-5")])?;
            check(
                ranged.status == 206 && ranged.text() == "file",
                format!("read-token Range 206 mismatch: status={}", ranged.status),
            )?;
            let foreign_tok = root.get(&tok_url, &[])?;
            check(
                foreign_tok.status >= 400,
                format!("another session must be refused read token, got {}", foreign_tok.status),
            )?;
            http_call(&mut ann, json!({"close": {"fd": opened_r["fd"]}}))?;
            let closed_tok = ann.get(&tok_url, &[])?;
            check(
                closed_tok.status >= 400,
                format!("closed read token must be refused, got {}", closed_tok.status),
            )?;

            // FICLONE shares version without copying.
            let clone_dst = format!("{sys_base}/played-clone.txt");
            let pair = http_sys(
                &mut ann,
                json!([
                    {"open": {"path": played_path, "flags": 0}},
                    {"open": {"path": clone_dst, "flags": O_WRONLY | O_CREAT | O_EXCL, "mode": 0o600, "size": played_text.len()}},
                ]),
                None,
            )?;
            let cloned = http_sys(
                &mut ann,
                json!([
                    {"ioctl": {"fd": pair[1]["ok"]["fd"], "request": FICLONE, "arg": pair[0]["ok"]["fd"]}},
                    {"close": {"fd": pair[1]["ok"]["fd"]}},
                    {"close": {"fd": pair[0]["ok"]["fd"]}},
                ]),
                None,
            )?;
            let clone_read = http_call(
                &mut ann,
                json!({"pread": {"path": clone_dst, "offset": 0, "count": 1024}}),
            )?;
            let clone_bytes = STANDARD
                .decode(clone_read["data"].as_str().unwrap_or_default())
                .map_err(|e| fail(format!("decode FICLONE pread base64: {e}")))?;
            let clone_open = http_call(&mut ann, json!({"open": {"path": clone_dst, "flags": 0}}))?;
            let clone_tok = clone_open["token"]
                .as_str()
                .ok_or_else(|| fail(format!("missing clone read token: {clone_open}")))?;
            let clone_get = ann.get(&format!("/api/file?token={clone_tok}"), &[])?;
            http_call(&mut ann, json!({"close": {"fd": clone_open["fd"]}}))?;
            let guest_clone_err =
                http_errno(&mut g1, json!({"open": {"path": clone_dst, "flags": 0}}))?;
            check(
                cloned[0].get("ok").is_some()
                    && cloned[1]["ok"]["version"] == cloned[2]["ok"]["version"]
                    && clone_bytes == played_text.as_bytes()
                    && clone_get.status == 200
                    && clone_get.text() == played_text
                    && guest_clone_err.as_deref() == Some("EACCES"),
                format!(
                    "FICLONE failed: cloned={cloned:?} pread_len={} get_status={} get_body={:?} guest_err={guest_clone_err:?}",
                    clone_bytes.len(),
                    clone_get.status,
                    clone_get.text(),
                ),
            )?;

            Ok(())
        })();

        let _ = http_rmrf(&mut root, &sys_base);
        part_d?;
    }

    Ok(())
}
