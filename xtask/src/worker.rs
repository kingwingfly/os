//! Cloudflare Worker compilation, provenance verification, and isolated `cf@1.1.0` workspace management.
//!
//! Compiles `crates/worker` strictly into `<TARGET_DIR>/os/worker/` (`index.js`, `index_bg.wasm`,
//! `entry.js`, `worker-provenance.json`) and stages thin re-export config wrappers inside
//! `<TARGET_DIR>/os/cf/{workspace,dry-run}/` so `cf build`, `cf dev`, and `cf deploy` emit
//! `.cloudflare/output/v1/` and local state strictly inside `<TARGET_DIR>/os/cf/` — keeping zero
//! compiled Worker artifacts or `.cloudflare`/`.wrangler`/`.cf` state inside the repository or `$HOME`.

use crate::{Result, package, paths};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha384};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use url::Url;

const WORKER_PROVENANCE_FILE: &str = "worker-provenance.json";

#[allow(dead_code)]
pub struct WorkerArtifacts {
    pub worker_dir: PathBuf,
    pub index_js: PathBuf,
    pub index_wasm: PathBuf,
    pub entry_js: PathBuf,
    pub cf_workspace: PathBuf,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkerProvenance {
    format: String,
    version: u32,
    rust_source_sha384: String,
    cargo_lock_sha384: String,
    mount_relay_sha384: String,
    index_js_sha384: String,
    index_wasm_sha384: String,
}

fn sha384_hex(bytes: &[u8]) -> String {
    os_image::hex(&Sha384::digest(bytes))
}

fn find_in_path(binary: &str) -> Option<PathBuf> {
    let path_var = env::var_os("PATH")?;
    for dir in env::split_paths(&path_var) {
        let candidate = dir.join(binary);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn find_esbuild(repo_root: &Path) -> Option<PathBuf> {
    let arch_dir = match (env::consts::OS, env::consts::ARCH) {
        ("linux", "x86_64") => Some("linux-x64"),
        ("linux", "aarch64") => Some("linux-arm64"),
        ("macos", "x86_64") => Some("darwin-x64"),
        ("macos", "aarch64") => Some("darwin-arm64"),
        _ => None,
    };
    if let Some(sub) = arch_dir {
        let native = repo_root
            .join("node_modules/@esbuild")
            .join(sub)
            .join("bin/esbuild");
        if native.is_file() {
            return Some(native);
        }
    }
    let bin = repo_root.join("node_modules/.bin/esbuild");
    if bin.is_file() {
        return Some(bin);
    }
    find_in_path("esbuild")
}

/// Emit `<worker_dir>/entry.js` importing `./index.js` and `<repo>/crates/worker/mount-relay.js`.
pub fn write_worker_entry(worker_dir: &Path, repo_root: &Path) -> Result<PathBuf> {
    fs::create_dir_all(worker_dir)?;
    let mount_relay = repo_root.join("crates/worker/mount-relay.js");
    let mount_relay_str = serde_json::to_string(
        mount_relay
            .to_str()
            .ok_or("non-UTF8 crates/worker/mount-relay.js path")?,
    )?;
    let entry_src = format!(
        "// Generated Worker entry point in <TARGET_DIR>/os/worker/entry.js (zero repo writes).\n\
         import worker, * as exports from './index.js';\n\
         import {{ mountRoute }} from {mount_relay_str};\n\
         export {{ MountRelay }} from {mount_relay_str};\n\
         export default class OsWorker extends worker {{\n\
         \x20 fetch(request) {{\n\
         \x20   return new URL(request.url).pathname.startsWith('/api/mounts/')\n\
         \x20     ? mountRoute(request, this.env)\n\
         \x20     : super.fetch(request);\n\
         \x20 }}\n\
         }}\n\
         export const OsAuthority = exports.OsAuthority;\n\
         export const Machine = exports.Machine;\n\
         export const JobRunner = exports.JobRunner;\n\
         export const JobRunnerV2 = exports.JobRunnerV2;\n\
         export const ModuleCompiler = exports.ModuleCompiler;\n\
         export const ModuleCompilerV2 = exports.ModuleCompilerV2;\n\
         export const StorageVolume = exports.StorageVolume;\n\
         export const ClusterState = exports.ClusterState;\n\
         export const OverlayRelay = exports.OverlayRelay;\n"
    );
    let entry_path = worker_dir.join("entry.js");
    if fs::read_to_string(&entry_path).ok().as_deref() != Some(&entry_src) {
        package::replace(&entry_path, entry_src.as_bytes())?;
    }
    Ok(entry_path)
}

fn write_if_changed(path: &Path, contents: &str) -> Result<()> {
    if fs::read_to_string(path).ok().as_deref() != Some(contents) {
        package::replace(path, contents.as_bytes())?;
    }
    Ok(())
}

fn file_url_json(path: &Path) -> Result<String> {
    let url = Url::from_file_path(path)
        .map_err(|()| format!("failed to convert {} to file:// URL", path.display()))?;
    Ok(serde_json::to_string(url.as_str())?)
}

fn ensure_node_modules_link(workspace_dir: &Path, repo_root: &Path) -> Result<()> {
    let repo_nm = repo_root.join("node_modules");
    if !repo_nm.is_dir() {
        return Ok(());
    }
    let link_path = workspace_dir.join("node_modules");
    if let Ok(meta) = fs::symlink_metadata(&link_path) {
        if meta.file_type().is_symlink() {
            if fs::read_link(&link_path).ok().as_deref() == Some(repo_nm.as_path()) {
                return Ok(());
            }
            fs::remove_file(&link_path)?;
        } else {
            return Err(format!(
                "refusing to overwrite non-symlink {}",
                link_path.display()
            )
            .into());
        }
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&repo_nm, &link_path)?;
    }
    #[cfg(windows)]
    {
        std::os::windows::fs::symlink_dir(&repo_nm, &link_path)?;
    }
    Ok(())
}

/// Stage an isolated `cf@1.1.0` working directory under `<TARGET_DIR>/os/cf/` (e.g. `workspace`
/// or `dry-run`) containing minimal `package.json`, symlinked `node_modules`, and thin re-export
/// wrappers for `<repo>/cloudflare.config.ts` and `<repo>/wrangler.config.ts`.
///
/// Running `cf dev`, `cf build`, or `cf deploy` with `current_dir(workspace_dir)` ensures
/// `.cloudflare/output/v1/` and any default `.cloudflare/` metadata land strictly inside
/// `<TARGET_DIR>/os/cf/` with zero writes into the repository working tree.
pub fn prepare_cf_workspace(workspace_dir: &Path, repo_root: &Path) -> Result<PathBuf> {
    fs::create_dir_all(paths::cf_dir()?)?;
    fs::create_dir_all(paths::cf_state_dir()?)?;
    fs::create_dir_all(paths::cf_logs_dir()?)?;
    fs::create_dir_all(paths::cf_config_dir()?)?;
    fs::create_dir_all(paths::cf_cache_dir()?)?;
    fs::create_dir_all(workspace_dir)?;

    let pkg_raw = fs::read_to_string(repo_root.join("package.json"))?;
    let pkg: serde_json::Value = serde_json::from_str(&pkg_raw)?;
    let dev_deps = pkg
        .get("devDependencies")
        .and_then(|v| v.as_object())
        .ok_or("package.json missing devDependencies")?;
    let cf_ver = dev_deps
        .get("cf")
        .and_then(|v| v.as_str())
        .ok_or("package.json missing devDependencies.cf")?;
    let wrangler_ver = dev_deps
        .get("wrangler")
        .and_then(|v| v.as_str())
        .ok_or("package.json missing devDependencies.wrangler")?;

    let workspace_pkg = serde_json::to_string_pretty(&serde_json::json!({
        "name": "os-cf-workspace",
        "private": true,
        "type": "module",
        "devDependencies": {
            "cf": cf_ver,
            "wrangler": wrangler_ver
        }
    }))? + "\n";
    write_if_changed(&workspace_dir.join("package.json"), &workspace_pkg)?;

    ensure_node_modules_link(workspace_dir, repo_root)?;

    let cf_config_url = file_url_json(&repo_root.join("cloudflare.config.ts"))?;
    let cf_wrapper = format!(
        "// Auto-generated by `cargo xtask` inside `<TARGET_DIR>/os/cf/` (zero repo writes).\n\
         export {{ default }} from {cf_config_url};\n"
    );
    write_if_changed(&workspace_dir.join("cloudflare.config.ts"), &cf_wrapper)?;

    let wrangler_config_url = file_url_json(&repo_root.join("wrangler.config.ts"))?;
    let wrangler_wrapper = format!(
        "// Auto-generated by `cargo xtask` inside `<TARGET_DIR>/os/cf/` (zero repo writes).\n\
         export {{ default }} from {wrangler_config_url};\n"
    );
    write_if_changed(&workspace_dir.join("wrangler.config.ts"), &wrangler_wrapper)?;

    Ok(workspace_dir.to_path_buf())
}

fn current_worker_inputs(repo_root: &Path) -> Result<(String, String, String)> {
    let rust_source_sha384 = package::rust_source_digest()?;
    let cargo_lock_sha384 = sha384_hex(&fs::read(repo_root.join("Cargo.lock"))?);
    let mount_relay_sha384 = sha384_hex(&fs::read(repo_root.join("crates/worker/mount-relay.js"))?);
    Ok((rust_source_sha384, cargo_lock_sha384, mount_relay_sha384))
}

/// Verify `<TARGET_DIR>/os/worker/` matches current checkout sources and on-disk compiled artifacts.
pub fn verify_worker_provenance() -> Result<()> {
    let repo_root = paths::workspace_root();
    let worker_dir = paths::worker_dir()?;
    let prov_path = worker_dir.join(WORKER_PROVENANCE_FILE);
    let raw = fs::read(&prov_path).map_err(|_| {
        format!(
            "missing worker provenance {}; rebuild with `cargo xtask build --worker-only`",
            prov_path.display()
        )
    })?;
    let prov: WorkerProvenance = serde_json::from_slice(&raw)?;
    if prov.format != "os.worker-build" || prov.version != 1 {
        return Err(
            "invalid worker provenance format; rebuild with `cargo xtask build --worker-only`"
                .into(),
        );
    }
    let (rust_sha, lock_sha, relay_sha) = current_worker_inputs(repo_root)?;
    if prov.rust_source_sha384 != rust_sha
        || prov.cargo_lock_sha384 != lock_sha
        || prov.mount_relay_sha384 != relay_sha
    {
        return Err(
            "Worker build is stale relative to current checkout sources; run `cargo xtask build --worker-only`"
                .into(),
        );
    }
    let index_js = worker_dir.join("index.js");
    let index_wasm = worker_dir.join("index_bg.wasm");
    if sha384_hex(&fs::read(&index_js)?) != prov.index_js_sha384
        || sha384_hex(&fs::read(&index_wasm)?) != prov.index_wasm_sha384
    {
        return Err(
            "Worker artifacts on disk differ from worker-provenance.json; rebuild with `cargo xtask build --worker-only`"
                .into(),
        );
    }
    Ok(())
}

/// Build the Cloudflare Worker (`crates/worker`) directly into `<TARGET_DIR>/os/worker/`
/// (zero files written inside `<repo>/crates/worker/build/` or `$HOME/.cache/`), write
/// `entry.js` and `worker-provenance.json`, and optionally stage `<TARGET_DIR>/os/cf/workspace/`.
pub fn build_worker(jobs: Option<usize>, write_workspace: bool) -> Result<WorkerArtifacts> {
    let repo_root = paths::workspace_root();
    let worker_dir = paths::worker_dir()?;
    let worker_cache = paths::worker_cache_dir()?;
    fs::create_dir_all(&worker_dir)?;
    fs::create_dir_all(&worker_cache)?;

    let legacy_build = repo_root.join("crates/worker/build");
    let legacy_existed_before = legacy_build.exists();

    let (rust_before, lock_before, relay_before) = current_worker_inputs(repo_root)?;

    let mut cmd = Command::new("worker-build");
    cmd.current_dir(repo_root)
        .arg("--release")
        .arg("--out-dir")
        .arg(&worker_dir)
        .arg(repo_root.join("crates/worker"))
        .arg("--")
        .arg("--locked");
    if let Some(j) = jobs {
        cmd.arg("--jobs").arg(j.to_string());
    }
    // Redirect worker-build's internal tool cache strictly inside `<TARGET_DIR>/os/cache/worker-build`.
    cmd.env("XDG_CACHE_HOME", &worker_cache);
    if env::var_os("WASM_BINDGEN_BIN").is_none()
        && let Some(wb) = find_in_path("wasm-bindgen")
    {
        cmd.env("WASM_BINDGEN_BIN", wb);
    }
    if env::var_os("ESBUILD_BIN").is_none()
        && let Some(es) = find_esbuild(repo_root)
    {
        cmd.env("ESBUILD_BIN", es);
    }
    if env::var_os("WASM_OPT_BIN").is_none()
        && let Some(wo) = find_in_path("wasm-opt")
    {
        cmd.env("WASM_OPT_BIN", wo);
    }

    let status = cmd
        .status()
        .map_err(|e| format!("failed to run worker-build (is worker-build installed?): {e}"))?;
    if !status.success() {
        return Err(format!("worker-build failed with {status}").into());
    }

    let index_js = worker_dir.join("index.js");
    let index_wasm = worker_dir.join("index_bg.wasm");
    if !index_js.is_file() || fs::metadata(&index_js)?.len() == 0 {
        return Err(format!("worker build did not produce {}", index_js.display()).into());
    }
    if !index_wasm.is_file() || fs::metadata(&index_wasm)?.len() == 0 {
        return Err(format!("worker build did not produce {}", index_wasm.display()).into());
    }
    if !legacy_existed_before && legacy_build.exists() {
        return Err(format!(
            "worker build unexpectedly created legacy directory {}",
            legacy_build.display()
        )
        .into());
    }

    let (rust_after, lock_after, relay_after) = current_worker_inputs(repo_root)?;
    if (rust_before, lock_before, relay_before)
        != (rust_after.clone(), lock_after.clone(), relay_after.clone())
    {
        return Err("Worker inputs changed during compilation; rebuild before deploying".into());
    }
    let prov = WorkerProvenance {
        format: "os.worker-build".into(),
        version: 1,
        rust_source_sha384: rust_after,
        cargo_lock_sha384: lock_after,
        mount_relay_sha384: relay_after,
        index_js_sha384: sha384_hex(&fs::read(&index_js)?),
        index_wasm_sha384: sha384_hex(&fs::read(&index_wasm)?),
    };
    package::replace(
        &worker_dir.join(WORKER_PROVENANCE_FILE),
        &serde_json::to_vec_pretty(&prov)?,
    )?;

    let entry_js = write_worker_entry(&worker_dir, repo_root)?;
    let cf_workspace = if write_workspace {
        prepare_cf_workspace(&paths::cf_workspace_dir()?, repo_root)?
    } else {
        paths::cf_workspace_dir()?
    };

    println!(
        "Worker built: {} (cf workspace: {})",
        worker_dir.display(),
        cf_workspace.display()
    );
    Ok(WorkerArtifacts {
        worker_dir,
        index_js,
        index_wasm,
        entry_js,
        cf_workspace,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn prepares_isolated_cf_workspace_and_preserves_security_invariants() {
        let repo = paths::workspace_root();
        let ws = std::env::temp_dir().join(format!(
            "os-xtask-cf-ws-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&ws);

        let prepared = prepare_cf_workspace(&ws, repo).unwrap();
        assert_eq!(prepared, ws);

        let pkg: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(ws.join("package.json")).unwrap()).unwrap();
        assert!(pkg["devDependencies"]["cf"].as_str().is_some());
        assert!(pkg["devDependencies"]["wrangler"].as_str().is_some());

        let cf_wrapper = fs::read_to_string(ws.join("cloudflare.config.ts")).unwrap();
        let wr_wrapper = fs::read_to_string(ws.join("wrangler.config.ts")).unwrap();
        assert!(cf_wrapper.contains("cloudflare.config.ts"));
        assert!(wr_wrapper.contains("wrangler.config.ts"));
        if repo.join("node_modules").is_dir() {
            assert_eq!(
                fs::read_link(ws.join("node_modules")).unwrap(),
                repo.join("node_modules")
            );
        }

        // Calling prepare_cf_workspace a second time is idempotent.
        prepare_cf_workspace(&ws, repo).unwrap();

        // Canonical repository config keeps workers.dev disabled and durable-object container scheduling.
        let cf_src = fs::read_to_string(repo.join("cloudflare.config.ts")).unwrap();
        assert!(cf_src.contains("workersDev: false"));
        assert!(!cf_src.contains("workersDev: true"));
        assert!(cf_src.contains("previewUrls: false"));
        assert!(cf_src.contains("schedulingPolicy: \"durable-object\""));

        let _ = fs::remove_dir_all(&ws);
    }
}
