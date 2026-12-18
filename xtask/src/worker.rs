//! Cloudflare Worker compilation, provenance verification, and generated `wrangler.toml` management.
//!
//! Compiles `crates/worker` strictly into `<TARGET_DIR>/os/worker/` (`index.js`, `index_bg.wasm`,
//! `entry.js`, `worker-provenance.json`) and renders `<TARGET_DIR>/os/wrangler/wrangler.toml`
//! from the repository template, keeping zero compiled Worker artifacts or `.wrangler` state
//! inside the repository or `$HOME`.

use crate::{Result, package, paths};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha384};
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

const WORKER_PROVENANCE_FILE: &str = "worker-provenance.json";

#[allow(dead_code)]
pub struct WorkerArtifacts {
    pub worker_dir: PathBuf,
    pub index_js: PathBuf,
    pub index_wasm: PathBuf,
    pub entry_js: PathBuf,
    pub wrangler_config: PathBuf,
}

#[derive(Clone, Debug, Default)]
pub struct WranglerConfigOptions {
    pub dist_dir: Option<PathBuf>,
    pub worker_entry: Option<PathBuf>,
    pub name_override: Option<String>,
    pub var_overrides: BTreeMap<String, String>,
    pub omit_build: bool,
    pub disable_containers: bool,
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

/// Compute a relative path from `base_dir` to `target` so Wrangler 4's `path.join(configDir, p)`
/// resolves `watch_dir` entries accurately without double-prefixing absolute paths.
fn relative_path_from(base_dir: &Path, target: &Path) -> PathBuf {
    let base_comps: Vec<Component<'_>> = base_dir.components().collect();
    let target_comps: Vec<Component<'_>> = target.components().collect();
    let mut common = 0usize;
    while common < base_comps.len()
        && common < target_comps.len()
        && base_comps[common] == target_comps[common]
    {
        common += 1;
    }
    let mut rel = PathBuf::new();
    for _ in common..base_comps.len() {
        rel.push("..");
    }
    for comp in &target_comps[common..] {
        rel.push(comp.as_os_str());
    }
    if rel.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        rel
    }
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
         export const ModuleCompiler = exports.ModuleCompiler;\n\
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

fn replace_once(text: &str, needle: &str, replacement: &str, label: &str) -> Result<String> {
    let count = text.matches(needle).count();
    if count != 1 {
        return Err(format!(
            "wrangler.toml template mismatch for {label}: expected 1 match of {needle:?}, found {count}"
        )
        .into());
    }
    Ok(text.replacen(needle, replacement, 1))
}

fn replace_build_section(template: &str, replacement: &str) -> Result<String> {
    let start = template
        .find("\n[build]\n")
        .map(|i| i + 1)
        .or_else(|| template.starts_with("[build]\n").then_some(0))
        .ok_or("wrangler.toml template missing [build] section")?;
    let after_header = start + "[build]\n".len();
    let end = template[after_header..]
        .find("\n[")
        .map(|rel| after_header + rel + 1)
        .unwrap_or(template.len());
    let mut out = String::with_capacity(template.len() + replacement.len());
    out.push_str(&template[..start]);
    out.push_str(replacement);
    out.push_str(&template[end..]);
    Ok(out)
}

fn apply_var_overrides(config: &str, overrides: &BTreeMap<String, String>) -> Result<String> {
    if overrides.is_empty() {
        return Ok(config.to_string());
    }
    let vars_start = config
        .find("\n[vars]\n")
        .map(|i| i + 1)
        .or_else(|| config.starts_with("[vars]\n").then_some(0))
        .ok_or("wrangler.toml template missing [vars] section")?;
    let body_start = vars_start + "[vars]\n".len();
    let section_end = config[body_start..]
        .find("\n[")
        .map(|rel| body_start + rel + 1)
        .unwrap_or(config.len());

    let mut remaining = overrides.clone();
    let mut new_lines = Vec::new();
    for line in config[body_start..section_end].lines() {
        let trimmed = line.trim_start();
        let mut replaced = false;
        if let Some((lhs, _)) = trimmed.split_once('=') {
            let key = lhs.trim();
            if let Some(val) = remaining.remove(key) {
                new_lines.push(format!("{key} = {}", serde_json::to_string(&val)?));
                replaced = true;
            }
        }
        if !replaced {
            new_lines.push(line.to_string());
        }
    }
    for (key, val) in remaining {
        new_lines.push(format!("{key} = {}", serde_json::to_string(&val)?));
    }

    let mut out = String::with_capacity(config.len() + 128);
    out.push_str(&config[..body_start]);
    for line in new_lines {
        out.push_str(&line);
        out.push('\n');
    }
    if section_end < config.len() && !out.ends_with("\n\n") {
        out.push('\n');
    }
    out.push_str(&config[section_end..]);
    Ok(out)
}

fn apply_disable_containers(config: &str) -> Result<String> {
    let dev_start = config
        .find("\n[dev]\n")
        .map(|i| i + 1)
        .or_else(|| config.starts_with("[dev]\n").then_some(0))
        .ok_or("wrangler.toml template missing [dev] section")?;
    let body_start = dev_start + "[dev]\n".len();
    let section_end = config[body_start..]
        .find("\n[")
        .map(|rel| body_start + rel + 1)
        .unwrap_or(config.len());
    let body = &config[body_start..section_end];
    if body.contains("enable_containers") {
        return Ok(config.to_string());
    }
    let mut out = String::with_capacity(config.len() + 32);
    out.push_str(&config[..body_start]);
    out.push_str("enable_containers = false\n");
    out.push_str(&config[body_start..]);
    Ok(out)
}

/// Render a standalone Wrangler config from `<repo>/wrangler.toml` with paths resolved
/// for `config_dir` (`<TARGET_DIR>/os/wrangler`), `<TARGET_DIR>/os/{worker,dist}`, and
/// `<repo>/containers/...`.
pub fn render_wrangler_config(
    template: &str,
    repo_root: &Path,
    config_dir: &Path,
    opts: &WranglerConfigOptions,
) -> Result<String> {
    let dist_dir = match &opts.dist_dir {
        Some(d) => d.clone(),
        None => paths::dist_dir()?,
    };
    let worker_entry = match &opts.worker_entry {
        Some(e) => e.clone(),
        None => paths::worker_dir()?.join("entry.js"),
    };
    let repo_str = repo_root.to_str().ok_or("non-UTF8 workspace root")?;
    let entry_json =
        serde_json::to_string(worker_entry.to_str().ok_or("non-UTF8 worker entry path")?)?;
    let dist_json = serde_json::to_string(dist_dir.to_str().ok_or("non-UTF8 dist_dir path")?)?;
    let repo_json = serde_json::to_string(repo_str)?;

    let mut out = template.to_string();
    if let Some(name) = &opts.name_override {
        out = replace_once(
            &out,
            "name = \"os\"",
            &format!("name = {}", serde_json::to_string(name)?),
            "worker name",
        )?;
    }

    if out.contains("main = \"crates/worker/entry.js\"") {
        out = replace_once(
            &out,
            "main = \"crates/worker/entry.js\"",
            &format!("main = {entry_json}"),
            "main",
        )?;
    } else if out.contains("main = \"./crates/worker/entry.js\"") {
        out = replace_once(
            &out,
            "main = \"./crates/worker/entry.js\"",
            &format!("main = {entry_json}"),
            "main",
        )?;
    } else {
        return Err("wrangler.toml template missing main = \"crates/worker/entry.js\"".into());
    }

    out = replace_once(
        &out,
        "directory = \"./dist\"",
        &format!("directory = {dist_json}"),
        "assets.directory",
    )?;

    if opts.omit_build {
        out = replace_build_section(&out, "")?;
    } else {
        let watch_dirs = [
            "crates/abi/src",
            "crates/cloud-iam/src",
            "crates/cluster-state/src",
            "crates/core/src",
            "crates/cowtree/src",
            "crates/gui-proto/src",
            "crates/image/src",
            "crates/kernel/src",
            "crates/luks2/src",
            "crates/net-policy/src",
            "crates/oci/src",
            "crates/pqc-auth/src",
            "crates/pqc-common/src",
            "crates/pqc-tunnel/src",
            "crates/pqc-verify/src",
            "crates/sha256/src",
            "crates/varlink/src",
            "crates/vfs/src",
            "crates/worker/src",
        ];
        let mut build_block = String::new();
        build_block.push_str("[build]\n");
        // `--no-wrangler-config` prevents custom rebuilds from rewriting this config file
        // and triggering a Wrangler ConfigController reload loop.
        build_block.push_str("command = \"cargo xtask build --worker-only --no-wrangler-config\"\n");
        build_block.push_str(&format!("cwd = {repo_json}\n"));
        build_block.push_str("watch_dir = [\n");
        for rel in watch_dirs {
            // Wrangler 4 normalizes `watch_dir` via `path.join(configDir, entry)`; relative paths
            // from `config_dir` resolve cleanly to `<repo>/crates/...`.
            let rel_watch = relative_path_from(config_dir, &repo_root.join(rel));
            let watch_json =
                serde_json::to_string(rel_watch.to_str().ok_or("non-UTF8 watch_dir")?)?;
            build_block.push_str(&format!("  {watch_json},\n"));
        }
        build_block.push_str("]\n\n");
        out = replace_build_section(&out, &build_block)?;
    }

    let jobs_df = serde_json::to_string(
        repo_root
            .join("containers/jobs/Dockerfile")
            .to_str()
            .ok_or("non-UTF8 jobs Dockerfile path")?,
    )?;
    let compiler_df = serde_json::to_string(
        repo_root
            .join("containers/compiler/Dockerfile")
            .to_str()
            .ok_or("non-UTF8 compiler Dockerfile path")?,
    )?;
    out = replace_once(
        &out,
        "image = \"./containers/jobs/Dockerfile\"",
        &format!("image = {jobs_df}"),
        "jobs Dockerfile",
    )?;
    out = replace_once(
        &out,
        "image = \"./containers/compiler/Dockerfile\"",
        &format!("image = {compiler_df}"),
        "compiler Dockerfile",
    )?;
    let ctx_count = out.matches("image_build_context = \".\"").count();
    if ctx_count == 0 {
        return Err("wrangler.toml template missing image_build_context = \".\"".into());
    }
    out = out.replace(
        "image_build_context = \".\"",
        &format!("image_build_context = {repo_json}"),
    );

    if opts.disable_containers {
        out = apply_disable_containers(&out)?;
    }
    out = apply_var_overrides(&out, &opts.var_overrides)?;
    Ok(format!(
        "# Auto-generated by `cargo xtask` from {repo_str}/wrangler.toml.\n# Do not edit; regenerate via `cargo xtask build --worker-only`, `cargo xtask dev`, or `cargo xtask deploy`.\n\n{out}"
    ))
}

pub fn write_generated_wrangler_config_to(
    config_path: &Path,
    opts: &WranglerConfigOptions,
) -> Result<PathBuf> {
    let repo_root = paths::workspace_root();
    let template = fs::read_to_string(repo_root.join("wrangler.toml"))?;
    let wrangler_dir = paths::wrangler_dir()?;
    fs::create_dir_all(&wrangler_dir)?;
    fs::create_dir_all(paths::wrangler_state_dir()?)?;
    fs::create_dir_all(paths::wrangler_logs_dir()?)?;
    fs::create_dir_all(paths::wrangler_config_dir()?)?;
    fs::create_dir_all(paths::wrangler_cache_dir()?)?;
    let config_dir = config_path.parent().unwrap_or(&wrangler_dir);
    fs::create_dir_all(config_dir)?;
    let rendered = render_wrangler_config(&template, repo_root, config_dir, opts)?;
    // Avoid touching mtime if the generated config is byte-identical.
    if fs::read_to_string(config_path).ok().as_deref() != Some(&rendered) {
        package::replace(config_path, rendered.as_bytes())?;
    }
    Ok(config_path.to_path_buf())
}

pub fn write_generated_wrangler_config(opts: &WranglerConfigOptions) -> Result<PathBuf> {
    let config_path = paths::wrangler_config_path()?;
    write_generated_wrangler_config_to(&config_path, opts)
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
        return Err("invalid worker provenance format; rebuild with `cargo xtask build --worker-only`".into());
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
/// `entry.js` and `worker-provenance.json`, and optionally update `<TARGET_DIR>/os/wrangler/wrangler.toml`.
pub fn build_worker(
    jobs: Option<usize>,
    dist_dir: Option<PathBuf>,
    write_config: bool,
) -> Result<WorkerArtifacts> {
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
    if (rust_before, lock_before, relay_before) != (rust_after.clone(), lock_after.clone(), relay_after.clone()) {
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
    let wrangler_config = if write_config {
        write_generated_wrangler_config(&WranglerConfigOptions {
            dist_dir,
            worker_entry: Some(entry_js.clone()),
            ..WranglerConfigOptions::default()
        })?
    } else {
        paths::wrangler_config_path()?
    };

    println!(
        "Worker built: {} (config: {})",
        worker_dir.display(),
        wrangler_config.display()
    );
    Ok(WorkerArtifacts {
        worker_dir,
        index_js,
        index_wasm,
        entry_js,
        wrangler_config,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_isolated_wrangler_config_with_relative_watch_dirs_and_workers_dev_false() {
        let repo = paths::workspace_root();
        let template = fs::read_to_string(repo.join("wrangler.toml")).unwrap();
        let config_dir = Path::new("/tmp/target-test/os/wrangler");
        let mut vars = BTreeMap::new();
        vars.insert("REGISTRATION_MODE".into(), "closed".into());
        vars.insert("OS_IMAGE_TRUST_SHA384".into(), "a".repeat(96));
        let rendered = render_wrangler_config(
            &template,
            repo,
            config_dir,
            &WranglerConfigOptions {
                dist_dir: Some(PathBuf::from("/tmp/target-test/os/dist")),
                worker_entry: Some(PathBuf::from("/tmp/target-test/os/worker/entry.js")),
                name_override: Some("os-prod".into()),
                var_overrides: vars,
                omit_build: false,
                disable_containers: true,
            },
        )
        .unwrap();

        assert!(rendered.contains("workers_dev = false"));
        assert!(!rendered.contains("workers_dev = true"));
        assert!(rendered.contains("preview_urls = false"));
        assert!(rendered.contains("enable_containers = false"));
        assert!(rendered.contains("name = \"os-prod\""));
        assert!(rendered.contains("main = \"/tmp/target-test/os/worker/entry.js\""));
        assert!(rendered.contains("directory = \"/tmp/target-test/os/dist\""));
        assert!(rendered.contains("command = \"cargo xtask build --worker-only --no-wrangler-config\""));
        assert!(rendered.contains("REGISTRATION_MODE = \"closed\""));
        assert!(rendered.contains(&format!("OS_IMAGE_TRUST_SHA384 = \"{}\"", "a".repeat(96))));
        assert!(!rendered.contains("directory = \"./dist\""));
        assert!(!rendered.contains("image_build_context = \".\""));

        // Verify relative `watch_dir` resolves cleanly from `config_dir` back to `<repo>/crates/worker/src`.
        let rel_worker = relative_path_from(config_dir, &repo.join("crates/worker/src"));
        assert!(!rel_worker.is_absolute());
        assert!(rendered.contains(&serde_json::to_string(rel_worker.to_str().unwrap()).unwrap()));
    }
}
