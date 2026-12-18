//! Unified OS build orchestrator (`cargo xtask build`).
//!
//! Owns all Rust/WASM/WASI compilation, `wasm-bindgen`, `wasm-opt`, WASM custom-section
//! stripping, reproducible `dash` shell builds (`shell::build_dash`), Cloudflare Worker builds
//! (`worker::build_worker`), destination ownership checks, and SHA-384 build provenance.
//! Invokes lean JS-only `scripts/bundle-web.mjs` solely for `esbuild`, `binaryen` `.rv1`
//! transforms, and GUI JSON/HTML assembly.

use crate::{Result, package, paths, shell, worker};
use os_image::digest;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha384};
use std::{
    collections::{BTreeMap, BTreeSet},
    env, fs,
    path::{Path, PathBuf},
    process::Command,
};

fn sha384_hex(bytes: &[u8]) -> String {
    os_image::hex(&Sha384::digest(bytes))
}

const RECORD: &str = "build-provenance.json";
const MAX_RAW_WASM_BYTES: u64 = 25 * 1024 * 1024;

const SERVICE_BINS: &[&str] = &[
    "supervise",
    "init",
    "early_init",
    "mountd",
    "exportd",
    "kubelet",
    "netd",
    "compositor",
    "desktop-shell",
    "greeter",
    "gui-sample-doc",
    "gui-sample-pixel",
    "osh",
    "terminal",
    "files",
    "mounts",
    "settings",
    "editor",
    "preview",
    "present-app",
    "sysmon",
];

const SYSTEM_BINS: &[&str] = &[
    "coreutils",
    "utilities",
    "dash",
    "supervise",
    "init",
    "mountd",
    "exportd",
    "kubelet",
    "netd",
    "compositor",
    "desktop-shell",
    "greeter",
    "gui-sample-doc",
    "gui-sample-pixel",
    "osh",
    "terminal",
    "files",
    "mounts",
    "settings",
    "editor",
    "preview",
    "present-app",
    "sysmon",
];

const PREVIEW_GROUPS: &[(&str, &str, &[&str])] = &[
    ("pdf", "release", &["preview_pdf"]),
    ("archive", "release", &["preview_archive"]),
    ("diagram", "size", &["preview_diagram"]),
    (
        "code",
        "release",
        &[
            "preview_code_web",
            "preview_code_systems",
            "preview_code_apps",
            "preview_code_scripts",
        ],
    ),
];

const PREVIEW_BINS: &[&str] = &[
    "preview_pdf",
    "preview_archive",
    "preview_diagram",
    "preview_code_web",
    "preview_code_systems",
    "preview_code_apps",
    "preview_code_scripts",
];

const EXTRA_NATIVE_ARTIFACTS: &[&str] = &[
    "pkg/frontend.js",
    "pkg/frontend_bg.wasm",
    "client_kernel.js",
    "client_kernel_bg.wasm",
    "pqc-verify.js",
    "pqc_verify_bg.wasm",
    "pqc-auth.js",
    "pqc_auth_bg.wasm",
    "pqc-tunnel.js",
    "pqc_tunnel_bg.wasm",
    "usr/bin/early_init.wasm",
];

const REQUIRED_PINNED_BUNDLES: &[&str] = &[
    "offline-sw.js",
    "offline-installer.js",
    "client-kernel.js",
    "console-window.js",
    "greeter.js",
    "shell-session.js",
];

const COMPILER_ENV_KEYS: &[&str] = &["RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "CC", "CFLAGS", "AR"];

const WASM_OPT_BROWSER_FEATURES: &[&str] = &[
    "--enable-bulk-memory",
    "--enable-sign-ext",
    "--enable-mutable-globals",
    "--enable-nontrapping-float-to-int",
    "--enable-reference-types",
    "--enable-multivalue",
    "--enable-simd",
];

#[derive(Clone, Debug, Default)]
pub struct BuildOptions {
    pub out_dir: Option<PathBuf>,
    pub content: Option<PathBuf>,
    pub web_only: bool,
    pub worker: bool,
    pub worker_only: bool,
    pub no_wrangler_config: bool,
    pub jobs: Option<usize>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransformedPair {
    pub raw_sha384: String,
    pub rv1_sha384: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeInventory {
    pub producer_inputs: BTreeMap<String, String>,
    pub artifacts: BTreeMap<String, String>,
    pub transformed_pairs: BTreeMap<String, TransformedPair>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    format: String,
    version: u32,
    inputs: BTreeMap<String, String>,
    files: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    files_sha384: Option<BTreeMap<String, String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    native: Option<NativeInventory>,
}

pub struct VerifiedBuild {
    pub inputs: BTreeMap<String, String>,
    pub files: BTreeMap<String, String>,
}

fn required_native_artifact_paths() -> Vec<String> {
    let mut out: Vec<String> = EXTRA_NATIVE_ARTIFACTS
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    for bin in SYSTEM_BINS {
        out.push(format!("usr/bin/{bin}.wasm"));
        out.push(format!("usr/bin/{bin}.wasm.rv1"));
    }
    for bin in PREVIEW_BINS {
        out.push(format!("{bin}.js"));
        out.push(format!("{bin}_bg.wasm"));
    }
    out.sort();
    out
}

fn read_wasm_leb_u32(bytes: &[u8], pos: &mut usize) -> Result<u32> {
    let mut value: u32 = 0;
    let mut shift: u32 = 0;
    loop {
        if *pos >= bytes.len() || shift > 28 {
            return Err("invalid WebAssembly LEB128 u32".into());
        }
        let byte = bytes[*pos];
        *pos += 1;
        value |= u32::from(byte & 0x7f) << shift;
        if (byte & 0x80) == 0 {
            return Ok(value);
        }
        shift += 7;
    }
}

/// Spec-compliant custom-section stripper removing `name`, `producers`, `sourceMappingURL`,
/// and DWARF `.debug_*` custom sections without modifying code or data sections.
pub fn strip_wasm_custom_sections(bytes: &[u8]) -> Result<Vec<u8>> {
    if bytes.len() < 8 || &bytes[0..4] != b"\0asm" {
        return Err("expected a valid WebAssembly binary header".into());
    }
    let mut kept: Vec<&[u8]> = vec![&bytes[0..8]];
    let mut pos = 8usize;
    let mut removed = 0usize;
    while pos < bytes.len() {
        let sec_start = pos;
        let id = bytes[pos];
        pos += 1;
        let len = read_wasm_leb_u32(bytes, &mut pos)? as usize;
        let body_start = pos;
        let sec_end = body_start
            .checked_add(len)
            .ok_or("WebAssembly section length overflow")?;
        if sec_end > bytes.len() {
            return Err("truncated WebAssembly section".into());
        }
        let mut drop = false;
        if id == 0 {
            let mut name_pos = body_start;
            let name_len = read_wasm_leb_u32(bytes, &mut name_pos)? as usize;
            if let Some(name_end) = name_pos.checked_add(name_len)
                && name_end <= sec_end
                && let Ok(name) = std::str::from_utf8(&bytes[name_pos..name_end])
                && (matches!(name, "name" | "producers" | "sourceMappingURL")
                    || name.starts_with(".debug_"))
            {
                drop = true;
            }
        }
        if drop {
            removed += sec_end - sec_start;
        } else {
            kept.push(&bytes[sec_start..sec_end]);
        }
        pos = sec_end;
    }
    if removed == 0 {
        return Ok(bytes.to_vec());
    }
    let mut out = Vec::with_capacity(bytes.len() - removed);
    for slice in kept {
        out.extend_from_slice(slice);
    }
    Ok(out)
}

fn strip_wasm_file(path: &Path) -> Result<()> {
    let raw = fs::read(path)?;
    let stripped = strip_wasm_custom_sections(&raw)?;
    if stripped.len() != raw.len() {
        fs::write(path, stripped)?;
    }
    Ok(())
}

fn resolve_wasm_opt(root: &Path) -> Option<(PathBuf, Vec<PathBuf>)> {
    let mut candidates = vec![root.join("node_modules/.bin/wasm-opt")];
    if let Ok(git_text) = fs::read_to_string(root.join(".git"))
        && let Some(rest) = git_text.trim().strip_prefix("gitdir:")
    {
        let git_dir = root.join(rest.trim());
        if let Some(common_parent) = git_dir
            .parent()
            .and_then(|p| p.parent())
            .and_then(|p| p.parent())
        {
            candidates.push(common_parent.join("node_modules/.bin/wasm-opt"));
        }
    }
    if let Some(path_var) = env::var_os("PATH") {
        for dir in env::split_paths(&path_var) {
            candidates.push(dir.join("wasm-opt"));
        }
    }
    for candidate in candidates {
        if !candidate.is_file() {
            continue;
        }
        let via_node = fs::read(&candidate)
            .ok()
            .and_then(|b| String::from_utf8(b.into_iter().take(64).collect()).ok())
            .is_some_and(|head| head.starts_with("#!") && head.contains("node"));
        if via_node {
            return Some((PathBuf::from("node"), vec![candidate]));
        }
        return Some((candidate, Vec::new()));
    }
    None
}

fn run_wasm_opt(root: &Path, wasm_path: &Path, label: &str) -> Result<bool> {
    let Some((cmd_bin, prefix)) = resolve_wasm_opt(root) else {
        return Ok(false);
    };
    let mut cmd = Command::new(&cmd_bin);
    for arg in prefix {
        cmd.arg(arg);
    }
    cmd.arg("-Oz")
        .args(WASM_OPT_BROWSER_FEATURES)
        .args(["--strip-debug", "--strip-producers", "-o"])
        .arg(wasm_path)
        .arg(wasm_path);
    let status = cmd
        .status()
        .map_err(|e| format!("failed to run wasm-opt on {label}: {e}"))?;
    if !status.success() {
        return Err(format!("wasm-opt failed on {label} ({status})").into());
    }
    Ok(true)
}

fn run_cargo_build(
    root: &Path,
    args: &[&str],
    jobs: Option<usize>,
    shared_target_dir: Option<&Path>,
) -> Result<()> {
    let mut cmd = Command::new(paths::cargo_bin());
    cmd.current_dir(root).arg("build").args(args);
    if let Some(j) = jobs {
        cmd.arg("--jobs").arg(j.to_string());
    }
    if let Some(target_dir) = shared_target_dir {
        cmd.env("CARGO_TARGET_DIR", target_dir);
    }
    let status = cmd.status()?;
    if !status.success() {
        return Err(format!("cargo build {} failed with {status}", args.join(" ")).into());
    }
    Ok(())
}

fn run_wasm_bindgen(root: &Path, args: &[&str]) -> Result<()> {
    let status = Command::new("wasm-bindgen")
        .current_dir(root)
        .args(args)
        .status()
        .map_err(|e| format!("failed to run wasm-bindgen: {e}"))?;
    if !status.success() {
        return Err(format!("wasm-bindgen {} failed with {status}", args.join(" ")).into());
    }
    Ok(())
}

fn ensure_node_modules(root: &Path) -> Result<()> {
    let has_esbuild = root.join("node_modules/esbuild/package.json").is_file();
    let has_binaryen = root.join("node_modules/binaryen/package.json").is_file();
    if has_esbuild && has_binaryen {
        return Ok(());
    }
    let npm_cache = paths::npm_cache_dir()?;
    fs::create_dir_all(&npm_cache)?;
    println!("Installing locked npm build dependencies (`npm ci --no-audit --no-fund`)...");
    let status = Command::new("npm")
        .current_dir(root)
        .args(["ci", "--no-audit", "--no-fund"])
        .env("npm_config_cache", &npm_cache)
        .status()
        .map_err(|e| format!("failed to run npm ci: {e}"))?;
    if !status.success() {
        return Err(format!("npm ci failed with {status}").into());
    }
    Ok(())
}

// Hash exact output bytes. Retained releases are separate build products; the record
// itself cannot hash itself. Symlinks/special files are never accepted as build output.
fn files_with(
    root: &Path,
    output: bool,
    hasher: fn(&[u8]) -> String,
) -> Result<BTreeMap<String, String>> {
    fn walk(
        root: &Path,
        path: &Path,
        output: bool,
        hasher: fn(&[u8]) -> String,
        result: &mut BTreeMap<String, String>,
    ) -> Result<()> {
        for entry in fs::read_dir(path)? {
            let path = entry?.path();
            let name = path.strip_prefix(root)?.to_str().ok_or("non-UTF8 output")?;
            if output && matches!(name, RECORD | "boot") {
                continue;
            }
            let kind = fs::symlink_metadata(&path)?.file_type();
            if kind.is_dir() {
                walk(root, &path, output, hasher, result)?;
            } else if kind.is_file() {
                result.insert(name.into(), hasher(&fs::read(path)?));
            } else {
                return Err("build output must contain regular files/directories".into());
            }
        }
        Ok(())
    }
    let mut result = BTreeMap::new();
    walk(root, root, output, hasher, &mut result)?;
    Ok(result)
}

fn files(root: &Path, output: bool) -> Result<BTreeMap<String, String>> {
    files_with(root, output, digest)
}

fn files_sha384(root: &Path, output: bool) -> Result<BTreeMap<String, String>> {
    files_with(root, output, sha384_hex)
}

fn parse_record(path: &Path) -> Result<(Vec<u8>, Record)> {
    let meta = fs::symlink_metadata(path)
        .map_err(|_| "missing build provenance; run cargo xtask build")?;
    if !meta.file_type().is_file() {
        return Err("build provenance must be a regular file".into());
    }
    let bytes = fs::read(path)?;
    let record: Record = serde_json::from_slice(&bytes)?;
    if record.format != "os.build" || !matches!(record.version, 1 | 2) || record.inputs.is_empty() {
        return Err("invalid build provenance".into());
    }
    if record.version >= 2 && (record.files_sha384.is_none() || record.native.is_none()) {
        return Err("version 2 build provenance must include files_sha384 and native inventory".into());
    }
    Ok((bytes, record))
}

/// Validate destination ownership BEFORE invalidating provenance or deleting any files
/// (`WEB-R2-P1-13`). Accepts only a nonexistent/empty directory (ignoring `boot/`) OR a
/// directory carrying a valid `build-provenance.json` where every existing non-`boot` file
/// is owned by that inventory.
fn validate_output_dir(out: &Path) -> Result<Option<Record>> {
    let meta = match fs::symlink_metadata(out) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err.into()),
    };
    if !meta.file_type().is_dir() {
        return Err(format!("output path must be a regular directory: {}", out.display()).into());
    }
    let mut has_non_boot = false;
    for entry in fs::read_dir(out)? {
        let entry = entry?;
        if entry.file_name().to_str() != Some("boot") {
            has_non_boot = true;
            break;
        }
    }
    if !has_non_boot {
        return Ok(None);
    }
    let (_, record) = parse_record(&out.join(RECORD)).map_err(|_| {
        format!(
            "refusing to overwrite non-empty output directory without valid {RECORD}: {}",
            out.display()
        )
    })?;
    let existing = files(out, true)?;
    for rel in existing.keys() {
        if !record.files.contains_key(rel) {
            return Err(format!(
                "refusing to modify output directory containing unowned file: {rel}"
            )
            .into());
        }
    }
    Ok(Some(record))
}

fn prune_empty_dirs(base: &Path, current: &Path) -> Result<()> {
    for entry in fs::read_dir(current)? {
        let path = entry?.path();
        if current == base && path.file_name().and_then(|n| n.to_str()) == Some("boot") {
            continue;
        }
        let kind = fs::symlink_metadata(&path)?.file_type();
        if kind.is_dir() {
            prune_empty_dirs(base, &path)?;
            if fs::read_dir(&path)?.next().is_none() {
                fs::remove_dir(&path)?;
            }
        }
    }
    Ok(())
}

/// Remove only previously owned files not in `keep`, plus `build-provenance.json`, and
/// prune empty owned directories. Never touches `boot/` or any unowned path.
fn clean_owned_files(
    out: &Path,
    owned: &BTreeMap<String, String>,
    keep: &BTreeSet<String>,
) -> Result<()> {
    for rel in owned.keys() {
        if keep.contains(rel) {
            continue;
        }
        let path = out.join(rel);
        if fs::symlink_metadata(&path).is_ok() {
            fs::remove_file(&path)?;
        }
    }
    prune_empty_dirs(out, out)?;
    let prov = out.join(RECORD);
    if prov.exists() {
        fs::remove_file(&prov)?;
    }
    Ok(())
}

/// Safely clean only owned build files from `out` (used by `cargo xtask dev --clean`),
/// refusing unowned/non-empty directories and preserving `boot/`.
pub fn clean_owned_dist(out: &Path) -> Result<()> {
    if let Some(prior) = validate_output_dir(out)? {
        clean_owned_files(out, &prior.files, &BTreeSet::new())?;
    }
    Ok(())
}

fn collect_build_inputs(
    web_only: Option<bool>,
    content: Option<&Path>,
) -> Result<BTreeMap<String, String>> {
    let mut inputs = package::provenance()?;
    if let Some(flag) = web_only {
        inputs.insert("build.web-only".into(), flag.to_string());
    }
    for name in COMPILER_ENV_KEYS {
        if let Ok(value) = env::var(name) {
            inputs.insert(format!("env.{name}"), value);
        }
    }
    if let Some(path) = content {
        let bytes = fs::read(path)?;
        let config: serde_json::Value = serde_json::from_slice(&bytes)?;
        inputs.insert("content.config.sha384".into(), sha384_hex(&bytes));
        if let Some(assets) = config["assets"].as_str() {
            let tree = path.parent().ok_or("missing content parent")?.join(assets);
            inputs.insert(
                "content.assets.sha384".into(),
                sha384_hex(&serde_json::to_vec(&files_sha384(&tree, false)?)?),
            );
        }
    }
    Ok(inputs)
}

fn rust_producer_inputs(all_inputs: &BTreeMap<String, String>) -> Result<BTreeMap<String, String>> {
    let mut rust = BTreeMap::new();
    for key in [
        "Cargo.lock",
        "crates/coreutils/Cargo.lock",
        "package-lock.json",
        "packages/dash/lock.json",
        "rustc",
        "node",
        "wasm-bindgen",
        "rust.source.sha384",
        "rust.source.sha256",
    ] {
        if let Some(val) = all_inputs.get(key) {
            rust.insert(key.into(), val.clone());
        }
    }
    for name in COMPILER_ENV_KEYS {
        let key = format!("env.{name}");
        if let Some(val) = all_inputs.get(&key) {
            rust.insert(key, val.clone());
        }
    }
    if !rust.contains_key("rust.source.sha384") && !rust.contains_key("rust.source.sha256") {
        rust.insert("rust.source.sha256".into(), package::rust_source_digest()?);
    }
    Ok(rust)
}

fn verify_usr_manifest_transformed(
    out: &Path,
    pairs: &BTreeMap<String, TransformedPair>,
) -> Result<()> {
    let manifest_path = out.join("usr/manifest.json");
    if !manifest_path.exists() {
        return Ok(());
    }
    let raw = fs::read(&manifest_path)?;
    let parsed: serde_json::Value = serde_json::from_slice(&raw)?;
    let digests = parsed
        .get("transformed")
        .and_then(|v| v.get("digests"))
        .and_then(|v| v.as_object())
        .ok_or("usr/manifest.json missing transformed.digests")?;
    if digests.len() != pairs.len() {
        return Err("usr/manifest.json transformed.digests count mismatch".into());
    }
    for (raw_rel, pair) in pairs {
        let key = format!("/{raw_rel}");
        let recorded = digests
            .get(&key)
            .and_then(|v| v.as_str())
            .ok_or_else(|| format!("usr/manifest.json missing transformed digest for {key}"))?;
        if recorded != pair.rv1_sha384 {
            return Err(format!(
                "usr/manifest.json transformed digest mismatch for {key}: manifest={recorded} inventory={}",
                pair.rv1_sha384
            )
            .into());
        }
    }
    Ok(())
}

fn is_lower_hex96(s: &str) -> bool {
    s.len() == 96 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn verify_pqc_verify_pins(
    out: &Path,
    artifacts: &BTreeMap<String, String>,
    require_all_production_bundles: bool,
) -> Result<()> {
    let Some(wasm_sha) = artifacts.get("pqc_verify_bg.wasm") else {
        return Err("native inventory missing pqc_verify_bg.wasm".into());
    };
    let Some(js_sha) = artifacts.get("pqc-verify.js") else {
        return Err("native inventory missing pqc-verify.js".into());
    };
    if !is_lower_hex96(wasm_sha) || !is_lower_hex96(js_sha) {
        return Err("invalid 96-hex SHA-384 digest for pqc-verify artifacts".into());
    }
    const FORBIDDEN_OVERRIDES: &[&str] = &[
        "__osTestPqcVerifyPins",
        "testPqcVerifyPins",
        "globalThis.__osPqcVerifyGlue",
        "__osPqcVerifyGlue",
    ];
    let check_forbidden = |bundle: &str, text: &str| -> Result<()> {
        for forbidden in FORBIDDEN_OVERRIDES {
            if text.contains(forbidden) {
                return Err(format!(
                    "{bundle} contains forbidden production verifier override `{forbidden}`; rebuild"
                )
                .into());
            }
        }
        Ok(())
    };
    for bundle in REQUIRED_PINNED_BUNDLES {
        let path = out.join(bundle);
        if !path.exists() {
            if require_all_production_bundles {
                return Err(format!(
                    "production build missing required pinned bundle `{bundle}`; rebuild"
                )
                .into());
            }
            continue;
        }
        let text = fs::read_to_string(&path)?;
        check_forbidden(bundle, &text)?;
        if !text.contains(wasm_sha.as_str()) {
            return Err(format!(
                "{bundle} does not embed compile-time SHA-384 pin for pqc_verify_bg.wasm ({wasm_sha}); rebuild"
            )
            .into());
        }
        if !text.contains(js_sha.as_str()) {
            return Err(format!(
                "{bundle} does not embed compile-time SHA-384 pin for pqc-verify.js ({js_sha}); rebuild"
            )
            .into());
        }
        if *bundle == "offline-sw.js" && !text.contains("const __OS_BUNDLED_PQC_VERIFY_GLUE=") {
            return Err(
                "offline-sw.js must bind PQC glue via lexical script-scope `const __OS_BUNDLED_PQC_VERIFY_GLUE=`; rebuild"
                    .into(),
            );
        }
    }
    for extra_bundle in [
        "login-session.js",
        "executor-host.js",
        "wasi-process.js",
        "gui-session.js",
        "image-pager.js",
    ] {
        let path = out.join(extra_bundle);
        if !path.exists() {
            continue;
        }
        let text = fs::read_to_string(&path)?;
        check_forbidden(extra_bundle, &text)?;
    }
    let bridge_path = out.join("bridge.js");
    if bridge_path.exists() {
        let mut combined = fs::read_to_string(&bridge_path)?;
        let chunks_dir = out.join("chunks");
        if chunks_dir.is_dir() {
            for entry in fs::read_dir(&chunks_dir)? {
                let p = entry?.path();
                if p.extension().and_then(|e| e.to_str()) == Some("js") {
                    combined.push_str(&fs::read_to_string(&p)?);
                }
            }
        }
        check_forbidden("bridge.js (and chunks)", &combined)?;
        if !combined.contains(wasm_sha.as_str()) || !combined.contains(js_sha.as_str()) {
            return Err(format!(
                "bridge.js (and chunks) does not embed compile-time SHA-384 pins for pqc-verify ({wasm_sha}, {js_sha}); rebuild"
            )
            .into());
        }
    } else if require_all_production_bundles {
        return Err("production build missing required bridge.js; rebuild".into());
    }
    Ok(())
}

fn verify_native_inventory(
    out: &Path,
    native: &NativeInventory,
    expected_producer: Option<&BTreeMap<String, String>>,
    disk_files_sha384: &BTreeMap<String, String>,
    require_all_production_bundles: bool,
) -> Result<()> {
    if let Some(expected) = expected_producer
        && native.producer_inputs != *expected
    {
        return Err(
            "Rust/native build inputs changed since the last full build; run a full `cargo xtask build` instead of `--web-only`."
                .into(),
        );
    }
    let required = required_native_artifact_paths();
    if native.artifacts.len() != required.len() {
        return Err("native artifact inventory is incomplete; run a full build".into());
    }
    for rel in &required {
        let expected_sha = native
            .artifacts
            .get(rel)
            .ok_or_else(|| format!("native inventory missing required artifact: {rel}"))?;
        let actual_sha = disk_files_sha384
            .get(rel)
            .ok_or_else(|| format!("missing prebuilt native artifact on disk: {rel}"))?;
        if actual_sha != expected_sha {
            return Err(format!(
                "prebuilt native artifact digest mismatch for {rel}; run a full build"
            )
            .into());
        }
    }
    if native.transformed_pairs.len() != SYSTEM_BINS.len() {
        return Err("native transformed_pairs inventory is incomplete; run a full build".into());
    }
    for bin in SYSTEM_BINS {
        let raw_rel = format!("usr/bin/{bin}.wasm");
        let rv1_rel = format!("usr/bin/{bin}.wasm.rv1");
        let pair = native
            .transformed_pairs
            .get(&raw_rel)
            .ok_or_else(|| format!("native inventory missing transformed pair for {raw_rel}"))?;
        if native.artifacts.get(&raw_rel) != Some(&pair.raw_sha384)
            || disk_files_sha384.get(&raw_rel) != Some(&pair.raw_sha384)
        {
            return Err(format!(
                "raw binary digest mismatch against transformed pair for {raw_rel}"
            )
            .into());
        }
        if native.artifacts.get(&rv1_rel) != Some(&pair.rv1_sha384)
            || disk_files_sha384.get(&rv1_rel) != Some(&pair.rv1_sha384)
        {
            return Err(format!(
                "transformed .rv1 sidecar digest mismatch for {rv1_rel}"
            )
            .into());
        }
    }
    verify_usr_manifest_transformed(out, &native.transformed_pairs)?;
    verify_pqc_verify_pins(out, &native.artifacts, require_all_production_bundles)?;
    Ok(())
}

fn build_native_inventory(
    out: &Path,
    producer_inputs: BTreeMap<String, String>,
    disk_files_sha384: &BTreeMap<String, String>,
    require_all_production_bundles: bool,
) -> Result<NativeInventory> {
    let mut artifacts = BTreeMap::new();
    for rel in required_native_artifact_paths() {
        let sha = disk_files_sha384
            .get(&rel)
            .ok_or_else(|| format!("full build missing required native artifact: {rel}"))?;
        artifacts.insert(rel, sha.clone());
    }
    let mut transformed_pairs = BTreeMap::new();
    for bin in SYSTEM_BINS {
        let raw_rel = format!("usr/bin/{bin}.wasm");
        let rv1_rel = format!("usr/bin/{bin}.wasm.rv1");
        let raw_sha384 = artifacts
            .get(&raw_rel)
            .ok_or_else(|| format!("missing raw artifact {raw_rel}"))?
            .clone();
        let rv1_sha384 = artifacts
            .get(&rv1_rel)
            .ok_or_else(|| format!("missing transformed artifact {rv1_rel}"))?
            .clone();
        transformed_pairs.insert(
            raw_rel,
            TransformedPair {
                raw_sha384,
                rv1_sha384,
            },
        );
    }
    let inv = NativeInventory {
        producer_inputs,
        artifacts,
        transformed_pairs,
    };
    verify_native_inventory(
        out,
        &inv,
        None,
        disk_files_sha384,
        require_all_production_bundles,
    )?;
    Ok(inv)
}

fn check_raw_wasm_size_cap(out: &Path) -> Result<()> {
    fn walk(base: &Path, dir: &Path) -> Result<()> {
        for entry in fs::read_dir(dir)? {
            let path = entry?.path();
            if dir == base && path.file_name().and_then(|n| n.to_str()) == Some("boot") {
                continue;
            }
            let meta = fs::symlink_metadata(&path)?;
            if meta.is_dir() {
                walk(base, &path)?;
            } else if meta.is_file()
                && path
                    .extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("wasm"))
                && meta.len() > MAX_RAW_WASM_BYTES
            {
                let rel = path.strip_prefix(base).unwrap_or(&path);
                return Err(format!(
                    "raw WASM asset {} ({} bytes) exceeds 25 MiB limit ({MAX_RAW_WASM_BYTES} bytes)",
                    rel.display(),
                    meta.len()
                )
                .into());
            }
        }
        Ok(())
    }
    walk(out, out)
}

fn build_native_artifacts(root: &Path, out: &Path, jobs: Option<usize>) -> Result<()> {
    let target = paths::cargo_target_dir()?;
    let out_str = out.to_str().ok_or("non-UTF8 output directory")?;
    let pkg_dir = out.join("pkg");
    let pkg_str = pkg_dir.to_str().ok_or("non-UTF8 pkg directory")?;
    fs::create_dir_all(&pkg_dir)?;

    // 1. Frontend UI (`os-ui`)
    run_cargo_build(
        root,
        &[
            "--locked",
            "-p",
            "os-ui",
            "--target",
            "wasm32-unknown-unknown",
            "--release",
        ],
        jobs,
        None,
    )?;
    let ui_wasm = target.join("wasm32-unknown-unknown/release/os_ui.wasm");
    run_wasm_bindgen(
        root,
        &[
            "--target",
            "web",
            "--remove-name-section",
            "--out-dir",
            pkg_str,
            "--out-name",
            "frontend",
            ui_wasm.to_str().ok_or("non-UTF8 os_ui.wasm path")?,
        ],
    )?;
    let frontend_wasm = pkg_dir.join("frontend_bg.wasm");
    strip_wasm_file(&frontend_wasm)?;
    let frontend_wasm_v = sha384_hex(&fs::read(&frontend_wasm)?)[..16].to_string();
    let frontend_js = pkg_dir.join("frontend.js");
    let frontend_js_src = fs::read_to_string(&frontend_js)?;
    let patched_frontend_js = frontend_js_src.replace(
        "new URL('frontend_bg.wasm', import.meta.url)",
        &format!("new URL('frontend_bg.wasm?v={frontend_wasm_v}', import.meta.url)"),
    );
    if patched_frontend_js == frontend_js_src {
        return Err(
            "expected pkg/frontend.js to reference frontend_bg.wasm via import.meta.url".into(),
        );
    }
    fs::write(&frontend_js, patched_frontend_js)?;

    // 2. Preview workers (`os-preview`, all 4 feature groups)
    for &(feature, profile, bins) in PREVIEW_GROUPS {
        let feat_arg = format!("{feature},worker");
        let mut cargo_args: Vec<&str> = vec![
            "--locked",
            "-p",
            "os-preview",
            "--target",
            "wasm32-unknown-unknown",
            "--profile",
            profile,
            "--features",
            &feat_arg,
        ];
        for bin in bins {
            cargo_args.push("--bin");
            cargo_args.push(bin);
        }
        run_cargo_build(root, &cargo_args, jobs, None)?;
        for bin in bins {
            let wasm_in = target
                .join("wasm32-unknown-unknown")
                .join(profile)
                .join(format!("{bin}.wasm"));
            run_wasm_bindgen(
                root,
                &[
                    "--target",
                    "no-modules",
                    "--no-typescript",
                    "--remove-name-section",
                    "--out-dir",
                    out_str,
                    "--out-name",
                    bin,
                    wasm_in.to_str().ok_or("non-UTF8 preview wasm path")?,
                ],
            )?;
            strip_wasm_file(&out.join(format!("{bin}_bg.wasm")))?;
        }
    }

    // 3. WASI userspace (`os-coreutils` explicitly sharing workspace `<TARGET_DIR>`,
    //    `os-utilities`, `os-services`, `dash`)
    let usr_bin = out.join("usr/bin");
    fs::create_dir_all(&usr_bin)?;
    run_cargo_build(
        root,
        &[
            "--locked",
            "--release",
            "--target",
            "wasm32-wasip1",
            "--manifest-path",
            "crates/coreutils/Cargo.toml",
        ],
        jobs,
        Some(target),
    )?;
    fs::copy(
        target.join("wasm32-wasip1/release/coreutils.wasm"),
        usr_bin.join("coreutils.wasm"),
    )?;

    run_cargo_build(
        root,
        &[
            "--locked",
            "--release",
            "--target",
            "wasm32-wasip1",
            "-p",
            "os-utilities",
        ],
        jobs,
        None,
    )?;
    fs::copy(
        target.join("wasm32-wasip1/release/utilities.wasm"),
        usr_bin.join("utilities.wasm"),
    )?;

    run_cargo_build(
        root,
        &[
            "--locked",
            "--release",
            "--target",
            "wasm32-wasip1",
            "-p",
            "os-services",
        ],
        jobs,
        None,
    )?;
    for name in SERVICE_BINS {
        fs::copy(
            target.join(format!("wasm32-wasip1/release/{name}.wasm")),
            usr_bin.join(format!("{name}.wasm")),
        )?;
    }

    shell::build_dash(out)?;
    strip_wasm_file(&usr_bin.join("early_init.wasm"))?;

    // 4. Client kernel (`os-client-kernel`)
    run_cargo_build(
        root,
        &[
            "--locked",
            "-p",
            "os-client-kernel",
            "--target",
            "wasm32-unknown-unknown",
            "--profile",
            "size",
        ],
        jobs,
        None,
    )?;
    let ck_wasm = target.join("wasm32-unknown-unknown/size/os_client_kernel.wasm");
    run_wasm_bindgen(
        root,
        &[
            "--target",
            "no-modules",
            "--no-typescript",
            "--remove-name-section",
            "--out-dir",
            out_str,
            "--out-name",
            "client_kernel",
            ck_wasm.to_str().ok_or("non-UTF8 client_kernel wasm path")?,
        ],
    )?;
    strip_wasm_file(&out.join("client_kernel_bg.wasm"))?;

    // 5. Lazy Pure-PQC modules (`pqc-verify`, `pqc-auth`, `pqc-tunnel`)
    for (pkg, crate_stem, js_name, extra_features) in [
        ("pqc-verify", "pqc_verify", "pqc-verify.js", None),
        ("pqc-auth", "pqc_auth", "pqc-auth.js", None),
        ("pqc-tunnel", "pqc_tunnel", "pqc-tunnel.js", Some("wasm")),
    ] {
        let mut cargo_args = vec![
            "--locked",
            "-p",
            pkg,
            "--target",
            "wasm32-unknown-unknown",
            "--profile",
            "size",
        ];
        if let Some(feat) = extra_features {
            cargo_args.push("--features");
            cargo_args.push(feat);
        }
        run_cargo_build(root, &cargo_args, jobs, None)?;
        let wasm_in = target.join(format!("wasm32-unknown-unknown/size/{crate_stem}.wasm"));
        run_wasm_bindgen(
            root,
            &[
                "--target",
                "web",
                "--no-typescript",
                "--remove-name-section",
                "--out-dir",
                out_str,
                "--out-name",
                crate_stem,
                wasm_in.to_str().ok_or("non-UTF8 pqc wasm path")?,
            ],
        )?;
        let wasm_out = out.join(format!("{crate_stem}_bg.wasm"));
        run_wasm_opt(root, &wasm_out, &format!("{crate_stem}_bg.wasm"))?;
        strip_wasm_file(&wasm_out)?;
        fs::rename(out.join(format!("{crate_stem}.js")), out.join(js_name))?;
    }

    Ok(())
}

fn check_output_safety(root: &Path, out: &Path, content: Option<&Path>) -> Result<()> {
    fs::create_dir_all(out)?;
    let destination = fs::canonicalize(out)?;
    let canon_root = fs::canonicalize(root)?;
    if canon_root.starts_with(&destination) {
        return Err("build output would overwrite workspace root".into());
    }
    if let Some(cfg_path) = content {
        let canon_cfg = fs::canonicalize(cfg_path)?;
        if canon_cfg.starts_with(&destination) {
            return Err("build output would overwrite content configuration".into());
        }
        if let Ok(bytes) = fs::read(&canon_cfg)
            && let Ok(val) = serde_json::from_slice::<serde_json::Value>(&bytes)
            && let Some(assets_rel) = val["assets"].as_str()
            && let Some(parent) = canon_cfg.parent()
        {
            let canon_assets = fs::canonicalize(parent.join(assets_rel))?;
            if canon_assets.starts_with(&destination) || destination.starts_with(&canon_assets) {
                return Err("build output and content assets directories must not overlap".into());
            }
        }
    }
    if destination.starts_with(&canon_root) && root.join(".git").exists() {
        let rel = destination
            .strip_prefix(&canon_root)
            .map_err(|_| "failed to compute relative output path")?;
        if destination.starts_with(canon_root.join(".git")) {
            return Err("build output cannot be inside .git".into());
        }
        let ls = Command::new("git")
            .current_dir(root)
            .args(["ls-files", "--"])
            .arg(rel)
            .output()?;
        if !ls.stdout.is_empty() {
            return Err("build output would overwrite version-controlled sources".into());
        }
    }
    Ok(())
}

pub fn run(opts: BuildOptions) -> Result<()> {
    if opts.worker_only && opts.web_only {
        return Err("cannot combine --worker-only and --web-only".into());
    }
    let root = paths::workspace_root();
    let caller = env::current_dir()?;
    let resolved_out = match opts.out_dir {
        Some(p) => {
            if p.is_absolute() {
                p
            } else {
                caller.join(p)
            }
        }
        None => paths::dist_dir()?,
    };
    if opts.worker_only {
        worker::build_worker(opts.jobs, Some(resolved_out), !opts.no_wrangler_config)?;
        return Ok(());
    }

    let out = resolved_out;
    let content = opts
        .content
        .map(|p| if p.is_absolute() { p } else { caller.join(p) });

    // Check destination ownership BEFORE invalidating provenance or removing any file.
    let prior = validate_output_dir(&out)?;

    let before = collect_build_inputs(Some(opts.web_only), content.as_deref())?;
    let rust_inputs = rust_producer_inputs(&before)?;

    let preserved_native = if opts.web_only {
        let prior_record = prior.as_ref().ok_or(
            "--web-only requires a prior full `cargo xtask build` with valid build-provenance.json",
        )?;
        let native_inv = prior_record.native.clone().ok_or(
            "--web-only requires a prior full build native artifact inventory; run a full `cargo xtask build`",
        )?;
        let current_disk_sha384 = files_sha384(&out, true)?;
        verify_native_inventory(
            &out,
            &native_inv,
            Some(&rust_inputs),
            &current_disk_sha384,
            false,
        )?;
        // Preserve verified native artifacts AND `usr/share/dash/*` (dash source, recipe, notices, licenses).
        let mut keep: BTreeSet<String> = native_inv.artifacts.keys().cloned().collect();
        for rel in prior_record.files.keys() {
            if rel.starts_with("usr/share/dash/") {
                if let Some(expected_map) = &prior_record.files_sha384
                    && expected_map.get(rel) != current_disk_sha384.get(rel)
                {
                    return Err(format!(
                        "prebuilt dash license/source asset digest mismatch for {rel}; run a full build"
                    )
                    .into());
                }
                keep.insert(rel.clone());
            }
        }
        clean_owned_files(&out, &prior_record.files, &keep)?;
        Some(native_inv)
    } else {
        check_output_safety(root, &out, content.as_deref())?;
        if let Some(prior_record) = &prior {
            clean_owned_files(&out, &prior_record.files, &BTreeSet::new())?;
        }
        build_native_artifacts(root, &out, opts.jobs)?;
        None
    };

    ensure_node_modules(root)?;

    let mut bundle_cmd = Command::new("node");
    bundle_cmd
        .current_dir(root)
        .arg(root.join("scripts/bundle-web.mjs"))
        .arg("--out-dir")
        .arg(&out);
    if !opts.web_only {
        bundle_cmd.arg("--transform-wasi");
    }
    if let Some(cfg) = &content {
        bundle_cmd.arg("--content").arg(cfg);
    }
    let status = bundle_cmd.status()?;
    if !status.success() {
        return Err("web bundle step failed".into());
    }

    if collect_build_inputs(Some(opts.web_only), content.as_deref())? != before {
        return Err("build inputs changed during assembly; rebuild before packaging".into());
    }
    check_raw_wasm_size_cap(&out)?;
    let built_files = files(&out, true)?;
    let built_files_sha384 = files_sha384(&out, true)?;
    let native = if let Some(native_inv) = preserved_native {
        verify_native_inventory(
            &out,
            &native_inv,
            Some(&rust_inputs),
            &built_files_sha384,
            true,
        )?;
        native_inv
    } else {
        build_native_inventory(&out, rust_inputs, &built_files_sha384, true)?
    };
    let record = Record {
        format: "os.build".into(),
        version: 2,
        inputs: before,
        files: built_files,
        files_sha384: Some(built_files_sha384),
        native: Some(native),
    };
    package::replace(&out.join(RECORD), &serde_json::to_vec(&record)?)?;

    if opts.worker {
        worker::build_worker(opts.jobs, Some(out.clone()), !opts.no_wrangler_config)?;
    }
    println!(
        "OS built ({}): {}",
        if opts.web_only { "web-only" } else { "full" },
        out.display()
    );
    Ok(())
}

fn verify_build_inner(assets: &Path, require_strict_deploy: bool) -> Result<VerifiedBuild> {
    let (bytes, record) = parse_record(&assets.join(RECORD))?;
    if require_strict_deploy && (record.version < 2 || record.native.is_none()) {
        return Err(
            "production deploy requires a full version-2 build with native inventory and B1 SHA-384 pins; run `cargo xtask build`"
                .into(),
        );
    }
    let disk = files(assets, true)?;
    if disk != record.files {
        return Err("assets differ from the recorded build; rebuild before packaging".into());
    }
    let disk_sha384 = if record.files_sha384.is_some() || record.native.is_some() {
        Some(files_sha384(assets, true)?)
    } else {
        None
    };
    if let Some(expected_sha384) = &record.files_sha384
        && disk_sha384.as_ref() != Some(expected_sha384)
    {
        return Err(
            "assets differ from the recorded SHA-384 build provenance; rebuild before packaging"
                .into(),
        );
    }
    if let Some(native) = &record.native {
        verify_native_inventory(
            assets,
            native,
            None,
            disk_sha384.as_ref().unwrap(),
            require_strict_deploy,
        )?;
    }
    let mut inputs = record.inputs;
    inputs.insert("build.record.sha384".into(), sha384_hex(&bytes));
    Ok(VerifiedBuild {
        inputs,
        files: record.files,
    })
}

pub fn verify_build(assets: &Path) -> Result<VerifiedBuild> {
    verify_build_inner(assets, false)
}

/// Strict deployment build verifier requiring version 2 provenance, intact native inventory,
/// and all production JS entrypoints embedding verified compile-time SHA-384 PQC pins.
pub fn verify_deploy_build(assets: &Path) -> Result<VerifiedBuild> {
    verify_build_inner(assets, true)
}

/// Check if an existing `<out>` directory has up-to-date native/full provenance,
/// considering compiler environment variables and optional `--content` config/assets.
pub fn current_build_state(out: &Path, content: Option<&Path>) -> Result<BuildFreshness> {
    if !out.join(RECORD).is_file() {
        return Ok(BuildFreshness::NeedsFull);
    }
    let Ok((_, record)) = parse_record(&out.join(RECORD)) else {
        return Ok(BuildFreshness::NeedsFull);
    };
    let current_inputs = collect_build_inputs(None, content)?;
    let current_rust = rust_producer_inputs(&current_inputs)?;
    let Some(native) = &record.native else {
        return Ok(BuildFreshness::NeedsFull);
    };
    if native.producer_inputs != current_rust {
        return Ok(BuildFreshness::NeedsFull);
    }
    let Ok(disk_sha384) = files_sha384(out, true) else {
        return Ok(BuildFreshness::NeedsFull);
    };
    if verify_native_inventory(out, native, Some(&current_rust), &disk_sha384, true).is_err() {
        return Ok(BuildFreshness::NeedsFull);
    }
    let mut prior_without_mode = record.inputs.clone();
    prior_without_mode.remove("build.web-only");
    if prior_without_mode == current_inputs && record.files_sha384.as_ref() == Some(&disk_sha384) {
        Ok(BuildFreshness::UpToDate)
    } else {
        Ok(BuildFreshness::NeedsWebOnly)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BuildFreshness {
    UpToDate,
    NeedsWebOnly,
    NeedsFull,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(label: &str) -> std::path::PathBuf {
        let dir = env::temp_dir().join(format!(
            "os-xtask-build-test-{label}-{}-{}",
            std::process::id(),
            TEST_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn seed_synthetic_full_build(dir: &Path) -> Record {
        let mut disk_files = BTreeMap::new();
        let mut disk_files_sha384 = BTreeMap::new();
        for rel in required_native_artifact_paths() {
            let full = dir.join(&rel);
            fs::create_dir_all(full.parent().unwrap()).unwrap();
            let bytes = format!("native-bytes:{rel}").into_bytes();
            fs::write(&full, &bytes).unwrap();
            disk_files.insert(rel.clone(), digest(&bytes));
            disk_files_sha384.insert(rel, sha384_hex(&bytes));
        }
        let mut transformed_digests = serde_json::Map::new();
        for bin in SYSTEM_BINS {
            let raw = format!("/usr/bin/{bin}.wasm");
            let rv1_sha = disk_files_sha384[&format!("usr/bin/{bin}.wasm.rv1")].clone();
            transformed_digests.insert(raw, serde_json::Value::String(rv1_sha));
        }
        let manifest_bytes = serde_json::to_vec(&serde_json::json!({
            "transformed": {
                "format": "resources-v1",
                "digests": transformed_digests
            }
        }))
        .unwrap();
        fs::write(dir.join("usr/manifest.json"), &manifest_bytes).unwrap();
        disk_files.insert("usr/manifest.json".into(), digest(&manifest_bytes));
        disk_files_sha384.insert("usr/manifest.json".into(), sha384_hex(&manifest_bytes));

        let dash_license = b"GPL-2.0";
        fs::create_dir_all(dir.join("usr/share/dash")).unwrap();
        fs::write(dir.join("usr/share/dash/COPYING"), dash_license).unwrap();
        disk_files.insert("usr/share/dash/COPYING".into(), digest(dash_license));
        disk_files_sha384.insert("usr/share/dash/COPYING".into(), sha384_hex(dash_license));

        let index_bytes = b"<html>ok</html>";
        fs::write(dir.join("index.html"), index_bytes).unwrap();
        disk_files.insert("index.html".into(), digest(index_bytes));
        disk_files_sha384.insert("index.html".into(), sha384_hex(index_bytes));

        let mut producer = BTreeMap::new();
        producer.insert("rust.source.sha384".into(), "a".repeat(96));
        producer.insert("rustc".into(), "rustc 1.85.0".into());

        let native =
            build_native_inventory(dir, producer.clone(), &disk_files_sha384, false).unwrap();
        let record = Record {
            format: "os.build".into(),
            version: 2,
            inputs: producer,
            files: disk_files,
            files_sha384: Some(disk_files_sha384),
            native: Some(native),
        };
        fs::write(dir.join(RECORD), serde_json::to_vec(&record).unwrap()).unwrap();
        record
    }

    #[test]
    fn strips_debug_and_name_custom_sections_while_preserving_other_sections() {
        fn push_custom(buf: &mut Vec<u8>, name: &str, body: &[u8]) {
            buf.push(0);
            let total_len = 1 + name.len() + body.len();
            buf.push(total_len as u8);
            buf.push(name.len() as u8);
            buf.extend_from_slice(name.as_bytes());
            buf.extend_from_slice(body);
        }
        let mut wasm = b"\0asm\x01\0\0\0".to_vec();
        push_custom(&mut wasm, "name", b"fn_symbols");
        push_custom(&mut wasm, "producers", b"rustc");
        push_custom(&mut wasm, ".debug_info", b"dwarf");
        push_custom(&mut wasm, "keep_me", b"payload");
        let stripped = strip_wasm_custom_sections(&wasm).unwrap();
        let mut expected = b"\0asm\x01\0\0\0".to_vec();
        push_custom(&mut expected, "keep_me", b"payload");
        assert_eq!(stripped, expected);
    }

    #[test]
    fn p1_13_refuses_non_empty_unowned_output_directory_without_deleting_files() {
        let dir = temp_dir("p1-13-unowned");
        let caller_file = dir.join("important-user-data.txt");
        fs::write(&caller_file, b"do not delete").unwrap();

        let err = validate_output_dir(&dir).unwrap_err();
        assert!(
            err.to_string().contains("refusing to overwrite non-empty"),
            "unexpected error: {err}"
        );
        assert_eq!(fs::read(&caller_file).unwrap(), b"do not delete");
        assert!(clean_owned_dist(&dir).is_err());
        assert_eq!(fs::read(&caller_file).unwrap(), b"do not delete");

        let owned_dir = temp_dir("p1-13-mixed");
        seed_synthetic_full_build(&owned_dir);
        let stray = owned_dir.join("notes.txt");
        fs::write(&stray, b"keep me").unwrap();
        let err = validate_output_dir(&owned_dir).unwrap_err();
        assert!(
            err.to_string().contains("unowned file: notes.txt"),
            "unexpected error: {err}"
        );
        assert_eq!(fs::read(&stray).unwrap(), b"keep me");

        let boot_only = temp_dir("p1-13-boot-only");
        fs::create_dir_all(boot_only.join("boot")).unwrap();
        fs::write(boot_only.join("boot/release.json"), b"{}").unwrap();
        assert!(validate_output_dir(&boot_only).unwrap().is_none());

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&owned_dir);
        let _ = fs::remove_dir_all(&boot_only);
    }

    #[test]
    fn p1_12_rejects_stale_rust_inputs_or_tampered_rv1_on_web_only_reuse() {
        let dir = temp_dir("p1-12-native");
        let record = seed_synthetic_full_build(&dir);
        let native = record.native.as_ref().unwrap();
        let disk = files_sha384(&dir, true).unwrap();

        verify_native_inventory(&dir, native, Some(&native.producer_inputs), &disk, false)
            .unwrap();
        let verified = verify_build(&dir).unwrap();
        assert_eq!(verified.inputs["build.record.sha384"].len(), 96);
        // Strict deploy verifier requires all production pinned bundles to exist.
        assert!(verify_deploy_build(&dir).is_err());

        let mut changed = native.producer_inputs.clone();
        changed.insert("rust.source.sha384".into(), "b".repeat(96));
        let err = verify_native_inventory(&dir, native, Some(&changed), &disk, false).unwrap_err();
        assert!(err.to_string().contains("Rust/native build inputs changed"));

        fs::write(dir.join("usr/bin/init.wasm.rv1"), b"tampered-rv1").unwrap();
        let tampered_disk = files_sha384(&dir, true).unwrap();
        let err = verify_native_inventory(
            &dir,
            native,
            Some(&native.producer_inputs),
            &tampered_disk,
            false,
        )
        .unwrap_err();
        assert!(err.to_string().contains("digest mismatch"));
        assert!(verify_build(&dir).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn b1_rejects_missing_or_mismatched_pqc_verify_compile_time_pins() {
        let dir = temp_dir("b1-pqc-pins");
        let record = seed_synthetic_full_build(&dir);
        let native = record.native.as_ref().unwrap();
        let wasm_sha = &native.artifacts["pqc_verify_bg.wasm"];
        let js_sha = &native.artifacts["pqc-verify.js"];

        fs::write(
            dir.join("offline-sw.js"),
            format!(
                "const __OS_BUNDLED_PQC_VERIFY_GLUE=Object.freeze({{}});const W={wasm_sha:?};const J={js_sha:?};"
            ),
        )
        .unwrap();
        let disk = files_sha384(&dir, true).unwrap();
        verify_native_inventory(&dir, native, Some(&native.producer_inputs), &disk, false)
            .unwrap();

        fs::write(
            dir.join("offline-sw.js"),
            "const __OS_BUNDLED_PQC_VERIFY_GLUE=Object.freeze({});const W=\"0\".repeat(96);",
        )
        .unwrap();
        let err =
            verify_native_inventory(&dir, native, Some(&native.producer_inputs), &disk, false)
                .unwrap_err();
        assert!(
            err.to_string().contains("compile-time SHA-384 pin"),
            "unexpected error: {err}"
        );

        fs::write(
            dir.join("offline-sw.js"),
            format!("const W={wasm_sha:?};const J={js_sha:?};"),
        )
        .unwrap();
        let err =
            verify_native_inventory(&dir, native, Some(&native.producer_inputs), &disk, false)
                .unwrap_err();
        assert!(
            err.to_string().contains("const __OS_BUNDLED_PQC_VERIFY_GLUE="),
            "unexpected error: {err}"
        );

        fs::write(
            dir.join("offline-sw.js"),
            format!(
                "const __OS_BUNDLED_PQC_VERIFY_GLUE={{}};globalThis.__osPqcVerifyGlue={{}};const W={wasm_sha:?};const J={js_sha:?};"
            ),
        )
        .unwrap();
        let err =
            verify_native_inventory(&dir, native, Some(&native.producer_inputs), &disk, false)
                .unwrap_err();
        assert!(
            err.to_string().contains("forbidden production verifier override"),
            "unexpected error: {err}"
        );

        fs::write(
            dir.join("offline-sw.js"),
            format!(
                "const __OS_BUNDLED_PQC_VERIFY_GLUE={{}};const W={wasm_sha:?};const J={js_sha:?};"
            ),
        )
        .unwrap();
        fs::write(
            dir.join("client-kernel.js"),
            format!("const x=globalThis.__osTestPqcVerifyPins;const W={wasm_sha:?};const J={js_sha:?};"),
        )
        .unwrap();
        let err =
            verify_native_inventory(&dir, native, Some(&native.producer_inputs), &disk, false)
                .unwrap_err();
        assert!(
            err.to_string().contains("__osTestPqcVerifyPins"),
            "unexpected error: {err}"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn clean_owned_files_preserves_boot_dash_share_and_kept_native_artifacts() {
        let dir = temp_dir("p1-12-clean");
        let record = seed_synthetic_full_build(&dir);
        fs::create_dir_all(dir.join("boot")).unwrap();
        fs::write(dir.join("boot/retained.txt"), b"retained").unwrap();

        let mut keep: BTreeSet<String> = record
            .native
            .as_ref()
            .unwrap()
            .artifacts
            .keys()
            .cloned()
            .collect();
        for rel in record.files.keys() {
            if rel.starts_with("usr/share/dash/") {
                keep.insert(rel.clone());
            }
        }
        clean_owned_files(&dir, &record.files, &keep).unwrap();

        assert!(!dir.join(RECORD).exists());
        assert!(!dir.join("index.html").exists());
        assert!(!dir.join("usr/manifest.json").exists());
        assert!(dir.join("usr/bin/init.wasm").exists());
        assert!(dir.join("usr/bin/init.wasm.rv1").exists());
        assert_eq!(fs::read(dir.join("usr/share/dash/COPYING")).unwrap(), b"GPL-2.0");
        assert_eq!(fs::read(dir.join("boot/retained.txt")).unwrap(), b"retained");

        let _ = fs::remove_dir_all(&dir);
    }
}
