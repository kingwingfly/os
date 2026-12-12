use crate::{Result, package};
use os_image::digest;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha384};
use std::{
    collections::{BTreeMap, BTreeSet},
    env, fs,
    path::Path,
    process::Command,
};

fn sha384_hex(bytes: &[u8]) -> String {
    os_image::hex(&Sha384::digest(bytes))
}

const RECORD: &str = "build-provenance.json";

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

const COMPILER_ENV_KEYS: &[&str] = &["RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "CC", "CFLAGS", "AR"];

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
    if record.format != "os.build"
        || !matches!(record.version, 1 | 2)
        || record.inputs.is_empty()
    {
        return Err("invalid build provenance".into());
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
    let prov = out.join(RECORD);
    if prov.exists() {
        fs::remove_file(&prov)?;
    }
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
    Ok(())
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

fn verify_pqc_verify_pins(out: &Path, artifacts: &BTreeMap<String, String>) -> Result<()> {
    let Some(wasm_sha) = artifacts.get("pqc_verify_bg.wasm") else {
        return Ok(());
    };
    let Some(js_sha) = artifacts.get("pqc-verify.js") else {
        return Ok(());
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
    for bundle in [
        "offline-sw.js",
        "offline-installer.js",
        "client-kernel.js",
        "console-window.js",
        "greeter.js",
        "shell-session.js",
    ] {
        let path = out.join(bundle);
        if !path.exists() {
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
        if bundle == "offline-sw.js" && !text.contains("const __OS_BUNDLED_PQC_VERIFY_GLUE=") {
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
    }
    Ok(())
}

fn verify_native_inventory(
    out: &Path,
    native: &NativeInventory,
    expected_producer: Option<&BTreeMap<String, String>>,
    disk_files_sha384: &BTreeMap<String, String>,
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
    verify_pqc_verify_pins(out, &native.artifacts)?;
    Ok(())
}

fn build_native_inventory(
    out: &Path,
    producer_inputs: BTreeMap<String, String>,
    disk_files_sha384: &BTreeMap<String, String>,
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
    verify_native_inventory(out, &inv, None, disk_files_sha384)?;
    Ok(inv)
}

pub fn run(args: Vec<String>) -> Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .ok_or("workspace root missing")?;
    let caller = env::current_dir()?;
    let mut out = root.join("dist");
    let mut content = None;
    let mut web_only = false;
    let mut options = args.iter();
    while let Some(option) = options.next() {
        match option.as_str() {
            "--out-dir" => out = caller.join(options.next().ok_or("missing output directory")?),
            "--content" => {
                content = Some(caller.join(options.next().ok_or("missing content file")?))
            }
            "--web-only" => web_only = true,
            _ => return Err(format!("unknown build option {option}").into()),
        }
    }
    // Check destination ownership BEFORE invalidating provenance or removing any file.
    let prior = validate_output_dir(&out)?;

    let inputs = || -> Result<BTreeMap<String, String>> {
        let mut inputs = package::provenance()?;
        inputs.insert("build.web-only".into(), web_only.to_string());
        // Record compiler flags without capturing unrelated (possibly secret) environment.
        for name in COMPILER_ENV_KEYS {
            if let Ok(value) = env::var(name) {
                inputs.insert(format!("env.{name}"), value);
            }
        }
        if let Some(path) = &content {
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
    };
    let before = inputs()?;
    let rust_inputs = rust_producer_inputs(&before)?;

    let preserved_native = if web_only {
        let prior_record = prior.as_ref().ok_or(
            "--web-only requires a prior full `cargo xtask build` with valid build-provenance.json",
        )?;
        let native_inv = prior_record.native.clone().ok_or(
            "--web-only requires a prior full build native artifact inventory; run a full `cargo xtask build`",
        )?;
        let current_disk_sha384 = files_sha384(&out, true)?;
        verify_native_inventory(&out, &native_inv, Some(&rust_inputs), &current_disk_sha384)?;
        // Remove all stale owned web/chunk/content files while preserving verified native artifacts.
        let keep: BTreeSet<String> = native_inv.artifacts.keys().cloned().collect();
        clean_owned_files(&out, &prior_record.files, &keep)?;
        Some(native_inv)
    } else {
        if let Some(prior_record) = &prior {
            clean_owned_files(&out, &prior_record.files, &BTreeSet::new())?;
        }
        None
    };

    let status = Command::new("node")
        .arg(root.join("scripts/build.mjs"))
        .args(args)
        .status()?;
    if !status.success() {
        return Err("asset build failed".into());
    }
    if inputs()? != before {
        return Err("build inputs changed during assembly; rebuild before packaging".into());
    }
    let built_files = files(&out, true)?;
    let built_files_sha384 = files_sha384(&out, true)?;
    let native = if let Some(native_inv) = preserved_native {
        verify_native_inventory(&out, &native_inv, Some(&rust_inputs), &built_files_sha384)?;
        native_inv
    } else {
        build_native_inventory(&out, rust_inputs, &built_files_sha384)?
    };
    let record = Record {
        format: "os.build".into(),
        version: 2,
        inputs: before,
        files: built_files,
        files_sha384: Some(built_files_sha384),
        native: Some(native),
    };
    package::replace(&out.join(RECORD), &serde_json::to_vec(&record)?)
}

pub fn verify_build(assets: &Path) -> Result<VerifiedBuild> {
    let (bytes, record) = parse_record(&assets.join(RECORD))?;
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
        verify_native_inventory(assets, native, None, disk_sha384.as_ref().unwrap())?;
    }
    let mut inputs = record.inputs;
    inputs.insert("build.record.sha384".into(), sha384_hex(&bytes));
    Ok(VerifiedBuild {
        inputs,
        files: record.files,
    })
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

        let index_bytes = b"<html>ok</html>";
        fs::write(dir.join("index.html"), index_bytes).unwrap();
        disk_files.insert("index.html".into(), digest(index_bytes));
        disk_files_sha384.insert("index.html".into(), sha384_hex(index_bytes));

        let mut producer = BTreeMap::new();
        producer.insert("rust.source.sha384".into(), "a".repeat(96));
        producer.insert("rustc".into(), "rustc 1.85.0".into());

        let native = build_native_inventory(dir, producer.clone(), &disk_files_sha384).unwrap();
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

        // Even with a valid build-provenance.json, an extra unowned file must refuse deletion.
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

        // Retained `boot/` directory alone is accepted safely.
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

        // Matching producer inputs and intact artifacts succeed.
        verify_native_inventory(&dir, native, Some(&native.producer_inputs), &disk).unwrap();
        let verified = verify_build(&dir).unwrap();
        assert_eq!(verified.inputs["build.record.sha384"].len(), 96);

        // Changed Rust source input rejects `--web-only` reuse.
        let mut changed = native.producer_inputs.clone();
        changed.insert("rust.source.sha384".into(), "b".repeat(96));
        let err = verify_native_inventory(&dir, native, Some(&changed), &disk).unwrap_err();
        assert!(err.to_string().contains("Rust/native build inputs changed"));

        // Tampered `.rv1` sidecar is rejected.
        fs::write(dir.join("usr/bin/init.wasm.rv1"), b"tampered-rv1").unwrap();
        let tampered_disk = files_sha384(&dir, true).unwrap();
        let err =
            verify_native_inventory(&dir, native, Some(&native.producer_inputs), &tampered_disk)
                .unwrap_err();
        assert!(err.to_string().contains("digest mismatch"));

        // Verify `verify_build` also rejects tampered files.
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

        // Valid pin + lexical script-scope const glue in offline-sw.js passes.
        fs::write(
            dir.join("offline-sw.js"),
            format!(
                "const __OS_BUNDLED_PQC_VERIFY_GLUE=Object.freeze({{}});const W={wasm_sha:?};const J={js_sha:?};"
            ),
        )
        .unwrap();
        let disk = files_sha384(&dir, true).unwrap();
        verify_native_inventory(&dir, native, Some(&native.producer_inputs), &disk).unwrap();

        // Missing or wrong pin in offline-sw.js fails closed.
        fs::write(
            dir.join("offline-sw.js"),
            "const __OS_BUNDLED_PQC_VERIFY_GLUE=Object.freeze({});const W=\"0\".repeat(96);",
        )
        .unwrap();
        let err =
            verify_native_inventory(&dir, native, Some(&native.producer_inputs), &disk).unwrap_err();
        assert!(
            err.to_string().contains("compile-time SHA-384 pin"),
            "unexpected error: {err}"
        );

        // Missing lexical const glue binding in offline-sw.js fails closed.
        fs::write(
            dir.join("offline-sw.js"),
            format!("const W={wasm_sha:?};const J={js_sha:?};"),
        )
        .unwrap();
        let err =
            verify_native_inventory(&dir, native, Some(&native.producer_inputs), &disk).unwrap_err();
        assert!(
            err.to_string().contains("const __OS_BUNDLED_PQC_VERIFY_GLUE="),
            "unexpected error: {err}"
        );

        // Forbidden mutable global glue or test pin override fails closed.
        fs::write(
            dir.join("offline-sw.js"),
            format!(
                "const __OS_BUNDLED_PQC_VERIFY_GLUE={{}};globalThis.__osPqcVerifyGlue={{}};const W={wasm_sha:?};const J={js_sha:?};"
            ),
        )
        .unwrap();
        let err =
            verify_native_inventory(&dir, native, Some(&native.producer_inputs), &disk).unwrap_err();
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
            verify_native_inventory(&dir, native, Some(&native.producer_inputs), &disk).unwrap_err();
        assert!(
            err.to_string().contains("__osTestPqcVerifyPins"),
            "unexpected error: {err}"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn clean_owned_files_preserves_boot_and_kept_native_artifacts_while_removing_stale_web_files() {
        let dir = temp_dir("p1-12-clean");
        let record = seed_synthetic_full_build(&dir);
        fs::create_dir_all(dir.join("boot")).unwrap();
        fs::write(dir.join("boot/retained.txt"), b"retained").unwrap();

        let keep: BTreeSet<String> = record
            .native
            .as_ref()
            .unwrap()
            .artifacts
            .keys()
            .cloned()
            .collect();
        clean_owned_files(&dir, &record.files, &keep).unwrap();

        assert!(!dir.join(RECORD).exists());
        assert!(!dir.join("index.html").exists());
        assert!(!dir.join("usr/manifest.json").exists());
        assert!(dir.join("usr/bin/init.wasm").exists());
        assert!(dir.join("usr/bin/init.wasm.rv1").exists());
        assert_eq!(fs::read(dir.join("boot/retained.txt")).unwrap(), b"retained");

        let _ = fs::remove_dir_all(&dir);
    }
}
