//! Guided and strict offline-key production deployment orchestrator (`cargo xtask deploy`).
//!
//! Replaces `scripts/deploy.mjs`. Orchestrates full verified build -> Worker build ->
//! strict B1 SHA-384 pin & Worker provenance verification -> dual-PQC release assembly,
//! signing, and verification (or strict airgapped `--offline-keys` with full dist-to-bundle
//! asset binding) -> retained-release-preserving `/boot` + `/boot/trust.json` staging ->
//! generated `<TARGET_DIR>/os/wrangler/wrangler.toml` (`workers_dev = false`) -> `wrangler deploy`.

use crate::{
    Result,
    build::{self, BuildOptions, VerifiedBuild},
    package, paths, signing,
    worker::{self, WranglerConfigOptions},
};
use os_image::{Image, Node, Release, Trust, sha384_hex, unhex};
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Clone, Debug)]
pub struct DeployOptions {
    pub env: Option<String>,
    pub name: Option<String>,
    pub key_dir: Option<PathBuf>,
    pub offline_keys: bool,
    pub signed_bundle: Option<PathBuf>,
    pub trust: Option<PathBuf>,
    pub expected_trust_sha384: Option<String>,
    pub release_seq: Option<u64>,
    pub registration: String,
    pub skip_build: bool,
    pub content: Option<PathBuf>,
    pub dry_run: bool,
    pub jobs: Option<usize>,
    pub wrangler_args: Vec<String>,
}

fn has_command(name: &str) -> bool {
    let Some(path_var) = env::var_os("PATH") else {
        return false;
    };
    env::split_paths(&path_var).any(|dir| dir.join(name).is_file())
}

fn ensure_key_dir_outside_repo(key_dir: &Path, repo_root: &Path) -> Result<()> {
    let abs_key = if key_dir.is_absolute() {
        key_dir.to_path_buf()
    } else {
        env::current_dir()?.join(key_dir)
    };
    let canon_repo = fs::canonicalize(repo_root)?;
    let resolved_key = if abs_key.exists() {
        fs::canonicalize(&abs_key)?
    } else {
        abs_key
    };
    if resolved_key.starts_with(&canon_repo) {
        return Err(format!(
            "refusing --key-dir inside repository working tree: {}; store production signing keys outside the repo",
            resolved_key.display()
        )
        .into());
    }
    Ok(())
}

fn resolve_wrangler_command(root: &Path) -> (PathBuf, Vec<String>) {
    let local_bin = root.join("node_modules/.bin/wrangler");
    if local_bin.is_file() {
        return (local_bin, Vec::new());
    }
    (PathBuf::from("npx"), vec!["wrangler".into()])
}

/// Cryptographically bind the offline signed bundle's `Kind::Boot` image inventory to the exact
/// verified top-level `dist` assets being uploaded, preventing mixed/stale asset publication.
fn verify_offline_bundle_matches_dist(bundle_dir: &Path, verified_dist: &VerifiedBuild) -> Result<()> {
    let release = Release::parse(&fs::read(bundle_dir.join("release.json"))?)?;
    let boot_img = Image::parse(&fs::read(
        bundle_dir.join(format!("images/{}.json", release.boot)),
    )?)?;

    let mut bundle_files: BTreeMap<String, String> = BTreeMap::new();
    for entry in &boot_img.entries {
        if let Node::File { sha384, .. } = &entry.node {
            let rel = entry.path.strip_prefix('/').unwrap_or(&entry.path);
            bundle_files.insert(rel.to_string(), sha384.clone());
        }
    }

    let mut dist_expected: BTreeMap<String, String> = BTreeMap::new();
    for (rel, sha) in &verified_dist.files {
        let top = rel.split('/').next().unwrap_or("");
        if matches!(
            top,
            "boot" | "_headers" | "_redirects" | ".assetsignore" | "build-provenance.json"
        ) {
            continue;
        }
        dist_expected.insert(rel.clone(), sha.clone());
    }

    if bundle_files != dist_expected {
        return Err(format!(
            "offline signed bundle boot inventory ({} files) does not match verified dist assets ({} files); rebuild or supply the bundle signed from this exact dist build",
            bundle_files.len(),
            dist_expected.len()
        )
        .into());
    }
    Ok(())
}

/// Copy verified top-level dist files (excluding `boot/`) into an isolated dry-run directory
/// so `--dry-run` never mutates `<TARGET_DIR>/os/dist/boot` with ephemeral keys.
fn populate_dry_run_dist(src_dist: &Path, dry_dist: &Path, verified: &VerifiedBuild) -> Result<()> {
    if dry_dist.exists() {
        fs::remove_dir_all(dry_dist)?;
    }
    fs::create_dir_all(dry_dist)?;
    for rel in verified.files.keys() {
        let src = src_dist.join(rel);
        let dst = dry_dist.join(rel);
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
        }
        if fs::hard_link(&src, &dst).is_err() {
            fs::copy(&src, &dst)?;
        }
    }
    fs::copy(
        src_dist.join("build-provenance.json"),
        dry_dist.join("build-provenance.json"),
    )?;
    Ok(())
}

pub fn run(opts: DeployOptions) -> Result<()> {
    if !matches!(opts.registration.as_str(), "closed" | "invite" | "open") {
        return Err(format!(
            "invalid --registration {:?} (expected closed, invite, or open)",
            opts.registration
        )
        .into());
    }

    let root = paths::workspace_root();
    let dist_dir = paths::dist_dir()?;
    let worker_dir = paths::worker_dir()?;
    let wrangler_logs = paths::wrangler_logs_dir()?;
    let wrangler_config_dir = paths::wrangler_config_dir()?;
    let wrangler_cache_dir = paths::wrangler_cache_dir()?;
    fs::create_dir_all(&wrangler_logs)?;
    fs::create_dir_all(&wrangler_config_dir)?;
    fs::create_dir_all(&wrangler_cache_dir)?;

    // 1. Build verified dist + Cloudflare Worker unless `--skip-build`
    if !opts.skip_build {
        build::run(BuildOptions {
            out_dir: Some(dist_dir.clone()),
            content: opts.content.clone(),
            web_only: false,
            worker: true,
            worker_only: false,
            no_wrangler_config: true,
            jobs: opts.jobs,
        })?;
    } else {
        worker::verify_worker_provenance()?;
        worker::write_worker_entry(&worker_dir, root)?;
    }

    // Strict B1 SHA-384 pin + version-2 provenance gate before any signing or deployment.
    let verified_dist = build::verify_deploy_build(&dist_dir)?;

    // During `--dry-run`, stage into an isolated sibling directory so `<TARGET_DIR>/os/dist/boot`
    // is never polluted by dry-run keys or bundles.
    let publish_dist = if opts.dry_run {
        let dry_dist = paths::wrangler_dir()?.join("dry-run-dist");
        populate_dry_run_dist(&dist_dir, &dry_dist, &verified_dist)?;
        dry_dist
    } else {
        dist_dir.clone()
    };

    // 2. Dual-PQC signing & retained-release-preserving `/boot` + `/boot/trust.json` staging
    let (release_id, trust_sha384) = if opts.offline_keys {
        let Some(bundle_dir) = &opts.signed_bundle else {
            return Err(format!(
                "--offline-keys requires --signed-bundle <DIR> --trust <FILE> --expected-trust-sha384 <HEX>.\n\
                 Assemble & sign on your airgapped host:\n\
                 \x20 cargo xtask boot --assets {} --out <BUNDLE> --release-seq <N>\n\
                 \x20 cargo xtask sign --bundle <BUNDLE> --key-file <RELEASE_MLDSA> --slh-key-file <RELEASE_SLH> --trust-in <TRUST_JSON>",
                dist_dir.display()
            )
            .into());
        };
        let Some(trust_path) = &opts.trust else {
            return Err("--offline-keys requires --trust <PUBLIC_TRUST_JSON>".into());
        };
        let Some(expected_pin) = &opts.expected_trust_sha384 else {
            return Err("--offline-keys requires --expected-trust-sha384 <96-HEX>".into());
        };
        unhex::<48>(expected_pin)?;
        let raw_trust = fs::read(trust_path)?;
        let actual_pin = sha384_hex(&raw_trust);
        if actual_pin != *expected_pin {
            return Err(format!(
                "OS_IMAGE_TRUST_SHA384 mismatch for {}: expected {expected_pin}, got {actual_pin}",
                trust_path.display()
            )
            .into());
        }
        let parsed_trust = Trust::parse(&raw_trust)?;
        let _verified_id = package::verify_at(bundle_dir, Some(&parsed_trust), None)?;
        verify_offline_bundle_matches_dist(bundle_dir, &verified_dist)?;
        let id = signing::merge_verified_boot_bundle(
            bundle_dir,
            &publish_dist.join("boot"),
            &raw_trust,
        )?;
        (id, actual_pin)
    } else {
        let key_dir = match &opts.key_dir {
            Some(dir) => {
                ensure_key_dir_outside_repo(dir, root)?;
                dir.clone()
            }
            None if opts.dry_run => paths::dev_dir()?.join("deploy-dry-run-keys"),
            None => {
                return Err(
                    "production deploy requires explicit --key-dir <DIR> outside the repo (or --offline-keys with --signed-bundle/--trust/--expected-trust-sha384, or --dry-run)"
                        .into(),
                );
            }
        };
        let keyset = signing::ensure_dual_keyset(&key_dir)?;
        if keyset.newly_generated {
            println!(
                "✓ Initialized dual-PQC signing keyset in {} (trust sha384: {})",
                key_dir.display(),
                keyset.trust_sha384
            );
            if !opts.dry_run {
                println!(
                    "! Back up and move root keys offline: {}, {}",
                    keyset.root_mldsa.display(),
                    keyset.root_slh.display()
                );
            }
        }
        let seq_lock = signing::ReleaseSeqLock::acquire(&key_dir)?;
        let seq = seq_lock.next_seq(opts.release_seq)?;
        let signed = signing::stage_signed_boot_into(
            &publish_dist,
            &publish_dist.join("boot"),
            &keyset,
            "release",
            seq,
        )?;
        if !opts.dry_run {
            seq_lock.commit(seq, &signed.release_id)?;
        }
        (signed.release_id, signed.trust_sha384)
    };

    // 3. Render generated `<TARGET_DIR>/os/wrangler/wrangler.toml` (preserves `workers_dev = false`)
    let mut var_overrides = BTreeMap::new();
    var_overrides.insert("REGISTRATION_MODE".into(), opts.registration.clone());
    var_overrides.insert("OS_IMAGE_TRUST_SHA384".into(), trust_sha384.clone());
    let wrangler_config_target = if opts.dry_run {
        paths::wrangler_dir()?.join("wrangler.dry-run.toml")
    } else {
        paths::wrangler_config_path()?
    };
    let wrangler_config = worker::write_generated_wrangler_config_to(
        &wrangler_config_target,
        &WranglerConfigOptions {
            dist_dir: Some(publish_dist.clone()),
            worker_entry: Some(worker_dir.join("entry.js")),
            name_override: opts.name.clone(),
            var_overrides,
            omit_build: true,
            disable_containers: false,
        },
    )?;

    // 4. Invoke `wrangler deploy` with isolated log/config/cache paths
    let (wrangler_bin, prefix_args) = resolve_wrangler_command(root);
    let mut cmd = Command::new(&wrangler_bin);
    cmd.current_dir(root)
        .args(prefix_args)
        .arg("deploy")
        .arg("--config")
        .arg(&wrangler_config)
        .env("WRANGLER_LOG_PATH", &wrangler_logs)
        .env("XDG_CONFIG_HOME", &wrangler_config_dir)
        .env("XDG_CACHE_HOME", &wrangler_cache_dir);

    if env::var_os("WRANGLER_DOCKER_BIN").is_none()
        && !has_command("docker")
        && has_command("podman")
    {
        let shim = root.join("scripts/podman-docker.sh");
        cmd.env("WRANGLER_DOCKER_BIN", &shim);
        println!("Using Podman container build shim: {}", shim.display());
    }
    if let Some(env_name) = &opts.env {
        cmd.arg("--env").arg(env_name);
    }
    if opts.dry_run {
        let dry_out = paths::wrangler_dir()?.join("dry-run-out");
        fs::create_dir_all(&dry_out)?;
        cmd.arg("--dry-run").arg("--outdir").arg(&dry_out);
    }
    cmd.args(&opts.wrangler_args);

    let status = cmd
        .status()
        .map_err(|e| format!("failed to run wrangler deploy: {e}"))?;
    if !status.success() {
        return Err(format!("wrangler deploy failed with {status}").into());
    }

    println!();
    println!(
        "✓ Deploy {}succeeded",
        if opts.dry_run { "(dry-run) " } else { "" }
    );
    println!("  Release ID    {release_id}");
    println!("  Trust SHA384  {trust_sha384}");
    println!("  Registration  {}", opts.registration);
    println!("  Wrangler Cfg  {}", wrangler_config.display());
    println!("  Assets Dir    {}", publish_dist.display());
    Ok(())
}
