//! Guided and strict offline-key production deployment orchestrator (`cargo xtask deploy`).
//!
//! Replaces `scripts/deploy.mjs`. Orchestrates full verified build -> Worker build ->
//! strict B1 SHA-384 pin & Worker provenance verification -> dual-PQC release assembly,
//! signing, and verification (or strict airgapped `--offline-keys` with full dist-to-bundle
//! asset binding) -> retained-release-preserving `/boot` + `/boot/trust.json` staging ->
//! isolated `<TARGET_DIR>/os/cf/{workspace,dry-run}/` (`workersDev: false`, `previewUrls: false`,
//! `schedulingPolicy: "durable-object"`) -> `cf deploy`.

use crate::{
    Result,
    build::{self, BuildOptions, VerifiedBuild},
    package, paths, signing, worker,
};
use os_image::{Image, Node, Release, Trust, sha384_hex, unhex};
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Clone, Debug)]
pub struct DeployOptions {
    pub mode: Option<String>,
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
    pub docker_bin: Option<PathBuf>,
    pub cf_args: Vec<String>,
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

fn resolve_cf_command(root: &Path) -> (PathBuf, Vec<String>) {
    let local_bin = root.join("node_modules/.bin/cf");
    if local_bin.is_file() {
        return (local_bin, Vec::new());
    }
    (PathBuf::from("npx"), vec!["cf".into()])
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

fn validate_deploy_mode(mode: Option<&str>) -> Result<()> {
    if let Some(m) = mode
        && matches!(m, "conformance" | "oci-e2e")
    {
        return Err(format!(
            "refusing local test mode {m:?} in `cargo xtask deploy`: conformance and oci-e2e modes are strictly for local `cf dev`"
        )
        .into());
    }
    Ok(())
}

fn normalize_cf_passthrough_args(cf_args: &[String], caller_cwd: &Path) -> Result<Vec<String>> {
    let mut normalized = Vec::with_capacity(cf_args.len());
    let mut i = 0;
    while i < cf_args.len() {
        let arg = &cf_args[i];
        if arg == "--prebuilt" || arg.starts_with("--prebuilt=") {
            return Err(
                "refusing --prebuilt in `cargo xtask deploy`: xtask must always build fresh Build Output from the verified dist, Worker, and OS_IMAGE_TRUST_SHA384 pin"
                    .into(),
            );
        }
        if arg == "--dry-run" || arg.starts_with("--dry-run=") || arg == "--no-dry-run" {
            return Err(
                "refusing passthrough dry-run flag in `cargo xtask deploy`: pass `--dry-run` directly to `cargo xtask deploy` so signing and dry-run staging stay consistent"
                    .into(),
            );
        }
        if arg == "--mode"
            || arg.starts_with("--mode=")
            || arg == "-m"
            || arg.starts_with("-m=")
        {
            return Err(
                "refusing passthrough mode flag in `cargo xtask deploy`: pass `--mode <NAME>` directly to `cargo xtask deploy`"
                    .into(),
            );
        }
        if arg == "--config"
            || arg.starts_with("--config=")
            || arg == "-c"
            || arg.starts_with("-c=")
        {
            return Err(
                "refusing passthrough config flag in `cargo xtask deploy`: xtask always deploys the isolated repo cloudflare.config.ts"
                    .into(),
            );
        }
        if arg == "--secrets-file" {
            normalized.push(arg.clone());
            if let Some(raw_path) = cf_args.get(i + 1) {
                let p = Path::new(raw_path);
                let resolved = if p.is_absolute() {
                    p.to_path_buf()
                } else {
                    caller_cwd.join(p)
                };
                normalized.push(resolved.to_string_lossy().into_owned());
                i += 2;
                continue;
            }
        } else if let Some(raw_path) = arg.strip_prefix("--secrets-file=") {
            let p = Path::new(raw_path);
            let resolved = if p.is_absolute() {
                p.to_path_buf()
            } else {
                caller_cwd.join(p)
            };
            normalized.push(format!("--secrets-file={}", resolved.display()));
            i += 1;
            continue;
        }
        normalized.push(arg.clone());
        i += 1;
    }
    Ok(normalized)
}

fn resolve_docker_bin_arg(docker_bin: &Path, caller_cwd: &Path) -> Result<PathBuf> {
    let resolved = if docker_bin.is_absolute() {
        docker_bin.to_path_buf()
    } else {
        caller_cwd.join(docker_bin)
    };
    if !resolved.is_file() {
        return Err(format!(
            "--docker-bin does not point to an existing file: {}",
            resolved.display()
        )
        .into());
    }
    Ok(resolved)
}

pub fn run(opts: DeployOptions) -> Result<()> {
    if !matches!(opts.registration.as_str(), "closed" | "invite" | "open") {
        return Err(format!(
            "invalid --registration {:?} (expected closed, invite, or open)",
            opts.registration
        )
        .into());
    }
    validate_deploy_mode(opts.mode.as_deref())?;
    let caller_cwd = env::current_dir()?;
    let normalized_cf_args = normalize_cf_passthrough_args(&opts.cf_args, &caller_cwd)?;
    let resolved_docker_bin = match &opts.docker_bin {
        Some(bin) => Some(resolve_docker_bin_arg(bin, &caller_cwd)?),
        None => None,
    };

    let root = paths::workspace_root();
    let dist_dir = paths::dist_dir()?;
    let worker_dir = paths::worker_dir()?;
    let cf_logs = paths::cf_logs_dir()?;
    let cf_config_dir = paths::cf_config_dir()?;
    let cf_cache_dir = paths::cf_cache_dir()?;
    fs::create_dir_all(&cf_logs)?;
    fs::create_dir_all(&cf_config_dir)?;
    fs::create_dir_all(&cf_cache_dir)?;

    let forbidden_repo_dirs = [
        root.join(".cloudflare"),
        root.join(".wrangler"),
        root.join(".cf"),
        root.join("crates/worker/build"),
    ];
    let existed_before: Vec<bool> = forbidden_repo_dirs.iter().map(|p| p.exists()).collect();

    // 1. Build verified dist + Cloudflare Worker unless `--skip-build`
    if !opts.skip_build {
        build::run(BuildOptions {
            out_dir: Some(dist_dir.clone()),
            content: opts.content.clone(),
            web_only: false,
            worker: true,
            worker_only: false,
            no_cf_workspace: true,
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
        let dry_dist = paths::cf_dir()?.join("dry-run-dist");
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

    // 3. Stage isolated `<TARGET_DIR>/os/cf/{workspace|dry-run}/` so `.cloudflare/output/v1/`
    //    never lands inside the repository working tree.
    let cf_workspace_target = if opts.dry_run {
        paths::cf_dry_run_dir()?
    } else {
        paths::cf_workspace_dir()?
    };
    let cf_workspace = worker::prepare_cf_workspace(&cf_workspace_target, root)?;
    // Remove any prior Build Output so `cf deploy` can never accidentally reuse stale artifacts.
    let stale_output = cf_workspace.join(".cloudflare/output");
    if stale_output.exists() {
        fs::remove_dir_all(&stale_output)?;
    }

    // 4. Invoke `cf deploy` with isolated workspace, output, config, log, and cache paths
    let (cf_bin, prefix_args) = resolve_cf_command(root);
    let mut cmd = Command::new(&cf_bin);
    cmd.current_dir(&cf_workspace)
        .args(prefix_args)
        .arg("deploy")
        .env("CF_SEND_TELEMETRY", "false")
        .env("DO_NOT_TRACK", "1")
        .env("WRANGLER_LOG_PATH", &cf_logs)
        .env("XDG_CONFIG_HOME", &cf_config_dir)
        .env("XDG_CACHE_HOME", &cf_cache_dir)
        .env("OS_CF_DIST_DIR", &publish_dist)
        .env("OS_CF_WORKER_ENTRY", worker_dir.join("entry.js"))
        .env("OS_CF_REGISTRATION_MODE", &opts.registration)
        .env("OS_CF_IMAGE_TRUST_SHA384", &trust_sha384)
        .env("OS_CF_OMIT_BUILD", "1");
    if let Some(name) = &opts.name {
        cmd.env("OS_CF_WORKER_NAME", name);
    }

    // `cf` and its `cf-wrangler` build delegate read `WRANGLER_DOCKER_BIN` for container builds/pushes.
    if let Some(docker_bin) = &resolved_docker_bin {
        cmd.env("WRANGLER_DOCKER_BIN", docker_bin);
    } else if let Some(env_docker) = env::var_os("WRANGLER_DOCKER_BIN") {
        let p = PathBuf::from(&env_docker);
        if !p.is_absolute() && p.components().count() > 1 {
            cmd.env("WRANGLER_DOCKER_BIN", caller_cwd.join(p));
        }
    } else if !has_command("docker") && has_command("podman") {
        let shim = root.join("scripts/podman-docker.sh");
        cmd.env("WRANGLER_DOCKER_BIN", &shim);
        println!("Using Podman container build shim: {}", shim.display());
    }
    if let Some(mode_name) = &opts.mode {
        cmd.arg("--mode").arg(mode_name);
    }
    if opts.dry_run {
        cmd.arg("--dry-run");
    }
    cmd.args(&normalized_cf_args);

    let status = cmd
        .status()
        .map_err(|e| format!("failed to run cf deploy: {e}"))?;
    if !status.success() {
        return Err(format!("cf deploy failed with {status}").into());
    }

    for (dir, had_before) in forbidden_repo_dirs.iter().zip(existed_before) {
        if !had_before && dir.exists() {
            return Err(format!(
                "cf deploy unexpectedly created forbidden in-repo directory {}",
                dir.display()
            )
            .into());
        }
    }

    println!();
    println!(
        "✓ Deploy {}succeeded",
        if opts.dry_run { "(dry-run) " } else { "" }
    );
    println!("  Release ID    {release_id}");
    println!("  Trust SHA384  {trust_sha384}");
    println!("  Registration  {}", opts.registration);
    println!("  CF Workspace  {}", cf_workspace.display());
    println!("  Assets Dir    {}", publish_dist.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_unsafe_deploy_modes_and_passthrough_flags_and_resolves_secrets_file() {
        let cwd = Path::new("/tmp/caller-dir");
        assert!(validate_deploy_mode(Some("conformance")).is_err());
        assert!(validate_deploy_mode(Some("oci-e2e")).is_err());
        assert!(validate_deploy_mode(Some("staging")).is_ok());
        assert!(validate_deploy_mode(None).is_ok());

        for bad in [
            vec!["--prebuilt"],
            vec!["--prebuilt=true"],
            vec!["--no-dry-run"],
            vec!["--dry-run=false"],
            vec!["--dry-run"],
            vec!["--mode", "conformance"],
            vec!["--mode=conformance"],
            vec!["-m", "conformance"],
            vec!["--config", "/etc/evil.ts"],
            vec!["-c", "/etc/evil.ts"],
        ] {
            let args: Vec<String> = bad.into_iter().map(String::from).collect();
            assert!(
                normalize_cf_passthrough_args(&args, cwd).is_err(),
                "expected rejection for {args:?}"
            );
        }

        let ok = normalize_cf_passthrough_args(
            &[
                "--tag".into(),
                "v1".into(),
                "--secrets-file".into(),
                "./deploy.env".into(),
                "--secrets-file=nested/prod.json".into(),
            ],
            cwd,
        )
        .unwrap();
        assert_eq!(
            ok,
            vec![
                "--tag",
                "v1",
                "--secrets-file",
                "/tmp/caller-dir/./deploy.env",
                "--secrets-file=/tmp/caller-dir/nested/prod.json",
            ]
        );
    }

    #[test]
    fn resolves_relative_docker_bin_against_caller_cwd() {
        let repo = paths::workspace_root();
        let resolved =
            resolve_docker_bin_arg(Path::new("./scripts/podman-docker.sh"), repo).unwrap();
        assert!(resolved.is_absolute());
        assert!(resolved.is_file());
        assert!(resolve_docker_bin_arg(Path::new("./nonexistent-docker-bin"), repo).is_err());
    }
}
