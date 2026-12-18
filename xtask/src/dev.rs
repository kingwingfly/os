//! One-command local development orchestrator (`cargo xtask dev`).
//!
//! Stores all local secrets (`.dev.vars`, `local-password`), dev dual-PQC signing keys,
//! generated `wrangler.toml`, and Wrangler state/logs/cache strictly under
//! `<TARGET_DIR>/os/{dev,wrangler}/` — zero files written inside the repository working tree
//! or `$HOME`.

use crate::{
    Result,
    build::{self, BuildFreshness, BuildOptions},
    package, paths, signing,
    worker::{self, WranglerConfigOptions},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use os_image::{Trust, sha384_hex};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};

#[derive(Clone, Debug)]
pub struct DevOptions {
    pub ip: String,
    pub port: u16,
    pub tunnel: bool,
    pub tunnel_name: Option<String>,
    pub no_build: bool,
    pub web_only: bool,
    pub clean: bool,
    pub key_dir: Option<PathBuf>,
    pub content: Option<PathBuf>,
    pub jobs: Option<usize>,
    pub containers: String,
}

pub struct DevSecrets {
    pub dev_vars_path: PathBuf,
    pub local_password_path: PathBuf,
    pub admin_password: String,
}

fn hex_random(bytes: usize) -> Result<String> {
    Ok(os_image::hex(&signing::random_bytes(bytes)?))
}

fn b64url_random(bytes: usize) -> Result<String> {
    Ok(URL_SAFE_NO_PAD.encode(signing::random_bytes(bytes)?))
}

fn parse_env_file(text: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            map.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    map
}

fn serialize_env_file(map: &BTreeMap<String, String>) -> String {
    let mut out = String::new();
    for (k, v) in map {
        out.push_str(k);
        out.push('=');
        out.push_str(v);
        out.push('\n');
    }
    out
}

/// Initialize or validate `<dev_dir>/.dev.vars` and `<dev_dir>/local-password` (`0600`),
/// guaranteeing `ADMIN_PASSWORD`, `SESSION_SECRET`, `FAKE_SALT_SECRET`, and an independent
/// `local-password` distinct from `ADMIN_PASSWORD`.
pub fn ensure_dev_secrets(dev_dir: &Path, trust_sha384: Option<&str>) -> Result<DevSecrets> {
    signing::ensure_private_dir(dev_dir)?;
    let dev_vars_path = dev_dir.join(".dev.vars");
    let local_password_path = dev_dir.join("local-password");

    let mut vars = if dev_vars_path.is_file() {
        parse_env_file(&fs::read_to_string(&dev_vars_path)?)
    } else {
        BTreeMap::new()
    };
    let mut vars_changed = !dev_vars_path.is_file();

    if vars
        .get("ADMIN_PASSWORD")
        .map(String::is_empty)
        .unwrap_or(true)
    {
        vars.insert("ADMIN_PASSWORD".into(), b64url_random(18)?);
        vars_changed = true;
    }
    if vars
        .get("SESSION_SECRET")
        .map(String::is_empty)
        .unwrap_or(true)
    {
        vars.insert("SESSION_SECRET".into(), hex_random(32)?);
        vars_changed = true;
    }
    if vars
        .get("FAKE_SALT_SECRET")
        .map(String::is_empty)
        .unwrap_or(true)
    {
        vars.insert("FAKE_SALT_SECRET".into(), hex_random(32)?);
        vars_changed = true;
    }
    if let Some(pin) = trust_sha384
        && vars.get("OS_IMAGE_TRUST_SHA384").map(String::as_str) != Some(pin)
    {
        vars.insert("OS_IMAGE_TRUST_SHA384".into(), pin.to_string());
        vars_changed = true;
    }
    if vars_changed {
        signing::replace_secret_file(&dev_vars_path, serialize_env_file(&vars).as_bytes())?;
    }

    let admin_password = vars["ADMIN_PASSWORD"].clone();
    if local_password_path.is_file() {
        let existing = fs::read_to_string(&local_password_path)?.trim().to_string();
        if existing.is_empty() || existing == admin_password {
            return Err(format!(
                "{} must contain a non-empty root passphrase distinct from ADMIN_PASSWORD in {}",
                local_password_path.display(),
                dev_vars_path.display()
            )
            .into());
        }
    } else {
        let mut root_pw = b64url_random(24)?;
        while root_pw == admin_password {
            root_pw = b64url_random(24)?;
        }
        signing::write_secret_file(&local_password_path, format!("{root_pw}\n").as_bytes())?;
    }

    Ok(DevSecrets {
        dev_vars_path,
        local_password_path,
        admin_password,
    })
}

/// Return true if `<dist_dir>/boot` is validly signed by `keyset`, pinned to `keyset.trust_sha384`,
/// and built from the exact current `dist/build-provenance.json`.
fn boot_matches_dist_and_keyset(dist_dir: &Path, keyset: &signing::DualKeyset) -> bool {
    let boot_dir = dist_dir.join("boot");
    let Ok(prov_bytes) = fs::read(dist_dir.join("build-provenance.json")) else {
        return false;
    };
    let current_prov_sha = sha384_hex(&prov_bytes);
    let Ok(boot_trust_bytes) = fs::read(boot_dir.join("trust.json")) else {
        return false;
    };
    if sha384_hex(&boot_trust_bytes) != keyset.trust_sha384 {
        return false;
    }
    let Ok(trust) = Trust::parse(&boot_trust_bytes) else {
        return false;
    };
    if package::verify_at(&boot_dir, Some(&trust), None).is_err() {
        return false;
    }
    signing::boot_recorded_build_sha384(&boot_dir).as_deref() == Some(current_prov_sha.as_str())
}

struct ChildGuard(Option<Child>);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

pub fn run(opts: DevOptions) -> Result<()> {
    if !matches!(opts.containers.as_str(), "auto" | "on" | "off") {
        return Err(format!(
            "invalid --containers value {:?} (expected auto, on, or off)",
            opts.containers
        )
        .into());
    }
    if opts.clean && opts.web_only {
        return Err("cannot combine --clean and --web-only (clean removes prebuilt artifacts required by --web-only)".into());
    }

    let root = paths::workspace_root();
    let caller = std::env::current_dir()?;
    let dist_dir = paths::dist_dir()?;
    let worker_dir = paths::worker_dir()?;
    let dev_dir = paths::dev_dir()?;
    let wrangler_state = paths::wrangler_state_dir()?;
    let wrangler_logs = paths::wrangler_logs_dir()?;
    let wrangler_config_dir = paths::wrangler_config_dir()?;
    let wrangler_cache_dir = paths::wrangler_cache_dir()?;
    let content = opts
        .content
        .as_ref()
        .map(|p| if p.is_absolute() { p.clone() } else { caller.join(p) });

    // 1. Secrets & dev signing keyset under `<TARGET_DIR>/os/dev/`
    let key_dir = opts
        .key_dir
        .clone()
        .unwrap_or_else(|| dev_dir.join("dev-signing-keys"));
    let keyset = signing::ensure_dual_keyset(&key_dir)?;
    let secrets = ensure_dev_secrets(&dev_dir, Some(&keyset.trust_sha384))?;
    let _ = &secrets.admin_password;

    // 2. Smart dist + worker build (unless `--no-build`)
    if !opts.no_build {
        if opts.clean {
            build::clean_owned_dist(&dist_dir)?;
        }
        if opts.web_only {
            build::run(BuildOptions {
                out_dir: Some(dist_dir.clone()),
                content: content.clone(),
                web_only: true,
                worker: false,
                worker_only: false,
                no_wrangler_config: true,
                jobs: opts.jobs,
            })?;
        } else {
            match build::current_build_state(&dist_dir, content.as_deref())? {
                BuildFreshness::UpToDate => {
                    println!("✓ Assets up-to-date: {}", dist_dir.display());
                }
                BuildFreshness::NeedsWebOnly => {
                    build::run(BuildOptions {
                        out_dir: Some(dist_dir.clone()),
                        content: content.clone(),
                        web_only: true,
                        worker: false,
                        worker_only: false,
                        no_wrangler_config: true,
                        jobs: opts.jobs,
                    })?;
                }
                BuildFreshness::NeedsFull => {
                    build::run(BuildOptions {
                        out_dir: Some(dist_dir.clone()),
                        content: content.clone(),
                        web_only: false,
                        worker: false,
                        worker_only: false,
                        no_wrangler_config: true,
                        jobs: opts.jobs,
                    })?;
                }
            }
        }
        if worker::verify_worker_provenance().is_err() || !worker_dir.join("entry.js").is_file() {
            worker::build_worker(opts.jobs, Some(dist_dir.clone()), false)?;
        }
    }

    // 3. Re-stage signed dev `/boot` bundle whenever missing, stale relative to dist provenance,
    //    or mismatched against the active dev trust pin (preserving retained releases!).
    if !opts.no_build
        && dist_dir.join("build-provenance.json").is_file()
        && !boot_matches_dist_and_keyset(&dist_dir, &keyset)
    {
        let seq_lock = signing::ReleaseSeqLock::acquire(&dev_dir)?;
        let seq = seq_lock.next_seq(None)?;
        let signed = signing::stage_signed_boot_into(
            &dist_dir,
            &dist_dir.join("boot"),
            &keyset,
            "dev",
            seq,
        )?;
        seq_lock.commit(seq, &signed.release_id)?;
        ensure_dev_secrets(&dev_dir, Some(&signed.trust_sha384))?;
        println!(
            "✓ Dev release #{seq} dual-signed and staged ({}, trust sha384: {}…)",
            &signed.release_id[..16.min(signed.release_id.len())],
            &signed.trust_sha384[..16]
        );
    }

    // 4. Render `<TARGET_DIR>/os/wrangler/wrangler.toml`
    let wrangler_config = worker::write_generated_wrangler_config(&WranglerConfigOptions {
        dist_dir: Some(dist_dir.clone()),
        worker_entry: Some(worker_dir.join("entry.js")),
        omit_build: opts.no_build,
        disable_containers: opts.containers == "off",
        ..WranglerConfigOptions::default()
    })?;
    fs::create_dir_all(&wrangler_state)?;
    fs::create_dir_all(&wrangler_logs)?;
    fs::create_dir_all(&wrangler_config_dir)?;
    fs::create_dir_all(&wrangler_cache_dir)?;

    // 5. Optional cloudflared tunnel (explicitly requested via `--tunnel` or `--tunnel-name`)
    let _tunnel_guard = if opts.tunnel || opts.tunnel_name.is_some() {
        let local_url = format!("http://{}:{}", opts.ip, opts.port);
        println!("! Exposing local dev server over Cloudflare Tunnel -> {local_url}");
        let mut cf = Command::new("cloudflared");
        if let Some(name) = &opts.tunnel_name {
            cf.args(["tunnel", "run", name]);
        } else {
            cf.args(["tunnel", "--url", &local_url]);
        }
        let child = cf.spawn().map_err(|e| {
            format!("failed to start cloudflared for --tunnel (install cloudflared first): {e}")
        })?;
        ChildGuard(Some(child))
    } else {
        ChildGuard(None)
    };

    // 6. Crisp startup banner (zero secret values printed)
    let base_url = format!("http://{}:{}", opts.ip, opts.port);
    println!();
    println!("  Desktop      {base_url}/");
    println!("  Greeter      {base_url}/login");
    println!("  Boot Menu    {base_url}/?boot_menu=1");
    println!("  Assets       {}", dist_dir.display());
    println!("  Worker       {}", worker_dir.display());
    println!("  Wrangler     {}", wrangler_config.display());
    println!("  Secrets      {}", secrets.dev_vars_path.display());
    println!("  Root Pass    {}", secrets.local_password_path.display());
    println!("  Trust Pin    {}…", &keyset.trust_sha384[..16]);
    println!();
    println!("  Local root signs in without a password. Press Ctrl+C to stop cleanly.");
    println!();

    // 7. Launch Wrangler via `scripts/dev.mjs` (Podman lifeline + clean signal draining)
    let mut cmd = Command::new("node");
    cmd.current_dir(root)
        .arg(root.join("scripts/dev.mjs"))
        .arg("--config")
        .arg(&wrangler_config)
        .arg("--env-file")
        .arg(&secrets.dev_vars_path)
        .arg("--persist-to")
        .arg(&wrangler_state)
        .arg("--ip")
        .arg(&opts.ip)
        .arg("--port")
        .arg(opts.port.to_string())
        .env("WRANGLER_LOG_PATH", &wrangler_logs)
        .env("XDG_CONFIG_HOME", &wrangler_config_dir)
        .env("XDG_CACHE_HOME", &wrangler_cache_dir);
    if opts.containers == "off" {
        cmd.env("OS_DEV_NO_CONTAINERS", "1");
    }

    let status = cmd.status()?;
    if !status.success() {
        return Err(format!("wrangler dev exited with {status}").into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn ensure_dev_secrets_creates_independent_0600_files_and_syncs_trust_pin() {
        let dir = std::env::temp_dir().join(format!(
            "os-xtask-dev-secrets-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        let pin = "a".repeat(96);
        let secrets = ensure_dev_secrets(&dir, Some(&pin)).unwrap();
        let vars_text = fs::read_to_string(&secrets.dev_vars_path).unwrap();
        let root_pw = fs::read_to_string(&secrets.local_password_path)
            .unwrap()
            .trim()
            .to_string();

        assert!(vars_text.contains("ADMIN_PASSWORD="));
        assert!(vars_text.contains("SESSION_SECRET="));
        assert!(vars_text.contains("FAKE_SALT_SECRET="));
        assert!(vars_text.contains(&format!("OS_IMAGE_TRUST_SHA384={pin}")));
        assert!(!root_pw.is_empty());
        assert_ne!(root_pw, secrets.admin_password);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&secrets.dev_vars_path).unwrap().permissions().mode() & 0o777,
                0o600
            );
            assert_eq!(
                fs::metadata(&secrets.local_password_path)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }

        let pin2 = "b".repeat(96);
        let secrets2 = ensure_dev_secrets(&dir, Some(&pin2)).unwrap();
        assert_eq!(secrets2.admin_password, secrets.admin_password);
        assert!(
            fs::read_to_string(&secrets2.dev_vars_path)
                .unwrap()
                .contains(&format!("OS_IMAGE_TRUST_SHA384={pin2}"))
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
