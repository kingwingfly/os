//! Single source of truth for Cargo's target directory and all `<TARGET_DIR>/os/*` output trees.
//!
//! Resolves `<TARGET_DIR>` strictly from Cargo (`~/.cargo/config.toml` `[build] target-dir` or
//! `CARGO_TARGET_DIR`) via `cargo metadata --format-version=1 --no-deps --offline`, cached in a
//! `OnceLock<PathBuf>`. Default output directories are guaranteed to live under `<TARGET_DIR>/os/`
//! and never inside the repository working tree or `$HOME/.cache`.

use crate::Result;
use std::env;
use std::ffi::OsString;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

static CARGO_TARGET_DIR: OnceLock<PathBuf> = OnceLock::new();

pub fn workspace_root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("xtask lives directly under the workspace root")
}

pub fn cargo_bin() -> OsString {
    env::var_os("CARGO")
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| OsString::from("cargo"))
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !matches!(
                    out.components().next_back(),
                    None | Some(Component::RootDir | Component::Prefix(_) | Component::ParentDir)
                ) {
                    out.pop();
                } else {
                    out.push(comp.as_os_str());
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn resolve_existing_prefix(path: &Path) -> PathBuf {
    let normalized = normalize_lexical(path);
    let mut tail = Vec::new();
    let mut cursor = normalized.as_path();
    loop {
        if cursor.exists() {
            if let Ok(canon) = std::fs::canonicalize(cursor) {
                let mut rebuilt = canon;
                for part in tail.into_iter().rev() {
                    rebuilt.push(part);
                }
                return rebuilt;
            }
            return normalized;
        }
        let Some(name) = cursor.file_name() else {
            return normalized;
        };
        tail.push(name.to_os_string());
        let Some(parent) = cursor.parent() else {
            return normalized;
        };
        cursor = parent;
    }
}

/// Resolve Cargo's configured target directory for `repo_root` via
/// `cargo metadata --format-version=1 --no-deps --offline`, honoring `CARGO` and
/// `~/.cargo/config.toml` `[build] target-dir` / `CARGO_TARGET_DIR`.
pub fn resolve_cargo_target_dir(repo_root: &Path) -> Result<PathBuf> {
    let output = Command::new(cargo_bin())
        .current_dir(repo_root)
        .args(["metadata", "--format-version=1", "--no-deps", "--offline"])
        .output();
    if let Ok(out) = output
        && out.status.success()
        && let Ok(meta) = serde_json::from_slice::<serde_json::Value>(&out.stdout)
        && let Some(dir) = meta.get("target_directory").and_then(|v| v.as_str())
        && !dir.is_empty()
    {
        let p = PathBuf::from(dir);
        return Ok(if p.is_absolute() {
            normalize_lexical(&p)
        } else {
            normalize_lexical(&repo_root.join(p))
        });
    }
    if let Some(env_dir) = env::var_os("CARGO_TARGET_DIR").filter(|d| !d.is_empty()) {
        let p = PathBuf::from(env_dir);
        return Ok(if p.is_absolute() {
            normalize_lexical(&p)
        } else {
            normalize_lexical(&repo_root.join(p))
        });
    }
    Err(
        "failed to resolve Cargo target_directory via `cargo metadata --format-version=1 --no-deps --offline` and CARGO_TARGET_DIR is unset"
            .into(),
    )
}

/// Cached Cargo target directory for this workspace.
pub fn cargo_target_dir() -> Result<&'static Path> {
    if let Some(cached) = CARGO_TARGET_DIR.get() {
        return Ok(cached.as_path());
    }
    let resolved = resolve_cargo_target_dir(workspace_root())?;
    let _ = CARGO_TARGET_DIR.set(resolved);
    Ok(CARGO_TARGET_DIR
        .get()
        .expect("OnceLock initialized")
        .as_path())
}

/// Enforce that default build/dev/cache outputs live outside the repository working tree and
/// `$HOME/.cache`.
pub fn validate_isolated_default_dir(
    path: &Path,
    repo_root: &Path,
    home_dir: Option<&Path>,
    allow_in_repo_target: bool,
) -> Result<()> {
    let resolved = resolve_existing_prefix(path);
    let repo = resolve_existing_prefix(repo_root);
    if !resolved.is_absolute() {
        return Err(format!(
            "default output directory must be absolute, got {}",
            resolved.display()
        )
        .into());
    }
    for forbidden in [
        repo.join("dist"),
        repo.join("crates/worker/build"),
        repo.join(".wrangler"),
        repo.join(".cloudflare"),
        repo.join(".cf"),
        repo.join(".dev.vars"),
        repo.join(".local-password"),
    ] {
        if resolved.starts_with(&forbidden) {
            return Err(format!(
                "refusing forbidden in-repo artifact path: {}",
                resolved.display()
            )
            .into());
        }
    }
    if !allow_in_repo_target && resolved.starts_with(&repo) {
        return Err(format!(
            "default output directory {} resolves inside repository root {}; configure [build] target-dir in ~/.cargo/config.toml or CARGO_TARGET_DIR outside the repo (or set OS_ALLOW_IN_REPO_TARGET=1)",
            resolved.display(),
            repo.display()
        )
        .into());
    }
    if let Some(home) = home_dir {
        let home_cache = resolve_existing_prefix(&home.join(".cache"));
        if resolved.starts_with(&home_cache) {
            return Err(format!(
                "refusing default output directory inside $HOME/.cache: {}",
                resolved.display()
            )
            .into());
        }
    }
    Ok(())
}

fn validate_default(path: PathBuf) -> Result<PathBuf> {
    let home = env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let allow_in_repo = env::var("OS_ALLOW_IN_REPO_TARGET").as_deref() == Ok("1");
    validate_isolated_default_dir(&path, workspace_root(), home.as_deref(), allow_in_repo)?;
    Ok(path)
}

pub fn validate_explicit_override_dir(
    path: &Path,
    repo_root: &Path,
    home_dir: Option<&Path>,
) -> Result<()> {
    let resolved = resolve_existing_prefix(path);
    let repo = resolve_existing_prefix(repo_root);
    if !resolved.is_absolute() {
        return Err(format!(
            "output override path must be absolute, got {}",
            resolved.display()
        )
        .into());
    }
    if resolved == repo || repo.starts_with(&resolved) {
        return Err(format!(
            "refusing output override overlapping repository root: {}",
            resolved.display()
        )
        .into());
    }
    for forbidden in [
        repo.join("dist"),
        repo.join("crates/worker/build"),
        repo.join(".wrangler"),
        repo.join(".cloudflare"),
        repo.join(".cf"),
        repo.join(".dev.vars"),
        repo.join(".local-password"),
    ] {
        if resolved.starts_with(&forbidden) {
            return Err(format!(
                "refusing forbidden in-repo artifact path: {}",
                resolved.display()
            )
            .into());
        }
    }
    if let Some(home) = home_dir {
        let home_cache = resolve_existing_prefix(&home.join(".cache"));
        if resolved.starts_with(&home_cache) {
            return Err(format!(
                "refusing output override inside $HOME/.cache: {}",
                resolved.display()
            )
            .into());
        }
    }
    Ok(())
}

fn validate_override(path: PathBuf) -> Result<PathBuf> {
    let home = env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    validate_explicit_override_dir(&path, workspace_root(), home.as_deref())?;
    Ok(path)
}

/// Root of all OS build/worker/cf/dev/cache/test outputs: `<TARGET_DIR>/os`.
pub fn os_root() -> Result<PathBuf> {
    validate_default(cargo_target_dir()?.join("os"))
}

pub fn dist_dir() -> Result<PathBuf> {
    if let Some(explicit) = env::var_os("OS_DIST_DIR").filter(|v| !v.is_empty()) {
        let p = PathBuf::from(explicit);
        let abs = if p.is_absolute() {
            normalize_lexical(&p)
        } else {
            normalize_lexical(&env::current_dir()?.join(p))
        };
        return validate_override(abs);
    }
    validate_default(os_root()?.join("dist"))
}

pub fn worker_dir() -> Result<PathBuf> {
    validate_default(os_root()?.join("worker"))
}

pub fn cf_dir() -> Result<PathBuf> {
    validate_default(os_root()?.join("cf"))
}

pub fn cf_workspace_dir() -> Result<PathBuf> {
    Ok(cf_dir()?.join("workspace"))
}

pub fn cf_dry_run_dir() -> Result<PathBuf> {
    Ok(cf_dir()?.join("dry-run"))
}

pub fn cf_state_dir() -> Result<PathBuf> {
    Ok(cf_dir()?.join("state"))
}

pub fn cf_logs_dir() -> Result<PathBuf> {
    Ok(cf_dir()?.join("logs"))
}

pub fn cf_config_dir() -> Result<PathBuf> {
    Ok(cf_dir()?.join("config"))
}

pub fn cf_cache_dir() -> Result<PathBuf> {
    Ok(cf_dir()?.join("cache"))
}

pub fn dev_dir() -> Result<PathBuf> {
    validate_default(os_root()?.join("dev"))
}

pub fn shell_cache_dir() -> Result<PathBuf> {
    if let Some(explicit) = env::var_os("OS_BUILD_CACHE").filter(|v| !v.is_empty()) {
        let p = PathBuf::from(explicit);
        let abs = if p.is_absolute() {
            normalize_lexical(&p)
        } else {
            normalize_lexical(&env::current_dir()?.join(p))
        };
        return validate_override(abs);
    }
    validate_default(os_root()?.join("cache").join("shell"))
}

pub fn worker_cache_dir() -> Result<PathBuf> {
    validate_default(os_root()?.join("cache").join("worker-build"))
}

pub fn npm_cache_dir() -> Result<PathBuf> {
    validate_default(os_root()?.join("cache").join("npm"))
}

pub fn test_wasm_dir() -> Result<PathBuf> {
    validate_default(os_root()?.join("test-wasm"))
}

pub fn abi_check_dir() -> Result<PathBuf> {
    validate_default(os_root()?.join("abi-check"))
}

pub fn print_paths(as_json: bool) -> Result<()> {
    let target = cargo_target_dir()?;
    let os = os_root()?;
    let dist = dist_dir()?;
    let worker = worker_dir()?;
    let cf = cf_dir()?;
    let cf_workspace = cf_workspace_dir()?;
    let cf_state = cf_state_dir()?;
    let cf_logs = cf_logs_dir()?;
    let dev = dev_dir()?;
    let shell_cache = shell_cache_dir()?;
    let test_wasm = test_wasm_dir()?;
    let abi_check = abi_check_dir()?;

    if as_json {
        let doc = serde_json::json!({
            "target_dir": target,
            "os_root": os,
            "dist_dir": dist,
            "worker_dir": worker,
            "cf_dir": cf,
            "cf_workspace_dir": cf_workspace,
            "cf_state_dir": cf_state,
            "cf_logs_dir": cf_logs,
            "dev_dir": dev,
            "shell_cache_dir": shell_cache,
            "test_wasm_dir": test_wasm,
            "abi_check_dir": abi_check,
        });
        println!("{}", serde_json::to_string_pretty(&doc)?);
    } else {
        println!("target_dir={}", target.display());
        println!("os_root={}", os.display());
        println!("dist_dir={}", dist.display());
        println!("worker_dir={}", worker.display());
        println!("cf_dir={}", cf.display());
        println!("cf_workspace_dir={}", cf_workspace.display());
        println!("cf_state_dir={}", cf_state.display());
        println!("cf_logs_dir={}", cf_logs.display());
        println!("dev_dir={}", dev.display());
        println!("shell_cache_dir={}", shell_cache.display());
        println!("test_wasm_dir={}", test_wasm.display());
        println!("abi_check_dir={}", abi_check.display());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_cargo_target_dir_matches_cargo_metadata() {
        let repo_root = workspace_root();
        let dir = resolve_cargo_target_dir(repo_root).expect("cargo metadata resolves target_dir");
        assert!(
            dir.is_absolute(),
            "expected absolute target dir, got {}",
            dir.display()
        );
        let out = Command::new(cargo_bin())
            .current_dir(repo_root)
            .args(["metadata", "--format-version=1", "--no-deps", "--offline"])
            .output()
            .expect("cargo metadata runs");
        assert!(out.status.success());
        let meta: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        let expected = PathBuf::from(meta["target_directory"].as_str().unwrap());
        assert_eq!(dir, normalize_lexical(&expected));
    }

    #[test]
    fn rejects_repo_root_and_home_cache_default_paths() {
        let repo = Path::new("/workspace/os");
        let home = Path::new("/home/tester");

        assert!(
            validate_isolated_default_dir(&repo.join("dist"), repo, Some(home), false).is_err()
        );
        assert!(
            validate_isolated_default_dir(&repo.join("dist"), repo, Some(home), true).is_err()
        );
        assert!(
            validate_isolated_default_dir(
                &repo.join("crates/worker/build"),
                repo,
                Some(home),
                true
            )
            .is_err()
        );
        assert!(
            validate_isolated_default_dir(&repo.join(".wrangler"), repo, Some(home), true)
                .is_err()
        );
        assert!(
            validate_isolated_default_dir(&repo.join(".cloudflare"), repo, Some(home), true)
                .is_err()
        );
        assert!(
            validate_isolated_default_dir(&repo.join(".cf"), repo, Some(home), true)
                .is_err()
        );
        assert!(
            validate_isolated_default_dir(&repo.join("target/os/dist"), repo, Some(home), false)
                .is_err()
        );
        assert!(
            validate_isolated_default_dir(&repo.join("target/os/dist"), repo, Some(home), true)
                .is_ok()
        );
        assert!(
            validate_isolated_default_dir(&home.join(".cache/os-cache-test"), repo, Some(home), false)
                .is_err()
        );
        assert!(
            validate_isolated_default_dir(&home.join("target/os/dist"), repo, Some(home), false)
                .is_ok()
        );
    }
}
