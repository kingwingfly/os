//! Reproducible WASIX `/bin/sh` (`dash`) build orchestrated directly in Rust.
//!
//! Replaces `scripts/build-shell.mjs`. Downloads and caches pinned `dash`, WASI sysroot, and
//! WASI-SDK archives strictly under `<TARGET_DIR>/os/cache/shell/` (zero writes to
//! `$HOME/.cache` or the repository working tree).

use crate::{Result, paths};
use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use std::collections::BTreeMap;
use std::env;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static WORK_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Deserialize)]
struct DashLock {
    source: ArchiveSpec,
    sysroot: ArchiveSpec,
    sdk: SdkSpec,
}

#[derive(Deserialize)]
struct ArchiveSpec {
    revision: String,
    url: String,
    sha256: String,
    directory: String,
}

#[derive(Deserialize)]
struct SdkSpec {
    version: String,
    #[serde(rename = "urlPrefix")]
    url_prefix: String,
    hosts: BTreeMap<String, SdkHostSpec>,
}

#[derive(Deserialize)]
struct SdkHostSpec {
    name: String,
    sha256: String,
}

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn sha256_file_hex(path: &Path) -> Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(os_image::hex(&hasher.finalize()))
}

fn host_key() -> Result<&'static str> {
    match (env::consts::OS, env::consts::ARCH) {
        ("linux", "x86_64") => Ok("linux-x64"),
        ("linux", "aarch64") => Ok("linux-arm64"),
        ("macos", "x86_64") => Ok("darwin-x64"),
        ("macos", "aarch64") => Ok("darwin-arm64"),
        _ => Err(
            "Shell build needs Linux or macOS on x86_64/ARM64 (use a Linux build container on Windows)"
                .into(),
        ),
    }
}

fn ensure_archive(cache: &Path, url: &str, expected_sha256: &str) -> Result<PathBuf> {
    let archive_path = cache.join(format!("{expected_sha256}.tar.gz"));
    if !archive_path.is_file() {
        let seq = WORK_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = cache.join(format!(
            "{expected_sha256}.tar.gz.{}.{seq}",
            std::process::id()
        ));
        println!("Downloading {url}");
        let status = Command::new("curl")
            .args(["-fsSL", "--proto", "=https", "--tlsv1.2", "-o"])
            .arg(&tmp)
            .arg(url)
            .status();
        let res: Result<()> = (|| {
            let status = status.map_err(|e| format!("failed to run curl for {url}: {e}"))?;
            if !status.success() {
                return Err(format!("download failed ({status}): {url}").into());
            }
            let actual = sha256_file_hex(&tmp)?;
            if actual != expected_sha256 {
                return Err(format!(
                    "SHA-256 mismatch for {url}: expected {expected_sha256}, got {actual}"
                )
                .into());
            }
            fs::rename(&tmp, &archive_path)?;
            Ok(())
        })();
        if res.is_err() {
            let _ = fs::remove_file(&tmp);
            res?;
        }
    }
    let actual = sha256_file_hex(&archive_path)?;
    if actual != expected_sha256 {
        return Err(format!(
            "corrupt build cache archive {}: expected {expected_sha256}, got {actual}",
            archive_path.display()
        )
        .into());
    }
    Ok(archive_path)
}

fn run_cmd(program: impl AsRef<Path>, args: &[impl AsRef<std::ffi::OsStr>], cwd: &Path, env_work: &Path) -> Result<()> {
    let mut cmd = Command::new(program.as_ref());
    cmd.current_dir(cwd)
        .env("LC_ALL", "C")
        .env("TZ", "UTC")
        .env("SOURCE_DATE_EPOCH", "1683676800")
        .env("TMPDIR", env_work);
    for a in args {
        cmd.arg(a.as_ref());
    }
    let status = cmd
        .status()
        .map_err(|e| format!("failed to execute {}: {e}", program.as_ref().display()))?;
    if !status.success() {
        return Err(format!("{} exited with {status}", program.as_ref().display()).into());
    }
    Ok(())
}

fn ensure_extracted_toolchain(
    cache: &Path,
    sha256: &str,
    directory: &str,
    archive_path: &Path,
) -> Result<PathBuf> {
    let destination = cache.join(sha256);
    let complete_marker = destination.join(".complete");
    if !complete_marker.is_file() {
        let seq = WORK_SEQ.fetch_add(1, Ordering::Relaxed);
        let temporary = cache.join(format!("extract-{}-{seq}", std::process::id()));
        fs::create_dir_all(&temporary)?;
        let _guard = TempDirGuard(temporary.clone());
        let status = Command::new("tar")
            .arg("-xzf")
            .arg(archive_path)
            .arg("-C")
            .arg(&temporary)
            .env("LC_ALL", "C")
            .env("TZ", "UTC")
            .status()?;
        if !status.success() {
            return Err(format!("tar extraction failed for {}", archive_path.display()).into());
        }
        fs::write(temporary.join(".complete"), sha256)?;
        if let Err(err) = fs::rename(&temporary, &destination)
            && !complete_marker.is_file()
        {
            return Err(err.into());
        }
    }
    Ok(destination.join(directory))
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let from = entry.path();
        let to = dst.join(entry.file_name());
        let ty = entry.file_type()?;
        if ty.is_dir() {
            copy_dir_recursive(&from, &to)?;
        } else if ty.is_file() {
            fs::copy(&from, &to)?;
        }
    }
    Ok(())
}

/// Build `/usr/bin/dash.wasm` and its source/notice bundle under `<out>/usr/share/dash/`.
pub fn build_dash(out: &Path) -> Result<()> {
    let root = paths::workspace_root();
    let pkg = root.join("packages/dash");
    let lock: DashLock = serde_json::from_slice(&fs::read(pkg.join("lock.json"))?)?;
    let host_spec = lock
        .sdk
        .hosts
        .get(host_key()?)
        .ok_or("unsupported host platform in packages/dash/lock.json")?;
    let cache = paths::shell_cache_dir()?;
    fs::create_dir_all(&cache)?;

    let sdk_url = format!("{}{}.tar.gz", lock.sdk.url_prefix, host_spec.name);
    let source_archive = ensure_archive(&cache, &lock.source.url, &lock.source.sha256)?;
    let sysroot_archive = ensure_archive(&cache, &lock.sysroot.url, &lock.sysroot.sha256)?;
    let sdk_archive = ensure_archive(&cache, &sdk_url, &host_spec.sha256)?;

    let sysroot = ensure_extracted_toolchain(
        &cache,
        &lock.sysroot.sha256,
        &lock.sysroot.directory,
        &sysroot_archive,
    )?;
    let sdk = ensure_extracted_toolchain(
        &cache,
        &host_spec.sha256,
        &host_spec.name,
        &sdk_archive,
    )?;

    let seq = WORK_SEQ.fetch_add(1, Ordering::Relaxed);
    let work = cache.join(format!("dash-{}-{seq}", std::process::id()));
    fs::create_dir_all(&work)?;
    let _guard = TempDirGuard(work.clone());

    run_cmd(
        "tar",
        &[
            std::ffi::OsStr::new("-xzf"),
            source_archive.as_os_str(),
            std::ffi::OsStr::new("-C"),
            work.as_os_str(),
        ],
        &work,
        &work,
    )?;

    let source = work.join(&lock.source.directory);
    let src = source.join("src");
    run_cmd("sh", &["mktokens"], &src, &work)?;

    let flags: Vec<String> = vec![
        "--target=wasm32-wasi".into(),
        format!("--sysroot={}", sysroot.display()),
        "-O2".into(),
        "-include".into(),
        "../config.h".into(),
        "-I.".into(),
        "-matomics".into(),
        "-mbulk-memory".into(),
        "-mmutable-globals".into(),
        "-pthread".into(),
        "-mthread-model".into(),
        "posix".into(),
        "-ftls-model=local-exec".into(),
        "-D_WASI_EMULATED_MMAN".into(),
        "-D_WASI_EMULATED_SIGNAL".into(),
        "-D_WASI_EMULATED_PROCESS_CLOCKS".into(),
        "-Wno-incompatible-pointer-types".into(),
        "-Wno-int-conversion".into(),
        "-Wno-implicit-function-declaration".into(),
        "-Wno-unused-value".into(),
        "-Wno-string-plus-int".into(),
        format!("-ffile-prefix-map={}=/build", work.display()),
        format!("-ffile-prefix-map={}=/os", root.display()),
        format!("-ffile-prefix-map={}=/sysroot", sysroot.display()),
        format!("-ffile-prefix-map={}=/sdk", sdk.display()),
    ];

    let clang = sdk.join("bin/clang");
    let llvm_ar = sdk.join("bin/llvm-ar");
    let work_libc = work.join("libc.a");
    fs::copy(sysroot.join("lib/wasm32-wasi/libc.a"), &work_libc)?;
    run_cmd(
        &llvm_ar,
        &[
            "d",
            work_libc.to_str().ok_or("non-UTF8 libc path")?,
            "sigaction.o",
            "signal.o",
            "sigprocmask.o",
            "pthread_sigmask.o",
            "sigpending.o",
            "sigsuspend.o",
            "block.o",
        ],
        &src,
        &work,
    )?;

    let printf_o = work.join("printf.o");
    let mut printf_args = flags.clone();
    printf_args.extend([
        "-DSHELL".into(),
        "-c".into(),
        "bltin/printf.c".into(),
        "-o".into(),
        printf_o.to_string_lossy().into_owned(),
    ]);
    run_cmd(&clang, &printf_args, &src, &work)?;

    const NAMES: &[&str] = &[
        "alias",
        "arith_yacc",
        "arith_yylex",
        "builtins",
        "cd",
        "error",
        "eval",
        "exec",
        "expand",
        "histedit",
        "init",
        "input",
        "jobs",
        "mail",
        "main",
        "memalloc",
        "miscbltin",
        "mystring",
        "nodes",
        "output",
        "options",
        "parser",
        "redir",
        "show",
        "signames",
        "syntax",
        "system",
        "trap",
        "var",
        "times",
        "test",
    ];
    let image = work.join("dash.wasm");
    let mut link_args = flags;
    link_args.extend([
        "--no-wasm-opt".into(),
        format!("-L{}", work.display()),
        "-Wl,--shared-memory".into(),
        "-Wl,--max-memory=4294967296".into(),
        "-Wl,--import-memory".into(),
        "-Wl,--export-dynamic".into(),
        "-Wl,--export=__stack_pointer".into(),
        "-Wl,--export=__heap_base".into(),
    ]);
    for name in NAMES {
        link_args.push(format!("{name}.c"));
    }
    link_args.extend([
        printf_o.to_string_lossy().into_owned(),
        pkg.join("platform.c").to_string_lossy().into_owned(),
        pkg.join("signals.c").to_string_lossy().into_owned(),
        "-o".into(),
        image.to_string_lossy().into_owned(),
    ]);
    run_cmd(&clang, &link_args, &src, &work)?;

    let usr_bin = out.join("usr/bin");
    fs::create_dir_all(&usr_bin)?;
    fs::copy(&image, usr_bin.join("dash.wasm"))?;

    let share = out.join("usr/share/dash");
    fs::create_dir_all(&share)?;
    fs::copy(&source_archive, share.join("source.tar.gz"))?;
    fs::copy(root.join("xtask/src/shell.rs"), share.join("shell.rs"))?;
    let _ = fs::remove_file(share.join("wait.patch"));
    let _ = fs::remove_file(share.join("build-shell.mjs"));
    for name in [
        "lock.json",
        "platform.c",
        "signals.c",
        "COPYING",
        "GPL-2.0.txt",
        "README.md",
    ] {
        fs::copy(pkg.join(name), share.join(name))?;
    }
    copy_dir_recursive(&pkg.join("sysroot-notices"), &share.join("sysroot-notices"))?;
    let build_meta = serde_json::json!({
        "sha256": sha256_file_hex(&image)?,
        "source": lock.source.revision,
        "sysroot": lock.sysroot.revision,
        "sdk": lock.sdk.version,
    });
    fs::write(
        share.join("build.json"),
        format!("{}\n", serde_json::to_string_pretty(&build_meta)?),
    )?;
    println!(
        "Shell built: {} -> {}",
        image.display(),
        usr_bin.join("dash.wasm").display()
    );
    Ok(())
}
