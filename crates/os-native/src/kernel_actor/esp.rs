use super::*;
use crate::dev_backend::try_new_uuid_v4;
use abi::Errno;
use cowtree::{VolumeId, WriterMode};
use os_cowfs::native_sqlite::{NativePackStore, NativeSqliteHeadStore};
use os_cowfs::{CowFs, CowFsConfig, CowFsOpenMode};
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::rc::Rc;
use vfs::{Cred, Filesystem, OpenOptions, SetAttr, StartAnchor, Timespec, Vfs, WriteAt};

pub(super) async fn native_cowfs_ensure_dir(
    fs: &CowFs<NativeSqliteHeadStore, NativePackStore>,
    rel_parts: &[&str],
    leaf_mode: u16,
) -> vfs::Result<abi::fs::Handle> {
    let mut cred = Cred::root();
    cred.umask = 0;
    let mut dir = fs.root();
    for (idx, seg) in rel_parts.iter().enumerate() {
        let mode = if idx + 1 == rel_parts.len() {
            leaf_mode
        } else {
            0o755
        };
        match fs.lookup(&cred, &dir, seg).await {
            Ok(e) => dir = e.handle,
            Err(Errno::ENOENT) => {
                let e = fs.mkdir(&cred, &dir, seg, mode).await?;
                dir = e.handle;
            }
            Err(e) => return Err(e),
        }
    }
    Ok(dir)
}

pub(super) async fn native_fs_read_file_bounded(
    fs: &dyn Filesystem,
    rel_parts: &[&str],
    max_bytes: usize,
) -> vfs::Result<Vec<u8>> {
    if rel_parts.is_empty()
        || rel_parts
            .iter()
            .any(|s| s.is_empty() || *s == "." || *s == ".." || s.contains(['/', '\\', '\0']))
    {
        return Err(Errno::EINVAL);
    }
    let cred = Cred::root();
    let mut cur = fs.root();
    for (idx, seg) in rel_parts.iter().enumerate() {
        let e = fs.lookup(&cred, &cur, seg).await?;
        let is_last = idx + 1 == rel_parts.len();
        let kind = e.metadata.file_type;
        if kind == abi::fs::FileType::Symlink {
            return Err(Errno::ELOOP);
        }
        if is_last {
            if kind != abi::fs::FileType::File {
                return Err(Errno::EINVAL);
            }
            if e.metadata.size > max_bytes as u64 {
                return Err(Errno::EFBIG);
            }
        } else if kind != abi::fs::FileType::Dir {
            return Err(Errno::ENOTDIR);
        }
        cur = e.handle;
    }
    let mut ro = OpenOptions::new();
    ro.read(true);
    let open = fs.open(&cred, &cur, &ro).await?;
    let mut out = Vec::new();
    let mut off = 0u64;
    let mut buf = vec![0u8; 65_536];
    loop {
        let n = match fs.read_at(&open, &mut buf, off).await {
            Ok(n) => n,
            Err(e) => {
                let _ = fs.release(&open).await;
                return Err(e);
            }
        };
        if n == 0 {
            break;
        }
        if out.len().saturating_add(n) > max_bytes {
            let _ = fs.release(&open).await;
            return Err(Errno::EFBIG);
        }
        out.extend_from_slice(&buf[..n]);
        off += n as u64;
    }
    let _ = fs.release(&open).await;
    Ok(out)
}

pub(super) async fn native_fs_read_file(
    fs: &dyn Filesystem,
    rel_parts: &[&str],
) -> vfs::Result<Vec<u8>> {
    const NATIVE_MAX_BOOT_FILE_BYTES: usize = 4 * 1024 * 1024;
    native_fs_read_file_bounded(fs, rel_parts, NATIVE_MAX_BOOT_FILE_BYTES).await
}

/// Concrete native Stage 0/1 execution result for a verified kernel image.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum NativeKernelExecution {
    /// Active native host release kernel (`BundledRelease` or matching-digest shared ESP kernel).
    NativeHostRelease,
    /// Pure native-ABI WebAssembly kernel module actually instantiated & executed in Wasmtime
    /// (`os_kernel_abi_version() == 1`, `os_kernel_init() == 0`, optional `os_kernel_tag() -> i32`).
    WasmtimeNativeAbi {
        abi_version: u32,
        kernel_tag: Option<i32>,
    },
}

/// Strictly read a regular host file under `base_dir / rel_parts` bounded by `max_bytes`,
/// rejecting traversal segments and symlinks at every path component (`ELOOP`).
fn read_host_staged_file_bounded(
    base_dir: &Path,
    rel_parts: &[&str],
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    if rel_parts.is_empty()
        || rel_parts
            .iter()
            .any(|s| s.is_empty() || *s == "." || *s == ".." || s.contains(['/', '\\', '\0']))
    {
        return Err("invalid staged asset relative path".to_string());
    }
    let mut cur = base_dir.to_path_buf();
    for (idx, seg) in rel_parts.iter().enumerate() {
        cur.push(seg);
        let meta = fs::symlink_metadata(&cur)
            .map_err(|e| format!("stat staged asset {}: {e}", cur.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!("ELOOP: staged asset symlink rejected at {}", cur.display()));
        }
        let is_last = idx + 1 == rel_parts.len();
        if is_last {
            if !meta.file_type().is_file() {
                return Err(format!("staged asset {} is not a regular file", cur.display()));
            }
            if meta.len() > max_bytes as u64 {
                return Err(format!(
                    "EFBIG: staged asset {} exceeds {max_bytes} bytes",
                    cur.display()
                ));
            }
        } else if !meta.file_type().is_dir() {
            return Err(format!("ENOTDIR: staged asset parent {} is not a directory", cur.display()));
        }
    }
    let bytes = fs::read(&cur).map_err(|e| format!("read staged asset {}: {e}", cur.display()))?;
    if bytes.len() > max_bytes {
        return Err(format!(
            "EFBIG: staged asset {} exceeds {max_bytes} bytes",
            cur.display()
        ));
    }
    Ok(bytes)
}

/// Validate WebAssembly binary structure, enforce ABI v1 export/import compatibility, and
/// instantiate native-ABI WASM kernel modules in Wasmtime (`os_kernel_abi_version` +
/// `os_kernel_init`), rejecting empty stubs or mismatched browser-only `wasm-bindgen` binaries
/// instead of silently discarding `wasm_bytes` (Codex P1 #1).
fn validate_and_dispatch_native_wasm_kernel(
    bytes: &[u8],
    actual_wasm_sha: &str,
    has_custom_glue: bool,
    release_binding: Option<NativeEspReleaseBinding<'_>>,
) -> Result<NativeKernelExecution, String> {
    abi::boot::validate_wasm_binary_header(bytes)?;
    static NATIVE_KERNEL_ENGINE: std::sync::OnceLock<wasmtime::Engine> =
        std::sync::OnceLock::new();
    let engine = NATIVE_KERNEL_ENGINE.get_or_init(|| {
        let mut cfg = wasmtime::Config::new();
        cfg.consume_fuel(true);
        wasmtime::Engine::new(&cfg).expect("valid native kernel wasmtime engine")
    });
    let module = wasmtime::Module::new(engine, bytes)
        .map_err(|e| format!("WebAssembly binary compilation/validation failed: {e}"))?;

    let mut has_memory = false;
    let mut has_native_abi_ver = false;
    let mut has_native_init = false;
    let mut has_native_tag = false;
    let mut std_funcs = std::collections::HashSet::new();
    for ex in module.exports() {
        match (ex.name(), ex.ty()) {
            ("memory", wasmtime::ExternType::Memory(_)) => has_memory = true,
            ("os_kernel_abi_version", wasmtime::ExternType::Func(_)) => has_native_abi_ver = true,
            ("os_kernel_init", wasmtime::ExternType::Func(_)) => has_native_init = true,
            ("os_kernel_tag", wasmtime::ExternType::Func(_)) => has_native_tag = true,
            (
                name @ ("__wbindgen_start"
                | "kernel_new"
                | "kernel_boot_cowfs_root"
                | "kernel_boot_status"
                | "kernel_init"),
                wasmtime::ExternType::Func(_),
            ) => {
                std_funcs.insert(name);
            }
            _ => {}
        }
    }
    if !has_memory {
        return Err(
            "ENOEXEC: kernel WASM binary missing required exported WebAssembly memory".to_string(),
        );
    }

    let imports: Vec<_> = module.imports().collect();
    if has_native_abi_ver && has_native_init && imports.is_empty() {
        let mut store = wasmtime::Store::new(engine, ());
        store
            .set_fuel(1_000_000)
            .map_err(|e| format!("native WASM kernel fuel setup failed: {e}"))?;
        let instance = wasmtime::Instance::new(&mut store, &module, &[])
            .map_err(|e| format!("ENOEXEC: native WASM kernel instantiation failed: {e}"))?;
        let abi_fn = instance
            .get_typed_func::<(), i32>(&mut store, "os_kernel_abi_version")
            .map_err(|e| format!("ENOEXEC: invalid os_kernel_abi_version signature: {e}"))?;
        let ver = abi_fn
            .call(&mut store, ())
            .map_err(|e| format!("ENOEXEC: os_kernel_abi_version trapped: {e}"))?;
        if ver != abi::boot::KERNEL_ABI_VERSION as i32 {
            return Err(format!(
                "ENOEXEC: native WASM kernel ABI version {ver} incompatible with host ABI {}",
                abi::boot::KERNEL_ABI_VERSION
            ));
        }
        let init_fn = instance
            .get_typed_func::<(), i32>(&mut store, "os_kernel_init")
            .map_err(|e| format!("ENOEXEC: invalid os_kernel_init signature: {e}"))?;
        let rc = init_fn
            .call(&mut store, ())
            .map_err(|e| format!("ENOEXEC: os_kernel_init trapped: {e}"))?;
        if rc != 0 {
            return Err(format!(
                "ENOEXEC: native WASM kernel os_kernel_init() returned non-zero status {rc}"
            ));
        }
        let kernel_tag = if has_native_tag {
            let tag_fn = instance
                .get_typed_func::<(), i32>(&mut store, "os_kernel_tag")
                .map_err(|e| format!("ENOEXEC: invalid os_kernel_tag signature: {e}"))?;
            Some(
                tag_fn
                    .call(&mut store, ())
                    .map_err(|e| format!("ENOEXEC: os_kernel_tag trapped: {e}"))?,
            )
        } else {
            None
        };
        return Ok(NativeKernelExecution::WasmtimeNativeAbi {
            abi_version: abi::boot::KERNEL_ABI_VERSION,
            kernel_tag,
        });
    }

    // Standard browser `wasm-bindgen` kernel ABI v1 check.
    let required = [
        "__wbindgen_start",
        "kernel_new",
        "kernel_boot_cowfs_root",
        "kernel_boot_status",
        "kernel_init",
    ];
    if !has_custom_glue {
        for req in required {
            if !std_funcs.contains(req) {
                return Err(format!(
                    "ENOEXEC: kernel WASM binary incompatible with ABI v1 (missing export '{req}')"
                ));
            }
        }
        for imp in &imports {
            if !matches!(imp.module(), "./client_kernel_bg.js" | "wbg") {
                return Err(format!(
                    "ENOEXEC: kernel WASM binary requires unsupported import '{}.{}'",
                    imp.module(),
                    imp.name()
                ));
            }
        }
    } else if std_funcs.is_empty() {
        return Err(
            "ENOEXEC: custom-glue kernel WASM binary missing required kernel exports".to_string(),
        );
    }

    // Honest native boundary: os-native cannot execute an alternative browser JS-glue WASM
    // binary whose digest differs from the loaded native release bundle!
    if let Some(binding) = release_binding
        && actual_wasm_sha != binding.client_kernel_sha384
    {
        return Err(format!(
            "ENOTSUP: browser-only wasm-bindgen kernel sha384 {actual_wasm_sha} differs from native host release {}; native hosts can only instantiate matching release kernels or pure native-ABI WASM kernels",
            binding.client_kernel_sha384
        ));
    }
    Ok(NativeKernelExecution::NativeHostRelease)
}

#[cfg_attr(not(test), allow(dead_code))]
pub(super) async fn native_cowfs_read_file(
    fs: &CowFs<NativeSqliteHeadStore, NativePackStore>,
    rel_parts: &[&str],
) -> vfs::Result<Vec<u8>> {
    native_fs_read_file(fs, rel_parts).await
}

pub(super) async fn native_cowfs_write_file(
    fs: &CowFs<NativeSqliteHeadStore, NativePackStore>,
    parent_parts: &[&str],
    name: &str,
    bytes: &[u8],
    mode: u16,
) -> vfs::Result<()> {
    let mut cred = Cred::root();
    cred.umask = 0;
    let dir = native_cowfs_ensure_dir(fs, parent_parts, 0o755).await?;
    let tmp = format!(".boot-{}.tmp", try_new_uuid_v4()?);
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).create_new(true);
    let (_, open) = fs.create(&cred, &dir, &tmp, mode, &opts).await?;
    let write_res = async {
        let mut off = 0usize;
        while off < bytes.len() {
            let w = fs
                .write_at(&open, &bytes[off..], WriteAt::Offset(off as u64))
                .await?;
            if w.len == 0 {
                return Err(Errno::EIO);
            }
            off += w.len;
        }
        Ok(())
    }
    .await;
    let release_res = fs.release(&open).await;
    let final_res = match write_res.and(release_res) {
        Ok(()) => {
            fs.rename(&cred, &dir, &tmp, &dir, name, abi::fs::RenameFlags::empty())
                .await
        }
        Err(e) => Err(e),
    };
    if final_res.is_err() {
        let _ = fs.unlink(&cred, &dir, &tmp).await;
    }
    final_res
}

pub(super) async fn native_fs_unlink_file(
    fs: &dyn Filesystem,
    parent_parts: &[&str],
    name: &str,
) -> vfs::Result<()> {
    let cred = Cred::root();
    let mut dir = fs.root();
    for seg in parent_parts {
        let e = fs.lookup(&cred, &dir, seg).await?;
        dir = e.handle;
    }
    fs.unlink(&cred, &dir, name).await
}

#[cfg_attr(not(test), allow(dead_code))]
pub(super) async fn native_cowfs_unlink_file(
    fs: &CowFs<NativeSqliteHeadStore, NativePackStore>,
    parent_parts: &[&str],
    name: &str,
) -> vfs::Result<()> {
    native_fs_unlink_file(fs, parent_parts, name).await
}

#[derive(Clone, Copy)]
pub(super) struct NativeEspReleaseBinding<'a> {
    pub(super) kernel_descriptor_sha384: &'a str,
    pub(super) client_kernel_sha384: &'a str,
    pub(super) initramfs_sha384: &'a str,
    pub(super) initramfs_descriptor_sha384: Option<&'a str>,
    pub(super) root_template_sha384: Option<&'a str>,
    pub(super) release_seq: Option<u64>,
    pub(super) release_id: Option<&'a str>,
    pub(super) bundle_dir: Option<&'a Path>,
}

#[derive(Clone, Copy)]
pub(super) struct AuthenticatedNativeEspUpgrade<'a> {
    pub(super) kernel_raw: &'a [u8],
    pub(super) kernel_sig: &'a [u8],
    pub(super) initramfs_raw: &'a [u8],
    pub(super) initramfs_sig: &'a [u8],
}

#[derive(Clone, Copy, Default)]
pub(super) struct NativeEspSeed<'a> {
    pub(super) signed_kernel: Option<(&'a [u8], &'a [u8])>,
    pub(super) signed_initramfs: Option<(&'a [u8], &'a [u8])>,
    /// Verified F3 upgrade proof: ONLY populated after both `(kernel_raw, kernel_sig)` and
    /// `(initramfs_raw, initramfs_sig)` were verified under `os.kernel.v3` against `trust` AND
    /// matched `release_binding`.
    pub(super) authenticated_upgrade: Option<AuthenticatedNativeEspUpgrade<'a>>,
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(super) async fn open_or_create_native_esp(
    head_store: Rc<NativeSqliteHeadStore>,
    pack_store: Rc<NativePackStore>,
    default_local_uuid: Option<&str>,
    version: &str,
    clock: Rc<dyn Fn() -> Timespec>,
    seed: NativeEspSeed<'_>,
    release_binding: Option<NativeEspReleaseBinding<'_>>,
) -> vfs::Result<(NativeCowFs, bool)> {
    open_or_create_native_esp_with_mode(
        head_store,
        pack_store,
        default_local_uuid,
        version,
        clock,
        seed,
        release_binding,
        false,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn open_or_create_native_esp_with_mode(
    head_store: Rc<NativeSqliteHeadStore>,
    pack_store: Rc<NativePackStore>,
    default_local_uuid: Option<&str>,
    version: &str,
    clock: Rc<dyn Fn() -> Timespec>,
    seed: NativeEspSeed<'_>,
    release_binding: Option<NativeEspReleaseBinding<'_>>,
    prefer_ro: bool,
) -> vfs::Result<(NativeCowFs, bool)> {
    let vol_id = VolumeId(abi::boot::ESP_VOLUME_ID.to_string());
    let cfg = CowFsConfig::local_native(Rc::clone(&clock));
    let open = |mode| {
        CowFs::open(
            Rc::clone(&head_store),
            Rc::clone(&pack_store),
            vol_id.clone(),
            mode,
            cfg.clone(),
        )
    };
    // Under `systemd.volatile=yes` (`prefer_ro`), open an already-seeded ESP strictly `ReadOnly`
    // without acquiring a write lease or triggering upgrades (`H4`).
    if prefer_ro && let Ok(ro_fs) = open(CowFsOpenMode::ReadOnly).await {
        let head = ro_fs.current_head();
        if head.epoch > 0 || head.modified {
            return Ok((Rc::new(ro_fs), true));
        }
        let _ = ro_fs.abort_close().await;
    }
    let rw = CowFsOpenMode::ReadWrite(WriterMode::Exclusive);
    let result = match open(rw.clone()).await {
        Err(Errno::ENOENT) => {
            match CowFs::format_volume_with_role(
                &*head_store,
                &*pack_store,
                vol_id.clone(),
                0,
                0,
                0o755,
                (clock)(),
                Some("OS_ESP"),
                Some("esp"),
            )
            .await
            {
                Ok(_) | Err(Errno::EEXIST) => {}
                Err(e) => return Err(e),
            }
            open(rw).await
        }
        other => other,
    };
    let fs = Rc::new(match result {
        Err(Errno::EBUSY) => {
            let ro_fs = open(CowFsOpenMode::ReadOnly).await?;
            let head = ro_fs.current_head();
            if head.epoch == 0 && !head.modified {
                let _ = ro_fs.abort_close().await;
                return Err(Errno::EBUSY);
            }
            ro_fs
        }
        other => other?,
    });
    let needs_seed = {
        let head = fs.current_head();
        head.epoch == 0 && !head.modified
    };
    if needs_seed {
        if fs.is_read_only() {
            let _ = fs.abort_close().await;
            return Err(Errno::EBUSY);
        }
        let signed_kernel = seed
            .authenticated_upgrade
            .map(|u| (u.kernel_raw, u.kernel_sig))
            .or(seed.signed_kernel);
        let signed_initramfs = seed
            .authenticated_upgrade
            .map(|u| (u.initramfs_raw, u.initramfs_sig))
            .or(seed.signed_initramfs);
        let seed_op: vfs::Result<()> = async {
            let _defer = fs.defer_auto_commit();
            let seed_initramfs_sha384 = release_binding
                .map(|b| b.initramfs_sha384.to_string())
                .or_else(|| {
                    signed_kernel.and_then(|(kraw, _)| {
                        abi::boot::parse_kernel_descriptor(kraw)
                            .ok()
                            .and_then(|d| d.initramfs_sha384)
                    })
                })
                .unwrap_or_else(|| abi::boot::EMPTY_SHA384.to_string());
            if let Some((kernel_raw, kernel_sig)) = signed_kernel {
                native_cowfs_write_file(&fs, &[], "vmlinuz-os-wasm", kernel_raw, 0o644).await?;
                native_cowfs_write_file(&fs, &[], "vmlinuz-os-wasm.sig", kernel_sig, 0o644).await?;
            } else {
                let kernel_desc = match release_binding {
                    Some(b) => abi::boot::default_kernel_descriptor_with_digests(
                        version,
                        b.client_kernel_sha384,
                        b.initramfs_sha384,
                    ),
                    None => abi::boot::default_kernel_descriptor(version),
                };
                native_cowfs_write_file(
                    &fs,
                    &[],
                    "vmlinuz-os-wasm",
                    &serde_json::to_vec(&kernel_desc).map_err(|_| Errno::EIO)?,
                    0o644,
                )
                .await?;
            }
            if let Some((initrd_raw, initrd_sig)) = signed_initramfs {
                native_cowfs_write_file(&fs, &[], "initramfs-os.img", initrd_raw, 0o644).await?;
                native_cowfs_write_file(&fs, &[], "initramfs-os.img.sig", initrd_sig, 0o644)
                    .await?;
            } else {
                native_cowfs_write_file(
                    &fs,
                    &[],
                    "initramfs-os.img",
                    &serde_json::to_vec(&abi::boot::default_initramfs_descriptor_with_digest(
                        version,
                        &seed_initramfs_sha384,
                    ))
                    .map_err(|_| Errno::EIO)?,
                    0o644,
                )
                .await?;
            }
            let uuid =
                default_local_uuid.filter(|u| !u.is_empty() && *u != "ephemeral" && *u != "auto");
            let default_bls =
                seeded_native_default_bls_entry(uuid, version, signed_kernel.map(|(raw, _)| raw));
            native_cowfs_write_file(
                &fs,
                &["loader", "entries"],
                abi::boot::BOOT_DEFAULT_ENTRY_ID,
                abi::boot::format_bls_entry(&default_bls).as_bytes(),
                0o644,
            )
            .await?;
            native_cowfs_write_file(
                &fs,
                &["loader"],
                "loader.conf",
                abi::boot::default_loader_conf_text().as_bytes(),
                0o644,
            )
            .await?;
            fs.commit_tx_group().await?;
            Ok(())
        }
        .await;
        if let Err(e) = seed_op {
            let _ = fs.abort_close().await;
            return Err(e);
        }
    } else if let Some(upg) = seed.authenticated_upgrade
        && !fs.is_read_only()
    {
        let defaults: [(&str, &[u8]); 4] = [
            ("vmlinuz-os-wasm", upg.kernel_raw),
            ("vmlinuz-os-wasm.sig", upg.kernel_sig),
            ("initramfs-os.img", upg.initramfs_raw),
            ("initramfs-os.img.sig", upg.initramfs_sig),
        ];
        let mut needs_upgrade = false;
        let mut prev_kernel_raw: Option<Vec<u8>> = None;
        for (name, expected) in defaults {
            match native_cowfs_read_file(&fs, &[name]).await {
                Ok(existing) => {
                    if name == "vmlinuz-os-wasm" {
                        prev_kernel_raw = Some(existing.clone());
                    }
                    if existing.as_slice() != expected {
                        needs_upgrade = true;
                    }
                }
                Err(Errno::ENOENT) => {
                    needs_upgrade = true;
                }
                Err(e) => {
                    let _ = fs.abort_close().await;
                    return Err(e);
                }
            }
        }
        // R4-H15 (#134): Recognize and refresh an unmodified generated stock default BLS entry
        // from the authenticated incoming kernel/UKI descriptor within the same CowFS tx group
        // without overwriting user-customized title/kernel/initrd/options (matching browser ESP).
        let refreshed_bls = match native_cowfs_read_file(
            &fs,
            &["loader", "entries", abi::boot::BOOT_DEFAULT_ENTRY_ID],
        )
        .await
        {
            Ok(existing_raw) => stock_native_default_bls_refresh_for_upgrade(
                &existing_raw,
                prev_kernel_raw.as_deref(),
                default_local_uuid,
                version,
                upg.kernel_raw,
            ),
            Err(Errno::ENOENT) => None,
            Err(e) => {
                let _ = fs.abort_close().await;
                return Err(e);
            }
        };
        if needs_upgrade || refreshed_bls.is_some() {
            let upgrade: vfs::Result<()> = async {
                let _defer = fs.defer_auto_commit();
                if needs_upgrade {
                    for (name, bytes) in defaults {
                        native_cowfs_write_file(&fs, &[], name, bytes, 0o644).await?;
                    }
                }
                if let Some(ref bls_bytes) = refreshed_bls {
                    native_cowfs_write_file(
                        &fs,
                        &["loader", "entries"],
                        abi::boot::BOOT_DEFAULT_ENTRY_ID,
                        bls_bytes,
                        0o644,
                    )
                    .await?;
                }
                fs.commit_tx_group().await?;
                Ok(())
            }
            .await;
            if let Err(e) = upgrade {
                let _ = fs.abort_close().await;
                return Err(e);
            }
        }
    }
    if prefer_ro && !fs.is_read_only() {
        let _ = fs.close_clean().await;
        let ro_fs = Rc::new(open(CowFsOpenMode::ReadOnly).await?);
        return Ok((ro_fs, true));
    }
    let read_only = fs.is_read_only();
    Ok((fs, read_only))
}

pub(super) const NATIVE_STOCK_RECOVERY_DEFAULT_CMDLINE: &str =
    "root=cowfs:UUID=auto ro systemd.volatile=yes init=/usr/bin/init os.recovery=1";

pub(super) fn seeded_native_default_bls_entry(
    uuid: Option<&str>,
    version: &str,
    signed_kernel_raw: Option<&[u8]>,
) -> abi::boot::BlsEntry {
    let mut entry = abi::boot::default_local_bls_entry(uuid, version);
    if let Some(raw) = signed_kernel_raw
        && let Ok(desc) = abi::boot::parse_kernel_descriptor(raw)
        && desc.is_uki()
        && let Some(def) = desc
            .default_cmdline
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
    {
        entry.options = vec![def.to_string()];
        if def.split_whitespace().any(|t| t == "os.recovery=1") {
            entry.title = "OS Recovery (CowFS)".into();
        }
    }
    entry
}

pub(super) fn native_bls_matches_stock_ignoring_version(
    existing: &abi::boot::BlsEntry,
    stock: &abi::boot::BlsEntry,
) -> bool {
    existing.title == stock.title
        && existing.machine_id == stock.machine_id
        && existing.sort_key == stock.sort_key
        && existing.linux == stock.linux
        && existing.initrd == stock.initrd
        && existing.options == stock.options
        && existing.architecture == stock.architecture
}

pub(super) fn stock_native_default_bls_refresh_for_upgrade(
    existing_raw: &[u8],
    prev_kernel_raw: Option<&[u8]>,
    default_local_uuid: Option<&str>,
    version: &str,
    kernel_raw: &[u8],
) -> Option<Vec<u8>> {
    let existing_text = std::str::from_utf8(existing_raw).ok()?;
    let existing_entry =
        abi::boot::parse_bls_entry(abi::boot::BOOT_DEFAULT_ENTRY_ID, existing_text).ok()?;
    let desc = abi::boot::parse_kernel_descriptor(kernel_raw).ok()?;
    if !desc.is_bootable_kernel() {
        return None;
    }
    let clean_uuid =
        default_local_uuid.filter(|u| !u.is_empty() && *u != "ephemeral" && *u != "auto");
    let stock_auto = abi::boot::default_local_bls_entry(None, version);
    let stock_uuid = clean_uuid.map(|u| abi::boot::default_local_bls_entry(Some(u), version));
    let mut stock_recovery = abi::boot::default_local_bls_entry(None, version);
    stock_recovery.title = "OS Recovery (CowFS)".into();
    stock_recovery.options = vec![NATIVE_STOCK_RECOVERY_DEFAULT_CMDLINE.into()];
    let prev_auto =
        prev_kernel_raw.map(|raw| seeded_native_default_bls_entry(None, version, Some(raw)));
    let prev_uuid = prev_kernel_raw
        .zip(clean_uuid)
        .map(|(raw, u)| seeded_native_default_bls_entry(Some(u), version, Some(raw)));

    let matched_std_auto = native_bls_matches_stock_ignoring_version(&existing_entry, &stock_auto);
    let matched_std_uuid = stock_uuid
        .as_ref()
        .is_some_and(|s| native_bls_matches_stock_ignoring_version(&existing_entry, s));
    let matched_prev_or_recovery =
        native_bls_matches_stock_ignoring_version(&existing_entry, &stock_recovery)
            || prev_auto
                .as_ref()
                .is_some_and(|s| native_bls_matches_stock_ignoring_version(&existing_entry, s))
            || prev_uuid
                .as_ref()
                .is_some_and(|s| native_bls_matches_stock_ignoring_version(&existing_entry, s));
    if !matched_std_auto && !matched_std_uuid && !matched_prev_or_recovery {
        return None;
    }
    let target_uuid = if matched_std_auto && !desc.is_uki() {
        None
    } else {
        clean_uuid
    };
    let refreshed = seeded_native_default_bls_entry(target_uuid, version, Some(kernel_raw));
    if native_bls_matches_stock_ignoring_version(&existing_entry, &refreshed) {
        return None;
    }
    Some(abi::boot::format_bls_entry(&refreshed).into_bytes())
}

pub(super) fn native_unix_now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub(super) fn validate_native_esp_kernel(
    raw: &[u8],
) -> vfs::Result<abi::boot::WasmKernelDescriptor> {
    let kernel = abi::boot::parse_kernel_descriptor(raw).map_err(|_| Errno::ENOEXEC)?;
    if !kernel.is_bootable_kernel()
        || kernel.architecture != "wasm32"
        || kernel.wasm_path.trim().is_empty()
    {
        return Err(Errno::ENOEXEC);
    }
    Ok(kernel)
}

pub(super) fn validate_native_esp_initramfs(
    raw: &[u8],
) -> vfs::Result<abi::boot::WasmKernelDescriptor> {
    let initrd = abi::boot::parse_kernel_descriptor(raw).map_err(|_| Errno::ENOEXEC)?;
    if initrd.kind != "os.wasm.initramfs"
        || initrd.architecture != "wasm32"
        || initrd.wasm_path.trim().is_empty()
    {
        return Err(Errno::ENOEXEC);
    }
    Ok(initrd)
}

pub(super) fn verify_native_esp_kernel(
    raw: &[u8],
    sig: &[u8],
    trust: &os_image::Trust,
) -> vfs::Result<abi::boot::WasmKernelDescriptor> {
    trust
        .verify_dual_at(
            os_image::SIGNING_DOMAIN_KERNEL_V4,
            raw,
            sig,
            native_unix_now_secs(),
        )
        .map_err(|_| Errno::EACCES)?;
    validate_native_esp_kernel(raw)
}

pub(super) fn verify_native_esp_initramfs(
    raw: &[u8],
    sig: &[u8],
    trust: &os_image::Trust,
) -> vfs::Result<abi::boot::WasmKernelDescriptor> {
    trust
        .verify_dual_at(
            os_image::SIGNING_DOMAIN_KERNEL_V4,
            raw,
            sig,
            native_unix_now_secs(),
        )
        .map_err(|_| Errno::EACCES)?;
    validate_native_esp_initramfs(raw)
}

pub(super) fn classify_sidecar_kind(name: &str) -> &'static str {
    if name.ends_with(".confext.raw") {
        "confext"
    } else if name.ends_with(".sysext.raw") {
        "sysext"
    } else if name.ends_with(".manifest.json") {
        "manifest"
    } else if name.ends_with(".sig.json") {
        "signature"
    } else if name.ends_with(".delegation.json") {
        "delegation"
    } else if name.ends_with(".cred") || name.ends_with(".creds") {
        "credential"
    } else if name.ends_with(".addon.wasm") || name.ends_with(".addon") {
        "addon"
    } else if name.ends_with(".raw") {
        "sysext"
    } else if name.ends_with(".conf") || name.ends_with(".cmdline") {
        "cmdline"
    } else if name.ends_with(".sig") {
        "signature"
    } else {
        "extra"
    }
}

pub(super) async fn discover_native_esp_entry_sidecars_with_bytes(
    esp: &dyn Filesystem,
    entry_id: &str,
) -> Result<Vec<(abi::boot::ExtraSidecarEntry, Vec<u8>)>, String> {
    const MAX_SIDECARS: usize = 64;
    let max_per_file = crate::ext_ctl::STAGE1_EXTRA_PER_FILE_MAX;
    let max_total = crate::ext_ctl::STAGE1_EXTRA_TOTAL_MAX;
    if !abi::boot::valid_bls_entry_id(entry_id) {
        return Err(format!("invalid BLS entry id '{entry_id}'"));
    }
    let dir_name = format!("{entry_id}.extra.d");
    let cred = Cred::root();
    let loader_dir = match esp.lookup(&cred, &esp.root(), "loader").await {
        Ok(e) if e.metadata.file_type == abi::fs::FileType::Dir => e.handle,
        Ok(_) => return Err("ESP /loader is not a directory".into()),
        Err(Errno::ENOENT) => return Ok(Vec::new()),
        Err(e) => return Err(format!("lookup /loader: {e:?}")),
    };
    let entries_dir = match esp.lookup(&cred, &loader_dir, "entries").await {
        Ok(e) if e.metadata.file_type == abi::fs::FileType::Dir => e.handle,
        Ok(_) => return Err("ESP /loader/entries is not a directory".into()),
        Err(Errno::ENOENT) => return Ok(Vec::new()),
        Err(e) => return Err(format!("lookup /loader/entries: {e:?}")),
    };
    let extra_dir = match esp.lookup(&cred, &entries_dir, &dir_name).await {
        Ok(e) if e.metadata.file_type == abi::fs::FileType::Dir => e.handle,
        Ok(_) => {
            return Err(format!(
                "ESP sidecar path /boot/loader/entries/{dir_name} is not a regular directory (symlinks rejected)"
            ));
        }
        Err(Errno::ENOENT) => return Ok(Vec::new()),
        Err(e) => return Err(format!("lookup /loader/entries/{dir_name}: {e:?}")),
    };
    let mut names: Vec<String> = Vec::new();
    let listed = esp
        .read_dir(&cred, &extra_dir)
        .await
        .map_err(|e| format!("readdir /loader/entries/{dir_name}: {e:?}"))?;
    for de in listed {
        if de.name == "." || de.name == ".." {
            continue;
        }
        if de.name.is_empty()
            || de.name.len() > 128
            || de.name.contains("..")
            || de.name.contains(['/', '\\', '\0'])
            || de.name.chars().any(char::is_control)
        {
            return Err(format!("invalid sidecar filename '{}'", de.name));
        }
        names.push(de.name);
    }
    names.sort();
    if names.len() > MAX_SIDECARS {
        return Err(format!(
            "too many sidecar files under /boot/loader/entries/{dir_name} (max {MAX_SIDECARS})"
        ));
    }
    let mut out = Vec::with_capacity(names.len());
    let mut total_bytes = 0usize;
    for name in names {
        let child = esp
            .lookup(&cred, &extra_dir, &name)
            .await
            .map_err(|e| format!("lookup sidecar {dir_name}/{name}: {e:?}"))?;
        if child.metadata.file_type != abi::fs::FileType::File {
            return Err(format!(
                "sidecar /boot/loader/entries/{dir_name}/{name} must be a regular file (symlinks/dirs rejected)"
            ));
        }
        if child.metadata.size > max_per_file as u64 {
            return Err(format!(
                "sidecar /boot/loader/entries/{dir_name}/{name} exceeds {max_per_file} byte limit"
            ));
        }
        let mut ro = OpenOptions::new();
        ro.read(true);
        let open = esp
            .open(&cred, &child.handle, &ro)
            .await
            .map_err(|e| format!("open sidecar {dir_name}/{name}: {e:?}"))?;
        let mut raw = Vec::new();
        let mut off = 0u64;
        let mut buf = vec![0u8; 65_536];
        loop {
            let n = match esp.read_at(&open, &mut buf, off).await {
                Ok(n) => n,
                Err(e) => {
                    let _ = esp.release(&open).await;
                    return Err(format!("read sidecar {dir_name}/{name}: {e:?}"));
                }
            };
            if n == 0 {
                break;
            }
            if raw.len().saturating_add(n) > max_per_file {
                let _ = esp.release(&open).await;
                return Err(format!(
                    "sidecar /boot/loader/entries/{dir_name}/{name} exceeds {max_per_file} byte limit"
                ));
            }
            if total_bytes.saturating_add(raw.len()).saturating_add(n) > max_total {
                let _ = esp.release(&open).await;
                return Err(format!(
                    "sidecars under /boot/loader/entries/{dir_name} exceed {max_total} total byte limit"
                ));
            }
            raw.extend_from_slice(&buf[..n]);
            off += n as u64;
        }
        let _ = esp.release(&open).await;
        total_bytes = total_bytes.saturating_add(raw.len());
        let sidecar = abi::boot::ExtraSidecarEntry {
            kind: classify_sidecar_kind(&name).to_string(),
            sha384: os_image::digest(&raw),
            path: format!("/boot/loader/entries/{dir_name}/{name}"),
            name,
        };
        sidecar.validate()?;
        out.push((sidecar, raw));
    }
    Ok(out)
}

pub(super) async fn discover_native_esp_homed_keys_with_bytes(
    esp: &dyn Filesystem,
) -> Result<Vec<(abi::boot::ExtraSidecarEntry, Vec<u8>)>, String> {
    let max_keys = abi::boot::MAX_HOMED_SIGNER_PINS;
    let max_bytes = crate::homed_seam::MAX_SIGNER_JSON_BYTES;
    let cred = Cred::root();
    let keys_dir = match esp.lookup(&cred, &esp.root(), "homed-keys").await {
        Ok(e) if e.metadata.file_type == abi::fs::FileType::Dir => e.handle,
        Ok(_) => {
            return Err(
                "ESP /boot/homed-keys is not a regular directory (symlinks rejected)".into(),
            );
        }
        Err(Errno::ENOENT) => return Ok(Vec::new()),
        Err(e) => return Err(format!("lookup /homed-keys: {e:?}")),
    };
    let listed = esp
        .read_dir(&cred, &keys_dir)
        .await
        .map_err(|e| format!("readdir /homed-keys: {e:?}"))?;
    let mut names = Vec::new();
    for de in listed {
        if de.name == "." || de.name == ".." {
            continue;
        }
        if !de.name.ends_with(".json") || de.name.starts_with('.') {
            continue;
        }
        if de.name.len() > 128
            || de.name.contains("..")
            || de.name.contains(['/', '\\', '\0'])
            || de.name.chars().any(char::is_control)
        {
            return Err(format!("invalid ESP homed key filename '{}'", de.name));
        }
        names.push(de.name);
    }
    names.sort();
    if names.len() > max_keys {
        return Err(format!(
            "too many signer keys under /boot/homed-keys (max {max_keys})"
        ));
    }
    let mut out = Vec::with_capacity(names.len());
    for name in names {
        let child = esp
            .lookup(&cred, &keys_dir, &name)
            .await
            .map_err(|e| format!("lookup /homed-keys/{name}: {e:?}"))?;
        if child.metadata.file_type != abi::fs::FileType::File {
            return Err(format!(
                "ESP homed key /boot/homed-keys/{name} must be a regular file (symlinks rejected)"
            ));
        }
        if child.metadata.size > max_bytes as u64 {
            return Err(format!(
                "ESP homed key /boot/homed-keys/{name} exceeds {max_bytes} byte limit"
            ));
        }
        let mut ro = OpenOptions::new();
        ro.read(true);
        let open = esp
            .open(&cred, &child.handle, &ro)
            .await
            .map_err(|e| format!("open /homed-keys/{name}: {e:?}"))?;
        let mut raw = Vec::new();
        let mut off = 0u64;
        let mut buf = vec![0u8; 8192];
        loop {
            let n = match esp.read_at(&open, &mut buf, off).await {
                Ok(n) => n,
                Err(e) => {
                    let _ = esp.release(&open).await;
                    return Err(format!("read /homed-keys/{name}: {e:?}"));
                }
            };
            if n == 0 {
                break;
            }
            if raw.len().saturating_add(n) > max_bytes {
                let _ = esp.release(&open).await;
                return Err(format!(
                    "ESP homed key /boot/homed-keys/{name} exceeds {max_bytes} byte limit"
                ));
            }
            raw.extend_from_slice(&buf[..n]);
            off += n as u64;
        }
        let _ = esp.release(&open).await;
        let pin = abi::boot::ExtraSidecarEntry {
            kind: "homed-key".to_string(),
            sha384: os_image::digest(&raw),
            path: format!("/boot/homed-keys/{name}"),
            name,
        };
        pin.validate()?;
        out.push((pin, raw));
    }
    Ok(out)
}

pub(super) struct NativeResolvedStage1Esp {
    pub(super) esp: NativeEspVolume,
    pub(super) esp_ro: bool,
    pub(super) esp_source: String,
    pub(super) active: abi::boot::ActiveBootEntry,
    #[allow(dead_code)]
    pub(super) dispatched_kernel: NativeKernelExecution,
    pub(super) cmdline: String,
    pub(super) locked_policy: abi::boot::LockedBootPolicy,
    pub(super) verified_sidecars: Vec<(abi::boot::ExtraSidecarEntry, Vec<u8>)>,
    pub(super) verified_homed_keys: Vec<(abi::boot::ExtraSidecarEntry, Vec<u8>)>,
    pub(super) boot_esp_publisher_pins: crate::ext_ctl::BootEspPublisherPinsState,
    pub(super) boot_state: abi::boot_ctl::BootStateStore,
    pub(super) security_state: abi::boot_ctl::SecurityStateRecord,
}

pub(super) async fn verify_native_esp_entry_kernel_and_initrds(
    esp: &dyn Filesystem,
    entry: &abi::boot::BlsEntry,
    trust: Option<&os_image::Trust>,
    release_binding: Option<NativeEspReleaseBinding<'_>>,
    is_primary: bool,
) -> Result<(abi::boot::WasmKernelDescriptor, NativeKernelExecution), String> {
    let kpath = entry.kernel_path();
    let rel = kpath
        .strip_prefix("/boot/")
        .or_else(|| kpath.strip_prefix('/'))
        .unwrap_or(&kpath);
    let kparts: Vec<&str> = rel.split('/').collect();
    if kparts.iter().any(|s| matches!(*s, "" | "." | "..")) {
        return Err(format!("invalid kernel path {kpath:?}"));
    }
    let kernel_raw = native_fs_read_file(esp, &kparts)
        .await
        .map_err(|e| format!("read kernel {kpath}: {e:?}"))?;
    let kernel = if let Some(trust) = trust {
        let mut sig_parts: Vec<String> = kparts.iter().map(|s| (*s).to_string()).collect();
        if let Some(last) = sig_parts.last_mut() {
            last.push_str(".sig");
        }
        let sig_refs: Vec<&str> = sig_parts.iter().map(String::as_str).collect();
        let sig_raw = native_fs_read_file(esp, &sig_refs)
            .await
            .map_err(|e| format!("read kernel signature {kpath}.sig: {e:?}"))?;
        verify_native_esp_kernel(&kernel_raw, &sig_raw, trust)
            .map_err(|e| format!("verify kernel {kpath}: {e:?}"))?
    } else {
        validate_native_esp_kernel(&kernel_raw)
            .map_err(|e| format!("invalid kernel {kpath}: {e:?}"))?
    };
    let wasm_loc = abi::boot::resolve_kernel_wasm_location(&kernel.wasm_path)
        .map_err(|e| format!("ESP kernel descriptor {kpath} invalid wasm_path: {e}"))?;
    let execution = match &wasm_loc {
        abi::boot::KernelWasmLocation::BundledRelease => {
            if let Some(binding) = release_binding {
                if is_primary
                    && trust.is_some()
                    && abi::boot::resolve_boot_artifact_path(&kpath)
                        == abi::boot::BOOT_DEFAULT_KERNEL_PATH
                    && os_image::digest(&kernel_raw) != binding.kernel_descriptor_sha384
                {
                    return Err(format!(
                        "ESP kernel descriptor {kpath} digest does not match selected release"
                    ));
                }
                if kernel.sha384 != binding.client_kernel_sha384 {
                    return Err(format!(
                        "ESP kernel descriptor {kpath} sha384 does not match selected release"
                    ));
                }
                if kernel.initramfs_sha384.as_deref() != Some(binding.initramfs_sha384) {
                    return Err(format!(
                        "ESP kernel descriptor {kpath} initramfs_sha384 does not match selected release initramfs"
                    ));
                }
                if let Some(exp_root) = binding.root_template_sha384 {
                    kernel
                        .validate_uki_binding(
                            binding.client_kernel_sha384,
                            binding.initramfs_sha384,
                            Some(exp_root),
                        )
                        .map_err(|e| format!("ESP kernel descriptor {kpath} UKI binding: {e}"))?;
                }
            }
            NativeKernelExecution::NativeHostRelease
        }
        abi::boot::KernelWasmLocation::EspPath { rel_parts, .. } => {
            let part_refs: Vec<&str> = rel_parts.iter().map(String::as_str).collect();
            let wasm_bytes =
                native_fs_read_file_bounded(esp, &part_refs, abi::boot::MAX_KERNEL_WASM_BYTES)
                    .await
                    .map_err(|e| {
                        format!(
                            "read ESP kernel payload {} for {kpath}: {e:?}",
                            kernel.wasm_path
                        )
                    })?;
            let actual_wasm_sha = os_image::digest(&wasm_bytes);
            if let (Some(glue_path), Some(expected_glue_sha)) = (
                kernel.js_glue_path.as_deref(),
                kernel.js_glue_sha384.as_deref(),
            ) {
                let glue_loc = abi::boot::resolve_kernel_wasm_location(glue_path)
                    .map_err(|e| format!("ESP kernel {kpath} invalid js_glue_path: {e}"))?;
                if let abi::boot::KernelWasmLocation::EspPath {
                    rel_parts: gparts, ..
                } = glue_loc
                {
                    let grefs: Vec<&str> = gparts.iter().map(String::as_str).collect();
                    let glue_bytes = native_fs_read_file_bounded(
                        esp,
                        &grefs,
                        abi::boot::MAX_KERNEL_JS_GLUE_BYTES,
                    )
                    .await
                    .map_err(|e| {
                        format!("read ESP kernel js_glue {glue_path} for {kpath}: {e:?}")
                    })?;
                    if os_image::digest(&glue_bytes) != expected_glue_sha {
                        return Err(format!(
                            "ESP kernel js_glue {glue_path} SHA-384 mismatch for {kpath}"
                        ));
                    }
                }
            }
            kernel
                .validate_multi_kernel_payload(
                    &actual_wasm_sha,
                    release_binding.map(|b| b.initramfs_sha384),
                    release_binding.and_then(|b| b.root_template_sha384),
                )
                .map_err(|e| format!("ESP multi-kernel payload {kpath} failed verification: {e}"))?;
            validate_and_dispatch_native_wasm_kernel(
                &wasm_bytes,
                &actual_wasm_sha,
                kernel.js_glue_path.is_some(),
                release_binding,
            )
            .map_err(|e| {
                format!(
                    "ESP kernel payload {} for {kpath} native dispatch failed: {e}",
                    kernel.wasm_path
                )
            })?
        }
        abi::boot::KernelWasmLocation::StagedRelease {
            release_id: staged_rel_id,
            asset_path,
        } => {
            let Some(bundle_dir) = release_binding.and_then(|b| b.bundle_dir) else {
                return Err(format!(
                    "ENOTSUP: staged release kernel {} for {kpath} requires host bundle_dir",
                    kernel.wasm_path
                ));
            };
            let asset_rel = asset_path.trim_start_matches('/');
            let mut staged_parts = vec!["boot", "releases", staged_rel_id.as_str(), "assets"];
            staged_parts.extend(asset_rel.split('/'));
            let wasm_bytes = match read_host_staged_file_bounded(
                bundle_dir,
                &staged_parts,
                abi::boot::MAX_KERNEL_WASM_BYTES,
            ) {
                Ok(b) => b,
                Err(_)
                    if release_binding.and_then(|b| b.release_id)
                        == Some(staged_rel_id.as_str()) =>
                {
                    let alt_parts: Vec<&str> = asset_rel.split('/').collect();
                    read_host_staged_file_bounded(
                        bundle_dir,
                        &alt_parts,
                        abi::boot::MAX_KERNEL_WASM_BYTES,
                    )
                    .map_err(|e| {
                        format!(
                            "read staged release kernel {} for {kpath}: {e}",
                            kernel.wasm_path
                        )
                    })?
                }
                Err(e) => {
                    return Err(format!(
                        "read staged release kernel {} for {kpath}: {e}",
                        kernel.wasm_path
                    ));
                }
            };
            let actual_wasm_sha = os_image::digest(&wasm_bytes);
            kernel
                .validate_multi_kernel_payload(
                    &actual_wasm_sha,
                    release_binding.map(|b| b.initramfs_sha384),
                    release_binding.and_then(|b| b.root_template_sha384),
                )
                .map_err(|e| format!("ESP staged kernel {kpath} failed verification: {e}"))?;
            validate_and_dispatch_native_wasm_kernel(
                &wasm_bytes,
                &actual_wasm_sha,
                kernel.js_glue_path.is_some(),
                release_binding,
            )
            .map_err(|e| {
                format!(
                    "staged release kernel {} for {kpath} native dispatch failed: {e}",
                    kernel.wasm_path
                )
            })?
        }
    };
    let mut initrd_paths: Vec<String> = entry
        .initrd
        .iter()
        .map(|p| abi::boot::resolve_boot_artifact_path(p))
        .collect();
    if initrd_paths.is_empty()
        && let Some(k_initrd) = kernel.initramfs.as_deref()
    {
        initrd_paths.push(abi::boot::resolve_boot_artifact_path(k_initrd));
    }
    if (trust.is_some() || release_binding.is_some() || kernel.initramfs_sha384.is_some())
        && initrd_paths.is_empty()
    {
        return Err(
            "selected BLS entry / kernel descriptor missing required initramfs descriptor path"
                .to_string(),
        );
    }
    for ipath in &initrd_paths {
        let irel = ipath
            .strip_prefix("/boot/")
            .or_else(|| ipath.strip_prefix('/'))
            .unwrap_or(ipath.as_str());
        let iparts: Vec<&str> = irel.split('/').collect();
        if iparts.is_empty() || iparts.iter().any(|s| matches!(*s, "" | "." | "..")) {
            return Err(format!("invalid initramfs path {ipath:?}"));
        }
        let initrd_raw = native_fs_read_file(esp, &iparts)
            .await
            .map_err(|e| format!("read initramfs descriptor {ipath}: {e:?}"))?;
        let initrd = if let Some(trust) = trust {
            let mut isig_parts: Vec<String> = iparts.iter().map(|s| (*s).to_string()).collect();
            if let Some(last) = isig_parts.last_mut() {
                last.push_str(".sig");
            }
            let isig_refs: Vec<&str> = isig_parts.iter().map(String::as_str).collect();
            let isig_raw = native_fs_read_file(esp, &isig_refs)
                .await
                .map_err(|e| format!("read initramfs signature {ipath}.sig: {e:?}"))?;
            verify_native_esp_initramfs(&initrd_raw, &isig_raw, trust)
                .map_err(|e| format!("verify initramfs descriptor {ipath}: {e:?}"))?
        } else {
            validate_native_esp_initramfs(&initrd_raw)
                .map_err(|e| format!("invalid initramfs descriptor {ipath}: {e:?}"))?
        };
        if let Some(expected_initrd) = kernel.initramfs_sha384.as_deref() {
            initrd
                .validate_initramfs_binding(expected_initrd)
                .map_err(|e| {
                    format!(
                        "ESP initramfs descriptor {ipath} does not match kernel descriptor initramfs_sha384: {e}"
                    )
                })?;
        }
        if let Some(binding) = release_binding {
            if is_primary
                && trust.is_some()
                && matches!(wasm_loc, abi::boot::KernelWasmLocation::BundledRelease)
                && abi::boot::resolve_boot_artifact_path(ipath)
                    == abi::boot::BOOT_DEFAULT_INITRD_PATH
            {
                let expected_desc_sha = binding.initramfs_descriptor_sha384.ok_or_else(|| {
                    "missing release initramfs_descriptor_sha384 binding".to_string()
                })?;
                if os_image::digest(&initrd_raw) != expected_desc_sha {
                    return Err(format!(
                        "ESP initramfs descriptor {ipath} digest does not match selected release initramfs_descriptor_sha384"
                    ));
                }
            }
            initrd
                .validate_initramfs_binding(binding.initramfs_sha384)
                .map_err(|e| {
                    format!(
                        "ESP initramfs descriptor {ipath} does not match mounted initramfs image: {e}"
                    )
                })?;
        }
    }
    Ok((kernel, execution))
}

/// Open/seed (and on authenticated Release v4 upgrades, atomically update default OS files on)
/// the independent native ESP (`os-esp-boot-v1`), resolve the single BLS entry + cmdline
/// (`root=`, `os.usr=`, `init=`), validate (and when `trust` is present, cryptographically verify
/// under `os.kernel.v4` dual-sig) its kernel and ALL initramfs descriptors against the selected
/// release, and fail closed if a selected one-shot entry cannot be consumed because the ESP is
/// read-only (`BOOT-R3-P1-03`).
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(super) async fn resolve_native_stage1_esp(
    head_store: Rc<NativeSqliteHeadStore>,
    pack_store: Rc<NativePackStore>,
    boot_profile: &NativeBootProfile,
    clock: Rc<dyn Fn() -> Timespec>,
    trust: Option<&os_image::Trust>,
    signed_kernel: Option<(&[u8], &[u8])>,
    signed_initramfs: Option<(&[u8], &[u8])>,
    release_binding: Option<NativeEspReleaseBinding<'_>>,
) -> Result<(NativeCowFs, bool, abi::boot::ActiveBootEntry, String), String> {
    let res = resolve_native_stage1_esp_with_policy(
        head_store,
        pack_store,
        boot_profile,
        clock,
        trust,
        signed_kernel,
        signed_initramfs,
        release_binding,
    )
    .await?;
    Ok((
        res.esp
            .as_sqlite_cowfs()
            .cloned()
            .ok_or_else(|| "expected SQLite CowFs ESP".to_string())?,
        res.esp_ro,
        res.active,
        res.cmdline,
    ))
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(super) async fn resolve_native_stage1_esp_with_policy(
    head_store: Rc<NativeSqliteHeadStore>,
    pack_store: Rc<NativePackStore>,
    boot_profile: &NativeBootProfile,
    clock: Rc<dyn Fn() -> Timespec>,
    trust: Option<&os_image::Trust>,
    signed_kernel: Option<(&[u8], &[u8])>,
    signed_initramfs: Option<(&[u8], &[u8])>,
    release_binding: Option<NativeEspReleaseBinding<'_>>,
) -> Result<NativeResolvedStage1Esp, String> {
    resolve_native_stage1_esp_with_boot_state(
        head_store,
        pack_store,
        boot_profile,
        clock,
        trust,
        None,
        signed_kernel,
        signed_initramfs,
        release_binding,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments, dead_code)]
pub(super) async fn resolve_native_stage1_esp_with_boot_state(
    head_store: Rc<NativeSqliteHeadStore>,
    pack_store: Rc<NativePackStore>,
    boot_profile: &NativeBootProfile,
    clock: Rc<dyn Fn() -> Timespec>,
    trust: Option<&os_image::Trust>,
    trust_raw: Option<&[u8]>,
    signed_kernel: Option<(&[u8], &[u8])>,
    signed_initramfs: Option<(&[u8], &[u8])>,
    release_binding: Option<NativeEspReleaseBinding<'_>>,
    state_dir: Option<&Path>,
) -> Result<NativeResolvedStage1Esp, String> {
    resolve_native_stage1_esp_with_boot_state_entry(
        head_store,
        pack_store,
        boot_profile,
        clock,
        trust,
        trust_raw,
        signed_kernel,
        signed_initramfs,
        release_binding,
        state_dir,
        None,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn resolve_native_stage1_esp_with_boot_state_entry(
    head_store: Rc<NativeSqliteHeadStore>,
    pack_store: Rc<NativePackStore>,
    boot_profile: &NativeBootProfile,
    clock: Rc<dyn Fn() -> Timespec>,
    trust: Option<&os_image::Trust>,
    trust_raw: Option<&[u8]>,
    signed_kernel: Option<(&[u8], &[u8])>,
    signed_initramfs: Option<(&[u8], &[u8])>,
    release_binding: Option<NativeEspReleaseBinding<'_>>,
    state_dir: Option<&Path>,
    explicit_boot_entry: Option<&str>,
    stage1_fallback: Option<&crate::boot_ctl::NativeStage1FallbackCtx>,
) -> Result<NativeResolvedStage1Esp, String> {
    let now_sec = (clock)().sec;
    let mut effective_security = match state_dir {
        Some(dir) => crate::boot_ctl::load_host_security_state(dir)?,
        None => abi::boot_ctl::SecurityStateRecord::new(),
    };
    if let Some(t) = trust {
        let trust_sec = crate::boot_ctl::security_state_from_trust(t, trust_raw, now_sec);
        effective_security.merge_monotonic(&trust_sec);
    }
    let effective_trust_pre =
        trust.map(|t| crate::boot_ctl::apply_security_state_to_trust(t, &effective_security));

    let version = abi::boot::boot_version_for_generation(boot_profile.generation.as_deref())?;
    let authenticated_upgrade = if let Some(trust) = effective_trust_pre.as_ref() {
        match (signed_kernel, signed_initramfs) {
            (Some((k_raw, k_sig)), Some((i_raw, i_sig))) => {
                let k_desc = verify_native_esp_kernel(k_raw, k_sig, trust)
                    .map_err(|e| format!("verify release kernel descriptor before ESP: {e:?}"))?;
                let i_desc = verify_native_esp_initramfs(i_raw, i_sig, trust).map_err(|e| {
                    format!("verify release initramfs descriptor before ESP: {e:?}")
                })?;
                if let Some(binding) = release_binding {
                    if os_image::digest(k_raw) != binding.kernel_descriptor_sha384 {
                        return Err(
                            "release kernel descriptor digest does not match selected release"
                                .into(),
                        );
                    }
                    k_desc
                        .validate_uki_binding(
                            binding.client_kernel_sha384,
                            binding.initramfs_sha384,
                            binding.root_template_sha384,
                        )
                        .map_err(|e| format!("release kernel descriptor binding mismatch: {e}"))?;
                    let expected_init_desc =
                        binding.initramfs_descriptor_sha384.ok_or_else(|| {
                            "missing release initramfs_descriptor_sha384 binding".to_string()
                        })?;
                    if os_image::digest(i_raw) != expected_init_desc {
                        return Err(
                            "release initramfs descriptor digest does not match selected release"
                                .into(),
                        );
                    }
                    i_desc
                        .validate_initramfs_binding(binding.initramfs_sha384)
                        .map_err(|e| {
                            format!("release initramfs descriptor binding mismatch: {e}")
                        })?;
                    Some(AuthenticatedNativeEspUpgrade {
                        kernel_raw: k_raw,
                        kernel_sig: k_sig,
                        initramfs_raw: i_raw,
                        initramfs_sig: i_sig,
                    })
                } else {
                    None
                }
            }
            (None, None) => None,
            _ => {
                return Err(
                    "authenticated native boot requires both signed kernel and signed initramfs descriptors"
                        .into(),
                );
            }
        }
    } else {
        None
    };
    let default_local_uuid = match &boot_profile.root {
        NativeRootSpec::CowFs { volume_uuid, .. } => volume_uuid.as_deref(),
        _ => None,
    };
    let (esp, esp_ro) = open_or_create_native_esp_with_mode(
        Rc::clone(&head_store),
        Rc::clone(&pack_store),
        default_local_uuid,
        &version,
        Rc::clone(&clock),
        NativeEspSeed {
            signed_kernel,
            signed_initramfs,
            authenticated_upgrade,
        },
        release_binding,
        boot_profile.volatile,
    )
    .await
    .map_err(|e| format!("open independent ESP {}: {e:?}", abi::boot::ESP_VOLUME_ID))?;

    let esp_source = format!("cowfs:{}", abi::boot::ESP_VOLUME_ID);
    let mut resolved = resolve_native_stage1_esp_on_volume_with_entry(
        NativeEspVolume::SqliteCowfs(esp),
        esp_ro,
        esp_source,
        &version,
        boot_profile,
        Rc::clone(&clock),
        trust,
        effective_security,
        release_binding,
        state_dir,
        explicit_boot_entry,
        stage1_fallback,
    )
    .await?;

    // Under `systemd.volatile=yes` (whether from `boot_profile.volatile` or BLS cmdline),
    // reopen the SQLite ESP strictly `ReadOnly` so `/boot` cannot accept persistent writes (`H4`).
    if resolved.locked_policy.volatile_mode && !resolved.esp_ro {
        let _ = resolved.esp.close_clean().await;
        let ro_cfg = CowFsConfig::local_native(Rc::clone(&clock));
        let ro_esp = Rc::new(
            CowFs::open(
                head_store,
                pack_store,
                VolumeId(abi::boot::ESP_VOLUME_ID.to_string()),
                CowFsOpenMode::ReadOnly,
                ro_cfg,
            )
            .await
            .map_err(|e| format!("reopen volatile ESP RO: {e:?}"))?,
        );
        resolved.esp = NativeEspVolume::SqliteCowfs(ro_esp);
        resolved.esp_ro = true;
    }
    Ok(resolved)
}

/// Resolve and verify Stage 0/1 BLS entries, dual-PQC kernel & initramfs descriptors, sidecars,
/// homed signer keys, publisher pins, try-counting, and `LockedBootPolicy` directly from any
/// opened [`NativeEspVolume`] (SQLite `os-cowfs` ESP, raw GPT `os-cowfs` ESP, or pure-Rust FAT32
/// `vfat` ESP created by `mkfs.fat`).
#[allow(clippy::too_many_arguments, dead_code)]
pub(super) async fn resolve_native_stage1_esp_on_volume(
    esp_vol: NativeEspVolume,
    esp_ro: bool,
    esp_source: String,
    version: &str,
    boot_profile: &NativeBootProfile,
    clock: Rc<dyn Fn() -> Timespec>,
    trust: Option<&os_image::Trust>,
    effective_security: abi::boot_ctl::SecurityStateRecord,
    release_binding: Option<NativeEspReleaseBinding<'_>>,
    state_dir: Option<&Path>,
) -> Result<NativeResolvedStage1Esp, String> {
    resolve_native_stage1_esp_on_volume_with_entry(
        esp_vol,
        esp_ro,
        esp_source,
        version,
        boot_profile,
        clock,
        trust,
        effective_security,
        release_binding,
        state_dir,
        None,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn resolve_native_stage1_esp_on_volume_with_entry(
    esp_vol: NativeEspVolume,
    esp_ro: bool,
    esp_source: String,
    version: &str,
    boot_profile: &NativeBootProfile,
    clock: Rc<dyn Fn() -> Timespec>,
    trust: Option<&os_image::Trust>,
    mut effective_security: abi::boot_ctl::SecurityStateRecord,
    release_binding: Option<NativeEspReleaseBinding<'_>>,
    state_dir: Option<&Path>,
    explicit_boot_entry: Option<&str>,
    stage1_fallback: Option<&crate::boot_ctl::NativeStage1FallbackCtx>,
) -> Result<NativeResolvedStage1Esp, String> {
    let now_sec = (clock)().sec;
    let esp_fs = esp_vol.as_fs();
    let version = version.to_string();

    struct ResolvedEspPayload {
        active: abi::boot::ActiveBootEntry,
        dispatched_kernel: NativeKernelExecution,
        cmdline: String,
        locked_policy: abi::boot::LockedBootPolicy,
        verified_sidecars: Vec<(abi::boot::ExtraSidecarEntry, Vec<u8>)>,
        verified_homed_keys: Vec<(abi::boot::ExtraSidecarEntry, Vec<u8>)>,
        boot_esp_publisher_pins: crate::ext_ctl::BootEspPublisherPinsState,
        boot_state: abi::boot_ctl::BootStateStore,
        security_state: abi::boot_ctl::SecurityStateRecord,
    }

    let resolved: Result<ResolvedEspPayload, String> = async {
        // Reconcile out-of-`/var` monotonic security floor with any ESP mirror.
        if let Some(esp_sec) = crate::boot_ctl::read_esp_security_state(esp_fs.as_ref()).await {
            effective_security.merge_monotonic(&esp_sec);
        }
        let effective_trust =
            trust.map(|t| crate::boot_ctl::apply_security_state_to_trust(t, &effective_security));

        // Load per-install BootStateStore from host `$STATE/boot-state.json` (authoritative, safe
        // on RO/contended ESP), merging any ESP mirror without lowering `next_attempt_id`.
        let mut boot_state = match state_dir {
            Some(dir) => crate::boot_ctl::load_host_boot_state(dir)?,
            None => abi::boot_ctl::BootStateStore::new(),
        };
        if let Some(esp_boot) = crate::boot_ctl::read_esp_boot_state(esp_fs.as_ref()).await {
            crate::boot_ctl::merge_boot_state_with_esp(&mut boot_state, &esp_boot);
        }

        let loader_raw = native_fs_read_file(esp_fs.as_ref(), &["loader", "loader.conf"])
            .await
            .map_err(|e| format!("read {}: {e:?}", abi::boot::BOOT_LOADER_CONF))?;
        let loader_text = std::str::from_utf8(&loader_raw)
            .map_err(|_| format!("invalid UTF-8 in {}", abi::boot::BOOT_LOADER_CONF))?;
        let loader = abi::boot::parse_loader_conf(loader_text);

        let oneshot = match native_fs_read_file(esp_fs.as_ref(), &["loader", "oneshot"]).await {
            Ok(raw) => {
                let text = std::str::from_utf8(&raw)
                    .map_err(|_| format!("invalid UTF-8 in {}", abi::boot::BOOT_ONESHOT_PATH))?
                    .trim();
                (!text.is_empty()).then(|| text.to_string())
            }
            Err(Errno::ENOENT) => None,
            Err(e) => return Err(format!("read {}: {e:?}", abi::boot::BOOT_ONESHOT_PATH)),
        };

        let cred = Cred::root();
        let dir_entries = async {
            let loader_dir = esp_fs.lookup(&cred, &esp_fs.root(), "loader").await?;
            let entries_dir = esp_fs.lookup(&cred, &loader_dir.handle, "entries").await?;
            esp_fs.read_dir(&cred, &entries_dir.handle).await
        }
        .await
        .map_err(|e| format!("list {}: {e:?}", abi::boot::BOOT_ENTRIES_DIR))?;

        let mut entries = Vec::new();
        for de in dir_entries
            .into_iter()
            .filter(|de| abi::boot::valid_bls_entry_id(&de.name))
        {
            let raw = native_fs_read_file(esp_fs.as_ref(), &["loader", "entries", &de.name])
                .await
                .map_err(|e| format!("read {}/{}: {e:?}", abi::boot::BOOT_ENTRIES_DIR, de.name))?;
            let text = std::str::from_utf8(&raw).map_err(|_| {
                format!(
                    "invalid UTF-8 in {}/{}",
                    abi::boot::BOOT_ENTRIES_DIR,
                    de.name
                )
            })?;
            entries.push(
                abi::boot::parse_bls_entry_with_source(
                    abi::boot::BlsEntrySource::Local,
                    &de.name,
                    text,
                )
                .map_err(|e| format!("parse {}/{}: {e}", abi::boot::BOOT_ENTRIES_DIR, de.name))?,
            );
        }
        abi::boot::sort_bls_entries(&mut entries);
        let explicit_trimmed = explicit_boot_entry
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let primary_entry = if let Some(raw_id) = explicit_trimmed {
            let (src, bare_id) = abi::boot::parse_local_or_qualified_bls_id(raw_id)
                .map_err(|e| format!("invalid --boot-entry '{raw_id}': {e}"))?;
            if !src.is_local() {
                return Err(format!(
                    "explicit --boot-entry '{raw_id}' must reference a local ESP entry"
                ));
            }
            entries
                .iter()
                .find(|e| e.source.is_local() && e.id == bare_id)
                .cloned()
                .ok_or_else(|| {
                    format!(
                        "explicit --boot-entry '{raw_id}' not found under {}",
                        abi::boot::BOOT_ENTRIES_DIR
                    )
                })?
        } else {
            abi::boot::resolve_boot_entry(&entries, &loader, oneshot.as_deref())
                .ok_or_else(|| {
                    format!(
                        "no selectable BLS entry under {}",
                        abi::boot::BOOT_ENTRIES_DIR
                    )
                })?
                .clone()
        };
        let primary_qid = primary_entry.effective_qualified_id()?;
        let primary_exhausted_or_bad = boot_state.entries.get(&primary_qid).is_some_and(|r| {
            r.status == abi::boot_ctl::BootAttemptStatus::Bad
                || (!r.status.is_good() && r.tries_left == 0)
        });

        let mut verified_kernels: HashMap<String, (abi::boot::WasmKernelDescriptor, NativeKernelExecution)> =
            HashMap::new();
        let mut entries_by_qid: HashMap<String, abi::boot::BlsEntry> = HashMap::new();
        let mut candidates: Vec<abi::boot_ctl::BootCandidate> = Vec::with_capacity(entries.len());
        let mut primary_verify_err: Option<String> = None;

        // Place `primary_entry` strictly first (unless retrying in Stage 1 fallback mode, where
        // live entries remain in pure sorted BLS priority order), followed by all other
        // same-source entries in sorted BLS priority order so fallback picks the highest-priority
        // live verified blessed entry (Codex P2 #11).
        let mut ordered_entries: Vec<&abi::boot::BlsEntry> = Vec::with_capacity(entries.len());
        if stage1_fallback.is_some() {
            for entry in &entries {
                ordered_entries.push(entry);
            }
        } else {
            ordered_entries.push(&primary_entry);
            for entry in &entries {
                if entry.effective_qualified_id().ok().as_deref() != Some(primary_qid.as_str()) {
                    ordered_entries.push(entry);
                }
            }
        }

        for entry in ordered_entries {
            let qid = entry.effective_qualified_id()?;
            let is_primary = stage1_fallback.is_none() && qid == primary_qid;
            entries_by_qid.insert(qid.clone(), entry.clone());
            match verify_native_esp_entry_kernel_and_initrds(
                esp_fs.as_ref(),
                entry,
                effective_trust.as_ref(),
                release_binding,
                is_primary,
            )
            .await
            {
                Ok((kdesc, exec_mode)) => {
                    let bundled_matches_primary_binding = is_primary
                        && abi::boot::is_bundled_kernel_wasm_path(&kdesc.wasm_path)
                        && release_binding.is_some_and(|b| kdesc.sha384 == b.client_kernel_sha384);
                    let release_seq = crate::boot_ctl::resolve_candidate_release_seq_for_descriptor(
                        &boot_state,
                        &qid,
                        &entry.cmdline(),
                        Some(&kdesc),
                        if bundled_matches_primary_binding {
                            release_binding.and_then(|b| b.release_seq)
                        } else {
                            None
                        },
                    );
                    candidates.push(abi::boot_ctl::BootCandidate {
                        qualified_id: qid.clone(),
                        source: entry.source.clone(),
                        release_seq,
                        uki_sha384: kdesc.sha384.clone(),
                        initrd_sha384: kdesc.initramfs_sha384.clone(),
                        signature_valid: true,
                    });
                    verified_kernels.insert(qid, (kdesc, exec_mode));
                }
                Err(err) => {
                    if is_primary {
                        primary_verify_err = Some(err);
                    }
                    let release_seq = crate::boot_ctl::resolve_candidate_release_seq_for_descriptor(
                        &boot_state,
                        &qid,
                        &entry.cmdline(),
                        None,
                        None,
                    );
                    candidates.push(abi::boot_ctl::BootCandidate {
                        qualified_id: qid,
                        source: entry.source.clone(),
                        release_seq,
                        uki_sha384: abi::boot::EMPTY_SHA384.to_string(),
                        initrd_sha384: None,
                        signature_valid: false,
                    });
                }
            }
        }

        if stage1_fallback.is_none() && explicit_trimmed.is_some() && !primary_exhausted_or_bad {
            if let Some(orig) = primary_verify_err {
                return Err(format!(
                    "explicit --boot-entry '{primary_qid}' failed verification: {orig}"
                ));
            }
            if let Some(primary_cand) = candidates.first()
                && !primary_cand.meets_release_floor(effective_security.min_release_seq)
            {
                return Err(format!(
                    "explicit --boot-entry '{primary_qid}' release_seq {:?} is below min_release_seq {}",
                    primary_cand.release_seq, effective_security.min_release_seq
                ));
            }
        }

        let selection = if let Some(fb_ctx) = stage1_fallback {
            match boot_state.fallback_after_boot_failure(
                &fb_ctx.failed_qualified_id,
                true,
                &candidates,
                effective_security.min_release_seq,
                &fb_ctx.reason,
                now_sec,
            ) {
                Ok(sel) => sel,
                Err(err) => {
                    if let Some(dir) = state_dir {
                        let _ = crate::boot_ctl::save_host_boot_state(dir, &boot_state);
                    }
                    return Err(format!("Stage 1 fallback failed: {err}"));
                }
            }
        } else {
            match boot_state.begin_attempt_or_fallback(
                &primary_qid,
                &candidates,
                effective_security.min_release_seq,
                now_sec,
            ) {
                Ok(sel) => sel,
                Err(err) => {
                    if let Some(dir) = state_dir {
                        let _ = crate::boot_ctl::save_host_boot_state(dir, &boot_state);
                    }
                    if let Some(orig) = primary_verify_err {
                        return Err(format!("{orig} ({err})"));
                    }
                    return Err(err.to_string());
                }
            }
        };

        // P2 #10: Persist the newly allocated boot attempt BEFORE fallible UKI cmdline, sidecar,
        // or Stage 1 mount/init steps so any subsequent Stage 1 failure is accurately associated
        // with this exact attempt and consumes tries / triggers automatic fallback.
        if let Some(dir) = state_dir {
            crate::boot_ctl::save_host_boot_state(dir, &boot_state)
                .map_err(|e| format!("persist host boot-state.json: {e}"))?;
        }

        let selected = entries_by_qid
            .remove(&selection.attempt.qualified_id)
            .ok_or_else(|| {
                format!(
                    "selected boot entry '{}' missing from ESP map",
                    selection.attempt.qualified_id
                )
            })?;
        let (kernel, dispatched_kernel) = verified_kernels
            .remove(&selection.attempt.qualified_id)
            .ok_or_else(|| {
                format!(
                    "verified kernel missing for selected entry '{}'",
                    selection.attempt.qualified_id
                )
            })?;
        let oneshot_used = explicit_trimmed.is_none()
            && !selection.fallback_used
            && (oneshot.as_deref() == Some(selected.id.as_str())
                || oneshot.as_deref() == Some(selected.qualified_id.as_str()));

        abi::boot::check_uki_requested_root_conflict(&selected, &kernel, None, false)
            .map_err(|e| format!("UKI boot policy conflict (EPERM): {e}"))?;
        let mut cmdline =
            abi::boot::resolve_effective_cmdline_with_kernel(&selected, Some(&kernel), None)
                .map_err(|e| format!("UKI cmdline authority error (EPERM): {e}"))?;
        let parsed_target = abi::boot::parse_root_target_from_cmdline(&cmdline)
            .map_err(|e| format!("invalid BLS cmdline root=: {e}"))?;
        if let Some(raw_init) = abi::boot::cmdline_param(&cmdline, "init")
            && (!raw_init.starts_with('/')
                || raw_init.contains('\0')
                || raw_init.split('/').any(|s| s == ".."))
        {
            return Err(format!("invalid BLS init= parameter: {raw_init}"));
        }

        if !abi::boot::kernel_locks_uki_cmdline(&kernel)
            && !oneshot_used
            && selected.id == abi::boot::BOOT_DEFAULT_ENTRY_ID
            && matches!(parsed_target, abi::boot::RootTarget::CowfsLocal { .. })
        {
            match &boot_profile.root {
                NativeRootSpec::Ephemeral => {
                    let rw_or_ro = if boot_profile.volatile { "rw" } else { "ro" };
                    cmdline = format!(
                        "BOOT_IMAGE={} root=tmpfs:ephemeral {} os.usr={} init=/usr/bin/init",
                        selected.kernel_path(),
                        rw_or_ro,
                        abi::boot::OS_USR_IMAGE_CURRENT
                    );
                }
                NativeRootSpec::CowFs {
                    writer_mode: NativeWriterMode::Exclusive,
                    ..
                } => {
                    let has_excl = abi::boot::cmdline_param(&cmdline, "rootflags")
                        .is_some_and(|rf| rf.split(',').map(str::trim).any(|o| o == "excl"));
                    if !has_excl {
                        if cmdline.contains("rootflags=") {
                            cmdline = cmdline.replacen("rootflags=", "rootflags=excl,", 1);
                        } else {
                            cmdline.push_str(" rootflags=excl");
                        }
                    }
                }
                _ => {}
            }
            if boot_profile.volatile
                && abi::boot::cmdline_param(&cmdline, "systemd.volatile").is_none()
            {
                cmdline.push_str(" systemd.volatile=yes");
            }
        }

        abi::boot::verify_uki_cmdline_authority(&kernel, &cmdline)
            .map_err(|e| format!("UKI cmdline authority violation (EPERM): {e}"))?;
        let final_root_target = abi::boot::parse_root_target_from_cmdline(&cmdline)
            .map_err(|e| format!("invalid finalized BLS cmdline root=: {e}"))?;
        let volatile_mode = abi::boot::parse_systemd_volatile(&cmdline)
            .map_err(|e| format!("invalid systemd.volatile parameter: {e}"))?;
        let init_path = abi::boot::parse_init_from_cmdline(&cmdline);
        let sysext_selectors: Vec<String> = abi::boot::parse_ext_selectors(&cmdline, "os.sysext")
            .map_err(|e| format!("invalid os.sysext selector: {e}"))?
            .into_iter()
            .map(|s| s.to_token())
            .collect();
        let confext_selectors: Vec<String> = abi::boot::parse_ext_selectors(&cmdline, "os.confext")
            .map_err(|e| format!("invalid os.confext selector: {e}"))?
            .into_iter()
            .map(|s| s.to_token())
            .collect();
        let verified_sidecars =
            discover_native_esp_entry_sidecars_with_bytes(esp_fs.as_ref(), &selected.id).await?;
        let extra_sidecars: Vec<abi::boot::ExtraSidecarEntry> = verified_sidecars
            .iter()
            .map(|(entry, _)| entry.clone())
            .collect();
        let verified_homed_keys =
            discover_native_esp_homed_keys_with_bytes(esp_fs.as_ref()).await?;
        let boot_esp_publisher_pins =
            crate::ext_ctl::capture_esp_publisher_pins_from_fs(esp_fs.as_ref())
                .await
                .map_err(|msg| format!("Stage 0 /boot/publisher-pins.json failed: {msg}"))?;
        let homed_signer_pins: Vec<abi::boot::ExtraSidecarEntry> = verified_homed_keys
            .iter()
            .map(|(pin, _)| pin.clone())
            .collect();
        let qualified_id = selected.effective_qualified_id()?;
        let locked_policy = abi::boot::LockedBootPolicy {
            version: abi::boot::LOCKED_BOOT_POLICY_VERSION,
            qualified_id: qualified_id.clone(),
            source: selected.source.clone(),
            entry_id: selected.id.clone(),
            uki_sha384: kernel.sha384.clone(),
            initrd_sha384: kernel.initramfs_sha384.clone(),
            default_cmdline: kernel.default_cmdline.clone(),
            expected_root_sha384: kernel.expected_root_sha384.clone(),
            extra_sidecars,
            effective_cmdline: cmdline.clone(),
            root_target: final_root_target,
            volatile_mode,
            init_path,
            locked_at_stage: "stage1".to_string(),
            attempt_id: Some(selection.attempt.attempt_id),
            sysext_selectors,
            confext_selectors,
            homed_signer_pins,
        };
        locked_policy
            .validate()
            .map_err(|e| format!("invalid locked boot policy: {e}"))?;

        if oneshot_used && !volatile_mode {
            if esp_ro {
                return Err(format!(
                    "cannot consume {} on read-only ESP (EROFS)",
                    abi::boot::BOOT_ONESHOT_PATH
                ));
            }
            native_fs_unlink_file(esp_fs.as_ref(), &["loader"], "oneshot")
                .await
                .map_err(|e| format!("unlink {}: {e:?}", abi::boot::BOOT_ONESHOT_PATH))?;
            if let Err(e) = esp_vol.commit().await {
                let _ = esp_vol.abort_close().await;
                return Err(format!(
                    "commit {} removal: {e:?}",
                    abi::boot::BOOT_ONESHOT_PATH
                ));
            }
        }

        if let Some(dir) = state_dir {
            crate::boot_ctl::save_host_boot_state(dir, &boot_state)
                .map_err(|e| format!("persist host boot-state.json: {e}"))?;
            effective_security =
                crate::boot_ctl::merge_and_save_host_security_state(dir, &effective_security)
                    .map_err(|e| format!("persist host security-state.json: {e}"))?;
        }
        if !esp_ro && !volatile_mode {
            crate::boot_ctl::try_write_esp_boot_state(&esp_vol, &boot_state, volatile_mode).await;
            crate::boot_ctl::try_write_esp_security_state(
                &esp_vol,
                &effective_security,
                volatile_mode,
            )
            .await;
        }

        let active = abi::boot::ActiveBootEntry {
            entry_id: selected.id.clone(),
            source: selected.source.clone(),
            qualified_id,
            title: selected.title.clone(),
            version: selected.version.clone().unwrap_or_else(|| version.clone()),
            linux: selected.kernel_path(),
            initrd: selected.initrd.clone(),
            cmdline: cmdline.clone(),
            oneshot_used,
            fallback_used: selection.fallback_used,
            release_seq: selection
                .attempt
                .release_seq
                .or_else(|| kernel.effective_release_seq()),
            kernel: Some(kernel),
        };
        Ok(ResolvedEspPayload {
            active,
            dispatched_kernel,
            cmdline,
            locked_policy,
            verified_sidecars,
            verified_homed_keys,
            boot_esp_publisher_pins,
            boot_state,
            security_state: effective_security,
        })
    }
    .await;

    match resolved {
        Ok(payload) => Ok(NativeResolvedStage1Esp {
            esp: esp_vol,
            esp_ro,
            esp_source,
            active: payload.active,
            dispatched_kernel: payload.dispatched_kernel,
            cmdline: payload.cmdline,
            locked_policy: payload.locked_policy,
            verified_sidecars: payload.verified_sidecars,
            verified_homed_keys: payload.verified_homed_keys,
            boot_esp_publisher_pins: payload.boot_esp_publisher_pins,
            boot_state: payload.boot_state,
            security_state: payload.security_state,
        }),
        Err(err) => {
            let _ = esp_vol.close_clean().await;
            Err(err)
        }
    }
}

/// Resolve and parse a signed UKI's `os.cowfs.root.sha384` head pin on native boot (`#134` R3-H11).
pub(super) fn resolve_native_uki_cowtree_root_pin(
    uki_expected_root: Option<&str>,
    uki_expected_root_kind: Option<&str>,
    release_root_template_sha384: Option<&str>,
) -> Result<Option<cowtree::Digest>, String> {
    let raw_pin = match (uki_expected_root, uki_expected_root_kind) {
        (None, Some(_)) => {
            return Err("UKI expected_root_kind set without expected_root_sha384".into());
        }
        (None, None) => return Ok(None),
        (Some(uki), Some(abi::boot::EXPECTED_ROOT_KIND_COWFS_ROOT)) => uki,
        (Some(uki), Some(abi::boot::EXPECTED_ROOT_KIND_ROOT_TEMPLATE)) => {
            if let Some(tpl) = release_root_template_sha384
                && uki != tpl
            {
                return Err(
                    "UKI expected_root_sha384 conflicts with authenticated release.root_template"
                        .into(),
                );
            }
            return Ok(None);
        }
        (Some(_), Some(_)) => return Err("unsupported UKI expected_root_kind".into()),
        (Some(uki), None) => match release_root_template_sha384 {
            Some(tpl) if uki == tpl => return Ok(None),
            Some(_) => {
                return Err(
                    "UKI expected_root_sha384 conflicts with authenticated release.root_template"
                        .into(),
                );
            }
            None => uki,
        },
    };
    let parsed = cowtree::Digest::from_hex(raw_pin.trim())
        .map_err(|_| "invalid 96-hex SHA-384 in UKI expected_root_sha384".to_string())?;
    if parsed == cowtree::Digest::ZERO {
        return Err("UKI expected_root_sha384 cannot be all-zero".into());
    }
    Ok(Some(parsed))
}

/// Verify an opened native `os-cowfs` root head matches the signed UKI `os.cowfs.root.sha384` pin
/// (`Errno::EACCES` on mismatch, `#134` R3-H11).
pub(super) fn verify_native_cowfs_root_pin(
    actual_root: &cowtree::Digest,
    expected_pin: Option<cowtree::Digest>,
) -> vfs::Result<()> {
    if let Some(expected) = expected_pin
        && *actual_root != expected
    {
        return Err(Errno::EACCES);
    }
    Ok(())
}

pub(super) async fn write_file_on_vfs(
    vfs: &Vfs,
    path: &str,
    bytes: &[u8],
    mode: u16,
) -> vfs::Result<()> {
    let _ = vfs.unlinkat(1, StartAnchor::Root, path, false).await;
    let fd = vfs
        .openat(
            1,
            StartAnchor::Root,
            path,
            abi::O_CREAT | abi::O_WRONLY | abi::O_TRUNC,
            mode,
        )
        .await?;
    let mut off = 0u64;
    while (off as usize) < bytes.len() {
        let n = match vfs.pwrite(1, fd, &bytes[off as usize..], off).await {
            Ok(n) => n,
            Err(e) => {
                let _ = vfs.close(1, fd).await;
                return Err(e);
            }
        };
        if n == 0 {
            let _ = vfs.close(1, fd).await;
            return Err(Errno::EIO);
        }
        off += n as u64;
    }
    vfs.close(1, fd).await?;
    vfs.setattrat(
        1,
        StartAnchor::Root,
        path,
        &SetAttr {
            mode: Some(mode),
            uid: Some(0),
            gid: Some(0),
            ..SetAttr::default()
        },
        false,
    )
    .await?;
    Ok(())
}
