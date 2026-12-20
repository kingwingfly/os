use crate::Result;
use os_image::{
    ABI, CHUNK_SIZE_DEFAULT, Composition, Entry, HOST_ADAPTER, IMAGE_VERSION, Image, Kind, LEVEL,
    LoaderMeta, Node, PROTOCOL, RELEASE_VERSION, Range, Release, SCHEMA, SIGNING_DOMAIN_IMAGE_V4,
    SIGNING_DOMAIN_KERNEL_V4, SIGNING_DOMAIN_RELEASE_V4, Trust, chunk_digests, digest, hex,
    sha384_hex,
};
use sha2::{Digest, Sha384};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{ErrorKind, Read, Write},
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::{AtomicU64, Ordering},
};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

pub fn replace(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path.parent().ok_or("missing parent")?;
    fs::create_dir_all(parent)?;
    let pid = std::process::id();
    let (tmp, mut file) = loop {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let candidate = parent.join(format!(".xtask-{pid}-{seq}"));
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(file) => break (candidate, file),
            Err(err) if err.kind() == ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err.into()),
        }
    };
    let result = (|| {
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(&tmp, path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    result
}
fn immutable(path: &Path, bytes: &[u8]) -> Result<()> {
    if path.exists() {
        if read_regular(path)? != bytes {
            return Err("immutable artifact collision".into());
        }
        return Ok(());
    }
    replace(path, bytes)
}
fn read_regular(path: &Path) -> Result<Vec<u8>> {
    if !fs::symlink_metadata(path)?.file_type().is_file() {
        return Err("artifact must be a regular file".into());
    }
    Ok(fs::read(path)?)
}
fn no_overlap(input: &Path, output: &Path) -> Result<()> {
    let input = fs::canonicalize(input)?;
    fs::create_dir_all(output)?;
    let output = fs::canonicalize(output)?;
    if input.starts_with(&output) || output.starts_with(&input) {
        return Err("input and output trees must not overlap".into());
    }
    Ok(())
}

/// Like [`no_overlap`], allowing `output` at or inside `input/boot` because `boot/` is
/// explicitly excluded from the `assets` inventory during release packaging.
fn no_overlap_boot(assets: &Path, output: &Path) -> Result<()> {
    let input = fs::canonicalize(assets)?;
    fs::create_dir_all(output)?;
    let output = fs::canonicalize(output)?;
    if input.starts_with(&output) {
        return Err("input and output trees must not overlap".into());
    }
    if output.starts_with(&input) && !output.starts_with(input.join("boot")) {
        return Err(
            "boot output inside assets directory is only allowed under <assets>/boot".into(),
        );
    }
    Ok(())
}
fn directory(path: &str) -> Entry {
    directory_mode(path, 0, 0, 0o755)
}
fn directory_mode(path: &str, uid: u32, gid: u32, mode: u16) -> Entry {
    Entry {
        path: path.into(),
        uid,
        gid,
        mode,
        node: Node::Directory,
    }
}
fn image(kind: Kind, name: &str, revision: &str, entries: Vec<Entry>) -> Image {
    Image {
        format: "os.image".into(),
        version: IMAGE_VERSION,
        kind,
        name: name.into(),
        revision: revision.into(),
        abi: ABI,
        features: vec![],
        level: LEVEL,
        provenance: BTreeMap::new(),
        entries,
    }
}
fn blob(out: &Path, bytes: &[u8]) -> Result<Node> {
    let sha384 = digest(bytes);
    let chunks = chunk_digests(bytes, CHUNK_SIZE_DEFAULT)?;
    immutable(&out.join("blobs").join(&sha384), bytes)?;
    Ok(Node::File {
        sha384,
        size: bytes.len() as u64,
        chunk_size: CHUNK_SIZE_DEFAULT,
        chunks,
    })
}
fn walk(root: &Path, at: &Path, out: &Path, entries: &mut Vec<Entry>, boot: bool) -> Result<()> {
    let mut names = fs::read_dir(at)?
        .map(|v| v.map(|e| e.path()))
        .collect::<std::io::Result<Vec<_>>>()?;
    names.sort();
    for path in names {
        if boot
            && at == root
            && matches!(
                path.file_name().and_then(|n| n.to_str()),
                Some("boot" | "_headers" | "_redirects" | ".assetsignore")
            )
        {
            continue;
        }
        let relative = path
            .strip_prefix(root)?
            .to_str()
            .ok_or("non-UTF8 image path")?;
        let virtual_path = format!("/{relative}");
        let meta = fs::symlink_metadata(&path)?;
        // Normalize modes deterministically across host umasks and SGID/SUID directories.
        let mode: u16 = if meta.is_dir() {
            0o755
        } else if meta.is_symlink() {
            0o777
        } else {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if (meta.permissions().mode() & 0o111) != 0 {
                    0o755
                } else {
                    0o644
                }
            }
            #[cfg(not(unix))]
            {
                0o644
            }
        };
        let node = if meta.is_dir() {
            Node::Directory
        } else if meta.is_symlink() {
            Node::Symlink {
                target: fs::read_link(&path)?
                    .to_str()
                    .ok_or("non-UTF8 symlink")?
                    .into(),
            }
        } else if meta.is_file() {
            blob(out, &read_regular(&path)?)?
        } else {
            return Err("device/socket/special image entries are unsupported".into());
        };
        entries.push(Entry {
            path: virtual_path,
            uid: 0,
            gid: 0,
            mode,
            node,
        });
        if entries.len() > os_image::ENTRIES_MAX {
            return Err("too many image entries".into());
        }
        if meta.is_dir() {
            walk(root, &path, out, entries, boot)?;
        }
    }
    Ok(())
}
fn write_image(out: &Path, image: &Image) -> Result<String> {
    image.validate()?;
    let bytes = serde_json::to_vec(image)?;
    Image::parse(&bytes)?;
    // SHA-384 of the canonical serialized `os_image::Image` JSON manifest (`#134` B2: distinct
    // from an `os-cowfs` cowtree Merkle root head SHA-384 returned by `oci_tar` / `cowfsck`).
    let id = digest(&bytes);
    immutable(&out.join(format!("images/{id}.json")), &bytes)?;
    Ok(id)
}
pub fn tree(root: &Path, kind: Kind, name: &str, revision: &str, out: &Path) -> Result<String> {
    no_overlap(root, out)?;
    let mut entries = vec![directory("/")];
    walk(root, root, out, &mut entries, false)?;
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    let manifest = image(kind, name, revision, entries);
    let id = write_image(out, &manifest)?;
    replace(&out.join("manifest.json"), &serde_json::to_vec(&manifest)?)?;
    Ok(id)
}
/// Resolve the Stage 1 `early_init` Wasm binary for `Initramfs`'s `/init`.
///
/// Strictly requires `assets/usr/bin/early_init.wasm` in the verified build inputs and fails
/// closed when it is absent (never reads external Cargo target directories or substitutes
/// Stage 2 `init.wasm`).
fn resolve_early_init_wasm(assets: &Path) -> Result<Vec<u8>> {
    let explicit = assets.join("usr/bin/early_init.wasm");
    read_regular(&explicit).map_err(|err| {
        format!(
            "missing required Stage 1 init binary {}: {err}",
            explicit.display()
        )
        .into()
    })
}

/// Stage 1 `Initramfs` image: `/init` (`early_init.wasm`), `/bin/mount`, `/bin/switch_root`,
/// `/bin/cowfsck`, `/bin/sh` backed by built WASI applet bundles.
fn initramfs(assets: &Path, out: &Path, name: &str) -> Result<Image> {
    let mut entries = vec![
        directory("/"),
        directory("/bin"),
        directory("/dev"),
        directory_mode("/proc", 0, 0, 0o555),
        directory("/run"),
        directory("/sysroot"),
        directory_mode("/tmp", 0, 0, 0o1777),
        directory("/usr"),
        Entry {
            path: "/init".into(),
            uid: 0,
            gid: 0,
            mode: 0o755,
            node: blob(out, &resolve_early_init_wasm(assets)?)?,
        },
        Entry {
            path: "/bin/utilities".into(),
            uid: 0,
            gid: 0,
            mode: 0o755,
            node: blob(out, &read_regular(&assets.join("usr/bin/utilities.wasm"))?)?,
        },
        Entry {
            path: "/bin/dash".into(),
            uid: 0,
            gid: 0,
            mode: 0o755,
            node: blob(out, &read_regular(&assets.join("usr/bin/dash.wasm"))?)?,
        },
    ];
    for (path, target) in [
        ("/bin/mount", "utilities"),
        ("/bin/switch_root", "utilities"),
        ("/bin/cowfsck", "utilities"),
        ("/bin/sh", "dash"),
    ] {
        entries.push(Entry {
            path: path.into(),
            uid: 0,
            gid: 0,
            mode: 0o777,
            node: Node::Symlink {
                target: target.into(),
            },
        });
    }
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    let manifest = image(Kind::Initramfs, name, "1", entries);
    manifest.validate()?;
    Ok(manifest)
}
/// Stage 1 first-boot `RootTemplate` image: deterministic `/etc`, `/var`, `/root`, `/home`
/// defaults (Phase 4 root-only bootstrap: `root:0`, `exportd:998`, `nobody:65534`, passwordless
/// `root::` bootstrap, zero pre-baked `uid 1000`). Never overwrites an existing root volume.
const RECOVERY_UKI_DEFAULT_CMDLINE: &str =
    "root=cowfs:UUID=auto ro systemd.volatile=yes init=/usr/bin/init os.recovery=1";

/// Unified immutable OS identity file shipped in BOTH `RootTemplate` (`/etc/os-release` &
/// `/usr/lib/os-release`) AND `Kind::Base` (`/usr/lib/os-release`) so mounting `Kind::Base`
/// over `/usr` on boot never shadows `/usr/lib/os-release`.
const OS_RELEASE_BYTES: &[u8] =
    b"NAME=\"OS\"\nID=\"os\"\nVERSION_ID=\"3\"\nPRETTY_NAME=\"OS Release v3\"\n";

#[cfg(test)]
fn root_template(out: &Path, name: &str) -> Result<Image> {
    root_template_with_digests(
        out,
        name,
        abi::boot::EMPTY_SHA384,
        abi::boot::EMPTY_SHA384,
        None,
    )
}

fn root_template_with_digests(
    out: &Path,
    name: &str,
    kernel_sha384: &str,
    initramfs_sha384: &str,
    recovery_default_cmdline: Option<&str>,
) -> Result<Image> {
    let mut entries = vec![
        directory("/"),
        directory("/.extra"),
        directory("/.extra/confext"),
        directory("/.extra/credentials"),
        directory("/.extra/sysext"),
        directory("/boot"),
        directory("/boot/loader"),
        directory("/boot/loader/entries"),
        directory("/dev"),
        directory("/dev/pts"),
        directory("/etc"),
        directory_mode("/etc/cryptsetup-keys.d", 0, 0, 0o700),
        directory("/etc/os"),
        directory("/etc/os/homed-keys"),
        directory("/home"),
        directory("/mnt"),
        directory("/mnt/cloud"),
        directory("/mnt/local"),
        directory("/mnt/public"),
        directory("/mnt/shared"),
        directory("/mnt/sysroots"),
        directory("/opt"),
        directory("/opt/private"),
        directory_mode("/proc", 0, 0, 0o555),
        directory_mode("/root", 0, 0, 0o700),
        directory("/run"),
        directory("/srv"),
        directory_mode("/sys", 0, 0, 0o555),
        directory_mode("/tmp", 0, 0, 0o1777),
        directory("/usr"),
        directory("/usr/lib"),
        directory("/usr/lib/repart.d"),
        directory("/usr/lib/sysupdate.d"),
        directory("/var"),
        directory("/var/cache"),
        directory("/var/cache/sysupdate"),
        directory("/var/lib"),
        directory("/var/lib/confexts"),
        directory_mode("/var/lib/credstore.encrypted", 0, 0, 0o700),
        directory("/var/lib/extensions"),
        directory("/var/lib/machines"),
        directory("/var/lib/os"),
        directory_mode("/var/lib/os/credstore", 0, 0, 0o700),
        directory("/var/lib/os/services"),
        directory("/var/log"),
        directory_mode("/var/tmp", 0, 0, 0o1777),
    ];
    let loader_conf = abi::boot::default_loader_conf_text();
    let mut local_bls_entry = abi::boot::default_local_bls_entry(None, "3.0.0-os");
    if let Some(rec_cmd) = recovery_default_cmdline {
        // R3-H10 (#134): Seed `--recovery` default BLS entry with `ro` matching the recovery
        // UKI's `default_cmdline` so fresh recovery bundles never hit `EPERM`.
        local_bls_entry.title = "OS Recovery (CowFS)".into();
        local_bls_entry.options = vec![rec_cmd.into()];
    }
    let local_bls = abi::boot::format_bls_entry(&local_bls_entry);
    let kernel_desc = serde_json::to_string_pretty(&abi::boot::default_kernel_descriptor_with_digests(
        "3.0.0-os",
        kernel_sha384,
        initramfs_sha384,
    ))
    .unwrap_or_default()
        + "\n";
    let initrd_desc = serde_json::to_string_pretty(&abi::boot::default_initramfs_descriptor_with_digest(
        "3.0.0-os",
        initramfs_sha384,
    ))
    .unwrap_or_default()
        + "\n";
    let fstab_text = abi::boot::default_fstab(None);
    let crypttab_text = abi::boot::default_crypttab();
    let defaults: &[(&str, u16, &[u8])] = &[
        (abi::boot::BOOT_LOADER_CONF, 0o644, loader_conf.as_bytes()),
        (
            "/boot/loader/entries/os-local.conf",
            0o644,
            local_bls.as_bytes(),
        ),
        (
            abi::boot::BOOT_DEFAULT_KERNEL_PATH,
            0o644,
            kernel_desc.as_bytes(),
        ),
        (
            abi::boot::BOOT_DEFAULT_INITRD_PATH,
            0o644,
            initrd_desc.as_bytes(),
        ),
        (abi::boot::FSTAB_PATH, 0o644, fstab_text.as_bytes()),
        (abi::boot::CRYPTTAB_PATH, 0o600, crypttab_text.as_bytes()),
        (
            "/etc/passwd",
            0o644,
            b"root:x:0:0:root:/root:/bin/sh\nexportd:x:998:998:Export service:/nonexistent:/sbin/nologin\nnobody:x:65534:65534:nobody:/nonexistent:/sbin/nologin\n",
        ),
        (
            "/etc/group",
            0o644,
            b"root:x:0:\nwheel:x:10:root\nexportd:x:998:\nnogroup:x:65534:\n",
        ),
        (
            "/etc/shadow",
            0o600,
            b"root::0:0:99999:7:::\nexportd:*:0:0:99999:7:::\nnobody:!:0:0:99999:7:::\n",
        ),
        (
            "/etc/sudoers",
            0o440,
            b"root ALL=(ALL:ALL) ALL\n%wheel ALL=(ALL:ALL) NOPASSWD: ALL\n",
        ),
        ("/etc/hostname", 0o644, b"os\n"),
        (
            "/etc/shells",
            0o644,
            b"/bin/sh\n/usr/bin/sh\n/bin/dash\n/usr/bin/dash\n/bin/osh\n/usr/bin/osh\n/bin/bash\n/usr/bin/bash\n",
        ),
        ("/etc/os-release", 0o644, OS_RELEASE_BYTES),
        ("/usr/lib/os-release", 0o644, OS_RELEASE_BYTES),
    ];
    for &(path, mode, content) in defaults {
        entries.push(Entry {
            path: path.into(),
            uid: 0,
            gid: 0,
            mode,
            node: blob(out, content)?,
        });
    }
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    let manifest = image(Kind::RootTemplate, name, "1", entries);
    manifest.validate()?;
    Ok(manifest)
}
fn installed(assets: &Path, out: &Path, name: &str) -> Result<Image> {
    let mut entries: Vec<Entry> = [
        "/",
        "/etc",
        "/opt",
        "/sys",
        "/usr",
        "/usr/bin",
        "/usr/include",
        "/usr/lib",
        "/usr/lib/os",
        "/usr/lib/os/units",
        "/usr/libexec",
        "/usr/local",
        "/usr/share",
        "/usr/share/desktop",
        "/usr/share/os",
        "/usr/share/gui",
        "/usr/share/gui/samples",
        "/usr/share/gui/terminal",
        "/usr/share/gui/files",
        "/usr/share/gui/mounts",
        "/usr/share/gui/settings",
        "/usr/share/gui/editor",
        "/usr/share/gui/preview",
        "/usr/share/gui/present",
        "/usr/share/gui/sysmon",
        "/usr/src",
    ]
    .into_iter()
    .map(directory)
    .collect();
    for bin in [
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
    ] {
        entries.push(Entry {
            path: format!("/usr/bin/{bin}"),
            uid: 0,
            gid: 0,
            mode: 0o755,
            node: blob(
                out,
                &read_regular(&assets.join(format!("usr/bin/{bin}.wasm")))?,
            )?,
        });
    }
    for doc in [
        "/usr/share/gui/samples/doc-view.json",
        "/usr/share/gui/terminal/terminal.json",
        "/usr/share/gui/files/files.json",
        "/usr/share/gui/mounts/mounts.json",
        "/usr/share/gui/settings/settings.json",
        "/usr/share/gui/editor/editor.json",
        "/usr/share/gui/preview/preview.json",
        "/usr/share/gui/present/present.json",
        "/usr/share/gui/sysmon/sysmon.json",
        "/usr/share/os/config.json",
        "/usr/share/desktop/associations.json",
    ] {
        entries.push(Entry {
            path: doc.into(),
            uid: 0,
            gid: 0,
            mode: 0o444,
            node: blob(out, &read_regular(&assets.join(&doc[1..]))?)?,
        });
    }
    let mut links = vec![
        ("/bin".into(), "usr/bin"),
        ("/sbin".into(), "usr/bin"),
        ("/lib".into(), "usr/lib"),
        ("/lib64".into(), "usr/lib"),
        ("/usr/sbin".into(), "bin"),
        ("/usr/lib64".into(), "lib"),
        ("/usr/bin/sh".into(), "dash"),
    ];
    for (names, target) in [
        (os_core::bin::PROGRAMS, "coreutils"),
        (os_core::bin::UTILITIES, "utilities"),
    ] {
        links.extend(names.iter().map(|n| (format!("/usr/bin/{n}"), target)));
    }
    for (path, target) in links {
        entries.push(Entry {
            path,
            uid: 0,
            gid: 0,
            mode: 0o777,
            node: Node::Symlink {
                target: target.into(),
            },
        });
    }
    for spec in os_services::graph::default_system_units() {
        let raw = serde_json::to_vec_pretty(&spec)?;
        entries.push(Entry {
            path: format!("/usr/lib/os/units/{}.json", spec.name),
            uid: 0,
            gid: 0,
            mode: 0o644,
            node: blob(out, &raw)?,
        });
    }
    entries.push(Entry {
        path: "/usr/lib/os-release".into(),
        uid: 0,
        gid: 0,
        mode: 0o644,
        node: blob(out, OS_RELEASE_BYTES)?,
    });
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(image(Kind::Base, name, "1", entries))
}
fn hash_source_tree(root: &Path, path: &Path, hash: &mut Sha384) -> Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.is_symlink() {
        return Err("source provenance cannot follow symlinks".into());
    }
    if metadata.is_dir() {
        let mut paths = fs::read_dir(path)?
            .map(|v| v.map(|e| e.path()))
            .collect::<std::io::Result<Vec<_>>>()?;
        paths.sort();
        for child in paths {
            if child
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with('.'))
            {
                continue;
            }
            if matches!(
                child.file_name().and_then(|n| n.to_str()),
                Some("target" | "build" | "node_modules" | ".tmp")
            ) {
                continue;
            }
            hash_source_tree(root, &child, hash)?;
        }
    } else {
        hash.update(
            path.strip_prefix(root)?
                .to_str()
                .ok_or("non-UTF8 source")?
                .as_bytes(),
        );
        hash.update([0]);
        hash.update(metadata.len().to_le_bytes());
        let mut file = fs::File::open(path)?;
        let mut buffer = [0; 65536];
        loop {
            let count = file.read(&mut buffer)?;
            if count == 0 {
                break;
            }
            hash.update(&buffer[..count]);
        }
    }
    Ok(())
}

/// Deterministic SHA-384 over all Rust/native/transform inputs that produce prebuilt WASM,
/// wasm-bindgen glue, and `.rv1` sidecars reused by `--web-only` builds.
pub fn rust_source_digest() -> Result<String> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .ok_or("workspace root missing")?;
    let mut source = Sha384::new();
    for path in [
        "Cargo.toml",
        "Cargo.lock",
        "crates/coreutils/Cargo.lock",
        ".cargo/config.toml",
        "package.json",
        "package-lock.json",
        "packages/dash/lock.json",
        "crates",
        "xtask",
        "packages",
        "scripts/bundle-web.mjs",
        "web/kernel/transform.js",
        "web/kernel/asyncify.js",
        "web/kernel/memory.js",
        "web/kernel/image.js",
    ] {
        hash_source_tree(root, &root.join(path), &mut source)?;
    }
    Ok(hex(&source.finalize()))
}

pub fn provenance() -> Result<BTreeMap<String, String>> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .ok_or("workspace root missing")?;
    let mut p = BTreeMap::new();
    for path in [
        "Cargo.lock",
        "crates/coreutils/Cargo.lock",
        "package-lock.json",
        "packages/dash/lock.json",
    ] {
        p.insert(path.into(), digest(&fs::read(root.join(path))?));
    }
    for (tool, args) in [
        ("rustc", vec!["-Vv"]),
        ("node", vec!["--version"]),
        ("wasm-bindgen", vec!["--version"]),
    ] {
        let result = Command::new(tool).args(args).output()?;
        if !result.status.success() {
            return Err(format!("cannot identify {tool}").into());
        }
        p.insert(tool.into(), String::from_utf8(result.stdout)?.trim().into());
    }
    // Include uncommitted/untracked implementation bytes, not only git HEAD. Explicit
    // source roots exclude private state, build artifacts and sibling worktrees.
    let mut source = Sha384::new();
    for path in [
        "Cargo.toml",
        "package.json",
        ".cargo/config.toml",
        ".dockerignore",
        "crates",
        "xtask",
        "web",
        "scripts",
        "packages",
        "containers",
    ] {
        hash_source_tree(root, &root.join(path), &mut source)?;
    }
    p.insert("source.sha384".into(), hex(&source.finalize()));
    p.insert("rust.source.sha384".into(), rust_source_digest()?);
    Ok(p)
}
fn import(package: &Path, out: &Path, kind: Kind) -> Result<(String, Image)> {
    let bytes = read_regular(&package.join("manifest.json"))?;
    let image = Image::parse(&bytes)?;
    if image.kind != kind {
        return Err("extension package kind mismatch".into());
    }
    check_contents(package, &image)?;
    for e in &image.entries {
        if let Node::File { sha384, .. } = &e.node {
            immutable(
                &out.join("blobs").join(sha384),
                &read_regular(&package.join("blobs").join(sha384))?,
            )?;
        }
    }
    let id = digest(&bytes);
    immutable(&out.join(format!("images/{id}.json")), &bytes)?;
    Ok((id, image))
}
fn build_boot_entries_from_inventory(
    assets: &Path,
    out: &Path,
    files: &BTreeMap<String, String>,
) -> Result<Vec<Entry>> {
    let mut dirs = BTreeSet::new();
    dirs.insert("/".to_string());
    let mut file_entries = Vec::new();
    for (rel_path, expected_sha) in files {
        if rel_path.is_empty()
            || rel_path.starts_with('/')
            || rel_path.contains('\\')
            || rel_path
                .split('/')
                .any(|seg| seg.is_empty() || seg == "." || seg == "..")
        {
            return Err(format!("invalid recorded build path: {rel_path}").into());
        }
        let top = rel_path.split('/').next().unwrap_or("");
        if matches!(
            top,
            "boot" | "_headers" | "_redirects" | ".assetsignore" | "build-provenance.json"
        ) {
            continue;
        }
        let mut prefix = String::new();
        let parts: Vec<&str> = rel_path.split('/').collect();
        for seg in &parts[..parts.len() - 1] {
            prefix.push('/');
            prefix.push_str(seg);
            dirs.insert(prefix.clone());
        }
        let full = assets.join(rel_path);
        let meta = fs::symlink_metadata(&full)?;
        if !meta.file_type().is_file() {
            return Err(format!("recorded boot asset is not a regular file: {rel_path}").into());
        }
        let bytes = read_regular(&full)?;
        if digest(&bytes) != *expected_sha {
            return Err(format!(
                "recorded boot asset digest changed during packaging: {rel_path}"
            )
            .into());
        }
        #[cfg(unix)]
        let mode: u16 = {
            use std::os::unix::fs::PermissionsExt;
            if (meta.permissions().mode() & 0o111) != 0 {
                0o755
            } else {
                0o644
            }
        };
        #[cfg(not(unix))]
        let mode: u16 = 0o644;
        file_entries.push(Entry {
            path: format!("/{rel_path}"),
            uid: 0,
            gid: 0,
            mode,
            node: blob(out, &bytes)?,
        });
    }
    let mut entries: Vec<Entry> = dirs.into_iter().map(|d| directory(&d)).collect();
    entries.extend(file_entries);
    if entries.len() > os_image::ENTRIES_MAX {
        return Err("too many image entries".into());
    }
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(entries)
}

/// Assemble a verifiable pure-PQC v4 release bundle with UKI (`os.wasm.uki`) descriptor binding
/// kernel digest, initramfs digest, default cmdline, and `expected_root_sha384`.
pub fn boot(
    assets: &Path,
    out: &Path,
    name: &str,
    sysext: &[PathBuf],
    confext: &[PathBuf],
    release_seq: Option<u64>,
) -> Result<String> {
    boot_with_options(assets, out, name, sysext, confext, release_seq, false)
}

/// Like [`boot`], optionally configuring an offline recovery UKI default command line and
/// emitting `recovery-manifest.json` (`--recovery`).
pub fn boot_with_options(
    assets: &Path,
    out: &Path,
    name: &str,
    sysext: &[PathBuf],
    confext: &[PathBuf],
    release_seq: Option<u64>,
    recovery: bool,
) -> Result<String> {
    no_overlap_boot(assets, out)?;
    let verified = crate::build::verify_build(assets)?;
    let entries = build_boot_entries_from_inventory(assets, out, &verified.files)?;
    let p = verified.inputs;
    let mut boot = image(Kind::Boot, name, "1", entries);
    boot.provenance = p.clone();
    let client_kernel_sha384 = boot
        .entries
        .iter()
        .find_map(|entry| {
            if entry.path == "/client_kernel_bg.wasm"
                && let Node::File { sha384, .. } = &entry.node
            {
                return Some(sha384.clone());
            }
            None
        })
        .ok_or("boot assets missing required /client_kernel_bg.wasm")?;
    let pqc_verify_sha384 = boot
        .entries
        .iter()
        .find_map(|entry| {
            if entry.path == "/pqc_verify_bg.wasm"
                && let Node::File { sha384, .. } = &entry.node
            {
                return Some(sha384.clone());
            }
            None
        })
        .ok_or("boot assets missing required /pqc_verify_bg.wasm")?;
    let mut initramfs_img = initramfs(assets, out, name)?;
    initramfs_img.provenance = p.clone();
    if !initramfs_img
        .entries
        .iter()
        .any(|entry| entry.path == "/init" && matches!(entry.node, Node::File { .. }))
    {
        return Err("initramfs image missing required /init".into());
    }
    let initramfs_id = write_image(out, &initramfs_img)?;
    let mut root_template_img = root_template_with_digests(
        out,
        name,
        &client_kernel_sha384,
        &initramfs_id,
        recovery.then_some(RECOVERY_UKI_DEFAULT_CMDLINE),
    )?;
    root_template_img.provenance = p.clone();
    let root_template_id = write_image(out, &root_template_img)?;
    let mut base = installed(assets, out, name)?;
    base.provenance = p.clone();
    let kernel_desc = if recovery {
        let mut uki = abi::boot::default_uki_descriptor(
            "3.0.0-os",
            &client_kernel_sha384,
            &initramfs_id,
            Some(RECOVERY_UKI_DEFAULT_CMDLINE),
            Some(&root_template_id),
        );
        uki.expected_root_kind = Some(abi::boot::EXPECTED_ROOT_KIND_ROOT_TEMPLATE.into());
        uki.release_seq = release_seq.filter(|&s| s > 0);
        uki
    } else {
        // R2-B1 (#134): The generic packaged multi-root release kernel serves local, CloudFS,
        // remote CowFS, and OCI catalog BLS entries, so it MUST NOT emit a root-locked
        // `os.wasm.uki` binding `root=cowfs:UUID=auto rw` (which would discard cloud/catalog
        // `root=` options). Locked `os.wasm.uki` descriptors are reserved strictly for dedicated
        // root-bound UKIs (such as `--recovery` above or `bootctl install-uki`).
        let mut desc = abi::boot::default_kernel_descriptor_with_digests(
            "3.0.0-os",
            &client_kernel_sha384,
            &initramfs_id,
        );
        desc.expected_root_sha384 = Some(root_template_id.clone());
        desc.expected_root_kind = Some(abi::boot::EXPECTED_ROOT_KIND_ROOT_TEMPLATE.into());
        desc.release_seq = release_seq.filter(|&s| s > 0);
        desc
    };
    let kernel_bytes = serde_json::to_vec(&kernel_desc)?;
    let kernel_descriptor_sha384 = digest(&kernel_bytes);
    let initramfs_desc =
        abi::boot::default_initramfs_descriptor_with_digest("3.0.0-os", &initramfs_id);
    let initramfs_bytes = serde_json::to_vec(&initramfs_desc)?;
    let initramfs_descriptor_sha384 = digest(&initramfs_bytes);
    let mut release = Release {
        format: "os.release".into(),
        version: RELEASE_VERSION,
        name: name.into(),
        loader: LoaderMeta {
            entry: "/index.html".into(),
            client_kernel_js: "/client-kernel.js".into(),
            client_kernel_wasm: "/client_kernel_bg.wasm".into(),
            client_kernel_sha384: client_kernel_sha384.clone(),
            pqc_verify_js: "/pqc-verify.js".into(),
            pqc_verify_wasm: "/pqc_verify_bg.wasm".into(),
            pqc_verify_sha384,
            host_adapter: Range {
                min: HOST_ADAPTER,
                max: HOST_ADAPTER,
            },
        },
        kernel_descriptor_sha384,
        initramfs_descriptor_sha384,
        boot: write_image(out, &boot)?,
        initramfs: initramfs_id,
        root_template: root_template_id.clone(),
        base: write_image(out, &base)?,
        sysext: vec![],
        confext: vec![],
        protocol: Range {
            min: PROTOCOL,
            max: PROTOCOL,
        },
        schema: Range {
            min: SCHEMA,
            max: SCHEMA,
        },
        release_seq,
        provenance: p,
    };
    let mut extensions = Vec::new();
    for (paths, kind) in [(sysext, Kind::Sysext), (confext, Kind::Confext)] {
        for path in paths {
            let (id, image) = import(path, out, kind)?;
            extensions.push(image);
            if kind == Kind::Sysext {
                release.sysext.push(id);
            } else {
                release.confext.push(id);
            }
        }
    }
    release.verify_boot_loader(&boot)?;
    Composition::standalone(&initramfs_img)?;
    Composition::standalone(&root_template_img)?;
    Composition::new(&base, &extensions)?;
    release.validate()?;
    let bytes = serde_json::to_vec(&release)?;
    let id = digest(&bytes);
    for entry in &boot.entries {
        match &entry.node {
            Node::Directory => {}
            Node::File { sha384, .. } => immutable(
                &out.join(format!("releases/{id}/assets{}", entry.path)),
                &read_regular(&out.join("blobs").join(sha384))?,
            )?,
            Node::Symlink { .. } => return Err("boot assets cannot contain symlinks".into()),
        }
    }
    immutable(&out.join(format!("releases/{id}/kernel.json")), &kernel_bytes)?;
    immutable(
        &out.join(format!("releases/{id}/initramfs.json")),
        &initramfs_bytes,
    )?;
    immutable(&out.join(format!("releases/{id}/manifest.json")), &bytes)?;
    replace(&out.join("release.json"), &bytes)?;
    if recovery {
        let rec_meta = serde_json::to_vec_pretty(&serde_json::json!({
            "format": "os.recovery-manifest",
            "version": RELEASE_VERSION,
            "release_id": id,
            "name": name,
            "uki_kind": abi::boot::KERNEL_KIND_UKI,
            "default_cmdline": kernel_desc.default_cmdline.as_deref().unwrap_or(""),
            "expected_root_sha384": root_template_id,
            "expected_root_kind": "os.image.root_template.json.sha384",
            "offline_only": true,
        }))?;
        replace(&out.join("recovery-manifest.json"), &rec_meta)?;
    }
    // No activation here. The authority must independently verify and approve this release.
    verify(out, None)?;
    Ok(id)
}
fn check_file_chunks(
    path: &Path,
    expected_sha384: &str,
    expected_size: u64,
    chunk_size: u32,
    expected_chunks: &[String],
    label: &str,
) -> Result<()> {
    if !fs::symlink_metadata(path)?.is_file() {
        return Err(format!("artifact is not a regular file: {label}").into());
    }
    let mut file = fs::File::open(path)?;
    let mut hash = Sha384::new();
    let mut chunk_hash = Sha384::new();
    let mut chunk_filled = 0usize;
    let mut chunk_index = 0usize;
    let cs = chunk_size as usize;
    let mut length = 0u64;
    let mut buffer = [0u8; 65536];
    loop {
        let n = file.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        hash.update(&buffer[..n]);
        length += n as u64;
        if length > expected_size {
            return Err(format!("content length mismatch: {label}").into());
        }
        let mut slice = &buffer[..n];
        while !slice.is_empty() {
            let take = slice.len().min(cs - chunk_filled);
            chunk_hash.update(&slice[..take]);
            chunk_filled += take;
            slice = &slice[take..];
            if chunk_filled == cs {
                let expected = expected_chunks
                    .get(chunk_index)
                    .ok_or_else(|| format!("chunk index out of range: {label}"))?;
                if hex(&chunk_hash.finalize_reset()) != *expected {
                    return Err(format!("chunk {chunk_index} digest mismatch: {label}").into());
                }
                chunk_filled = 0;
                chunk_index += 1;
            }
        }
    }
    if chunk_filled > 0 {
        let expected = expected_chunks
            .get(chunk_index)
            .ok_or_else(|| format!("chunk index out of range: {label}"))?;
        if hex(&chunk_hash.finalize()) != *expected {
            return Err(format!("chunk {chunk_index} digest mismatch: {label}").into());
        }
        chunk_index += 1;
    }
    if length != expected_size
        || chunk_index != expected_chunks.len()
        || hex(&hash.finalize()) != expected_sha384
    {
        return Err(format!("content digest/length mismatch: {label}").into());
    }
    Ok(())
}
fn check_contents(root: &Path, image: &Image) -> Result<()> {
    for entry in &image.entries {
        if let Node::File {
            sha384,
            size,
            chunk_size,
            chunks,
        } = &entry.node
        {
            check_file_chunks(
                &root.join("blobs").join(sha384),
                sha384,
                *size,
                *chunk_size,
                chunks,
                &entry.path,
            )?;
        }
    }
    Ok(())
}
pub fn verify(bundle: &Path, trust: Option<&Trust>) -> Result<String> {
    verify_at(bundle, trust, None)
}

/// Verify a pure-PQC v4 release bundle using mandatory dual `ML-DSA-87` + `SLH-DSA-SHA2-256s`
/// signatures (`os.release.v4`, `os.kernel.v4`, `os.image.v4`) against active non-revoked
/// `(release_keys, release_slh_keys)` in `trust` (H1: embedded `official_public` catalog
/// delegations are restricted strictly to `os.catalog.ddi.v4`).
pub fn verify_at(bundle: &Path, trust: Option<&Trust>, now: Option<u64>) -> Result<String> {
    let _ = now;
    let verify_sig = |t: &Trust, domain: &str, data: &[u8], sig: &[u8]| -> Result<()> {
        t.verify_dual(domain, data, sig)?;
        Ok(())
    };
    let bytes = read_regular(&bundle.join("release.json"))?;
    let release = Release::parse(&bytes)?;
    let id = digest(&bytes);
    if read_regular(&bundle.join(format!("releases/{id}/manifest.json")))? != bytes {
        return Err("release projection mismatch".into());
    }
    if let Some(trust) = trust {
        verify_sig(
            trust,
            SIGNING_DOMAIN_RELEASE_V4,
            &bytes,
            &read_regular(&bundle.join(format!("releases/{id}/signature.json")))?,
        )?;
        trust.check_release_seq(&release)?;
    }
    let kernel_path = bundle.join(format!("releases/{id}/kernel.json"));
    let kernel_bytes = read_regular(&kernel_path)?;
    let kernel_desc = abi::boot::parse_kernel_descriptor(&kernel_bytes)
        .map_err(|e| format!("invalid kernel descriptor: {e}"))?;
    if !kernel_desc.is_bootable_kernel() || kernel_desc.architecture != "wasm32" {
        return Err("kernel descriptor kind/architecture mismatch".into());
    }
    kernel_desc
        .validate_uki_binding(
            &release.loader.client_kernel_sha384,
            &release.initramfs,
            Some(&release.root_template),
        )
        .map_err(|e| format!("UKI binding validation failed: {e}"))?;
    release.verify_kernel_descriptor_binding(
        &kernel_bytes,
        &kernel_desc.sha384,
        kernel_desc.initramfs_sha384.as_deref(),
    )?;
    if let Some(trust) = trust {
        verify_sig(
            trust,
            SIGNING_DOMAIN_KERNEL_V4,
            &kernel_bytes,
            &read_regular(&bundle.join(format!("releases/{id}/kernel.sig")))?,
        )?;
    }
    let initramfs_desc_path = bundle.join(format!("releases/{id}/initramfs.json"));
    let initramfs_desc_bytes = read_regular(&initramfs_desc_path)?;
    let initramfs_desc = abi::boot::parse_kernel_descriptor(&initramfs_desc_bytes)
        .map_err(|e| format!("invalid initramfs descriptor: {e}"))?;
    release.verify_initramfs_descriptor_binding(
        &initramfs_desc_bytes,
        &initramfs_desc.kind,
        &initramfs_desc.architecture,
        &initramfs_desc.sha384,
    )?;
    if let Some(trust) = trust {
        verify_sig(
            trust,
            SIGNING_DOMAIN_KERNEL_V4,
            &initramfs_desc_bytes,
            &read_regular(&bundle.join(format!("releases/{id}/initramfs.sig")))?,
        )?;
    }
    let mut images = Vec::new();
    for hash in release.images() {
        let bytes = read_regular(&bundle.join(format!("images/{hash}.json")))?;
        if digest(&bytes) != hash {
            return Err("image digest mismatch".into());
        }
        if let Some(trust) = trust {
            verify_sig(
                trust,
                SIGNING_DOMAIN_IMAGE_V4,
                &bytes,
                &read_regular(&bundle.join(format!("images/{hash}.sig")))?,
            )?;
        }
        let image = Image::parse(&bytes)?;
        check_contents(bundle, &image)?;
        images.push(image);
    }
    if images.len() < 4
        || images[0].kind != Kind::Boot
        || images[1].kind != Kind::Initramfs
        || images[2].kind != Kind::RootTemplate
        || images[3].kind != Kind::Base
    {
        return Err("release boot/initramfs/root_template/base kind mismatch".into());
    }
    for (i, image) in images[4..].iter().enumerate() {
        if image.kind
            != if i < release.sysext.len() {
                Kind::Sysext
            } else {
                Kind::Confext
            }
        {
            return Err("release extension kind mismatch".into());
        }
    }
    release.verify_boot_loader(&images[0])?;
    Composition::standalone(&images[1])?;
    Composition::standalone(&images[2])?;
    Composition::new(&images[3], &images[4..])?;
    for entry in &images[0].entries {
        if let Node::File {
            sha384,
            size,
            chunk_size,
            chunks,
        } = &entry.node
        {
            check_file_chunks(
                &bundle.join(format!("releases/{id}/assets{}", entry.path)),
                sha384,
                *size,
                *chunk_size,
                chunks,
                &entry.path,
            )?;
        } else if matches!(entry.node, Node::Symlink { .. }) {
            return Err("boot assets cannot contain symlinks".into());
        }
    }
    Ok(id)
}

fn ct_eq_hex(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Stage a self-contained, dual-signed v4 offline recovery media bundle alongside its pinned
/// external `trust.json` and `OS_IMAGE_TRUST_SHA384` anchor file.
///
/// Checks `expected_trust_sha384` in constant time BEFORE parsing `trust_path` JSON, verifies the
/// source bundle with mandatory dual `ML-DSA-87` + `SLH-DSA-SHA2-256s` signatures (`verify_at`),
/// copies only verified files into `out/bundle` (never copying an untrusted in-bundle
/// `publisher.json` as the anchor), writes `out/trust.json`, `out/OS_IMAGE_TRUST_SHA384`, and
/// `out/recovery-bundle.json`, and re-verifies the staged bundle offline.
pub fn stage_recovery_media(
    bundle: &Path,
    trust_path: &Path,
    out: &Path,
    expected_trust_sha384: Option<&str>,
    now: Option<u64>,
) -> Result<(String, String)> {
    let trust_bytes = read_regular(trust_path)?;
    let trust_sha384 = sha384_hex(&trust_bytes);
    if let Some(pin) = expected_trust_sha384 {
        os_image::unhex::<48>(pin)?;
        if !ct_eq_hex(&trust_sha384, pin) {
            return Err(format!(
                "OS_IMAGE_TRUST_SHA384 mismatch: expected {pin}, got {trust_sha384}"
            )
            .into());
        }
    }
    let trust = Trust::parse(&trust_bytes)?;
    let id = verify_at(bundle, Some(&trust), now)?;

    let staged_bundle = out.join("bundle");
    fs::create_dir_all(&staged_bundle)?;

    let release_bytes = read_regular(&bundle.join("release.json"))?;
    let release = Release::parse(&release_bytes)?;
    replace(&staged_bundle.join("release.json"), &release_bytes)?;
    for rel_file in [
        "manifest.json",
        "signature.json",
        "kernel.json",
        "kernel.sig",
        "initramfs.json",
        "initramfs.sig",
    ] {
        let rel = format!("releases/{id}/{rel_file}");
        replace(&staged_bundle.join(&rel), &read_regular(&bundle.join(&rel))?)?;
    }
    let mut copied_blobs: BTreeSet<String> = BTreeSet::new();
    for hash in release.images() {
        let img_rel = format!("images/{hash}.json");
        let sig_rel = format!("images/{hash}.sig");
        let img_bytes = read_regular(&bundle.join(&img_rel))?;
        let sig_bytes = read_regular(&bundle.join(&sig_rel))?;
        replace(&staged_bundle.join(&img_rel), &img_bytes)?;
        replace(&staged_bundle.join(&sig_rel), &sig_bytes)?;
        let img = Image::parse(&img_bytes)?;
        for entry in &img.entries {
            if let Node::File { sha384, .. } = &entry.node {
                if copied_blobs.insert(sha384.clone()) {
                    let blob_rel = format!("blobs/{sha384}");
                    replace(
                        &staged_bundle.join(&blob_rel),
                        &read_regular(&bundle.join(&blob_rel))?,
                    )?;
                }
                if img.kind == Kind::Boot {
                    let asset_rel = format!("releases/{id}/assets{}", entry.path);
                    replace(
                        &staged_bundle.join(&asset_rel),
                        &read_regular(&bundle.join(&asset_rel))?,
                    )?;
                }
            }
        }
    }
    let rotations_src = bundle.join("trust-rotations.json");
    if rotations_src.exists() {
        let rot_bytes = read_regular(&rotations_src)?;
        os_image::parse_trust_rotations(&rot_bytes)?;
        replace(&staged_bundle.join("trust-rotations.json"), &rot_bytes)?;
    }
    let rec_src = bundle.join("recovery-manifest.json");
    if rec_src.exists() {
        replace(&staged_bundle.join("recovery-manifest.json"), &read_regular(&rec_src)?)?;
    }
    replace(&out.join("trust.json"), &trust_bytes)?;
    replace(
        &out.join("OS_IMAGE_TRUST_SHA384"),
        format!("{trust_sha384}\n").as_bytes(),
    )?;
    let kernel_desc = abi::boot::parse_kernel_descriptor(&read_regular(
        &staged_bundle.join(format!("releases/{id}/kernel.json")),
    )?)
    .map_err(|e| format!("invalid UKI kernel descriptor: {e}"))?;
    let meta = serde_json::to_vec_pretty(&serde_json::json!({
        "format": "os.recovery-media",
        "version": RELEASE_VERSION,
        "release_id": id,
        "release_name": release.name,
        "release_seq": release.release_seq,
        "trust_file": "trust.json",
        "trust_sha384": trust_sha384,
        "uki_kind": kernel_desc.kind,
        "default_cmdline": kernel_desc.default_cmdline,
        "expected_root_sha384": kernel_desc.expected_root_sha384,
        "expected_root_kind": "os.image.root_template.json.sha384",
        "dual_signature_required": true,
        "domains": [
            SIGNING_DOMAIN_RELEASE_V4,
            SIGNING_DOMAIN_IMAGE_V4,
            SIGNING_DOMAIN_KERNEL_V4,
        ],
    }))?;
    replace(&out.join("recovery-bundle.json"), &meta)?;

    // Re-verify the staged offline recovery bundle against its pinned external trust.json.
    let reverified = verify_at(&staged_bundle, Some(&trust), now)?;
    if reverified != id {
        return Err("staged recovery release_id mismatch".into());
    }
    Ok((id, trust_sha384))
}

/// Parameters for assembling a dual-PQC signed A/B multi-kernel slot on an ESP directory
/// (`/boot/kernels/<slot>.wasm`, `/boot/vmlinuz-<slot>`, `.sig`, and `/boot/loader/entries/<id>`).
#[allow(dead_code)]
pub struct MultiKernelEspSlot<'a> {
    pub entry_id: &'a str,
    pub title: &'a str,
    pub version: &'a str,
    pub sort_key: Option<&'a str>,
    pub linux_rel: &'a str,
    pub wasm_rel: &'a str,
    pub wasm_bytes: &'a [u8],
    pub initrd_rel: &'a str,
    pub initramfs_sha384: &'a str,
    pub expected_root_sha384: Option<&'a str>,
    pub expected_root_kind: Option<&'a str>,
    pub cmdline: &'a str,
    pub is_uki: bool,
    pub release_seq: u64,
    pub set_default: bool,
    pub tries_left: Option<u32>,
}

/// Write a dual-PQC (`ML-DSA-87` + `SLH-DSA-SHA2-256s`, `os.kernel.v4`) signed kernel/UKI slot,
/// its verified WebAssembly kernel binary, its BLS Type #1 entry, and optional `loader.conf` /
/// `boot-state.json` try-count metadata into an ESP root directory.
#[allow(dead_code)]
pub fn install_multikernel_esp_slot(
    esp_root: &Path,
    slot: &MultiKernelEspSlot<'_>,
    mldsa_seed: &[u8; os_image::ML_DSA_87_SEED_LEN],
    slh_sk: &[u8; os_image::SLH_DSA_SHA2_256S_SECRET_KEY_LEN],
) -> Result<abi::boot::WasmKernelDescriptor> {
    if !abi::boot::valid_bls_entry_id(slot.entry_id) {
        return Err(format!("invalid BLS entry id '{}'", slot.entry_id).into());
    }
    abi::boot::validate_wasm_binary_header(slot.wasm_bytes)
        .map_err(|e| format!("invalid kernel WASM binary: {e}"))?;
    let wasm_sha384 = digest(slot.wasm_bytes);
    let wasm_clean = slot.wasm_rel.trim_start_matches("/boot/").trim_start_matches('/');
    let linux_clean = slot.linux_rel.trim_start_matches("/boot/").trim_start_matches('/');
    let wasm_path_canonical = format!("/boot/{wasm_clean}");
    abi::boot::resolve_kernel_wasm_location(&wasm_path_canonical)
        .map_err(|e| format!("invalid wasm_rel '{}': {e}", slot.wasm_rel))?;

    let mut desc = if slot.is_uki {
        abi::boot::default_uki_descriptor(
            slot.version,
            &wasm_sha384,
            slot.initramfs_sha384,
            Some(slot.cmdline),
            slot.expected_root_sha384,
        )
    } else {
        let mut d = abi::boot::default_kernel_descriptor_with_digests(
            slot.version,
            &wasm_sha384,
            slot.initramfs_sha384,
        );
        d.default_cmdline = Some(slot.cmdline.to_string());
        d.expected_root_sha384 = slot.expected_root_sha384.map(str::to_string);
        d
    };
    if let Some(kind) = slot.expected_root_kind {
        desc.expected_root_kind = Some(kind.to_string());
    }
    desc.wasm_path = wasm_path_canonical;
    desc.release_seq = Some(slot.release_seq);
    desc.validate()
        .map_err(|e| format!("invalid multi-kernel descriptor: {e}"))?;

    let desc_bytes = serde_json::to_vec_pretty(&desc)?;
    let sig = os_image::sign_dual_v4(
        SIGNING_DOMAIN_KERNEL_V4,
        &desc_bytes,
        mldsa_seed,
        slh_sk,
    )?;
    let sig_bytes = serde_json::to_vec_pretty(&sig)?;

    replace(&esp_root.join(wasm_clean), slot.wasm_bytes)?;
    replace(&esp_root.join(linux_clean), &desc_bytes)?;
    replace(&esp_root.join(format!("{linux_clean}.sig")), &sig_bytes)?;

    let qualified_id =
        abi::boot::format_qualified_bls_id(&abi::boot::BlsEntrySource::Local, slot.entry_id)?;
    let entry = abi::boot::BlsEntry {
        id: slot.entry_id.to_string(),
        source: abi::boot::BlsEntrySource::Local,
        qualified_id: qualified_id.clone(),
        title: slot.title.to_string(),
        version: Some(slot.version.to_string()),
        machine_id: None,
        sort_key: slot.sort_key.map(str::to_string),
        linux: format!("/{linux_clean}"),
        initrd: vec![format!(
            "/{}",
            slot.initrd_rel.trim_start_matches("/boot/").trim_start_matches('/')
        )],
        options: vec![slot.cmdline.to_string()],
        architecture: Some("wasm32".to_string()),
    };
    replace(
        &esp_root.join("loader/entries").join(slot.entry_id),
        abi::boot::format_bls_entry(&entry).as_bytes(),
    )?;

    let loader_path = esp_root.join("loader/loader.conf");
    let mut loader = fs::read_to_string(&loader_path)
        .ok()
        .map(|s| abi::boot::parse_loader_conf(&s))
        .unwrap_or_default();
    if slot.set_default || loader.default.is_none() {
        loader.default = Some(slot.entry_id.to_string());
    }
    replace(&loader_path, abi::boot::format_loader_conf(&loader).as_bytes())?;

    if let Some(tries) = slot.tries_left {
        let bs_path = esp_root.join("loader/boot-state.json");
        let mut bstate: abi::boot_ctl::BootStateStore = match fs::read(&bs_path) {
            Ok(bytes) => {
                let parsed: abi::boot_ctl::BootStateStore = serde_json::from_slice(&bytes)
                    .map_err(|e| format!("parse {} (refusing to overwrite): {e}", bs_path.display()))?;
                parsed
                    .validate()
                    .map_err(|e| format!("invalid {} (refusing to overwrite): {e}", bs_path.display()))?;
                parsed
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                abi::boot_ctl::BootStateStore::new()
            }
            Err(e) => return Err(format!("read {}: {e}", bs_path.display()).into()),
        };
        bstate
            .register_tries(&qualified_id, tries, Some(slot.release_seq), 1_700_000_000)
            .map_err(|e| format!("register slot tries: {e}"))?;
        replace(&bs_path, &serde_json::to_vec_pretty(&bstate)?)?;
    }

    Ok(desc)
}

#[cfg(test)]
mod tests {
    use super::replace;
    use std::{fs, sync::Arc, thread};

    #[test]
    fn concurrent_replace_uses_unique_temp_paths_without_collision() {
        let dir = std::env::temp_dir().join(format!(
            "os-xtask-replace-concurrent-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let dir = Arc::new(dir);

        let handles: Vec<_> = (0..8)
            .map(|t| {
                let dir = Arc::clone(&dir);
                thread::spawn(move || {
                    for iter in 0..25 {
                        let target = dir.join(format!("file-{t}-{iter}.bin"));
                        let payload = format!("thread-{t}-iter-{iter}");
                        replace(&target, payload.as_bytes()).unwrap();
                        assert_eq!(fs::read(&target).unwrap(), payload.as_bytes());
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        let _ = fs::remove_dir_all(dir.as_ref());
    }

    #[test]
    fn initramfs_packs_early_init_and_root_template_enforces_exact_account_modes() {
        let dir = std::env::temp_dir().join(format!("os-xtask-stage1-pkg-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let assets = dir.join("assets");
        let out = dir.join("out");
        fs::create_dir_all(assets.join("usr/bin")).unwrap();
        let early_bytes = b"\0asm\x01\0\0\0early-init-stage1";
        let main_init_bytes = b"\0asm\x01\0\0\0main-init-stage2";
        fs::write(assets.join("usr/bin/early_init.wasm"), early_bytes).unwrap();
        fs::write(assets.join("usr/bin/init.wasm"), main_init_bytes).unwrap();
        fs::write(
            assets.join("usr/bin/utilities.wasm"),
            b"\0asm\x01\0\0\0utils",
        )
        .unwrap();
        fs::write(assets.join("usr/bin/dash.wasm"), b"\0asm\x01\0\0\0dash").unwrap();

        let initramfs_img = super::initramfs(&assets, &out, "stage1-test").unwrap();
        let init_entry = initramfs_img
            .entries
            .iter()
            .find(|e| e.path == "/init")
            .expect("/init entry");
        assert_eq!(init_entry.mode, 0o755);
        match &init_entry.node {
            os_image::Node::File { sha384, .. } => {
                assert_eq!(sha384, &os_image::digest(early_bytes));
            }
            other => panic!("expected file node for /init, got {other:?}"),
        }

        let tpl = super::root_template(&out, "stage1-test").unwrap();
        let find = |p: &str| tpl.entries.iter().find(|e| e.path == p).expect(p);

        let read_blob = |entry: &os_image::Entry| -> String {
            match &entry.node {
                os_image::Node::File { sha384, .. } => {
                    fs::read_to_string(out.join("blobs").join(sha384)).unwrap()
                }
                other => panic!("expected file node for {}, got {other:?}", entry.path),
            }
        };

        let passwd = find("/etc/passwd");
        assert_eq!((passwd.uid, passwd.gid, passwd.mode), (0, 0, 0o644));
        let passwd_text = read_blob(passwd);
        assert!(passwd_text.contains("root:x:0:0:root:/root:/bin/sh\n"));
        assert!(passwd_text.contains("exportd:x:998:998:"));
        assert!(passwd_text.contains("nobody:x:65534:65534:"));
        assert!(
            !passwd_text.contains("user:x:1000:"),
            "clean root-only RootTemplate must not pre-create user:1000: {passwd_text}"
        );

        let group = find("/etc/group");
        assert_eq!((group.uid, group.gid, group.mode), (0, 0, 0o644));
        let group_text = read_blob(group);
        assert!(group_text.contains("root:x:0:\n"));
        assert!(group_text.contains("wheel:x:10:root\n"));
        assert!(group_text.contains("exportd:x:998:\n"));
        assert!(group_text.contains("nogroup:x:65534:\n"));
        assert!(
            !group_text.contains("user:x:1000:") && !group_text.contains(",user"),
            "clean root-only RootTemplate must not pre-create group user: {group_text}"
        );

        let shadow = find("/etc/shadow");
        assert_eq!((shadow.uid, shadow.gid, shadow.mode), (0, 0, 0o600));
        let shadow_text = read_blob(shadow);
        assert!(
            shadow_text.contains("root::0:0:99999:7:::\n"),
            "root must be passwordless for local bootstrap: {shadow_text}"
        );
        assert!(shadow_text.contains("exportd:*:0:0:99999:7:::\n"));
        assert!(shadow_text.contains("nobody:!:0:0:99999:7:::\n"));
        assert!(
            !shadow_text.contains("\nuser:") && !shadow_text.starts_with("user:"),
            "clean root-only RootTemplate must not seed shadow user: {shadow_text}"
        );

        let sudoers = find("/etc/sudoers");
        assert_eq!((sudoers.uid, sudoers.gid, sudoers.mode), (0, 0, 0o440));
        assert!(read_blob(sudoers).contains("%wheel ALL=(ALL:ALL) NOPASSWD: ALL"));
        assert!(
            !tpl.entries.iter().any(|e| e.path == "/home/user"),
            "clean root-only RootTemplate must not pre-create /home/user"
        );
        let root_dir = find("/root");
        assert_eq!((root_dir.uid, root_dir.gid, root_dir.mode), (0, 0, 0o700));

        // Verify newly seeded Linux boot, Amutable stage1/extension dirs, fstab, crypttab, and exact modes.
        for (dir_path, expected_mode) in [
            ("/.extra", 0o755u16),
            ("/.extra/sysext", 0o755),
            ("/.extra/confext", 0o755),
            ("/.extra/credentials", 0o755),
            ("/boot", 0o755),
            ("/boot/loader", 0o755),
            ("/boot/loader/entries", 0o755),
            ("/etc/cryptsetup-keys.d", 0o700),
            ("/etc/os", 0o755),
            ("/etc/os/homed-keys", 0o755),
            ("/home", 0o755),
            ("/mnt/public", 0o755),
            ("/mnt/sysroots", 0o755),
            ("/opt", 0o755),
            ("/opt/private", 0o755),
            ("/usr/lib", 0o755),
            ("/usr/lib/repart.d", 0o755),
            ("/usr/lib/sysupdate.d", 0o755),
            ("/var/cache/sysupdate", 0o755),
            ("/var/lib/credstore.encrypted", 0o700),
            ("/var/lib/extensions", 0o755),
            ("/var/lib/confexts", 0o755),
            ("/var/lib/machines", 0o755),
            ("/var/lib/os", 0o755),
            ("/var/lib/os/credstore", 0o700),
            ("/var/lib/os/services", 0o755),
        ] {
            let entry = find(dir_path);
            assert_eq!(
                (entry.uid, entry.gid, entry.mode),
                (0, 0, expected_mode),
                "mode mismatch on {dir_path}"
            );
            assert!(
                matches!(entry.node, os_image::Node::Directory),
                "expected Directory for {dir_path}"
            );
        }

        let loader_conf = find("/boot/loader/loader.conf");
        assert_eq!((loader_conf.uid, loader_conf.gid, loader_conf.mode), (0, 0, 0o644));
        let parsed_loader = abi::boot::parse_loader_conf(&read_blob(loader_conf));
        assert_eq!(
            parsed_loader.default.as_deref(),
            Some(abi::boot::BOOT_DEFAULT_ENTRY_ID)
        );

        let local_entry = find("/boot/loader/entries/os-local.conf");
        assert_eq!((local_entry.uid, local_entry.gid, local_entry.mode), (0, 0, 0o644));
        let parsed_bls =
            abi::boot::parse_bls_entry("os-local.conf", &read_blob(local_entry)).unwrap();
        assert_eq!(parsed_bls.kernel_path(), abi::boot::BOOT_DEFAULT_KERNEL_PATH);
        let bls_cmdline = parsed_bls.cmdline();
        let bls_tokens: Vec<&str> = bls_cmdline.split_whitespace().collect();
        assert!(bls_tokens.contains(&"root=cowfs:UUID=auto"));
        assert!(
            bls_tokens.contains(&"ro") && !bls_tokens.contains(&"rw"),
            "default BLS entry must boot ro root: {bls_cmdline}"
        );

        let kernel_entry = find("/boot/vmlinuz-os-wasm");
        assert_eq!((kernel_entry.uid, kernel_entry.gid, kernel_entry.mode), (0, 0, 0o644));
        let parsed_kernel =
            abi::boot::parse_kernel_descriptor(read_blob(kernel_entry).as_bytes()).unwrap();
        assert_eq!(parsed_kernel.abi_version, abi::boot::KERNEL_ABI_VERSION);

        let initrd_entry = find("/boot/initramfs-os.img");
        assert_eq!((initrd_entry.uid, initrd_entry.gid, initrd_entry.mode), (0, 0, 0o644));
        let initrd_json: serde_json::Value =
            serde_json::from_str(&read_blob(initrd_entry)).unwrap();
        assert!(initrd_json.is_object());

        let fstab_entry = find("/etc/fstab");
        assert_eq!((fstab_entry.uid, fstab_entry.gid, fstab_entry.mode), (0, 0, 0o644));
        let fstab_rows = abi::boot::parse_fstab(&read_blob(fstab_entry));
        let root_row = fstab_rows.iter().find(|r| r.file == "/").expect("/ fstab row");
        let root_opts: Vec<&str> = root_row.options.split(',').collect();
        assert!(
            root_opts.contains(&"ro") && !root_opts.contains(&"rw"),
            "default / fstab row must be ro: {}",
            root_row.options
        );
        assert!(fstab_rows.iter().any(|r| r.file == "/mnt/public"));

        let crypttab_entry = find("/etc/crypttab");
        assert_eq!(
            (crypttab_entry.uid, crypttab_entry.gid, crypttab_entry.mode),
            (0, 0, 0o600)
        );
        assert!(!read_blob(crypttab_entry).is_empty());

        let os_release = find("/etc/os-release");
        assert_eq!((os_release.uid, os_release.gid, os_release.mode), (0, 0, 0o644));
        let os_release_txt = read_blob(os_release);
        assert!(os_release_txt.contains("ID=\"os\""), "os-release: {os_release_txt}");
        assert!(os_release_txt.contains("VERSION_ID=\"3\""), "os-release: {os_release_txt}");
        let parsed_osr = abi::ext_ctl::OsRelease::parse(&os_release_txt).unwrap();
        assert_eq!(parsed_osr.id, "os");
        assert_eq!(parsed_osr.version_id.as_deref(), Some("3"));

        let usr_os_release = find("/usr/lib/os-release");
        assert_eq!(
            (usr_os_release.uid, usr_os_release.gid, usr_os_release.mode),
            (0, 0, 0o644)
        );
        assert_eq!(read_blob(usr_os_release), os_release_txt);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn initramfs_fails_closed_when_early_init_wasm_is_missing() {
        let dir = std::env::temp_dir().join(format!(
            "os-xtask-missing-early-init-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let assets = dir.join("assets");
        let out = dir.join("out");
        fs::create_dir_all(assets.join("usr/bin")).unwrap();
        // Deliberately omit `usr/bin/early_init.wasm` while providing Stage 2 `init.wasm`.
        fs::write(
            assets.join("usr/bin/init.wasm"),
            b"\0asm\x01\0\0\0stage2-init-must-not-be-substituted",
        )
        .unwrap();
        fs::write(
            assets.join("usr/bin/utilities.wasm"),
            b"\0asm\x01\0\0\0utils",
        )
        .unwrap();
        fs::write(assets.join("usr/bin/dash.wasm"), b"\0asm\x01\0\0\0dash").unwrap();

        let err = super::initramfs(&assets, &out, "missing-early-init").unwrap_err();
        assert!(
            err.to_string().contains("early_init.wasm"),
            "expected missing early_init.wasm error, got: {err}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn no_overlap_boot_allows_assets_boot_subdir_and_rejects_other_overlaps() {
        let dir = std::env::temp_dir().join(format!(
            "os-xtask-boot-overlap-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let assets = dir.join("dist");
        fs::create_dir_all(&assets).unwrap();

        assert!(super::no_overlap_boot(&assets, &assets.join("boot")).is_ok());
        assert!(super::no_overlap_boot(&assets, &assets.join("boot/stage")).is_ok());
        assert!(super::no_overlap_boot(&assets, &dir.join("separate-boot")).is_ok());
        assert!(super::no_overlap_boot(&assets, &assets).is_err());
        assert!(super::no_overlap_boot(&assets, &dir).is_err());
        assert!(super::no_overlap_boot(&assets, &assets.join("usr")).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn install_multikernel_esp_slot_writes_dual_signed_ab_slots_and_tries() {
        let dir = std::env::temp_dir().join(format!(
            "os-xtask-multikernel-esp-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let mldsa_seed = [0x42u8; os_image::ML_DSA_87_SEED_LEN];
        let slh_sk = os_image::unhex::<128>(
            "1635547392b1d0ef0e2d4c6b8aa9c8e70625446382a1c0dffe1d3c5b7a99b8d7f61534537291b0cfee0d2c4b6a89a8c7e60524436281a0bfdefd1c3b5a7998b7d6f51433527190afceed0c2b4a6988a7c6e504234261809fbeddfc1b3a5978970ba60f68a6b44ee491e7dded3de1eda5ac3d5a4851097cbccd8717961edffc8b",
        )
        .unwrap();
        let pk = os_image::mldsa87_public_key_from_seed(&mldsa_seed);
        let slh_pk = os_image::slh_dsa_public_key_from_secret(&slh_sk).unwrap();
        let mut trust = os_image::Trust::default();
        trust.add_release_key(&pk).unwrap();
        trust.add_release_slh_key(&slh_pk).unwrap();
        let initrd_sha = os_image::digest(b"initramfs-ab-test");
        let root_tpl_sha = os_image::digest(b"root-template-ab-test");
        let wasm_a = b"\0asm\x01\x00\x00\x00\x00\x08\x06slot-a\x01";
        let wasm_b = b"\0asm\x01\x00\x00\x00\x00\x08\x06slot-b\x02";

        let desc_a = super::install_multikernel_esp_slot(
            &dir,
            &super::MultiKernelEspSlot {
                entry_id: "os-slot-a.conf",
                title: "OS Slot A",
                version: "4.1.0",
                sort_key: Some("os"),
                linux_rel: "vmlinuz-slot-a",
                initrd_rel: "initramfs-os.img",
                wasm_rel: "kernels/slot-a.wasm",
                wasm_bytes: wasm_a,
                initramfs_sha384: &initrd_sha,
                expected_root_sha384: Some(&root_tpl_sha),
                expected_root_kind: Some(abi::boot::EXPECTED_ROOT_KIND_ROOT_TEMPLATE),
                cmdline: "root=cowfs:UUID=auto ro os.release_seq=10 init=/usr/bin/init",
                is_uki: true,
                release_seq: 10,
                set_default: true,
                tries_left: None,
            },
            &mldsa_seed,
            &slh_sk,
        )
        .unwrap();
        assert_eq!(desc_a.wasm_path, "/boot/kernels/slot-a.wasm");
        assert_eq!(desc_a.sha384, os_image::digest(wasm_a));
        assert_eq!(desc_a.release_seq, Some(10));
        assert_eq!(desc_a.expected_root_sha384.as_deref(), Some(root_tpl_sha.as_str()));
        desc_a
            .validate_multi_kernel_payload(&desc_a.sha384, Some(&initrd_sha), Some(&root_tpl_sha))
            .expect("packaged UKI slot must satisfy production validate_multi_kernel_payload");

        let desc_b = super::install_multikernel_esp_slot(
            &dir,
            &super::MultiKernelEspSlot {
                entry_id: "os-slot-b.conf",
                title: "OS Slot B",
                version: "4.2.0",
                sort_key: Some("os"),
                linux_rel: "vmlinuz-slot-b",
                initrd_rel: "initramfs-os.img",
                wasm_rel: "kernels/slot-b.wasm",
                wasm_bytes: wasm_b,
                initramfs_sha384: &initrd_sha,
                expected_root_sha384: Some(&root_tpl_sha),
                expected_root_kind: Some(abi::boot::EXPECTED_ROOT_KIND_ROOT_TEMPLATE),
                cmdline: "root=cowfs:UUID=auto ro os.release_seq=11 init=/usr/bin/init",
                is_uki: false,
                release_seq: 11,
                set_default: true,
                tries_left: Some(2),
            },
            &mldsa_seed,
            &slh_sk,
        )
        .unwrap();
        assert_eq!(desc_b.wasm_path, "/boot/kernels/slot-b.wasm");
        assert_eq!(desc_b.sha384, os_image::digest(wasm_b));
        assert_eq!(desc_b.release_seq, Some(11));

        // Verify both dual-PQC signatures against the trust anchor.
        for (linux_rel, expected_wasm) in [
            ("vmlinuz-slot-a", wasm_a.as_slice()),
            ("vmlinuz-slot-b", wasm_b.as_slice()),
        ] {
            let raw = fs::read(dir.join(linux_rel)).unwrap();
            let sig_raw = fs::read(dir.join(format!("{linux_rel}.sig"))).unwrap();
            trust
                .verify_dual(os_image::SIGNING_DOMAIN_KERNEL_V4, &raw, &sig_raw)
                .expect("dual-PQC kernel slot signature must verify");
            let parsed = abi::boot::parse_kernel_descriptor(&raw).unwrap();
            let wasm_disk = fs::read(
                dir.join(parsed.wasm_path.trim_start_matches("/boot/")),
            )
            .unwrap();
            assert_eq!(wasm_disk, expected_wasm);
        }

        let loader = abi::boot::parse_loader_conf(
            &fs::read_to_string(dir.join("loader/loader.conf")).unwrap(),
        );
        assert_eq!(loader.default.as_deref(), Some("os-slot-b.conf"));

        let bstate: abi::boot_ctl::BootStateStore =
            serde_json::from_slice(&fs::read(dir.join("loader/boot-state.json")).unwrap()).unwrap();
        let rec_b = bstate
            .entries
            .get("local:os-slot-b.conf")
            .expect("slot-b tries record");
        assert_eq!(rec_b.tries_left, 2);
        assert_eq!(rec_b.release_seq, Some(11));

        let _ = fs::remove_dir_all(&dir);
    }
}
