use std::{
    fs,
    path::Path,
    process::Command,
    sync::atomic::{AtomicU32, Ordering},
};

static NEXT: AtomicU32 = AtomicU32::new(0);
struct Directory(std::path::PathBuf);
impl Directory {
    fn new() -> Self {
        let p = std::env::temp_dir().join(format!(
            "os-packaging-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst)
        ));
        fs::create_dir(&p).unwrap();
        Self(p)
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn run(root: &Path, args: &[&str], success: bool) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(args)
        .current_dir(root)
        .output()
        .unwrap();
    assert_eq!(
        output.status.success(),
        success,
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}
fn assets(root: &Path) {
    fs::create_dir_all(root.join("dist/usr/bin")).unwrap();
    let mut files = std::collections::BTreeMap::new();
    // Make one binary larger than CHUNK_SIZE_DEFAULT (256 KiB) to exercise multi-chunk digests!
    let mut large_wasm = vec![0x61u8; os_image::CHUNK_SIZE_DEFAULT as usize + 1024];
    large_wasm[..8].copy_from_slice(b"\0asm\x01\0\0\0");
    for bin in [
        "coreutils",
        "utilities",
        "dash",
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
    ] {
        let bytes: &[u8] = if bin == "utilities" {
            &large_wasm
        } else if bin == "early_init" {
            b"\0asm\x01\0\0\0early-init"
        } else {
            b"\0asm\x01\0\0\0"
        };
        fs::write(root.join(format!("dist/usr/bin/{bin}.wasm")), bytes).unwrap();
        files.insert(format!("usr/bin/{bin}.wasm"), os_image::digest(bytes));
    }
    let bytes = br#"{"html":"","css":"","js":""}"#;
    for doc in [
        "usr/share/gui/samples/doc-view.json",
        "usr/share/gui/terminal/terminal.json",
        "usr/share/gui/files/files.json",
        "usr/share/gui/mounts/mounts.json",
        "usr/share/gui/settings/settings.json",
        "usr/share/gui/editor/editor.json",
        "usr/share/gui/preview/preview.json",
        "usr/share/gui/present/present.json",
        "usr/share/gui/sysmon/sysmon.json",
        "usr/share/os/config.json",
        "usr/share/desktop/associations.json",
    ] {
        let full = root.join("dist").join(doc);
        fs::create_dir_all(full.parent().unwrap()).unwrap();
        fs::write(full, bytes).unwrap();
        files.insert(doc.into(), os_image::digest(bytes));
    }
    let html = b"<html>OS</html>";
    let kernel_js = b"// client-kernel";
    let kernel_wasm = b"\0asm\x01\0\0\0";
    let pqc_js = b"// pqc-verify";
    let pqc_wasm = b"\0asm\x01\0\0\0pqc";
    fs::write(root.join("dist/index.html"), html).unwrap();
    fs::write(root.join("dist/client-kernel.js"), kernel_js).unwrap();
    fs::write(root.join("dist/client_kernel_bg.wasm"), kernel_wasm).unwrap();
    fs::write(root.join("dist/pqc-verify.js"), pqc_js).unwrap();
    fs::write(root.join("dist/pqc_verify_bg.wasm"), pqc_wasm).unwrap();
    files.insert("index.html".into(), os_image::digest(html));
    files.insert("client-kernel.js".into(), os_image::digest(kernel_js));
    files.insert(
        "client_kernel_bg.wasm".into(),
        os_image::digest(kernel_wasm),
    );
    files.insert("pqc-verify.js".into(), os_image::digest(pqc_js));
    files.insert("pqc_verify_bg.wasm".into(), os_image::digest(pqc_wasm));
    fs::write(
        root.join("dist/build-provenance.json"),
        serde_json::to_vec(&serde_json::json!({
            "format": "os.build",
            "version": 1,
            "inputs": { "fixture": "synthetic test bytes" },
            "files": files
        }))
        .unwrap(),
    )
    .unwrap();
}

#[test]
fn assembly_refuses_missing_or_stale_build_provenance() {
    let temp = Directory::new();
    let root = &temp.0;
    assets(root);
    fs::write(root.join("dist/index.html"), "changed after build").unwrap();
    run(
        root,
        &["boot", "--assets", "dist", "--out", "bundle"],
        false,
    );
    assert!(!root.join("bundle/release.json").exists());
    fs::remove_file(root.join("dist/build-provenance.json")).unwrap();
    run(
        root,
        &["boot", "--assets", "dist", "--out", "bundle"],
        false,
    );
}

#[test]
fn assembly_is_deterministic_v3_and_signed_bytes_and_chunks_are_checked() {
    let temp = Directory::new();
    let root = &temp.0;
    assets(root);
    let one = run(root, &["boot", "--assets", "dist", "--out", "one"], true);
    let two = run(root, &["boot", "--assets", "dist", "--out", "two"], true);
    assert_eq!(one, two);
    let release_bytes = fs::read(root.join("one/release.json")).unwrap();
    assert_eq!(
        release_bytes,
        fs::read(root.join("two/release.json")).unwrap()
    );

    // Verify Release v4 structure: version 4, loader (including pqc-verify), boot, initramfs, root_template, base, chunks.
    let release = os_image::Release::parse(&release_bytes).unwrap();
    assert_eq!(release.version, 4);
    assert_eq!(release.protocol.min, os_image::PROTOCOL);
    assert_eq!(release.protocol.max, os_image::PROTOCOL);
    assert_eq!(release.schema.min, os_image::SCHEMA);
    assert_eq!(release.schema.max, os_image::SCHEMA);
    assert_eq!(release.loader.client_kernel_sha384.len(), 96);
    assert_eq!(release.loader.pqc_verify_sha384.len(), 96);
    let base = fs::read(root.join(format!("one/images/{}.json", release.base))).unwrap();
    let base = os_image::Image::parse(&base).unwrap();
    for bin in [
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
        let path = format!("/usr/bin/{bin}");
        assert!(
            base.entries
                .iter()
                .any(|e| e.path == path && e.mode & 0o111 != 0)
        );
    }
    for bundle in [
        "/usr/share/gui/samples/doc-view.json",
        "/usr/share/gui/terminal/terminal.json",
        "/usr/share/gui/files/files.json",
        "/usr/share/gui/mounts/mounts.json",
        "/usr/share/gui/settings/settings.json",
        "/usr/share/gui/editor/editor.json",
        "/usr/share/gui/preview/preview.json",
        "/usr/share/gui/present/present.json",
        "/usr/share/gui/sysmon/sysmon.json",
        "/usr/share/desktop/associations.json",
        "/usr/share/os/config.json",
    ] {
        let doc = base.entries.iter().find(|e| e.path == bundle).unwrap();
        assert_eq!((doc.uid, doc.gid, doc.mode), (0, 0, 0o444));
    }

    let initramfs_bytes =
        fs::read(root.join(format!("one/images/{}.json", release.initramfs))).unwrap();
    let initramfs = os_image::Image::parse(&initramfs_bytes).unwrap();
    assert_eq!(initramfs.kind, os_image::Kind::Initramfs);
    let initramfs_comp = os_image::Composition::standalone(&initramfs).unwrap();
    for bin in os_image::Release::REQUIRED_INITRAMFS_BINS {
        assert!(initramfs_comp.resolve(bin).is_ok(), "missing {bin}");
    }
    // Verify `/init` in initramfs came from `early_init.wasm` and NOT Stage 2 `init.wasm` (#34).
    let init_entry = initramfs
        .entries
        .iter()
        .find(|e| e.path == "/init")
        .unwrap();
    match &init_entry.node {
        os_image::Node::File { sha384, .. } => {
            assert_eq!(sha384, &os_image::digest(b"\0asm\x01\0\0\0early-init"));
        }
        other => panic!("unexpected /init node: {other:?}"),
    }
    // Verify multi-chunk digest list on `/bin/utilities` (> 256 KiB -> 2 chunks).
    let util_entry = initramfs
        .entries
        .iter()
        .find(|e| e.path == "/bin/utilities")
        .unwrap();
    match &util_entry.node {
        os_image::Node::File {
            chunk_size, chunks, ..
        } => {
            assert_eq!(*chunk_size, os_image::CHUNK_SIZE_DEFAULT);
            assert_eq!(chunks.len(), 2);
        }
        other => panic!("unexpected node: {other:?}"),
    }

    let root_tpl_bytes =
        fs::read(root.join(format!("one/images/{}.json", release.root_template))).unwrap();
    let root_tpl = os_image::Image::parse(&root_tpl_bytes).unwrap();
    assert_eq!(root_tpl.kind, os_image::Kind::RootTemplate);
    let read_tpl_file = |path: &str| -> String {
        let entry = root_tpl
            .entries
            .iter()
            .find(|e| e.path == path)
            .unwrap_or_else(|| panic!("missing {path} in root_template"));
        match &entry.node {
            os_image::Node::File { sha384, .. } => {
                fs::read_to_string(root.join(format!("one/blobs/{sha384}"))).unwrap()
            }
            other => panic!("expected file node for {path}, got {other:?}"),
        }
    };
    let passwd_txt = read_tpl_file("/etc/passwd");
    assert!(passwd_txt.contains("root:x:0:0:"), "passwd: {passwd_txt}");
    assert!(
        !passwd_txt.contains("user:x:1000:"),
        "root_template must not pre-create user:1000: {passwd_txt}"
    );
    let shadow_txt = read_tpl_file("/etc/shadow");
    assert!(
        shadow_txt.contains("root::0:0:99999:7:::"),
        "root_template must seed passwordless root:: bootstrap entry: {shadow_txt}"
    );
    assert!(
        !shadow_txt.contains("\nuser:") && !shadow_txt.starts_with("user:"),
        "root_template must not seed user shadow entry: {shadow_txt}"
    );
    assert!(
        !root_tpl.entries.iter().any(|e| e.path == "/home/user"),
        "root_template must not pre-create /home/user"
    );
    assert!(root_tpl.entries.iter().any(|e| e.path == "/etc/sudoers"));
    for dir in [
        "/.extra",
        "/.extra/sysext",
        "/.extra/confext",
        "/etc/os",
        "/etc/os/homed-keys",
        "/var/lib/extensions",
        "/var/lib/confexts",
        "/var/lib/os/services",
        "/home",
        "/opt",
    ] {
        assert!(
            root_tpl
                .entries
                .iter()
                .any(|e| e.path == dir && matches!(e.node, os_image::Node::Directory)),
            "missing required directory {dir} in root_template"
        );
    }
    let os_rel_txt = read_tpl_file("/etc/os-release");
    assert!(os_rel_txt.contains("ID=\"os\""), "os-release: {os_rel_txt}");
    assert!(
        os_rel_txt.contains("VERSION_ID=\"3\""),
        "os-release: {os_rel_txt}"
    );
    assert_eq!(read_tpl_file("/usr/lib/os-release"), os_rel_txt);
    let base_osr = base
        .entries
        .iter()
        .find(|e| e.path == "/usr/lib/os-release")
        .expect("Kind::Base image must emit /usr/lib/os-release so /usr mount does not shadow it");
    assert_eq!((base_osr.uid, base_osr.gid, base_osr.mode), (0, 0, 0o644));
    match &base_osr.node {
        os_image::Node::File { sha384, .. } => {
            let base_osr_txt = fs::read_to_string(root.join(format!("one/blobs/{sha384}"))).unwrap();
            assert_eq!(base_osr_txt, os_rel_txt);
        }
        other => panic!("expected regular file for base /usr/lib/os-release, got {other:?}"),
    }
    let default_bls_txt = read_tpl_file("/boot/loader/entries/os-local.conf");
    let default_bls = abi::boot::parse_bls_entry("os-local.conf", &default_bls_txt).unwrap();
    let default_bls_cmdline = default_bls.cmdline();
    let default_bls_tokens: Vec<&str> = default_bls_cmdline.split_whitespace().collect();
    assert!(
        default_bls_tokens.contains(&"ro") && !default_bls_tokens.contains(&"rw"),
        "default BLS entry must emit ro root: {default_bls_cmdline}"
    );

    // H2/C2/R2-B1 (#134): Generic packaged multi-root release kernel.json binds
    // kind=os.wasm.kernel (NEVER locking `root=cowfs:UUID=auto rw` via `os.wasm.uki`, which is
    // reserved for dedicated root-bound UKIs such as `--recovery`), sha384=client_kernel_sha384,
    // initramfs_sha384=release.initramfs, expected_root_sha384=release.root_template with
    // expected_root_kind=os.image.root_template.json.sha384, and its exact bytes hash to
    // release.kernel_descriptor_sha384.
    let id = one.trim();
    let kernel_bytes = fs::read(root.join(format!("one/releases/{id}/kernel.json"))).unwrap();
    assert_eq!(
        os_image::digest(&kernel_bytes),
        release.kernel_descriptor_sha384
    );
    let kernel_desc = abi::boot::parse_kernel_descriptor(&kernel_bytes).unwrap();
    assert!(!kernel_desc.is_uki());
    assert_eq!(kernel_desc.kind, abi::boot::KERNEL_KIND_KERNEL);
    assert_eq!(kernel_desc.sha384, release.loader.client_kernel_sha384);
    assert_eq!(
        kernel_desc.initramfs_sha384.as_deref(),
        Some(release.initramfs.as_str())
    );
    assert!(kernel_desc.default_cmdline.is_none());
    assert_eq!(
        kernel_desc.expected_root_sha384.as_deref(),
        Some(release.root_template.as_str())
    );
    assert_eq!(
        kernel_desc.expected_root_kind.as_deref(),
        Some(abi::boot::EXPECTED_ROOT_KIND_ROOT_TEMPLATE)
    );
    // F1 / H2: initramfs.json binds kind=os.wasm.initramfs, architecture=wasm32,
    // sha384=release.initramfs, and its exact bytes hash to release.initramfs_descriptor_sha384.
    let initramfs_desc_bytes =
        fs::read(root.join(format!("one/releases/{id}/initramfs.json"))).unwrap();
    assert_eq!(
        os_image::digest(&initramfs_desc_bytes),
        release.initramfs_descriptor_sha384
    );
    let initramfs_desc = abi::boot::parse_kernel_descriptor(&initramfs_desc_bytes).unwrap();
    assert_eq!(initramfs_desc.kind, "os.wasm.initramfs");
    assert_eq!(initramfs_desc.architecture, "wasm32");
    assert_eq!(initramfs_desc.sha384, release.initramfs);
    let tpl_initrd = root_tpl
        .entries
        .iter()
        .find(|e| e.path == abi::boot::BOOT_DEFAULT_INITRD_PATH)
        .unwrap();
    if let os_image::Node::File { sha384, .. } = &tpl_initrd.node {
        let initrd_raw = fs::read(root.join(format!("one/blobs/{sha384}"))).unwrap();
        let initrd_desc = abi::boot::parse_kernel_descriptor(&initrd_raw).unwrap();
        assert_eq!(initrd_desc.kind, "os.wasm.initramfs");
        assert_eq!(initrd_desc.sha384, release.initramfs);
    } else {
        panic!("expected file node for initramfs descriptor in root_template");
    }

    // Test-only keys; v4 dual signing requires both ML-DSA-87 and SLH-DSA-SHA2-256s release keys,
    // and creating a fresh rotatable anchor requires both root roles.
    fs::write(root.join("test-seed"), [17; 32]).unwrap();
    run(
        root,
        &[
            "keygen",
            "--alg",
            "slh-dsa-sha2-256s",
            "--out",
            "test-slh.key",
        ],
        true,
    );
    let rel_slh_sk: [u8; 128] = fs::read(root.join("test-slh.key"))
        .unwrap()
        .try_into()
        .unwrap();
    run(
        root,
        &["keygen", "--alg", "ml-dsa-87", "--out", "root-ml.key"],
        true,
    );
    run(
        root,
        &[
            "keygen",
            "--alg",
            "slh-dsa-sha2-256s",
            "--out",
            "root-slh.key",
        ],
        true,
    );
    // Omitting --slh-key-file MUST fail (no single-sig v3 fallback).
    run(
        root,
        &[
            "sign",
            "--bundle",
            "one",
            "--key-file",
            "test-seed",
            "--root-mldsa-key-file",
            "root-ml.key",
            "--root-slh-key-file",
            "root-slh.key",
        ],
        false,
    );
    let sign_out = run(
        root,
        &[
            "sign",
            "--bundle",
            "one",
            "--key-file",
            "test-seed",
            "--slh-key-file",
            "test-slh.key",
            "--root-mldsa-key-file",
            "root-ml.key",
            "--root-slh-key-file",
            "root-slh.key",
        ],
        true,
    );
    assert!(sign_out.contains("OS_IMAGE_TRUST_SHA384="));
    // Offline verification with public trust succeeds cleanly.
    run(
        root,
        &["verify", "--bundle", "one", "--trust", "one/publisher.json"],
        true,
    );
    // Legacy single-sig os.signature payload in release signature.json MUST fail closed!
    let rsig_path = root.join(format!("one/releases/{id}/signature.json"));
    let orig_rsig = fs::read(&rsig_path).unwrap();
    let single_rsig = serde_json::to_vec(
        &os_image::sign_mldsa87(
            os_image::SIGNING_DOMAIN_RELEASE_V4,
            &release_bytes,
            &[17; 32],
        )
        .unwrap(),
    )
    .unwrap();
    fs::write(&rsig_path, &single_rsig).unwrap();
    run(
        root,
        &["verify", "--bundle", "one", "--trust", "one/publisher.json"],
        false,
    );
    fs::write(&rsig_path, orig_rsig).unwrap();

    // Tampering kernel.sig fails signed verification.
    let ksig_path = root.join(format!("one/releases/{id}/kernel.sig"));
    let orig_ksig = fs::read(&ksig_path).unwrap();
    fs::write(&ksig_path, b"{}").unwrap();
    run(
        root,
        &["verify", "--bundle", "one", "--trust", "one/publisher.json"],
        false,
    );
    fs::write(&ksig_path, &orig_ksig).unwrap();

    // H2: Replacing kernel.json with a validly dual-signed descriptor for a DIFFERENT release/initramfs
    // must fail verification because of release.kernel_descriptor_sha384 and digest binding!
    let kjson_path = root.join(format!("one/releases/{id}/kernel.json"));
    let orig_kjson = fs::read(&kjson_path).unwrap();
    let alt_kernel = serde_json::to_vec(&abi::boot::default_uki_descriptor(
        "3.0.0-os",
        &release.loader.client_kernel_sha384,
        &os_image::digest(b"transplanted-initramfs"),
        kernel_desc.default_cmdline.as_deref(),
        Some(&release.root_template),
    ))
    .unwrap();
    let alt_ksig = serde_json::to_vec(
        &os_image::sign_dual_v4(
            os_image::SIGNING_DOMAIN_KERNEL_V4,
            &alt_kernel,
            &[17; 32],
            &rel_slh_sk,
        )
        .unwrap(),
    )
    .unwrap();
    fs::write(&kjson_path, &alt_kernel).unwrap();
    fs::write(&ksig_path, &alt_ksig).unwrap();
    run(
        root,
        &["verify", "--bundle", "one", "--trust", "one/publisher.json"],
        false,
    );
    fs::write(&kjson_path, orig_kjson).unwrap();
    fs::write(&ksig_path, &orig_ksig).unwrap();

    // F1 / H2: Tampering initramfs.sig or replacing initramfs.json with a validly dual-signed
    // descriptor for a different initramfs or kernel kind fails verification!
    let isig_path = root.join(format!("one/releases/{id}/initramfs.sig"));
    let ijson_path = root.join(format!("one/releases/{id}/initramfs.json"));
    let orig_isig = fs::read(&isig_path).unwrap();
    let orig_ijson = fs::read(&ijson_path).unwrap();
    fs::write(&isig_path, b"{}").unwrap();
    run(
        root,
        &["verify", "--bundle", "one", "--trust", "one/publisher.json"],
        false,
    );
    let alt_initrd = serde_json::to_vec(&abi::boot::default_initramfs_descriptor_with_digest(
        "3.0.0-os",
        &os_image::digest(b"transplanted-initramfs"),
    ))
    .unwrap();
    let alt_isig = serde_json::to_vec(
        &os_image::sign_dual_v4(
            os_image::SIGNING_DOMAIN_KERNEL_V4,
            &alt_initrd,
            &[17; 32],
            &rel_slh_sk,
        )
        .unwrap(),
    )
    .unwrap();
    fs::write(&ijson_path, &alt_initrd).unwrap();
    fs::write(&isig_path, &alt_isig).unwrap();
    run(
        root,
        &["verify", "--bundle", "one", "--trust", "one/publisher.json"],
        false,
    );
    // Swapping validly signed kernel.json + kernel.sig into initramfs.{json,sig} fails closed.
    fs::write(&ijson_path, &kernel_bytes).unwrap();
    fs::write(&isig_path, fs::read(&ksig_path).unwrap()).unwrap();
    run(
        root,
        &["verify", "--bundle", "one", "--trust", "one/publisher.json"],
        false,
    );
    fs::write(&ijson_path, orig_ijson).unwrap();
    fs::write(&isig_path, orig_isig).unwrap();
    run(
        root,
        &["verify", "--bundle", "one", "--trust", "one/publisher.json"],
        true,
    );

    // Tampering a boot asset fails offline verification.
    fs::write(
        root.join(format!("one/releases/{id}/assets/index.html")),
        b"tampered",
    )
    .unwrap();
    run(
        root,
        &["verify", "--bundle", "one", "--trust", "one/publisher.json"],
        false,
    );
    // Tampering a single byte in the second chunk of a multi-chunk blob fails verification.
    if let os_image::Node::File { sha384, .. } = &util_entry.node {
        let blob_path = root.join(format!("two/blobs/{sha384}"));
        let mut blob_bytes = fs::read(&blob_path).unwrap();
        let last = blob_bytes.len() - 1;
        blob_bytes[last] ^= 0x01;
        fs::write(&blob_path, &blob_bytes).unwrap();
        run(
            root,
            &["verify", "--bundle", "two", "--unsigned-development"],
            false,
        );
        // Restore and confirm unsigned verification passes again.
        blob_bytes[last] ^= 0x01;
        fs::write(&blob_path, &blob_bytes).unwrap();
    }
    run(root, &["verify", "--bundle", "two"], false);
    run(
        root,
        &["verify", "--bundle", "two", "--unsigned-development"],
        true,
    );
}

#[test]
fn extension_composition_preserves_configuration_and_rejects_collisions() {
    let temp = Directory::new();
    let root = &temp.0;
    assets(root);
    fs::create_dir_all(root.join("config/etc/example")).unwrap();
    fs::write(
        root.join("config/etc/example/options.json"),
        b"{\"enabled\":true}",
    )
    .unwrap();
    run(
        root,
        &[
            "image",
            "--root",
            "config",
            "--kind",
            "confext",
            "--out",
            "config-package",
        ],
        true,
    );
    run(
        root,
        &[
            "boot",
            "--assets",
            "dist",
            "--out",
            "bundle",
            "--confext",
            "config-package",
        ],
        true,
    );
    run(
        root,
        &["verify", "--bundle", "bundle", "--unsigned-development"],
        true,
    );
    fs::write(root.join("config/etc/passwd"), b"root::0:0::/:/bin/sh").unwrap();
    run(
        root,
        &[
            "image",
            "--root",
            "config",
            "--kind",
            "confext",
            "--out",
            "bad-config",
        ],
        false,
    );
    fs::create_dir_all(root.join("extra/usr/bin")).unwrap();
    fs::write(root.join("extra/usr/bin/init"), b"conflict").unwrap();
    run(
        root,
        &[
            "image",
            "--root",
            "extra",
            "--kind",
            "sysext",
            "--out",
            "extra-package",
        ],
        true,
    );
    run(
        root,
        &[
            "boot",
            "--assets",
            "dist",
            "--out",
            "bad-bundle",
            "--sysext",
            "extra-package",
        ],
        false,
    );
}

#[test]
fn failed_update_does_not_replace_current_release() {
    let temp = Directory::new();
    let root = &temp.0;
    assets(root);
    let id = run(root, &["boot", "--assets", "dist", "--out", "bundle"], true);
    let before = fs::read(root.join("bundle/release.json")).unwrap();
    fs::remove_file(root.join("dist/usr/bin/init.wasm")).unwrap();
    run(
        root,
        &["boot", "--assets", "dist", "--out", "bundle"],
        false,
    );
    assert_eq!(before, fs::read(root.join("bundle/release.json")).unwrap());
    assert!(
        root.join(format!("bundle/releases/{}/assets/index.html", id.trim()))
            .exists()
    );
    run(
        root,
        &["verify", "--bundle", "bundle", "--unsigned-development"],
        true,
    );
}

#[test]
fn verifier_rejects_v1_manifests_and_incomplete_initramfs() {
    let temp = Directory::new();
    let root = &temp.0;
    assets(root);
    run(root, &["boot", "--assets", "dist", "--out", "bundle"], true);

    // Replace release.json with v1 and v2 manifests -> both rejected (pure-PQC v3 only).
    let orig_rel = fs::read(root.join("bundle/release.json")).unwrap();
    for legacy_ver in [1u32, 2u32] {
        let mut legacy: serde_json::Value = serde_json::from_slice(&orig_rel).unwrap();
        legacy["version"] = serde_json::json!(legacy_ver);
        fs::write(
            root.join("bundle/release.json"),
            serde_json::to_vec(&legacy).unwrap(),
        )
        .unwrap();
        run(
            root,
            &["verify", "--bundle", "bundle", "--unsigned-development"],
            false,
        );
    }

    // Build an incomplete initramfs missing /bin/cowfsck -> rejected by xtask image.
    fs::create_dir_all(root.join("bad-initramfs/bin")).unwrap();
    fs::write(root.join("bad-initramfs/init"), b"\0asm\x01\0\0\0").unwrap();
    fs::write(root.join("bad-initramfs/bin/sh"), b"\0asm\x01\0\0\0").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(
            root.join("bad-initramfs/init"),
            fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        fs::set_permissions(
            root.join("bad-initramfs/bin/sh"),
            fs::Permissions::from_mode(0o755),
        )
        .unwrap();
    }
    run(
        root,
        &[
            "image",
            "--root",
            "bad-initramfs",
            "--kind",
            "initramfs",
            "--out",
            "bad-initramfs-out",
        ],
        false,
    );
}

#[cfg(unix)]
#[test]
fn host_modes_are_normalized_deterministically_across_umask_and_sgid() {
    use std::os::unix::fs::PermissionsExt;

    let temp = Directory::new();
    let root = &temp.0;

    // Tree 1: standard 0o755 dirs, 0o644 regular file, 0o755 executable.
    fs::create_dir_all(root.join("t1/opt/tool/bin")).unwrap();
    fs::write(root.join("t1/opt/tool/data.txt"), b"hello").unwrap();
    fs::write(root.join("t1/opt/tool/bin/run"), b"\0asm\x01\0\0\0").unwrap();
    fs::set_permissions(root.join("t1/opt"), fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(root.join("t1/opt/tool"), fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(
        root.join("t1/opt/tool/bin"),
        fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    fs::set_permissions(
        root.join("t1/opt/tool/data.txt"),
        fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    fs::set_permissions(
        root.join("t1/opt/tool/bin/run"),
        fs::Permissions::from_mode(0o755),
    )
    .unwrap();

    // Tree 2: identical bytes, but host umask 0002 / SGID dir (0o2775) / group-writable (0o664) / setuid exec (0o4755).
    fs::create_dir_all(root.join("t2/opt/tool/bin")).unwrap();
    fs::write(root.join("t2/opt/tool/data.txt"), b"hello").unwrap();
    fs::write(root.join("t2/opt/tool/bin/run"), b"\0asm\x01\0\0\0").unwrap();
    fs::set_permissions(root.join("t2/opt"), fs::Permissions::from_mode(0o2755)).unwrap();
    fs::set_permissions(root.join("t2/opt/tool"), fs::Permissions::from_mode(0o2775)).unwrap();
    fs::set_permissions(
        root.join("t2/opt/tool/bin"),
        fs::Permissions::from_mode(0o775),
    )
    .unwrap();
    fs::set_permissions(
        root.join("t2/opt/tool/data.txt"),
        fs::Permissions::from_mode(0o664),
    )
    .unwrap();
    fs::set_permissions(
        root.join("t2/opt/tool/bin/run"),
        fs::Permissions::from_mode(0o4755),
    )
    .unwrap();

    let id1 = run(
        root,
        &[
            "image", "--root", "t1", "--kind", "sysext", "--out", "out1", "--name", "det",
        ],
        true,
    );
    let id2 = run(
        root,
        &[
            "image", "--root", "t2", "--kind", "sysext", "--out", "out2", "--name", "det",
        ],
        true,
    );
    assert_eq!(
        id1, id2,
        "manifest digests must be deterministic across host umask/SGID/SUID"
    );

    let manifest =
        os_image::Image::parse(&fs::read(root.join("out2/manifest.json")).unwrap()).unwrap();
    let mode_of = |p: &str| manifest.entries.iter().find(|e| e.path == p).unwrap().mode;
    assert_eq!(mode_of("/opt"), 0o755);
    assert_eq!(mode_of("/opt/tool"), 0o755);
    assert_eq!(mode_of("/opt/tool/bin"), 0o755);
    assert_eq!(mode_of("/opt/tool/data.txt"), 0o644);
    assert_eq!(mode_of("/opt/tool/bin/run"), 0o755);
}

#[test]
fn boot_packaging_fails_closed_when_early_init_wasm_is_absent() {
    let temp = Directory::new();
    let root = &temp.0;
    fs::create_dir_all(root.join("dist/usr/bin")).unwrap();
    let mut files = std::collections::BTreeMap::new();
    for bin in ["coreutils", "utilities", "dash", "supervise", "init"] {
        let bytes = b"\0asm\x01\0\0\0stage2";
        fs::write(root.join(format!("dist/usr/bin/{bin}.wasm")), bytes).unwrap();
        files.insert(format!("usr/bin/{bin}.wasm"), os_image::digest(bytes));
    }
    for (name, bytes) in [
        ("index.html", b"<html>OS</html>".as_slice()),
        ("client-kernel.js", b"// client-kernel".as_slice()),
        ("client_kernel_bg.wasm", b"\0asm\x01\0\0\0".as_slice()),
    ] {
        fs::write(root.join("dist").join(name), bytes).unwrap();
        files.insert(name.into(), os_image::digest(bytes));
    }
    fs::write(
        root.join("dist/build-provenance.json"),
        serde_json::to_vec(&serde_json::json!({
            "format": "os.build",
            "version": 1,
            "inputs": { "fixture": "missing early_init" },
            "files": files
        }))
        .unwrap(),
    )
    .unwrap();

    run(
        root,
        &["boot", "--assets", "dist", "--out", "bundle"],
        false,
    );
    assert!(!root.join("bundle/release.json").exists());
}

#[test]
fn boot_packaging_emits_release_seq_and_rejects_unrecorded_stale_files() {
    let temp = Directory::new();
    let root = &temp.0;
    assets(root);

    // WEB-R2-P2-06: `--release-seq` is written into release manifest before hashing & signing.
    let id_seq = run(
        root,
        &[
            "boot",
            "--assets",
            "dist",
            "--out",
            "bundle-seq",
            "--release-seq",
            "42",
        ],
        true,
    );
    let release_bytes = fs::read(root.join("bundle-seq/release.json")).unwrap();
    let release = os_image::Release::parse(&release_bytes).unwrap();
    assert_eq!(release.release_seq, Some(42));
    assert_eq!(os_image::digest(&release_bytes), id_seq.trim());

    fs::write(root.join("test-seed"), [23; 32]).unwrap();
    run(
        root,
        &[
            "keygen",
            "--alg",
            "slh-dsa-sha2-256s",
            "--out",
            "seq-rel-slh.key",
        ],
        true,
    );
    run(
        root,
        &["keygen", "--alg", "ml-dsa-87", "--out", "seq-root-ml.key"],
        true,
    );
    run(
        root,
        &[
            "keygen",
            "--alg",
            "slh-dsa-sha2-256s",
            "--out",
            "seq-root-slh.key",
        ],
        true,
    );
    run(
        root,
        &[
            "sign",
            "--bundle",
            "bundle-seq",
            "--key-file",
            "test-seed",
            "--slh-key-file",
            "seq-rel-slh.key",
            "--root-mldsa-key-file",
            "seq-root-ml.key",
            "--root-slh-key-file",
            "seq-root-slh.key",
        ],
        true,
    );
    run(
        root,
        &[
            "verify",
            "--bundle",
            "bundle-seq",
            "--trust",
            "bundle-seq/publisher.json",
        ],
        true,
    );

    // Invalid `--release-seq` is rejected cleanly.
    run(
        root,
        &[
            "boot",
            "--assets",
            "dist",
            "--out",
            "bundle-bad-seq",
            "--release-seq",
            "not-a-number",
        ],
        false,
    );

    // WEB-R2-P1-12: extra unrecorded stale file in dist/ must refuse packaging.
    fs::write(root.join("dist/stale-retired.js"), b"// retired").unwrap();
    run(
        root,
        &["boot", "--assets", "dist", "--out", "bundle-stale"],
        false,
    );
    assert!(!root.join("bundle-stale/release.json").exists());
}

#[test]
fn build_refuses_non_empty_unowned_out_dir_and_preserves_caller_files() {
    let temp = Directory::new();
    let root = &temp.0;
    let user_dir = root.join("caller-data");
    fs::create_dir_all(&user_dir).unwrap();
    let keep = user_dir.join("keep.txt");
    fs::write(&keep, b"precious caller data").unwrap();

    run(
        root,
        &["build", "--out-dir", user_dir.to_str().unwrap()],
        false,
    );
    assert_eq!(
        fs::read(&keep).unwrap(),
        b"precious caller data",
        "unowned custom --out-dir must never be wiped"
    );
}

#[test]
fn keygen_sign_and_dual_signed_trust_rotation_roundtrip() {
    let temp = Directory::new();
    let root = &temp.0;
    assets(root);

    // 1. Keygen ML-DSA-87 (32-byte seed) and SLH-DSA-SHA2-256s (128-byte raw secret key).
    let rel_meta: serde_json::Value = serde_json::from_str(&run(
        root,
        &["keygen", "--alg", "ml-dsa-87", "--out", "rel.key"],
        true,
    ))
    .unwrap();
    assert_eq!(rel_meta["alg"], "ml-dsa-87");
    assert_eq!(rel_meta["key"].as_str().unwrap().len(), 96);
    assert_eq!(fs::read(root.join("rel.key")).unwrap().len(), 32);

    run(
        root,
        &[
            "keygen",
            "--alg",
            "slh-dsa-sha2-256s",
            "--out",
            "rel-slh.key",
        ],
        true,
    );
    run(
        root,
        &["keygen", "--alg", "ml-dsa-87", "--out", "root-mldsa.key"],
        true,
    );
    let slh_meta: serde_json::Value = serde_json::from_str(&run(
        root,
        &[
            "keygen",
            "--alg",
            "slh-dsa-sha2-256s",
            "--out",
            "root-slh.key",
        ],
        true,
    ))
    .unwrap();
    assert_eq!(slh_meta["alg"], "slh-dsa-sha2-256s");
    assert_eq!(slh_meta["key"].as_str().unwrap().len(), 96);
    assert_eq!(fs::read(root.join("root-slh.key")).unwrap().len(), 128);

    // 2. Assemble sequenced bundle (release_seq = 1) and sign with both root keys embedded in publisher.json.
    run(
        root,
        &[
            "boot",
            "--assets",
            "dist",
            "--out",
            "bundle",
            "--release-seq",
            "1",
        ],
        true,
    );
    // H1: unsequenced bundle cannot be signed/verified when min_release_seq > 0!
    run(
        root,
        &["boot", "--assets", "dist", "--out", "bundle-unseq"],
        true,
    );
    run(
        root,
        &[
            "sign",
            "--bundle",
            "bundle-unseq",
            "--key-file",
            "rel.key",
            "--slh-key-file",
            "rel-slh.key",
            "--root-mldsa-key-file",
            "root-mldsa.key",
            "--root-slh-key-file",
            "root-slh.key",
            "--min-release-seq",
            "1",
        ],
        false,
    );
    run(
        root,
        &[
            "sign",
            "--bundle",
            "bundle",
            "--key-file",
            "rel.key",
            "--slh-key-file",
            "rel-slh.key",
            "--root-mldsa-key-file",
            "root-mldsa.key",
            "--root-slh-key-file",
            "root-slh.key",
            "--min-release-seq",
            "1",
        ],
        true,
    );
    run(
        root,
        &[
            "verify",
            "--bundle",
            "bundle",
            "--trust",
            "bundle/publisher.json",
        ],
        true,
    );

    // 3. Construct epoch 2 Trust v3 (min_release_seq = 2, SAME release key!) and dual-sign rotation
    //    via `xtask rotate --bundle` + `--out-payload`/`--out-sig`.
    let current_bytes = fs::read(root.join("bundle/publisher.json")).unwrap();
    let mut next_trust = os_image::Trust::parse(&current_bytes).unwrap();
    next_trust.epoch = 2;
    next_trust.min_release_seq = 2;
    let next_bytes = serde_json::to_vec(&next_trust).unwrap();
    fs::write(root.join("next-trust.json"), &next_bytes).unwrap();

    let rot_out: serde_json::Value = serde_json::from_str(&run(
        root,
        &[
            "rotate",
            "--current-trust",
            "bundle/publisher.json",
            "--next-trust",
            "next-trust.json",
            "--root-mldsa-key-file",
            "root-mldsa.key",
            "--root-slh-key-file",
            "root-slh.key",
            "--bundle",
            "bundle",
            "--out-payload",
            "trust-rotation.json",
            "--out-sig",
            "trust-rotation.sig",
        ],
        true,
    ))
    .unwrap();
    assert_eq!(rot_out["epoch"], 2);
    assert_eq!(rot_out["min_release_seq"], 2);
    assert_eq!(rot_out["next_trust_sha384"], os_image::sha384_hex(&next_bytes));

    // H1: Raising min_release_seq to 2 with the SAME publisher key retires release_seq = 1!
    run(
        root,
        &[
            "verify",
            "--bundle",
            "bundle",
            "--trust",
            "next-trust.json",
        ],
        false,
    );

    let payload_bytes = fs::read(root.join("trust-rotation.json")).unwrap();
    let sig_bytes = fs::read(root.join("trust-rotation.sig")).unwrap();
    let (decoded_next_raw, decoded_next) =
        os_image::Trust::verify_rotation(&current_bytes, &payload_bytes, &sig_bytes).unwrap();
    assert_eq!(decoded_next_raw, next_bytes);
    assert_eq!(decoded_next.epoch, 2);
    assert_eq!(decoded_next.min_release_seq, 2);

    // H4: `xtask rotate --bundle` writes `trust-rotations.json` and appends epoch 2 -> 3 cleanly.
    let rots1 = os_image::parse_trust_rotations(
        &fs::read(root.join("bundle/trust-rotations.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(rots1.len(), 1);
    assert_eq!(rots1[0].payload_b64, os_image::b64url_encode(&payload_bytes));

    let mut epoch3_trust = next_trust.clone();
    epoch3_trust.epoch = 3;
    epoch3_trust.min_release_seq = 3;
    let epoch3_bytes = serde_json::to_vec(&epoch3_trust).unwrap();
    fs::write(root.join("epoch3-trust.json"), &epoch3_bytes).unwrap();
    run(
        root,
        &[
            "rotate",
            "--current-trust",
            "next-trust.json",
            "--next-trust",
            "epoch3-trust.json",
            "--root-mldsa-key-file",
            "root-mldsa.key",
            "--root-slh-key-file",
            "root-slh.key",
            "--bundle",
            "bundle",
        ],
        true,
    );
    let rots2 = os_image::parse_trust_rotations(
        &fs::read(root.join("bundle/trust-rotations.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(rots2.len(), 2);
    // Re-running the same last rotation is idempotent (no duplicate entry).
    run(
        root,
        &[
            "rotate",
            "--current-trust",
            "next-trust.json",
            "--next-trust",
            "epoch3-trust.json",
            "--root-mldsa-key-file",
            "root-mldsa.key",
            "--root-slh-key-file",
            "root-slh.key",
            "--bundle",
            "bundle",
        ],
        true,
    );
    let rots2_again = os_image::parse_trust_rotations(
        &fs::read(root.join("bundle/trust-rotations.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(rots2_again.len(), 2);
}

#[test]
fn sign_requires_rotatable_roots_and_supports_trust_in_preserving_state() {
    let temp = Directory::new();
    let root = &temp.0;
    assets(root);
    run(
        root,
        &[
            "boot",
            "--assets",
            "dist",
            "--out",
            "bundle",
            "--release-seq",
            "5",
        ],
        true,
    );
    run(
        root,
        &["keygen", "--alg", "ml-dsa-87", "--out", "rel1.key"],
        true,
    );
    run(
        root,
        &[
            "keygen",
            "--alg",
            "slh-dsa-sha2-256s",
            "--out",
            "rel1-slh.key",
        ],
        true,
    );
    run(
        root,
        &["keygen", "--alg", "ml-dsa-87", "--out", "rel2.key"],
        true,
    );
    run(
        root,
        &[
            "keygen",
            "--alg",
            "slh-dsa-sha2-256s",
            "--out",
            "rel2-slh.key",
        ],
        true,
    );
    run(
        root,
        &["keygen", "--alg", "ml-dsa-87", "--out", "root-ml.key"],
        true,
    );
    run(
        root,
        &[
            "keygen",
            "--alg",
            "slh-dsa-sha2-256s",
            "--out",
            "root-slh.key",
        ],
        true,
    );

    // H6: Fresh anchor creation MUST refuse omitting either root role (or --slh-key-file).
    run(
        root,
        &[
            "sign",
            "--bundle",
            "bundle",
            "--key-file",
            "rel1.key",
            "--slh-key-file",
            "rel1-slh.key",
        ],
        false,
    );
    run(
        root,
        &[
            "sign",
            "--bundle",
            "bundle",
            "--key-file",
            "rel1.key",
            "--slh-key-file",
            "rel1-slh.key",
            "--root-mldsa-key-file",
            "root-ml.key",
        ],
        false,
    );
    run(
        root,
        &[
            "sign",
            "--bundle",
            "bundle",
            "--key-file",
            "rel1.key",
            "--slh-key-file",
            "rel1-slh.key",
            "--root-slh-key-file",
            "root-slh.key",
        ],
        false,
    );

    // Provision a public epoch-4 trust bundle with a revoked key and min_release_seq=4.
    let rel1_seed: [u8; 32] = fs::read(root.join("rel1.key")).unwrap().try_into().unwrap();
    let rel1_pk = os_image::mldsa87_public_key_from_seed(&rel1_seed);
    let rel1_slh_sk: [u8; 128] = fs::read(root.join("rel1-slh.key"))
        .unwrap()
        .try_into()
        .unwrap();
    let rel1_slh_pk = os_image::slh_dsa_public_key_from_secret(&rel1_slh_sk).unwrap();
    let root_ml_seed: [u8; 32] = fs::read(root.join("root-ml.key"))
        .unwrap()
        .try_into()
        .unwrap();
    let root_ml_pk = os_image::mldsa87_public_key_from_seed(&root_ml_seed);
    let root_slh_sk: [u8; 128] = fs::read(root.join("root-slh.key"))
        .unwrap()
        .try_into()
        .unwrap();
    let root_slh_pk = os_image::slh_dsa_public_key_from_secret(&root_slh_sk).unwrap();

    let mut base_trust = os_image::Trust {
        epoch: 4,
        min_release_seq: 4,
        ..os_image::Trust::default()
    };
    let rel1_id = base_trust.add_release_key(&rel1_pk).unwrap();
    let rel1_slh_id = base_trust.add_release_slh_key(&rel1_slh_pk).unwrap();
    let root_ml_id = base_trust.add_root_mldsa_key(&root_ml_pk).unwrap();
    let root_slh_id = base_trust.add_root_slh_key(&root_slh_pk).unwrap();
    let revoked_id = os_image::digest(b"old-compromised-key");
    base_trust.revoked.insert(revoked_id.clone());
    // Use distinctive pretty-printed formatting + trailing newline to verify exact raw-byte preservation.
    let mut public_trust_bytes = serde_json::to_vec_pretty(&base_trust).unwrap();
    public_trust_bytes.push(b'\n');
    fs::write(root.join("public-trust.json"), &public_trust_bytes).unwrap();

    // H6: `--trust-in` is strictly read-only — signing with a dual keypair ALREADY provisioned in
    // `trust.release_keys` + `trust.release_slh_keys` succeeds and copies exact raw bytes untouched.
    run(
        root,
        &[
            "sign",
            "--bundle",
            "bundle",
            "--key-file",
            "rel1.key",
            "--slh-key-file",
            "rel1-slh.key",
            "--trust-in",
            "public-trust.json",
        ],
        true,
    );
    let published_bytes = fs::read(root.join("bundle/publisher.json")).unwrap();
    assert_eq!(
        published_bytes, public_trust_bytes,
        "--trust-in must copy exact raw trust bytes untouched to bundle/publisher.json"
    );
    let out_trust = os_image::Trust::parse(&published_bytes).unwrap();
    assert_eq!(out_trust.epoch, 4);
    assert_eq!(out_trust.min_release_seq, 4);
    assert!(out_trust.root_mldsa_keys.contains_key(&root_ml_id));
    assert!(out_trust.root_slh_keys.contains_key(&root_slh_id));
    assert!(out_trust.revoked.contains(&revoked_id));
    assert!(out_trust.release_keys.contains_key(&rel1_id));
    assert!(out_trust.release_slh_keys.contains_key(&rel1_slh_id));
    assert_eq!(out_trust.release_keys.len(), 1);
    run(
        root,
        &[
            "verify",
            "--bundle",
            "bundle",
            "--trust",
            "public-trust.json",
        ],
        true,
    );

    // H6: Signing with a key NOT already in `--trust-in` release_keys MUST be rejected (no same-epoch mutation).
    run(
        root,
        &[
            "sign",
            "--bundle",
            "bundle",
            "--key-file",
            "rel2.key",
            "--slh-key-file",
            "rel2-slh.key",
            "--trust-in",
            "public-trust.json",
        ],
        false,
    );

    // H6: Combining `--trust-in` with `--min-release-seq`, `--root-mldsa-key-file`, or `--root-slh-key-file`
    // MUST be rejected (key/floor updates go strictly via `xtask rotate`).
    for extra in [
        &["--min-release-seq", "3"][..],
        &["--min-release-seq", "4"][..],
        &["--min-release-seq", "5"][..],
        &["--root-mldsa-key-file", "root-ml.key"][..],
        &["--root-slh-key-file", "root-slh.key"][..],
    ] {
        let mut args = vec![
            "sign",
            "--bundle",
            "bundle",
            "--key-file",
            "rel1.key",
            "--slh-key-file",
            "rel1-slh.key",
            "--trust-in",
            "public-trust.json",
        ];
        args.extend_from_slice(extra);
        run(root, &args, false);
    }

    // Signing with a key already revoked in --trust-in is rejected.
    let mut revoked_trust = base_trust.clone();
    revoked_trust.revoked.insert(rel1_id);
    fs::write(
        root.join("revoked-trust.json"),
        serde_json::to_vec(&revoked_trust).unwrap(),
    )
    .unwrap();
    run(
        root,
        &[
            "sign",
            "--bundle",
            "bundle",
            "--key-file",
            "rel1.key",
            "--slh-key-file",
            "rel1-slh.key",
            "--trust-in",
            "revoked-trust.json",
        ],
        false,
    );

    // Unrotatable --trust-in (missing SLH root) is rejected.
    let mut unrotatable = base_trust.clone();
    unrotatable.root_slh_keys.clear();
    fs::write(
        root.join("unrotatable.json"),
        serde_json::to_vec(&unrotatable).unwrap(),
    )
    .unwrap();
    run(
        root,
        &[
            "sign",
            "--bundle",
            "bundle",
            "--key-file",
            "rel1.key",
            "--slh-key-file",
            "rel1-slh.key",
            "--trust-in",
            "unrotatable.json",
        ],
        false,
    );

    // Adding rel2 properly via epoch-5 `xtask rotate` allows read-only `--trust-in` signing with rel2.
    let rel2_seed: [u8; 32] = fs::read(root.join("rel2.key")).unwrap().try_into().unwrap();
    let rel2_pk = os_image::mldsa87_public_key_from_seed(&rel2_seed);
    let rel2_slh_sk: [u8; 128] = fs::read(root.join("rel2-slh.key"))
        .unwrap()
        .try_into()
        .unwrap();
    let rel2_slh_pk = os_image::slh_dsa_public_key_from_secret(&rel2_slh_sk).unwrap();
    let mut epoch5_trust = base_trust;
    epoch5_trust.epoch = 5;
    epoch5_trust.min_release_seq = 5;
    epoch5_trust.add_release_key(&rel2_pk).unwrap();
    epoch5_trust.add_release_slh_key(&rel2_slh_pk).unwrap();
    let mut epoch5_bytes = serde_json::to_vec_pretty(&epoch5_trust).unwrap();
    epoch5_bytes.push(b'\n');
    fs::write(root.join("epoch5-trust.json"), &epoch5_bytes).unwrap();
    run(
        root,
        &[
            "rotate",
            "--current-trust",
            "public-trust.json",
            "--next-trust",
            "epoch5-trust.json",
            "--root-mldsa-key-file",
            "root-ml.key",
            "--root-slh-key-file",
            "root-slh.key",
            "--bundle",
            "bundle",
        ],
        true,
    );
    run(
        root,
        &[
            "sign",
            "--bundle",
            "bundle",
            "--key-file",
            "rel2.key",
            "--slh-key-file",
            "rel2-slh.key",
            "--trust-in",
            "epoch5-trust.json",
        ],
        true,
    );
    assert_eq!(
        fs::read(root.join("bundle/publisher.json")).unwrap(),
        epoch5_bytes
    );
    run(
        root,
        &[
            "verify",
            "--bundle",
            "bundle",
            "--trust",
            "epoch5-trust.json",
        ],
        true,
    );
}

#[test]
fn rotate_bundle_rejects_oversized_history_without_overwriting() {
    let temp = Directory::new();
    let root = &temp.0;
    run(
        root,
        &["keygen", "--alg", "ml-dsa-87", "--out", "rel.key"],
        true,
    );
    run(
        root,
        &["keygen", "--alg", "ml-dsa-87", "--out", "root-ml.key"],
        true,
    );
    run(
        root,
        &[
            "keygen",
            "--alg",
            "slh-dsa-sha2-256s",
            "--out",
            "root-slh.key",
        ],
        true,
    );

    let rel_seed: [u8; 32] = fs::read(root.join("rel.key")).unwrap().try_into().unwrap();
    let root_ml_seed: [u8; 32] = fs::read(root.join("root-ml.key"))
        .unwrap()
        .try_into()
        .unwrap();
    let root_slh_sk: [u8; 128] = fs::read(root.join("root-slh.key"))
        .unwrap()
        .try_into()
        .unwrap();

    let mut cur_trust = os_image::Trust {
        epoch: 2,
        min_release_seq: 1,
        ..os_image::Trust::default()
    };
    cur_trust
        .add_release_key(&os_image::mldsa87_public_key_from_seed(&rel_seed))
        .unwrap();
    cur_trust
        .add_root_mldsa_key(&os_image::mldsa87_public_key_from_seed(&root_ml_seed))
        .unwrap();
    cur_trust
        .add_root_slh_key(&os_image::slh_dsa_public_key_from_secret(&root_slh_sk).unwrap())
        .unwrap();
    let cur_bytes = serde_json::to_vec(&cur_trust).unwrap();
    fs::write(root.join("cur-trust.json"), &cur_bytes).unwrap();

    let mut next_trust = cur_trust.clone();
    next_trust.epoch = 3;
    next_trust.min_release_seq = 2;
    let next_bytes = serde_json::to_vec(&next_trust).unwrap();
    fs::write(root.join("next-trust.json"), &next_bytes).unwrap();

    // Seed bundle/trust-rotations.json right below MANIFEST_MAX so existing history parses cleanly
    // (head matches cur-trust.json), while appending the epoch 2 -> 3 rotation pushes it over 4 MiB.
    fs::create_dir_all(root.join("bundle")).unwrap();
    let stub_payload = serde_json::to_vec(&os_image::TrustRotation {
        format: "os.trust.rotation".into(),
        version: os_image::ROTATION_VERSION,
        epoch: 2,
        previous_trust_sha384: os_image::digest(b"epoch-1"),
        trust_b64: os_image::b64url_encode(&cur_bytes),
        min_delegation_revocation_seq: None,
        revoked_delegations: Vec::new(),
    })
    .unwrap();
    let stub_record = os_image::TrustRotationRecord {
        payload_b64: os_image::b64url_encode(&stub_payload),
        signature: os_image::RotationSignatures {
            format: "os.rotation-signatures".into(),
            version: os_image::ROTATION_VERSION,
            mldsa: os_image::Detached {
                format: "os.signature".into(),
                version: os_image::SIGNATURE_VERSION,
                alg: os_image::ALG_ML_DSA_87.into(),
                key: os_image::digest(b"root-ml"),
                signature: os_image::b64url_encode(&vec![0x11u8; os_image::ML_DSA_87_SIGNATURE_LEN]),
            },
            slh: os_image::Detached {
                format: "os.signature".into(),
                version: os_image::SIGNATURE_VERSION,
                alg: os_image::ALG_SLH_DSA_SHA2_256S.into(),
                key: os_image::digest(b"root-slh"),
                signature: os_image::b64url_encode(&vec![
                    0x22u8;
                    os_image::SLH_DSA_SHA2_256S_SIGNATURE_LEN
                ]),
            },
        },
    };
    let single_len = serde_json::to_vec(&vec![stub_record.clone()]).unwrap().len();
    let mut seeded = vec![stub_record.clone(); (os_image::MANIFEST_MAX / single_len) - 1];
    while serde_json::to_vec(&seeded).unwrap().len() + single_len <= os_image::MANIFEST_MAX {
        seeded.push(stub_record.clone());
    }
    let seeded_bytes = serde_json::to_vec(&seeded).unwrap();
    assert!(seeded_bytes.len() <= os_image::MANIFEST_MAX);
    fs::write(root.join("bundle/trust-rotations.json"), &seeded_bytes).unwrap();

    run(
        root,
        &[
            "rotate",
            "--current-trust",
            "cur-trust.json",
            "--next-trust",
            "next-trust.json",
            "--root-mldsa-key-file",
            "root-ml.key",
            "--root-slh-key-file",
            "root-slh.key",
            "--bundle",
            "bundle",
            "--out-payload",
            "rot.json",
            "--out-sig",
            "rot.sig",
        ],
        false,
    );
    assert_eq!(
        fs::read(root.join("bundle/trust-rotations.json")).unwrap(),
        seeded_bytes,
        "oversized rotation must leave existing trust-rotations.json untouched"
    );
    assert!(!root.join("rot.json").exists());
    assert!(!root.join("rot.sig").exists());
}

#[cfg(unix)]
#[test]
fn container_staging_requires_external_trust_and_stages_independent_anchor() {
    use std::os::unix::fs::PermissionsExt;

    let temp = Directory::new();
    let root = &temp.0;
    assets(root);
    run(
        root,
        &[
            "boot",
            "--assets",
            "dist",
            "--out",
            "bundle",
            "--release-seq",
            "1",
        ],
        true,
    );
    run(
        root,
        &["keygen", "--alg", "ml-dsa-87", "--out", "rel.key"],
        true,
    );
    run(
        root,
        &[
            "keygen",
            "--alg",
            "slh-dsa-sha2-256s",
            "--out",
            "rel-slh.key",
        ],
        true,
    );
    run(
        root,
        &["keygen", "--alg", "ml-dsa-87", "--out", "root-ml.key"],
        true,
    );
    run(
        root,
        &[
            "keygen",
            "--alg",
            "slh-dsa-sha2-256s",
            "--out",
            "root-slh.key",
        ],
        true,
    );
    run(
        root,
        &[
            "sign",
            "--bundle",
            "bundle",
            "--key-file",
            "rel.key",
            "--slh-key-file",
            "rel-slh.key",
            "--root-mldsa-key-file",
            "root-ml.key",
            "--root-slh-key-file",
            "root-slh.key",
        ],
        true,
    );

    // Dummy non-dynamic binary so `ldd` succeeds cleanly offline without building `os-native`.
    let dummy_bin = root.join("dummy-os-native");
    fs::write(&dummy_bin, b"#!/bin/sh\n").unwrap();
    fs::set_permissions(&dummy_bin, fs::Permissions::from_mode(0o755)).unwrap();

    // 1. Omitting --trust MUST fail (no fallback to candidate bundle/publisher.json).
    run(
        root,
        &[
            "container",
            "--bundle",
            "bundle",
            "--out",
            "stage-missing-trust",
            "--bin",
            "dummy-os-native",
        ],
        false,
    );

    // 2. Pointing --trust at candidate bundle/publisher.json or a symlink to it MUST fail.
    run(
        root,
        &[
            "container",
            "--bundle",
            "bundle",
            "--out",
            "stage-in-bundle",
            "--bin",
            "dummy-os-native",
            "--trust",
            "bundle/publisher.json",
        ],
        false,
    );
    std::os::unix::fs::symlink(
        root.join("bundle/publisher.json"),
        root.join("linked-publisher.json"),
    )
    .unwrap();
    run(
        root,
        &[
            "container",
            "--bundle",
            "bundle",
            "--out",
            "stage-symlink",
            "--bin",
            "dummy-os-native",
            "--trust",
            "linked-publisher.json",
        ],
        false,
    );

    // 3. Provisioning an external trust file outside the bundle succeeds and stages
    //    `/etc/os-trust/trust.json` outside `/bundle`, with Containerfile passing `--trust`.
    fs::copy(
        root.join("bundle/publisher.json"),
        root.join("external-trust.json"),
    )
    .unwrap();
    run(
        root,
        &[
            "container",
            "--bundle",
            "bundle",
            "--out",
            "stage-ok",
            "--bin",
            "dummy-os-native",
            "--trust",
            "external-trust.json",
        ],
        true,
    );
    let bundle_id = os_image::digest(&fs::read(root.join("bundle/release.json")).unwrap());
    assert_eq!(
        fs::read(root.join("stage-ok/rootfs/etc/os-trust/trust.json")).unwrap(),
        fs::read(root.join("external-trust.json")).unwrap()
    );
    assert!(
        root.join(format!("stage-ok/bundle/releases/{bundle_id}/initramfs.json"))
            .is_file()
    );
    assert!(
        root.join(format!("stage-ok/bundle/releases/{bundle_id}/initramfs.sig"))
            .is_file()
    );
    assert!(!root.join("stage-ok/bundle/publisher.json").exists());
    let containerfile = fs::read_to_string(root.join("stage-ok/Containerfile")).unwrap();
    assert!(containerfile.contains("\"--trust\", \"/etc/os-trust/trust.json\""));
}

#[test]
fn phase3_cold_root_delegation_uki_and_offline_recovery_media() {
    let temp = Directory::new();
    let root = &temp.0;
    assets(root);

    run(root, &["keygen", "--alg", "ml-dsa-87", "--out", "root-ml.key"], true);
    run(
        root,
        &["keygen", "--alg", "slh-dsa-sha2-256s", "--out", "root-slh.key"],
        true,
    );
    run(root, &["keygen", "--alg", "ml-dsa-87", "--out", "del-ml.key"], true);
    run(
        root,
        &["keygen", "--alg", "slh-dsa-sha2-256s", "--out", "del-slh.key"],
        true,
    );

    // 1. Disallowed scopes, non-root publisher, and invalid validity windows MUST fail.
    for bad_scope in ["private", "org", "public"] {
        run(
            root,
            &[
                "delegate",
                "--delegation-id",
                "del-bad-scope",
                "--publisher-key-id",
                "root-online-1",
                "--scope",
                bad_scope,
                "--delegate-mldsa-key-file",
                "del-ml.key",
                "--delegate-slh-key-file",
                "del-slh.key",
                "--root-mldsa-key-file",
                "root-ml.key",
                "--root-slh-key-file",
                "root-slh.key",
                "--not-before",
                "1000",
                "--expires-at",
                "2000",
                "--revocation-seq",
                "1",
                "--out",
                "bad.json",
            ],
            false,
        );
    }
    run(
        root,
        &[
            "delegate",
            "--delegation-id",
            "del-bad-pub",
            "--publisher-key-id",
            "root-online-1",
            "--publisher",
            "alice",
            "--delegate-mldsa-key-file",
            "del-ml.key",
            "--delegate-slh-key-file",
            "del-slh.key",
            "--root-mldsa-key-file",
            "root-ml.key",
            "--root-slh-key-file",
            "root-slh.key",
            "--not-before",
            "1000",
            "--expires-at",
            "2000",
            "--revocation-seq",
            "1",
            "--out",
            "bad.json",
        ],
        false,
    );
    run(
        root,
        &[
            "delegate",
            "--delegation-id",
            "del-bad-window",
            "--publisher-key-id",
            "root-online-1",
            "--delegate-mldsa-key-file",
            "del-ml.key",
            "--delegate-slh-key-file",
            "del-slh.key",
            "--root-mldsa-key-file",
            "root-ml.key",
            "--root-slh-key-file",
            "root-slh.key",
            "--not-before",
            "2000",
            "--expires-at",
            "2000",
            "--revocation-seq",
            "1",
            "--out",
            "bad.json",
        ],
        false,
    );

    // 2. Valid official_public cold-root delegation signs cleanly and verifies strictly within window.
    let del_out: serde_json::Value = serde_json::from_str(&run(
        root,
        &[
            "delegate",
            "--delegation-id",
            "del-official-1",
            "--publisher-key-id",
            "root-online-1",
            "--key-epoch",
            "1",
            "--delegate-mldsa-key-file",
            "del-ml.key",
            "--delegate-slh-key-file",
            "del-slh.key",
            "--root-mldsa-key-file",
            "root-ml.key",
            "--root-slh-key-file",
            "root-slh.key",
            "--not-before",
            "1000",
            "--expires-at",
            "2000",
            "--revocation-seq",
            "5",
            "--out",
            "delegation.json",
        ],
        true,
    ))
    .unwrap();
    assert_eq!(del_out["scope"], "official_public");
    assert_eq!(del_out["publisher"], "root");
    assert_eq!(del_out["revocation_seq"], 5);

    let signed_del =
        os_image::SignedColdRootDelegationV4::parse(&fs::read(root.join("delegation.json")).unwrap())
            .unwrap();
    let root_ml_seed: [u8; 32] = fs::read(root.join("root-ml.key")).unwrap().try_into().unwrap();
    let root_slh_sk: [u8; 128] = fs::read(root.join("root-slh.key")).unwrap().try_into().unwrap();
    run(root, &["keygen", "--alg", "ml-dsa-87", "--out", "rel-ml.key"], true);
    run(
        root,
        &["keygen", "--alg", "slh-dsa-sha2-256s", "--out", "rel-slh.key"],
        true,
    );
    let rel_ml_seed: [u8; 32] = fs::read(root.join("rel-ml.key")).unwrap().try_into().unwrap();
    let rel_slh_sk: [u8; 128] = fs::read(root.join("rel-slh.key")).unwrap().try_into().unwrap();
    let rel_ml_pk = os_image::mldsa87_public_key_from_seed(&rel_ml_seed);
    let rel_slh_pk = os_image::slh_dsa_public_key_from_secret(&rel_slh_sk).unwrap();
    let mut trust = os_image::Trust {
        epoch: 1,
        min_release_seq: 1,
        min_delegation_revocation_seq: 5,
        delegations: vec![signed_del.clone()],
        ..os_image::Trust::default()
    };
    trust
        .add_root_mldsa_key(&os_image::mldsa87_public_key_from_seed(&root_ml_seed))
        .unwrap();
    trust
        .add_root_slh_key(&os_image::slh_dsa_public_key_from_secret(&root_slh_sk).unwrap())
        .unwrap();
    trust.add_release_key(&rel_ml_pk).unwrap();
    trust.add_release_slh_key(&rel_slh_pk).unwrap();
    let trust_bytes = serde_json::to_vec_pretty(&trust).unwrap();
    let trust_sha384 = os_image::sha384_hex(&trust_bytes);
    fs::write(root.join("delegated-trust.json"), &trust_bytes).unwrap();

    // Expiry / not-before / revocation / revocation_seq floor enforcement.
    assert!(trust.verify_delegation(&signed_del, 999).is_err());
    assert!(trust.verify_delegation(&signed_del, 1000).is_ok());
    assert!(trust.verify_delegation(&signed_del, 1999).is_ok());
    assert!(trust.verify_delegation(&signed_del, 2000).is_err());

    let mut floor_bumped = trust.clone();
    floor_bumped.epoch = 2;
    floor_bumped.min_delegation_revocation_seq = 6;
    assert!(floor_bumped.verify_delegation(&signed_del, 1500).is_err());
    fs::write(
        root.join("floor-trust.json"),
        serde_json::to_vec(&floor_bumped).unwrap(),
    )
    .unwrap();
    let rot_json: serde_json::Value = serde_json::from_str(&run(
        root,
        &[
            "rotate",
            "--current-trust",
            "delegated-trust.json",
            "--next-trust",
            "floor-trust.json",
            "--root-mldsa-key-file",
            "root-ml.key",
            "--root-slh-key-file",
            "root-slh.key",
            "--out-payload",
            "rot.json",
            "--out-sig",
            "rot.sig",
        ],
        true,
    ))
    .unwrap();
    assert_eq!(rot_json["min_delegation_revocation_seq"], 6);

    let mut revoked_del = trust.clone();
    revoked_del
        .revoked_delegations
        .insert("del-official-1".into());
    assert!(revoked_del.verify_delegation(&signed_del, 1500).is_err());

    // 3. `xtask boot --recovery` emits UKI descriptor with recovery cmdline + expected_root_sha384,
    //    signs via delegated keypair, verifies within validity window, and fails when expired.
    let rec_id = run(
        root,
        &[
            "boot",
            "--assets",
            "dist",
            "--out",
            "rec-bundle",
            "--name",
            "recovery",
            "--release-seq",
            "1",
            "--recovery",
        ],
        true,
    );
    let rec_id = rec_id.trim();
    assert!(root.join("rec-bundle/recovery-manifest.json").is_file());
    let rec_kernel_raw =
        fs::read(root.join(format!("rec-bundle/releases/{rec_id}/kernel.json"))).unwrap();
    let rec_kernel = abi::boot::parse_kernel_descriptor(&rec_kernel_raw).unwrap();
    assert!(rec_kernel.is_uki());
    assert!(
        rec_kernel
            .default_cmdline
            .as_deref()
            .unwrap()
            .contains("systemd.volatile=yes")
    );
    assert!(
        rec_kernel
            .default_cmdline
            .as_deref()
            .unwrap()
            .contains("os.recovery=1")
    );

    let rec_manifest: serde_json::Value =
        serde_json::from_slice(&fs::read(root.join("rec-bundle/recovery-manifest.json")).unwrap())
            .unwrap();
    assert_eq!(
        rec_manifest["expected_root_kind"],
        "os.image.root_template.json.sha384"
    );
    let rec_rel = os_image::Release::parse(
        &fs::read(root.join(format!("rec-bundle/releases/{rec_id}/manifest.json"))).unwrap(),
    )
    .unwrap();
    assert_eq!(
        rec_kernel.expected_root_sha384.as_deref(),
        Some(rec_rel.root_template.as_str())
    );
    // R3-H10 (#134): Seeded `--recovery` default BLS entry inside `root_template` carries `ro`
    // matching the recovery UKI's `default_cmdline` (no `rw` conflict -> no `EPERM`).
    let rec_tpl_img = os_image::Image::parse(
        &fs::read(root.join(format!("rec-bundle/images/{}.json", rec_rel.root_template))).unwrap(),
    )
    .unwrap();
    let rec_bls_entry_node = rec_tpl_img
        .entries
        .iter()
        .find(|e| e.path == "/boot/loader/entries/os-local.conf")
        .expect("recovery root_template missing /boot/loader/entries/os-local.conf");
    let rec_bls_bytes = match &rec_bls_entry_node.node {
        os_image::Node::File { sha384, .. } => {
            fs::read(root.join(format!("rec-bundle/blobs/{sha384}"))).unwrap()
        }
        other => panic!("expected file node for os-local.conf, got {other:?}"),
    };
    let rec_bls_text = std::str::from_utf8(&rec_bls_bytes).unwrap();
    let rec_bls = abi::boot::parse_bls_entry(abi::boot::BOOT_DEFAULT_ENTRY_ID, rec_bls_text).unwrap();
    assert!(
        rec_bls.cmdline().split_whitespace().any(|t| t == "ro")
            && !rec_bls.cmdline().split_whitespace().any(|t| t == "rw"),
        "recovery default BLS must be ro, got: {}",
        rec_bls.cmdline()
    );
    abi::boot::check_uki_requested_root_conflict(&rec_bls, &rec_kernel, None, false)
        .expect("fresh --recovery default BLS must not conflict with recovery UKI");
    assert_eq!(
        rec_kernel.expected_root_kind.as_deref(),
        Some(abi::boot::EXPECTED_ROOT_KIND_ROOT_TEMPLATE)
    );

    // H1: Signing a release bundle with an `official_public` catalog delegation keypair MUST be
    // rejected during `xtask verify` (delegations are restricted to `os.catalog.ddi.v4`!).
    run(
        root,
        &[
            "sign",
            "--bundle",
            "rec-bundle",
            "--key-file",
            "del-ml.key",
            "--slh-key-file",
            "del-slh.key",
            "--root-mldsa-key-file",
            "root-ml.key",
            "--root-slh-key-file",
            "root-slh.key",
            "--now",
            "1500",
        ],
        true,
    );
    run(
        root,
        &[
            "verify",
            "--bundle",
            "rec-bundle",
            "--trust",
            "delegated-trust.json",
            "--expected-trust-sha384",
            &trust_sha384,
            "--now",
            "1500",
        ],
        false,
    );

    // Signing with active dual `(release_keys, release_slh_keys)` verifies cleanly.
    run(
        root,
        &[
            "sign",
            "--bundle",
            "rec-bundle",
            "--key-file",
            "rel-ml.key",
            "--slh-key-file",
            "rel-slh.key",
            "--trust-in",
            "delegated-trust.json",
            "--now",
            "1500",
        ],
        true,
    );
    run(
        root,
        &[
            "verify",
            "--bundle",
            "rec-bundle",
            "--trust",
            "delegated-trust.json",
            "--expected-trust-sha384",
            &trust_sha384,
            "--now",
            "1500",
        ],
        true,
    );
    // Revoked release key fails closed.
    let mut rev_rel_trust = trust.clone();
    rev_rel_trust.revoked.insert(os_image::key_id_hex(
        os_image::ALG_ML_DSA_87,
        &rel_ml_pk,
    ));
    fs::write(
        root.join("revoked-rel-trust.json"),
        serde_json::to_vec(&rev_rel_trust).unwrap(),
    )
    .unwrap();
    run(
        root,
        &[
            "verify",
            "--bundle",
            "rec-bundle",
            "--trust",
            "revoked-rel-trust.json",
            "--now",
            "1500",
        ],
        false,
    );

    // 4. `xtask recovery-media` rejects wrong trust pin and stages verified offline recovery bundle.
    let bad_pin = "0".repeat(96);
    run(
        root,
        &[
            "recovery-media",
            "--bundle",
            "rec-bundle",
            "--trust",
            "delegated-trust.json",
            "--expected-trust-sha384",
            &bad_pin,
            "--now",
            "1500",
            "--out",
            "rec-media-bad",
        ],
        false,
    );
    let media_out: serde_json::Value = serde_json::from_str(&run(
        root,
        &[
            "recovery-media",
            "--bundle",
            "rec-bundle",
            "--trust",
            "delegated-trust.json",
            "--expected-trust-sha384",
            &trust_sha384,
            "--now",
            "1500",
            "--out",
            "rec-media",
        ],
        true,
    ))
    .unwrap();
    assert_eq!(media_out["release_id"], rec_id);
    assert_eq!(media_out["OS_IMAGE_TRUST_SHA384"], trust_sha384);
    assert_eq!(
        fs::read_to_string(root.join("rec-media/OS_IMAGE_TRUST_SHA384"))
            .unwrap()
            .trim(),
        trust_sha384
    );
    assert!(root.join("rec-media/recovery-bundle.json").is_file());
    let rec_bundle_meta: serde_json::Value =
        serde_json::from_slice(&fs::read(root.join("rec-media/recovery-bundle.json")).unwrap())
            .unwrap();
    assert_eq!(
        rec_bundle_meta["expected_root_kind"],
        "os.image.root_template.json.sha384"
    );
    assert!(root.join("rec-media/trust.json").is_file());
    assert!(!root.join("rec-media/bundle/publisher.json").exists());
    run(
        root,
        &[
            "verify",
            "--bundle",
            "rec-media/bundle",
            "--trust",
            "rec-media/trust.json",
            "--expected-trust-sha384",
            &trust_sha384,
            "--now",
            "1500",
        ],
        true,
    );

    // 5. UKI binding check: swapping expected_root_sha384 fails even with fresh dual signature!
    let mut tampered_uki = rec_kernel;
    tampered_uki.expected_root_sha384 = Some("ff".repeat(48));
    let tampered_bytes = serde_json::to_vec(&tampered_uki).unwrap();
    let tampered_sig = serde_json::to_vec(
        &os_image::sign_dual_v4(
            os_image::SIGNING_DOMAIN_KERNEL_V4,
            &tampered_bytes,
            &rel_ml_seed,
            &rel_slh_sk,
        )
        .unwrap(),
    )
    .unwrap();
    fs::write(
        root.join(format!("rec-media/bundle/releases/{rec_id}/kernel.json")),
        &tampered_bytes,
    )
    .unwrap();
    fs::write(
        root.join(format!("rec-media/bundle/releases/{rec_id}/kernel.sig")),
        &tampered_sig,
    )
    .unwrap();
    run(
        root,
        &[
            "verify",
            "--bundle",
            "rec-media/bundle",
            "--trust",
            "rec-media/trust.json",
            "--now",
            "1500",
        ],
        false,
    );
}
