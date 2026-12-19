use super::*;
use crate::boot_stage::{BootProfile, BootStage, BootWriterMode, RootSpec};
use crate::{CloudSession, INIT, LocalAccount};
use abi::Errno;
use abi::auth_v2::RemoteScope;
use abi::contract::mount_flags;
use cowfs::{CowFs, CowFsVolumeDevice};
use serde_json::json;
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};
use std::rc::Rc;
use vfs::memfs::MemFs;
use vfs::{
    Cred, Filesystem, FsId, FsType, MountBacking, MountFlags, OpenOptions, StartAnchor, Vfs,
};

use super::cloud_auth::*;
use super::standalone_ops::*;

use std::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};

fn block_on<F: std::future::Future>(fut: F) -> F::Output {
    fn clone(_: *const ()) -> RawWaker {
        RawWaker::new(std::ptr::null(), &VTABLE)
    }
    fn noop(_: *const ()) {}
    static VTABLE: RawWakerVTable = RawWakerVTable::new(clone, noop, noop, noop);
    // SAFETY: no-op waker for synchronous in-memory test futures.
    let waker = unsafe { Waker::from_raw(RawWaker::new(std::ptr::null(), &VTABLE)) };
    let mut cx = Context::from_waker(&waker);
    let mut fut = std::pin::pin!(fut);
    loop {
        if let Poll::Ready(v) = fut.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

#[test]
fn canonical_remote_cowfs_coords_rejects_conflicting_caller_metadata() {
    assert_eq!(
        resolve_canonical_remote_cowfs_coords("acme", "prod", "app", None, None).unwrap(),
        ("sr_acme_prod_app".to_string(), "org-acme".to_string())
    );
    assert_eq!(
        resolve_canonical_remote_cowfs_coords(
            "acme",
            "prod",
            "app",
            Some("sr_acme_prod_app"),
            Some("org-acme")
        )
        .unwrap(),
        ("sr_acme_prod_app".to_string(), "org-acme".to_string())
    );
    assert!(
        resolve_canonical_remote_cowfs_coords(
            "acme",
            "prod",
            "app",
            Some("sr_other_prod_evil"),
            Some("org-acme")
        )
        .is_err()
    );
    assert!(
        resolve_canonical_remote_cowfs_coords(
            "acme",
            "prod",
            "app",
            Some("sr_acme_prod_app"),
            Some("org-evil")
        )
        .is_err()
    );
}

#[test]
fn resolve_stage1_usr_ddi_honors_os_usr_none_over_fstab_and_rejects_unknown_spec() {
    let fstab = "os-usr /usr image ro,os.usr=current 0 0\n";
    // Explicit `os.usr=none` MUST NOT be overridden by `/etc/fstab` or tmpfs/snapshot!
    assert_eq!(
        resolve_stage1_usr_ddi(
            "root=cowfs:UUID=vol-1 rw os.usr=none init=/usr/bin/init",
            Some(fstab),
            false,
            true,
            "cowfs",
            Some("rev-123"),
        )
        .unwrap(),
        None
    );
    assert_eq!(
        resolve_stage1_usr_ddi(
            "root=tmpfs:ephemeral os.usr=none",
            Some(fstab),
            false,
            true,
            "tmpfs",
            None,
        )
        .unwrap(),
        None
    );
    // Valid fstab `/usr` spec is preserved when `os.usr=none` is not set.
    assert_eq!(
        resolve_stage1_usr_ddi(
            "root=cowfs:UUID=vol-1 rw init=/usr/bin/init",
            Some(fstab),
            false,
            true,
            "cowfs",
            None,
        )
        .unwrap()
        .as_deref(),
        Some("current")
    );
    // Unknown explicit `os.usr=` fails closed rather than silently mounting current release!
    assert!(
        resolve_stage1_usr_ddi(
            "root=cowfs:UUID=vol-1 rw os.usr=release:wrong-rev",
            Some(fstab),
            false,
            true,
            "cowfs",
            Some("rev-123"),
        )
        .is_err()
    );
    // Matching explicit `os.usr=release:<active>` succeeds and preserves spec.
    assert_eq!(
        resolve_stage1_usr_ddi(
            "root=cowfs:UUID=vol-1 rw os.usr=release:rev-123",
            None,
            false,
            true,
            "cowfs",
            Some("rev-123"),
        )
        .unwrap()
        .as_deref(),
        Some("release:rev-123")
    );
}

#[test]
fn validate_stage2_init_checks_wasm_magic_and_shebang_interpreter() {
    block_on(async {
        let clock: Rc<dyn Fn() -> (u64, u32)> = Rc::new(|| (1_700_000_000, 0));
        let mem = Rc::new(MemFs::new(
            FsId("tmpfs:test".into()),
            1,
            0,
            0,
            0o755,
            Box::new(|| (1_700_000_000, 0)),
        ));
        let factory = Rc::new(vfs::DefaultFilesystemFactory::new(clock));
        let vfs = Vfs::boot(
            "test-stage2-init",
            Rc::new(MountBacking::new(mem as Rc<dyn Filesystem>, FsType::TmpFs)),
            "memfs",
            factory,
        )
        .await
        .unwrap();
        for d in [
            "/sysroot",
            "/sysroot/usr",
            "/sysroot/usr/bin",
            "/sysroot/sbin",
        ] {
            vfs.mkdirat(INIT, StartAnchor::Root, d, 0o755)
                .await
                .unwrap();
        }
        let write_bin = |path: &'static str, bytes: &'static [u8], mode: u16| {
            let vfs = vfs.clone();
            async move {
                let fd = vfs
                    .openat(
                        INIT,
                        StartAnchor::Root,
                        path,
                        abi::O_CREAT | abi::O_TRUNC | abi::O_WRONLY,
                        mode,
                    )
                    .await
                    .unwrap();
                vfs.pwrite(INIT, fd, bytes, 0).await.unwrap();
                vfs.close(INIT, fd).await.unwrap();
            }
        };

        // 1. Garbage executable text fails!
        write_bin("/sysroot/sbin/garbage", b"not wasm or shebang", 0o755).await;
        assert!(
            validate_stage2_init_in_sysroot(&vfs, "/sbin/garbage")
                .await
                .is_err()
        );

        // 2. Non-executable valid WASM fails!
        write_bin("/sysroot/sbin/noexec", b"\0asm\x01\x00\x00\x00", 0o644).await;
        assert!(
            validate_stage2_init_in_sysroot(&vfs, "/sbin/noexec")
                .await
                .is_err()
        );

        // 3. Valid executable WASM passes!
        write_bin("/sysroot/usr/bin/init", b"\0asm\x01\x00\x00\x00", 0o755).await;
        validate_stage2_init_in_sysroot(&vfs, "/usr/bin/init")
            .await
            .unwrap();

        // 4. Valid `#!` script pointing to executable WASM interpreter passes!
        write_bin("/sysroot/usr/bin/sh", b"\0asm\x01\x00\x00\x00", 0o755).await;
        write_bin(
            "/sysroot/sbin/script-init",
            b"#!/usr/bin/sh -e\necho hi\n",
            0o755,
        )
        .await;
        validate_stage2_init_in_sysroot(&vfs, "/sbin/script-init")
            .await
            .unwrap();

        // 5. `#!` script pointing to missing or non-WASM interpreter fails!
        write_bin("/sysroot/sbin/bad-shebang", b"#!/sbin/garbage\n", 0o755).await;
        assert!(
            validate_stage2_init_in_sysroot(&vfs, "/sbin/bad-shebang")
                .await
                .is_err()
        );

        // Phase 3 (#134): ELF `/usr/bin/init` and ELF `#!` interpreter explicitly return ENOEXEC!
        let elf_bytes = b"\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00";
        let efd = vfs
            .openat(
                INIT,
                StartAnchor::Root,
                "/sysroot/sbin/elf-init",
                abi::O_CREAT | abi::O_WRONLY | abi::O_TRUNC,
                0o755,
            )
            .await
            .unwrap();
        vfs.pwrite(INIT, efd, elf_bytes, 0).await.unwrap();
        vfs.close(INIT, efd).await.unwrap();
        let elf_err = validate_stage2_init_in_sysroot_detailed(&vfs, "/sbin/elf-init")
            .await
            .unwrap_err();
        assert_eq!(elf_err.errno, Errno::ENOEXEC);
        assert!(
            elf_err.message.contains("ELF") && elf_err.message.contains("ENOEXEC"),
            "got: {}",
            elf_err.message
        );

        let sfd = vfs
            .openat(
                INIT,
                StartAnchor::Root,
                "/sysroot/sbin/elf-shebang",
                abi::O_CREAT | abi::O_WRONLY | abi::O_TRUNC,
                0o755,
            )
            .await
            .unwrap();
        vfs.pwrite(INIT, sfd, b"#!/sbin/elf-init\necho hi\n", 0)
            .await
            .unwrap();
        vfs.close(INIT, sfd).await.unwrap();
        let shebang_elf_err = validate_stage2_init_in_sysroot_detailed(&vfs, "/sbin/elf-shebang")
            .await
            .unwrap_err();
        assert_eq!(shebang_elf_err.errno, Errno::ENOEXEC);
        assert!(shebang_elf_err.message.contains("ELF"));
    });
}

#[test]
fn ephemeral_cmdline_preserves_ro_and_boot_scope_rejects_wildcards() {
    assert!(parse_cmdline_root_read_only("root=tmpfs:ephemeral ro"));
    assert!(parse_cmdline_root_read_only(
        "root=ephemeral rw rootflags=subvol=@,ro"
    ));
    assert!(!parse_cmdline_root_read_only(
        "root=tmpfs:ephemeral ro rootflags=rw"
    ));
    assert!(!parse_cmdline_root_read_only("root=tmpfs:ephemeral"));

    // Stage 0/1 MUST reject wildcard OCI and remote-volume scopes.
    let wildcard_oci = RemoteScope {
        registry_pull: true,
        registry_repos: Vec::new(),
        ..Default::default()
    };
    assert!(validate_boot_cloud_scope(BootStage::Stage0Menu, &wildcard_oci).is_err());
    assert!(validate_boot_cloud_scope(BootStage::Stage1, &wildcard_oci).is_err());

    let glob_oci = RemoteScope {
        registry_pull: true,
        registry_repos: vec!["acme/*".into()],
        ..Default::default()
    };
    assert!(validate_boot_cloud_scope(BootStage::Stage0Menu, &glob_oci).is_err());

    let exact_oci = RemoteScope {
        registry_pull: true,
        registry_repos: vec!["acme/prod/app".into()],
        ..Default::default()
    };
    assert!(validate_boot_cloud_scope(BootStage::Stage0Menu, &exact_oci).is_ok());

    let wildcard_vol = RemoteScope {
        volumes: true,
        volume_ids: Vec::new(),
        ..Default::default()
    };
    assert!(validate_boot_cloud_scope(BootStage::Stage0Menu, &wildcard_vol).is_err());

    let exact_vol = RemoteScope {
        volumes: true,
        volume_ids: vec!["sr_acme_prod_web".into()],
        ..Default::default()
    };
    assert!(validate_boot_cloud_scope(BootStage::Stage0Menu, &exact_vol).is_ok());

    // Interactive Stage 2 cloud sign-in may still request full/wildcard session scopes.
    assert!(validate_boot_cloud_scope(BootStage::Stage2, &RemoteScope::full()).is_ok());
}

#[test]
fn kernel_boot_security_opts_fail_closed_and_enforce_c2_binding() {
    // 1. Default / omitted opts -> fails closed EACCES.
    let empty = ParsedKernelBootSecurity::from_opts_json(None).unwrap();
    assert_eq!(empty.verify_before_esp().unwrap_err(), Errno::EACCES);

    // 2. Explicit allowUnsignedKernel:true without trust or releaseJson succeeds.
    let dev =
        ParsedKernelBootSecurity::from_opts_json(Some(r#"{"allowUnsignedKernel":true}"#)).unwrap();
    assert!(dev.verify_before_esp().is_ok());

    // 3. Valid trust + authenticated releaseJson/releaseSig + signed kernel/initramfs descriptors
    //    passes; unauthenticated/tampered/mismatched/below-floor fails closed!
    let release_seed = [0x66u8; 32];
    let (trust, slh_sk) = crate::linux_boot::test_dual_trust(&release_seed, 0, 1);
    let trust_str = serde_json::to_string(&trust).unwrap();
    let k_sha = image::digest(b"wasm-kernel-bytes");
    let init_img_raw = b"{\"format\":\"os.image\",\"kind\":\"initramfs\"}";
    let i_sha = image::digest(init_img_raw);
    let desc = abi::boot::default_kernel_descriptor_with_digests("3.0.0", &k_sha, &i_sha);
    let kernel_str = serde_json::to_string(&desc).unwrap();
    let kernel_sha = image::digest(kernel_str.as_bytes());
    let sig_str = String::from_utf8(crate::linux_boot::test_sign_dual_bytes(
        image::SIGNING_DOMAIN_KERNEL_V4,
        kernel_str.as_bytes(),
        &release_seed,
        &slh_sk,
    ))
    .unwrap();
    let init_desc = abi::boot::default_initramfs_descriptor_with_digest("3.0.0", &i_sha);
    let init_desc_str = serde_json::to_string(&init_desc).unwrap();
    let init_desc_sha = image::digest(init_desc_str.as_bytes());
    let init_sig_str = String::from_utf8(crate::linux_boot::test_sign_dual_bytes(
        image::SIGNING_DOMAIN_KERNEL_V4,
        init_desc_str.as_bytes(),
        &release_seed,
        &slh_sk,
    ))
    .unwrap();
    let release_str = json!({
        "format": "os.release",
        "version": image::RELEASE_VERSION,
        "release_seq": 1,
        "initramfs": i_sha,
        "kernel_descriptor_sha384": kernel_sha,
        "initramfs_descriptor_sha384": init_desc_sha,
        "loader": { "client_kernel_sha384": k_sha },
    })
    .to_string();
    let release_sig_str = String::from_utf8(crate::linux_boot::test_sign_dual_bytes(
        image::SIGNING_DOMAIN_RELEASE_V4,
        release_str.as_bytes(),
        &release_seed,
        &slh_sk,
    ))
    .unwrap();

    let good_opts = json!({
        "trustJson": trust_str,
        "kernelJson": kernel_str,
        "kernelSig": sig_str,
        "initramfsDescJson": init_desc_str,
        "initramfsSig": init_sig_str,
        "releaseJson": release_str,
        "releaseSig": release_sig_str,
    })
    .to_string();
    let parsed = ParsedKernelBootSecurity::from_opts_json(Some(&good_opts)).unwrap();
    assert!(parsed.verify_before_esp().is_ok());
    assert!(parsed.verify_mounted_initramfs_bytes(init_img_raw).is_ok());
    assert_eq!(
        parsed
            .verify_mounted_initramfs_bytes(b"{\"format\":\"os.image\",\"kind\":\"evil\"}")
            .unwrap_err(),
        Errno::EACCES
    );

    // releaseJson without releaseSig under trust MUST fail closed EACCES!
    let missing_rel_sig = json!({
        "trustJson": trust_str,
        "kernelJson": kernel_str,
        "kernelSig": sig_str,
        "initramfsDescJson": init_desc_str,
        "initramfsSig": init_sig_str,
        "releaseJson": release_str,
    })
    .to_string();
    assert_eq!(
        ParsedKernelBootSecurity::from_opts_json(Some(&missing_rel_sig))
            .err()
            .unwrap()
            .errno,
        Errno::EACCES
    );

    // Tampered releaseJson with valid sig of original MUST fail closed EACCES!
    let bad_rel_opts = json!({
        "trustJson": trust_str,
        "kernelJson": kernel_str,
        "kernelSig": sig_str,
        "initramfsDescJson": init_desc_str,
        "initramfsSig": init_sig_str,
        "releaseJson": format!("{release_str} "),
        "releaseSig": release_sig_str,
    })
    .to_string();
    assert_eq!(
        ParsedKernelBootSecurity::from_opts_json(Some(&bad_rel_opts))
            .err()
            .unwrap()
            .errno,
        Errno::EACCES
    );

    // Trust floor > release_seq MUST fail closed EACCES!
    let mut high_floor_trust = trust.clone();
    high_floor_trust.epoch = 2;
    high_floor_trust.min_release_seq = 2;
    let floor_opts = json!({
        "trustJson": serde_json::to_string(&high_floor_trust).unwrap(),
        "kernelJson": kernel_str,
        "kernelSig": sig_str,
        "initramfsDescJson": init_desc_str,
        "initramfsSig": init_sig_str,
        "releaseJson": release_str,
        "releaseSig": release_sig_str,
    })
    .to_string();
    assert_eq!(
        ParsedKernelBootSecurity::from_opts_json(Some(&floor_opts))
            .err()
            .unwrap()
            .errno,
        Errno::EACCES
    );

    // releaseJson without trustJson MUST fail closed even if allowUnsignedKernel:true!
    let no_trust_with_rel = json!({
        "releaseJson": release_str,
        "allowUnsignedKernel": true,
    })
    .to_string();
    assert_eq!(
        ParsedKernelBootSecurity::from_opts_json(Some(&no_trust_with_rel))
            .err()
            .unwrap()
            .errno,
        Errno::EACCES
    );

    // kernelJson without initramfsDescJson/initramfsSig under trust MUST fail closed EACCES.
    let missing_sig = json!({
        "trustJson": trust_str,
        "releaseJson": release_str,
        "releaseSig": release_sig_str,
        "kernelJson": kernel_str,
        "kernelSig": sig_str,
    })
    .to_string();
    let parsed = ParsedKernelBootSecurity::from_opts_json(Some(&missing_sig)).unwrap();
    assert_eq!(parsed.verify_before_esp().unwrap_err(), Errno::EACCES);

    // Tampered kernelJson under trust fails closed EACCES.
    let tampered_kernel = format!("{kernel_str} ");
    let bad_sig_opts = json!({
        "trustJson": trust_str,
        "kernelJson": tampered_kernel,
        "kernelSig": sig_str,
        "initramfsDescJson": init_desc_str,
        "initramfsSig": init_sig_str,
        "releaseJson": release_str,
        "releaseSig": release_sig_str,
    })
    .to_string();
    let parsed = ParsedKernelBootSecurity::from_opts_json(Some(&bad_sig_opts)).unwrap();
    assert_eq!(parsed.verify_before_esp().unwrap_err(), Errno::EACCES);

    // Tampered initramfsDescJson under trust fails closed EACCES.
    let bad_init_opts = json!({
        "trustJson": trust_str,
        "kernelJson": kernel_str,
        "kernelSig": sig_str,
        "initramfsDescJson": format!("{init_desc_str} "),
        "initramfsSig": init_sig_str,
        "releaseJson": release_str,
        "releaseSig": release_sig_str,
    })
    .to_string();
    let parsed = ParsedKernelBootSecurity::from_opts_json(Some(&bad_init_opts)).unwrap();
    assert_eq!(parsed.verify_before_esp().unwrap_err(), Errno::EACCES);

    // Malformed / non-ASCII BootProfile generation fails validation without panicking.
    for bad_gen in ["éééééééééééé", &"A".repeat(96), &"a".repeat(64), ""] {
        let prof = BootProfile {
            generation: Some(bad_gen.to_string()),
            ..BootProfile::default()
        };
        assert_eq!(prof.validate().unwrap_err(), Errno::EINVAL);
        assert!(abi::boot::boot_version_for_generation(prof.generation.as_deref()).is_err());
    }
}

#[test]
fn h1_cloud_ctl_atomic_account_binding_strips_headers_and_returns_409_on_mismatch() {
    use abi::contract::InstanceIdentity;
    use kernel::init::Init;
    use kernel::login::Session as LoginSession;
    use kernel::proc_table::{LocalCred, LocalProcessTable, RemoteCredRef, SpawnSpec};
    use std::cell::Cell;

    // 1. Header parsing strips `X-Cloud-Expected-*` (case-insensitively) and keeps strict validation.
    let (req, stripped, expected) = parse_cloud_ctl_ioctl_arg(json!({
        "method": "POST",
        "path": "/api/cloud/orgs/acme/service-accounts/bot/keys",
        "body": { "label": "ci" },
        "headers": {
            "x-cloud-expected-uid": "2001",
            "X-Cloud-Expected-User": "alice",
            "X-Trace": "t1"
        }
    }))
    .unwrap();
    assert_eq!(req.method, "POST");
    assert_eq!(req.path, "/api/cloud/orgs/acme/service-accounts/bot/keys");
    assert_eq!(expected.uid.as_deref(), Some("2001"));
    assert_eq!(expected.user.as_deref(), Some("alice"));
    assert!(!stripped.contains_key("x-cloud-expected-uid"));
    assert!(!stripped.contains_key("X-Cloud-Expected-Uid"));
    assert!(!stripped.contains_key("X-Cloud-Expected-User"));
    assert_eq!(stripped.get("X-Trace").map(String::as_str), Some("t1"));
    assert!(
        parse_cloud_ctl_ioctl_arg(json!({
            "method": "POST",
            "path": "/api/cloud/context",
            "headers": { "X-Cloud-Expected-Uid": 2001 }
        }))
        .is_err()
    );

    // Build an in-memory kernel State with a live Settings process holding a cached CloudControl cred.
    let now = 1_700_000_000u64;
    let account = LocalAccount::default();
    let mut table = LocalProcessTable::new(
        InstanceIdentity {
            instance: "test-inst".into(),
            host: "browser".into(),
        },
        now,
    );
    let _ = table.boot_init("boot-1", now);
    let proc_identity = account.identity();
    let mut cred = LocalCred::local_only(proc_identity.clone(), 0o022);
    cred.cloud_access = true;
    let pid = table
        .spawn(SpawnSpec::new("/usr/bin/settings", cred, "browser"), now)
        .expect("spawn settings proc")
        .pid;
    let owner_host = table.proc(pid).unwrap().owner_host.clone();
    let make_remote = |uid: u32, tok: &str| RemoteCredRef {
        token: tok.into(),
        uid,
        gid: uid,
        groups: vec![uid],
        instance_id: "test-inst".into(),
        lineage: "lin-1".into(),
        cloud_access: true,
        scope: RemoteScope::full(),
    };
    let state = Rc::new(RefCell::new(crate::State {
        instance_id: "test-inst".into(),
        host_proof: "proof".into(),
        boot: "boot-1".into(),
        namespace: "test-inst".into(),
        table,
        account: account.clone(),
        account_epoch: 1,
        proc_account_epoch: HashMap::new(),
        cloud_session: None,
        cloud_session_gen: 1,
        attachment_lock: Default::default(),
        cloud_root_active: false,
        sudo_timestamps: BTreeMap::new(),
        remote_attached: false,
        host_epoch: 0,
        pending_revocations: Vec::new(),
        pending_cgroup_effects: Default::default(),
        volume_tokens: Default::default(),
        stripped_control_tokens: Default::default(),
        explicit_proc_scope_ceilings: BTreeMap::new(),
        next_proc_cred_gen: 1,
        proc_cred_gen: BTreeMap::new(),
        pending_detach: false,
        attached_devices: BTreeMap::new(),
        init_state: Init::new("boot-1".into(), now),
        login_session: LoginSession::new("test-inst:s1".into(), account.uid, now + 86_400, now),
        login_profiles: BTreeMap::new(),
        seat_policies: BTreeMap::new(),
        boot_seq: 1,
        session_seq: 1,
    }));
    state
        .borrow_mut()
        .table
        .set_cred(
            &owner_host,
            pid,
            proc_identity.clone(),
            Some(make_remote(2001, "tok-alice")),
        )
        .unwrap();

    let req_for_alice = || {
        json!({
            "method": "POST",
            "path": "/api/cloud/orgs/acme/service-accounts/bot/keys",
            "body": { "label": "ci" },
            "headers": {
                "X-Cloud-Expected-Uid": "2001",
                "X-Cloud-Expected-User": "alice"
            }
        })
    };

    // 2. Signed-out cloud session -> immediate 409 Conflict BEFORE forwarding upstream!
    let calls = Rc::new(Cell::new(0usize));
    let calls_c = Rc::clone(&calls);
    let resp_signed_out = block_on(execute_cloud_ctl_request(
        &state,
        pid,
        req_for_alice(),
        move |_, _, _, _, _| async move {
            calls_c.set(calls_c.get() + 1);
            Ok(abi::sysroot::CloudApiIoctlResp {
                status: 201,
                body: json!({ "ok": true }),
            })
        },
    ))
    .unwrap();
    assert_eq!(
        calls.get(),
        0,
        "signed-out mismatch must NEVER forward upstream"
    );
    assert_eq!(resp_signed_out.status, 409);
    assert_eq!(
        resp_signed_out.body,
        json!({
            "error": "cloud account changed during request",
            "code": "cloud_account_changed",
        })
    );

    // 3. Mismatched cloud_uid or cloud_user -> immediate 409 Conflict BEFORE forwarding!
    let make_cs = |cloud_uid: u32, cloud_user: &str, revoked: bool| CloudSession {
        cloud_user: cloud_user.into(),
        cloud_uid,
        cloud_gid: cloud_uid,
        cloud_groups: vec![cloud_uid],
        local_uid: account.uid,
        login_generation: 1,
        scope: RemoteScope::full(),
        page_token: "page-tok".into(),
        signed_in_at: now,
        revoked,
    };
    for (uid, uname, revoked, label) in [
        (2002, "alice", false, "uid mismatch"),
        (2001, "bob", false, "user mismatch"),
        (2001, "alice", true, "revoked session"),
    ] {
        state.borrow_mut().cloud_session = Some(make_cs(uid, uname, revoked));
        let calls_c = Rc::clone(&calls);
        let resp = block_on(execute_cloud_ctl_request(
            &state,
            pid,
            req_for_alice(),
            move |_, _, _, _, _| async move {
                calls_c.set(calls_c.get() + 1);
                Ok(abi::sysroot::CloudApiIoctlResp {
                    status: 201,
                    body: json!({ "ok": true }),
                })
            },
        ))
        .unwrap();
        assert_eq!(calls.get(), 0, "{label} must NEVER forward upstream");
        assert_eq!(resp.status, 409, "{label} must return 409");
        assert_eq!(resp.body["code"], json!("cloud_account_changed"));
    }

    // 4. Stale cached RemoteCredRef belonging to a different cloud UID -> immediate 409!
    state.borrow_mut().cloud_session = Some(make_cs(2001, "alice", false));
    let _ = state.borrow_mut().table.set_cred(
        &owner_host,
        pid,
        proc_identity.clone(),
        Some(make_remote(2002, "tok-bob")),
    );
    let calls_c = Rc::clone(&calls);
    let resp_rem_mismatch = block_on(execute_cloud_ctl_request(
        &state,
        pid,
        req_for_alice(),
        move |_, _, _, _, _| async move {
            calls_c.set(calls_c.get() + 1);
            Ok(abi::sysroot::CloudApiIoctlResp {
                status: 201,
                body: json!({ "ok": true }),
            })
        },
    ))
    .unwrap();
    assert_eq!(calls.get(), 0);
    assert_eq!(resp_rem_mismatch.status, 409);
    assert_eq!(
        resp_rem_mismatch.body["code"],
        json!("cloud_account_changed")
    );

    // 5. Generation change between pre-mint and post-mint check -> 409!
    {
        let st = state.borrow();
        let err = verify_cloud_ctl_account_binding(
            &st,
            &expected,
            Some(st.cloud_session_gen + 1),
            Some(2001),
        )
        .unwrap_err();
        assert_eq!(err.status, 409);
        assert_eq!(err.body["code"], json!("cloud_account_changed"));
    }

    // 6. Matching active CloudSession + matching cached cred -> forwards upstream cleanly!
    let _ = state.borrow_mut().table.set_cred(
        &owner_host,
        pid,
        proc_identity,
        Some(make_remote(2001, "tok-alice")),
    );
    let calls_c = Rc::clone(&calls);
    let resp_ok = block_on(execute_cloud_ctl_request(
        &state,
        pid,
        req_for_alice(),
        move |inst, tok, method, path, body| async move {
            calls_c.set(calls_c.get() + 1);
            assert_eq!(inst, "test-inst");
            assert_eq!(tok, "tok-alice");
            assert_eq!(method, "POST");
            assert_eq!(path, "/api/cloud/orgs/acme/service-accounts/bot/keys");
            assert_eq!(body, Some(json!({ "label": "ci" })));
            Ok(abi::sysroot::CloudApiIoctlResp {
                status: 201,
                body: json!({ "key": { "kid": "k1" } }),
            })
        },
    ))
    .unwrap();
    assert_eq!(calls.get(), 1);
    assert_eq!(resp_ok.status, 201);
    assert_eq!(resp_ok.body["key"]["kid"], json!("k1"));
}

#[test]
fn cloud_ctl_path_gate_allows_cloud_and_volume_dek_routes_only() {
    assert!(is_allowed_cloud_ctl_path("/api/cloud"));
    assert!(is_allowed_cloud_ctl_path("/api/cloud/context"));
    assert!(is_allowed_cloud_ctl_path(
        "/api/cloud/orgs/acme/invites?status=pending"
    ));
    assert!(is_allowed_cloud_ctl_path("/api/volumes/members-keys"));
    assert!(is_allowed_cloud_ctl_path(
        "/api/volumes/members-keys?volume=vol-1&tenant=org-acme"
    ));
    assert!(is_allowed_cloud_ctl_path("/api/volumes/vol-1/dek-requests"));
    assert!(is_allowed_cloud_ctl_path(
        "/api/volumes/vol-1/dek-requests?tenant=org-acme&status=pending"
    ));
    assert!(is_allowed_cloud_ctl_path(
        "/api/volumes/vol-1/dek-requests/req-1/approve"
    ));
    assert!(is_allowed_cloud_ctl_path(
        "/api/volumes/vol-1/dek-requests/req-1/deny"
    ));

    assert!(!is_allowed_cloud_ctl_path("/api/cloud-auth/sudo"));
    assert!(!is_allowed_cloud_ctl_path(
        "/api/cloud/../volumes/vol-1/head"
    ));
    assert!(!is_allowed_cloud_ctl_path("/api/cloud/%2e%2e/fs"));
    assert!(!is_allowed_cloud_ctl_path("/api/cloud/foo\0bar"));
    assert!(!is_allowed_cloud_ctl_path("/api/cloud/foo%00bar"));
    assert!(!is_allowed_cloud_ctl_path("/api/volumes/vol-1/head"));
    assert!(!is_allowed_cloud_ctl_path("/api/volumes/members-keys-evil"));
    assert!(!is_allowed_cloud_ctl_path(
        "/api/volumes/members-keys/extra"
    ));
    assert!(!is_allowed_cloud_ctl_path("/api/volumes//dek-requests"));
    assert!(!is_allowed_cloud_ctl_path(
        "/api/volumes/a%2Fb/dek-requests"
    ));
    assert!(!is_allowed_cloud_ctl_path(
        "/api/volumes/vol-1/dek-requests/req-1/other"
    ));
    assert!(!is_allowed_cloud_ctl_path("/api/fs"));
}

#[test]
fn b3_public_unencrypted_sysroot_requires_verified_pinned_root_digest() {
    let digest_a = cowtree::CasDigest([0x1au8; 48]);
    let digest_b = cowtree::CasDigest([0x2bu8; 48]);
    let hex_a = digest_a.to_hex();
    let hex_b = digest_b.to_hex();
    let make_record = |labels: BTreeMap<String, String>| abi::sysroot::SysrootRecord {
        id: "sr:acme:sys:base".into(),
        org_id: "org:acme".into(),
        org_slug: "acme".into(),
        namespace_id: "ns:acme:sys".into(),
        namespace_slug: "sys".into(),
        slug: "base".into(),
        display_name: "Base".into(),
        backing: abi::sysroot::SysrootBacking::Cowfs,
        tenant: Some("org-acme".into()),
        volume_id: Some("sr_acme_sys_base".into()),
        image_ref: None,
        do_name: None,
        labels,
        created_by: 1,
        created_at: 100,
    };
    let base_cmd = "root=cowfs:sr:acme:sys:base ro rootflags=subvol=@,public_unencrypted";

    // 1. No pinned digest anywhere -> fail closed!
    assert!(
        resolve_public_unencrypted_sysroot_pinned_root(
            base_cmd,
            &make_record(BTreeMap::new()),
            "sr_acme_sys_base",
            "org-acme",
        )
        .is_err()
    );

    // 2. Verified catalog label pins root digest cleanly.
    let mut labels_a = BTreeMap::new();
    labels_a.insert("os.root.sha384".into(), format!("sha384:{hex_a}"));
    assert_eq!(
        resolve_public_unencrypted_sysroot_pinned_root(
            base_cmd,
            &make_record(labels_a.clone()),
            "sr_acme_sys_base",
            "org-acme",
        )
        .unwrap(),
        digest_a
    );

    // 3. Matching catalog label + cmdline pin succeeds; mismatch fails closed!
    let cmd_a = format!("{base_cmd} os.root.sha384={hex_a}");
    let cmd_b = format!("{base_cmd} os.root.sha384={hex_b}");
    assert_eq!(
        resolve_public_unencrypted_sysroot_pinned_root(
            &cmd_a,
            &make_record(labels_a.clone()),
            "sr_acme_sys_base",
            "org-acme",
        )
        .unwrap(),
        digest_a
    );
    assert!(
        resolve_public_unencrypted_sysroot_pinned_root(
            &cmd_b,
            &make_record(labels_a),
            "sr_acme_sys_base",
            "org-acme",
        )
        .is_err()
    );

    // 4. B3-boot: Unsigned BLS entry cmdline pin MUST NEVER serve as the sole root digest!
    let rf_cmd = format!(
        "root=cowfs:sr:acme:sys:base ro rootflags=subvol=@,public_unencrypted,pinned_root={hex_a}"
    );
    assert!(
        resolve_public_unencrypted_sysroot_pinned_root(
            &rf_cmd,
            &make_record(BTreeMap::new()),
            "sr_acme_sys_base",
            "org-acme",
        )
        .is_err()
    );
    assert!(
        resolve_public_unencrypted_sysroot_pinned_root(
            &cmd_a,
            &make_record(BTreeMap::new()),
            "sr_acme_sys_base",
            "org-acme",
        )
        .is_err()
    );
    // Secondary catalog label key (`os.cowfs.root_sha384`) matches `rootflags=pinned_root=...`
    // and rejects any mismatching `pinned_root`.
    let mut labels_cowfs = BTreeMap::new();
    labels_cowfs.insert("os.cowfs.root_sha384".into(), hex_a.clone());
    assert_eq!(
        resolve_public_unencrypted_sysroot_pinned_root(
            &rf_cmd,
            &make_record(labels_cowfs.clone()),
            "sr_acme_sys_base",
            "org-acme",
        )
        .unwrap(),
        digest_a
    );
    let rf_cmd_b = format!(
        "root=cowfs:sr:acme:sys:base ro rootflags=subvol=@,public_unencrypted,pinned_root={hex_b}"
    );
    assert!(
        resolve_public_unencrypted_sysroot_pinned_root(
            &rf_cmd_b,
            &make_record(labels_cowfs),
            "sr_acme_sys_base",
            "org-acme",
        )
        .is_err()
    );

    // 5. All-zero digest, malformed digest, and conflicting volume_id all rejected!
    let mut zero_lbl = BTreeMap::new();
    zero_lbl.insert("os.root.sha384".into(), "00".repeat(48));
    assert!(
        resolve_public_unencrypted_sysroot_pinned_root(
            base_cmd,
            &make_record(zero_lbl),
            "sr_acme_sys_base",
            "org-acme",
        )
        .is_err()
    );
    let mut bad_lbl = BTreeMap::new();
    bad_lbl.insert("os.root.sha384".into(), "not-a-digest".into());
    assert!(
        resolve_public_unencrypted_sysroot_pinned_root(
            base_cmd,
            &make_record(bad_lbl),
            "sr_acme_sys_base",
            "org-acme",
        )
        .is_err()
    );
    let mut ok_lbl = BTreeMap::new();
    ok_lbl.insert("os.cowfs.pinned_root".into(), hex_a);
    assert!(
        resolve_public_unencrypted_sysroot_pinned_root(
            base_cmd,
            &make_record(ok_lbl),
            "sr_acme_sys_other",
            "org-acme",
        )
        .is_err()
    );
}

#[test]
fn h13_h14_mount_namespace_busy_stale_unmount_never_double_borrows_or_drops_working_mount() {
    use vfs::fs::memfs::MemFs;
    use vfs::{
        Cred, DefaultFilesystemFactory, Filesystem, FsId, FsType, MountBacking, MountFlags, Vfs,
    };
    let clock: Rc<dyn Fn() -> (u64, u32)> = Rc::new(|| (1_700_000_000, 0));
    let mk_mem = |id: &str| {
        Rc::new(MemFs::new(
            FsId(id.to_string()),
            1,
            0,
            0,
            0o755,
            Box::new(|| (1_700_000_000, 0)),
        ))
    };
    let root_fs = mk_mem("tmpfs:h13-root");
    let root_handle = root_fs.root();
    let cred = Cred::root();
    block_on(root_fs.mkdir(&cred, &root_handle, "mnt_a", 0o755)).unwrap();
    block_on(root_fs.mkdir(&cred, &root_handle, "mnt_b", 0o755)).unwrap();
    let root_backing = Rc::new(MountBacking::new(
        root_fs as Rc<dyn Filesystem>,
        FsType::TmpFs,
    ));
    let factory = Rc::new(DefaultFilesystemFactory::new(clock));
    let vfs = block_on(Vfs::boot("test-h13-h14", root_backing, "tmpfs", factory)).unwrap();
    let ns = vfs.system_namespace();

    let stale_fs = mk_mem("cloud:sr1@1");
    let stale_backing = Rc::new(MountBacking::new(
        stale_fs as Rc<dyn Filesystem>,
        FsType::Cloud,
    ));
    let stale_id = block_on(vfs.mount_on_namespace(
        &ns,
        &cred,
        stale_backing,
        None,
        "cloud:sr1",
        "/mnt_a",
        MountFlags::default(),
        0,
        None,
    ))
    .unwrap();
    // Hold an active pin so `stale_id` is busy (`EBUSY` on `unmount_ordinary`).
    let busy_pin = ns.borrow().entry(stale_id).unwrap().slot.pin();

    // H14: Pre-mount `stale_at_target` MUST refuse `EBUSY` without calling `detach_subtree`,
    // leaving the working busy mount intact and attached!
    let ord_target = ns.borrow_mut().unmount_ordinary(stale_id);
    assert_eq!(ord_target.err(), Some(Errno::EBUSY));
    assert!(
        ns.borrow().entry(stale_id).is_some(),
        "busy working mount must stay attached on EBUSY"
    );

    // Install replacement mount at `/mnt_b` and attach a child mount under `/mnt_b/sub`.
    let new_fs = mk_mem("cloud:sr1@2");
    let new_root = new_fs.root();
    block_on(new_fs.mkdir(&cred, &new_root, "sub", 0o755)).unwrap();
    let new_backing = Rc::new(MountBacking::new(
        new_fs as Rc<dyn Filesystem>,
        FsType::Cloud,
    ));
    let new_id = block_on(vfs.mount_on_namespace(
        &ns,
        &cred,
        new_backing,
        None,
        "cloud:sr1",
        "/mnt_b",
        MountFlags::default(),
        0,
        None,
    ))
    .unwrap();
    let child_fs = mk_mem("tmpfs:child");
    let child_backing = Rc::new(MountBacking::new(
        child_fs as Rc<dyn Filesystem>,
        FsType::TmpFs,
    ));
    let child_id = block_on(vfs.mount_on_namespace(
        &ns,
        &cred,
        child_backing,
        None,
        "child",
        "/mnt_b/sub",
        MountFlags::default(),
        0,
        None,
    ))
    .unwrap();
    assert!(!ns.borrow().direct_children_of(new_id).is_empty());

    // H13: Binding `let ord = ns.borrow_mut().unmount_ordinary(id);` drops `RefMut` before
    // matching `Err(Errno::EBUSY)` and calling `ns.borrow_mut().detach_subtree(id)` (no panic!).
    let ord_elsewhere = ns.borrow_mut().unmount_ordinary(stale_id);
    match ord_elsewhere {
        Err(Errno::EBUSY) => {
            assert!(ns.borrow().direct_children_of(stale_id).is_empty());
            assert!(ns.borrow_mut().detach_subtree(stale_id).is_ok());
        }
        Err(e) => panic!("expected EBUSY, got Err({e:?})"),
        Ok(_) => panic!("expected EBUSY, got Ok"),
    }
    assert!(ns.borrow().entry(stale_id).is_none());
    assert!(ns.borrow().entry(child_id).is_some());
    drop(busy_pin);
}

#[test]
fn b2_uki_root_template_digest_does_not_collide_with_catalog_cowtree_head() {
    let root_template_sha = "11".repeat(48);
    let cowtree_head_sha = "22".repeat(48);
    let other_sha = "33".repeat(48);

    // Packaged release UKI binds `expected_root_sha384 == release.root_template`: stripped
    // before merging cowtree Merkle head pins so catalog DDI boot does not spuriously EACCES!
    let uki_pin = resolve_uki_cowtree_root_pin(
        Some(&root_template_sha),
        Some(abi::boot::EXPECTED_ROOT_KIND_ROOT_TEMPLATE),
        Some(&root_template_sha),
    )
    .unwrap();
    assert_eq!(uki_pin, None);
    // Legacy unlabelled release UKI matching root_template also strips cleanly.
    assert_eq!(
        resolve_uki_cowtree_root_pin(Some(&root_template_sha), None, Some(&root_template_sha))
            .unwrap(),
        None
    );
    // R2-H5: Packaged UKI explicitly declaring `expected_root_kind = "os.cowfs.root.sha384"`
    // preserves its independent cowtree Merkle head pin even alongside `release.root_template`!
    assert_eq!(
        resolve_uki_cowtree_root_pin(
            Some(&cowtree_head_sha),
            Some(abi::boot::EXPECTED_ROOT_KIND_COWFS_ROOT),
            Some(&root_template_sha),
        )
        .unwrap(),
        Some(cowtree_head_sha.as_str())
    );
    assert_eq!(
        resolve_uki_cowtree_root_pin(
            Some(&root_template_sha),
            Some(abi::boot::EXPECTED_ROOT_KIND_COWFS_ROOT),
            Some(&root_template_sha),
        )
        .unwrap(),
        Some(root_template_sha.as_str())
    );
    // Unsupported or dangling `expected_root_kind` fails closed!
    assert!(
        resolve_uki_cowtree_root_pin(
            Some(&cowtree_head_sha),
            Some("os.unknown.kind"),
            Some(&root_template_sha),
        )
        .is_err()
    );
    assert!(
        resolve_uki_cowtree_root_pin(None, Some(abi::boot::EXPECTED_ROOT_KIND_COWFS_ROOT), None,)
            .is_err()
    );
    let merged = merge_oci_cowtree_root_pins(
        Some(&cowtree_head_sha),
        &std::collections::BTreeMap::new(),
        uki_pin,
    )
    .unwrap()
    .expect("catalog pin preserved");
    assert_eq!(
        merged,
        parse_pinned_root_sha384(&cowtree_head_sha, "test").unwrap()
    );

    // Tampered UKI whose `expected_root_sha384` disagrees with `release.root_template` fails closed!
    assert!(
        resolve_uki_cowtree_root_pin(Some(&other_sha), None, Some(&root_template_sha)).is_err()
    );
    assert!(
        resolve_uki_cowtree_root_pin(
            Some(&other_sha),
            Some(abi::boot::EXPECTED_ROOT_KIND_ROOT_TEMPLATE),
            Some(&root_template_sha),
        )
        .is_err()
    );

    // Dedicated root-pinned UKI (no release `root_template` binding) defaults to cowtree head!
    let dedicated_pin = resolve_uki_cowtree_root_pin(Some(&cowtree_head_sha), None, None).unwrap();
    assert_eq!(dedicated_pin, Some(cowtree_head_sha.as_str()));
    assert!(
        merge_oci_cowtree_root_pins(
            Some(&cowtree_head_sha),
            &std::collections::BTreeMap::new(),
            dedicated_pin,
        )
        .is_ok()
    );
    let conflict = merge_oci_cowtree_root_pins(
        Some(&cowtree_head_sha),
        &std::collections::BTreeMap::new(),
        Some(&other_sha),
    )
    .unwrap_err();
    assert_eq!(conflict.errno, Errno::EACCES);
}

#[test]
fn b1_oci_transport_selection_matches_materialized_volume_and_registry_scopes() {
    let head_sha = "aa".repeat(48);
    let digest = parse_pinned_root_sha384(&head_sha, "test").unwrap();
    let make_rec = |tenant: Option<&str>, volume_id: Option<&str>, image_ref: Option<&str>| {
        abi::sysroot::SysrootRecord {
            id: "sr:acme:default:app".into(),
            org_id: "org:acme".into(),
            org_slug: "acme".into(),
            namespace_id: "ns:acme:default".into(),
            namespace_slug: "default".into(),
            slug: "app".into(),
            display_name: "App".into(),
            backing: abi::sysroot::SysrootBacking::Oci,
            tenant: tenant.map(str::to_owned),
            volume_id: volume_id.map(str::to_owned),
            image_ref: image_ref.map(str::to_owned),
            do_name: None,
            labels: std::collections::BTreeMap::new(),
            created_by: 1,
            created_at: 1,
        }
    };
    let cat_meta = SysrootCatalogMeta {
        catalog_id: Some("ddi:acme:app:1.0.0".into()),
        expected_root_sha384: Some(head_sha.clone()),
        storage_class: Some("os-cowfs-ddi-zk".into()),
        zk_encrypted: Some(true),
    };
    let mat_rec = make_rec(
        Some("org-acme"),
        Some("sr_acme_default_app"),
        Some("ddi:acme:app:1.0.0"),
    );
    let vol_scope = RemoteScope {
        volumes: true,
        volumes_ro: true,
        volume_ids: vec!["sr_acme_default_app".into()],
        ..RemoteScope::default()
    };

    // Materialized canonical (tenant, volume_id) + matching Volumes scope selects RemoteCowfs.
    assert_eq!(
        select_oci_sysroot_transport(
            &mat_rec,
            &cat_meta,
            &vol_scope,
            true,
            Some(digest),
            Some("sr_acme_default_app"),
            Some("org-acme"),
        )
        .unwrap(),
        OciSysrootTransport::RemoteCowfs {
            volume_id: "sr_acme_default_app".into(),
            tenant: "org-acme".into(),
            expected_digest: digest,
            public_unencrypted: false,
        }
    );
    // Missing Volumes scope fails closed with EACCES.
    let reg_only = RemoteScope {
        registry_pull: true,
        registry_repos: vec!["acme/app".into()],
        ..RemoteScope::default()
    };
    assert_eq!(
        select_oci_sysroot_transport(
            &mat_rec,
            &cat_meta,
            &reg_only,
            true,
            Some(digest),
            None,
            None
        )
        .unwrap_err()
        .errno,
        Errno::EACCES
    );
    // Missing tenant on volume-backed OCI claim fails closed with EINVAL.
    let no_tenant = make_rec(
        None,
        Some("sr_acme_default_app"),
        Some("ddi:acme:app:1.0.0"),
    );
    assert_eq!(
        select_oci_sysroot_transport(
            &no_tenant,
            &cat_meta,
            &vol_scope,
            true,
            Some(digest),
            None,
            None
        )
        .unwrap_err()
        .errno,
        Errno::EINVAL
    );
    // Unmaterialized catalog claim (no volume_id, bare ddi: ref) fails closed with EINVAL.
    let unmat = make_rec(None, None, Some("ddi:acme:app:1.0.0"));
    assert_eq!(
        select_oci_sysroot_transport(&unmat, &cat_meta, &reg_only, true, Some(digest), None, None)
            .unwrap_err()
            .errno,
        Errno::EINVAL
    );
    // Digest-pinned registry-only catalog claim preserves workspace tenant, expected_digest,
    // and public_unencrypted (`R2-B3` / `R2-H5` / `R4-B1`).
    let digest_ref = format!("acme/app@sha256:{}", "cd".repeat(32));
    let reg_rec = make_rec(None, None, Some(&digest_ref));
    assert_eq!(
        select_oci_sysroot_transport(
            &reg_rec,
            &cat_meta,
            &reg_only,
            true,
            Some(digest),
            None,
            None
        )
        .unwrap(),
        OciSysrootTransport::OciRegistry {
            repo: "acme/app".into(),
            reference: format!("sha256:{}", "cd".repeat(32)),
            tenant: "org-acme".into(),
            expected_digest: Some(digest),
            public_unencrypted: false,
        }
    );
    // Official public plaintext registry claim sets `public_unencrypted: true` + org tenant.
    let pub_meta = SysrootCatalogMeta {
        catalog_id: Some("ddi:official_public:base:1.0.0".into()),
        expected_root_sha384: Some(head_sha.clone()),
        storage_class: Some("os-cowfs-ddi-public".into()),
        zk_encrypted: Some(false),
    };
    assert_eq!(
        select_oci_sysroot_transport(
            &reg_rec,
            &pub_meta,
            &reg_only,
            true,
            Some(digest),
            None,
            None
        )
        .unwrap(),
        OciSysrootTransport::OciRegistry {
            repo: "acme/app".into(),
            reference: format!("sha256:{}", "cd".repeat(32)),
            tenant: "org-acme".into(),
            expected_digest: Some(digest),
            public_unencrypted: true,
        }
    );
    // R4-H12 + R4-B1: Cloud ESP unioned boot scope (`cloud_fs = false`, `volumes = true`,
    // `volume_ids = [esp]`, `ro_volume_ids = [esp]`) alongside `org_id` + `sysroot_id` +
    // `registry_pull` cleanly admits a `volume_id = None` digest-only OCI claim and preserves
    // its workspace tenant.
    let esp_union_scope = RemoteScope {
        cloud_fs: false,
        volumes: true,
        volumes_ro: true,
        volume_ids: vec!["sr_acme_default_esp".into()],
        ro_volume_ids: vec!["sr_acme_default_esp".into()],
        org_id: Some("org:acme".into()),
        sysroot_id: Some("sr:acme:default:app".into()),
        registry_pull: true,
        registry_repos: vec!["acme/app".into()],
        ..Default::default()
    };
    assert_eq!(
        select_oci_sysroot_transport(
            &reg_rec,
            &pub_meta,
            &esp_union_scope,
            true,
            Some(digest),
            None,
            Some("org-acme"),
        )
        .unwrap(),
        OciSysrootTransport::OciRegistry {
            repo: "acme/app".into(),
            reference: format!("sha256:{}", "cd".repeat(32)),
            tenant: "org-acme".into(),
            expected_digest: Some(digest),
            public_unencrypted: true,
        }
    );
    // Mismatched tenant / org_id / sysroot_id on digest-only OCI claim fails closed.
    assert_eq!(
        select_oci_sysroot_transport(
            &reg_rec,
            &pub_meta,
            &esp_union_scope,
            true,
            Some(digest),
            None,
            Some("org-other"),
        )
        .unwrap_err()
        .errno,
        Errno::EINVAL
    );
    let wrong_sr_scope = RemoteScope {
        sysroot_id: Some("sr:acme:default:other".into()),
        ..esp_union_scope.clone()
    };
    assert_eq!(
        select_oci_sysroot_transport(
            &reg_rec,
            &pub_meta,
            &wrong_sr_scope,
            true,
            Some(digest),
            None,
            None,
        )
        .unwrap_err()
        .errno,
        Errno::EACCES
    );
    let conflict_tenant_rec = make_rec(Some("org-other"), None, Some(&digest_ref));
    assert_eq!(
        select_oci_sysroot_transport(
            &conflict_tenant_rec,
            &pub_meta,
            &reg_only,
            true,
            Some(digest),
            None,
            None,
        )
        .unwrap_err()
        .errno,
        Errno::EINVAL
    );
    // Registry catalog claim missing `expected_root_sha384` pin fails closed with EACCES!
    assert_eq!(
        select_oci_sysroot_transport(&reg_rec, &pub_meta, &reg_only, true, None, None, None)
            .unwrap_err()
            .errno,
        Errno::EACCES
    );
    // Contradictory encryption metadata rejected with EINVAL on OciRegistry too!
    let bad_meta = SysrootCatalogMeta {
        zk_encrypted: Some(true),
        ..pub_meta
    };
    assert_eq!(
        select_oci_sysroot_transport(
            &reg_rec,
            &bad_meta,
            &reg_only,
            true,
            Some(digest),
            None,
            None
        )
        .unwrap_err()
        .errno,
        Errno::EINVAL
    );
}

#[test]
fn h10_pre_overlay_standalone_elf_init_returns_enoexec() {
    let root_fs = Rc::new(MemFs::new(
        FsId("mem:h10-root".into()),
        1,
        0,
        0,
        0o755,
        Box::new(|| (0, 0)),
    ));
    let sysroot_fs = Rc::new(MemFs::new(
        FsId("mem:h10-sysroot".into()),
        2,
        0,
        0,
        0o755,
        Box::new(|| (0, 0)),
    ));
    let cred = Cred::root();
    let rr = root_fs.root();
    block_on(root_fs.mkdir(&cred, &rr, "sysroot", 0o755)).unwrap();
    let sr = sysroot_fs.root();
    let usr = block_on(sysroot_fs.mkdir(&cred, &sr, "usr", 0o755)).unwrap();
    let bin = block_on(sysroot_fs.mkdir(&cred, &usr.handle, "bin", 0o755)).unwrap();
    let mut elf = vec![0x7f, b'E', b'L', b'F', 2, 1, 1, 0];
    elf.extend_from_slice(b"native-linux-init");
    let mut wo = OpenOptions::new();
    wo.write(true);
    let (_init_ent, oh) =
        block_on(sysroot_fs.create(&cred, &bin.handle, "init", 0o755, &wo)).unwrap();
    block_on(sysroot_fs.write_at(&oh, &elf, vfs::WriteAt::Offset(0))).unwrap();
    block_on(sysroot_fs.release(&oh)).unwrap();

    let root_backing = Rc::new(MountBacking::new(
        root_fs as Rc<dyn Filesystem>,
        FsType::TmpFs,
    ));
    let factory = Rc::new(vfs::DefaultFilesystemFactory::new(Rc::new(|| (0, 0))));
    let vfs = block_on(Vfs::boot("test-h10", root_backing, "tmpfs", factory)).unwrap();
    let ns = vfs.system_namespace();
    let _ = block_on(vfs.mount_on_namespace(
        &ns,
        &cred,
        Rc::new(MountBacking::new(
            sysroot_fs as Rc<dyn Filesystem>,
            FsType::TmpFs,
        )),
        None,
        "sysroot",
        "/sysroot",
        MountFlags::default(),
        0,
        None,
    ))
    .unwrap();

    let err = block_on(validate_stage2_init_in_sysroot_detailed(
        &vfs,
        "/usr/bin/init",
    ))
    .unwrap_err();
    assert_eq!(err.errno, Errno::ENOEXEC);
    assert!(
        err.message.contains("ELF"),
        "unexpected message: {}",
        err.message
    );
}

#[test]
fn h11_standalone_rejects_cloud_esp_and_preserves_unioned_ro_esp_scope() {
    let mut cloud_preset = abi::boot::default_local_bls_entry(None, "4.0.0-os");
    cloud_preset = cloud_preset
        .with_source(abi::boot::BlsEntrySource::Cloud {
            tenant: "org-acme".into(),
            volume_id: "sr_acme_default_esp".into(),
        })
        .unwrap();
    // Standalone boot MUST reject `cloud:` entry ID, `cloud:` preset, and Cloud ESP opts.
    assert!(
        validate_standalone_local_esp_request(
            Some("cloud:org-acme/sr_acme_default_esp/os-local.conf"),
            None,
            None,
            None,
        )
        .is_err()
    );
    assert!(validate_standalone_local_esp_request(None, Some(&cloud_preset), None, None).is_err());
    assert!(validate_standalone_local_esp_request(None, None, Some("org-acme"), None).is_err());
    assert!(
        validate_standalone_local_esp_request(None, None, None, Some("sr_acme_default_esp"))
            .is_err()
    );
    let local_preset = abi::boot::default_local_bls_entry(None, "4.0.0-os");
    assert!(
        validate_standalone_local_esp_request(
            Some("local:os-local.conf"),
            Some(&local_preset),
            None,
            None,
        )
        .is_ok()
    );

    // R2-H13: Unioned Stage 0 scope (distinct RW Cloud root + Cloud ESP) WITHOUT `ro_volume_ids`
    // (and `volumes_ro = false`) MUST be rejected fail-closed with EACCES!
    let unioned_rw_esp = RemoteScope {
        volumes: true,
        volumes_ro: false,
        volume_ids: vec!["sr_acme_default_root".into(), "sr_acme_default_esp".into()],
        ..RemoteScope::default()
    };
    assert_eq!(
        check_cloud_esp_ro_scope(&unioned_rw_esp, "sr_acme_default_esp")
            .unwrap_err()
            .errno,
        Errno::EACCES
    );
    // Pinning the ESP volume in `ro_volume_ids` authorizes ESP RO reopen while keeping root RW!
    let mut unioned = unioned_rw_esp.clone();
    unioned.ro_volume_ids = vec!["sr_acme_default_esp".into()];
    assert!(check_cloud_esp_ro_scope(&unioned, "sr_acme_default_esp").is_ok());
    assert!(unioned.allows_volume("sr_acme_default_root", true));
    assert!(!unioned.allows_volume("sr_acme_default_esp", true));
    // Globally RO scope (`volumes_ro = true`) also authorizes ESP RO reopen.
    let mut global_ro = unioned_rw_esp;
    global_ro.volumes_ro = true;
    assert!(check_cloud_esp_ro_scope(&global_ro, "sr_acme_default_esp").is_ok());
    // Scope missing the Cloud ESP volume or using empty wildcard fails closed with EACCES.
    let mut root_only = unioned.clone();
    root_only.volume_ids = vec!["sr_acme_default_root".into()];
    assert_eq!(
        check_cloud_esp_ro_scope(&root_only, "sr_acme_default_esp")
            .unwrap_err()
            .errno,
        Errno::EACCES
    );
    let mut wildcard = unioned.clone();
    wildcard.volume_ids.clear();
    assert_eq!(
        check_cloud_esp_ro_scope(&wildcard, "sr_acme_default_esp")
            .unwrap_err()
            .errno,
        Errno::EACCES
    );
}

#[test]
fn r2_h7_locked_uki_cowfs_local_auto_cannot_be_bypassed_by_ephemeral_or_snapshot_profile() {
    let eph_profile = BootProfile {
        root: RootSpec::Ephemeral,
        ..BootProfile::default()
    };
    let resolved_eph =
        resolve_desktop_cowfs_local_spec(None, false, &eph_profile, None, true).unwrap();
    assert!(matches!(
        resolved_eph.spec,
        RootSpec::CowFs {
            volume_uuid: None,
            ..
        }
    ));

    let snap_profile = BootProfile {
        root: RootSpec::Snapshot {
            volume_uuid: "vol-1".into(),
            snapshot: "snap-1".into(),
        },
        ..BootProfile::default()
    };
    let snap_hint = ("vol-1".to_string(), "snap-1".to_string());
    // With `uki_locked = true`, even an `explicit_snapshot` hint cannot replace `CowFs`!
    let resolved_locked =
        resolve_desktop_cowfs_local_spec(None, true, &snap_profile, Some(&snap_hint), true)
            .unwrap();
    assert!(matches!(
        resolved_locked.spec,
        RootSpec::CowFs {
            volume_uuid: None,
            ..
        }
    ));
    assert!(resolved_locked.read_only);
    assert!(!resolved_locked.may_provision);

    // With `uki_locked = false` and an explicit default-entry snapshot hint, Snapshot is allowed.
    let resolved_unlocked = resolve_desktop_cowfs_local_spec(
        Some("vol-1"),
        true,
        &snap_profile,
        Some(&snap_hint),
        false,
    )
    .unwrap();
    assert!(matches!(resolved_unlocked.spec, RootSpec::Snapshot { .. }));
}

#[test]
fn live_1143_cloud_control_strips_volume_pin_only_for_full_interactive_session() {
    let desktop_scope = RemoteScope {
        cloud_fs: true,
        volumes: true,
        volume_ids: vec!["vol_esp".into(), "vol_src".into()],
        ro_volume_ids: vec!["vol_esp".into()],
        registry_pull: true,
        registry_repos: vec!["acme/devtools".into()],
        ..Default::default()
    };
    assert!(crate::should_strip_volume_pin_for_cloud_control(
        &desktop_scope,
        None
    ));
    let stripped = crate::strip_volume_pin_for_cloud_control(&desktop_scope);
    assert!(stripped.cloud_fs);
    assert!(!stripped.volumes);
    assert!(stripped.volume_ids.is_empty());
    // R4-H11 (#134): ALWAYS keep `ro_volume_ids` intact as a standalone write-denial list so
    // Worker's `sysroot_forced_ro` protects RO Cloud ESP volumes on DELETE/PATCH/POSIX writes.
    assert_eq!(stripped.ro_volume_ids, vec!["vol_esp".to_string()]);
    // Live #1161: keep `registry_pull`, `registry_push`, and `registry_repos` intact so
    // `/api/cloud/catalog` read/publish work (`has_narrow_resource_pin()` ignores `registry_*`).
    assert!(stripped.registry_pull);
    assert_eq!(stripped.registry_repos, vec!["acme/devtools".to_string()]);
    // Attenuation check for a scope without `ro_volume_ids` (standalone `ro_volume_ids`
    // preservation in `RemoteScope::attenuate` lands in `crates/abi/src/auth_v2.rs`, #1186).
    let no_ro_scope = RemoteScope {
        ro_volume_ids: Vec::new(),
        ..desktop_scope.clone()
    };
    let stripped_no_ro = crate::strip_volume_pin_for_cloud_control(&no_ro_scope);
    assert_eq!(
        no_ro_scope.attenuate_without_net(&stripped_no_ro),
        stripped_no_ro
    );

    // Interactive desktop session with `cloud_fs: false` (Phase 1 default) plus another
    // desktop capability (`devices` / `containers`) also strips cleanly and stays non-empty.
    let desktop_no_cfs = RemoteScope {
        cloud_fs: false,
        devices: vec!["archive".into()],
        containers: true,
        ..desktop_scope.clone()
    };
    assert!(crate::should_strip_volume_pin_for_cloud_control(
        &desktop_no_cfs,
        None
    ));
    let stripped_no_cfs = crate::strip_volume_pin_for_cloud_control(&desktop_no_cfs);
    assert!(!stripped_no_cfs.is_empty());
    assert!(stripped_no_cfs.volume_ids.is_empty());
    assert_eq!(stripped_no_cfs.ro_volume_ids, vec!["vol_esp".to_string()]);

    // Already-standalone `ro_volume_ids` (`volumes == false && volume_ids.is_empty()`) does
    // not trigger redundant CloudControl stripping.
    assert!(!crate::should_strip_volume_pin_for_cloud_control(
        &stripped, None
    ));

    // Strictly volume-only token (no cloud_fs, devices, containers, or relay) stays pinned!
    let vol_only = RemoteScope {
        cloud_fs: false,
        ..desktop_scope.clone()
    };
    assert!(!crate::should_strip_volume_pin_for_cloud_control(
        &vol_only, None
    ));

    // Org/namespace/sysroot-pinned token stays strictly pinned!
    let org_pinned = RemoteScope {
        org_id: Some("org:acme".into()),
        ..desktop_scope.clone()
    };
    assert!(!crate::should_strip_volume_pin_for_cloud_control(
        &org_pinned,
        None
    ));

    // Process with explicit `scope_cap` pinning `volume_ids` stays strictly pinned!
    let cap = RemoteScope {
        cloud_fs: true,
        volumes: true,
        volume_ids: vec!["vol_src".into()],
        ..Default::default()
    };
    assert!(!crate::should_strip_volume_pin_for_cloud_control(
        &desktop_scope,
        Some(&cap)
    ));
}

#[test]
fn r3_h18_h19_live_1161_cloud_control_strip_cache_transitions_and_local_root() {
    let base_no_cfs = RemoteScope {
        cloud_fs: false,
        containers: true,
        volumes: true,
        volume_ids: vec!["vol_root".into(), "vol_esp".into()],
        ro_volume_ids: vec!["vol_esp".into()],
        registry_pull: true,
        registry_push: true,
        registry_repos: vec!["acme/devtools".into()],
        ..Default::default()
    };
    let stripped = crate::strip_volume_pin_for_cloud_control(&base_no_cfs);
    assert!(!stripped.volumes);
    assert!(stripped.volume_ids.is_empty());
    // R4-H11: standalone `ro_volume_ids` write-denial list stays intact after strip.
    assert_eq!(stripped.ro_volume_ids, vec!["vol_esp".to_string()]);
    // Live #1161: keep registry permissions intact on stripped CloudControl tokens.
    assert!(stripped.registry_pull);
    assert!(stripped.registry_push);
    assert_eq!(stripped.registry_repos, vec!["acme/devtools".to_string()]);

    // R3-H18 / R4-H23: cache transitions succeed when `cloud_fs == false` in both directions
    // ONLY when `cached_stripped_for_cloud_control == true` on upgrade back to `Volumes`.
    assert!(crate::can_transition_control_strip_cache(
        &base_no_cfs,
        false,
        &base_no_cfs,
        None,
        crate::ServiceMintKind::CloudControl,
    ));
    assert!(crate::can_transition_control_strip_cache(
        &stripped,
        true,
        &base_no_cfs,
        None,
        crate::ServiceMintKind::Volumes,
    ));
    // R4-H23: Worker-stamped `policy_epoch` still permits genuine stripped -> Volumes restore.
    let stripped_with_epoch = RemoteScope {
        policy_epoch: Some(42),
        ..stripped.clone()
    };
    assert!(crate::can_transition_control_strip_cache(
        &stripped_with_epoch,
        true,
        &base_no_cfs,
        None,
        crate::ServiceMintKind::Volumes,
    ));
    // R4-H23: Explicitly attenuated per-process credential (`cached_stripped_for_cloud_control
    // == false`) MUST NEVER broaden back to full session scope, even with identical fields!
    assert!(!crate::can_transition_control_strip_cache(
        &stripped,
        false,
        &base_no_cfs,
        None,
        crate::ServiceMintKind::Volumes,
    ));
    // R4-H23: Stale `Registry` upgrade arms are removed — never broaden registry_pull/push!
    let narrowed_reg = RemoteScope {
        registry_push: false,
        ..stripped.clone()
    };
    assert!(!crate::can_transition_control_strip_cache(
        &narrowed_reg,
        true,
        &base_no_cfs,
        None,
        crate::ServiceMintKind::Registry { write: true },
    ));
    assert!(!crate::can_transition_control_strip_cache(
        &narrowed_reg,
        false,
        &base_no_cfs,
        None,
        crate::ServiceMintKind::Volumes,
    ));
    let no_reg_pull = RemoteScope {
        registry_pull: false,
        registry_push: false,
        registry_repos: Vec::new(),
        ..stripped.clone()
    };
    assert!(!crate::can_transition_control_strip_cache(
        &no_reg_pull,
        true,
        &base_no_cfs,
        None,
        crate::ServiceMintKind::Registry { write: false },
    ));
    // R3-H18: `ro_volume_ids`-only pin with `volumes: true` also triggers `want_strip`.
    let ro_only_pin = RemoteScope {
        volume_ids: Vec::new(),
        ro_volume_ids: vec!["vol_esp".into()],
        ..base_no_cfs.clone()
    };
    assert!(crate::can_transition_control_strip_cache(
        &ro_only_pin,
        false,
        &ro_only_pin,
        None,
        crate::ServiceMintKind::CloudControl,
    ));
    // Mismatched `ro_volume_ids` (e.g. missing session RO pin) NEVER upgrades to `Volumes`.
    assert!(!crate::can_transition_control_strip_cache(
        &RemoteScope {
            volumes: false,
            volume_ids: Vec::new(),
            ro_volume_ids: Vec::new(),
            ..base_no_cfs.clone()
        },
        true,
        &base_no_cfs,
        None,
        crate::ServiceMintKind::Volumes,
    ));
    // Strictly volume-only session (no desktop cap) never transitions.
    let vol_only = RemoteScope {
        containers: false,
        ..base_no_cfs.clone()
    };
    assert!(!crate::can_transition_control_strip_cache(
        &vol_only,
        false,
        &vol_only,
        None,
        crate::ServiceMintKind::CloudControl,
    ));

    // R5-H14: Explicitly narrowed per-process `volume_ids: [vol_root]` credential (even with
    // NO separate `scope_cap`!) MUST NOT transition/strip `volume_ids` on `CloudControl`, and
    // `decide_cached_remote_for_service` MUST return `Reuse` keeping `volume_ids: [vol_root]`.
    let narrowed_vol = RemoteScope {
        volume_ids: vec!["vol_root".into()],
        ..base_no_cfs.clone()
    };
    assert!(!crate::can_transition_control_strip_cache(
        &narrowed_vol,
        false,
        &base_no_cfs,
        None,
        crate::ServiceMintKind::CloudControl,
    ));
    use abi::contract::InstanceIdentity;
    use kernel::init::Init;
    use kernel::login::Session as LoginSession;
    use kernel::proc_table::{LocalCred, LocalProcessTable, RemoteCredRef, SpawnSpec};
    use os_net_policy::RemoteScopeExt;
    let mk_cred = |tok: &str, scope: RemoteScope, cloud_access: bool| RemoteCredRef {
        token: tok.into(),
        uid: 1000,
        gid: 1000,
        groups: vec![1000],
        instance_id: "test-inst".into(),
        lineage: "lin-1".into(),
        cloud_access,
        scope,
    };
    let narrowed_cred = mk_cred("tok-narrow-v1", narrowed_vol.clone(), false);
    assert_eq!(
        crate::decide_cached_remote_for_service(
            &narrowed_cred,
            false,
            Some(&base_no_cfs),
            None,
            crate::ServiceMintKind::CloudControl,
        ),
        crate::CachedRemoteDecision::Reuse,
        "narrowed volume_ids=[vol_root] cred must be reused intact for CloudControl"
    );
    assert_eq!(narrowed_cred.scope.volume_ids, vec!["vol_root".to_string()]);
    // Conversely, full eligible session scope (even with server-stamped policy_epoch) DOES
    // transition to strip `volume_ids` while retaining `ro_volume_ids`.
    let full_cred = mk_cred(
        "tok-full",
        RemoteScope {
            policy_epoch: Some(9),
            ..base_no_cfs.clone()
        },
        false,
    );
    assert_eq!(
        crate::decide_cached_remote_for_service(
            &full_cred,
            false,
            Some(&base_no_cfs),
            None,
            crate::ServiceMintKind::CloudControl,
        ),
        crate::CachedRemoteDecision::TransitionStrip,
    );
    // Full scope with `cloud_access` dropped below `eff.cloud_fs` must NOT strip/re-mint.
    let mut full_cfs = base_no_cfs.clone();
    full_cfs.cloud_fs = true;
    let dropped_cfs_cred = mk_cred("tok-no-cfs", full_cfs.clone(), false);
    assert_eq!(
        crate::decide_cached_remote_for_service(
            &dropped_cfs_cred,
            false,
            Some(&full_cfs),
            None,
            crate::ServiceMintKind::CloudControl,
        ),
        crate::CachedRemoteDecision::Reuse,
    );

    // R5-H15 / R5-M14 / R5-L4: Explicit ceiling persists across `force_refresh`
    // (`clear_remote_for_refresh_preserving_ceiling`), stale generation rejects in-flight
    // automatic `bind_minted_remote_checked`, re-exec transfers strip provenance, and
    // server-reported token retirement prunes `stripped_control_tokens`.
    let (state_rc, pid) = {
        let now = 1_700_000_000u64;
        let account = LocalAccount::default();
        let mut table = LocalProcessTable::new(
            InstanceIdentity {
                instance: "test-inst".into(),
                host: "browser".into(),
            },
            now,
        );
        let _ = table.boot_init("boot-1", now);
        let mut cred = LocalCred::local_only(account.identity(), 0o022);
        cred.cloud_access = true;
        let pid = table
            .spawn(SpawnSpec::new("/usr/bin/settings", cred, "browser"), now)
            .expect("spawn settings proc")
            .pid;
        let state = Rc::new(RefCell::new(crate::State {
            instance_id: "test-inst".into(),
            host_proof: "proof".into(),
            boot: "boot-1".into(),
            namespace: "test-inst".into(),
            table,
            account: account.clone(),
            account_epoch: 1,
            proc_account_epoch: HashMap::new(),
            cloud_session: Some(crate::CloudSession {
                cloud_user: "alice".into(),
                cloud_uid: 1000,
                cloud_gid: 1000,
                cloud_groups: vec![1000],
                local_uid: account.uid,
                login_generation: 1,
                scope: base_no_cfs.clone(),
                page_token: "page-tok".into(),
                signed_in_at: now,
                revoked: false,
            }),
            cloud_session_gen: 1,
            attachment_lock: Default::default(),
            cloud_root_active: false,
            sudo_timestamps: BTreeMap::new(),
            remote_attached: true,
            host_epoch: 0,
            pending_revocations: Vec::new(),
            pending_cgroup_effects: Default::default(),
            volume_tokens: Default::default(),
            stripped_control_tokens: Default::default(),
            explicit_proc_scope_ceilings: BTreeMap::new(),
            next_proc_cred_gen: 1,
            proc_cred_gen: BTreeMap::new(),
            pending_detach: false,
            attached_devices: BTreeMap::new(),
            init_state: Init::new("boot-1".into(), now),
            login_session: LoginSession::new("test-inst:s1".into(), account.uid, now + 86_400, now),
            login_profiles: BTreeMap::new(),
            seat_policies: BTreeMap::new(),
            boot_seq: 1,
            session_seq: 1,
        }));
        (state, pid)
    };
    {
        let mut st = state_rc.borrow_mut();
        let id = st.table.proc(pid).unwrap().cred.identity.clone();
        // Simulate a process holding an explicitly narrowed `volume_ids: [vol_root]` bearer
        // with NO separate `allowed_remote_scope` and NO pre-populated ceiling yet.
        st.table
            .set_cred(
                "browser",
                pid,
                id,
                Some(mk_cred(
                    "tok-narrow-pre-refresh",
                    RemoteScope {
                        policy_epoch: Some(42),
                        ..narrowed_vol.clone()
                    },
                    false,
                )),
            )
            .unwrap();
        let gen_before_refresh = st.proc_cred_gen(pid);
        // Portal `force_refresh` clears bearer, preserves narrowed ceiling WITHOUT freezing
        // the stale `policy_epoch: Some(42)`!
        st.clear_remote_for_refresh_preserving_ceiling(pid, "tok-narrow-pre-refresh");
        assert!(st.table.proc(pid).unwrap().cred.remote.is_none());
        assert_ne!(st.proc_cred_gen(pid), gen_before_refresh);
        let eff_cap = st
            .effective_proc_scope_cap(pid)
            .expect("explicit ceiling must persist across clear_remote_for_refresh");
        assert_eq!(eff_cap.volume_ids, vec!["vol_root".to_string()]);
        assert_eq!(eff_cap.policy_epoch, None);
        assert!(
            !crate::should_strip_volume_pin_for_cloud_control(&base_no_cfs, Some(&eff_cap)),
            "refresh of narrowed volume_ids=[vol_root] must NOT strip volume pin"
        );
        // Intersecting refreshed session scope + epoch 43 keeps `volume_ids: [vol_root]`.
        let reminted_scope = kernel::proc_table::intersect_remote_scope(&base_no_cfs, &eff_cap);
        assert_eq!(reminted_scope.volume_ids, vec!["vol_root".to_string()]);
        let epoch_43_issued = RemoteScope {
            policy_epoch: Some(43),
            ..reminted_scope.clone()
        };
        assert_eq!(eff_cap.attenuate(&epoch_43_issued), epoch_43_issued);

        // R5-H15: Stale in-flight automatic mint (snapshotted BEFORE narrowing) MUST fail
        // with `ESTALE` and MUST NOT overwrite the newer explicitly narrowed credential!
        let narrow_gen = st.proc_cred_gen(pid);
        let newer_narrow = mk_cred("tok-narrow-new", epoch_43_issued, false);
        assert!(
            st.bind_minted_remote_checked("browser", pid, narrow_gen, newer_narrow, false)
                .is_ok()
        );
        let stale_broad = mk_cred("tok-stale-broad", base_no_cfs.clone(), false);
        assert_eq!(
            st.bind_minted_remote_checked("browser", pid, gen_before_refresh, stale_broad, false),
            Err(Errno::ESTALE)
        );
        assert_eq!(
            st.table
                .proc(pid)
                .unwrap()
                .cred
                .remote
                .as_ref()
                .map(|r| r.token.as_str()),
            Some("tok-narrow-new"),
            "stale automatic mint must not overwrite newer narrowed credential"
        );

        // Un-attenuated process stripped for `CloudControl`:
        // 1) `reexec` transfers `stripped_control_tokens` provenance (`R5-M14`).
        // 2) `clear_remote_for_refresh_preserving_ceiling` does NOT freeze `volumes: false`.
        // 3) `retire_revoked_remote_token` prunes `stripped_control_tokens` (`R5-L4`).
        st.clear_proc_cred_tracking(pid);
        let g0 = st.proc_cred_gen(pid);
        let stripped_old = mk_cred("tok-strip-1", stripped.clone(), false);
        let stripped_new = mk_cred(
            "tok-strip-2",
            RemoteScope {
                policy_epoch: Some(50),
                ..stripped.clone()
            },
            false,
        );
        st.bind_minted_remote_checked("browser", pid, g0, stripped_old.clone(), true)
            .unwrap();
        assert!(st.stripped_control_tokens.contains("tok-strip-1"));
        st.transfer_stripped_provenance_on_reexec(
            Some(&stripped_old),
            Some(&stripped_new),
            true,
            &["tok-strip-1".to_string()],
        );
        assert!(!st.stripped_control_tokens.contains("tok-strip-1"));
        assert!(st.stripped_control_tokens.contains("tok-strip-2"));
        let g1 = st.proc_cred_gen(pid);
        st.bind_minted_remote_checked("browser", pid, g1, stripped_new, true)
            .unwrap();
        st.clear_remote_for_refresh_preserving_ceiling(pid, "tok-strip-2");
        assert!(
            st.effective_proc_scope_cap(pid).is_none(),
            "refreshing a genuinely stripped CloudControl token must NOT freeze volumes=false"
        );
        assert!(!st.stripped_control_tokens.contains("tok-strip-2"));

        let g2 = st.proc_cred_gen(pid);
        let stripped_rev = mk_cred("tok-strip-rev", stripped.clone(), false);
        st.bind_minted_remote_checked("browser", pid, g2, stripped_rev, true)
            .unwrap();
        assert!(st.stripped_control_tokens.contains("tok-strip-rev"));
        st.retire_revoked_remote_token("tok-strip-rev");
        assert!(!st.stripped_control_tokens.contains("tok-strip-rev"));

        // R6-H12: Reject attenuation that drops non-empty positive `volume_ids` while
        // retaining control-plane capabilities (`cloud_fs`, `registry_*`, `containers`, etc.).
        let pinned_parent = RemoteScope {
            cloud_fs: true,
            volumes: true,
            volume_ids: vec!["vol-root".into()],
            registry_pull: true,
            ..RemoteScope::default()
        };
        let drop_volumes_req = RemoteScope {
            cloud_fs: true,
            volumes: false,
            ..RemoteScope::default()
        };
        let drop_volumes_eff = pinned_parent.attenuate(&drop_volumes_req);
        assert!(drop_volumes_eff.volume_ids.is_empty());
        assert!(crate::drops_positive_volume_pin_with_control_caps(
            &pinned_parent,
            &drop_volumes_eff
        ));
        let disjoint_req = RemoteScope {
            cloud_fs: true,
            volumes: true,
            volume_ids: vec!["vol-other".into()],
            ..RemoteScope::default()
        };
        let disjoint_eff = pinned_parent.attenuate(&disjoint_req);
        assert!(disjoint_eff.volume_ids.is_empty());
        assert!(crate::drops_positive_volume_pin_with_control_caps(
            &pinned_parent,
            &disjoint_eff
        ));
        let reg_only_req = RemoteScope {
            volumes: false,
            registry_pull: true,
            ..RemoteScope::default()
        };
        assert!(crate::drops_positive_volume_pin_with_control_caps(
            &pinned_parent,
            &pinned_parent.attenuate(&reg_only_req)
        ));
        let same_vol_eff = pinned_parent.attenuate(&RemoteScope {
            cloud_fs: true,
            volumes: true,
            volume_ids: vec!["vol-root".into()],
            ..RemoteScope::default()
        });
        assert!(!crate::drops_positive_volume_pin_with_control_caps(
            &pinned_parent,
            &same_vol_eff
        ));
        // Cached credential that dropped `scope_cap`'s positive `volume_ids` is denied.
        let leaked_ctrl = mk_cred("tok-leak", drop_volumes_eff.clone(), true);
        assert_eq!(
            crate::decide_cached_remote_for_service(
                &leaked_ctrl,
                false,
                Some(&pinned_parent),
                Some(&pinned_parent),
                crate::ServiceMintKind::CloudControl,
            ),
            crate::CachedRemoteDecision::Deny
        );

        // R6-H13: `!cloud_access` `NetEgress`/`Overlay` exception requires an affirmative
        // `LocalCred.allowed_remote_scope` (NEVER `explicit_proc_scope_ceilings` alone!), and
        // `retire_revoked_remote_token` zeros any retained explicit ceiling.
        let net_scope = RemoteScope {
            net: Some(abi::net_ctl::NetScope {
                rules: vec![abi::net_ctl::EgressRule {
                    host: abi::net_ctl::HostMatch::Exact("example.com".into()),
                    ports: vec![abi::net_ctl::PortRange {
                        start: 443,
                        end: 443,
                    }],
                    tls: Default::default(),
                }],
                quota: Default::default(),
            }),
            ro_volume_ids: vec!["vol-esp".into()],
            ..RemoteScope::default()
        };
        assert!(
            !crate::explicit_no_cloud_service_grant(
                crate::ServiceMintKind::NetEgress,
                None,
                Some(&net_scope),
            ),
            "ceiling alone without affirmative LocalCred.allowed_remote_scope must NOT grant NetEgress"
        );
        assert!(crate::explicit_no_cloud_service_grant(
            crate::ServiceMintKind::NetEgress,
            Some(&net_scope),
            Some(&net_scope),
        ));
        let rev_id = st.table.proc(pid).unwrap().cred.identity.clone();
        let rev_pid = st
            .table
            .spawn(
                kernel::proc_table::SpawnSpec::new(
                    "/usr/bin/net-worker",
                    kernel::proc_table::LocalCred {
                        identity: rev_id.clone(),
                        umask: 0o022,
                        cloud_access: true,
                        allowed_remote_scope: None,
                        remote: None,
                    },
                    "browser",
                ),
                20,
            )
            .unwrap()
            .pid;
        let rev_g = st.bump_proc_cred_gen(rev_pid);
        assert_ne!(rev_g, 0, "R6-M18: fresh PID generation must never be 0");
        st.narrow_explicit_proc_scope_ceiling(rev_pid, net_scope.clone());
        let rev_g2 = st.proc_cred_gen(rev_pid);
        st.bind_minted_remote_checked(
            "browser",
            rev_pid,
            rev_g2,
            mk_cred("tok-net-rev", net_scope.clone(), false),
            false,
        )
        .unwrap();
        st.retire_revoked_remote_token("tok-net-rev");
        assert!(!st.table.proc(rev_pid).unwrap().cred.cloud_access);
        let post_rev_cap = st.effective_proc_scope_cap(rev_pid).unwrap();
        assert!(
            !post_rev_cap.has_net(),
            "revoked ceiling must lose NetEgress"
        );
        assert!(
            post_rev_cap.ro_volume_ids.contains(&"vol-esp".to_string()),
            "zeroed ceiling preserves ro_volume_ids write denial"
        );

        // R6-H14: Explicit remote bearer broader than persistent `effective_proc_scope_cap`
        // is rejected with EACCES before `set_cred`, and device consumers consult full cap.
        let dev_cap = RemoteScope {
            devices: vec!["audio".into()],
            ..RemoteScope::default()
        };
        let broader_dev = RemoteScope {
            devices: vec!["audio".into(), "gpu".into()],
            ..RemoteScope::default()
        };
        assert_eq!(
            crate::validate_explicit_remote_against_ceiling(Some(&dev_cap), &broader_dev)
                .unwrap_err()
                .errno,
            Errno::EACCES
        );
        assert_eq!(
            crate::validate_explicit_remote_against_ceiling(
                Some(&pinned_parent),
                &drop_volumes_eff
            )
            .unwrap_err()
            .errno,
            Errno::EACCES
        );
        assert!(crate::validate_explicit_remote_against_ceiling(Some(&dev_cap), &dev_cap).is_ok());

        // R6-H15: `clear_all_remote_cred_tracking` disables `cloud_access` on a bearerless
        // process mid-`clear_remote_for_refresh_preserving_ceiling` BEFORE clearing ceilings.
        let mid_pid = st
            .table
            .spawn(
                kernel::proc_table::SpawnSpec::new(
                    "/usr/bin/mid-refresh",
                    kernel::proc_table::LocalCred {
                        identity: rev_id,
                        umask: 0o022,
                        cloud_access: true,
                        allowed_remote_scope: None,
                        remote: None,
                    },
                    "browser",
                ),
                21,
            )
            .unwrap()
            .pid;
        let mid_g = st.bump_proc_cred_gen(mid_pid);
        st.bind_minted_remote_checked(
            "browser",
            mid_pid,
            mid_g,
            mk_cred("tok-mid-narrow", pinned_parent.clone(), true),
            false,
        )
        .unwrap();
        st.clear_remote_for_refresh_preserving_ceiling(mid_pid, "tok-mid-narrow");
        assert!(st.table.proc(mid_pid).unwrap().cred.remote.is_none());
        assert!(st.table.proc(mid_pid).unwrap().cred.cloud_access);
        st.clear_all_remote_cred_tracking();
        assert!(
            !st.table.proc(mid_pid).unwrap().cred.cloud_access,
            "R6-H15: bearerless narrowed process mid-refresh must lose cloud_access on session invalidation"
        );
        assert!(st.explicit_proc_scope_ceilings.is_empty());

        // R6-M18: Exited & cleared PID followed by fresh generation never aliases 0 or old gen.
        let old_gen = st.proc_cred_gen(mid_pid);
        assert_ne!(old_gen, 0);
        st.clear_proc_cred_tracking(mid_pid);
        let new_gen = st.bump_proc_cred_gen(mid_pid);
        assert_ne!(new_gen, 0);
        assert_ne!(new_gen, old_gen);

        // R6-H11: `Stage1BootAttempt::cleanup` preserves contaminated `/sysroot` subtree when
        // `preserve_sysroot_on_cleanup` is true, and detaches normally when false.
        let root_fs = Rc::new(vfs::fs::memfs::MemFs::new(
            vfs::FsId("mem:r6-h11-root".into()),
            76,
            0,
            0,
            0o755,
            Box::new(|| (0, 0)),
        ));
        let factory = Rc::new(vfs::DefaultFilesystemFactory::new(Rc::new(|| (0, 0))));
        let kvfs = vfs::now_or_never(vfs::Vfs::boot(
            "r6-h11-test",
            Rc::new(vfs::MountBacking::new(root_fs, vfs::FsType::TmpFs)),
            "tmpfs",
            factory,
        ))
        .unwrap()
        .unwrap();
        let rcred = vfs::Cred::root();
        let kns = kvfs.system_namespace();
        vfs::now_or_never(kvfs.mkdirat(1, vfs::StartAnchor::Root, "/sysroot", 0o755))
            .unwrap()
            .unwrap();
        let sr_fs = Rc::new(vfs::fs::memfs::MemFs::new(
            vfs::FsId("mem:r6-h11-sr".into()),
            77,
            0,
            0,
            0o755,
            Box::new(|| (0, 0)),
        ));
        let sr_id = vfs::now_or_never(kvfs.mount_on_namespace(
            &kns,
            &rcred,
            Rc::new(vfs::MountBacking::new(sr_fs, vfs::FsType::TmpFs)),
            None,
            "tmpfs",
            "/sysroot",
            vfs::MountFlags::default(),
            0,
            None,
        ))
        .unwrap()
        .unwrap();
        let mut blocked_attempt = Stage1BootAttempt {
            sysroot: Some(sr_id),
            preserve_sysroot_on_cleanup: true,
            ..Stage1BootAttempt::default()
        };
        assert_eq!(
            blocked_attempt.detach_sysroot_on_cleanup(&kns),
            Err(Errno::EBUSY)
        );
        assert!(
            kns.borrow().contains_mount(sr_id),
            "R6-H11: Stage1BootAttempt::cleanup must NOT detach preserved /sysroot"
        );
        let mut clean_attempt = Stage1BootAttempt {
            sysroot: Some(sr_id),
            preserve_sysroot_on_cleanup: false,
            ..Stage1BootAttempt::default()
        };
        assert_eq!(clean_attempt.detach_sysroot_on_cleanup(&kns), Ok(()));
        assert!(!kns.borrow().contains_mount(sr_id));
    }

    // R3-H19: `/api/volumes/...` endpoints on `/dev/cloud-ctl` mint `ServiceMintKind::Volumes`.
    assert!(matches!(
        cloud_ctl_mint_kind("/api/volumes/vol-1/dek-requests?status=pending"),
        crate::ServiceMintKind::Volumes
    ));
    assert!(matches!(
        cloud_ctl_mint_kind("/api/volumes/vol-1/dek-requests/req-1/approve"),
        crate::ServiceMintKind::Volumes
    ));
    assert!(matches!(
        cloud_ctl_mint_kind("/api/volumes/members-keys?volume=vol-1"),
        crate::ServiceMintKind::Volumes
    ));
    assert!(matches!(
        cloud_ctl_mint_kind("/api/cloud/catalog"),
        crate::ServiceMintKind::CloudControl
    ));

    // R3-H19 / #1161: local `uid == 0` (`sudo sysrootctl attach` / `sudo iamctl dek`) allowed
    // for `Volumes` & `CloudControl` ONLY in active `login_generation` with `cloud_allowed`.
    assert!(crate::local_root_mint_allowed(
        crate::ServiceMintKind::Volumes,
        0,
        Some(7),
        7,
        true,
        false
    ));
    assert!(crate::local_root_mint_allowed(
        crate::ServiceMintKind::CloudControl,
        0,
        Some(7),
        7,
        true,
        false
    ));
    assert!(!crate::local_root_mint_allowed(
        crate::ServiceMintKind::Volumes,
        0,
        Some(6),
        7,
        true,
        false
    ));
    assert!(!crate::local_root_mint_allowed(
        crate::ServiceMintKind::Volumes,
        0,
        Some(7),
        7,
        false,
        false
    ));
    assert!(!crate::local_root_mint_allowed(
        crate::ServiceMintKind::Volumes,
        1000,
        Some(7),
        7,
        true,
        false
    ));
}

#[test]
fn r3_b1_encrypted_registry_only_mount_fails_closed_with_eopnotsupp() {
    let err = resolve_oci_registry_mount_crypto("sr:acme:default:priv", false).unwrap_err();
    assert_eq!(err.errno, Errno::EOPNOTSUPP);
    let pub_ctx = resolve_oci_registry_mount_crypto("sr:official:default:base", true).unwrap();
    assert!(!pub_ctx.is_encrypted());
}

#[test]
fn r3_h11_uki_cowtree_root_pin_enforced_for_local_and_encrypted_remote_cowfs() {
    let head_a = "aa".repeat(48);
    let head_b = "bb".repeat(48);
    let tpl = "cc".repeat(48);
    let dig_a = cowtree::CasDigest::from_hex(&head_a).unwrap();
    let dig_b = cowtree::CasDigest::from_hex(&head_b).unwrap();

    let pin = parse_uki_cowtree_root_pin_digest(
        Some(&head_a),
        Some(abi::boot::EXPECTED_ROOT_KIND_COWFS_ROOT),
        Some(&tpl),
    )
    .unwrap();
    assert_eq!(pin, Some(dig_a));
    assert!(
        parse_uki_cowtree_root_pin_digest(
            Some(&"00".repeat(48)),
            Some(abi::boot::EXPECTED_ROOT_KIND_COWFS_ROOT),
            Some(&tpl),
        )
        .is_err()
    );
    assert_eq!(
        parse_uki_cowtree_root_pin_digest(
            Some(&tpl),
            Some(abi::boot::EXPECTED_ROOT_KIND_ROOT_TEMPLATE),
            Some(&tpl),
        )
        .unwrap(),
        None
    );

    // Encrypted remote CowFS (`public_pin = None`) still carries the UKI cowtree pin.
    assert_eq!(
        merge_remote_cowfs_root_pin(None, Some(dig_a)).unwrap(),
        Some(dig_a)
    );
    assert_eq!(
        merge_remote_cowfs_root_pin(Some(dig_a), Some(dig_a)).unwrap(),
        Some(dig_a)
    );
    assert!(merge_remote_cowfs_root_pin(Some(dig_a), Some(dig_b)).is_err());

    // Local CowFS opened head verification fails closed with `EACCES` on mismatch.
    assert!(verify_opened_cowfs_head_pin(&dig_a, Some(dig_a)).is_ok());
    assert!(verify_opened_cowfs_head_pin(&dig_a, None).is_ok());
    assert_eq!(
        verify_opened_cowfs_head_pin(&dig_b, Some(dig_a))
            .unwrap_err()
            .errno,
        Errno::EACCES
    );
}

#[test]
fn r3_h12_locked_writable_uuid_auto_persists_minted_volume_over_non_cowfs_profile() {
    for initial in [
        RootSpec::Ephemeral,
        RootSpec::Snapshot {
            volume_uuid: "vol-old".into(),
            snapshot: "snap1".into(),
        },
        RootSpec::CloudOptIn {
            subpath: Some("/".into()),
        },
    ] {
        let mut profile = BootProfile {
            root: initial.clone(),
            ..BootProfile::default()
        };
        persist_provisioned_cowfs_profile_root(
            &mut profile,
            "vol-minted-1",
            BootWriterMode::Exclusive,
            true,
            false,
        );
        assert_eq!(
            profile.root,
            RootSpec::CowFs {
                volume_uuid: Some("vol-minted-1".into()),
                writer_mode: BootWriterMode::Exclusive,
            }
        );

        // Explicit alternate UUID or read-only (`may_provision = false`) leaves profile alone.
        let mut untouched = BootProfile {
            root: initial.clone(),
            ..BootProfile::default()
        };
        persist_provisioned_cowfs_profile_root(
            &mut untouched,
            "vol-alt",
            BootWriterMode::Exclusive,
            true,
            true,
        );
        assert_eq!(untouched.root, initial);
        persist_provisioned_cowfs_profile_root(
            &mut untouched,
            "vol-ro",
            BootWriterMode::Exclusive,
            false,
            false,
        );
        assert_eq!(untouched.root, initial);
    }
}

#[test]
fn r3_h17_direct_vault_volume_scope_intersects_ro_volume_ids() {
    let unioned = RemoteScope {
        volumes: true,
        volume_ids: vec!["vol_root".into(), "vol_esp".into()],
        ro_volume_ids: vec!["vol_esp".into()],
        ..Default::default()
    };
    let rot_root = build_direct_vault_volume_scope(&unioned, Some("vol_root".into()));
    assert!(rot_root.volumes);
    assert!(!rot_root.volumes_ro);
    assert_eq!(rot_root.volume_ids, vec!["vol_root".to_string()]);
    assert!(
        rot_root.ro_volume_ids.is_empty(),
        "sibling RO esp must not leak into single-volume root rotation scope"
    );

    let rot_esp = build_direct_vault_volume_scope(&unioned, Some("vol_esp".into()));
    assert!(rot_esp.volumes);
    assert!(rot_esp.volumes_ro);
    assert_eq!(rot_esp.volume_ids, vec!["vol_esp".to_string()]);
    assert!(rot_esp.ro_volume_ids.is_empty());

    // R4-M17: omitting `volume_id` preserves a pinned session's `volume_ids` allowlist
    // rather than expanding to empty (all tenant volumes).
    let inherited = build_direct_vault_volume_scope(&unioned, None);
    assert_eq!(
        inherited.volume_ids,
        vec!["vol_root".to_string(), "vol_esp".to_string()]
    );
    assert_eq!(inherited.ro_volume_ids, vec!["vol_esp".to_string()]);

    let unpinned = RemoteScope {
        volumes: true,
        ro_volume_ids: vec!["vol_esp".into()],
        ..Default::default()
    };
    let all_vols = build_direct_vault_volume_scope(&unpinned, None);
    assert!(all_vols.volume_ids.is_empty());
    assert_eq!(all_vols.ro_volume_ids, vec!["vol_esp".to_string()]);
}

#[test]
fn r4_h16_ephemeral_root_fails_closed_when_uki_cowtree_pin_present() {
    assert!(check_ephemeral_root_against_uki_pin(None).is_ok());
    let pin = cowtree::CasDigest([0xabu8; 48]);
    let err = check_ephemeral_root_against_uki_pin(Some(pin)).unwrap_err();
    assert_eq!(err.errno, Errno::EACCES);
}

#[test]
fn r4_h19_converted_cowfs_profile_serializes_expected_json_shape() {
    let mut profile = BootProfile {
        root: RootSpec::Ephemeral,
        ..BootProfile::default()
    };
    persist_provisioned_cowfs_profile_root(
        &mut profile,
        "vol-converted-1",
        BootWriterMode::Exclusive,
        true,
        false,
    );
    let v = serde_json::to_value(&profile).unwrap();
    assert_eq!(
        v["root"],
        json!({
            "cow_fs": {
                "volume_uuid": "vol-converted-1",
                "writer_mode": "exclusive",
            }
        })
    );
}

#[test]
fn r8_h9_h10_h11_stage1_cleanup_owned_detach_and_pivot_id_checks() {
    let now = abi::fs::Timespec {
        sec: 1_735_020_000,
        nsec: 0,
    };
    let clk: Rc<dyn Fn() -> abi::fs::Timespec> = Rc::new(move || now);
    let head = Rc::new(cowtree::memory::MemoryHeadStore::new());
    let pack = Rc::new(cowtree::memory::MemoryPackStore::new());
    let vol = cowtree::VolumeId("vol-r8-h9".into());
    let rcred = Cred::root();
    let mut wo = abi::fs::OpenOptions::new();
    wo.write(true);

    vfs::now_or_never(async {
        CowFs::format_volume(&*head, &*pack, vol.clone(), 0, 0, 0o755, now)
            .await
            .unwrap();
        let sr_cowfs = Rc::new(
            CowFs::open(
                Rc::clone(&head),
                Rc::clone(&pack),
                vol.clone(),
                cowfs::CowFsOpenMode::ReadWrite(cowtree::WriterMode::Exclusive),
                cowfs::CowFsConfig::local_browser(Rc::clone(&clk)),
            )
            .await
            .unwrap(),
        );
        let sroot = sr_cowfs.root();
        sr_cowfs.mkdir(&rcred, &sroot, "boot", 0o755).await.unwrap();
        sr_cowfs
            .mkdir(&rcred, &sroot, "foreign", 0o755)
            .await
            .unwrap();
        sr_cowfs.mkdir(&rcred, &sroot, "mnt", 0o755).await.unwrap();
        let (_, oh) = sr_cowfs
            .create(&rcred, &sroot, "hello", 0o644, &wo)
            .await
            .unwrap();
        sr_cowfs
            .write_at(&oh, b"still-live", abi::fs::WriteAt::Offset(0))
            .await
            .unwrap();
        sr_cowfs.release(&oh).await.unwrap();
        sr_cowfs.commit_tx_group().await.unwrap();

        let stage1_root = Rc::new(MemFs::new(
            FsId("mem:r8-s1".into()),
            10,
            0,
            0,
            0o755,
            Box::new(|| (0, 0)),
        ));
        let factory = Rc::new(vfs::DefaultFilesystemFactory::new(Rc::new(|| (0, 0))));
        let kvfs = Vfs::boot(
            "r8-h9-test",
            Rc::new(MountBacking::new(stage1_root, FsType::TmpFs)),
            "tmpfs",
            factory,
        )
        .await
        .unwrap();
        let kns = kvfs.system_namespace();
        kvfs.mkdirat(1, StartAnchor::Root, "/sysroot", 0o755)
            .await
            .unwrap();
        let sr_id = kvfs
            .mount_on_namespace(
                &kns,
                &rcred,
                Rc::new(MountBacking::new(
                    Rc::clone(&sr_cowfs) as Rc<dyn Filesystem>,
                    FsType::Cowfs,
                )),
                None,
                "cowfs:vol-r8-h9",
                "/sysroot",
                MountFlags::default(),
                0,
                None,
            )
            .await
            .unwrap();
        let boot_fs = Rc::new(MemFs::new(
            FsId("mem:r8-boot".into()),
            11,
            0,
            0,
            0o755,
            Box::new(|| (0, 0)),
        ));
        let boot_id = kvfs
            .mount_on_namespace(
                &kns,
                &rcred,
                Rc::new(MountBacking::new(boot_fs, FsType::TmpFs)),
                None,
                "tmpfs",
                "/sysroot/boot",
                MountFlags::default(),
                0,
                None,
            )
            .await
            .unwrap();
        let foreign_fs = Rc::new(MemFs::new(
            FsId("mem:r8-foreign".into()),
            12,
            0,
            0,
            0o755,
            Box::new(|| (0, 0)),
        ));
        let foreign_id = kvfs
            .mount_on_namespace(
                &kns,
                &rcred,
                Rc::new(MountBacking::new(foreign_fs, FsType::TmpFs)),
                None,
                "tmpfs",
                "/sysroot/foreign",
                MountFlags::default(),
                0,
                None,
            )
            .await
            .unwrap();

        // Register `vd0` + `active_volumes` matching Stage 1 attachment.
        let vblk = vfs::vblk::VblkRegistry::new();
        let slot = vblk.attach(Rc::new(CowFsVolumeDevice::from_mounted(Rc::clone(
            &sr_cowfs,
        ))));
        assert_eq!(slot, "vd0");
        let mut active_vols =
            std::collections::HashMap::from([(vol.0.clone(), Rc::clone(&sr_cowfs))]);

        // R7-H10: Unblocked attempt with foreign child under `/sysroot` MUST fail closed with
        // `EBUSY`, flip `preserve_sysroot_on_cleanup = true`, and detach NOTHING.
        let mut attempt = Stage1BootAttempt::default();
        attempt.record_sysroot(sr_id);
        attempt.record_mount(boot_id);
        assert_eq!(attempt.detach_sysroot_on_cleanup(&kns), Err(Errno::EBUSY));
        assert!(attempt.preserve_sysroot_on_cleanup);
        assert!(kns.borrow().contains_mount(sr_id));
        assert!(kns.borrow().contains_mount(boot_id));
        assert!(kns.borrow().contains_mount(foreign_id));

        // R7-H9: Preserved cleanup keeps `vd0`, `active_volumes`, and the live `CowFs` open
        // so reading `/sysroot/hello` succeeds without `EBADF`.
        let retained = finalize_root_cowfs_on_cleanup(
            attempt.preserve_sysroot_on_cleanup,
            Rc::clone(&sr_cowfs),
            &mut active_vols,
            &vblk,
        )
        .await
        .ok()
        .expect("preserved cleanup should retain handle");
        assert!(retained.is_some());
        assert!(active_vols.contains_key(&vol.0));
        assert!(vblk.get("vd0").is_some());
        let fd = kvfs
            .openat(1, StartAnchor::Root, "/sysroot/hello", abi::O_RDONLY, 0)
            .await
            .unwrap();
        let mut buf = [0u8; 64];
        let n = kvfs.read(1, fd, &mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"still-live");
        kvfs.close(1, fd).await.unwrap();

        // R7-H11: Carrier `move_mount_expected_source_seam` rejects an intervening overmount
        // with `EACCES`, and `pivot_stage1_mounts` rejects a mismatched `expected_newroot_id`.
        kvfs.mkdirat(1, StartAnchor::Root, "/mnt", 0o755)
            .await
            .unwrap();
        let carrier_orig = Rc::new(MemFs::new(
            FsId("mem:r8-c1".into()),
            13,
            0,
            0,
            0o755,
            Box::new(|| (0, 0)),
        ));
        let carrier_id = kvfs
            .mount_on_namespace(
                &kns,
                &rcred,
                Rc::new(MountBacking::new(carrier_orig, FsType::TmpFs)),
                None,
                "tmpfs",
                "/mnt",
                MountFlags::default(),
                0,
                None,
            )
            .await
            .unwrap();
        let (captured_id, captured_att) =
            crate::boot_stage::original_mount_attachment(&kvfs, "/mnt")
                .await
                .unwrap()
                .unwrap();
        assert_eq!(captured_id, carrier_id);
        // Overmount `/mnt` with an impostor mount before moving.
        let impostor_carrier = Rc::new(MemFs::new(
            FsId("mem:r8-c2".into()),
            14,
            0,
            0,
            0o755,
            Box::new(|| (0, 0)),
        ));
        let impostor_id = kvfs
            .mount_on_namespace(
                &kns,
                &rcred,
                Rc::new(MountBacking::new(impostor_carrier, FsType::TmpFs)),
                None,
                "tmpfs",
                "/mnt",
                MountFlags::default(),
                0,
                None,
            )
            .await
            .unwrap();
        assert_eq!(
            crate::boot_stage::move_mount_expected_source_seam(
                &kvfs,
                1,
                "/mnt",
                "/sysroot/mnt",
                mount_flags::MS_MOVE,
                carrier_id,
            )
            .await,
            Err(Errno::EACCES)
        );
        // Detach impostor carrier so `pivot_stage1_mounts` reaches the `/sysroot` ID check.
        kns.borrow_mut().detach_subtree(impostor_id).unwrap();
        let wrong_sr_id = vfs::MountId(sr_id.0.wrapping_add(999));
        let pivot_err = crate::boot_stage::pivot_stage1_mounts(
            &kvfs,
            "/sysroot",
            Some(wrong_sr_id),
            vec![("/mnt", captured_id, captured_att)],
            None,
            async { Ok(()) },
        )
        .await
        .unwrap_err();
        assert_eq!(pivot_err.errno, Errno::EACCES);
        assert!(!kns.borrow().is_root_switched());

        // Once the foreign child is removed, `detach_subtree_if_owned` detaches `/sysroot` +
        // owned `/sysroot/boot`, and `finalize_root_cowfs_on_cleanup` detaches `vd0` and
        // closes `sr_cowfs`.
        kns.borrow_mut().detach_subtree(foreign_id).unwrap();
        attempt.preserve_sysroot_on_cleanup = false;
        assert_eq!(attempt.detach_sysroot_on_cleanup(&kns), Ok(()));
        assert!(!kns.borrow().contains_mount(sr_id));
        assert!(!kns.borrow().contains_mount(boot_id));
        // R8-H2: Calling `detach_sysroot_on_cleanup` when `/sysroot` is already detached
        // returns `Err(Errno::EINVAL)` without panicking on a live `RefMut` borrow, and leaves
        // `preserve_sysroot_on_cleanup == false` so backing handles can still close cleanly.
        assert_eq!(attempt.detach_sysroot_on_cleanup(&kns), Err(Errno::EINVAL));
        assert!(!attempt.preserve_sysroot_on_cleanup);
        let closed =
            finalize_root_cowfs_on_cleanup(false, Rc::clone(&sr_cowfs), &mut active_vols, &vblk)
                .await
                .ok()
                .expect("unblocked cleanup should close cleanly");
        assert!(closed.is_none());
        assert!(!active_vols.contains_key(&vol.0));
        assert!(vblk.get("vd0").is_none());
    })
    .unwrap();
}

#[test]
fn r8_h14_h15_h16_h17_h18_h20_remote_cred_and_verify_backing_guards() {
    use abi::contract::InstanceIdentity;
    use kernel::init::Init;
    use kernel::login::Session as LoginSession;
    use kernel::proc_table::{LocalCred, LocalProcessTable, RemoteCredRef, SpawnSpec};

    let pinned_session = RemoteScope {
        cloud_fs: true,
        volumes: true,
        volume_ids: vec!["vol-root".into(), "vol-data".into()],
        ro_volume_ids: vec!["vol-esp".into()],
        ..RemoteScope::default()
    };
    let drop_pin = RemoteScope {
        cloud_fs: true,
        volumes: false,
        ro_volume_ids: vec!["vol-esp".into()],
        ..RemoteScope::default()
    };
    let malformed = RemoteScope {
        cloud_fs: true,
        volumes: false,
        volume_ids: vec!["vol-root".into()],
        ro_volume_ids: vec!["vol-esp".into()],
        ..RemoteScope::default()
    };
    let net_only = RemoteScope {
        net: Some(abi::net_ctl::NetScope {
            rules: vec![abi::net_ctl::EgressRule {
                host: abi::net_ctl::HostMatch::Exact("api.example.com".into()),
                ports: vec![abi::net_ctl::PortRange {
                    start: 443,
                    end: 443,
                }],
                tls: Default::default(),
            }],
            quota: Default::default(),
        }),
        ro_volume_ids: vec!["vol-esp".into()],
        ..RemoteScope::default()
    };
    let mk_cred = |tok: &str, scope: RemoteScope, cloud_access: bool| RemoteCredRef {
        token: tok.into(),
        uid: 1000,
        gid: 1000,
        groups: vec![1000],
        instance_id: "inst-r8".into(),
        lineage: "lin-r8".into(),
        cloud_access,
        scope,
    };

    // R7-H14: `issued_scope_fits` rejects dropped `volume_ids`, disjoint `volume_ids`, and
    // malformed scopes.
    assert!(!crate::issued_scope_fits(&pinned_session, None, &drop_pin));
    assert!(!crate::issued_scope_fits(
        &pinned_session,
        Some(&drop_pin),
        &drop_pin
    ));
    assert!(!crate::issued_scope_fits(&pinned_session, None, &malformed));
    let narrow_v1 = RemoteScope {
        cloud_fs: true,
        volumes: true,
        volume_ids: vec!["vol-root".into()],
        ro_volume_ids: vec!["vol-esp".into()],
        ..RemoteScope::default()
    };
    assert!(crate::issued_scope_fits(
        &pinned_session,
        Some(&narrow_v1),
        &narrow_v1
    ));

    // R7-H14: pure `net`-only token cannot be reused as `CloudControl`, AND a volume-less
    // `cloud_fs` token without `stripped_control_tokens` provenance cannot be reused under a
    // volume-pinned session even when `scope_cap` is `None`.
    let net_cred = mk_cred("tok-net", net_only.clone(), false);
    assert_eq!(
        crate::decide_cached_remote_for_service(
            &net_cred,
            false,
            Some(&pinned_session),
            None,
            crate::ServiceMintKind::CloudControl,
        ),
        crate::CachedRemoteDecision::Deny
    );
    assert_eq!(
        crate::decide_cached_remote_for_service(
            &net_cred,
            false,
            Some(&pinned_session),
            None,
            crate::ServiceMintKind::NetEgress,
        ),
        crate::CachedRemoteDecision::Reuse
    );
    let unstripped_drop = mk_cred("tok-unproven", drop_pin.clone(), true);
    assert_eq!(
        crate::decide_cached_remote_for_service(
            &unstripped_drop,
            false,
            Some(&pinned_session),
            None,
            crate::ServiceMintKind::CloudControl,
        ),
        crate::CachedRemoteDecision::Deny
    );
    assert_eq!(
        crate::decide_cached_remote_for_service(
            &unstripped_drop,
            true,
            Some(&pinned_session),
            None,
            crate::ServiceMintKind::CloudControl,
        ),
        crate::CachedRemoteDecision::Reuse
    );

    // R8-H3: Under a `cloud_fs: true, volumes: false` session, intersecting with a pinned
    // `{ cloud_fs: true, volumes: true, volume_ids: ["vol-a"] }` cap or request MUST fail
    // symmetrically across `issued_scope_fits`, deferred `execs_of`, and parented `execs_of`.
    let volumeless_session = RemoteScope {
        cloud_fs: true,
        volumes: false,
        ..RemoteScope::default()
    };
    let pinned_req_a = RemoteScope {
        cloud_fs: true,
        volumes: true,
        volume_ids: vec!["vol-a".into()],
        ..RemoteScope::default()
    };
    assert!(!crate::issued_scope_fits(
        &volumeless_session,
        Some(&pinned_req_a),
        &volumeless_session,
    ));
    let r8_account = LocalAccount {
        uid: 1000,
        ..LocalAccount::default()
    };
    let r8_id = r8_account.identity();
    let volumeless_cs = crate::CloudSession {
        cloud_user: "alice".into(),
        cloud_uid: 1000,
        cloud_gid: 1000,
        cloud_groups: vec![1000],
        local_uid: 1000,
        login_generation: 1,
        scope: volumeless_session.clone(),
        page_token: "page-tok-r8-volumeless".into(),
        signed_in_at: 100,
        revoked: false,
    };
    assert_eq!(
        crate::resolve_deferred_exec_cred(
            r8_id.clone(),
            Some(&volumeless_cs),
            true,
            false,
            Some(&pinned_req_a),
        )
        .unwrap_err()
        .errno,
        Errno::EACCES
    );
    let parent_pinned = LocalCred {
        identity: r8_id,
        umask: 0o022,
        remote: None,
        cloud_access: true,
        allowed_remote_scope: Some(pinned_req_a.clone()),
    };
    assert_eq!(
        crate::resolve_parented_exec_cred(
            parent_pinned,
            Some(&pinned_req_a),
            Some(&volumeless_cs),
            true,
            false,
            Some(&pinned_req_a),
        )
        .unwrap_err()
        .errno,
        Errno::EACCES
    );

    // R8-H5: Raw `cs.scope` is validated against `scope_cap` in
    // `decide_cached_remote_for_service` so a volume-less `scope_cap` + matching cached bearer
    // under a volume-pinned session returns `Deny` (matching fresh `mint_for_service`).
    let pinned_ct_session = RemoteScope {
        volumes: true,
        volume_ids: vec!["vol-a".into()],
        containers: true,
        ..RemoteScope::default()
    };
    let ct_only_cap = RemoteScope {
        containers: true,
        volumes: false,
        ..RemoteScope::default()
    };
    let ct_only_cred = mk_cred("tok-ct-only", ct_only_cap.clone(), false);
    assert_eq!(
        crate::decide_cached_remote_for_service(
            &ct_only_cred,
            false,
            Some(&pinned_ct_session),
            Some(&ct_only_cap),
            crate::ServiceMintKind::CloudControl,
        ),
        crate::CachedRemoteDecision::Deny
    );

    // R7-H15: `validate_explicit_remote_against_ceiling` rejects malformed `volumes: false` +
    // non-empty `volume_ids` BEFORE containment/intersection with `EINVAL`.
    assert_eq!(
        crate::validate_explicit_remote_against_ceiling(None, &malformed)
            .unwrap_err()
            .errno,
        Errno::EINVAL
    );
    assert_eq!(
        crate::validate_explicit_remote_against_ceiling(Some(&pinned_session), &malformed)
            .unwrap_err()
            .errno,
        Errno::EINVAL
    );
    assert_eq!(
        crate::validate_explicit_remote_against_ceiling(Some(&pinned_session), &drop_pin)
            .unwrap_err()
            .errno,
        Errno::EACCES
    );

    let account = LocalAccount {
        uid: 1000,
        ..LocalAccount::default()
    };
    let cs = crate::CloudSession {
        cloud_user: "alice".into(),
        cloud_uid: 1000,
        cloud_gid: 1000,
        cloud_groups: vec![1000],
        local_uid: 1000,
        login_generation: 3,
        scope: pinned_session.clone(),
        page_token: "page-tok-r8".into(),
        signed_in_at: 100,
        revoked: false,
    };
    let parent_id = account.identity();
    let parent_cred = LocalCred {
        identity: parent_id.clone(),
        umask: 0o022,
        remote: Some(mk_cred("tok-parent-broad", pinned_session.clone(), true)),
        cloud_access: true,
        allowed_remote_scope: None,
    };

    // R7-H16: parented `execs_of` applies explicit `stage["remote"]` object, drops parent's
    // broader bearer, installs narrowed cap + ceiling, and rejects pin erasure (`EACCES`).
    let (narrow_child, narrow_ceil) = crate::resolve_parented_exec_cred(
        parent_cred.clone(),
        None,
        Some(&cs),
        true,
        false,
        Some(&narrow_v1),
    )
    .unwrap();
    assert!(
        narrow_child.remote.is_none(),
        "broader parent bearer must be dropped"
    );
    assert_eq!(
        narrow_child
            .allowed_remote_scope
            .as_ref()
            .unwrap()
            .volume_ids,
        vec!["vol-root".to_string()]
    );
    assert_eq!(
        narrow_ceil.as_ref().unwrap().volume_ids,
        vec!["vol-root".to_string()]
    );
    assert_eq!(
        crate::resolve_parented_exec_cred(
            parent_cred.clone(),
            None,
            Some(&cs),
            true,
            false,
            Some(&drop_pin),
        )
        .unwrap_err()
        .errno,
        Errno::EACCES
    );

    // R7-H16: deferred unparented `execs_of` persists explicit `stage["remote"]` scope.
    let (def_cred, def_ceil) = crate::resolve_deferred_exec_cred(
        parent_id.clone(),
        Some(&cs),
        true,
        false,
        Some(&narrow_v1),
    )
    .unwrap();
    assert_eq!(
        def_cred.allowed_remote_scope.as_ref().unwrap().volume_ids,
        vec!["vol-root".to_string()]
    );
    assert_eq!(def_ceil.unwrap().volume_ids, vec!["vol-root".to_string()]);
    assert_eq!(
        crate::resolve_deferred_exec_cred(
            parent_id.clone(),
            Some(&cs),
            true,
            false,
            Some(&drop_pin),
        )
        .unwrap_err()
        .errno,
        Errno::EACCES
    );

    // R7-H17: `remote: false` child whose parent had `allowed_remote_scope: None` receives an
    // explicit deny-all cap (preserving `ro_volume_ids`), blocking later `set_proc_cred`
    // `NetEgress`/`Overlay` caching.
    let (disabled_child, disabled_ceil) = crate::resolve_parented_exec_cred(
        parent_cred,
        Some(&RemoteScope {
            ro_volume_ids: vec!["vol-esp".into()],
            ..RemoteScope::default()
        }),
        Some(&cs),
        false,
        true,
        None,
    )
    .unwrap();
    assert!(disabled_ceil.is_none());
    assert!(!disabled_child.cloud_access);
    let deny_cap = disabled_child
        .allowed_remote_scope
        .as_ref()
        .expect("R7-H17: remote:false child MUST have explicit deny-all cap");
    assert!(deny_cap.is_empty());
    assert_eq!(deny_cap.ro_volume_ids, vec!["vol-esp".to_string()]);
    assert_eq!(
        crate::validate_explicit_remote_against_ceiling(Some(deny_cap), &net_only)
            .unwrap_err()
            .errno,
        Errno::EACCES
    );

    // R7-H18 & R7-H20: `retire_revoked_remote_token_with_snapshot` revokes a PID that entered
    // `refresh_pending_pids` mid-`RenewInstance`-await, and `exec_session_matches_snapshot`
    // rejects session/epoch/revocation changes even when `cloud_uid` matches.
    let now = 1_735_020_000u64;
    let mut table = LocalProcessTable::new(
        InstanceIdentity {
            instance: "inst-r8".into(),
            host: "browser".into(),
        },
        now,
    );
    table.boot_init("browser", now).unwrap();
    let pid = table
        .spawn(
            SpawnSpec::new(
                "/usr/bin/worker",
                LocalCred {
                    identity: parent_id,
                    umask: 0o022,
                    remote: None,
                    cloud_access: true,
                    allowed_remote_scope: None,
                },
                "browser",
            ),
            now,
        )
        .unwrap()
        .pid;
    let birth = table.proc(pid).unwrap().birth();
    let mut st = crate::State {
        instance_id: "inst-r8".into(),
        host_proof: "proof-r8".into(),
        boot: "boot-r8".into(),
        namespace: "ns-r8".into(),
        table,
        account,
        account_epoch: 3,
        proc_account_epoch: HashMap::new(),
        cloud_session: Some(cs.clone()),
        cloud_session_gen: 7,
        attachment_lock: Default::default(),
        cloud_root_active: false,
        sudo_timestamps: BTreeMap::new(),
        remote_attached: true,
        pending_detach: false,
        host_epoch: 1,
        pending_revocations: Vec::new(),
        pending_cgroup_effects: Default::default(),
        volume_tokens: Default::default(),
        stripped_control_tokens: Default::default(),
        explicit_proc_scope_ceilings: BTreeMap::new(),
        next_proc_cred_gen: 1,
        proc_cred_gen: BTreeMap::new(),
        attached_devices: BTreeMap::new(),
        init_state: Init::new("boot-r8".into(), now),
        login_session: LoginSession::new("ls-r8".into(), 1000, now + 3600, now),
        login_profiles: BTreeMap::new(),
        seat_policies: BTreeMap::new(),
        boot_seq: 1,
        session_seq: 1,
    };
    let g = st.bump_proc_cred_gen(pid);
    st.bind_minted_remote_checked(
        "browser",
        pid,
        g,
        mk_cred("tok-mid-renew", narrow_v1.clone(), true),
        false,
    )
    .unwrap();
    let snap = vec![(pid, birth, "tok-mid-renew".to_string())];
    st.clear_remote_for_refresh_preserving_ceiling(pid, "tok-mid-renew");
    let gen_before_revoke = st.proc_cred_gen(pid);
    let affected = st.retire_revoked_remote_token_with_snapshot("tok-mid-renew", &snap);
    assert_eq!(affected.len(), 1);
    assert_eq!(affected[0].0, pid);
    assert!(!st.table.proc(pid).unwrap().cred.cloud_access);
    assert_ne!(st.proc_cred_gen(pid), gen_before_revoke);

    // R7-H20: same `cloud_uid` after session reset or revocation MUST fail snapshot check.
    assert!(crate::exec_session_matches_snapshot(
        &st, 7, 3, 1000, 1000, 3
    ));
    st.cloud_session_gen = 8;
    assert!(!crate::exec_session_matches_snapshot(
        &st, 7, 3, 1000, 1000, 3
    ));
    st.cloud_session_gen = 7;
    st.cloud_session.as_mut().unwrap().login_generation = 4;
    assert!(!crate::exec_session_matches_snapshot(
        &st, 7, 3, 1000, 1000, 3
    ));
    st.cloud_session.as_mut().unwrap().login_generation = 3;
    st.cloud_session.as_mut().unwrap().revoked = true;
    assert!(!crate::exec_session_matches_snapshot(
        &st, 7, 3, 1000, 1000, 3
    ));

    // #1250 (`phase3-catalog-and-boot`): `verify-backing` selects `Volumes` strictly when
    // request body specifies a non-empty `volume_id`, preserving `CloudControl` for `oci_ref`.
    assert!(matches!(
        cloud_ctl_mint_kind_for_request(
            "/api/cloud/catalog/verify-backing",
            Some(&json!({ "volume_id": "sr_org_default_src" })),
        ),
        crate::ServiceMintKind::Volumes
    ));
    assert!(matches!(
        cloud_ctl_mint_kind_for_request(
            "/api/cloud/catalog/verify-backing",
            Some(&json!({ "oci_ref": "org/app@sha256:abcd" })),
        ),
        crate::ServiceMintKind::CloudControl
    ));
    assert!(matches!(
        cloud_ctl_mint_kind_for_request(
            "/api/cloud/catalog/verify-backing",
            Some(&json!({ "volume_id": "   " })),
        ),
        crate::ServiceMintKind::CloudControl
    ));
}

#[test]
fn issue_155_voluntary_sign_out_preserves_settings_cloud_access_while_revoking_narrowed() {
    use abi::contract::InstanceIdentity;
    use kernel::init::Init;
    use kernel::login::Session as LoginSession;
    use kernel::proc_table::{LocalCred, LocalProcessTable, RemoteCredRef, SpawnSpec};
    use os_core::permissions::Identity;
    use std::collections::{BTreeMap, BTreeSet, HashMap};

    let now = 1_700_000_000;
    let root_id = Identity::root();
    let account = LocalAccount {
        user: "root".into(),
        group: "root".into(),
        uid: 0,
        gid: 0,
        groups: vec![0],
        home: "/root".into(),
        shell: "/usr/bin/dash".into(),
        signed_in: true,
    };
    let session_scope = RemoteScope {
        cloud_fs: false,
        devices: vec!["archive".into()],
        ..RemoteScope::default()
    };
    let cs = CloudSession {
        cloud_user: "louis".into(),
        cloud_uid: 1001,
        cloud_gid: 1001,
        cloud_groups: vec![1001],
        local_uid: 0,
        login_generation: 1,
        scope: session_scope.clone(),
        page_token: "tok-page".into(),
        signed_in_at: now,
        revoked: false,
    };
    let mut table = LocalProcessTable::new(
        InstanceIdentity {
            instance: "inst-155".into(),
            host: "browser".into(),
        },
        now,
    );
    table.boot_init("browser", now).unwrap();
    let spawn_proc = |table: &mut LocalProcessTable,
                      path: &str,
                      cloud_access: bool,
                      cap: Option<RemoteScope>| {
        table
            .spawn(
                SpawnSpec::new(
                    path,
                    LocalCred {
                        identity: root_id.clone(),
                        umask: 0o022,
                        remote: None,
                        cloud_access,
                        allowed_remote_scope: cap,
                    },
                    "browser",
                ),
                now,
            )
            .unwrap()
            .pid
    };
    let settings_pid = spawn_proc(&mut table, "/usr/bin/settings", true, None);
    let stripped_pid = spawn_proc(&mut table, "/usr/bin/settings-ctrl", true, None);
    let narrowed_pid = spawn_proc(&mut table, "/usr/bin/narrow", true, None);
    let ceiling_pid = spawn_proc(&mut table, "/usr/bin/ceiling", true, None);
    let nocloud_pid = spawn_proc(&mut table, "/usr/bin/nocloud", false, None);

    let mut st = crate::State {
        instance_id: "inst-155".into(),
        host_proof: "proof-155".into(),
        boot: "boot-155".into(),
        namespace: "ns-155".into(),
        table,
        account,
        account_epoch: 1,
        proc_account_epoch: HashMap::new(),
        cloud_session: Some(cs),
        cloud_session_gen: 1,
        attachment_lock: Default::default(),
        cloud_root_active: false,
        sudo_timestamps: BTreeMap::new(),
        remote_attached: true,
        pending_detach: false,
        host_epoch: 1,
        pending_revocations: Vec::new(),
        pending_cgroup_effects: Default::default(),
        volume_tokens: Default::default(),
        stripped_control_tokens: Default::default(),
        explicit_proc_scope_ceilings: BTreeMap::new(),
        next_proc_cred_gen: 1,
        proc_cred_gen: BTreeMap::new(),
        attached_devices: BTreeMap::new(),
        init_state: Init::new("boot-155".into(), now),
        login_session: LoginSession::new("ls-155".into(), 0, now + 3600, now),
        login_profiles: BTreeMap::new(),
        seat_policies: BTreeMap::new(),
        boot_seq: 1,
        session_seq: 1,
    };
    let mk_cred = |tok: &str, scope: RemoteScope| RemoteCredRef {
        token: tok.into(),
        uid: 1001,
        gid: 1001,
        groups: vec![1001],
        instance_id: "inst-155".into(),
        lineage: "lin-155".into(),
        cloud_access: false,
        scope,
    };

    // 1. Settings holds a normal full-session portal token.
    let g_settings = st.bump_proc_cred_gen(settings_pid);
    st.bind_minted_remote_checked(
        "browser",
        settings_pid,
        g_settings,
        mk_cred("tok-settings-full", session_scope.clone()),
        false,
    )
    .unwrap();

    // 2. Another unattenuated process holds a stripped CloudControl portal token.
    let g_stripped = st.bump_proc_cred_gen(stripped_pid);
    st.bind_minted_remote_checked(
        "browser",
        stripped_pid,
        g_stripped,
        mk_cred("tok-settings-stripped", RemoteScope::default()),
        true,
    )
    .unwrap();

    // 3. Narrowed process holds an unstripped narrower token.
    let g_narrowed = st.bump_proc_cred_gen(narrowed_pid);
    st.bind_minted_remote_checked(
        "browser",
        narrowed_pid,
        g_narrowed,
        mk_cred("tok-narrow", RemoteScope::default()),
        false,
    )
    .unwrap();

    // 4. Ceilinged process has an explicit scope ceiling.
    st.narrow_explicit_proc_scope_ceiling(ceiling_pid, session_scope.clone());

    // Simulate voluntary sign-out preserve set + credential teardown.
    let old_scope = st.cloud_session.as_ref().map(|cs| cs.scope.clone());
    let preserve: BTreeSet<u32> = st
        .table
        .all_pids()
        .into_iter()
        .filter(|&pid| {
            !st.explicit_proc_scope_ceilings.contains_key(&pid)
                && !st.table.is_refresh_pending(pid)
                && st.table.proc(pid).is_some_and(|p| {
                    p.cred.cloud_access
                        && p.cred.allowed_remote_scope.is_none()
                        && p.cred.remote.as_ref().is_none_or(|r| {
                            st.stripped_control_tokens.contains(&r.token)
                                || old_scope
                                    .as_ref()
                                    .is_some_and(|s| crate::scope_matches_effective(&r.scope, s))
                        })
                })
        })
        .collect();
    let tokens = st.table.active_remote_tokens();
    st.cloud_session = None;
    st.clear_all_remote_cred_tracking();
    for tok in tokens {
        st.retire_session_remote_token(&tok, &preserve);
    }

    // Unattenuated Settings PIDs drop their remote bearer AND retain `cloud_access == true`.
    assert!(st.table.proc(settings_pid).unwrap().cred.remote.is_none());
    assert!(st.table.proc(settings_pid).unwrap().cred.cloud_access);
    assert!(st.table.proc(stripped_pid).unwrap().cred.remote.is_none());
    assert!(st.table.proc(stripped_pid).unwrap().cred.cloud_access);

    // Narrowed, explicit-ceiling, and `--no-cloud` PIDs MUST have `cloud_access == false`.
    assert!(st.table.proc(narrowed_pid).unwrap().cred.remote.is_none());
    assert!(!st.table.proc(narrowed_pid).unwrap().cred.cloud_access);
    assert!(!st.table.proc(ceiling_pid).unwrap().cred.cloud_access);
    assert!(!st.table.proc(nocloud_pid).unwrap().cred.cloud_access);
}
