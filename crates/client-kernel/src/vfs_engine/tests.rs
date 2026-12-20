use super::boot_init::*;
use super::ns_guards::*;
use super::*;
use crate::cloudfs::AuthorityPageFd;
use crate::{INIT, Kernel};
use abi::contract::{cowfs_ioctl, mount_flags, umount_flags};
use abi::{Dirent, Errno};
use futures_util::lock::Mutex;
use serde_json::json;
use sha2::{Digest, Sha384};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::rc::Rc;
use std::sync::Arc;
use vfs::cgroupfs::CgroupBridge;
use vfs::memfs::MemFs;
use vfs::{
    Cred, Filesystem, FsId, Identity, MountBacking, MountFlags, MountId, SetAttr, StartAnchor, Vfs,
    now_or_never,
};

#[test]
fn archive_and_loop_fsck_enforce_deny_unknown_fields_and_size_bounds() {
    // Valid empty/default and archive payloads pass.
    assert!(parse_fsck_req_for_archive_or_loop(b"", true).is_ok());
    assert!(
        parse_fsck_req_for_archive_or_loop(br#"{"archive":true}"#, false)
            .unwrap()
            .archive
    );

    // Unknown fields fail EINVAL on both `/dev/loopN` and `--archive` regular files!
    assert_eq!(
        parse_fsck_req_for_archive_or_loop(br#"{"archive":true,"bogus":1}"#, false)
            .unwrap_err()
            .errno,
        Errno::EINVAL
    );
    assert_eq!(
        parse_fsck_req_for_archive_or_loop(br#"{"bogus":1}"#, true)
            .unwrap_err()
            .errno,
        Errno::EINVAL
    );

    // Conflicting `snapshot` or `volume` alongside `archive: true` or `/dev/loopN` fails EINVAL!
    assert_eq!(
        parse_fsck_req_for_archive_or_loop(br#"{"archive":true,"snapshot":"snapA"}"#, false)
            .unwrap_err()
            .errno,
        Errno::EINVAL
    );
    assert_eq!(
        parse_fsck_req_for_archive_or_loop(br#"{"archive":true,"volume":"v1"}"#, false)
            .unwrap_err()
            .errno,
        Errno::EINVAL
    );
    assert_eq!(
        parse_fsck_req_for_archive_or_loop(br#"{"snapshot":"snapA"}"#, true)
            .unwrap_err()
            .errno,
        Errno::EINVAL
    );
    assert_eq!(
        parse_fsck_req_for_archive_or_loop(br#"{"volume":"v1"}"#, true)
            .unwrap_err()
            .errno,
        Errno::EINVAL
    );

    // Oversized payload > VBLK_IOCTL_PAYLOAD_MAX fails E2BIG!
    let huge = json!({ "volume": "a".repeat(vfs::vblk::VBLK_IOCTL_PAYLOAD_MAX + 16) });
    assert_eq!(
        parse_bounded_ioctl_payload(&huge).unwrap_err().errno,
        Errno::E2BIG
    );
}

#[test]
fn h3_delegated_upload_fds_are_virtualized_and_disjoint_from_primary_fd_3() {
    let clock: Rc<dyn Fn() -> (u64, u32)> = Rc::new(|| (1_700_000_000, 0));
    let mem = Rc::new(MemFs::new(
        FsId("cloud:test-h3".into()),
        1,
        0,
        0,
        0o755,
        Box::new(|| (1_700_000_000, 0)),
    ));
    let backing = Rc::new(MountBacking::new(
        mem as Rc<dyn Filesystem>,
        vfs::FsType::Cloud,
    ));
    let factory = Rc::new(vfs::DefaultFilesystemFactory::new(clock));
    let vfs = now_or_never(Vfs::boot("test-h3", backing, "cloud:test", factory))
        .expect("boot ready")
        .expect("boot ok");
    let ns = vfs.system_namespace();
    let root_pin = ns.borrow().root_entry().slot.pin();
    let wpin1 = root_pin.pin_writer(&Cred::root()).expect("writer pin 1");
    let wpin2 = root_pin.pin_writer(&Cred::root()).expect("writer pin 2");
    let mut sess = SessionVfs {
        page_proxy: None,
        gui_session_helper: None,
        epoch: Rc::new(()),
        session_id: "sess-h3".into(),
        uid: 1000,
        gid: 1000,
        groups: BTreeSet::from([1000]),
        mnt_ns: ns,
        baseline_mounts: BTreeSet::new(),
        generation: 1,
        user_mounts: BTreeMap::new(),
        pending_mounts: HashSet::new(),
        page_fds: HashMap::new(),
        delegated_uploads: HashMap::new(),
        next_delegated_fd: DELEGATED_UPLOAD_FD_BASE,
        next_page_fd: CLIENT_PAGE_FD_BASE,
    };
    let remote_a = AuthorityPageFd {
        fd: 3,
        fd_epoch: "a".repeat(96),
        sysroot: Some(("sr_voice_a".into(), 1)),
    };
    let remote_b = AuthorityPageFd {
        fd: 3,
        fd_epoch: "a".repeat(96),
        sysroot: Some(("sr_voice_b".into(), 1)),
    };
    let remote_a_gen2 = AuthorityPageFd {
        fd: 3,
        fd_epoch: "a".repeat(96),
        sysroot: Some(("sr_voice_a".into(), 2)),
    };
    let remote_primary = AuthorityPageFd {
        fd: 3,
        fd_epoch: "a".repeat(96),
        sysroot: None,
    };
    let vfd_a = sess.alloc_delegated_fd(remote_a.clone(), wpin1).unwrap();
    let vfd_b = sess.alloc_delegated_fd(remote_b.clone(), wpin2).unwrap();
    assert_ne!(
        vfd_a, vfd_b,
        "concurrent secondary DO fd=3 opens must get distinct virtual fds"
    );
    assert!((DELEGATED_UPLOAD_FD_BASE..SERVER_DEV_FD_BASE).contains(&vfd_a));
    assert!((DELEGATED_UPLOAD_FD_BASE..SERVER_DEV_FD_BASE).contains(&vfd_b));
    assert!(vfd_a < CLIENT_PAGE_FD_BASE && vfd_b < CLIENT_PAGE_FD_BASE);
    assert!(
        !is_delegated_upload_fd(3),
        "raw primary DO fd=3 must never enter delegated range"
    );
    assert!(!sess.delegated_uploads.contains_key(&3));
    assert_eq!(sess.delegated_uploads.get(&vfd_a).unwrap().0.fd, 3);
    assert_eq!(
        sess.delegated_uploads.get(&vfd_a).unwrap().0.sysroot,
        Some(("sr_voice_a".into(), 1))
    );
    assert_eq!(
        sess.delegated_uploads.get(&vfd_b).unwrap().0.sysroot,
        Some(("sr_voice_b".into(), 1))
    );
    let ep_a = scoped_delegated_fd_epoch(&remote_a);
    let ep_b = scoped_delegated_fd_epoch(&remote_b);
    let ep_a2 = scoped_delegated_fd_epoch(&remote_a_gen2);
    let ep_p = scoped_delegated_fd_epoch(&remote_primary);
    assert_ne!(ep_a, ep_b, "fd_epoch must distinguish distinct sysroot IDs");
    assert_ne!(ep_a, ep_a2, "fd_epoch must distinguish claim_generation");
    assert_ne!(
        ep_a, ep_p,
        "fd_epoch must distinguish secondary vs primary authority"
    );
    assert_ne!(ep_a, remote_a.fd_epoch);
}

#[test]
fn h12_should_bypass_cloud_delegation_covers_ro_trunc_and_digest_only() {
    let digest = "f".repeat(96);
    assert!(should_bypass_cloud_delegation(
        abi::O_RDONLY | abi::O_TRUNC,
        None,
        None
    ));
    assert!(should_bypass_cloud_delegation(
        abi::O_RDONLY | abi::O_TRUNC,
        Some(0),
        Some(&digest)
    ));
    assert!(should_bypass_cloud_delegation(
        abi::O_WRONLY | abi::O_TRUNC,
        None,
        Some(&digest)
    ));
    assert!(should_bypass_cloud_delegation(
        abi::O_WRONLY | abi::O_CREAT | abi::O_EXCL,
        None,
        Some(&digest)
    ));
    assert!(!should_bypass_cloud_delegation(
        abi::O_PATH | abi::O_TRUNC,
        None,
        Some(&digest)
    ));
    assert!(!should_bypass_cloud_delegation(
        abi::O_WRONLY | abi::O_CREAT | abi::O_TRUNC,
        Some(128),
        Some(&digest)
    ));
    assert!(!should_bypass_cloud_delegation(
        abi::O_WRONLY | abi::O_CREAT | abi::O_EXCL | abi::O_APPEND,
        None,
        None
    ));
    assert!(!should_bypass_cloud_delegation(
        abi::O_RDONLY,
        None,
        Some(&digest)
    ));
}

#[test]
fn h11_staged_overwrite_keeps_0600_rejects_alias_fd_and_tampered_target_or_bytes() {
    now_or_never(async {
        let clock: Rc<dyn Fn() -> (u64, u32)> = Rc::new(|| (1_700_000_000, 0));
        let mem = Rc::new(MemFs::new(
            FsId("tmpfs:test-h11".into()),
            1,
            0,
            0,
            0o755,
            Box::new(|| (1_700_000_000, 0)),
        ));
        let root_handle = mem.root();
        let fs: Rc<dyn Filesystem> = mem;
        let backing = Rc::new(MountBacking::new(fs.clone(), vfs::FsType::TmpFs));
        let factory = Rc::new(vfs::DefaultFilesystemFactory::new(clock));
        let vfs = Vfs::boot("test-h11", backing, "tmpfs", factory)
            .await
            .unwrap();
        let pin = vfs.system_namespace().borrow().root_entry().slot.pin();
        let cred = Cred::root();
        let mut wr = vfs::OpenOptions::new();
        wr.read(true).write(true).create(true).create_new(true);
        let (orig_entry, orig_open) = fs
            .create(&cred, &root_handle, "target.txt", 0o644, &wr)
            .await
            .unwrap();
        fs.write_at(&orig_open, b"original", vfs::WriteAt::Offset(0))
            .await
            .unwrap();
        fs.release(&orig_open).await.unwrap();
        let orig_ver = Kernel::compute_local_file_version_on_fs(&fs, &cred, &orig_entry.handle)
            .await
            .unwrap();
        let lock = Rc::new(Mutex::new(()));

        // Stage `O_RDONLY | O_APPEND | O_TRUNC` -> stays strictly read-only & 0o600.
        let (ro_ref, _ro_ent, ro_staged) = Kernel::try_open_staged_overwrite(
            &vfs,
            &pin,
            &orig_entry,
            &pin,
            &root_handle,
            "target.txt",
            &cred,
            abi::O_RDONLY | abi::O_APPEND | abi::O_TRUNC,
        )
        .await
        .unwrap()
        .expect("staged");
        assert!(
            !ro_ref.access().writes(),
            "O_RDONLY|O_APPEND|O_TRUNC must not widen to writable"
        );
        assert_eq!(ro_ref.metadata().await.unwrap().mode & 0o777, 0o600);
        ro_ref.close().await.unwrap();
        Kernel::unlink_staged_sibling(
            &fs,
            &pin,
            &cred,
            &root_handle,
            &ro_staged.tmp_name,
            ro_staged.tmp_node,
        )
        .await
        .unwrap();

        // Stage overwrite, write "good", tamper staged inode -> EIO; also live alias fd -> ESTALE.
        let good_sha = image::hex(&Sha384::digest(b"good"));
        let (fref, tmp_ent, staged) = Kernel::try_open_staged_overwrite(
            &vfs,
            &pin,
            &orig_entry,
            &pin,
            &root_handle,
            "target.txt",
            &cred,
            abi::O_WRONLY | abi::O_TRUNC,
        )
        .await
        .unwrap()
        .expect("staged");
        fref.write_at_as(&cred, b"good", 0).await.unwrap();
        fref.close().await.unwrap();
        let err_alias = Kernel::publish_staged_overwrite_inner(
            &fs,
            &pin,
            &cred,
            &staged,
            Some(4),
            Some(&good_sha),
            Some(&(orig_entry.handle.clone(), orig_ver.clone())),
            true,
            Rc::clone(&lock),
            || true,
        )
        .await
        .unwrap_err();
        assert_eq!(
            err_alias,
            Errno::ESTALE,
            "live alias fd on staged node must reject publish"
        );
        let mut w_only = vfs::OpenOptions::new();
        w_only.write(true);
        let tamper = fs.open(&cred, &tmp_ent.handle, &w_only).await.unwrap();
        fs.write_at(&tamper, b"evil", vfs::WriteAt::Offset(0))
            .await
            .unwrap();
        fs.release(&tamper).await.unwrap();
        let err = Kernel::publish_staged_overwrite_inner(
            &fs,
            &pin,
            &cred,
            &staged,
            Some(4),
            Some(&good_sha),
            Some(&(orig_entry.handle.clone(), orig_ver.clone())),
            true,
            Rc::clone(&lock),
            || false,
        )
        .await
        .unwrap_err();
        assert_eq!(err, Errno::EIO, "tampered staged bytes must be rejected");
        Kernel::unlink_staged_sibling(
            &fs,
            &pin,
            &cred,
            &root_handle,
            &staged.tmp_name,
            staged.tmp_node,
        )
        .await
        .unwrap();

        // Stale destination version -> rejected ESTALE without overwriting concurrent writer's data.
        let (fref2, _tmp_ent2, staged2) = Kernel::try_open_staged_overwrite(
            &vfs,
            &pin,
            &orig_entry,
            &pin,
            &root_handle,
            "target.txt",
            &cred,
            abi::O_WRONLY | abi::O_TRUNC,
        )
        .await
        .unwrap()
        .expect("staged2");
        fref2.write_at_as(&cred, b"good", 0).await.unwrap();
        fref2.close().await.unwrap();
        let dst_wr = fs.open(&cred, &orig_entry.handle, &w_only).await.unwrap();
        fs.write_at(&dst_wr, b"newer-data", vfs::WriteAt::Offset(0))
            .await
            .unwrap();
        fs.release(&dst_wr).await.unwrap();
        let err2 = Kernel::publish_staged_overwrite_inner(
            &fs,
            &pin,
            &cred,
            &staged2,
            Some(4),
            Some(&good_sha),
            Some(&(orig_entry.handle.clone(), orig_ver)),
            true,
            Rc::clone(&lock),
            || false,
        )
        .await
        .unwrap_err();
        assert_eq!(
            err2,
            Errno::ESTALE,
            "concurrent destination mutation must reject publish"
        );
        let cur_ver = Kernel::compute_local_file_version_on_fs(&fs, &cred, &orig_entry.handle)
            .await
            .unwrap();

        // Matching destination version + valid bytes succeeds and restores target mode 0o644!
        let pub_meta = Kernel::publish_staged_overwrite_inner(
            &fs,
            &pin,
            &cred,
            &staged2,
            Some(4),
            Some(&good_sha),
            Some(&(orig_entry.handle.clone(), cur_ver)),
            true,
            Rc::clone(&lock),
            || false,
        )
        .await
        .unwrap();
        assert_eq!(pub_meta.mode & 0o777, 0o644);
        let final_ent = fs.lookup(&cred, &root_handle, "target.txt").await.unwrap();
        assert_eq!(final_ent.handle.node, staged2.tmp_node);
        assert_eq!(final_ent.metadata.mode & 0o777, 0o644);
    })
    .expect("future ready");
}

#[test]
fn r5_h10_existing_cloud_digest_and_unstaged_rollback_guards() {
    // Non-O_TRUNC digest write on an existing CloudFS file -> EEXIST (matches fds.rs:471).
    assert_eq!(
        Kernel::check_existing_cloud_digest_open(vfs::FsType::Cloud, false, true),
        Err(Errno::EEXIST)
    );
    assert_eq!(
        Kernel::check_existing_cloud_digest_open(vfs::FsType::Cloud, true, true),
        Ok(())
    );
    assert_eq!(
        Kernel::check_existing_cloud_digest_open(vfs::FsType::Cloud, false, false),
        Ok(())
    );
    assert_eq!(
        Kernel::check_existing_cloud_digest_open(vfs::FsType::TmpFs, false, true),
        Ok(())
    );

    // Unstaged verified/versioned write without rollback bytes fails closed regardless of O_TRUNC.
    assert_eq!(
        Kernel::check_unstaged_verified_rollback(
            false,
            false,
            LOCAL_VERSIONED_ROLLBACK_MAX + 1,
            true,
        ),
        Err(Errno::EFBIG)
    );
    assert_eq!(
        Kernel::check_unstaged_verified_rollback(false, false, 1024, true),
        Err(Errno::EIO)
    );
    assert_eq!(
        Kernel::check_unstaged_verified_rollback(
            true,
            false,
            LOCAL_VERSIONED_ROLLBACK_MAX + 1,
            true,
        ),
        Ok(())
    );
    assert_eq!(
        Kernel::check_unstaged_verified_rollback(false, true, 1024, true),
        Ok(())
    );
    assert_eq!(
        Kernel::check_unstaged_verified_rollback(
            false,
            false,
            LOCAL_VERSIONED_ROLLBACK_MAX + 1,
            false,
        ),
        Ok(())
    );
}

#[test]
fn r6_h4_staged_create_hides_unverified_bytes_and_uses_noreplace() {
    now_or_never(async {
        let clock: Rc<dyn Fn() -> (u64, u32)> = Rc::new(|| (1_700_000_000, 0));
        let mem = Rc::new(MemFs::new(
            FsId("tmpfs:test-r6-h4".into()),
            1,
            0,
            0,
            0o755,
            Box::new(|| (1_700_000_000, 0)),
        ));
        let root_handle = mem.root();
        let fs: Rc<dyn Filesystem> = mem;
        let backing = Rc::new(MountBacking::new(fs.clone(), vfs::FsType::TmpFs));
        let factory = Rc::new(vfs::DefaultFilesystemFactory::new(clock));
        let vfs = Vfs::boot("test-r6-h4", backing, "tmpfs", factory)
            .await
            .unwrap();
        let pin = vfs.system_namespace().borrow().root_entry().slot.pin();
        let cred = Cred::root();
        let lock = Rc::new(Mutex::new(()));
        let good_sha = image::hex(&Sha384::digest(b"verified-new"));
        // 1. Staged create writes to a private `0o600` sibling; final name stays ENOENT.
        let (fref, tmp_ent, staged) = Kernel::try_open_staged_create(
            &vfs,
            &pin,
            &root_handle,
            "fresh.txt",
            &cred,
            abi::O_WRONLY | abi::O_CREAT,
            0o666,
            0o026,
        )
        .await
        .unwrap()
        .expect("staged create");
        assert_eq!(tmp_ent.metadata.mode & 0o777, 0o600);
        assert!(staged.target_node.is_none());
        assert_eq!(staged.target_mode, 0o640);
        fref.write_at_as(&cred, b"wrong-bytes", 0).await.unwrap();
        assert_eq!(
            fs.lookup(&cred, &root_handle, "fresh.txt")
                .await
                .unwrap_err(),
            Errno::ENOENT,
            "unverified bytes must never appear at final path before close"
        );
        fref.close().await.unwrap();

        // 2. Digest mismatch fails closed with EIO without publishing `fresh.txt`.
        let err = Kernel::publish_staged_overwrite_inner(
            &fs,
            &pin,
            &cred,
            &staged,
            None,
            Some(&good_sha),
            None,
            true,
            Rc::clone(&lock),
            || false,
        )
        .await
        .unwrap_err();
        assert_eq!(err, Errno::EIO);
        assert_eq!(
            fs.lookup(&cred, &root_handle, "fresh.txt")
                .await
                .unwrap_err(),
            Errno::ENOENT
        );
        Kernel::unlink_staged_sibling(
            &fs,
            &pin,
            &cred,
            &root_handle,
            &staged.tmp_name,
            staged.tmp_node,
        )
        .await
        .unwrap();

        // 3. Valid staged create rejects EEXIST if a concurrent creator materialized the target.
        let (fref2, _, staged2) = Kernel::try_open_staged_create(
            &vfs,
            &pin,
            &root_handle,
            "raced.txt",
            &cred,
            abi::O_WRONLY | abi::O_CREAT,
            0o644,
            0o022,
        )
        .await
        .unwrap()
        .expect("staged2");
        fref2.write_at_as(&cred, b"verified-new", 0).await.unwrap();
        fref2.close().await.unwrap();
        let mut c_opts = vfs::OpenOptions::new();
        c_opts.write(true).create(true).create_new(true);
        let (winner, w_open) = fs
            .create(&cred, &root_handle, "raced.txt", 0o600, &c_opts)
            .await
            .unwrap();
        fs.release(&w_open).await.unwrap();
        let err2 = Kernel::publish_staged_overwrite_inner(
            &fs,
            &pin,
            &cred,
            &staged2,
            None,
            Some(&good_sha),
            None,
            true,
            Rc::clone(&lock),
            || false,
        )
        .await
        .unwrap_err();
        assert_eq!(err2, Errno::EEXIST);
        assert_eq!(
            fs.lookup(&cred, &root_handle, "raced.txt")
                .await
                .unwrap()
                .handle
                .node,
            winner.handle.node
        );
        Kernel::unlink_staged_sibling(
            &fs,
            &pin,
            &cred,
            &root_handle,
            &staged2.tmp_name,
            staged2.tmp_node,
        )
        .await
        .unwrap();

        // 4. Valid staged create with missing target publishes atomically with `target_mode`.
        let (fref3, _, staged3) = Kernel::try_open_staged_create(
            &vfs,
            &pin,
            &root_handle,
            "fresh.txt",
            &cred,
            abi::O_WRONLY | abi::O_CREAT,
            0o666,
            0o026,
        )
        .await
        .unwrap()
        .expect("staged3");
        fref3.write_at_as(&cred, b"verified-new", 0).await.unwrap();
        fref3.close().await.unwrap();
        let pub_meta = Kernel::publish_staged_overwrite_inner(
            &fs,
            &pin,
            &cred,
            &staged3,
            None,
            Some(&good_sha),
            None,
            true,
            Rc::clone(&lock),
            || false,
        )
        .await
        .unwrap();
        assert_eq!(pub_meta.mode & 0o777, 0o640);
        let final_ent = fs.lookup(&cred, &root_handle, "fresh.txt").await.unwrap();
        assert_eq!(final_ent.handle.node, staged3.tmp_node);
        assert_eq!(
            fs.lookup(&cred, &root_handle, &staged3.tmp_name)
                .await
                .unwrap_err(),
            Errno::ENOENT
        );
    })
    .expect("future ready");
}

#[test]
fn r7_h2_staged_create_preserves_default_acl_and_uses_random_suffix() {
    let digest = "a".repeat(96);
    // R6 M2: `O_RDONLY | O_CREAT` with size or digest bypasses cloud delegation.
    assert!(should_bypass_cloud_delegation(
        abi::O_RDONLY | abi::O_CREAT,
        Some(5),
        None
    ));
    assert!(should_bypass_cloud_delegation(
        abi::O_RDONLY | abi::O_CREAT,
        None,
        Some(&digest)
    ));
    assert!(!should_bypass_cloud_delegation(
        abi::O_RDONLY | abi::O_CREAT,
        None,
        None
    ));

    now_or_never(async {
        let clock: Rc<dyn Fn() -> (u64, u32)> = Rc::new(|| (1_700_000_000, 0));
        let mem = Rc::new(MemFs::new(
            FsId("tmpfs:test-r7-h2".into()),
            1,
            0,
            0,
            0o755,
            Box::new(|| (1_700_000_000, 0)),
        ));
        let root_handle = mem.root();
        let fs: Rc<dyn Filesystem> = mem;
        let backing = Rc::new(MountBacking::new(fs.clone(), vfs::FsType::TmpFs));
        let factory = Rc::new(vfs::DefaultFilesystemFactory::new(clock));
        let vfs = Vfs::boot("test-r7-h2", backing, "tmpfs", factory)
            .await
            .unwrap();
        let pin = vfs.system_namespace().borrow().root_entry().slot.pin();
        let cred = Cred::root();
        let lock = Rc::new(Mutex::new(()));
        let good_sha = image::hex(&Sha384::digest(b"secret"));

        // 1. Minimal restrictive default ACL `0o600` (`other::---`): `0o666` create under
        //    umask `0o022` MUST publish as `0o600` (NOT broadened to `0o644`).
        let dir_min = fs.mkdir(&cred, &root_handle, "d_min", 0o755).await.unwrap();
        let min_acl = os_core::acl::Entries {
            user: 6,
            group: 0,
            other: 0,
            mask: None,
            users: Default::default(),
            groups: Default::default(),
        };
        fs.setxattr(
            &cred,
            &dir_min.handle,
            abi::ACL_DEFAULT,
            &serde_json::to_vec(&min_acl).unwrap(),
            abi::fs::XattrFlags::empty(),
        )
        .await
        .unwrap();
        let (f1, _, st1) = Kernel::try_open_staged_create(
            &vfs,
            &pin,
            &dir_min.handle,
            "a.txt",
            &cred,
            abi::O_WRONLY | abi::O_CREAT,
            0o666,
            0o022,
        )
        .await
        .unwrap()
        .expect("st1");
        // Unpredictable 128-bit (32 hex char) random suffix.
        let suffix = st1.tmp_name.rsplit(".os-create.").next().unwrap();
        assert_eq!(suffix.len(), 32);
        assert!(suffix.bytes().all(|b| b.is_ascii_hexdigit()));
        f1.write_at_as(&cred, b"secret", 0).await.unwrap();
        f1.close().await.unwrap();
        let m1 = Kernel::publish_staged_overwrite_inner(
            &fs,
            &pin,
            &cred,
            &st1,
            None,
            Some(&good_sha),
            None,
            true,
            Rc::clone(&lock),
            || false,
        )
        .await
        .unwrap();
        assert_eq!(
            m1.mode & 0o777,
            0o600,
            "minimal default ACL must not broaden to 0o644"
        );

        // 2. Extended default ACL with `mask::---` (`u::rw-,g::r--,u:2000:rw-,m::---,o::---`):
        //    `0o666` create MUST keep `mode == 0o600` and `mask == Some(0)`.
        let dir_ext0 = fs
            .mkdir(&cred, &root_handle, "d_ext0", 0o755)
            .await
            .unwrap();
        let ext0 = os_core::acl::Entries {
            user: 6,
            group: 4,
            other: 0,
            mask: Some(0),
            users: [(2000, 6)].into_iter().collect(),
            groups: Default::default(),
        };
        fs.setxattr(
            &cred,
            &dir_ext0.handle,
            abi::ACL_DEFAULT,
            &serde_json::to_vec(&ext0).unwrap(),
            abi::fs::XattrFlags::empty(),
        )
        .await
        .unwrap();
        let (f2, _, st2) = Kernel::try_open_staged_create(
            &vfs,
            &pin,
            &dir_ext0.handle,
            "b.txt",
            &cred,
            abi::O_WRONLY | abi::O_CREAT,
            0o666,
            0o022,
        )
        .await
        .unwrap()
        .expect("st2");
        f2.write_at_as(&cred, b"secret", 0).await.unwrap();
        f2.close().await.unwrap();
        let m2 = Kernel::publish_staged_overwrite_inner(
            &fs,
            &pin,
            &cred,
            &st2,
            None,
            Some(&good_sha),
            None,
            true,
            Rc::clone(&lock),
            || false,
        )
        .await
        .unwrap();
        assert_eq!(m2.mode & 0o777, 0o600);
        let b_ent = fs.lookup(&cred, &dir_ext0.handle, "b.txt").await.unwrap();
        let b_acl: os_core::acl::Entries = serde_json::from_slice(
            &fs.getxattr(&cred, &b_ent.handle, abi::ACL_ACCESS)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            b_acl.mask,
            Some(0),
            "extended default ACL mask::--- must not be raised"
        );
        assert_eq!(b_acl.other, 0);
        assert_eq!(b_acl.users.get(&2000), Some(&6));

        // 3. Extended default ACL with `mask::r--`: staged sibling stays `0o600` (`mask=0`)
        //    while writing and publishes at `0o640` (`mask=4`, NOT `6`!).
        let dir_ext4 = fs
            .mkdir(&cred, &root_handle, "d_ext4", 0o755)
            .await
            .unwrap();
        let ext4 = os_core::acl::Entries {
            user: 6,
            group: 4,
            other: 0,
            mask: Some(4),
            users: [(2000, 6)].into_iter().collect(),
            groups: Default::default(),
        };
        fs.setxattr(
            &cred,
            &dir_ext4.handle,
            abi::ACL_DEFAULT,
            &serde_json::to_vec(&ext4).unwrap(),
            abi::fs::XattrFlags::empty(),
        )
        .await
        .unwrap();
        let (f3, tmp3, st3) = Kernel::try_open_staged_create(
            &vfs,
            &pin,
            &dir_ext4.handle,
            "c.txt",
            &cred,
            abi::O_WRONLY | abi::O_CREAT,
            0o666,
            0o000,
        )
        .await
        .unwrap()
        .expect("st3");
        assert_eq!(tmp3.metadata.mode & 0o777, 0o600);
        f3.write_at_as(&cred, b"secret", 0).await.unwrap();
        f3.close().await.unwrap();
        let m3 = Kernel::publish_staged_overwrite_inner(
            &fs,
            &pin,
            &cred,
            &st3,
            None,
            Some(&good_sha),
            None,
            true,
            Rc::clone(&lock),
            || false,
        )
        .await
        .unwrap();
        assert_eq!(m3.mode & 0o777, 0o640);
        let c_ent = fs.lookup(&cred, &dir_ext4.handle, "c.txt").await.unwrap();
        let c_acl: os_core::acl::Entries = serde_json::from_slice(
            &fs.getxattr(&cred, &c_ent.handle, abi::ACL_ACCESS)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(c_acl.mask, Some(4));
        assert_eq!(c_acl.other, 0);
        assert_eq!(c_acl.users.get(&2000), Some(&6));
    })
    .expect("future ready");
}

#[test]
fn r4_stage1_tmpfs_dropped_after_standalone_switch_root() {
    let kernel = Kernel::new("boot-r4-tmpfs", "inst-r4-tmpfs").unwrap();
    let vfs = kernel.vfs_rt.borrow().vfs.clone();
    let stage1_weak = kernel.vfs_rt.borrow().stage1_fs_weak.clone();
    now_or_never(async {
        let sys_ns = vfs.system_namespace();
        let mut root_cred = Cred::root();
        root_cred.umask = 0;

        for drop_path in [
            "/usr",
            "/tmp",
            "/mnt/local",
            "/mnt/public",
            "/mnt/shared",
            "/opt/private",
        ] {
            let _ = vfs.umount2(INIT, drop_path, umount_flags::MNT_DETACH).await;
        }
        let s1_usr = Rc::new(MemFs::new(
            FsId("mem:s1-usr".into()),
            2,
            0,
            0,
            0o755,
            Box::new(|| (1, 0)),
        ));
        vfs.mount_on_namespace(
            &sys_ns,
            &root_cred,
            Rc::new(MountBacking::new(s1_usr, vfs::FsType::TmpFs)),
            None,
            "initramfs-usr",
            "/usr",
            MountFlags {
                rdonly: true,
                nodev: true,
                ..MountFlags::default()
            },
            mount_flags::MS_RDONLY | mount_flags::MS_NODEV,
            None,
        )
        .await
        .unwrap();

        // Mount `/sysroot` with `.extra` + standard mountpoints, and stage verified `tmpfs:extra`
        // at BOTH Stage 1 `/.extra` and `/sysroot/.extra`.
        let sysroot_fs = Rc::new(MemFs::new(
            FsId("mem:sysroot".into()),
            10,
            0,
            0,
            0o755,
            Box::new(|| (1, 0)),
        ));
        for d in [
            ".extra", "proc", "sys", "dev", "run", "etc", "usr", "var", "tmp", "mnt", "home",
            "root",
        ] {
            let _ = sysroot_fs
                .mkdir(&root_cred, &sysroot_fs.root(), d, 0o755)
                .await;
        }
        vfs.mount_on_namespace(
            &sys_ns,
            &root_cred,
            Rc::new(MountBacking::new(sysroot_fs, vfs::FsType::TmpFs)),
            None,
            "sysroot",
            "/sysroot",
            MountFlags::default(),
            0,
            None,
        )
        .await
        .unwrap();

        let extra_fs = Rc::new(MemFs::new(
            FsId("tmpfs:extra".into()),
            11,
            0,
            0,
            0o755,
            Box::new(|| (1, 0)),
        ));
        let _ = extra_fs
            .mkdir(&root_cred, &extra_fs.root(), "confext", 0o755)
            .await;
        crate::linux_boot::mount_extra_ro_tmpfs(&vfs, Rc::clone(&extra_fs), "/.extra")
            .await
            .unwrap();
        crate::linux_boot::mount_extra_ro_tmpfs(&vfs, Rc::clone(&extra_fs), "/sysroot/.extra")
            .await
            .unwrap();

        // Simulate packaged `early_init` (`stage_extra_into_sysroot`) calling
        // `MS_BIND | MS_REC | MS_RDONLY /.extra -> /sysroot/.extra` before `switch_root`!
        kernel
            .sys_mount_core(
                INIT,
                Some("/.extra".to_string()),
                "/sysroot/.extra".to_string(),
                None,
                mount_flags::MS_BIND
                    | mount_flags::MS_REC
                    | mount_flags::MS_RDONLY
                    | mount_flags::MS_NOSUID
                    | mount_flags::MS_NODEV
                    | mount_flags::MS_NOEXEC,
                None,
            )
            .await
            .unwrap();

        // Exact `switch_root` sequence via `sys_mount_core` + `sys_chroot_core`:
        let oldroot_fd = vfs
            .openat(
                INIT,
                StartAnchor::Root,
                "/",
                abi::O_RDONLY | abi::O_DIRECTORY,
                0,
            )
            .await
            .unwrap();
        vfs.umount2(INIT, "/usr", umount_flags::MNT_DETACH)
            .await
            .unwrap();
        for sub in ["/proc", "/sys", "/dev", "/run"] {
            let dst = format!("/sysroot{sub}");
            kernel
                .sys_mount_core(
                    INIT,
                    Some(sub.to_string()),
                    dst,
                    None,
                    mount_flags::MS_MOVE,
                    None,
                )
                .await
                .unwrap();
        }
        vfs.chdir(INIT, "/sysroot").await.unwrap();
        kernel
            .sys_mount_core(
                INIT,
                Some(".".to_string()),
                "/".to_string(),
                None,
                mount_flags::MS_MOVE,
                None,
            )
            .await
            .unwrap();
        kernel.sys_chroot_core(INIT, ".".to_string()).await.unwrap();
        vfs.chdir(INIT, "/").await.unwrap();
        vfs.close(INIT, oldroot_fd).await.unwrap();
        vfs.exec_preserve(INIT).await.unwrap();

        assert_eq!(
            stage1_weak.strong_count(),
            0,
            "LIVE E2E #11: Stage 1 tmpfs must have 0 remaining strong refs after switch_root"
        );
        assert!(
            vfs.statat(INIT, StartAnchor::Root, "/.extra/confext", false)
                .await
                .is_ok(),
            "Stage 2 /.extra must stay mounted on verified tmpfs:extra"
        );
    })
    .expect("future ready");
}

#[test]
fn r4_volatile_pivot_stage1_mounts_preserves_usr_init_and_os_release() {
    let kernel = Kernel::new("boot-r4-vol-pivot", "inst-r4-vol-pivot").unwrap();
    let vfs = kernel.vfs_rt.borrow().vfs.clone();
    now_or_never(async {
        let sys_ns = vfs.system_namespace();
        let mut root_cred = Cred::root();
        root_cred.umask = 0;

        let sysroot_fs = Rc::new(MemFs::new(
            FsId("mem:r4-vol-sysroot".into()),
            20,
            0,
            0,
            0o755,
            Box::new(|| (1, 0)),
        ));
        for d in ["proc", "sys", "dev", "run", "etc", "usr", "opt", "var"] {
            let _ = sysroot_fs
                .mkdir(&root_cred, &sysroot_fs.root(), d, 0o755)
                .await;
        }
        let etc_dir = sysroot_fs
            .lookup(&root_cred, &sysroot_fs.root(), "etc")
            .await
            .unwrap()
            .handle;
        let (etc_osr, etc_osr_open) = sysroot_fs
            .create(
                &root_cred,
                &etc_dir,
                "os-release",
                0o644,
                &vfs::OpenOptions::from_flags(abi::O_WRONLY).unwrap(),
            )
            .await
            .unwrap();
        let _ = sysroot_fs
            .write_at(
                &etc_osr_open,
                b"ID=os\nVERSION_ID=4\n",
                vfs::WriteAt::Offset(0),
            )
            .await
            .unwrap();
        let _ = sysroot_fs.release(&etc_osr_open).await;
        let _ = etc_osr;

        let usr_fs = Rc::new(MemFs::new(
            FsId("mem:r4-vol-usr".into()),
            21,
            0,
            0,
            0o755,
            Box::new(|| (1, 0)),
        ));
        let bin_h = usr_fs
            .mkdir(&root_cred, &usr_fs.root(), "bin", 0o755)
            .await
            .unwrap()
            .handle;
        let (_, init_open) = usr_fs
            .create(
                &root_cred,
                &bin_h,
                "init",
                0o755,
                &vfs::OpenOptions::from_flags(abi::O_WRONLY).unwrap(),
            )
            .await
            .unwrap();
        let _ = usr_fs
            .write_at(
                &init_open,
                b"\0asm\x01\0\0\0init-ok",
                vfs::WriteAt::Offset(0),
            )
            .await
            .unwrap();
        let _ = usr_fs.release(&init_open).await;
        let lib_h = usr_fs
            .mkdir(&root_cred, &usr_fs.root(), "lib", 0o755)
            .await
            .unwrap()
            .handle;
        let (_, usr_osr_open) = usr_fs
            .create(
                &root_cred,
                &lib_h,
                "os-release",
                0o644,
                &vfs::OpenOptions::from_flags(abi::O_WRONLY).unwrap(),
            )
            .await
            .unwrap();
        let _ = usr_fs
            .write_at(
                &usr_osr_open,
                b"ID=os\nVERSION_ID=4\n",
                vfs::WriteAt::Offset(0),
            )
            .await
            .unwrap();
        let _ = usr_fs.release(&usr_osr_open).await;

        let sr_id = vfs
            .mount_on_namespace(
                &sys_ns,
                &root_cred,
                Rc::new(MountBacking::new(
                    Rc::clone(&sysroot_fs) as Rc<dyn Filesystem>,
                    vfs::FsType::TmpFs,
                )),
                None,
                "sysroot",
                "/sysroot",
                MountFlags::default(),
                0,
                None,
            )
            .await
            .unwrap();

        // Pre-mount volatile overlays on `/sysroot/etc` and `/sysroot/usr` exactly like
        // `cloud_session.rs:3269-3290, 3831-3862`.
        let ext_state = Rc::clone(&kernel.vfs_rt.borrow().ext_state);
        let base_etc = vfs::overlayfs::OverlayLayer {
            fs: Rc::clone(&sysroot_fs) as Rc<dyn Filesystem>,
            root: etc_dir,
            label: "base:/etc".to_string(),
        };
        let base_usr = vfs::overlayfs::OverlayLayer {
            fs: Rc::clone(&usr_fs) as Rc<dyn Filesystem>,
            root: usr_fs.root(),
            label: "base:/usr".to_string(),
        };
        let etc_upper =
            crate::ext_bridge::make_ephemeral_volatile_upper("etc", Box::new(|| (1, 0)))
                .await
                .unwrap();
        let usr_upper =
            crate::ext_bridge::make_ephemeral_volatile_upper("usr", Box::new(|| (1, 0)))
                .await
                .unwrap();
        let (etc_backing, etc_flags, etc_locked) = crate::ext_bridge::build_hierarchy_overlay(
            "/etc",
            vec![base_etc.clone()],
            Some(etc_upper.clone()),
        )
        .unwrap();
        let (usr_backing, usr_flags, usr_locked) = crate::ext_bridge::build_hierarchy_overlay(
            "/usr",
            vec![base_usr.clone()],
            Some(usr_upper.clone()),
        )
        .unwrap();
        let etc_id = vfs
            .mount_on_namespace(
                &sys_ns,
                &root_cred,
                Rc::clone(&etc_backing),
                None,
                "overlay",
                "/sysroot/etc",
                etc_flags,
                etc_locked,
                None,
            )
            .await
            .unwrap();
        let usr_id = vfs
            .mount_on_namespace(
                &sys_ns,
                &root_cred,
                Rc::clone(&usr_backing),
                None,
                "overlay",
                "/sysroot/usr",
                usr_flags,
                usr_locked,
                None,
            )
            .await
            .unwrap();
        {
            let mut st = ext_state.borrow_mut();
            st.configure_boot(
                Some(abi::ext_ctl::OsRelease::parse("ID=os\nVERSION_ID=4\n").unwrap()),
                true,
                Vec::new(),
                Vec::new(),
                None,
                Vec::new(),
            );
            st.set_base_layer("/etc", base_etc);
            st.set_base_layer("/usr", base_usr);
            st.volatile_uppers.insert("/etc".to_string(), etc_upper);
            st.volatile_uppers.insert("/usr".to_string(), usr_upper);
            st.record_overlay_mount("/etc", etc_id, etc_backing);
            st.record_overlay_mount("/usr", usr_id, usr_backing);
        }

        // Run `pivot_stage1_mounts` with `auto_merge_stage2_extensions` inside `before_promotion`
        // (exact `systemd.volatile=yes` reboot path from LIVE E2E #1)!
        crate::boot_stage::pivot_stage1_mounts(
            &vfs,
            "/sysroot",
            Some(sr_id),
            Vec::new(),
            None,
            async {
                let warnings =
                    crate::ext_bridge::auto_merge_stage2_extensions(&vfs, &ext_state, None, 10)
                        .await?;
                assert!(
                    warnings.is_empty(),
                    "unexpected volatile Stage 2 auto-merge warnings: {warnings:?}"
                );
                Ok(())
            },
        )
        .await
        .unwrap();

        // Verify `/usr/bin/init` and `/usr/lib/os-release` remain mounted & readable in Stage 2!
        let init_fd = vfs
            .openat(INIT, StartAnchor::Root, "/usr/bin/init", abi::O_RDONLY, 0)
            .await
            .expect("LIVE E2E #1: /usr/bin/init must remain mounted after volatile switch_root");
        let mut buf = [0u8; 32];
        let n = vfs.pread(INIT, init_fd, &mut buf, 0).await.unwrap();
        vfs.close(INIT, init_fd).await.unwrap();
        assert_eq!(&buf[..n], b"\0asm\x01\0\0\0init-ok");

        let osr_fd = vfs
            .openat(
                INIT,
                StartAnchor::Root,
                "/usr/lib/os-release",
                abi::O_RDONLY,
                0,
            )
            .await
            .expect(
                "LIVE E2E #1: /usr/lib/os-release must remain mounted after volatile switch_root",
            );
        let mut osr_buf = [0u8; 64];
        let on = vfs.pread(INIT, osr_fd, &mut osr_buf, 0).await.unwrap();
        vfs.close(INIT, osr_fd).await.unwrap();
        assert_eq!(&osr_buf[..on], b"ID=os\nVERSION_ID=4\n");
    })
    .expect("future ready");
}

#[test]
fn r4_h6_switch_root_pre_pivot_mandatory_fail_and_deferred_var_stage2() {
    // Case A: `/sysroot/var` IS mounted and mandatory `os.sysext=missing` fails ->
    // `sys_mount_core(..., MS_MOVE, "/")` fails BEFORE `switch_root_move`, leaving
    // `is_root_switched() == false` and `boot_stage == Stage1` so `switch_root` can retry!
    {
        let kernel = Kernel::new("boot-r4-h6-a", "inst-r4-h6-a").unwrap();
        let vfs = kernel.vfs_rt.borrow().vfs.clone();
        now_or_never(async {
            let sys_ns = vfs.system_namespace();
            let mut root_cred = Cred::root();
            root_cred.umask = 0;
            let sysroot_fs = Rc::new(MemFs::new(
                FsId("mem:h6-a-sysroot".into()),
                30,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            for d in ["etc", "usr", "var"] {
                let _ = sysroot_fs
                    .mkdir(&root_cred, &sysroot_fs.root(), d, 0o755)
                    .await;
            }
            vfs.mount_on_namespace(
                &sys_ns,
                &root_cred,
                Rc::new(MountBacking::new(sysroot_fs, vfs::FsType::TmpFs)),
                None,
                "sysroot",
                "/sysroot",
                MountFlags::default(),
                0,
                None,
            )
            .await
            .unwrap();
            let var_fs = Rc::new(MemFs::new(
                FsId("mem:h6-a-var".into()),
                31,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            vfs.mount_on_namespace(
                &sys_ns,
                &root_cred,
                Rc::new(MountBacking::new(var_fs, vfs::FsType::TmpFs)),
                None,
                "tmpfs",
                "/sysroot/var",
                MountFlags::default(),
                0,
                None,
            )
            .await
            .unwrap();
            kernel
                .vfs_rt
                .borrow()
                .ext_state
                .borrow_mut()
                .configure_boot(
                    Some(abi::ext_ctl::OsRelease::parse("ID=os\nVERSION_ID=4\n").unwrap()),
                    false,
                    vec!["missing-sysext".to_string()],
                    Vec::new(),
                    None,
                    Vec::new(),
                );

            vfs.chdir(INIT, "/sysroot").await.unwrap();
            let err = kernel
                .sys_mount_core(
                    INIT,
                    Some(".".to_string()),
                    "/".to_string(),
                    None,
                    mount_flags::MS_MOVE,
                    None,
                )
                .await
                .expect_err("mandatory missing sysext must fail BEFORE pivot");
            assert_eq!(err, Errno::ENOENT);
            assert!(
                !sys_ns.borrow().is_root_switched(),
                "R3-H6: sys_ns must NOT pivot when pre-pivot mandatory merge fails"
            );
            assert_eq!(
                kernel.vfs_rt.borrow().boot_stage,
                crate::boot_stage::BootStage::Stage1,
                "R3-H6: boot_stage must stay Stage1 on pre-pivot mandatory merge failure"
            );

            // Clear the unsatisfiable mandatory selector and retry `switch_root` -> succeeds!
            kernel
                .vfs_rt
                .borrow()
                .ext_state
                .borrow_mut()
                .configure_boot(
                    Some(abi::ext_ctl::OsRelease::parse("ID=os\nVERSION_ID=4\n").unwrap()),
                    false,
                    Vec::new(),
                    Vec::new(),
                    None,
                    Vec::new(),
                );
            kernel
                .sys_mount_core(
                    INIT,
                    Some(".".to_string()),
                    "/".to_string(),
                    None,
                    mount_flags::MS_MOVE,
                    None,
                )
                .await
                .expect("R3-H6: retry after pre-pivot failure must succeed");
            assert!(sys_ns.borrow().is_root_switched());
            assert_eq!(
                kernel.vfs_rt.borrow().boot_stage,
                crate::boot_stage::BootStage::Stage2
            );
        })
        .expect("future ready");
    }

    // Case B: `/sysroot/var` is NOT mounted yet and mandatory `os.sysext=missing` exists ->
    // `switch_root` must NOT publish `BootStage::Stage2` until `/var` mounts & merge succeeds!
    {
        let kernel = Kernel::new("boot-r4-h6-b", "inst-r4-h6-b").unwrap();
        let vfs = kernel.vfs_rt.borrow().vfs.clone();
        now_or_never(async {
            let sys_ns = vfs.system_namespace();
            let mut root_cred = Cred::root();
            root_cred.umask = 0;
            let sysroot_fs = Rc::new(MemFs::new(
                FsId("mem:h6-b-sysroot".into()),
                32,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            for d in ["etc", "usr", "var"] {
                let _ = sysroot_fs
                    .mkdir(&root_cred, &sysroot_fs.root(), d, 0o755)
                    .await;
            }
            vfs.mount_on_namespace(
                &sys_ns,
                &root_cred,
                Rc::new(MountBacking::new(sysroot_fs, vfs::FsType::TmpFs)),
                None,
                "sysroot",
                "/sysroot",
                MountFlags::default(),
                0,
                None,
            )
            .await
            .unwrap();
            kernel
                .vfs_rt
                .borrow()
                .ext_state
                .borrow_mut()
                .configure_boot(
                    Some(abi::ext_ctl::OsRelease::parse("ID=os\nVERSION_ID=4\n").unwrap()),
                    false,
                    vec!["missing-sysext".to_string()],
                    Vec::new(),
                    None,
                    Vec::new(),
                );

            vfs.chdir(INIT, "/sysroot").await.unwrap();
            kernel
                .sys_mount_core(
                    INIT,
                    Some(".".to_string()),
                    "/".to_string(),
                    None,
                    mount_flags::MS_MOVE,
                    None,
                )
                .await
                .unwrap();
            kernel.sys_chroot_core(INIT, ".".to_string()).await.unwrap();
            vfs.chdir(INIT, "/").await.unwrap();
            assert!(sys_ns.borrow().is_root_switched());
            assert_eq!(
                kernel.vfs_rt.borrow().boot_stage,
                crate::boot_stage::BootStage::Stage1,
                "R3-H6: must NOT publish BootStage::Stage2 while mandatory merges are pending on unmounted /var"
            );

            // Mounting `/var` now triggers Stage 2 auto-merge even while `boot_stage == Stage1`!
            let err = kernel
                .sys_mount_core(
                    INIT,
                    Some("tmpfs".to_string()),
                    "/var".to_string(),
                    Some("tmpfs".to_string()),
                    0,
                    None,
                )
                .await
                .expect_err("R3-H6: /var mount must fail closed on missing mandatory sysext");
            assert_eq!(err, Errno::ENOENT);
            assert_eq!(
                kernel.vfs_rt.borrow().boot_stage,
                crate::boot_stage::BootStage::Stage1
            );

            // Once satisfied (here clearing selector) and mounting `/var` again -> merges & publishes Stage2!
            kernel
                .vfs_rt
                .borrow()
                .ext_state
                .borrow_mut()
                .configure_boot(
                    Some(abi::ext_ctl::OsRelease::parse("ID=os\nVERSION_ID=4\n").unwrap()),
                    false,
                    Vec::new(),
                    Vec::new(),
                    None,
                    Vec::new(),
                );
            kernel
                .sys_mount_core(
                    INIT,
                    Some("tmpfs".to_string()),
                    "/var".to_string(),
                    Some("tmpfs".to_string()),
                    0,
                    None,
                )
                .await
                .unwrap();
            assert_eq!(
                kernel.vfs_rt.borrow().boot_stage,
                crate::boot_stage::BootStage::Stage2,
                "R3-H6: boot_stage must transition to Stage2 once deferred /var auto-merge succeeds"
            );
        })
        .expect("future ready");
    }
}

#[test]
fn r4_h3_mount_cloud_enforces_locked_base_target_policy() {
    let kernel = Kernel::new("boot-r4-h3-cloud", "inst-r4-h3-cloud").unwrap();
    let vfs = kernel.vfs_rt.borrow().vfs.clone();
    now_or_never(async {
        // Enable signed-in Cloud session with `scope.cloud_fs == true`.
        kernel.state.borrow_mut().cloud_session = Some(crate::CloudSession {
            cloud_user: "alice".to_string(),
            cloud_uid: 1000,
            cloud_gid: 1000,
            cloud_groups: vec![1000],
            local_uid: 1000,
            login_generation: 1,
            scope: abi::auth_v2::RemoteScope {
                cloud_fs: true,
                ..Default::default()
            },
            page_token: "tok-1".to_string(),
            signed_in_at: 1,
            revoked: false,
        });
        for dir in ["/etc", "/usr", "/usr/lib", "/var", "/mnt/cloud"] {
            let _ = vfs.mkdirat(INIT, StartAnchor::Root, dir, 0o755).await;
        }
        let fd = vfs
            .openat(
                INIT,
                StartAnchor::Root,
                "/etc/os-release",
                abi::O_WRONLY | abi::O_CREAT | abi::O_TRUNC,
                0o644,
            )
            .await
            .unwrap();
        let _ = vfs.write(INIT, fd, b"ID=os\n").await.unwrap();
        vfs.close(INIT, fd).await.unwrap();
        let _ = vfs
            .symlinkat(INIT, "/etc", StartAnchor::Root, "/mnt/etc-link")
            .await;

        // Mark namespace root_switched = true to exercise Stage 2 locked-base enforcement.
        let sysroot_fs = Rc::new(MemFs::new(
            FsId("mem:h3-root".into()),
            40,
            0,
            0,
            0o755,
            Box::new(|| (1, 0)),
        ));
        let mut root_cred = Cred::root();
        root_cred.umask = 0;
        for d in ["etc", "usr", "var", "mnt"] {
            let _ = sysroot_fs
                .mkdir(&root_cred, &sysroot_fs.root(), d, 0o755)
                .await;
        }
        let etc_h = sysroot_fs
            .lookup(&root_cred, &sysroot_fs.root(), "etc")
            .await
            .unwrap()
            .handle;
        let (_, osr_open) = sysroot_fs
            .create(
                &root_cred,
                &etc_h,
                "os-release",
                0o644,
                &vfs::OpenOptions::from_flags(abi::O_WRONLY).unwrap(),
            )
            .await
            .unwrap();
        let _ = sysroot_fs.release(&osr_open).await;
        let mnt_h = sysroot_fs
            .lookup(&root_cred, &sysroot_fs.root(), "mnt")
            .await
            .unwrap()
            .handle;
        let _ = sysroot_fs
            .mkdir(&root_cred, &mnt_h, "cloud", 0o755)
            .await
            .unwrap();
        let _ = sysroot_fs
            .symlink(&root_cred, &mnt_h, "etc-link", "/etc")
            .await
            .unwrap();
        let sys_ns = vfs.system_namespace();
        vfs.mount_on_namespace(
            &sys_ns,
            &root_cred,
            Rc::new(MountBacking::new(sysroot_fs, vfs::FsType::TmpFs)),
            None,
            "sysroot",
            "/sysroot",
            MountFlags::default(),
            0,
            None,
        )
        .await
        .unwrap();
        vfs.chdir(INIT, "/sysroot").await.unwrap();
        kernel
            .sys_mount_core(
                INIT,
                Some(".".to_string()),
                "/".to_string(),
                None,
                mount_flags::MS_MOVE,
                None,
            )
            .await
            .unwrap();
        kernel.sys_chroot_core(INIT, ".".to_string()).await.unwrap();
        vfs.chdir(INIT, "/").await.unwrap();

        let opts = Some("sysroot=sr_test_1,generation=1".to_string());
        for forbidden in ["/etc", "/etc/os-release", "/usr", "/var/../etc", "/"] {
            let err = kernel
                .sys_mount_core(
                    INIT,
                    Some("cloud".to_string()),
                    forbidden.to_string(),
                    Some("cloud".to_string()),
                    0,
                    opts.clone(),
                )
                .await
                .expect_err(&format!(
                    "R3-H3: mount -t cloud onto {forbidden} must be rejected"
                ));
            assert_eq!(err, Errno::EPERM, "forbidden target {forbidden}");
        }
        let sym_err = kernel
            .sys_mount_core(
                INIT,
                Some("cloud".to_string()),
                "/mnt/etc-link".to_string(),
                Some("cloud".to_string()),
                0,
                opts.clone(),
            )
            .await
            .expect_err("R3-H3: mount -t cloud onto symlink must be rejected");
        assert_eq!(sym_err, Errno::ELOOP);
        assert!(
            kernel.vfs_rt.borrow().extra_cloud_mounts.is_empty(),
            "R3-H3: forbidden targets must fail BEFORE creating extra_cloud_mounts drivers"
        );

        // Non-protected target `/mnt/cloud` MUST pass target policy check (reaching driver
        // allocation & mount_on_namespace instead of failing `EPERM`/`ELOOP`)!
        let ok_or_transport = kernel
            .sys_mount_core(
                INIT,
                Some("cloud".to_string()),
                "/mnt/cloud".to_string(),
                Some("cloud".to_string()),
                0,
                opts,
            )
            .await;
        assert!(
            !matches!(ok_or_transport, Err(Errno::EPERM | Errno::ELOOP)),
            "R3-H3: /mnt/cloud must pass locked-base target policy (got {ok_or_transport:?})"
        );
        assert!(
            kernel
                .vfs_rt
                .borrow()
                .extra_cloud_mounts
                .contains_key("sr_test_1@1"),
            "R3-H3: /mnt/cloud must reach cloud driver allocation past policy check"
        );
    })
    .expect("future ready");
}

#[test]
fn r4_m17_and_h7_session_begin_serializes_same_id_and_syncs_active_homed_and_ext_mounts() {
    let kernel = Kernel::new("boot-r4-m17-h7", "inst-r4-m17-h7").unwrap();
    let vfs = kernel.vfs_rt.borrow().vfs.clone();
    now_or_never(async {
        for dir in [
            "/run",
            "/run/user",
            "/mnt",
            "/mnt/local",
            "/mnt/shared",
            "/opt",
            "/opt/private",
            "/home",
            "/home/alice",
            "/etc",
        ] {
            let _ = vfs.mkdirat(INIT, StartAnchor::Root, dir, 0o755).await;
        }

        // 1. `R3-M17`: Concurrent `session_begin_core` calls for the SAME `session_id` (driven
        //    concurrently via `futures_util::future::join`) MUST serialize via per-session
        //    mutex, return the EXACT same `(ns_id, gen)` without clobbering `SessionVfs`, and
        //    clean up the idle `session_begin_locks` entry once both finish!
        let (res_a, res_b) = futures_util::future::join(
            kernel.session_begin_core("sid-race".to_string(), 1000, 1000, vec![1000]),
            kernel.session_begin_core("sid-race".to_string(), 1000, 1000, vec![1000]),
        )
        .await;
        let (ns_a, gen_a) = res_a.unwrap();
        let (ns_b, gen_b) = res_b.unwrap();
        assert_eq!(
            ns_a, ns_b,
            "R3-M17: concurrent session_begin must not clobber mnt_ns"
        );
        assert_eq!(gen_a, gen_b);
        assert!(
            kernel.vfs_rt.borrow().session_begin_locks.is_empty(),
            "R3-M17: idle session_begin_locks entry must be cleaned up after completion"
        );

        // 2. `R3-H7`: Simulate an active homed mount & active `/etc` overlay recorded in
        //    `homed_state`/`ext_state` while `sess_ns` didn't inherit them (e.g. concurrent
        //    activation/merge across `session_begin_core` awaits) -> `sync_active_homed_and_ext_mounts_on`
        //    (invoked by `session_begin_core`) MUST reconcile BOTH into `sess_ns`!
        let homed_mem = Rc::new(MemFs::new(
            FsId("mem:r4-h7-home".into()),
            50,
            1000,
            1000,
            0o700,
            Box::new(|| (1, 0)),
        ));
        let homed_backing = Rc::new(MountBacking::new(
            Rc::clone(&homed_mem) as Rc<dyn Filesystem>,
            vfs::FsType::TmpFs,
        ));
        {
            let homed_state = Rc::clone(&kernel.vfs_rt.borrow().homed_state);
            let mut st = homed_state.borrow_mut();
            st.active_mounts.insert(
                "alice".to_string(),
                crate::homed_bridge::ActiveHomedMount {
                    mount_point: "/home/alice".to_string(),
                    mount_id: MountId(500),
                    source_label: "/dev/mapper/home-alice".to_string(),
                    mflags: MountFlags {
                        nosuid: true,
                        nodev: true,
                        ..MountFlags::default()
                    },
                    locked_flags: mount_flags::MS_NOSUID | mount_flags::MS_NODEV,
                    backing: Rc::clone(&homed_backing),
                    mapper_name: None,
                    fs: crate::homed_bridge::ActiveHomedFs::Mem {
                        fs: Rc::clone(&homed_mem) as Rc<dyn Filesystem>,
                    },
                },
            );
            st.mount_gen += 1;
        }
        let etc_base = Rc::new(MemFs::new(
            FsId("mem:r4-h7-etc".into()),
            51,
            0,
            0,
            0o755,
            Box::new(|| (1, 0)),
        ));
        let (etc_ov_backing, _, _) = crate::ext_bridge::build_hierarchy_overlay(
            "/etc",
            vec![vfs::overlayfs::OverlayLayer {
                fs: Rc::clone(&etc_base) as Rc<dyn Filesystem>,
                root: etc_base.root(),
                label: "base:/etc".to_string(),
            }],
            None,
        )
        .unwrap();
        {
            let ext_state = Rc::clone(&kernel.vfs_rt.borrow().ext_state);
            ext_state.borrow_mut().record_overlay_mount(
                "/etc",
                MountId(501),
                Rc::clone(&etc_ov_backing),
            );
        }

        // Re-running `session_begin_core` for `sid-race` (or beginning a new session `sid-new`
        // whose cloned `sys_ns` doesn't have those mounts yet) MUST reconcile BOTH into `sess_ns`!
        let (ns_c, _) = kernel
            .session_begin_core("sid-new".to_string(), 1000, 1000, vec![1000])
            .await
            .unwrap();
        let sess_ns = Rc::clone(&kernel.vfs_rt.borrow().sessions["sid-new"].mnt_ns);
        assert_eq!(sess_ns.borrow().id().0, ns_c);
        assert!(
            sess_ns
                .borrow()
                .mounts()
                .values()
                .any(|m| Rc::ptr_eq(&m.slot.backing, &homed_backing)),
            "R3-H7: session_begin_core must reconcile active homed mounts into sess_ns"
        );
        assert!(
            sess_ns
                .borrow()
                .mounts()
                .values()
                .any(|m| Rc::ptr_eq(&m.slot.backing, &etc_ov_backing)),
            "R3-H7: session_begin_core must reconcile active ext overlays into sess_ns"
        );
    })
    .expect("future ready");
}

#[test]
fn r5_e2e1_overlay_usr_exec_verifies_unmodified_lower_and_rejects_volatile_copyup() {
    let kernel = Kernel::new("boot-r5-e2e1", "inst-r5-e2e1").unwrap();
    let vfs = kernel.vfs_rt.borrow().vfs.clone();
    now_or_never(async {
        let mut root_cred = Cred::root();
        root_cred.umask = 0;
        let _ = vfs.mkdirat(INIT, StartAnchor::Root, "/usr", 0o755).await;

        // Build a base `/usr` filesystem (representing immutable dev `ImageFs`) with two
        // executable wasm stubs: `/usr/bin/compositor` and `/usr/bin/init`.
        let base_usr_fs_id = FsId("image:usr-r5-e2e1".into());
        let base_usr = Rc::new(MemFs::new(
            base_usr_fs_id.clone(),
            60,
            0,
            0,
            0o755,
            Box::new(|| (1, 0)),
        ));
        let bin_dir = base_usr
            .mkdir(&root_cred, &base_usr.root(), "bin", 0o755)
            .await
            .unwrap();
        let wasm_stub = b"\0asm\x01\x00\x00\x00";
        let mut wo = vfs::OpenOptions::new();
        wo.write(true);
        let (comp_entry, comp_open) = base_usr
            .create(&root_cred, &bin_dir.handle, "compositor", 0o755, &wo)
            .await
            .unwrap();
        base_usr
            .write_at(&comp_open, wasm_stub, vfs::WriteAt::Offset(0))
            .await
            .unwrap();
        base_usr.release(&comp_open).await.unwrap();
        let (init_entry, init_open) = base_usr
            .create(&root_cred, &bin_dir.handle, "init", 0o755, &wo)
            .await
            .unwrap();
        base_usr
            .write_at(&init_open, wasm_stub, vfs::WriteAt::Offset(0))
            .await
            .unwrap();
        base_usr.release(&init_open).await.unwrap();

        // Register `usr_fs_id` + `usr_blob_paths` matching unsigned dev mode!
        {
            let mut rt = kernel.vfs_rt.borrow_mut();
            rt.usr_fs_id = base_usr_fs_id;
            let mut blob_paths = HashMap::new();
            blob_paths.insert(
                comp_entry.handle.node.ino,
                "/usr/bin/compositor.wasm".to_string(),
            );
            blob_paths.insert(init_entry.handle.node.ino, "/usr/bin/init.wasm".to_string());
            rt.usr_blob_paths = Rc::new(blob_paths);
        }

        // Build a higher-priority `sysext` layer overriding ONLY `/usr/bin/exportd`, plus a
        // volatile upper layer (`systemd.volatile=yes`) mounted as `OverlayFs` at `/usr`!
        let sysext_usr = Rc::new(MemFs::new(
            FsId("sysext:usr-r5-e2e1".into()),
            61,
            0,
            0,
            0o755,
            Box::new(|| (1, 0)),
        ));
        let ext_bin = sysext_usr
            .mkdir(&root_cred, &sysext_usr.root(), "bin", 0o755)
            .await
            .unwrap();
        let (_, ext_open) = sysext_usr
            .create(&root_cred, &ext_bin.handle, "exportd", 0o755, &wo)
            .await
            .unwrap();
        sysext_usr
            .write_at(&ext_open, wasm_stub, vfs::WriteAt::Offset(0))
            .await
            .unwrap();
        sysext_usr.release(&ext_open).await.unwrap();
        // Even if `sysext` creates a file with the SAME inode number as `comp_entry`, its
        // `origin_fs != usr_fs_id`, so it must NEVER inherit `usr_blob_paths`!
        let vol_upper =
            crate::ext_bridge::make_ephemeral_volatile_upper("usr-e2e1", Box::new(|| (1, 0)))
                .await
                .unwrap();
        let (ov_backing, ov_flags, ov_locked) = crate::ext_bridge::build_hierarchy_overlay(
            "/usr",
            vec![
                vfs::overlayfs::OverlayLayer {
                    fs: Rc::clone(&sysext_usr) as Rc<dyn Filesystem>,
                    root: sysext_usr.root(),
                    label: "sysext:/usr".to_string(),
                },
                vfs::overlayfs::OverlayLayer {
                    fs: Rc::clone(&base_usr) as Rc<dyn Filesystem>,
                    root: base_usr.root(),
                    label: "base:/usr".to_string(),
                },
            ],
            Some(vol_upper),
        )
        .unwrap();
        vfs.mount_on_namespace(
            &vfs.system_namespace(),
            &root_cred,
            ov_backing,
            None,
            "overlay",
            "/usr",
            ov_flags,
            ov_locked,
            None,
        )
        .await
        .unwrap();

        // 1. Unmodified `/usr/bin/init` and `/usr/bin/compositor` through `OverlayFs` MUST
        //    resolve `asset = Some(...)` (and `local = null` -> `verified_service == Some(...)`)!
        let init_res = kernel.resolve_init_exec("/usr/bin/init").await.unwrap();
        assert_eq!(init_res["asset"], "/usr/bin/init.wasm");
        let comp_res = kernel
            .proc_resolve_exec_scoped_value(
                INIT,
                "/usr/bin/compositor".to_string(),
                "[]".to_string(),
                None,
                false,
                None,
                None,
            )
            .await
            .unwrap();
        assert_eq!(comp_res["asset"], "/usr/bin/compositor.wasm");
        assert!(comp_res["local"].is_null());

        // 2. Higher-layer `sysext` binary `/usr/bin/exportd` MUST NOT get `asset`!
        let ext_res = kernel
            .proc_resolve_exec_scoped_value(
                INIT,
                "/usr/bin/exportd".to_string(),
                "[]".to_string(),
                None,
                false,
                None,
                None,
            )
            .await
            .unwrap();
        assert!(ext_res["asset"].is_null());
        assert!(ext_res["local"].is_object());

        // 3. Copy-up `/usr/bin/compositor` into the volatile upper by modifying it:
        //    `underlying_lower_origin` returns `None`, so it MUST NEVER get `asset = Some(...)`!
        let fd = vfs
            .openat(
                INIT,
                StartAnchor::Root,
                "/usr/bin/compositor",
                abi::O_WRONLY | abi::O_TRUNC,
                0o755,
            )
            .await
            .unwrap();
        vfs.write(INIT, fd, b"\0asm\x01\x00\x00\x00\x00\x00")
            .await
            .unwrap();
        vfs.close(INIT, fd).await.unwrap();

        let mod_comp = kernel
            .proc_resolve_exec_scoped_value(
                INIT,
                "/usr/bin/compositor".to_string(),
                "[]".to_string(),
                None,
                false,
                None,
                None,
            )
            .await
            .unwrap();
        assert!(
            mod_comp["asset"].is_null(),
            "LIVE E2E #1: volatile-modified /usr/bin/compositor must NOT get verified asset URL"
        );
        assert!(mod_comp["local"].is_object());
        let mod_init_via_comp = kernel
            .resolve_init_exec("/usr/bin/compositor")
            .await
            .unwrap();
        assert!(
            mod_init_via_comp.get("asset").is_none(),
            "LIVE E2E #1: resolve_init_exec must NOT return asset URL for volatile-modified binary"
        );
    })
    .expect("future ready");
}

#[test]
fn r5_m12_cloud_mount_rejects_handle_level_locked_base_paths_on_non_canonical_target() {
    let kernel = Kernel::new("boot-r5-m12", "inst-r5-m12").unwrap();
    let vfs = kernel.vfs_rt.borrow().vfs.clone();
    now_or_never(async {
        kernel.state.borrow_mut().cloud_session = Some(crate::CloudSession {
            cloud_user: "alice".to_string(),
            cloud_uid: 1000,
            cloud_gid: 1000,
            cloud_groups: vec![1000],
            local_uid: 1000,
            login_generation: 1,
            scope: abi::auth_v2::RemoteScope {
                cloud_fs: true,
                ..Default::default()
            },
            page_token: "tok-m12".to_string(),
            signed_in_at: 1,
            revoked: false,
        });
        let mut root_cred = Cred::root();
        root_cred.umask = 0;
        let _ = vfs.mkdirat(INIT, StartAnchor::Root, "/mnt", 0o755).await;
        let _ = vfs
            .mkdirat(INIT, StartAnchor::Root, "/mnt/custom_etc", 0o755)
            .await;

        // Mount an `OverlayFs` carrying `/os-release` as a locked base path at a NON-canonical
        // target `/mnt/custom_etc` (not matched by canonical path-string checks!).
        let base_etc = Rc::new(MemFs::new(
            FsId("mem:m12-etc".into()),
            62,
            0,
            0,
            0o755,
            Box::new(|| (1, 0)),
        ));
        let mut wo = vfs::OpenOptions::new();
        wo.write(true);
        let (_, f_open) = base_etc
            .create(&root_cred, &base_etc.root(), "os-release", 0o644, &wo)
            .await
            .unwrap();
        base_etc.release(&f_open).await.unwrap();
        let (ov_backing, ov_flags, ov_locked) = crate::ext_bridge::build_hierarchy_overlay(
            "/etc",
            vec![vfs::overlayfs::OverlayLayer {
                fs: Rc::clone(&base_etc) as Rc<dyn Filesystem>,
                root: base_etc.root(),
                label: "base:/etc".to_string(),
            }],
            None,
        )
        .unwrap();
        vfs.mount_on_namespace(
            &vfs.system_namespace(),
            &root_cred,
            ov_backing,
            None,
            "overlay",
            "/mnt/custom_etc",
            ov_flags,
            ov_locked,
            None,
        )
        .await
        .unwrap();

        let opts = Some("sysroot=sr_test_m12,generation=1".to_string());
        for forbidden in ["/mnt/custom_etc", "/mnt/custom_etc/os-release"] {
            let err = kernel
                .sys_mount_core(
                    INIT,
                    Some("cloud".to_string()),
                    forbidden.to_string(),
                    Some("cloud".to_string()),
                    0,
                    opts.clone(),
                )
                .await
                .expect_err(&format!(
                    "R4-M12: mount -t cloud onto non-canonical locked handle {forbidden} must fail EPERM"
                ));
            assert_eq!(err, Errno::EPERM);
        }
        assert!(kernel.vfs_rt.borrow().extra_cloud_mounts.is_empty());
    })
    .expect("future ready");
}

#[test]
fn r5_m13_session_begin_propagates_reconcile_error_and_cleans_up_session() {
    let kernel = Kernel::new("boot-r5-m13", "inst-r5-m13").unwrap();
    now_or_never(async {
        // Register an active homed mount targeting a nonexistent path `/home/missing_m13` so
        // `sync_active_homed_and_ext_mounts_on` fails with `ENOENT`!
        let homed_mem = Rc::new(MemFs::new(
            FsId("mem:r5-m13-home".into()),
            63,
            60_001,
            60_001,
            0o700,
            Box::new(|| (1, 0)),
        ));
        let homed_backing = Rc::new(MountBacking::new(
            Rc::clone(&homed_mem) as Rc<dyn Filesystem>,
            vfs::FsType::TmpFs,
        ));
        {
            let homed_state = Rc::clone(&kernel.vfs_rt.borrow().homed_state);
            let mut st = homed_state.borrow_mut();
            st.active_mounts.insert(
                "missing_m13".to_string(),
                crate::homed_bridge::ActiveHomedMount {
                    mount_point: "/home/missing_m13".to_string(),
                    mount_id: MountId(600),
                    source_label: "mem".to_string(),
                    mflags: MountFlags::default(),
                    locked_flags: 0,
                    backing: homed_backing,
                    mapper_name: None,
                    fs: crate::homed_bridge::ActiveHomedFs::Mem {
                        fs: homed_mem as Rc<dyn Filesystem>,
                    },
                },
            );
            st.mount_gen += 1;
        }

        let err = kernel
            .session_begin_core("sid-m13-fail".to_string(), 1000, 1000, vec![1000])
            .await
            .expect_err("R4-M13: session_begin_core must propagate homed reconcile mount error");
        assert_eq!(err, Errno::ENOENT);
        assert!(
            !kernel.vfs_rt.borrow().sessions.contains_key("sid-m13-fail"),
            "R4-M13: failed new session must be torn down and not left partially reconciled"
        );
    })
    .expect("future ready");
}

#[test]
fn r5_m15_failed_deferred_var_merge_undoes_var_mount_so_retry_does_not_stack() {
    let kernel = Kernel::new("boot-r5-m15", "inst-r5-m15").unwrap();
    let vfs = kernel.vfs_rt.borrow().vfs.clone();
    now_or_never(async {
        let mut root_cred = Cred::root();
        root_cred.umask = 0;
        let _ = vfs
            .mkdirat(INIT, StartAnchor::Root, "/sysroot", 0o755)
            .await;

        // Pivot onto a Stage 2 root with `/var` directory NOT yet mounted, and configure a
        // mandatory `os.sysext=missing-ext` selector so deferred `/var` merge fails!
        let sr_fs = Rc::new(MemFs::new(
            FsId("mem:r5-m15-root".into()),
            64,
            0,
            0,
            0o755,
            Box::new(|| (1, 0)),
        ));
        sr_fs
            .mkdir(&root_cred, &sr_fs.root(), "var", 0o755)
            .await
            .unwrap();
        let sr_backing = Rc::new(MountBacking::new(sr_fs, vfs::FsType::TmpFs));
        vfs.mount_on_namespace(
            &vfs.system_namespace(),
            &root_cred,
            sr_backing,
            None,
            "sysroot",
            "/sysroot",
            MountFlags::default(),
            0,
            None,
        )
        .await
        .unwrap();
        {
            let ext_state = Rc::clone(&kernel.vfs_rt.borrow().ext_state);
            ext_state.borrow_mut().configure_boot(
                None,
                false,
                vec!["missing-mandatory-ext".to_string()],
                Vec::new(),
                None,
                Vec::new(),
            );
        }
        kernel.vfs_rt.borrow_mut().boot_stage = crate::boot_stage::BootStage::Stage1;

        // Pivot `/` via `switch_root` sequence (`MS_MOVE` onto `/`, then `chroot("/sysroot")`,
        // pinned via `R4-H1`!). Because `/var` is not mounted yet, pivot succeeds while
        // `boot_stage` stays `Stage1`.
        vfs.chdir(INIT, "/sysroot").await.unwrap();
        kernel
            .sys_mount_core(
                INIT,
                Some(".".to_string()),
                "/".to_string(),
                None,
                mount_flags::MS_MOVE,
                None,
            )
            .await
            .unwrap();
        vfs.chroot(INIT, ".").await.unwrap();
        vfs.chdir(INIT, "/").await.unwrap();
        assert!(vfs.system_namespace().borrow().is_root_switched());
        assert_eq!(
            kernel.vfs_rt.borrow().boot_stage,
            crate::boot_stage::BootStage::Stage1
        );

        // Attempt deferred `mount -t tmpfs tmpfs /var`: mandatory `missing-mandatory-ext` fails!
        let err = kernel
            .sys_mount_core(
                INIT,
                Some("var-tmpfs".to_string()),
                "/var".to_string(),
                Some("tmpfs".to_string()),
                0,
                None,
            )
            .await
            .expect_err("R4-M15: mandatory Stage 2 extension failure must fail /var mount");
        assert_ne!(err, Errno::ENOSYS);

        // Verify `/var` was UNDONE (0 mounts attached at `/var`), so retrying NEVER stacks!
        let var_mounts_after_fail = vfs
            .system_namespace()
            .borrow()
            .mounts()
            .values()
            .filter(|m| {
                m.parent
                    .as_ref()
                    .is_some_and(|p| p.mp_name.as_deref() == Some("var"))
            })
            .count();
        assert_eq!(
            var_mounts_after_fail, 0,
            "R4-M15: failed deferred /var merge must undo the newly mounted /var"
        );

        // Clear mandatory selector and retry `mount -t tmpfs tmpfs /var` -> mounts ONCE cleanly!
        kernel
            .vfs_rt
            .borrow()
            .ext_state
            .borrow_mut()
            .boot_sysext_selectors
            .clear();
        kernel
            .sys_mount_core(
                INIT,
                Some("var-tmpfs".to_string()),
                "/var".to_string(),
                Some("tmpfs".to_string()),
                0,
                None,
            )
            .await
            .unwrap();
        let var_mounts_after_retry = vfs
            .system_namespace()
            .borrow()
            .mounts()
            .values()
            .filter(|m| {
                m.parent
                    .as_ref()
                    .is_some_and(|p| p.mp_name.as_deref() == Some("var"))
            })
            .count();
        assert_eq!(
            var_mounts_after_retry, 1,
            "R4-M15: retrying /var mount after rollback must leave exactly 1 /var mount"
        );
        assert_eq!(
            kernel.vfs_rt.borrow().boot_stage,
            crate::boot_stage::BootStage::Stage2
        );
    })
    .expect("future ready");
}

#[test]
fn r5_h1_move_onto_root_toctou_swapped_mount_rejected_eacces() {
    use std::future::Future;
    use std::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};

    fn noop_waker() -> Waker {
        unsafe fn clone(_: *const ()) -> RawWaker {
            RawWaker::new(std::ptr::null(), &VTABLE)
        }
        unsafe fn noop(_: *const ()) {}
        static VTABLE: RawWakerVTable = RawWakerVTable::new(clone, noop, noop, noop);
        unsafe { Waker::from_raw(RawWaker::new(std::ptr::null(), &VTABLE)) }
    }

    let kernel = Kernel::new("boot-r5-h1-toctou", "inst-r5-h1-toctou").unwrap();
    let vfs = kernel.vfs_rt.borrow().vfs.clone();
    let ext_state = Rc::clone(&kernel.vfs_rt.borrow().ext_state);
    let op_lock = Rc::clone(&ext_state.borrow().op_lock);
    now_or_never(async {
        let mut root_cred = Cred::root();
        root_cred.umask = 0;
        let _ = vfs
            .mkdirat(INIT, StartAnchor::Root, "/sysroot", 0o755)
            .await;

        // Mount candidate root A at `/sysroot` with `/sysroot/var` mounted so pre-pivot
        // Stage 2 merge acquires `op_lock`!
        let cand_a = Rc::new(MemFs::new(
            FsId("mem:r5-h1-cand-a".into()),
            65,
            0,
            0,
            0o755,
            Box::new(|| (1, 0)),
        ));
        cand_a
            .mkdir(&root_cred, &cand_a.root(), "var", 0o755)
            .await
            .unwrap();
        vfs.mount_on_namespace(
            &vfs.system_namespace(),
            &root_cred,
            Rc::new(MountBacking::new(cand_a, vfs::FsType::TmpFs)),
            None,
            "cand-a",
            "/sysroot",
            MountFlags::default(),
            0,
            None,
        )
        .await
        .unwrap();
        let var_a = Rc::new(MemFs::new(
            FsId("mem:r5-h1-var-a".into()),
            66,
            0,
            0,
            0o755,
            Box::new(|| (1, 0)),
        ));
        vfs.mount_on_namespace(
            &vfs.system_namespace(),
            &root_cred,
            Rc::new(MountBacking::new(var_a, vfs::FsType::TmpFs)),
            None,
            "var-a",
            "/sysroot/var",
            MountFlags::default(),
            0,
            None,
        )
        .await
        .unwrap();
        kernel.vfs_rt.borrow_mut().boot_stage = crate::boot_stage::BootStage::Stage1;

        // Hold `op_lock` so `sys_mount_core` suspends right after verifying `cand_a`!
        let hold_guard = op_lock.lock().await;
        let mut move_fut = Box::pin(kernel.sys_mount_core(
            INIT,
            Some("/sysroot".to_string()),
            "/".to_string(),
            None,
            mount_flags::MS_MOVE,
            None,
        ));
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);
        assert!(
            matches!(move_fut.as_mut().poll(&mut cx), Poll::Pending),
            "sys_mount_core must suspend on op_lock after resolving cand_a"
        );

        // While suspended, swap `/sysroot` by overmounting a DIFFERENT root `cand_b`!
        let cand_b = Rc::new(MemFs::new(
            FsId("mem:r5-h1-cand-b".into()),
            67,
            0,
            0,
            0o755,
            Box::new(|| (1, 0)),
        ));
        vfs.mount_on_namespace(
            &vfs.system_namespace(),
            &root_cred,
            Rc::new(MountBacking::new(cand_b, vfs::FsType::TmpFs)),
            None,
            "cand-b",
            "/sysroot",
            MountFlags::default(),
            0,
            None,
        )
        .await
        .unwrap();
        drop(hold_guard);

        // Resume `sys_mount_core`: `move_mount_root_expected(..., Some(cand_a_id))` MUST
        // reject the swapped root `cand_b` with `EACCES` without pivoting `/`!
        let err = move_fut
            .await
            .expect_err("R4-H1: swapped /sysroot mount during pre-pivot await must fail EACCES");
        assert_eq!(err, Errno::EACCES);
        assert!(
            !vfs.system_namespace().borrow().is_root_switched(),
            "R4-H1: / must NOT be pivoted after candidate mount swap"
        );
        assert_eq!(
            kernel.vfs_rt.borrow().boot_stage,
            crate::boot_stage::BootStage::Stage1
        );
    })
    .expect("future ready");
}

#[test]
fn r6_e2e2_boot_vfs_resets_boot_policy_and_double_lock_fails_without_borrow_panic() {
    let kernel = Kernel::new("boot-r6-e2e2", "inst-r6-e2e2").unwrap();
    let make_policy = |cmdline: &str| abi::boot::LockedBootPolicy {
        version: 1,
        qualified_id: "local:default.conf".to_string(),
        source: abi::boot::BlsEntrySource::default(),
        entry_id: "default.conf".to_string(),
        uki_sha384: "0".repeat(96),
        initrd_sha384: None,
        default_cmdline: Some(cmdline.to_string()),
        expected_root_sha384: None,
        extra_sidecars: Vec::new(),
        sysext_selectors: Vec::new(),
        confext_selectors: Vec::new(),
        homed_signer_pins: Vec::new(),
        effective_cmdline: cmdline.to_string(),
        root_target: abi::boot::RootTarget::CowfsLocal {
            volume_uuid: None,
            subvol: "@root".to_string(),
            read_only: false,
        },
        volatile_mode: false,
        init_path: "/usr/bin/init".to_string(),
        locked_at_stage: "stage1".to_string(),
        attempt_id: None,
    };
    now_or_never(async {
        // Boot #1: lock `boot_policy`, set `active_boot_entry`, populate `ext_state`.
        {
            let mut rt = kernel.vfs_rt.borrow_mut();
            rt.boot_policy
                .lock(make_policy("root=cowfs:local"))
                .expect("boot #1 lock must succeed");
            rt.active_boot_entry = Some(abi::boot::ActiveBootEntry {
                entry_id: "default.conf".to_string(),
                source: abi::boot::BlsEntrySource::default(),
                qualified_id: "local:default.conf".to_string(),
                title: "OS".to_string(),
                version: "2.0.0-os".to_string(),
                linux: "/boot/vmlinuz".to_string(),
                initrd: Vec::new(),
                cmdline: "root=cowfs:local".to_string(),
                oneshot_used: false,
                fallback_used: false,
                release_seq: None,
                kernel: None,
            });
            rt.ext_state.borrow_mut().stage2_confext_merged = true;
        }
        // Verify double-lock failure path (matching `cloud_session.rs:5138` & `9593`) drops
        // `RefMut<VfsRuntime>` BEFORE borrowing `self.vfs_rt` again (zero RefCell panic!).
        let double_lock_res = kernel
            .vfs_rt
            .borrow_mut()
            .boot_policy
            .lock(make_policy("root=cowfs:local"))
            .map(|_| ());
        if let Err(e) = double_lock_res {
            assert_eq!(e.errno, Errno::EPERM);
            let mut rt = kernel.vfs_rt.borrow_mut();
            rt.stage1_failure_errno = Some("EPERM".to_string());
            drop(rt);
            let _ = kernel.boot_status();
        } else {
            panic!("double lock on already-locked boot_policy must fail EPERM");
        }

        // Warm reboot #1 (`boot_vfs`): MUST reset `boot_policy`, `active_boot_entry`,
        // `ext_state`, and `homed_state` so boot #2's `boot_policy.lock` succeeds!
        kernel.boot_vfs(None).await.expect("reboot #1 boot_vfs");
        {
            let mut rt = kernel.vfs_rt.borrow_mut();
            assert!(!rt.boot_policy.is_locked());
            assert!(rt.active_boot_entry.is_none());
            assert!(!rt.ext_state.borrow().stage2_confext_merged);
            rt.boot_policy
                .lock(make_policy("root=cowfs:local"))
                .expect("boot #2 lock after boot_vfs must succeed");
        }

        // Warm reboot #2 (`boot_vfs` twice): MUST reset cleanly a second time!
        kernel.boot_vfs(None).await.expect("reboot #2 boot_vfs");
        {
            let mut rt = kernel.vfs_rt.borrow_mut();
            assert!(!rt.boot_policy.is_locked());
            assert!(rt.active_boot_entry.is_none());
            rt.boot_policy
                .lock(make_policy("root=cowfs:local"))
                .expect("boot #3 lock after second boot_vfs must succeed");
        }
    })
    .expect("future ready");
}

#[test]
fn r6_e2e4_user_session_init_reauthorizes_after_session_end_and_rebind() {
    let kernel = Kernel::new("boot-r6-e2e4", "inst-r6-e2e4").unwrap();
    let vfs = kernel.vfs_rt.borrow().vfs.clone();
    now_or_never(async {
        for dir in ["/run", "/run/user", "/mnt", "/mnt/local", "/mnt/shared", "/opt", "/opt/private"] {
            let _ = vfs.mkdirat(INIT, StartAnchor::Root, dir, 0o755).await;
        }
        let owner_uid = 60_004u32;
        let owner_gid = 60_004u32;
        let (init_pid, non_init_pid) = {
            let mut state = kernel.state.borrow_mut();
            let _ = state.table.boot_init("boot", 100);
            let cred = crate::LocalCred::local_only(
                os_core::permissions::Identity {
                    id: owner_uid,
                    group: owner_gid,
                    groups: [owner_gid].into_iter().collect(),
                },
                0o022,
            );
            let p1 = state
                .table
                .spawn(crate::SpawnSpec::new("/usr/bin/init", cred.clone(), "host"), 101)
                .unwrap();
            let p2 = state
                .table
                .spawn(crate::SpawnSpec::new("/usr/bin/other", cred, "host"), 102)
                .unwrap();
            (p1.pid, p2.pid)
        };

        let sid1 = "inst-r6-e2e4:s1".to_string();
        kernel
            .session_begin_core(sid1.clone(), owner_uid, owner_gid, vec![owner_gid])
            .await
            .unwrap();

        // Register `user-session@60004` (`init`) AND a non-`init` supervisor, both bound to `sid1`.
        let vfs_cred = Cred {
            identity: os_core::permissions::Identity {
                id: owner_uid,
                group: owner_gid,
                groups: [owner_gid].into_iter().collect(),
            },
            umask: 0o022,
            token: None,
        };
        vfs.spawn_process(
            init_pid,
            INIT,
            vfs_cred.clone(),
            Some(vfs.system_namespace()),
            None,
            None,
        )
        .unwrap();
        vfs.spawn_process(
            non_init_pid,
            INIT,
            vfs_cred.clone(),
            Some(vfs.system_namespace()),
            None,
            None,
        )
        .unwrap();
        {
            let mut rt = kernel.vfs_rt.borrow_mut();
            let mut init_meta = ProcessVfsMeta::with_cred(Some(sid1.clone()), false, vfs_cred.clone());
            init_meta.supervisor = true;
            init_meta.unit_image = Some("init");
            rt.proc_meta.insert(init_pid, init_meta);

            let mut other_meta = ProcessVfsMeta::with_cred(Some(sid1.clone()), false, vfs_cred);
            other_meta.supervisor = true;
            other_meta.unit_image = Some("other");
            rt.proc_meta.insert(non_init_pid, other_meta);
        }

        // End `sid1` (simulating `owner_user -> root` switch): `init_pid`'s `login_session` is now stale!
        kernel.session_end_core(sid1).await;

        // While root (uid 0) owns `state.login_session`, `init_pid` MUST STILL be rejected!
        {
            let mut state = kernel.state.borrow_mut();
            state.login_session =
                crate::LoginSession::new("inst-r6-e2e4:s-root".into(), 0, 99_999, 105);
        }
        assert_eq!(
            kernel.proc_authorize_service_grant_core(init_pid),
            Err(Errno::EPERM),
            "LIVE E2E #4: stale user-session init MUST NOT authorize while another UID owns seat"
        );

        // Switch back `root -> owner_user` (`sid2`, `uid == 60004`, `shutdown == None`):
        // `user-session@60004` (`init`) MUST be authorized so `proc_apply_service_grant` can
        // rebind it cleanly to `sid2`, while a non-`init` supervisor stays rejected!
        let sid2 = "inst-r6-e2e4:s2".to_string();
        {
            let mut state = kernel.state.borrow_mut();
            state.login_session =
                crate::LoginSession::new(sid2.clone(), owner_uid, 99_999, 110);
        }
        assert_eq!(
            kernel.proc_authorize_service_grant_core(init_pid),
            Ok(()),
            "LIVE E2E #4: live user-session init must reauthorize once its UID owns active login_session"
        );
        assert_eq!(
            kernel.proc_authorize_service_grant_core(non_init_pid),
            Err(Errno::EPERM),
            "LIVE E2E #4: non-init supervisor with stale login_session must remain rejected"
        );
    })
    .expect("future ready");
}

#[test]
fn r6_h1_rejected_move_onto_root_unwinds_stage2_flags_and_pins_retry() {
    use std::future::Future;
    use std::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};

    fn noop_waker() -> Waker {
        unsafe fn clone(_: *const ()) -> RawWaker {
            RawWaker::new(std::ptr::null(), &VTABLE)
        }
        unsafe fn noop(_: *const ()) {}
        static VTABLE: RawWakerVTable = RawWakerVTable::new(clone, noop, noop, noop);
        unsafe { Waker::from_raw(RawWaker::new(std::ptr::null(), &VTABLE)) }
    }

    let kernel = Kernel::new("boot-r6-h1", "inst-r6-h1").unwrap();
    let vfs = kernel.vfs_rt.borrow().vfs.clone();
    let ext_state = Rc::clone(&kernel.vfs_rt.borrow().ext_state);
    let op_lock = Rc::clone(&ext_state.borrow().op_lock);
    now_or_never(async {
        let mut root_cred = Cred::root();
        root_cred.umask = 0;
        let _ = vfs
            .mkdirat(INIT, StartAnchor::Root, "/sysroot", 0o755)
            .await;

        // Candidate A has `/etc` + `/var` mounted AND `host_os_release` + `base_layers["/etc"]`
        // so pre-pivot Stage 2 auto-merge succeeds and mounts a Stage 2 `/etc` overlay + sets
        // `stage2_confext_merged` & `stage2_sysext_merged`!
        let cand_a = Rc::new(MemFs::new(
            FsId("mem:r6-h1-cand-a".into()),
            70,
            0,
            0,
            0o755,
            Box::new(|| (1, 0)),
        ));
        let etc_a = cand_a
            .mkdir(&root_cred, &cand_a.root(), "etc", 0o755)
            .await
            .unwrap();
        cand_a
            .mkdir(&root_cred, &cand_a.root(), "var", 0o755)
            .await
            .unwrap();
        let cand_a_id = vfs
            .mount_on_namespace(
                &vfs.system_namespace(),
                &root_cred,
                Rc::new(MountBacking::new(
                    Rc::clone(&cand_a) as Rc<dyn Filesystem>,
                    vfs::FsType::TmpFs,
                )),
                None,
                "cand-a",
                "/sysroot",
                MountFlags::default(),
                0,
                None,
            )
            .await
            .unwrap();
        let var_a = Rc::new(MemFs::new(
            FsId("mem:r6-h1-var-a".into()),
            71,
            0,
            0,
            0o755,
            Box::new(|| (1, 0)),
        ));
        vfs.mount_on_namespace(
            &vfs.system_namespace(),
            &root_cred,
            Rc::new(MountBacking::new(var_a, vfs::FsType::TmpFs)),
            None,
            "var-a",
            "/sysroot/var",
            MountFlags::default(),
            0,
            None,
        )
        .await
        .unwrap();
        {
            let mut st = ext_state.borrow_mut();
            st.host_os_release =
                Some(abi::ext_ctl::OsRelease::parse("ID=os\nVERSION_ID=2\n").unwrap());
            st.set_base_layer(
                "/etc",
                vfs::overlayfs::OverlayLayer {
                    fs: Rc::clone(&cand_a) as Rc<dyn Filesystem>,
                    root: etc_a.handle,
                    label: "base:/etc".to_string(),
                },
            );
        }
        kernel.vfs_rt.borrow_mut().boot_stage = crate::boot_stage::BootStage::Stage1;

        let hold_guard = op_lock.lock().await;
        let mut move_fut = Box::pin(kernel.sys_mount_core(
            INIT,
            Some("/sysroot".to_string()),
            "/".to_string(),
            None,
            mount_flags::MS_MOVE,
            None,
        ));
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);
        assert!(matches!(move_fut.as_mut().poll(&mut cx), Poll::Pending));

        // Swap `/sysroot` to unverified candidate B (with `/var` mounted) while suspended!
        let cand_b = Rc::new(MemFs::new(
            FsId("mem:r6-h1-cand-b".into()),
            72,
            0,
            0,
            0o755,
            Box::new(|| (1, 0)),
        ));
        cand_b
            .mkdir(&root_cred, &cand_b.root(), "var", 0o755)
            .await
            .unwrap();
        vfs.mount_on_namespace(
            &vfs.system_namespace(),
            &root_cred,
            Rc::new(MountBacking::new(cand_b, vfs::FsType::TmpFs)),
            None,
            "cand-b",
            "/sysroot",
            MountFlags::default(),
            0,
            None,
        )
        .await
        .unwrap();
        drop(hold_guard);

        // Attempt #1 MUST reject swapped candidate B (`EACCES`) AND unwind Stage 2 completion
        // flags + candidate A's merged `/etc` overlay!
        let err = move_fut
            .await
            .expect_err("R5-H1: swapped /sysroot must fail EACCES");
        assert_eq!(err, Errno::EACCES);
        assert!(!vfs.system_namespace().borrow().is_root_switched());
        assert_eq!(
            kernel.vfs_rt.borrow().boot_stage,
            crate::boot_stage::BootStage::Stage1
        );
        {
            let st = ext_state.borrow();
            assert!(
                !st.stage2_confext_merged && !st.stage2_sysext_merged,
                "R5-H1: rejected MS_MOVE / MUST restore Stage 2 completion flags"
            );
            assert!(
                st.overlay_mount_ids.is_empty() && st.overlay_backings.is_empty(),
                "R5-H1: candidate A's newly merged overlays must be unwound"
            );
        }
        // Confirm candidate A has NO leftover overlay child attached under `cand_a_id`.
        let leftover_ov = vfs.system_namespace().borrow().mounts().values().any(|m| {
            m.parent
                .as_ref()
                .is_some_and(|p| p.parent_pin.id() == cand_a_id)
                && m.slot.backing.fstype == vfs::FsType::Overlay
        });
        assert!(
            !leftover_ov,
            "R5-H1: candidate A's overlay must be detached on rollback"
        );

        // Attempt #2 (retry on candidate B with a mandatory unsatisfied selector + `/var` on B):
        // Because Stage 2 completion flags were unwound and `expected_root_move_id` is NEVER
        // skipped while in Stage1, retrying MUST NOT promote unverified candidate B!
        let var_b = Rc::new(MemFs::new(
            FsId("mem:r6-h1-var-b".into()),
            73,
            0,
            0,
            0o755,
            Box::new(|| (1, 0)),
        ));
        vfs.mount_on_namespace(
            &vfs.system_namespace(),
            &root_cred,
            Rc::new(MountBacking::new(var_b, vfs::FsType::TmpFs)),
            None,
            "var-b",
            "/sysroot/var",
            MountFlags::default(),
            0,
            None,
        )
        .await
        .unwrap();
        ext_state.borrow_mut().boot_sysext_selectors = vec!["must-exist-sysext".to_string()];
        let retry_err = kernel
            .sys_mount_core(
                INIT,
                Some("/sysroot".to_string()),
                "/".to_string(),
                None,
                mount_flags::MS_MOVE,
                None,
            )
            .await
            .expect_err("R5-H1: retry on candidate B must re-run mandatory Stage 2 check");
        assert_eq!(retry_err, Errno::ENOENT);
        assert!(!vfs.system_namespace().borrow().is_root_switched());
        assert_eq!(
            kernel.vfs_rt.borrow().boot_stage,
            crate::boot_stage::BootStage::Stage1
        );
    })
    .expect("future ready");
}

#[test]
fn r6_h3_var_rollback_skips_ms_move_and_preserves_foreign_child_mounts() {
    use std::future::Future;
    use std::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};

    fn noop_waker() -> Waker {
        unsafe fn clone(_: *const ()) -> RawWaker {
            RawWaker::new(std::ptr::null(), &VTABLE)
        }
        unsafe fn noop(_: *const ()) {}
        static VTABLE: RawWakerVTable = RawWakerVTable::new(clone, noop, noop, noop);
        unsafe { Waker::from_raw(RawWaker::new(std::ptr::null(), &VTABLE)) }
    }

    // Part A: `MS_MOVE` onto `/var` MUST NOT destructively unmount the moved pre-existing mount
    // when deferred Stage 2 extension discovery fails!
    {
        let kernel = Kernel::new("boot-r6-h3-move", "inst-r6-h3-move").unwrap();
        let vfs = kernel.vfs_rt.borrow().vfs.clone();
        now_or_never(async {
            let mut root_cred = Cred::root();
            root_cred.umask = 0;
            let _ = vfs.mkdirat(INIT, StartAnchor::Root, "/sysroot", 0o755).await;
            let stage2 = Rc::new(MemFs::new(
                FsId("mem:r6-h3-stage2-a".into()),
                74,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            stage2.mkdir(&root_cred, &stage2.root(), "var", 0o755).await.unwrap();
            stage2.mkdir(&root_cred, &stage2.root(), "mnt", 0o755).await.unwrap();
            let mnt_e = stage2.lookup(&root_cred, &stage2.root(), "mnt").await.unwrap();
            stage2.mkdir(&root_cred, &mnt_e.handle, "prevar", 0o755).await.unwrap();
            vfs.mount_on_namespace(
                &vfs.system_namespace(),
                &root_cred,
                Rc::new(MountBacking::new(stage2, vfs::FsType::TmpFs)),
                None,
                "stage2",
                "/sysroot",
                MountFlags::default(),
                0,
                None,
            )
            .await
            .unwrap();
            {
                let ext_rc = Rc::clone(&kernel.vfs_rt.borrow().ext_state);
                let mut st = ext_rc.borrow_mut();
                st.host_os_release =
                    Some(abi::ext_ctl::OsRelease::parse("ID=os\nVERSION_ID=2\n").unwrap());
                st.boot_sysext_selectors = vec!["missing-ext".to_string()];
            }
            kernel.vfs_rt.borrow_mut().boot_stage = crate::boot_stage::BootStage::Stage1;
            vfs.chdir(INIT, "/sysroot").await.unwrap();
            kernel
                .sys_mount_core(
                    INIT,
                    Some(".".to_string()),
                    "/".to_string(),
                    None,
                    mount_flags::MS_MOVE,
                    None,
                )
                .await
                .unwrap();
            vfs.chroot(INIT, ".").await.unwrap();
            vfs.chdir(INIT, "/").await.unwrap();

            let prevar_fs = Rc::new(MemFs::new(
                FsId("mem:r6-h3-prevar".into()),
                75,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let prevar_id = vfs
                .mount_on_namespace(
                    &vfs.system_namespace(),
                    &root_cred,
                    Rc::new(MountBacking::new(prevar_fs, vfs::FsType::TmpFs)),
                    None,
                    "prevar",
                    "/mnt/prevar",
                    MountFlags::default(),
                    0,
                    None,
                )
                .await
                .unwrap();

            let err = kernel
                .sys_mount_core(
                    INIT,
                    Some("/mnt/prevar".to_string()),
                    "/var".to_string(),
                    None,
                    mount_flags::MS_MOVE,
                    None,
                )
                .await
                .expect_err("mandatory missing sysext must fail deferred Stage 2 merge");
            assert_eq!(err, Errno::ENOENT);
            assert!(
                vfs.system_namespace().borrow().contains_mount(prevar_id),
                "R5-H3: MS_MOVE onto /var MUST NOT destructively unmount the pre-existing moved mount!"
            );
        })
        .expect("future ready");
    }

    // Part B: Ordinary new `/var` mount rollback MUST use `umount2_expected_owned` and NEVER
    // detach a foreign child mount created under `/var` during the async Stage 2 merge!
    {
        let kernel = Kernel::new("boot-r6-h3-child", "inst-r6-h3-child").unwrap();
        let vfs = kernel.vfs_rt.borrow().vfs.clone();
        let ext_state = Rc::clone(&kernel.vfs_rt.borrow().ext_state);
        let op_lock = Rc::clone(&ext_state.borrow().op_lock);
        now_or_never(async {
            let mut root_cred = Cred::root();
            root_cred.umask = 0;
            let _ = vfs
                .mkdirat(INIT, StartAnchor::Root, "/sysroot", 0o755)
                .await;
            let stage2 = Rc::new(MemFs::new(
                FsId("mem:r6-h3-stage2-b".into()),
                76,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            stage2
                .mkdir(&root_cred, &stage2.root(), "var", 0o755)
                .await
                .unwrap();
            vfs.mount_on_namespace(
                &vfs.system_namespace(),
                &root_cred,
                Rc::new(MountBacking::new(stage2, vfs::FsType::TmpFs)),
                None,
                "stage2",
                "/sysroot",
                MountFlags::default(),
                0,
                None,
            )
            .await
            .unwrap();
            {
                let mut st = ext_state.borrow_mut();
                st.host_os_release =
                    Some(abi::ext_ctl::OsRelease::parse("ID=os\nVERSION_ID=2\n").unwrap());
                st.boot_sysext_selectors = vec!["missing-ext".to_string()];
            }
            kernel.vfs_rt.borrow_mut().boot_stage = crate::boot_stage::BootStage::Stage1;
            vfs.chdir(INIT, "/sysroot").await.unwrap();
            kernel
                .sys_mount_core(
                    INIT,
                    Some(".".to_string()),
                    "/".to_string(),
                    None,
                    mount_flags::MS_MOVE,
                    None,
                )
                .await
                .unwrap();
            vfs.chroot(INIT, ".").await.unwrap();
            vfs.chdir(INIT, "/").await.unwrap();

            // Hold `op_lock` so `sys_mount_core` mounts `/var` then suspends right before
            // deferred Stage 2 extension discovery!
            let hold_guard = op_lock.lock().await;
            let mut var_mount_fut = Box::pin(kernel.sys_mount_core(
                INIT,
                Some("var-tmpfs".to_string()),
                "/var".to_string(),
                Some("tmpfs".to_string()),
                0,
                None,
            ));
            let waker = noop_waker();
            let mut cx = Context::from_waker(&waker);
            assert!(matches!(
                var_mount_fut.as_mut().poll(&mut cx),
                Poll::Pending
            ));

            // While suspended, mount a FOREIGN child mount under `/var/foreign`!
            vfs.mkdirat(INIT, StartAnchor::Root, "/var/foreign", 0o755)
                .await
                .unwrap();
            let foreign_fs = Rc::new(MemFs::new(
                FsId("mem:r6-h3-foreign".into()),
                77,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let foreign_id = vfs
                .mount_on_namespace(
                    &vfs.system_namespace(),
                    &root_cred,
                    Rc::new(MountBacking::new(foreign_fs, vfs::FsType::TmpFs)),
                    None,
                    "foreign",
                    "/var/foreign",
                    MountFlags::default(),
                    0,
                    None,
                )
                .await
                .unwrap();
            drop(hold_guard);

            let err = var_mount_fut
                .await
                .expect_err("missing mandatory sysext must fail");
            assert_eq!(err, Errno::ENOENT);
            assert!(
                vfs.system_namespace().borrow().contains_mount(foreign_id),
                "R5-H3: owned /var rollback MUST NEVER detach a foreign child mount under /var!"
            );
        })
        .expect("future ready");
    }
}

#[test]
fn r6_m17_failed_session_begin_restores_active_session_and_credentials() {
    let kernel = Kernel::new("boot-r6-m17", "inst-r6-m17").unwrap();
    let vfs = kernel.vfs_rt.borrow().vfs.clone();
    now_or_never(async {
        for dir in [
            "/run",
            "/run/user",
            "/mnt",
            "/mnt/local",
            "/mnt/shared",
            "/opt",
            "/opt/private",
        ] {
            let _ = vfs.mkdirat(INIT, StartAnchor::Root, dir, 0o755).await;
        }
        // Establish two valid sessions: `s0` and `s1` (with `s0` active).
        kernel
            .session_begin_core("s1".to_string(), 1000, 1000, vec![1000])
            .await
            .unwrap();
        kernel
            .session_begin_core("s0".to_string(), 1001, 1001, vec![1001])
            .await
            .unwrap();
        assert_eq!(
            kernel.vfs_rt.borrow().active_session_id.as_deref(),
            Some("s0")
        );

        // Inject a broken `active_mounts` target (`/nonexistent/home/alice`) so
        // `sync_active_homed_and_ext_mounts_on` fails `ENOENT` during `session_begin_core`!
        let dummy_home = Rc::new(MemFs::new(
            FsId("mem:r6-m17-home".into()),
            78,
            1000,
            1000,
            0o700,
            Box::new(|| (1, 0)),
        ));
        let dummy_backing = Rc::new(MountBacking::new(
            Rc::clone(&dummy_home) as Rc<dyn Filesystem>,
            vfs::FsType::TmpFs,
        ));
        {
            let homed_state = Rc::clone(&kernel.vfs_rt.borrow().homed_state);
            let mut hst = homed_state.borrow_mut();
            hst.active_mounts.insert(
                "broken".to_string(),
                crate::homed_bridge::ActiveHomedMount {
                    mount_point: "/nonexistent/home/broken".to_string(),
                    mount_id: MountId(801),
                    source_label: "broken".to_string(),
                    mflags: MountFlags::default(),
                    locked_flags: 0,
                    backing: dummy_backing,
                    mapper_name: None,
                    fs: crate::homed_bridge::ActiveHomedFs::Mem {
                        fs: dummy_home as Rc<dyn Filesystem>,
                    },
                },
            );
            hst.mount_gen += 1;
        }

        // 1. Failing resume of existing `s1` with mutated `gid`/`groups`: MUST restore
        //    `s1.gid == 1000`, `s1.groups == {1000}`, AND `active_session_id == Some("s0")`!
        let resume_err = kernel
            .session_begin_core("s1".to_string(), 1000, 2000, vec![2000, 3000])
            .await
            .expect_err("R5-M17: broken homed mount must fail session resume");
        assert_eq!(resume_err, Errno::ENOENT);
        {
            let rt = kernel.vfs_rt.borrow();
            assert_eq!(
                rt.active_session_id.as_deref(),
                Some("s0"),
                "R5-M17: failed session resume must restore prior active_session_id"
            );
            let s1 = rt.sessions.get("s1").expect("s1 preserved");
            assert_eq!(s1.gid, 1000, "R5-M17: failed resume must restore prior gid");
            assert_eq!(
                s1.groups,
                [1000].into_iter().collect(),
                "R5-M17: failed resume must restore prior groups"
            );
        }

        // 2. Failing creation of brand-new `s2`: MUST clean up `s2` AND restore predecessor
        //    `active_session_id == Some("s0")`!
        let new_err = kernel
            .session_begin_core("s2".to_string(), 1002, 1002, vec![1002])
            .await
            .expect_err("R5-M17: broken homed mount must fail new session creation");
        assert_eq!(new_err, Errno::ENOENT);
        {
            let rt = kernel.vfs_rt.borrow();
            assert!(
                !rt.sessions.contains_key("s2"),
                "R5-M17: failed new session must be removed"
            );
            assert_eq!(
                rt.active_session_id.as_deref(),
                Some("s0"),
                "R5-M17: failed new session rollback must restore predecessor active_session_id"
            );
        }
    })
    .expect("future ready");
}

#[test]
fn r7_h1_semantic_root_move_and_failed_preflight_fail_closed() {
    // Part A: `target == "/."` (non-literal root) MUST resolve semantically as `move_onto_root`
    // in Stage 1, pin the candidate root, run mandatory pre-pivot Stage 2 auto-merge, and fail
    // closed (without pivoting `/`) when a mandatory selector is missing!
    {
        let kernel = Kernel::new("boot-r7-h1-dot", "inst-r7-h1-dot").unwrap();
        let vfs = kernel.vfs_rt.borrow().vfs.clone();
        now_or_never(async {
            let mut root_cred = Cred::root();
            root_cred.umask = 0;
            let _ = vfs
                .mkdirat(INIT, StartAnchor::Root, "/sysroot", 0o755)
                .await;
            let cand_fs = Rc::new(MemFs::new(
                FsId("mem:r7-h1-cand".into()),
                81,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            cand_fs
                .mkdir(&root_cred, &cand_fs.root(), "var", 0o755)
                .await
                .unwrap();
            vfs.mount_on_namespace(
                &vfs.system_namespace(),
                &root_cred,
                Rc::new(MountBacking::new(cand_fs, vfs::FsType::TmpFs)),
                None,
                "cand",
                "/sysroot",
                MountFlags::default(),
                0,
                None,
            )
            .await
            .unwrap();
            let var_fs = Rc::new(MemFs::new(
                FsId("mem:r7-h1-var".into()),
                82,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            vfs.mount_on_namespace(
                &vfs.system_namespace(),
                &root_cred,
                Rc::new(MountBacking::new(var_fs, vfs::FsType::TmpFs)),
                None,
                "var",
                "/sysroot/var",
                MountFlags::default(),
                0,
                None,
            )
            .await
            .unwrap();
            {
                let ext_rc = Rc::clone(&kernel.vfs_rt.borrow().ext_state);
                let mut st = ext_rc.borrow_mut();
                st.host_os_release =
                    Some(abi::ext_ctl::OsRelease::parse("ID=os\nVERSION_ID=2\n").unwrap());
                st.boot_sysext_selectors = vec!["must-exist-r7-h1".to_string()];
            }
            kernel.vfs_rt.borrow_mut().boot_stage = crate::boot_stage::BootStage::Stage1;

            let err = kernel
                .sys_mount_core(
                    INIT,
                    Some("/sysroot".to_string()),
                    "/.".to_string(),
                    None,
                    mount_flags::MS_MOVE,
                    None,
                )
                .await
                .expect_err("R6-H1: MS_MOVE onto '/.' MUST trigger mandatory pre-pivot merge");
            assert_eq!(err, Errno::ENOENT);
            assert!(
                !vfs.system_namespace().borrow().is_root_switched(),
                "R6-H1: failed MS_MOVE onto '/.' MUST NOT promote candidate root"
            );
            assert_eq!(
                kernel.vfs_rt.borrow().boot_stage,
                crate::boot_stage::BootStage::Stage1
            );
        })
        .expect("future ready");
    }

    // Part B: Failed preflight lookup (`src` missing / not a mount root -> `expected_root_move_id`
    // is `None`) MUST STILL dispatch through `move_mount_root_expected(..., None)` and NEVER
    // promote `/` without a pinned candidate!
    {
        let kernel = Kernel::new("boot-r7-h1-none", "inst-r7-h1-none").unwrap();
        let vfs = kernel.vfs_rt.borrow().vfs.clone();
        now_or_never(async {
            kernel.vfs_rt.borrow_mut().boot_stage = crate::boot_stage::BootStage::Stage1;
            // 1. Missing `src` on literal `"/"`: fails closed, root stays un-switched.
            let err_missing = kernel
                .sys_mount_core(
                    INIT,
                    Some("/nonexistent-sysroot".to_string()),
                    "/".to_string(),
                    None,
                    mount_flags::MS_MOVE,
                    None,
                )
                .await
                .expect_err("R6-H1: missing src must fail");
            assert_eq!(err_missing, Errno::ENOENT);
            assert!(!vfs.system_namespace().borrow().is_root_switched());

            // 2. Direct verification that `move_mount_root_expected(..., None)` rejects even a
            //    valid mounted `/sysroot` onto `"/"` or `"/."` with `EACCES`!
            let mut root_cred = Cred::root();
            root_cred.umask = 0;
            let _ = vfs
                .mkdirat(INIT, StartAnchor::Root, "/sysroot", 0o755)
                .await;
            let cand_fs = Rc::new(MemFs::new(
                FsId("mem:r7-h1-cand2".into()),
                83,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            vfs.mount_on_namespace(
                &vfs.system_namespace(),
                &root_cred,
                Rc::new(MountBacking::new(cand_fs, vfs::FsType::TmpFs)),
                None,
                "cand2",
                "/sysroot",
                MountFlags::default(),
                0,
                None,
            )
            .await
            .unwrap();
            let eacces = vfs
                .move_mount_root_expected(INIT, "/sysroot", "/.", mount_flags::MS_MOVE, None)
                .await
                .expect_err("R6-H1: RootOnly(None) MUST fail closed EACCES on '/.'");
            assert_eq!(eacces, Errno::EACCES);
            assert!(!vfs.system_namespace().borrow().is_root_switched());
        })
        .expect("future ready");
    }
}

#[test]
fn r7_h2_propagation_only_ms_private_on_var_never_unmounts_live_var() {
    let kernel = Kernel::new("boot-r7-h2", "inst-r7-h2").unwrap();
    let vfs = kernel.vfs_rt.borrow().vfs.clone();
    now_or_never(async {
        let mut root_cred = Cred::root();
        root_cred.umask = 0;
        let _ = vfs
            .mkdirat(INIT, StartAnchor::Root, "/sysroot", 0o755)
            .await;
        let stage2 = Rc::new(MemFs::new(
            FsId("mem:r7-h2-stage2".into()),
            84,
            0,
            0,
            0o755,
            Box::new(|| (1, 0)),
        ));
        stage2
            .mkdir(&root_cred, &stage2.root(), "var", 0o755)
            .await
            .unwrap();
        vfs.mount_on_namespace(
            &vfs.system_namespace(),
            &root_cred,
            Rc::new(MountBacking::new(stage2, vfs::FsType::TmpFs)),
            None,
            "stage2",
            "/sysroot",
            MountFlags::default(),
            0,
            None,
        )
        .await
        .unwrap();
        {
            let ext_rc = Rc::clone(&kernel.vfs_rt.borrow().ext_state);
            let mut st = ext_rc.borrow_mut();
            st.host_os_release =
                Some(abi::ext_ctl::OsRelease::parse("ID=os\nVERSION_ID=2\n").unwrap());
            st.boot_sysext_selectors = vec!["missing-r7-h2-ext".to_string()];
        }
        kernel.vfs_rt.borrow_mut().boot_stage = crate::boot_stage::BootStage::Stage1;
        vfs.chdir(INIT, "/sysroot").await.unwrap();
        kernel
            .sys_mount_core(
                INIT,
                Some(".".to_string()),
                "/".to_string(),
                None,
                mount_flags::MS_MOVE,
                None,
            )
            .await
            .unwrap();
        vfs.chroot(INIT, ".").await.unwrap();
        vfs.chdir(INIT, "/").await.unwrap();

        // Pre-existing live `/var` mount (e.g. moved/mounted before deferred Stage 2 completed).
        let live_var_fs = Rc::new(MemFs::new(
            FsId("mem:r7-h2-live-var".into()),
            85,
            0,
            0,
            0o755,
            Box::new(|| (1, 0)),
        ));
        let live_var_id = vfs
            .mount_on_namespace(
                &vfs.system_namespace(),
                &root_cred,
                Rc::new(MountBacking::new(live_var_fs, vfs::FsType::TmpFs)),
                None,
                "live-var",
                "/var",
                MountFlags::default(),
                0,
                None,
            )
            .await
            .unwrap();

        // Propagation-only `MS_PRIVATE` and `MS_PRIVATE | MS_REC` on `/var` MUST succeed,
        // MUST NOT trigger deferred Stage 2 merge, and MUST NEVER unmount `live_var_id`!
        for flags in [
            mount_flags::MS_PRIVATE,
            mount_flags::MS_PRIVATE | mount_flags::MS_REC,
        ] {
            kernel
                .sys_mount_core(INIT, None, "/var".to_string(), None, flags, None)
                .await
                .expect("R6-H2: propagation-only MS_PRIVATE on /var must succeed");
            assert!(
                vfs.system_namespace().borrow().contains_mount(live_var_id),
                "R6-H2: propagation-only MS_PRIVATE MUST NEVER unmount live /var!"
            );
        }
    })
    .expect("future ready");
}

#[test]
fn r7_h3_pending_session_ns_guard_swept_by_collect_extra_namespaces() {
    let kernel = Kernel::new("boot-r7-h3", "inst-r7-h3").unwrap();
    let vfs = kernel.vfs_rt.borrow().vfs.clone();
    now_or_never(async {
        let sys_ns = vfs.system_namespace();
        let (in_flight_ns, _) = vfs.clone_namespace(&sys_ns);
        let in_flight_id = in_flight_ns.borrow().id();
        // Before registration: unpublished clone is NOT in `collect_extra_namespaces`.
        assert!(
            !kernel
                .collect_extra_namespaces(&vfs)
                .iter()
                .any(|ns| ns.borrow().id() == in_flight_id)
        );
        {
            let _guard = PendingSessionNsGuard::register(&kernel.vfs_rt, &in_flight_ns);
            assert!(
                kernel
                    .collect_extra_namespaces(&vfs)
                    .iter()
                    .any(|ns| ns.borrow().id() == in_flight_id),
                "R6-H3: collect_extra_namespaces MUST include unpublished in-flight session clones!"
            );
        }
        // After RAII guard drop (simulating error unwind): removed automatically!
        assert!(
            !kernel
                .collect_extra_namespaces(&vfs)
                .iter()
                .any(|ns| ns.borrow().id() == in_flight_id),
            "R6-H3: dropping PendingSessionNsGuard must unregister the pending namespace"
        );
        assert!(kernel.vfs_rt.borrow().pending_session_nss.is_empty());
    })
    .expect("future ready");
}

#[test]
fn r7_h9_boot_vfs_replaces_ext_and_homed_rc_handles_isolating_prior_boot() {
    let kernel = Kernel::new("boot-r7-h9", "inst-r7-h9").unwrap();
    now_or_never(async {
        let (old_ext_rc, old_homed_rc) = {
            let rt = kernel.vfs_rt.borrow();
            (Rc::clone(&rt.ext_state), Rc::clone(&rt.homed_state))
        };
        kernel.boot_vfs(None).await.expect("boot_vfs warm reboot");

        let (new_ext_rc, new_homed_rc) = {
            let rt = kernel.vfs_rt.borrow();
            (Rc::clone(&rt.ext_state), Rc::clone(&rt.homed_state))
        };
        assert!(
            !Rc::ptr_eq(&old_ext_rc, &new_ext_rc),
            "R6-H9: boot_vfs MUST allocate a fresh ext_state Rc"
        );
        assert!(
            !Rc::ptr_eq(&old_homed_rc, &new_homed_rc),
            "R6-H9: boot_vfs MUST allocate a fresh homed_state Rc"
        );

        // Simulate an orphaned prior-boot async ioctl mutating its old cloned `Rc`s:
        // post-`boot_vfs` live `rt.ext_state` and `rt.homed_state` MUST remain untouched!
        old_ext_rc.borrow_mut().stage2_confext_merged = true;
        old_ext_rc.borrow_mut().mount_gen = 999;
        old_homed_rc.borrow_mut().mount_gen = 777;
        assert!(
            !new_ext_rc.borrow().stage2_confext_merged,
            "R6-H9: mutating orphaned prior-boot ext_state Rc MUST NOT affect new boot!"
        );
        assert_eq!(new_ext_rc.borrow().mount_gen, 0);
        assert_eq!(new_homed_rc.borrow().mount_gen, 0);
    })
    .expect("future ready");
}

#[test]
fn r7_m17_stale_user_init_rejects_non_session_grants_and_verifies_resolved_session() {
    let kernel = Kernel::new("boot-r7-m17", "inst-r7-m17").unwrap();
    let vfs = kernel.vfs_rt.borrow().vfs.clone();
    now_or_never(async {
        for dir in [
            "/run",
            "/run/user",
            "/mnt",
            "/mnt/local",
            "/mnt/shared",
            "/opt",
            "/opt/private",
        ] {
            let _ = vfs.mkdirat(INIT, StartAnchor::Root, dir, 0o755).await;
        }
        let owner_uid = 60_004u32;
        let owner_gid = 60_004u32;
        let sid1 = "inst-r7-m17:s1".to_string();
        kernel
            .session_begin_core(sid1.clone(), owner_uid, owner_gid, vec![owner_gid])
            .await
            .unwrap();

        let (init_pid, child_pid) = {
            let mut state = kernel.state.borrow_mut();
            let _ = state.table.boot_init("boot", 100);
            let cred = crate::LocalCred::local_only(
                Identity {
                    id: owner_uid,
                    group: owner_gid,
                    groups: [owner_gid].into_iter().collect(),
                },
                0o022,
            );
            let init_p = state
                .table
                .spawn(
                    crate::SpawnSpec::new("/usr/bin/init", cred.clone(), "tab"),
                    101,
                )
                .unwrap()
                .pid;
            let child_p = state
                .table
                .spawn(crate::SpawnSpec::new("/usr/bin/app", cred, "tab"), 102)
                .unwrap()
                .pid;
            (init_p, child_p)
        };
        let vfs_cred = Cred {
            identity: Identity {
                id: owner_uid,
                group: owner_gid,
                groups: [owner_gid].into_iter().collect(),
            },
            umask: 0o022,
            token: None,
        };
        vfs.spawn_process(
            init_pid,
            INIT,
            vfs_cred.clone(),
            Some(vfs.system_namespace()),
            None,
            None,
        )
        .unwrap();
        vfs.spawn_process(
            child_pid,
            init_pid,
            vfs_cred.clone(),
            Some(vfs.system_namespace()),
            None,
            None,
        )
        .unwrap();
        {
            let mut rt = kernel.vfs_rt.borrow_mut();
            let mut init_meta =
                ProcessVfsMeta::with_cred(Some(sid1.clone()), false, vfs_cred.clone());
            init_meta.supervisor = true;
            init_meta.unit_image = Some("init");
            rt.proc_meta.insert(init_pid, init_meta);

            let child_meta = ProcessVfsMeta::with_cred(Some(sid1.clone()), false, vfs_cred);
            rt.proc_meta.insert(child_pid, child_meta);
        }

        // End `sid1` and give `owner_uid` a fresh active `state.login_session` (`sid2`):
        // `init_pid`'s `login_session` is now stale (`sid1`).
        kernel.session_end_core(sid1).await;
        let sid2 = "inst-r7-m17:s2".to_string();
        {
            let mut state = kernel.state.borrow_mut();
            state.login_session = crate::LoginSession::new(sid2.clone(), owner_uid, 99_999, 110);
        }

        // 1. Non-`"session"` grants (`""` and `"isolated"`) MUST be rejected `EPERM`!
        for mns in ["", "isolated"] {
            let grant = ServiceGrantSpec {
                mount_namespace: mns.to_string(),
                ..ServiceGrantSpec::default()
            };
            let err = kernel
                .proc_apply_service_grant_core(child_pid, init_pid, grant)
                .await
                .expect_err("R6-M17: stale user-session init MUST reject non-session grant");
            assert_eq!(
                err.errno,
                Errno::EPERM,
                "R6-M17: mount_namespace='{mns}' must fail EPERM on stale init"
            );
        }

        // 2. `"session"` grant MUST rebind `init_pid` + `child_pid` to `sid2` and succeed!
        let sess_grant = ServiceGrantSpec {
            mount_namespace: "session".to_string(),
            ..ServiceGrantSpec::default()
        };
        kernel
            .proc_apply_service_grant_core(child_pid, init_pid, sess_grant)
            .await
            .expect("R6-M17: session grant must rebind stale user-session init to sid2");
        assert_eq!(
            kernel
                .vfs_rt
                .borrow()
                .proc_meta
                .get(&child_pid)
                .and_then(|m| m.session_id.as_deref()),
            Some(sid2.as_str())
        );
    })
    .expect("future ready");
}

#[test]
fn r8_cowfs_ioc_mkfs_dm_crypt_formats_guards_and_mounts_rw() {
    let kernel = Kernel::new("boot-r8-dm-mkfs", "inst-r8-dm-mkfs").unwrap();
    let vfs = kernel.vfs_rt.borrow().vfs.clone();
    let dm_reg = Arc::clone(&kernel.vfs_rt.borrow().dm_reg);
    now_or_never(async {
        let rcred = Cred::root();
        let _ = vfs.mkdirat(INIT, StartAnchor::Root, "/img", 0o755).await;
        let _ = vfs.mkdirat(INIT, StartAnchor::Root, "/mnt", 0o755).await;
        let _ = vfs
            .mkdirat(INIT, StartAnchor::Root, "/mnt/p4var", 0o755)
            .await;

        // Create two 2 MiB LUKS2 backing files (writable `p4var` + read-only `p4ro`).
        let make_luks = |pass: &[u8]| {
            let mut raw = vec![0u8; 2 * 1024 * 1024];
            {
                let mut cur = std::io::Cursor::new(raw.as_mut_slice());
                os_luks2::format_to_writer(
                    &mut cur,
                    pass,
                    &os_luks2::FormatOptions {
                        data_offset: Some(1024 * 1024),
                        hdr_size: Some(65_536),
                        kdf: os_luks2::kdf::KdfParams::Pbkdf2 {
                            hash: "sha512".into(),
                            iterations: 1_000,
                        },
                        ..os_luks2::FormatOptions::default()
                    },
                )
                .unwrap();
            }
            raw
        };
        for (path, mapper, pass, ro) in [
            ("/img/p4var.img", "p4var", b"p4var-pass".as_slice(), false),
            ("/img/p4ro.img", "p4ro", b"p4ro-pass".as_slice(), true),
        ] {
            let raw = make_luks(pass);
            let fd = vfs
                .openat(
                    INIT,
                    StartAnchor::Root,
                    path,
                    abi::O_CREAT | abi::O_RDWR | abi::O_TRUNC,
                    0o600,
                )
                .await
                .unwrap();
            vfs.write(INIT, fd, &raw).await.unwrap();
            let backing_file = vfs.process_fds(INIT).unwrap().borrow().get(fd).unwrap();
            vfs.close(INIT, fd).await.unwrap();
            let unlocked = os_luks2::open_from_reader(
                &mut std::io::Cursor::new(raw.as_slice()),
                pass,
                &os_luks2::kdf::KdfLimits::default(),
            )
            .unwrap();
            dm_reg
                .create_mapping_from_unlocked(
                    &rcred,
                    backing_file,
                    mapper.to_string(),
                    path.to_string(),
                    unlocked,
                    ro,
                )
                .await
                .unwrap();
        }

        let empty_refs: [Option<u32>; 0] = [];

        // 1. `/dev/mapper/control` MUST be rejected with `ENOTBLK` for root.
        let ctl_fd = vfs
            .openat(
                INIT,
                StartAnchor::Root,
                "/dev/mapper/control",
                abi::O_RDONLY | abi::O_NOFOLLOW,
                0,
            )
            .await
            .unwrap();
        let err = kernel
            .eval_ioctl(
                &vfs,
                INIT,
                false,
                ctl_fd,
                cowfs_ioctl::COWFS_IOC_MKFS,
                json!({}),
                &empty_refs,
            )
            .await
            .unwrap_err();
        assert_eq!(err.errno, Errno::ENOTBLK);
        vfs.close(INIT, ctl_fd).await.unwrap();

        // 2. Non-root caller MUST fail with `EPERM`, and `O_PATH` fd MUST fail with `EBADF`.
        let unpriv_pid = 42u32;
        let unpriv_cred = Cred {
            identity: Identity {
                id: 1000,
                group: 1000,
                groups: [1000].into_iter().collect(),
            },
            umask: 0o022,
            token: None,
        };
        vfs.spawn_process(
            unpriv_pid,
            INIT,
            unpriv_cred,
            Some(vfs.system_namespace()),
            None,
            None,
        )
        .unwrap();
        // Open `/dev/mapper/p4var` as root first, then test `O_PATH` and non-root on `dm:control`.
        let path_fd = vfs
            .openat(
                INIT,
                StartAnchor::Root,
                "/dev/mapper/p4var",
                abi::O_PATH | abi::O_NOFOLLOW,
                0,
            )
            .await
            .unwrap();
        let err = kernel
            .eval_ioctl(
                &vfs,
                INIT,
                false,
                path_fd,
                cowfs_ioctl::COWFS_IOC_MKFS,
                json!({}),
                &empty_refs,
            )
            .await
            .unwrap_err();
        assert_eq!(err.errno, Errno::EBADF);
        vfs.close(INIT, path_fd).await.unwrap();

        // Temporarily open `/dev/mapper/p4var` inside `unpriv_pid` via `0o644` chmod to verify
        // kernel ioctl itself enforces `uid == 0` -> `EPERM` even if node perms allow open.
        vfs.setattrat(
            INIT,
            StartAnchor::Root,
            "/dev/mapper/p4var",
            &SetAttr {
                mode: Some(0o644),
                ..SetAttr::default()
            },
            true,
        )
        .await
        .unwrap();
        let unpriv_fd = vfs
            .openat(
                unpriv_pid,
                StartAnchor::Root,
                "/dev/mapper/p4var",
                abi::O_RDONLY | abi::O_NOFOLLOW,
                0,
            )
            .await
            .unwrap();
        let err = kernel
            .eval_ioctl(
                &vfs,
                unpriv_pid,
                false,
                unpriv_fd,
                cowfs_ioctl::COWFS_IOC_MKFS,
                json!({"role": "var"}),
                &empty_refs,
            )
            .await
            .unwrap_err();
        assert_eq!(err.errno, Errno::EPERM);
        vfs.close(unpriv_pid, unpriv_fd).await.unwrap();
        vfs.setattrat(
            INIT,
            StartAnchor::Root,
            "/dev/mapper/p4var",
            &SetAttr {
                mode: Some(0o600),
                ..SetAttr::default()
            },
            true,
        )
        .await
        .unwrap();

        // 3. Read-only dm-crypt mapping MUST fail with `EROFS`.
        let ro_fd = vfs
            .openat(
                INIT,
                StartAnchor::Root,
                "/dev/mapper/p4ro",
                abi::O_RDONLY | abi::O_NOFOLLOW,
                0,
            )
            .await
            .unwrap();
        let err = kernel
            .eval_ioctl(
                &vfs,
                INIT,
                false,
                ro_fd,
                cowfs_ioctl::COWFS_IOC_MKFS,
                json!({"role": "var"}),
                &empty_refs,
            )
            .await
            .unwrap_err();
        assert_eq!(err.errno, Errno::EROFS);
        vfs.close(INIT, ro_fd).await.unwrap();

        // 4. Format `/dev/mapper/p4var` with `--role var` and `--label p4-var` using
        //    `O_RDONLY | O_NOFOLLOW` (exact flags `mkfs.cowfs` uses!).
        let dm_fd = vfs
            .openat(
                INIT,
                StartAnchor::Root,
                "/dev/mapper/p4var",
                abi::O_RDONLY | abi::O_NOFOLLOW,
                0,
            )
            .await
            .unwrap();
        let val = kernel
            .eval_ioctl(
                &vfs,
                INIT,
                false,
                dm_fd,
                cowfs_ioctl::COWFS_IOC_MKFS,
                json!({"role": "var", "label": "p4-var"}),
                &empty_refs,
            )
            .await
            .expect("COWFS_IOC_MKFS on /dev/mapper/p4var must succeed");
        let info: abi::volume::CowfsInfoResp = serde_json::from_value(val).unwrap();
        assert_eq!(info.volume, "dm:p4var");
        assert_eq!(info.format_version, cowtree::COWFS_FORMAT_VERSION);
        assert_eq!(info.incarnation, 1);
        assert_eq!(info.epoch, 0);
        assert!(!info.read_only);
        assert_eq!(dm_reg.get_device("p4var").unwrap().mount_count(), 0);

        // 5. Re-running without `--force` MUST fail with `EEXIST` and release mount guard.
        let err = kernel
            .eval_ioctl(
                &vfs,
                INIT,
                false,
                dm_fd,
                cowfs_ioctl::COWFS_IOC_MKFS,
                json!({"role": "var"}),
                &empty_refs,
            )
            .await
            .unwrap_err();
        assert_eq!(err.errno, Errno::EEXIST);
        assert_eq!(dm_reg.get_device("p4var").unwrap().mount_count(), 0);

        // 6. Mount formatted RW `BlockStore` CowFS, verify role/label xattrs + persistence +
        //    `EBUSY` guard while mounted RW and RO.
        kernel
            .sys_mount_core(
                INIT,
                Some("/dev/mapper/p4var".into()),
                "/mnt/p4var".into(),
                Some("cowfs".into()),
                0,
                None,
            )
            .await
            .expect("mount RW /dev/mapper/p4var must succeed");
        let role_xattr = vfs
            .getxattrat(
                INIT,
                StartAnchor::Root,
                "/mnt/p4var",
                abi::volume::XATTR_COWFS_ROLE,
                true,
            )
            .await
            .unwrap();
        assert_eq!(role_xattr, b"var");
        let label_xattr = vfs
            .getxattrat(
                INIT,
                StartAnchor::Root,
                "/mnt/p4var",
                "trusted.cowfs.label",
                true,
            )
            .await
            .unwrap();
        assert_eq!(label_xattr, b"p4-var");

        let marker_fd = vfs
            .openat(
                INIT,
                StartAnchor::Root,
                "/mnt/p4var/marker",
                abi::O_CREAT | abi::O_RDWR | abi::O_TRUNC,
                0o644,
            )
            .await
            .unwrap();
        vfs.write(INIT, marker_fd, b"stage1-extra-var-unlocked\n")
            .await
            .unwrap();
        vfs.fsync(INIT, marker_fd).await.unwrap();
        vfs.close(INIT, marker_fd).await.unwrap();

        // Active RW mount -> `EBUSY` even with `--force`!
        let err = kernel
            .eval_ioctl(
                &vfs,
                INIT,
                false,
                dm_fd,
                cowfs_ioctl::COWFS_IOC_MKFS,
                json!({"force": true, "role": "var"}),
                &empty_refs,
            )
            .await
            .unwrap_err();
        assert_eq!(err.errno, Errno::EBUSY);
        vfs.umount2(INIT, "/mnt/p4var", 0).await.unwrap();

        // Remount RO, verify persisted file, and verify RO mount STILL returns `EBUSY`!
        kernel
            .sys_mount_core(
                INIT,
                Some("/dev/mapper/p4var".into()),
                "/mnt/p4var".into(),
                Some("cowfs".into()),
                mount_flags::MS_RDONLY,
                None,
            )
            .await
            .expect("mount RO /dev/mapper/p4var must succeed");
        let rfd = vfs
            .openat(
                INIT,
                StartAnchor::Root,
                "/mnt/p4var/marker",
                abi::O_RDONLY,
                0,
            )
            .await
            .unwrap();
        let mut got = vec![0u8; 64];
        let n = vfs.read(INIT, rfd, &mut got).await.unwrap();
        vfs.close(INIT, rfd).await.unwrap();
        assert_eq!(&got[..n], b"stage1-extra-var-unlocked\n");

        let err = kernel
            .eval_ioctl(
                &vfs,
                INIT,
                false,
                dm_fd,
                cowfs_ioctl::COWFS_IOC_MKFS,
                json!({"force": true}),
                &empty_refs,
            )
            .await
            .unwrap_err();
        assert_eq!(err.errno, Errno::EBUSY);
        vfs.umount2(INIT, "/mnt/p4var", 0).await.unwrap();

        // 7. Reformat with `--force` -> bumps incarnation to 2, wipes previous files,
        //    updates label/role, and supports explicit `volume` override.
        let val2 = kernel
            .eval_ioctl(
                &vfs,
                INIT,
                false,
                dm_fd,
                cowfs_ioctl::COWFS_IOC_MKFS,
                json!({"force": true, "role": "var", "label": "p4-var-v2"}),
                &empty_refs,
            )
            .await
            .expect("--force reformat must succeed");
        let info2: abi::volume::CowfsInfoResp = serde_json::from_value(val2).unwrap();
        assert_eq!(info2.volume, "dm:p4var");
        assert_eq!(info2.incarnation, 2);
        vfs.close(INIT, dm_fd).await.unwrap();

        kernel
            .sys_mount_core(
                INIT,
                Some("/dev/mapper/p4var".into()),
                "/mnt/p4var".into(),
                Some("cowfs".into()),
                0,
                None,
            )
            .await
            .unwrap();
        assert_eq!(
            vfs.statat(INIT, StartAnchor::Root, "/mnt/p4var/marker", true)
                .await
                .unwrap_err(),
            Errno::ENOENT
        );
        assert_eq!(
            vfs.getxattrat(
                INIT,
                StartAnchor::Root,
                "/mnt/p4var",
                "trusted.cowfs.label",
                true,
            )
            .await
            .unwrap(),
            b"p4-var-v2"
        );
        assert_eq!(
            vfs.getxattrat(
                INIT,
                StartAnchor::Root,
                "/mnt/p4var",
                abi::volume::XATTR_COWFS_ROLE,
                true,
            )
            .await
            .unwrap(),
            b"var"
        );
        vfs.umount2(INIT, "/mnt/p4var", 0).await.unwrap();

        dm_reg.remove_mapping(&rcred, "p4var").await.unwrap();
        dm_reg.remove_mapping(&rcred, "p4ro").await.unwrap();
    })
    .expect("future ready");
}

#[test]
fn r5_negative_uid_gid_cache_hits_bounds_and_invalidation() {
    let kernel = Kernel::new("r5-neg-cache", "inst-r5-neg-cache").unwrap();
    let vfs = kernel.vfs_rt.borrow().vfs.clone();
    now_or_never(async {
        // Prepare `/tmp/r5-neg` containing unmapped owners, a mapped file, a symlink,
        // and a mounted child filesystem to verify `eval_getdents` fast-path + fallback.
        vfs.mkdirat(INIT, StartAnchor::Root, "/tmp/r5-neg", 0o755)
            .await
            .unwrap();
        for (name, uid, gid) in [
            ("a-unmapped", 4242u32, 4343u32),
            ("b-unmapped", 4244u32, 4345u32),
            ("c-root", 0u32, 0u32),
        ] {
            let p = format!("/tmp/r5-neg/{name}");
            let fd = vfs
                .openat(
                    INIT,
                    StartAnchor::Root,
                    &p,
                    abi::O_CREAT | abi::O_WRONLY | abi::O_TRUNC,
                    0o644,
                )
                .await
                .unwrap();
            vfs.close(INIT, fd).await.unwrap();
            vfs.setattrat(
                INIT,
                StartAnchor::Root,
                &p,
                &SetAttr {
                    uid: Some(uid),
                    gid: Some(gid),
                    ..SetAttr::default()
                },
                false,
            )
            .await
            .unwrap();
        }
        vfs.symlinkat(INIT, "a-unmapped", StartAnchor::Root, "/tmp/r5-neg/d-link")
            .await
            .unwrap();
        vfs.mkdirat(INIT, StartAnchor::Root, "/tmp/r5-neg/e-mnt", 0o755)
            .await
            .unwrap();
        let child_mem = Rc::new(MemFs::new(
            FsId("tmpfs:r5-child-mnt".into()),
            88,
            0,
            0,
            0o755,
            Box::new(|| (1, 0)),
        ));
        let child_dev = child_mem.id().dev();
        let sys_ns = vfs.system_namespace();
        vfs.mount_on_namespace(
            &sys_ns,
            &Cred::root(),
            Rc::new(MountBacking::new(
                child_mem as Rc<dyn Filesystem>,
                vfs::FsType::TmpFs,
            )),
            None,
            "tmpfs",
            "/tmp/r5-neg/e-mnt",
            MountFlags::default(),
            0,
            None,
        )
        .await
        .unwrap();

        // 1. First `eval_getdents`: refreshes `/etc/{passwd,group}` ONCE for all unmapped IDs.
        let val = kernel
            .eval_getdents(&vfs, INIT, None, false, 0, 0o022, "/tmp/r5-neg", 0, None)
            .await
            .unwrap();
        let entries: Vec<Dirent> = serde_json::from_value(val).unwrap();
        let by_name: HashMap<String, abi::Stat> = entries
            .iter()
            .filter_map(|d| d.stat.clone().map(|s| (d.name.clone(), s)))
            .collect();
        assert_eq!(by_name["a-unmapped"].user, "4242");
        assert_eq!(by_name["a-unmapped"].group, "4343");
        assert_eq!(by_name["b-unmapped"].user, "4244");
        assert_eq!(by_name["b-unmapped"].group, "4345");
        assert_eq!(by_name["c-root"].user, "root");
        assert_eq!(by_name["c-root"].group, "root");
        assert_eq!(by_name["d-link"].link.as_deref(), Some("a-unmapped"));
        assert_eq!(
            by_name["e-mnt"].dev, child_dev,
            "mountpoint entry in eval_getdents must cross into mounted child fs"
        );
        {
            let rt = kernel.vfs_rt.borrow();
            assert_eq!(rt.account_cache_refresh_count, 1);
            assert!(rt.negative_uid_names.contains(&4242));
            assert!(rt.negative_gid_names.contains(&4343));
            assert!(rt.negative_uid_names.contains(&4244));
            assert!(rt.negative_gid_names.contains(&4345));
        }

        // 2. Paginated `eval_getdents` (`cookie=0, count=2` fast path + `cookie=2, count=2`)
        //    and repeated `fill_stat_names` must hit the negative cache with ZERO extra parses.
        let p0: Vec<Dirent> = serde_json::from_value(
            kernel
                .eval_getdents(&vfs, INIT, None, false, 0, 0o022, "/tmp/r5-neg", 0, Some(2))
                .await
                .unwrap(),
        )
        .unwrap();
        let p1: Vec<Dirent> = serde_json::from_value(
            kernel
                .eval_getdents(&vfs, INIT, None, false, 0, 0o022, "/tmp/r5-neg", 2, Some(2))
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(p0.len(), 2);
        assert_eq!(p1.len(), 2);
        assert_eq!(p0[0].name, entries[0].name);
        assert_eq!(p0[1].name, entries[1].name);
        assert_eq!(p1[0].name, entries[2].name);
        assert_eq!(p1[1].name, entries[3].name);

        for _ in 0..20 {
            let mut st = abi::Stat {
                uid: 4242,
                gid: 4343,
                ..abi::Stat::default()
            };
            kernel.fill_stat_names(&vfs, INIT, &mut st).await;
            assert_eq!(st.user, "4242");
            assert_eq!(st.group, "4343");
        }
        assert_eq!(
            kernel.vfs_rt.borrow().account_cache_refresh_count,
            1,
            "negative cache hits must not re-parse /etc/passwd + /etc/group"
        );

        // 3. Boundedness: querying > MAX_NEGATIVE_ACCOUNT_CACHE distinct unmapped IDs
        //    keeps both negative caches strictly bounded without triggering re-parses.
        for offset in 0..(MAX_NEGATIVE_ACCOUNT_CACHE + 64) as u32 {
            let mut st = abi::Stat {
                uid: 20_000 + offset,
                gid: 30_000 + offset,
                ..abi::Stat::default()
            };
            kernel.fill_stat_names(&vfs, INIT, &mut st).await;
            assert_eq!(st.user, (20_000 + offset).to_string());
            assert_eq!(st.group, (30_000 + offset).to_string());
        }
        {
            let rt = kernel.vfs_rt.borrow();
            assert_eq!(rt.negative_uid_names.len(), MAX_NEGATIVE_ACCOUNT_CACHE);
            assert_eq!(rt.negative_gid_names.len(), MAX_NEGATIVE_ACCOUNT_CACHE);
            assert_eq!(rt.account_cache_refresh_count, 1);
        }

        // 4. Invalidation when `/etc/passwd` and `/etc/group` are updated on disk.
        let mut st_reseed = abi::Stat {
            uid: 4242,
            gid: 4343,
            ..abi::Stat::default()
        };
        kernel.fill_stat_names(&vfs, INIT, &mut st_reseed).await;
        assert!(kernel.vfs_rt.borrow().negative_uid_names.contains(&4242));
        assert!(kernel.vfs_rt.borrow().negative_gid_names.contains(&4343));

        let pw_fd = vfs
            .openat(
                INIT,
                StartAnchor::Root,
                "/etc/passwd",
                abi::O_WRONLY | abi::O_APPEND,
                0,
            )
            .await
            .unwrap();
        vfs.write(INIT, pw_fd, b"r5user:x:4242:4343:R5:/home/r5user:/bin/sh\n")
            .await
            .unwrap();
        vfs.close(INIT, pw_fd).await.unwrap();
        let gr_fd = vfs
            .openat(
                INIT,
                StartAnchor::Root,
                "/etc/group",
                abi::O_WRONLY | abi::O_APPEND,
                0,
            )
            .await
            .unwrap();
        vfs.write(INIT, gr_fd, b"r5group:x:4343:\n").await.unwrap();
        vfs.close(INIT, gr_fd).await.unwrap();

        let mut st_after_etc = abi::Stat {
            uid: 4242,
            gid: 4343,
            ..abi::Stat::default()
        };
        kernel.fill_stat_names(&vfs, INIT, &mut st_after_etc).await;
        assert_eq!(st_after_etc.user, "r5user");
        assert_eq!(st_after_etc.group, "r5group");
        {
            let rt = kernel.vfs_rt.borrow();
            assert_eq!(rt.account_cache_refresh_count, 2);
            assert!(!rt.negative_uid_names.contains(&4242));
            assert!(!rt.negative_gid_names.contains(&4343));
        }

        // 5. Invalidation when `homed` dynamic userdb activates a previously unmapped UID/GID.
        let mut st_homed = abi::Stat {
            uid: 60_123,
            gid: 60_123,
            ..abi::Stat::default()
        };
        kernel.fill_stat_names(&vfs, INIT, &mut st_homed).await;
        assert_eq!(st_homed.user, "60123");
        assert_eq!(st_homed.group, "60123");
        assert!(kernel.vfs_rt.borrow().negative_uid_names.contains(&60_123));
        assert_eq!(kernel.vfs_rt.borrow().account_cache_refresh_count, 2);

        let priv_rec = abi::homed::HomedPrivileged {
            hashed_password: vec![kernel::accounts::hash_password("pw", [0x11u8; 16])],
        };
        let priv_sha = image::digest(&abi::homed::encode_homed_privileged(&priv_rec).unwrap());
        let signed = abi::homed::SignedHomedRecord {
            record: abi::homed::HomedRecord {
                format: abi::homed::HOMED_RECORD_FORMAT.to_string(),
                version: abi::homed::HOMED_RECORD_VERSION,
                user_name: "r5homed".to_string(),
                uid: 60_123,
                gid: 60_123,
                real_name: "R5 Homed".to_string(),
                home_directory: "/home/r5homed".to_string(),
                shell: "/bin/sh".to_string(),
                member_of: vec![],
                environment: vec![],
                quota_bytes: None,
                storage: abi::homed::HomedStorage::Luks2 {
                    image_path: "/home/r5homed.home".to_string(),
                    luks_uuid: "22222222-3333-4444-5555-666666666666".to_string(),
                    luks_cipher: abi::homed::HOMED_LUKS_CIPHER.to_string(),
                    luks_volume_key_size: abi::homed::HOMED_LUKS_VOLUME_KEY_SIZE,
                },
                pqc_pubkey_b64: None,
                privileged_hash_sha384: priv_sha,
                revision: 1,
                last_change_usec: 1_735_000_000_000_000,
            },
            signature: abi::homed::HomedSignature {
                alg: abi::homed::HOMED_SIG_ALG_ML_DSA_87.to_string(),
                signer_key_id: "b".repeat(96),
                sig_b64: image::b64url_encode(&[0u8; 4627]),
            },
            privileged: Some(priv_rec),
        };
        {
            let static_pw =
                kernel::accounts::parse_passwd(kernel::accounts::DEFAULT_PASSWD).unwrap();
            let static_gr = kernel::accounts::parse_group(kernel::accounts::DEFAULT_GROUP).unwrap();
            let rt = kernel.vfs_rt.borrow();
            let mut hst = rt.homed_state.borrow_mut();
            hst.registry
                .register_active(signed, &static_pw, &static_gr, "/home/r5homed")
                .unwrap();
            hst.mount_gen = hst.mount_gen.wrapping_add(1);
        }

        let mut st_after_homed = abi::Stat {
            uid: 60_123,
            gid: 60_123,
            ..abi::Stat::default()
        };
        kernel
            .fill_stat_names(&vfs, INIT, &mut st_after_homed)
            .await;
        assert_eq!(st_after_homed.user, "r5homed");
        assert_eq!(st_after_homed.group, "r5homed");
        {
            let rt = kernel.vfs_rt.borrow();
            assert_eq!(rt.account_cache_refresh_count, 3);
            assert!(!rt.negative_uid_names.contains(&60_123));
            assert!(!rt.negative_gid_names.contains(&60_123));
        }
    })
    .expect("future ready");
}

#[test]
fn r5_usr_blob_paths_rc_shared_and_sysmon_wiring() {
    let kernel = Kernel::new("r5-rc-blobs", "inst-r5-rc-blobs").unwrap();
    let first = Rc::clone(&kernel.vfs_rt.borrow().usr_blob_paths);
    let second = Rc::clone(&kernel.vfs_rt.borrow().usr_blob_paths);
    assert!(
        Rc::ptr_eq(&first, &second),
        "usr_blob_paths clones must share one Rc without deep-cloning the HashMap"
    );
    assert_eq!(
        crate::canonical_verified_service_path("/usr/bin/sysmon"),
        Some(("/usr/bin/sysmon", "sysmon"))
    );
    assert_eq!(
        crate::builtin_app_id_for_verified_service("sysmon"),
        Some("sysmon")
    );
}

#[test]
fn browser_cgroup_bridge_enqueues_freeze_io_and_kill_revocation_effects() {
    let kernel = Kernel::new("cg-bridge-eff", "inst-cg-bridge-eff").unwrap();
    let state = Rc::clone(&kernel.state);
    let bridge = BrowserCgroupBridge::new(Rc::clone(&state));
    let root_cred = Cred::root();

    bridge
        .create_cgroup(&root_cred, "/user/br-eff")
        .expect("create cgroup");
    let child_pid = {
        let mut st = state.borrow_mut();
        let mut cred = kernel::proc_table::LocalCred::local_only(Identity::root(), 0o022);
        cred.remote = Some(kernel::proc_table::RemoteCredRef {
            token: "tok-browser-cg-kill".to_string(),
            uid: 0,
            gid: 0,
            groups: vec![0],
            instance_id: "inst-cg-bridge-eff".to_string(),
            lineage: "lin-1".to_string(),
            cloud_access: true,
            scope: abi::auth_v2::RemoteScope::default(),
        });
        let mut spec = kernel::proc_table::SpawnSpec::new("/usr/bin/work", cred, "browser-host");
        spec.cgroup = Some("/user/br-eff".to_string());
        st.table.spawn(spec, crate::now_secs()).unwrap().pid
    };

    bridge
        .set_control(&root_cred, "/user/br-eff", "cgroup.freeze", "1")
        .unwrap();
    bridge
        .set_control(
            &root_cred,
            "/user/br-eff",
            "io.max",
            "254:0 rbps=4096 wbps=2048 riops=10 wiops=5",
        )
        .unwrap();
    bridge
        .set_control(&root_cred, "/user/br-eff", "cgroup.kill", "1")
        .unwrap();

    let pending = std::mem::take(&mut state.borrow_mut().pending_cgroup_effects);
    assert!(
        pending
            .freeze_transitions
            .iter()
            .any(|f| f.pid == child_pid && f.frozen),
        "BrowserCgroupBridge MUST queue freeze transition instead of dropping it"
    );
    assert!(
        pending
            .io_policy_changes
            .iter()
            .any(|i| i.path == "/user/br-eff" && i.rbps == Some(4096) && i.wiops == Some(5)),
        "BrowserCgroupBridge MUST queue io_policy_changes instead of dropping them"
    );
    assert!(
        pending
            .signals
            .iter()
            .any(|s| s.pid == child_pid && s.signal == abi::SIGKILL && s.killed),
        "BrowserCgroupBridge MUST queue SIGKILL from cgroup.kill instead of dropping it"
    );
    assert!(
        pending
            .revoked_tokens
            .contains(&"tok-browser-cg-kill".to_string()),
        "BrowserCgroupBridge MUST queue revoked remote token from cgroup.kill"
    );
}
