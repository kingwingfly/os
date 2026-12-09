//! Conformance and security-invariant suite for `OverlayFs` and `/dev/{ext-ctl,homed-ctl}`
//! (Phase 4 / #135).

use abi::contract::{WriterModel, mount_flags};
use abi::{Errno, O_CREAT, O_RDONLY, O_RDWR, O_TRUNC, O_WRONLY, Time};
use os_core::permissions::Identity;
use os_vfs::devfs::{DefaultDeviceBackend, DevTmpFs};
use os_vfs::memfs::MemFs;
use os_vfs::overlayfs::{
    MAX_OVERLAY_LOWERS, MAX_OVERLAY_STACK_DEPTH, OVERLAY_OPAQUE_XATTR, OVERLAY_WH_OPAQUE,
    OverlayConfig, OverlayFs, OverlayLayer, OverlayUpper, default_locked_base_paths_for_target,
    parse_overlay_mount_options,
};
use os_vfs::{
    Cred, DIR_PAGE_MAX, DefaultFilesystemFactory, FileType, Filesystem, FsId, FsType, Handle,
    JS_SAFE, LockFamily, LockKind, LockRange, MountBacking, OpenOptions, RenameFlags, SetAttr,
    StartAnchor, Stop, Vfs, WriteAt, XattrFlags, now_or_never,
};
use std::collections::BTreeSet;
use std::future::Future;
use std::rc::Rc;

fn run<F: Future>(f: F) -> F::Output {
    now_or_never(f).expect("in-memory vfs future must resolve synchronously")
}

fn root_cred() -> Cred {
    let mut c = Cred::root();
    c.umask = 0;
    c
}

fn user_cred(uid: u32, gid: u32) -> Cred {
    Cred {
        identity: Identity {
            id: uid,
            group: gid,
            groups: BTreeSet::from([gid]),
        },
        umask: 0o022,
        token: None,
    }
}

fn memfs(name: &str) -> Rc<MemFs> {
    Rc::new(MemFs::new(
        FsId(format!("memfs:{name}")),
        1,
        0,
        0,
        0o755,
        Box::new(|| (1_700_000_100, 500)),
    ))
}

fn write_file(fs: &dyn Filesystem, dir: &Handle, name: &str, mode: u16, data: &[u8]) -> Handle {
    let cred = root_cred();
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    let (entry, open) = run(fs.create(&cred, dir, name, mode, &opts)).expect("create file");
    if !data.is_empty() {
        run(fs.write_at(&open, data, WriteAt::Offset(0))).expect("write file");
    }
    run(fs.release(&open)).expect("release file");
    entry.handle
}

fn read_all(fs: &dyn Filesystem, cred: &Cred, handle: &Handle) -> Vec<u8> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    let open = run(fs.open(cred, handle, &opts)).expect("open ro");
    let mut out = Vec::new();
    let mut buf = vec![0u8; 4096];
    let mut off = 0u64;
    loop {
        let n = run(fs.read_at(&open, &mut buf, off)).expect("read_at");
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
        off += n as u64;
    }
    run(fs.release(&open)).expect("release ro");
    out
}

fn read_path_str(fs: &dyn Filesystem, path: &[&str]) -> String {
    let cred = root_cred();
    let mut cur = fs.root();
    for comp in path {
        cur = run(fs.lookup(&cred, &cur, comp))
            .unwrap_or_else(|e| panic!("lookup {comp:?} failed: {e:?}"))
            .handle;
    }
    String::from_utf8(read_all(fs, &cred, &cur)).expect("utf8")
}

fn make_layer(fs: &Rc<MemFs>, root: Handle, label: &str) -> OverlayLayer {
    OverlayLayer {
        fs: Rc::clone(fs) as Rc<dyn Filesystem>,
        root,
        label: label.to_string(),
    }
}

fn make_upper(name: &str) -> (Rc<MemFs>, OverlayUpper) {
    let fs = memfs(name);
    let root = fs.root();
    let cred = root_cred();
    let upper_root = run(fs.mkdir(&cred, &root, "upper", 0o755)).unwrap().handle;
    let work_root = run(fs.mkdir(&cred, &root, "work", 0o755)).unwrap().handle;
    let upper = OverlayUpper {
        fs: Rc::clone(&fs) as Rc<dyn Filesystem>,
        upper_root,
        work_root,
    };
    (fs, upper)
}

fn boot_vfs_with_root() -> Vfs {
    let clock: Rc<dyn Fn() -> (u64, u32)> = Rc::new(|| (1_700_000_000, 0));
    let factory = Rc::new(DefaultFilesystemFactory::new(Rc::clone(&clock)));
    let root_fs = Rc::new(MemFs::new(
        FsId("root-tmpfs".into()),
        1,
        0,
        0,
        0o755,
        Box::new(|| (1_700_000_000, 0)),
    ));
    let backing = Rc::new(MountBacking::new(root_fs, FsType::TmpFs));
    run(Vfs::boot("inst-ovl-test", backing, "root", factory)).expect("boot vfs")
}

#[test]
fn multi_lower_and_upper_precedence() {
    let l0 = memfs("l0");
    let l1 = memfs("l1");
    let base = memfs("base");
    let (_ufs, upper) = make_upper("u");

    write_file(&*base, &base.root(), "shared", 0o644, b"from-base");
    write_file(&*base, &base.root(), "only-base", 0o644, b"base");
    write_file(&*base, &base.root(), "mid-win", 0o644, b"base");

    write_file(&*l1, &l1.root(), "shared", 0o644, b"from-l1");
    write_file(&*l1, &l1.root(), "mid-win", 0o644, b"l1");
    write_file(&*l1, &l1.root(), "only-l1", 0o644, b"l1");

    write_file(&*l0, &l0.root(), "shared", 0o644, b"from-l0");
    write_file(&*l0, &l0.root(), "only-l0", 0o644, b"l0");

    let ovl_ro = OverlayFs::new_ro(
        vec![
            make_layer(&l0, l0.root(), "l0"),
            make_layer(&l1, l1.root(), "l1"),
            make_layer(&base, base.root(), "base"),
        ],
        OverlayConfig::default(),
    )
    .unwrap();
    assert_eq!(read_path_str(&ovl_ro, &["shared"]), "from-l0");
    assert_eq!(read_path_str(&ovl_ro, &["mid-win"]), "l1");
    assert_eq!(read_path_str(&ovl_ro, &["only-l0"]), "l0");
    assert_eq!(read_path_str(&ovl_ro, &["only-l1"]), "l1");
    assert_eq!(read_path_str(&ovl_ro, &["only-base"]), "base");

    write_file(&*upper.fs, &upper.upper_root, "shared", 0o644, b"from-upper");
    let ovl_rw = OverlayFs::new_rw(
        vec![
            make_layer(&l0, l0.root(), "l0"),
            make_layer(&l1, l1.root(), "l1"),
            make_layer(&base, base.root(), "base"),
        ],
        upper,
        OverlayConfig {
            allow_volatile_upper: true,
            ..OverlayConfig::default()
        },
    )
    .unwrap();
    assert_eq!(read_path_str(&ovl_rw, &["shared"]), "from-upper");
    assert_eq!(read_path_str(&ovl_rw, &["mid-win"]), "l1");
}

#[test]
fn dual_whiteouts_and_opaque_markers_stop_lower_search() {
    let rc = root_cred();
    let l0 = memfs("l0");
    let l1 = memfs("l1");
    let base = memfs("base");

    // Base files & dirs.
    write_file(&*base, &base.root(), "wh-chr", 0o644, b"base-chr");
    write_file(&*base, &base.root(), "wh-oci", 0o644, b"base-oci");
    write_file(&*base, &base.root(), "visible", 0o644, b"ok");
    let base_opq_x = run(base.mkdir(&rc, &base.root(), "opq-xattr", 0o755))
        .unwrap()
        .handle;
    write_file(&*base, &base_opq_x, "old-a", 0o644, b"hidden");
    let base_opq_m = run(base.mkdir(&rc, &base.root(), "opq-marker", 0o755))
        .unwrap()
        .handle;
    write_file(&*base, &base_opq_m, "old-b", 0o644, b"hidden");

    // l1 also has wh-chr / wh-oci and opaque subfiles that must be masked by l0.
    write_file(&*l1, &l1.root(), "wh-chr", 0o644, b"l1-chr");
    write_file(&*l1, &l1.root(), "wh-oci", 0o644, b"l1-oci");
    let l1_opq_x = run(l1.mkdir(&rc, &l1.root(), "opq-xattr", 0o755))
        .unwrap()
        .handle;
    write_file(&*l1, &l1_opq_x, "mid-a", 0o644, b"hidden");
    let l1_opq_m = run(l1.mkdir(&rc, &l1.root(), "opq-marker", 0o755))
        .unwrap()
        .handle;
    write_file(&*l1, &l1_opq_m, "mid-b", 0o644, b"hidden");

    // l0 creates native 0:0 whiteout, OCI .wh. whiteout, xattr opaque dir, and .wh..wh..opq dir.
    run(l0.mknod(&rc, &l0.root(), "wh-chr", 0, "0:0")).unwrap();
    write_file(&*l0, &l0.root(), ".wh.wh-oci", 0o644, b"");

    let l0_opq_x = run(l0.mkdir(&rc, &l0.root(), "opq-xattr", 0o755))
        .unwrap()
        .handle;
    run(l0.setxattr(&rc, &l0_opq_x, OVERLAY_OPAQUE_XATTR, b"y", XattrFlags::empty())).unwrap();
    run(l0.setxattr(&rc, &l0_opq_x, "user.keep", b"v1", XattrFlags::empty())).unwrap();
    write_file(&*l0, &l0_opq_x, "new-a", 0o644, b"fresh-a");

    let l0_opq_m = run(l0.mkdir(&rc, &l0.root(), "opq-marker", 0o755))
        .unwrap()
        .handle;
    write_file(&*l0, &l0_opq_m, OVERLAY_WH_OPAQUE, 0o644, b"");
    write_file(&*l0, &l0_opq_m, "new-b", 0o644, b"fresh-b");

    let ovl = OverlayFs::new_ro(
        vec![
            make_layer(&l0, l0.root(), "l0"),
            make_layer(&l1, l1.root(), "l1"),
            make_layer(&base, base.root(), "base"),
        ],
        OverlayConfig::default(),
    )
    .unwrap();
    let root = ovl.root();

    // Whited-out files & raw whiteout names are invisible to lookup and walk.
    for hidden in ["wh-chr", "wh-oci", ".wh.wh-oci", ".wh..wh..opq"] {
        assert_eq!(run(ovl.lookup(&rc, &root, hidden)), Err(Errno::ENOENT));
        let walked = run(ovl.walk(&rc, &root, &[hidden.to_string()])).unwrap();
        assert_eq!(walked.stop, Some(Stop::Missing(0)));
        assert!(walked.entries.is_empty());
    }

    let root_names: Vec<String> = run(ovl.read_dir(&rc, &root))
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert_eq!(root_names, vec!["opq-marker", "opq-xattr", "visible"]);

    // Opaque dir via `trusted.overlay.opaque = y` hides lower files & hides the xattr itself.
    let ox = run(ovl.lookup(&rc, &root, "opq-xattr")).unwrap().handle;
    assert_eq!(run(ovl.lookup(&rc, &ox, "old-a")), Err(Errno::ENOENT));
    assert_eq!(run(ovl.lookup(&rc, &ox, "mid-a")), Err(Errno::ENOENT));
    assert_eq!(read_path_str(&ovl, &["opq-xattr", "new-a"]), "fresh-a");
    let ox_names: Vec<String> = run(ovl.read_dir(&rc, &ox))
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert_eq!(ox_names, vec!["new-a"]);
    assert_eq!(
        run(ovl.getxattr(&rc, &ox, OVERLAY_OPAQUE_XATTR)),
        Err(Errno::ENODATA)
    );
    assert_eq!(
        run(ovl.getxattr(&rc, &ox, "user.keep")).unwrap(),
        b"v1".to_vec()
    );
    assert_eq!(
        run(ovl.listxattr(&rc, &ox)).unwrap(),
        vec!["user.keep".to_string()]
    );

    // Opaque dir via `.wh..wh..opq` hides lower files & hides the marker file.
    let om = run(ovl.lookup(&rc, &root, "opq-marker")).unwrap().handle;
    assert_eq!(run(ovl.lookup(&rc, &om, "old-b")), Err(Errno::ENOENT));
    assert_eq!(run(ovl.lookup(&rc, &om, "mid-b")), Err(Errno::ENOENT));
    assert_eq!(
        run(ovl.lookup(&rc, &om, OVERLAY_WH_OPAQUE)),
        Err(Errno::ENOENT)
    );
    let om_names: Vec<String> = run(ovl.read_dir(&rc, &om))
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert_eq!(om_names, vec!["new-b"]);
}

#[test]
fn rejects_creating_whiteout_names_zero_dev_and_overlay_xattrs() {
    let rc = root_cred();
    let base = memfs("base");
    write_file(&*base, &base.root(), "plain", 0o644, b"x");
    let (_ufs, upper) = make_upper("u");
    let ovl = OverlayFs::new_rw(
        vec![make_layer(&base, base.root(), "base")],
        upper,
        OverlayConfig {
            allow_volatile_upper: true,
            ..OverlayConfig::default()
        },
    )
    .unwrap();
    let root = ovl.root();
    let plain = run(ovl.lookup(&rc, &root, "plain")).unwrap().handle;

    let mut create_opts = OpenOptions::new();
    create_opts.write(true).create_new(true);
    for bad in [".wh.foo", ".wh..wh..opq", ".wh."] {
        assert_eq!(
            run(ovl.create(&rc, &root, bad, 0o644, &create_opts)),
            Err(Errno::EINVAL)
        );
        assert_eq!(run(ovl.mkdir(&rc, &root, bad, 0o755)), Err(Errno::EINVAL));
        assert_eq!(
            run(ovl.symlink(&rc, &root, bad, "/tmp")),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            run(ovl.mknod(&rc, &root, bad, 0o600, "1:3")),
            Err(Errno::EINVAL)
        );
        assert_eq!(run(ovl.mksock(&rc, &root, bad, 0o600)), Err(Errno::EINVAL));
        assert_eq!(
            run(ovl.link(&rc, &plain, &root, bad)),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            run(ovl.rename(&rc, &root, "plain", &root, bad, RenameFlags::empty())),
            Err(Errno::EINVAL)
        );
    }

    // Cannot forge raw `0:0` whiteout char device through overlay mknod.
    assert_eq!(
        run(ovl.mknod(&rc, &root, "forged", 0o600, "0:0")),
        Err(Errno::EPERM)
    );

    // Cannot set or remove `trusted.overlay.*` xattrs through overlay.
    assert_eq!(
        run(ovl.setxattr(&rc, &root, OVERLAY_OPAQUE_XATTR, b"y", XattrFlags::empty())),
        Err(Errno::EPERM)
    );
    assert_eq!(
        run(ovl.setxattr(&rc, &plain, "trusted.overlay.redirect", b"/x", XattrFlags::empty())),
        Err(Errno::EPERM)
    );
    assert_eq!(
        run(ovl.removexattr(&rc, &root, OVERLAY_OPAQUE_XATTR)),
        Err(Errno::EPERM)
    );
    assert_eq!(
        run(ovl.getxattr(&rc, &root, "trusted.overlay.anything")),
        Err(Errno::ENODATA)
    );
}

#[test]
fn mkdir_over_whiteout_creates_opaque_dir_and_leaves_workdir_empty() {
    let rc = root_cred();
    let l0 = memfs("l0");
    let base = memfs("base");
    let base_sub = run(base.mkdir(&rc, &base.root(), "sub", 0o755))
        .unwrap()
        .handle;
    write_file(&*base, &base_sub, "stale-secret", 0o644, b"secret");
    let base_oci = run(base.mkdir(&rc, &base.root(), "ocisub", 0o755))
        .unwrap()
        .handle;
    write_file(&*base, &base_oci, "old-oci", 0o644, b"secret2");
    // l0 hides `ocisub` with an OCI whiteout.
    write_file(&*l0, &l0.root(), ".wh.ocisub", 0o644, b"");

    let (ufs, upper) = make_upper("u");
    let work_root = upper.work_root.clone();
    let upper_root = upper.upper_root.clone();
    let ovl = OverlayFs::new_rw(
        vec![
            make_layer(&l0, l0.root(), "l0"),
            make_layer(&base, base.root(), "base"),
        ],
        upper,
        OverlayConfig {
            allow_volatile_upper: true,
            ..OverlayConfig::default()
        },
    )
    .unwrap();
    let root = ovl.root();

    // Remove `sub/stale-secret` and `rmdir sub` -> creates `0:0` whiteout at `upper/sub`.
    let sub = run(ovl.lookup(&rc, &root, "sub")).unwrap().handle;
    assert_eq!(run(ovl.rmdir(&rc, &root, "sub")), Err(Errno::ENOTEMPTY));
    run(ovl.unlink(&rc, &sub, "stale-secret")).unwrap();
    run(ovl.rmdir(&rc, &root, "sub")).unwrap();
    assert_eq!(run(ovl.lookup(&rc, &root, "sub")), Err(Errno::ENOENT));

    // Recreate `sub`: must be staged as opaque so `stale-secret` does NOT reappear!
    let new_sub = run(ovl.mkdir(&rc, &root, "sub", 0o750)).unwrap();
    assert_eq!(new_sub.metadata.mode & 0o777, 0o750);
    assert_eq!(
        run(ovl.lookup(&rc, &new_sub.handle, "stale-secret")),
        Err(Errno::ENOENT)
    );
    assert!(run(ovl.read_dir(&rc, &new_sub.handle)).unwrap().is_empty());

    // Confirm underlying upper dir actually has `trusted.overlay.opaque == b"y"`, hidden externally.
    let raw_sub = run(ufs.lookup(&rc, &upper_root, "sub")).unwrap().handle;
    assert_eq!(
        run(ufs.getxattr(&rc, &raw_sub, OVERLAY_OPAQUE_XATTR)).unwrap(),
        b"y".to_vec()
    );
    assert_eq!(
        run(ovl.getxattr(&rc, &new_sub.handle, OVERLAY_OPAQUE_XATTR)),
        Err(Errno::ENODATA)
    );

    // Also `mkdir ocisub` over lower OCI `.wh.ocisub`: must be opaque and hide `old-oci`!
    let new_oci = run(ovl.mkdir(&rc, &root, "ocisub", 0o755)).unwrap();
    assert_eq!(
        run(ovl.lookup(&rc, &new_oci.handle, "old-oci")),
        Err(Errno::ENOENT)
    );
    assert!(run(ovl.read_dir(&rc, &new_oci.handle)).unwrap().is_empty());

    // Workdir must remain completely empty after staging.
    assert!(run(ufs.read_dir(&rc, &work_root)).unwrap().is_empty());
}

#[test]
fn readdir_and_read_dir_page_dedup_and_pagination() {
    let rc = root_cred();
    let l0 = memfs("l0");
    let l1 = memfs("l1");
    let l2 = memfs("l2");
    let (_ufs, upper) = make_upper("u");

    write_file(&*l2, &l2.root(), "alpha", 0o644, b"2");
    write_file(&*l2, &l2.root(), "beta", 0o644, b"2");
    write_file(&*l2, &l2.root(), "gamma", 0o644, b"2");
    write_file(&*l2, &l2.root(), "delta", 0o644, b"2");

    write_file(&*l1, &l1.root(), "beta", 0o644, b"1");
    write_file(&*l1, &l1.root(), "epsilon", 0o644, b"1");
    write_file(&*l1, &l1.root(), ".wh.delta", 0o644, b"");

    write_file(&*l0, &l0.root(), "zeta", 0o644, b"0");
    write_file(&*l0, &l0.root(), "alpha", 0o644, b"0");

    write_file(&*upper.fs, &upper.upper_root, "eta", 0o644, b"u");
    run(upper.fs.mknod(&rc, &upper.upper_root, "gamma", 0, "0:0")).unwrap();

    let ovl = OverlayFs::new_rw(
        vec![
            make_layer(&l0, l0.root(), "l0"),
            make_layer(&l1, l1.root(), "l1"),
            make_layer(&l2, l2.root(), "l2"),
        ],
        upper,
        OverlayConfig {
            allow_volatile_upper: true,
            ..OverlayConfig::default()
        },
    )
    .unwrap();
    let root = ovl.root();

    let all = run(ovl.read_dir(&rc, &root)).unwrap();
    let names: Vec<String> = all.iter().map(|e| e.name.clone()).collect();
    assert_eq!(names, vec!["alpha", "beta", "epsilon", "eta", "zeta"]);

    // Verify stable JS_SAFE inodes matching lookup().
    let mut inos = BTreeSet::new();
    for entry in &all {
        assert!(entry.node.ino >= 2 && entry.node.ino <= JS_SAFE);
        assert!(inos.insert(entry.node.ino), "duplicate ino for {}", entry.name);
        let looked = run(ovl.lookup(&rc, &root, &entry.name)).unwrap();
        assert_eq!(looked.handle.node, entry.node);
    }

    // max_entries == 0 returns empty page with cursor at start.
    let zero = run(ovl.read_dir_page(&rc, &root, 0, 0)).unwrap();
    assert!(zero.entries.is_empty());
    assert_eq!(zero.next_cookie, Some(0));

    // Paginate 2 entries at a time.
    let mut paged = Vec::new();
    let mut cookie = 0u64;
    loop {
        let page = run(ovl.read_dir_page(&rc, &root, cookie, 2)).unwrap();
        assert!(page.entries.len() <= 2);
        paged.extend(page.entries.into_iter().map(|e| e.name));
        match page.next_cookie {
            Some(next) => {
                assert!(next > cookie);
                cookie = next;
            }
            None => break,
        }
    }
    assert_eq!(paged, names);

    // Past-EOF cookie returns empty + None.
    let eof = run(ovl.read_dir_page(&rc, &root, 999, DIR_PAGE_MAX + 50)).unwrap();
    assert!(eof.entries.is_empty());
    assert_eq!(eof.next_cookie, None);
}

#[test]
fn ro_overlay_returns_erofs_on_every_mutating_op() {
    let rc = root_cred();
    let base = memfs("base");
    write_file(&*base, &base.root(), "f", 0o644, b"immutable");
    run(base.mkdir(&rc, &base.root(), "d", 0o755)).unwrap();

    let ovl = OverlayFs::new_ro(
        vec![make_layer(&base, base.root(), "base")],
        OverlayConfig::default(),
    )
    .unwrap();
    assert!(ovl.is_read_only());
    assert_eq!(ovl.capabilities().writer_model, WriterModel::Immutable);

    let root = ovl.root();
    let f = run(ovl.lookup(&rc, &root, "f")).unwrap();
    let ro_open = run(ovl.open(&rc, &f.handle, &OpenOptions::from_flags(O_RDONLY).unwrap())).unwrap();

    let mut w_opts = OpenOptions::new();
    w_opts.write(true).create(true);
    assert_eq!(
        run(ovl.create(&rc, &root, "new", 0o644, &w_opts)),
        Err(Errno::EROFS)
    );
    assert_eq!(run(ovl.mkdir(&rc, &root, "nd", 0o755)), Err(Errno::EROFS));
    assert_eq!(run(ovl.unlink(&rc, &root, "f")), Err(Errno::EROFS));
    assert_eq!(
        run(ovl.unlink_if(&rc, &root, "f", f.handle.node)),
        Err(Errno::EROFS)
    );
    assert_eq!(run(ovl.rmdir(&rc, &root, "d")), Err(Errno::EROFS));
    assert_eq!(
        run(ovl.rename(&rc, &root, "f", &root, "f2", RenameFlags::empty())),
        Err(Errno::EROFS)
    );
    assert_eq!(
        run(ovl.symlink(&rc, &root, "s", "f")),
        Err(Errno::EROFS)
    );
    assert_eq!(
        run(ovl.link(&rc, &f.handle, &root, "hl")),
        Err(Errno::EROFS)
    );
    assert_eq!(
        run(ovl.mknod(&rc, &root, "c", 0o600, "1:3")),
        Err(Errno::EROFS)
    );
    assert_eq!(
        run(ovl.mksock(&rc, &root, "sock", 0o600)),
        Err(Errno::EROFS)
    );
    for flags in [O_WRONLY, O_RDWR, O_RDONLY | O_TRUNC, O_RDONLY | O_CREAT] {
        let opts = OpenOptions::from_flags(flags).unwrap();
        assert_eq!(
            run(ovl.open(&rc, &f.handle, &opts)),
            Err(Errno::EROFS),
            "open flags {flags:#x} must fail with EROFS"
        );
    }
    let mut bare_creat = OpenOptions::new();
    bare_creat.create(true);
    assert_eq!(run(ovl.open(&rc, &f.handle, &bare_creat)), Err(Errno::EROFS));

    let attr = SetAttr {
        mode: Some(0o600),
        ..SetAttr::default()
    };
    assert_eq!(run(ovl.setattr(&rc, &f.handle, &attr)), Err(Errno::EROFS));
    assert_eq!(
        run(ovl.setattr_open(&rc, &f.handle, &ro_open, &attr)),
        Err(Errno::EROFS)
    );
    assert_eq!(
        run(ovl.setxattr(&rc, &f.handle, "user.a", b"1", XattrFlags::empty())),
        Err(Errno::EROFS)
    );
    assert_eq!(
        run(ovl.removexattr(&rc, &f.handle, "user.a")),
        Err(Errno::EROFS)
    );
    assert_eq!(
        run(ovl.write_at(&ro_open, b"x", WriteAt::Offset(0))),
        Err(Errno::EROFS)
    );
    assert_eq!(run(ovl.set_len(&ro_open, 0)), Err(Errno::EROFS));

    run(ovl.release(&ro_open)).unwrap();

    // statfs reports zero free blocks/files on RO overlay.
    let st = run(ovl.statfs(&rc)).unwrap();
    assert_eq!(st.blocks_free, 0);
    assert_eq!(st.files_free, 0);
}

#[test]
fn copy_up_preserves_multichunk_data_metadata_xattrs_and_open_fd_coherence() {
    let rc = root_cred();
    let base = memfs("base");
    let sub = run(base.mkdir(&rc, &base.root(), "sub", 0o755))
        .unwrap()
        .handle;
    let payload: Vec<u8> = (0..150_000usize).map(|i| (i % 251) as u8).collect();
    let lf = write_file(&*base, &sub, "big.bin", 0o644, &payload);
    run(base.setattr(
        &rc,
        &lf,
        &SetAttr {
            uid: Some(1000),
            gid: Some(1000),
            ..SetAttr::default()
        },
    ))
    .unwrap();
    run(base.setattr(
        &rc,
        &lf,
        &SetAttr {
            mode: Some(0o4750),
            mtime: Time::At {
                sec: 1_600_000_000,
                nsec: 123_456,
            },
            ..SetAttr::default()
        },
    ))
    .unwrap();
    run(base.setxattr(&rc, &lf, "user.tag", b"orig-tag", XattrFlags::empty())).unwrap();
    run(base.setxattr(&rc, &lf, "trusted.app", b"ok", XattrFlags::empty())).unwrap();
    run(base.setxattr(&rc, &lf, "trusted.overlay.internal", b"skip", XattrFlags::empty())).unwrap();

    let (ufs, upper) = make_upper("u");
    let upper_root = upper.upper_root.clone();
    let work_root = upper.work_root.clone();
    let ovl = OverlayFs::new_rw(
        vec![make_layer(&base, base.root(), "base")],
        upper,
        OverlayConfig {
            allow_volatile_upper: true,
            ..OverlayConfig::default()
        },
    )
    .unwrap();

    let ovl_sub = run(ovl.lookup(&rc, &ovl.root(), "sub")).unwrap().handle;
    let ovl_file = run(ovl.lookup(&rc, &ovl_sub, "big.bin")).unwrap();
    let orig_ino = ovl_file.handle.node.ino;
    assert!((2..=JS_SAFE).contains(&orig_ino));

    // Open RO fd BEFORE copy-up.
    let ro_open = run(ovl.open(
        &rc,
        &ovl_file.handle,
        &OpenOptions::from_flags(O_RDONLY).unwrap(),
    ))
    .unwrap();

    // Take shared POSIX lock before copy-up.
    run(ovl.try_lock(&ro_open, LockFamily::Posix, LockKind::Shared, LockRange::WHOLE)).unwrap();

    // Open RW fd -> triggers atomic chunked copy-up.
    let rw_open = run(ovl.open(
        &rc,
        &ovl_file.handle,
        &OpenOptions::from_flags(O_RDWR).unwrap(),
    ))
    .unwrap();

    // Exclusive lock from rw_open conflicts with ro_open's lock across copy-up!
    assert_eq!(
        run(ovl.try_lock(&rw_open, LockFamily::Posix, LockKind::Exclusive, LockRange::WHOLE)),
        Err(Errno::EAGAIN)
    );
    assert!(
        run(ovl.test_lock(&rw_open, LockKind::Exclusive, LockRange::WHOLE))
            .unwrap()
            .is_some()
    );
    run(ovl.unlock(&ro_open, LockFamily::Posix, LockRange::WHOLE)).unwrap();
    run(ovl.try_lock(&rw_open, LockFamily::Posix, LockKind::Exclusive, LockRange::WHOLE)).unwrap();

    // Verify metadata and xattrs preserved on copy-up (before writing).
    let meta_after = run(ovl.metadata(&rc, &ovl_file.handle)).unwrap();
    assert_eq!(meta_after.uid, 1000);
    assert_eq!(meta_after.gid, 1000);
    assert_eq!(meta_after.mode & 0o7777, 0o4750);
    assert_eq!(meta_after.mtime.sec, 1_600_000_000);
    assert_eq!(meta_after.mtime.nsec, 123_456);
    assert_eq!(meta_after.size, payload.len() as u64);
    assert_eq!(
        run(ovl.getxattr(&rc, &ovl_file.handle, "user.tag")).unwrap(),
        b"orig-tag"
    );
    assert_eq!(
        run(ovl.getxattr(&rc, &ovl_file.handle, "trusted.app")).unwrap(),
        b"ok"
    );
    // `trusted.overlay.*` was NOT copied into upper.
    let raw_sub = run(ufs.lookup(&rc, &upper_root, "sub")).unwrap().handle;
    let raw_file = run(ufs.lookup(&rc, &raw_sub, "big.bin")).unwrap().handle;
    assert_eq!(
        run(ufs.getxattr(&rc, &raw_file, "trusted.overlay.internal")),
        Err(Errno::ENODATA)
    );
    // Exact full byte check across chunks.
    assert_eq!(read_all(&ovl, &rc, &ovl_file.handle), payload);
    // Synthetic ino stays constant across copy-up.
    assert_eq!(
        run(ovl.lookup(&rc, &ovl_sub, "big.bin")).unwrap().handle.node.ino,
        orig_ino
    );

    // Write via rw_open; pre-existing ro_open observes updated content & metadata!
    run(ovl.write_at(&rw_open, b"PATCHED!", WriteAt::Offset(0))).unwrap();
    run(ovl.write_at(&rw_open, b"TAIL", WriteAt::End)).unwrap();
    let mut head = [0u8; 8];
    assert_eq!(run(ovl.read_at(&ro_open, &mut head, 0)).unwrap(), 8);
    assert_eq!(&head, b"PATCHED!");
    let ro_meta = run(ovl.open_metadata(&ro_open)).unwrap();
    assert_eq!(ro_meta.size, payload.len() as u64 + 4);
    // ro_open must remain non-writable!
    assert_eq!(
        run(ovl.write_at(&ro_open, b"nope", WriteAt::Offset(0))),
        Err(Errno::EBADF)
    );

    // Unlinking after copy-up leaves both open fds readable until released.
    run(ovl.unlink(&rc, &ovl_sub, "big.bin")).unwrap();
    run(ovl.release(&rw_open)).unwrap();
    let mut tail = [0u8; 4];
    assert_eq!(
        run(ovl.read_at(&ro_open, &mut tail, payload.len() as u64)).unwrap(),
        4
    );
    assert_eq!(&tail, b"TAIL");
    run(ovl.release(&ro_open)).unwrap();

    // Lower layer remains 100% unmodified!
    assert_eq!(read_all(&*base, &rc, &lf), payload);
    assert!(run(ufs.read_dir(&rc, &work_root)).unwrap().is_empty());
}

#[test]
fn unlinked_lower_ro_fd_survives_replacement_file() {
    let rc = root_cred();
    let base = memfs("base");
    write_file(&*base, &base.root(), "note", 0o644, b"old-lower");
    let (_ufs, upper) = make_upper("u");
    let ovl = OverlayFs::new_rw(
        vec![make_layer(&base, base.root(), "base")],
        upper,
        OverlayConfig {
            allow_volatile_upper: true,
            ..OverlayConfig::default()
        },
    )
    .unwrap();
    let old_h = run(ovl.lookup(&rc, &ovl.root(), "note")).unwrap().handle;
    let ro_open = run(ovl.open(&rc, &old_h, &OpenOptions::from_flags(O_RDONLY).unwrap())).unwrap();

    run(ovl.unlink(&rc, &ovl.root(), "note")).unwrap();
    write_file(&ovl, &ovl.root(), "note", 0o644, b"brand-new");

    let mut buf = [0u8; 16];
    let n = run(ovl.read_at(&ro_open, &mut buf, 0)).unwrap();
    assert_eq!(&buf[..n], b"old-lower");
    assert_eq!(read_path_str(&ovl, &["note"]), "brand-new");
    run(ovl.release(&ro_open)).unwrap();
}

#[test]
fn symlink_no_escape_on_copy_up_and_parent_chain() {
    let rc = root_cred();
    let base = memfs("base");
    let target_h = write_file(&*base, &base.root(), "secret", 0o644, b"do-not-touch");
    run(base.symlink(&rc, &base.root(), "link", "secret")).unwrap();
    let base_dir = run(base.mkdir(&rc, &base.root(), "dir", 0o755))
        .unwrap()
        .handle;
    write_file(&*base, &base_dir, "inner", 0o644, b"v1");

    let (ufs, upper) = make_upper("u");
    let upper_root = upper.upper_root.clone();
    let ovl = OverlayFs::new_rw(
        vec![make_layer(&base, base.root(), "base")],
        upper,
        OverlayConfig {
            allow_volatile_upper: true,
            ..OverlayConfig::default()
        },
    )
    .unwrap();
    let root = ovl.root();
    let link_entry = run(ovl.lookup(&rc, &root, "link")).unwrap();
    assert_eq!(link_entry.metadata.file_type, FileType::Symlink);

    // Opening a symlink refuses with ELOOP and does not copy up.
    assert_eq!(
        run(ovl.open(
            &rc,
            &link_entry.handle,
            &OpenOptions::from_flags(O_RDWR).unwrap()
        )),
        Err(Errno::ELOOP)
    );
    assert_eq!(run(ufs.lookup(&rc, &upper_root, "link")), Err(Errno::ENOENT));

    // Copying up symlink via chown preserves symlink inode without dereferencing target.
    run(ovl.setattr(
        &rc,
        &link_entry.handle,
        &SetAttr {
            uid: Some(1234),
            gid: Some(1234),
            ..SetAttr::default()
        },
    ))
    .unwrap();
    let raw_link = run(ufs.lookup(&rc, &upper_root, "link")).unwrap();
    assert_eq!(raw_link.metadata.file_type, FileType::Symlink);
    assert_eq!(raw_link.metadata.uid, 1234);
    assert_eq!(run(ufs.read_link(&rc, &raw_link.handle)).unwrap(), "secret");
    // Target `secret` was NOT copied up or modified!
    assert_eq!(run(ufs.lookup(&rc, &upper_root, "secret")), Err(Errno::ENOENT));
    assert_eq!(read_all(&*base, &rc, &target_h), b"do-not-touch");

    // Rename symlink copies up as symlink and leaves whiteout.
    run(ovl.rename(&rc, &root, "link", &root, "link2", RenameFlags::empty())).unwrap();
    assert_eq!(run(ovl.lookup(&rc, &root, "link")), Err(Errno::ENOENT));
    let link2 = run(ovl.lookup(&rc, &root, "link2")).unwrap();
    assert_eq!(link2.metadata.file_type, FileType::Symlink);
    assert_eq!(run(ovl.read_link(&rc, &link2.handle)).unwrap(), "secret");

    // If upper contains a rogue symlink where a lower dir exists, ensure_upper_dir rejects ENOTDIR.
    let ovl_dir = run(ovl.lookup(&rc, &root, "dir")).unwrap().handle;
    let ovl_inner = run(ovl.lookup(&rc, &ovl_dir, "inner")).unwrap().handle;
    run(ufs.symlink(&rc, &upper_root, "dir", "/outside")).unwrap();
    assert_eq!(
        run(ovl.open(&rc, &ovl_inner, &OpenOptions::from_flags(O_RDWR).unwrap())),
        Err(Errno::ENOTDIR)
    );
}

#[test]
fn locked_base_paths_resist_override_whiteout_opaque_and_mutations() {
    let rc = root_cred();
    let l0 = memfs("l0");
    let base = memfs("base");

    // Base has `/etc/os-release`, hard link `/etc/os-release-hl`, `/etc/other`, and locked dir `/etc/os/homed-keys/k1.json`.
    let base_etc = run(base.mkdir(&rc, &base.root(), "etc", 0o755))
        .unwrap()
        .handle;
    let base_osr = write_file(&*base, &base_etc, "os-release", 0o644, b"ID=\"os\"\nVERSION_ID=\"3\"\n");
    run(base.link(&rc, &base_osr, &base_etc, "os-release-hl")).unwrap();
    write_file(&*base, &base_etc, "other", 0o644, b"base-other");
    let base_os = run(base.mkdir(&rc, &base_etc, "os", 0o755)).unwrap().handle;
    let base_keys = run(base.mkdir(&rc, &base_os, "homed-keys", 0o755))
        .unwrap()
        .handle;
    write_file(&*base, &base_keys, "k1.json", 0o644, b"{\"k\":1}");

    // Higher lower tries to override `os-release`, spoof missing `initrd-release`, mark `/etc` opaque,
    // and whiteout `homed-keys`.
    let l0_etc = run(l0.mkdir(&rc, &l0.root(), "etc", 0o755)).unwrap().handle;
    write_file(&*l0, &l0_etc, OVERLAY_WH_OPAQUE, 0o644, b"");
    write_file(&*l0, &l0_etc, "os-release", 0o644, b"EVIL=1");
    write_file(&*l0, &l0_etc, "initrd-release", 0o644, b"SPOOF=1");
    write_file(&*l0, &l0_etc, "extra", 0o644, b"from-l0");

    let (ufs, upper) = make_upper("u");
    let upper_root = upper.upper_root.clone();
    // Upper even tries to drop a symlink over `/etc` and an opaque marker on `/etc`!
    let u_etc = run(ufs.mkdir(&rc, &upper_root, "etc", 0o755))
        .unwrap()
        .handle;
    run(ufs.setxattr(&rc, &u_etc, OVERLAY_OPAQUE_XATTR, b"y", XattrFlags::empty())).unwrap();
    run(ufs.mknod(&rc, &u_etc, "os-release", 0, "0:0")).unwrap();
    write_file(&*ufs, &u_etc, "upper.conf", 0o644, b"ok");

    let ovl = OverlayFs::new_rw(
        vec![
            make_layer(&l0, l0.root(), "l0"),
            make_layer(&base, base.root(), "base"),
        ],
        upper,
        OverlayConfig {
            locked_base_paths: vec![
                "/etc/os-release".into(),
                "/etc/initrd-release".into(),
                "/etc/os/homed-keys".into(),
            ],
            max_lowers: MAX_OVERLAY_LOWERS,
            allow_volatile_upper: true,
        },
    )
    .unwrap();
    let root = ovl.root();
    let etc = run(ovl.lookup(&rc, &root, "etc")).unwrap().handle;

    // `os-release` reads directly from base despite upper whiteout + opaque + l0 override!
    assert_eq!(
        read_path_str(&ovl, &["etc", "os-release"]),
        "ID=\"os\"\nVERSION_ID=\"3\"\n"
    );
    // Non-locked `other` from base IS hidden by upper opaque `/etc`, while `upper.conf` is visible.
    assert_eq!(run(ovl.lookup(&rc, &etc, "other")), Err(Errno::ENOENT));
    assert_eq!(read_path_str(&ovl, &["etc", "upper.conf"]), "ok");
    // Spoofed missing `initrd-release` stays ENOENT.
    assert_eq!(
        run(ovl.lookup(&rc, &etc, "initrd-release")),
        Err(Errno::ENOENT)
    );
    // Locked directory `/etc/os/homed-keys` lists and reads its base contents!
    let os_dir = run(ovl.lookup(&rc, &etc, "os")).unwrap().handle;
    let keys_dir = run(ovl.lookup(&rc, &os_dir, "homed-keys")).unwrap().handle;
    let key_names: Vec<String> = run(ovl.read_dir(&rc, &keys_dir))
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert_eq!(key_names, vec!["k1.json"]);
    assert_eq!(read_path_str(&ovl, &["etc", "os", "homed-keys", "k1.json"]), "{\"k\":1}");

    // `read_dir(/etc)` includes `os`, `os-release`, `upper.conf` (not `initrd-release` or `other`).
    let etc_names: Vec<String> = run(ovl.read_dir(&rc, &etc))
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert_eq!(etc_names, vec!["os", "os-release", "upper.conf"]);

    // Every mutation targeting locked path, missing locked path, or locked ancestor returns EROFS.
    let osr_h = run(ovl.lookup(&rc, &etc, "os-release")).unwrap().handle;
    assert_eq!(
        run(ovl.open(&rc, &osr_h, &OpenOptions::from_flags(O_WRONLY).unwrap())),
        Err(Errno::EROFS)
    );
    assert_eq!(
        run(ovl.open(&rc, &osr_h, &OpenOptions::from_flags(O_RDWR).unwrap())),
        Err(Errno::EROFS)
    );
    assert_eq!(
        run(ovl.open(
            &rc,
            &osr_h,
            &OpenOptions::from_flags(O_RDONLY | O_TRUNC).unwrap()
        )),
        Err(Errno::EROFS)
    );
    assert_eq!(run(ovl.unlink(&rc, &etc, "os-release")), Err(Errno::EROFS));
    assert_eq!(
        run(ovl.rename(
            &rc,
            &etc,
            "os-release",
            &etc,
            "moved",
            RenameFlags::empty()
        )),
        Err(Errno::EROFS)
    );
    assert_eq!(
        run(ovl.rename(
            &rc,
            &etc,
            "upper.conf",
            &etc,
            "os-release",
            RenameFlags::empty()
        )),
        Err(Errno::EROFS)
    );
    assert_eq!(
        run(ovl.setattr(
            &rc,
            &osr_h,
            &SetAttr {
                mode: Some(0o777),
                ..SetAttr::default()
            }
        )),
        Err(Errno::EROFS)
    );
    assert_eq!(
        run(ovl.setxattr(&rc, &osr_h, "user.x", b"1", XattrFlags::empty())),
        Err(Errno::EROFS)
    );
    assert_eq!(
        run(ovl.removexattr(&rc, &osr_h, "user.x")),
        Err(Errno::EROFS)
    );
    assert_eq!(
        run(ovl.link(&rc, &osr_h, &etc, "evil-hl")),
        Err(Errno::EROFS)
    );
    let mut create_opts = OpenOptions::new();
    create_opts.write(true).create(true);
    assert_eq!(
        run(ovl.create(&rc, &etc, "initrd-release", 0o644, &create_opts)),
        Err(Errno::EROFS)
    );
    assert_eq!(
        run(ovl.symlink(&rc, &etc, "initrd-release", "/evil")),
        Err(Errno::EROFS)
    );
    assert_eq!(
        run(ovl.create(&rc, &keys_dir, "injected.json", 0o644, &create_opts)),
        Err(Errno::EROFS)
    );
    // Locked ancestor `/etc` cannot be removed or renamed.
    assert_eq!(run(ovl.rmdir(&rc, &root, "etc")), Err(Errno::EROFS));
    assert_eq!(
        run(ovl.rename(&rc, &root, "etc", &root, "etc.bak", RenameFlags::empty())),
        Err(Errno::EROFS)
    );

    // Base hard-link aliasing test (separate fresh overlay with `/etc` non-opaque).
    let (_ufs2, upper2) = make_upper("u2");
    let ovl2 = OverlayFs::new_rw(
        vec![make_layer(&base, base.root(), "base")],
        upper2,
        OverlayConfig {
            locked_base_paths: vec!["/etc/os-release".into()],
            max_lowers: MAX_OVERLAY_LOWERS,
            allow_volatile_upper: true,
        },
    )
    .unwrap();
    let etc2 = run(ovl2.lookup(&rc, &ovl2.root(), "etc")).unwrap().handle;
    let hl_h = run(ovl2.lookup(&rc, &etc2, "os-release-hl")).unwrap().handle;
    let hl_rw = run(ovl2.open(&rc, &hl_h, &OpenOptions::from_flags(O_RDWR).unwrap())).unwrap();
    run(ovl2.write_at(&hl_rw, b"MUTATED", WriteAt::Offset(0))).unwrap();
    run(ovl2.release(&hl_rw)).unwrap();
    assert_eq!(
        read_path_str(&ovl2, &["etc", "os-release"]),
        "ID=\"os\"\nVERSION_ID=\"3\"\n"
    );

    // Ancestor shadowed by a symlink in upper is ignored so `/etc/os-release` stays reachable!
    let (ufs3, upper3) = make_upper("u3");
    run(ufs3.symlink(&rc, &upper3.upper_root, "etc", "/tmp/evil")).unwrap();
    let ovl3 = OverlayFs::new_rw(
        vec![make_layer(&base, base.root(), "base")],
        upper3,
        OverlayConfig {
            locked_base_paths: vec!["/etc/os-release".into()],
            max_lowers: MAX_OVERLAY_LOWERS,
            allow_volatile_upper: true,
        },
    )
    .unwrap();
    assert_eq!(
        read_path_str(&ovl3, &["etc", "os-release"]),
        "ID=\"os\"\nVERSION_ID=\"3\"\n"
    );

    // Root-level `.wh..wh..opq` hides non-locked base `/etc/other` yet still preserves `/etc/os-release`!
    let (ufs4, upper4) = make_upper("u4");
    write_file(&*ufs4, &upper4.upper_root, OVERLAY_WH_OPAQUE, 0o644, b"");
    let ovl4 = OverlayFs::new_rw(
        vec![make_layer(&base, base.root(), "base")],
        upper4,
        OverlayConfig {
            locked_base_paths: vec!["/etc/os-release".into()],
            max_lowers: MAX_OVERLAY_LOWERS,
            allow_volatile_upper: true,
        },
    )
    .unwrap();
    let etc4 = run(ovl4.lookup(&rc, &ovl4.root(), "etc")).unwrap().handle;
    assert_eq!(run(ovl4.lookup(&rc, &etc4, "other")), Err(Errno::ENOENT));
    assert_eq!(
        read_path_str(&ovl4, &["etc", "os-release"]),
        "ID=\"os\"\nVERSION_ID=\"3\"\n"
    );
}

#[test]
fn constructor_caps_stack_depth_lowers_and_overlap_checks() {
    let rc = root_cred();
    let base = memfs("base");

    // Empty lowers rejected.
    assert!(matches!(
        OverlayFs::new_ro(vec![], OverlayConfig::default()),
        Err(Errno::EINVAL)
    ));

    // max_lowers == 0 rejected.
    assert!(matches!(
        OverlayFs::new_ro(
            vec![make_layer(&base, base.root(), "b")],
            OverlayConfig {
                max_lowers: 0,
                ..OverlayConfig::default()
            }
        ),
        Err(Errno::EINVAL)
    ));

    // MAX_OVERLAY_LOWERS (64) succeeds; 65 fails with EINVAL.
    let mut layers_64 = Vec::new();
    for i in 0..MAX_OVERLAY_LOWERS {
        let m = memfs(&format!("m{i}"));
        layers_64.push(make_layer(&m, m.root(), &format!("m{i}")));
    }
    assert!(OverlayFs::new_ro(layers_64.clone(), OverlayConfig::default()).is_ok());

    let extra = memfs("m64");
    let mut layers_65 = layers_64;
    layers_65.push(make_layer(&extra, extra.root(), "m64"));
    assert!(matches!(
        OverlayFs::new_ro(
            layers_65,
            OverlayConfig {
                max_lowers: 128,
                ..OverlayConfig::default()
            }
        ),
        Err(Errno::EINVAL)
    ));

    // Stack depth: leaf = 0, ovl1 = 1, ovl2 = 2 (ok), ovl3 = 3 (EINVAL).
    assert_eq!(base.stack_depth(), 0);
    let ovl1: Rc<dyn Filesystem> = Rc::new(
        OverlayFs::new_ro(
            vec![make_layer(&base, base.root(), "base")],
            OverlayConfig::default(),
        )
        .unwrap(),
    );
    assert_eq!(ovl1.stack_depth(), 1);
    let ovl2: Rc<dyn Filesystem> = Rc::new(
        OverlayFs::new_ro(
            vec![OverlayLayer {
                fs: Rc::clone(&ovl1),
                root: ovl1.root(),
                label: "ovl1".into(),
            }],
            OverlayConfig::default(),
        )
        .unwrap(),
    );
    assert_eq!(ovl2.stack_depth(), MAX_OVERLAY_STACK_DEPTH);
    assert!(matches!(
        OverlayFs::new_ro(
            vec![OverlayLayer {
                fs: Rc::clone(&ovl2),
                root: ovl2.root(),
                label: "ovl2".into(),
            }],
            OverlayConfig::default(),
        ),
        Err(Errno::EINVAL)
    ));

    // allow_volatile_upper must be true for new_rw.
    let (_ufs, upper) = make_upper("u-flag");
    assert!(matches!(
        OverlayFs::new_rw(
            vec![make_layer(&base, base.root(), "base")],
            upper,
            OverlayConfig::default(),
        ),
        Err(Errno::EINVAL)
    ));

    // Overlapping upper_root == work_root rejected.
    let shared = memfs("shared");
    let d_u = run(shared.mkdir(&rc, &shared.root(), "u", 0o755))
        .unwrap()
        .handle;
    let d_nested = run(shared.mkdir(&rc, &d_u, "work", 0o755)).unwrap().handle;
    let d_w = run(shared.mkdir(&rc, &shared.root(), "w", 0o755))
        .unwrap()
        .handle;
    let d_l = run(shared.mkdir(&rc, &shared.root(), "l", 0o755))
        .unwrap()
        .handle;
    let rw_cfg = OverlayConfig {
        allow_volatile_upper: true,
        ..OverlayConfig::default()
    };
    assert!(matches!(
        OverlayFs::new_rw(
            vec![make_layer(&shared, d_l.clone(), "l")],
            OverlayUpper {
                fs: Rc::clone(&shared) as Rc<dyn Filesystem>,
                upper_root: d_u.clone(),
                work_root: d_u.clone(),
            },
            rw_cfg.clone(),
        ),
        Err(Errno::EINVAL)
    ));
    // Nested workdir inside upperdir rejected.
    assert!(matches!(
        OverlayFs::new_rw(
            vec![make_layer(&shared, d_l.clone(), "l")],
            OverlayUpper {
                fs: Rc::clone(&shared) as Rc<dyn Filesystem>,
                upper_root: d_u.clone(),
                work_root: d_nested,
            },
            rw_cfg.clone(),
        ),
        Err(Errno::EINVAL)
    ));
    // Lower overlapping upper rejected.
    assert!(matches!(
        OverlayFs::new_rw(
            vec![make_layer(&shared, d_u.clone(), "l")],
            OverlayUpper {
                fs: Rc::clone(&shared) as Rc<dyn Filesystem>,
                upper_root: d_u.clone(),
                work_root: d_w.clone(),
            },
            rw_cfg.clone(),
        ),
        Err(Errno::EINVAL)
    ));
    // Duplicate lower rejected.
    assert!(matches!(
        OverlayFs::new_ro(
            vec![
                make_layer(&shared, d_l.clone(), "l1"),
                make_layer(&shared, d_l.clone(), "l2"),
            ],
            OverlayConfig::default(),
        ),
        Err(Errno::EINVAL)
    ));
    // Sibling lower/upper/work on same MemFs succeeds.
    assert!(
        OverlayFs::new_rw(
            vec![make_layer(&shared, d_l, "l")],
            OverlayUpper {
                fs: Rc::clone(&shared) as Rc<dyn Filesystem>,
                upper_root: d_u,
                work_root: d_w,
            },
            rw_cfg,
        )
        .is_ok()
    );
}

#[test]
fn rename_semantics_exdev_copy_up_whiteout_noreplace_and_upper_dir() {
    let rc = root_cred();
    let base = memfs("base");
    let bdir = run(base.mkdir(&rc, &base.root(), "mdir", 0o755))
        .unwrap()
        .handle;
    write_file(&*base, &bdir, "a", 0o644, b"from-base");
    write_file(&*base, &base.root(), "src", 0o644, b"hello");
    write_file(&*base, &base.root(), "existing", 0o644, b"stay");

    let (_ufs, upper) = make_upper("u");
    let ovl = OverlayFs::new_rw(
        vec![make_layer(&base, base.root(), "base")],
        upper,
        OverlayConfig {
            allow_volatile_upper: true,
            ..OverlayConfig::default()
        },
    )
    .unwrap();
    let root = ovl.root();

    // Lower-only directory rename -> EXDEV.
    assert_eq!(
        run(ovl.rename(&rc, &root, "mdir", &root, "mdir2", RenameFlags::empty())),
        Err(Errno::EXDEV)
    );
    // Merged upper+lower directory rename -> EXDEV.
    let mdir_h = run(ovl.lookup(&rc, &root, "mdir")).unwrap().handle;
    write_file(&ovl, &mdir_h, "u", 0o644, b"upper");
    assert_eq!(
        run(ovl.rename(&rc, &root, "mdir", &root, "mdir2", RenameFlags::empty())),
        Err(Errno::EXDEV)
    );

    // Pure upper directory rename succeeds and updates parent().
    let udir = run(ovl.mkdir(&rc, &root, "udir", 0o755)).unwrap().handle;
    write_file(&ovl, &udir, "child", 0o644, b"c");
    run(ovl.rename(&rc, &root, "udir", &root, "udir2", RenameFlags::empty())).unwrap();
    assert_eq!(run(ovl.lookup(&rc, &root, "udir")), Err(Errno::ENOENT));
    assert_eq!(read_path_str(&ovl, &["udir2", "child"]), "c");
    let (_, parent_name) = run(ovl.parent(&rc, &udir)).unwrap().unwrap();
    assert_eq!(parent_name, "udir2");

    // Emptying and rmdir'ing `mdir`, then renaming `udir2` into `mdir`, marks it opaque so lower `a` stays hidden.
    run(ovl.unlink(&rc, &mdir_h, "a")).unwrap();
    run(ovl.unlink(&rc, &mdir_h, "u")).unwrap();
    run(ovl.rmdir(&rc, &root, "mdir")).unwrap();
    run(ovl.rename(&rc, &root, "udir2", &root, "mdir", RenameFlags::empty())).unwrap();
    let renamed_mdir = run(ovl.lookup(&rc, &root, "mdir")).unwrap().handle;
    assert_eq!(run(ovl.lookup(&rc, &renamed_mdir, "a")), Err(Errno::ENOENT));
    assert_eq!(read_path_str(&ovl, &["mdir", "child"]), "c");

    // Lower regular file rename with NOREPLACE over existing -> EEXIST.
    assert_eq!(
        run(ovl.rename(&rc, &root, "src", &root, "existing", RenameFlags::NOREPLACE)),
        Err(Errno::EEXIST)
    );
    assert_eq!(read_path_str(&ovl, &["src"]), "hello");
    assert_eq!(read_path_str(&ovl, &["existing"]), "stay");

    // Lower regular file rename copies up and leaves whiteout on `src`.
    run(ovl.rename(&rc, &root, "src", &root, "dst", RenameFlags::NOREPLACE)).unwrap();
    assert_eq!(run(ovl.lookup(&rc, &root, "src")), Err(Errno::ENOENT));
    assert_eq!(read_path_str(&ovl, &["dst"]), "hello");
    assert_eq!(read_path_str(&*base, &["src"]), "hello");

    // Hard link of lower file copies up and preserves shared inode across unlink.
    let ex = run(ovl.lookup(&rc, &root, "existing")).unwrap();
    let hl = run(ovl.link(&rc, &ex.handle, &root, "existing-hl")).unwrap();
    assert_eq!(ex.handle.node, hl.handle.node);
    run(ovl.unlink(&rc, &root, "existing")).unwrap();
    assert_eq!(run(ovl.lookup(&rc, &root, "existing")), Err(Errno::ENOENT));
    assert_eq!(read_path_str(&ovl, &["existing-hl"]), "stay");
}

#[test]
fn posix_permissions_and_sticky_bit_on_whiteout_and_setattr() {
    let rc = root_cred();
    let alice = user_cred(1000, 1000);
    let bob = user_cred(2000, 2000);

    let base = memfs("base");
    let root_dir = run(base.mkdir(&rc, &base.root(), "rootdir", 0o755))
        .unwrap()
        .handle;
    write_file(&*base, &root_dir, "f", 0o644, b"r");

    let alice_dir = run(base.mkdir(&rc, &base.root(), "alicedir", 0o755))
        .unwrap()
        .handle;
    run(base.setattr(
        &rc,
        &alice_dir,
        &SetAttr {
            uid: Some(1000),
            gid: Some(1000),
            ..SetAttr::default()
        },
    ))
    .unwrap();
    write_file(&*base, &alice_dir, "f", 0o644, b"a");

    let sticky = run(base.mkdir(&rc, &base.root(), "sticky", 0o1777))
        .unwrap()
        .handle;
    run(base.setattr(
        &rc,
        &sticky,
        &SetAttr {
            mode: Some(0o1777),
            ..SetAttr::default()
        },
    ))
    .unwrap();
    let af = write_file(&*base, &sticky, "alice-file", 0o644, b"mine");
    run(base.setattr(
        &rc,
        &af,
        &SetAttr {
            uid: Some(1000),
            gid: Some(1000),
            ..SetAttr::default()
        },
    ))
    .unwrap();

    let (ufs, upper) = make_upper("u");
    let upper_root = upper.upper_root.clone();
    let ovl = OverlayFs::new_rw(
        vec![make_layer(&base, base.root(), "base")],
        upper,
        OverlayConfig {
            allow_volatile_upper: true,
            ..OverlayConfig::default()
        },
    )
    .unwrap();

    let ovl_root_dir = run(ovl.lookup(&rc, &ovl.root(), "rootdir")).unwrap().handle;
    let ovl_alice_dir = run(ovl.lookup(&rc, &ovl.root(), "alicedir")).unwrap().handle;
    let ovl_sticky = run(ovl.lookup(&rc, &ovl.root(), "sticky")).unwrap().handle;

    // Alice cannot unlink inside root's 0755 dir -> EACCES (no upper copy-up!).
    assert_eq!(run(ovl.unlink(&alice, &ovl_root_dir, "f")), Err(Errno::EACCES));
    assert_eq!(
        run(ufs.lookup(&rc, &upper_root, "rootdir")),
        Err(Errno::ENOENT)
    );

    // Bob cannot chmod Alice's file -> EPERM (no spurious copy-up!).
    let ovl_af = run(ovl.lookup(&bob, &ovl_sticky, "alice-file")).unwrap().handle;
    assert_eq!(
        run(ovl.setattr(
            &bob,
            &ovl_af,
            &SetAttr {
                mode: Some(0o666),
                ..SetAttr::default()
            }
        )),
        Err(Errno::EPERM)
    );
    assert_eq!(
        run(ovl.setxattr(&bob, &ovl_af, "user.evil", b"1", XattrFlags::empty())),
        Err(Errno::EACCES)
    );
    assert_eq!(
        run(ufs.lookup(&rc, &upper_root, "sticky")),
        Err(Errno::ENOENT)
    );

    // Bob cannot unlink Alice's file inside sticky dir -> EPERM.
    assert_eq!(
        run(ovl.unlink(&bob, &ovl_sticky, "alice-file")),
        Err(Errno::EPERM)
    );

    // Alice CAN unlink inside her own writable 0755 dir (internal Cred::root() whiteout).
    run(ovl.unlink(&alice, &ovl_alice_dir, "f")).unwrap();
    assert_eq!(run(ovl.lookup(&alice, &ovl_alice_dir, "f")), Err(Errno::ENOENT));

    // Alice CAN unlink her own file inside sticky dir, and re-create over the root-owned `0:0` whiteout!
    run(ovl.unlink(&alice, &ovl_sticky, "alice-file")).unwrap();
    assert_eq!(
        run(ovl.lookup(&alice, &ovl_sticky, "alice-file")),
        Err(Errno::ENOENT)
    );
    let mut copts = OpenOptions::new();
    copts.write(true).create_new(true);
    let (recreated, ropen) =
        run(ovl.create(&alice, &ovl_sticky, "alice-file", 0o600, &copts)).unwrap();
    assert_eq!(recreated.metadata.uid, 1000);
    assert_eq!(recreated.metadata.mode & 0o777, 0o600);
    run(ovl.write_at(&ropen, b"reborn", WriteAt::Offset(0))).unwrap();
    run(ovl.release(&ropen)).unwrap();
    assert_eq!(read_path_str(&ovl, &["sticky", "alice-file"]), "reborn");
}

#[test]
fn parse_overlay_mount_options_valid_and_negative_cases() {
    let ro = parse_overlay_mount_options("lowerdir=/ext/90:/ext/10:/base").unwrap();
    assert_eq!(ro.lowerdirs, vec!["/ext/90", "/ext/10", "/base"]);
    assert_eq!(ro.upperdir, None);
    assert_eq!(ro.workdir, None);
    assert!(ro.locked_base_paths.is_empty());

    let rw = parse_overlay_mount_options("lowerdir=/,upperdir=/run/u,workdir=/run/w").unwrap();
    assert_eq!(rw.lowerdirs, vec!["/"]);
    assert_eq!(rw.upperdir.as_deref(), Some("/run/u"));
    assert_eq!(rw.workdir.as_deref(), Some("/run/w"));

    // Sibling prefix like `/run/u` vs `/run/u2` is NOT an overlap.
    assert!(parse_overlay_mount_options("lowerdir=/a,upperdir=/run/u,workdir=/run/u2").is_ok());

    for bad in [
        "",
        "upperdir=/u,workdir=/w",
        "lowerdir=",
        "lowerdir=:",
        "lowerdir=/a:",
        "lowerdir=:/a",
        "lowerdir=/a::/b",
        "lowerdir=rel/path",
        "lowerdir=/a/../b",
        "lowerdir=/a/./b",
        "lowerdir=/a//b",
        "lowerdir=/a,upperdir=/u",
        "lowerdir=/a,workdir=/w",
        "lowerdir=/a,upperdir=/u,workdir=/u",
        "lowerdir=/a,upperdir=/u,workdir=/u/work",
        "lowerdir=/a,upperdir=/w/upper,workdir=/w",
        "lowerdir=/a,unknown=1",
        "lowerdir=/a,ro",
        "lowerdir=/a,lowerdir=/b",
        "lowerdir=/a,upperdir=/u1,upperdir=/u2,workdir=/w",
        "lowerdir=/a,,upperdir=/u,workdir=/w",
        "lowerdir=/a\nb",
        "lowerdir=/a\0b",
        "lowerdir=/a\tb",
        "lowerdir=/a\x7fb",
    ] {
        assert_eq!(
            parse_overlay_mount_options(bad),
            Err(Errno::EINVAL),
            "expected EINVAL for {bad:?}"
        );
    }

    // 65 lowerdirs rejected.
    let too_many = (0..=MAX_OVERLAY_LOWERS)
        .map(|i| format!("/l{i}"))
        .collect::<Vec<_>>()
        .join(":");
    assert_eq!(
        parse_overlay_mount_options(&format!("lowerdir={too_many}")),
        Err(Errno::EINVAL)
    );

    // Default locked base paths normalize redundant slashes / `.` / `..`.
    assert!(default_locked_base_paths_for_target("/etc").contains(&"/os-release".to_string()));
    assert!(default_locked_base_paths_for_target("/./etc/").contains(&"/os-release".to_string()));
    assert!(default_locked_base_paths_for_target("/").contains(&"/etc/os-release".to_string()));
    assert!(default_locked_base_paths_for_target("/mnt/custom").is_empty());
}

#[test]
fn vfs_mount_overlay_from_options_pins_no_symlinks_tmpfs_only_and_locked_ro() {
    let vfs = boot_vfs_with_root();
    for dir in [
        "/base",
        "/ext",
        "/run",
        "/mnt",
        "/mnt/ro",
        "/mnt/rw",
        "/etc",
        "/ram",
    ] {
        run(vfs.mkdirat(1, StartAnchor::Root, dir, 0o755)).unwrap();
    }

    // Mount separate tmpfs on `/base`, `/ext`, `/run` so we can verify MountPin EBUSY guards,
    // and a `ramfs` on `/ram` to verify RW upper rejects non-TmpFs!
    run(vfs.mount(1, "tmpfs", "/base", Some("tmpfs"), 0, None)).unwrap();
    run(vfs.mount(1, "tmpfs", "/ext", Some("tmpfs"), 0, None)).unwrap();
    run(vfs.mount(1, "tmpfs", "/run", Some("tmpfs"), 0, None)).unwrap();
    run(vfs.mount(1, "ramfs", "/ram", Some("ramfs"), 0, None)).unwrap();
    run(vfs.mkdirat(1, StartAnchor::Root, "/run/upper", 0o755)).unwrap();
    run(vfs.mkdirat(1, StartAnchor::Root, "/run/work", 0o755)).unwrap();
    run(vfs.mkdirat(1, StartAnchor::Root, "/ram/upper", 0o755)).unwrap();
    run(vfs.mkdirat(1, StartAnchor::Root, "/ram/work", 0o755)).unwrap();

    // Seed files via Vfs.
    let f_base = run(vfs.openat(
        1,
        StartAnchor::Root,
        "/base/os-release",
        O_WRONLY | O_CREAT | O_TRUNC,
        0o644,
    ))
    .unwrap();
    run(vfs.write(1, f_base, b"BASE")).unwrap();
    run(vfs.close(1, f_base)).unwrap();

    let f_ext = run(vfs.openat(
        1,
        StartAnchor::Root,
        "/ext/os-release",
        O_WRONLY | O_CREAT | O_TRUNC,
        0o644,
    ))
    .unwrap();
    run(vfs.write(1, f_ext, b"SPOOF")).unwrap();
    run(vfs.close(1, f_ext)).unwrap();

    let f_ext2 = run(vfs.openat(
        1,
        StartAnchor::Root,
        "/ext/ext.conf",
        O_WRONLY | O_CREAT | O_TRUNC,
        0o644,
    ))
    .unwrap();
    run(vfs.write(1, f_ext2, b"EXT")).unwrap();
    run(vfs.close(1, f_ext2)).unwrap();

    // Symlink in lowerdir/upperdir/workdir/target is refused (no symlink following!).
    run(vfs.symlinkat(1, "/base", StartAnchor::Root, "/sym-base")).unwrap();
    run(vfs.symlinkat(1, "/run/upper", StartAnchor::Root, "/sym-upper")).unwrap();
    run(vfs.symlinkat(1, "/run/work", StartAnchor::Root, "/sym-work")).unwrap();
    assert!(
        run(vfs.mount_overlay_from_options(1, "/mnt/ro", 0, "lowerdir=/sym-base")).is_err()
    );
    assert!(
        run(vfs.mount_overlay_from_options(1, "/sym-base", 0, "lowerdir=/base")).is_err()
    );
    assert!(
        run(vfs.mount_overlay_from_options(
            1,
            "/mnt/rw",
            0,
            "lowerdir=/base,upperdir=/sym-upper,workdir=/run/work"
        ))
        .is_err()
    );
    assert!(
        run(vfs.mount_overlay_from_options(
            1,
            "/mnt/rw",
            0,
            "lowerdir=/base,upperdir=/run/upper,workdir=/sym-work"
        ))
        .is_err()
    );

    // Read-only tmpfs upperdir rejected with EROFS.
    run(vfs.mkdirat(1, StartAnchor::Root, "/rotmp", 0o755)).unwrap();
    run(vfs.mount(1, "tmpfs", "/rotmp", Some("tmpfs"), 0, None)).unwrap();
    run(vfs.mkdirat(1, StartAnchor::Root, "/rotmp/u", 0o755)).unwrap();
    run(vfs.mkdirat(1, StartAnchor::Root, "/rotmp/w", 0o755)).unwrap();
    run(vfs.mount(
        1,
        "",
        "/rotmp",
        None,
        mount_flags::MS_REMOUNT | mount_flags::MS_RDONLY,
        None,
    ))
    .unwrap();
    assert_eq!(
        run(vfs.mount_overlay_from_options(
            1,
            "/mnt/rw",
            0,
            "lowerdir=/base,upperdir=/rotmp/u,workdir=/rotmp/w"
        )),
        Err(Errno::EROFS)
    );
    run(vfs.umount2(1, "/rotmp", 0)).unwrap();

    // Unprivileged caller rejected with EPERM.
    vfs.fork_process(1, 2, 0).unwrap();
    vfs.set_cred(2, user_cred(1000, 1000)).unwrap();
    assert_eq!(
        run(vfs.mount_overlay_from_options(2, "/mnt/ro", 0, "lowerdir=/base")),
        Err(Errno::EPERM)
    );

    // Non-tmpfs upperdir (`ramfs`) rejected with EINVAL.
    assert_eq!(
        run(vfs.mount_overlay_from_options(
            1,
            "/mnt/rw",
            0,
            "lowerdir=/base,upperdir=/ram/upper,workdir=/ram/work"
        )),
        Err(Errno::EINVAL)
    );

    // Cross-filesystem upperdir/workdir rejected with EINVAL.
    run(vfs.mkdirat(1, StartAnchor::Root, "/ext/work", 0o755)).unwrap();
    assert_eq!(
        run(vfs.mount_overlay_from_options(
            1,
            "/mnt/rw",
            0,
            "lowerdir=/base,upperdir=/run/upper,workdir=/ext/work"
        )),
        Err(Errno::EINVAL)
    );

    // Mount RO overlay on `/mnt/ro`: locked MS_RDONLY rejects MS_REMOUNT rw and writes.
    run(vfs.mount_overlay_from_options(1, "/mnt/ro", 0, "lowerdir=/ext:/base")).unwrap();
    assert_eq!(
        run(vfs.mount(1, "", "/mnt/ro", None, mount_flags::MS_REMOUNT, None)),
        Err(Errno::EPERM)
    );
    assert_eq!(
        run(vfs.openat(
            1,
            StartAnchor::Root,
            "/mnt/ro/new",
            O_WRONLY | O_CREAT,
            0o644
        )),
        Err(Errno::EROFS)
    );

    // Backing `/base` and `/ext` mounts are pinned (EBUSY on umount while overlay mounted).
    assert_eq!(run(vfs.umount2(1, "/base", 0)), Err(Errno::EBUSY));
    assert_eq!(run(vfs.umount2(1, "/ext", 0)), Err(Errno::EBUSY));

    // Mount RW overlay on `/etc`: automatically locks `/os-release` from base!
    run(vfs.mount_overlay_from_options(
        1,
        "/etc",
        0,
        "lowerdir=/ext:/base,upperdir=/run/upper,workdir=/run/work",
    ))
    .unwrap();
    let fd_osr = run(vfs.openat(1, StartAnchor::Root, "/etc/os-release", O_RDONLY, 0)).unwrap();
    let mut buf = [0u8; 16];
    let n = run(vfs.read(1, fd_osr, &mut buf)).unwrap();
    assert_eq!(&buf[..n], b"BASE");
    run(vfs.close(1, fd_osr)).unwrap();
    assert_eq!(
        run(vfs.openat(1, StartAnchor::Root, "/etc/os-release", O_WRONLY, 0)),
        Err(Errno::EROFS)
    );
    // Writable `/etc/volatile.conf` succeeds.
    let fd_vol = run(vfs.openat(
        1,
        StartAnchor::Root,
        "/etc/volatile.conf",
        O_WRONLY | O_CREAT,
        0o644,
    ))
    .unwrap();
    run(vfs.write(1, fd_vol, b"VOL")).unwrap();
    run(vfs.close(1, fd_vol)).unwrap();

    // Unmount overlays -> release guards drop -> backing mounts can now be unmounted!
    run(vfs.umount2(1, "/etc", 0)).unwrap();
    run(vfs.umount2(1, "/mnt/ro", 0)).unwrap();
    run(vfs.umount2(1, "/base", 0)).unwrap();
    run(vfs.umount2(1, "/ext", 0)).unwrap();
    run(vfs.umount2(1, "/run", 0)).unwrap();
}

#[test]
fn devtmpfs_seeds_ext_ctl_and_homed_ctl_0644() {
    let dev = DevTmpFs::new(
        FsId("devtmpfs:phase4".into()),
        1,
        Box::new(|| (1_700_000_000, 0)),
        DefaultDeviceBackend,
    );
    let rc = root_cred();
    let user = user_cred(1000, 1000);
    let root = dev.root();

    for name in ["ext-ctl", "homed-ctl"] {
        let entry = run(dev.lookup(&rc, &root, name))
            .unwrap_or_else(|e| panic!("{name} not seeded: {e:?}"));
        let meta = run(dev.metadata(&rc, &entry.handle)).unwrap();
        assert_eq!(meta.file_type, FileType::CharDevice);
        assert_eq!(meta.rdev.as_deref(), Some(name));
        assert_eq!(meta.uid, 0);
        assert_eq!(meta.gid, 0);
        assert_eq!(meta.mode & 0o777, 0o644);

        // Non-root may open read-only, must not open read-write.
        let u_ro = run(dev.open(
            &user,
            &entry.handle,
            &OpenOptions::from_flags(O_RDONLY).unwrap(),
        ))
        .unwrap();
        run(dev.release(&u_ro)).unwrap();
        assert_eq!(
            run(dev.open(
                &user,
                &entry.handle,
                &OpenOptions::from_flags(O_RDWR).unwrap(),
            )),
            Err(Errno::EACCES)
        );
        // Root may open read-write.
        let r_rw = run(dev.open(
            &rc,
            &entry.handle,
            &OpenOptions::from_flags(O_RDWR).unwrap(),
        ))
        .unwrap();
        run(dev.release(&r_rw)).unwrap();
    }
}
