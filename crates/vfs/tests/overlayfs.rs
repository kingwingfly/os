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

    // Default locked base paths normalize redundant slashes / `.` / `..` and match both
    // Stage 2 (`/`, `/etc`, `/usr`, `/usr/lib`) and Stage 1 (`/sysroot`, `/sysroot/etc`,
    // `/sysroot/usr`, `/sysroot/usr/lib`) targets (B6).
    for etc_target in ["/etc", "/./etc/", "/sysroot/etc", "/sysroot/./etc/"] {
        let locked = default_locked_base_paths_for_target(etc_target);
        for p in ["/os-release", "/initrd-release", "/os-trust", "/os/homed-keys"] {
            assert!(
                locked.contains(&p.to_string()),
                "{etc_target} must lock {p}, got {locked:?}"
            );
        }
    }
    for usr_target in ["/usr", "/sysroot/usr"] {
        let locked = default_locked_base_paths_for_target(usr_target);
        assert!(locked.contains(&"/lib/os-release".to_string()));
        assert!(locked.contains(&"/lib/initrd-release".to_string()));
    }
    for usr_lib_target in ["/usr/lib", "/sysroot/usr/lib"] {
        let locked = default_locked_base_paths_for_target(usr_lib_target);
        assert!(locked.contains(&"/os-release".to_string()));
        assert!(locked.contains(&"/initrd-release".to_string()));
    }
    for root_target in ["/", "/sysroot"] {
        let locked = default_locked_base_paths_for_target(root_target);
        for p in [
            "/etc/os-release",
            "/usr/lib/os-release",
            "/etc/initrd-release",
            "/usr/lib/initrd-release",
            "/etc/os-trust",
            "/etc/os/homed-keys",
        ] {
            assert!(
                locked.contains(&p.to_string()),
                "{root_target} must lock {p}, got {locked:?}"
            );
        }
    }
    assert!(default_locked_base_paths_for_target("/mnt/custom").is_empty());
}

#[test]
fn vfs_mount_overlay_from_options_pins_no_symlinks_tmpfs_only_and_locked_ro() {
    let vfs = boot_vfs_with_root();
    assert!(!vfs.volatile_overlay_allowed());
    vfs.set_volatile_overlay_allowed(true);
    assert!(vfs.volatile_overlay_allowed());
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

    // R3-B1: Attempting to mount an overlay onto `/etc` with a spoofed bottom layer (`/base` != `/etc`)
    // MUST fail with `EPERM`, even in volatile mode!
    assert_eq!(
        run(vfs.mount_overlay_from_options(
            1,
            "/etc",
            0,
            "lowerdir=/ext:/base,upperdir=/run/upper,workdir=/run/work",
        )),
        Err(Errno::EPERM)
    );

    // Seed true base `/etc/os-release` and mount RW overlay on `/etc` keeping `/etc` as bottom lowerdir:
    // automatically locks `/os-release` from the true underlying `/etc` (ignoring `/ext/os-release`)!
    let f_etc_osr = run(vfs.openat(
        1,
        StartAnchor::Root,
        "/etc/os-release",
        O_WRONLY | O_CREAT | O_TRUNC,
        0o644,
    ))
    .unwrap();
    run(vfs.write(1, f_etc_osr, b"BASE")).unwrap();
    run(vfs.close(1, f_etc_osr)).unwrap();

    run(vfs.mount_overlay_from_options(
        1,
        "/etc",
        0,
        "lowerdir=/ext:/etc,upperdir=/run/upper,workdir=/run/work",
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

    // /dev/ext-ctl stays 0o644 (non-root RO only; RW EACCES).
    let ext_entry = run(dev.lookup(&rc, &root, "ext-ctl")).expect("ext-ctl seeded");
    let ext_meta = run(dev.metadata(&rc, &ext_entry.handle)).unwrap();
    assert_eq!(ext_meta.file_type, FileType::CharDevice);
    assert_eq!(ext_meta.rdev.as_deref(), Some("ext-ctl"));
    assert_eq!(ext_meta.uid, 0);
    assert_eq!(ext_meta.gid, 0);
    assert_eq!(ext_meta.mode & 0o777, 0o644);
    let u_ext_ro = run(dev.open(
        &user,
        &ext_entry.handle,
        &OpenOptions::from_flags(O_RDONLY).unwrap(),
    ))
    .unwrap();
    run(dev.release(&u_ext_ro)).unwrap();
    assert_eq!(
        run(dev.open(
            &user,
            &ext_entry.handle,
            &OpenOptions::from_flags(O_RDWR).unwrap(),
        )),
        Err(Errno::EACCES)
    );
    let r_ext_rw = run(dev.open(
        &rc,
        &ext_entry.handle,
        &OpenOptions::from_flags(O_RDWR).unwrap(),
    ))
    .unwrap();
    run(dev.release(&r_ext_rw)).unwrap();

    // R2-H2: /dev/homed-ctl is 0o644 matching /dev/ext-ctl (non-root RO only; admin mutations
    // including HOMED_IOC_PASSWD are strictly uid == 0).
    let homed_entry = run(dev.lookup(&rc, &root, "homed-ctl")).expect("homed-ctl seeded");
    let homed_meta = run(dev.metadata(&rc, &homed_entry.handle)).unwrap();
    assert_eq!(homed_meta.file_type, FileType::CharDevice);
    assert_eq!(homed_meta.rdev.as_deref(), Some("homed-ctl"));
    assert_eq!(homed_meta.uid, 0);
    assert_eq!(homed_meta.gid, 0);
    assert_eq!(homed_meta.mode & 0o777, 0o644);
    let u_homed_ro = run(dev.open(
        &user,
        &homed_entry.handle,
        &OpenOptions::from_flags(O_RDONLY).unwrap(),
    ))
    .unwrap();
    run(dev.release(&u_homed_ro)).unwrap();
    assert_eq!(
        run(dev.open(
            &user,
            &homed_entry.handle,
            &OpenOptions::from_flags(O_RDWR).unwrap(),
        )),
        Err(Errno::EACCES)
    );
    let r_homed_rw = run(dev.open(
        &rc,
        &homed_entry.handle,
        &OpenOptions::from_flags(O_RDWR).unwrap(),
    ))
    .unwrap();
    run(dev.release(&r_homed_rw)).unwrap();
}

#[test]
fn mkdir_on_ro_parent_returns_eexist_before_erofs_matching_posix() {
    let vfs = boot_vfs_with_root();
    run(vfs.mkdirat(1, StartAnchor::Root, "/run", 0o755)).unwrap();
    run(vfs.mkdirat(1, StartAnchor::Root, "/root", 0o700)).unwrap();
    let fd = run(vfs.openat(
        1,
        StartAnchor::Root,
        "/existing-file",
        O_CREAT | O_WRONLY | O_TRUNC,
        0o644,
    ))
    .unwrap();
    run(vfs.close(1, fd)).unwrap();
    run(vfs.symlinkat(1, "/missing-target", StartAnchor::Root, "/dangling-sym")).unwrap();

    // Remount `/` strictly read-only.
    run(vfs.mount(
        1,
        "",
        "/",
        None,
        mount_flags::MS_REMOUNT | mount_flags::MS_RDONLY,
        None,
    ))
    .unwrap();

    // Existing directories (including mountpoints like `/run`, `/root`), regular files, and
    // symlinks on a RO parent MUST return EEXIST (POSIX/Linux), NOT EROFS!
    assert_eq!(
        run(vfs.mkdirat(1, StartAnchor::Root, "/run", 0o755)),
        Err(Errno::EEXIST)
    );
    assert_eq!(
        run(vfs.mkdirat(1, StartAnchor::Root, "/root", 0o700)),
        Err(Errno::EEXIST)
    );
    assert_eq!(
        run(vfs.mkdirat(1, StartAnchor::Root, "/existing-file", 0o755)),
        Err(Errno::EEXIST)
    );
    assert_eq!(
        run(vfs.mkdirat(1, StartAnchor::Root, "/dangling-sym", 0o755)),
        Err(Errno::EEXIST)
    );
    // Creating a genuinely new directory on RO `/` MUST still return EROFS!
    assert_eq!(
        run(vfs.mkdirat(1, StartAnchor::Root, "/new-dir-on-ro", 0o755)),
        Err(Errno::EROFS)
    );
}

#[test]
fn mount_overlay_canonicalizes_relative_targets_and_locks_sysroot_etc_and_usr() {
    let vfs = boot_vfs_with_root();
    vfs.set_volatile_overlay_allowed(true);
    for dir in [
        "/base_etc",
        "/base_usr",
        "/base_usr/lib",
        "/run",
        "/tmp",
        "/etc",
        "/etc/os",
        "/etc/os/homed-keys",
        "/usr",
        "/usr/lib",
        "/sysroot",
        "/sysroot/etc",
        "/sysroot/etc/os",
        "/sysroot/etc/os/homed-keys",
        "/sysroot/usr",
        "/sysroot/usr/lib",
    ] {
        run(vfs.mkdirat(1, StartAnchor::Root, dir, 0o755)).unwrap();
    }
    run(vfs.mount(1, "tmpfs", "/run", Some("tmpfs"), 0, None)).unwrap();
    for dir in [
        "/run/u1",
        "/run/w1",
        "/run/u2",
        "/run/w2",
        "/run/u3",
        "/run/w3",
        "/run/u4",
        "/run/w4",
    ] {
        run(vfs.mkdirat(1, StartAnchor::Root, dir, 0o755)).unwrap();
    }
    for (path, body) in [
        ("/etc/os-release", b"ID=os\n" as &[u8]),
        ("/etc/initrd-release", b"INITRD=1\n"),
        ("/etc/os-trust", b"TRUST=1\n"),
        ("/etc/mutable.conf", b"v=1\n"),
        ("/etc/os/homed-keys/local.json", b"{}"),
        ("/sysroot/etc/os-release", b"ID=os\n"),
        ("/sysroot/etc/initrd-release", b"INITRD=1\n"),
        ("/sysroot/etc/os-trust", b"TRUST=1\n"),
        ("/sysroot/etc/mutable.conf", b"v=1\n"),
        ("/sysroot/etc/os/homed-keys/local.json", b"{}"),
        ("/sysroot/usr/lib/os-release", b"USR_OS=1\n"),
        ("/sysroot/usr/lib/initrd-release", b"USR_INITRD=1\n"),
        ("/base_etc/os-release", b"ID=fake\n"),
        ("/base_usr/lib/os-release", b"USR_FAKE=1\n"),
    ] {
        let fd = run(vfs.openat(
            1,
            StartAnchor::Root,
            path,
            O_CREAT | O_WRONLY | O_TRUNC,
            0o644,
        ))
        .unwrap();
        run(vfs.write(1, fd, body)).unwrap();
        run(vfs.close(1, fd)).unwrap();
    }

    // 1. Relative target `"."` from `cwd = /etc`: mismatched bottom `/base_etc` MUST fail EPERM,
    //    while matching bottom `/etc` succeeds and locks `/etc` protected base paths!
    run(vfs.chdir(1, "/etc")).unwrap();
    assert_eq!(
        run(vfs.mount_overlay_from_options(
            1,
            ".",
            0,
            "lowerdir=/base_etc,upperdir=/run/u1,workdir=/run/w1",
        )),
        Err(Errno::EPERM)
    );
    run(vfs.mount_overlay_from_options(
        1,
        ".",
        0,
        "lowerdir=/etc,upperdir=/run/u1,workdir=/run/w1",
    ))
    .unwrap();
    for locked in [
        "/etc/os-release",
        "/etc/initrd-release",
        "/etc/os-trust",
        "/etc/os/homed-keys/local.json",
    ] {
        assert_eq!(
            run(vfs.openat(1, StartAnchor::Root, locked, O_RDWR, 0)),
            Err(Errno::EROFS),
            "relative '.' mount at /etc must lock {locked}"
        );
        assert_eq!(
            run(vfs.unlinkat(1, StartAnchor::Root, locked, false)),
            Err(Errno::EROFS),
            "relative '.' mount at /etc must refuse unlink {locked}"
        );
    }
    // Mutable file in `/etc` stays writable.
    let mfd = run(vfs.openat(1, StartAnchor::Root, "/etc/mutable.conf", O_RDWR, 0)).unwrap();
    run(vfs.close(1, mfd)).unwrap();
    run(vfs.chdir(1, "/")).unwrap();
    run(vfs.umount2(1, "/etc", 0)).unwrap();

    // 2. Relative target `"../etc"` from `cwd = /tmp` MUST lock `/etc` protected base paths!
    run(vfs.chdir(1, "/tmp")).unwrap();
    assert_eq!(
        run(vfs.mount_overlay_from_options(
            1,
            "../etc",
            0,
            "lowerdir=/base_etc,upperdir=/run/u2,workdir=/run/w2",
        )),
        Err(Errno::EPERM)
    );
    run(vfs.mount_overlay_from_options(
        1,
        "../etc",
        0,
        "lowerdir=/etc,upperdir=/run/u2,workdir=/run/w2",
    ))
    .unwrap();
    assert_eq!(
        run(vfs.openat(1, StartAnchor::Root, "/etc/os-release", O_RDWR, 0)),
        Err(Errno::EROFS)
    );
    assert_eq!(
        run(vfs.openat(1, StartAnchor::Root, "/etc/os-trust", O_RDWR, 0)),
        Err(Errno::EROFS)
    );
    run(vfs.chdir(1, "/")).unwrap();
    run(vfs.umount2(1, "/etc", 0)).unwrap();

    // 3. Stage 1 `/sysroot/etc` mount (both absolute and relative) MUST require bottom `/sysroot/etc`
    //    and lock protected base paths!
    assert_eq!(
        run(vfs.mount_overlay_from_options(
            1,
            "/sysroot/etc",
            0,
            "lowerdir=/base_etc,upperdir=/run/u3,workdir=/run/w3",
        )),
        Err(Errno::EPERM)
    );
    run(vfs.mount_overlay_from_options(
        1,
        "/sysroot/etc",
        0,
        "lowerdir=/sysroot/etc,upperdir=/run/u3,workdir=/run/w3",
    ))
    .unwrap();
    for locked in [
        "/sysroot/etc/os-release",
        "/sysroot/etc/initrd-release",
        "/sysroot/etc/os-trust",
        "/sysroot/etc/os/homed-keys/local.json",
    ] {
        assert_eq!(
            run(vfs.openat(1, StartAnchor::Root, locked, O_RDWR, 0)),
            Err(Errno::EROFS),
            "/sysroot/etc overlay must lock {locked}"
        );
    }
    run(vfs.umount2(1, "/sysroot/etc", 0)).unwrap();

    // 4. Relative target `"usr"` from `cwd = /sysroot` MUST require bottom `/sysroot/usr`
    //    and lock `/lib/os-release` and `/lib/initrd-release`!
    run(vfs.chdir(1, "/sysroot")).unwrap();
    assert_eq!(
        run(vfs.mount_overlay_from_options(
            1,
            "usr",
            0,
            "lowerdir=/base_usr,upperdir=/run/u4,workdir=/run/w4",
        )),
        Err(Errno::EPERM)
    );
    run(vfs.mount_overlay_from_options(
        1,
        "usr",
        0,
        "lowerdir=/sysroot/usr,upperdir=/run/u4,workdir=/run/w4",
    ))
    .unwrap();
    assert_eq!(
        run(vfs.openat(1, StartAnchor::Root, "/sysroot/usr/lib/os-release", O_RDWR, 0)),
        Err(Errno::EROFS)
    );
    assert_eq!(
        run(vfs.openat(
            1,
            StartAnchor::Root,
            "/sysroot/usr/lib/initrd-release",
            O_RDWR,
            0
        )),
        Err(Errno::EROFS)
    );
    run(vfs.chdir(1, "/")).unwrap();
    run(vfs.umount2(1, "/sysroot/usr", 0)).unwrap();
}

#[test]
fn lower_layer_hardlinks_coherent_across_copy_up_unlink_and_rename() {
    let rc = root_cred();

    // Case 1: lookup("a") then lookup("b"), copy-up & mutate "b", then unlink("a") ->
    // "b" MUST retain mutated data without ESTALE/data loss, and upper/a must not leak!
    {
        let base = memfs("hl-base-1");
        let (ufs, upper) = make_upper("hl-u-1");
        let upper_root = upper.upper_root.clone();
        let a_h = write_file(&*base, &base.root(), "a", 0o644, b"lower-orig");
        run(base.link(&rc, &a_h, &base.root(), "b")).unwrap();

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
        let _ea = run(ovl.lookup(&rc, &root, "a")).unwrap();
        let eb = run(ovl.lookup(&rc, &root, "b")).unwrap();

        let b_fd = run(ovl.open(&rc, &eb.handle, &OpenOptions::from_flags(O_RDWR).unwrap())).unwrap();
        run(ovl.set_len(&b_fd, 0)).unwrap();
        run(ovl.write_at(&b_fd, b"mutated-b", WriteAt::Offset(0))).unwrap();
        run(ovl.release(&b_fd)).unwrap();

        // Copy-up of "b" must materialize `upper/b`, NOT `upper/a`.
        assert!(run(ufs.lookup(&rc, &upper_root, "b")).is_ok());
        assert_eq!(run(ufs.lookup(&rc, &upper_root, "a")), Err(Errno::ENOENT));

        run(ovl.unlink(&rc, &root, "a")).unwrap();
        assert_eq!(run(ovl.lookup(&rc, &root, "a")), Err(Errno::ENOENT));
        assert_eq!(read_path_str(&ovl, &["b"]), "mutated-b");
        assert_eq!(read_all(&ovl, &rc, &eb.handle), b"mutated-b");
    }

    // Case 2: lookup("a") then lookup("b"), copy-up & mutate "a", then unlink("a") ->
    // "b" MUST still read "lower-orig" cleanly without ESTALE!
    {
        let base = memfs("hl-base-2");
        let (_ufs, upper) = make_upper("hl-u-2");
        let a_h = write_file(&*base, &base.root(), "a", 0o644, b"lower-orig");
        run(base.link(&rc, &a_h, &base.root(), "b")).unwrap();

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
        let ea = run(ovl.lookup(&rc, &root, "a")).unwrap();
        let eb = run(ovl.lookup(&rc, &root, "b")).unwrap();

        let a_fd = run(ovl.open(&rc, &ea.handle, &OpenOptions::from_flags(O_RDWR).unwrap())).unwrap();
        run(ovl.write_at(&a_fd, b"mutated-a", WriteAt::Offset(0))).unwrap();
        run(ovl.release(&a_fd)).unwrap();

        run(ovl.unlink(&rc, &root, "a")).unwrap();
        assert_eq!(run(ovl.lookup(&rc, &root, "a")), Err(Errno::ENOENT));
        assert_eq!(read_path_str(&ovl, &["b"]), "lower-orig");
        assert_eq!(read_all(&ovl, &rc, &eb.handle), b"lower-orig");
    }

    // Case 3: lookup("a") then lookup("b"), rename("b", "c") ->
    // MUST succeed (NO ENOENT!), NOT leak `upper/a`, and preserve both "a" and "c"!
    {
        let base = memfs("hl-base-3");
        let (ufs, upper) = make_upper("hl-u-3");
        let upper_root = upper.upper_root.clone();
        let a_h = write_file(&*base, &base.root(), "a", 0o644, b"lower-orig");
        run(base.link(&rc, &a_h, &base.root(), "b")).unwrap();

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
        let _ea = run(ovl.lookup(&rc, &root, "a")).unwrap();
        let _eb = run(ovl.lookup(&rc, &root, "b")).unwrap();

        run(ovl.rename(&rc, &root, "b", &root, "c", RenameFlags::empty())).unwrap();
        assert_eq!(run(ovl.lookup(&rc, &root, "b")), Err(Errno::ENOENT));
        assert_eq!(read_path_str(&ovl, &["c"]), "lower-orig");
        assert_eq!(read_path_str(&ovl, &["a"]), "lower-orig");
        assert_eq!(run(ufs.lookup(&rc, &upper_root, "a")), Err(Errno::ENOENT));
        assert!(run(ufs.lookup(&rc, &upper_root, "c")).is_ok());
    }

    // Case 4: copy-up "a" BEFORE ever looking up "b", then unlink("a") and rename("b", "d").
    {
        let base = memfs("hl-base-4");
        let (_ufs, upper) = make_upper("hl-u-4");
        let a_h = write_file(&*base, &base.root(), "a", 0o644, b"lower-orig");
        run(base.link(&rc, &a_h, &base.root(), "b")).unwrap();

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
        let ea = run(ovl.lookup(&rc, &root, "a")).unwrap();
        let a_fd = run(ovl.open(&rc, &ea.handle, &OpenOptions::from_flags(O_RDWR).unwrap())).unwrap();
        run(ovl.write_at(&a_fd, b"changed-a", WriteAt::Offset(0))).unwrap();
        run(ovl.release(&a_fd)).unwrap();

        run(ovl.unlink(&rc, &root, "a")).unwrap();
        assert_eq!(read_path_str(&ovl, &["b"]), "lower-orig");
        run(ovl.rename(&rc, &root, "b", &root, "d", RenameFlags::empty())).unwrap();
        assert_eq!(run(ovl.lookup(&rc, &root, "b")), Err(Errno::ENOENT));
        assert_eq!(read_path_str(&ovl, &["d"]), "lower-orig");
    }
}

#[test]
fn oci_whiteout_creation_failures_never_resurrect_deleted_lower_files() {
    use abi::contract::FsCapabilities;
    use abi::fs::{Conflict, DirEntry, Entry, Metadata, OpenRef, StatFs, Walked, Written};
    use os_vfs::BoxFuture;
    use std::cell::Cell;

    struct FailCreateFs {
        inner: Rc<MemFs>,
        fail_mutations: Cell<bool>,
    }

    impl Filesystem for FailCreateFs {
        fn id(&self) -> &FsId { self.inner.id() }
        fn capabilities(&self) -> FsCapabilities { self.inner.capabilities() }
        fn root(&self) -> Handle { self.inner.root() }
        fn lookup<'a>(&'a self, c: &'a Cred, d: &'a Handle, n: &'a str) -> BoxFuture<'a, Entry> {
            self.inner.lookup(c, d, n)
        }
        fn walk<'a>(&'a self, c: &'a Cred, d: &'a Handle, ns: &'a [String]) -> BoxFuture<'a, Walked> {
            self.inner.walk(c, d, ns)
        }
        fn parent<'a>(&'a self, c: &'a Cred, h: &'a Handle) -> BoxFuture<'a, Option<(Entry, String)>> {
            self.inner.parent(c, h)
        }
        fn metadata<'a>(&'a self, c: &'a Cred, h: &'a Handle) -> BoxFuture<'a, Metadata> {
            self.inner.metadata(c, h)
        }
        fn setattr<'a>(&'a self, c: &'a Cred, h: &'a Handle, s: &'a SetAttr) -> BoxFuture<'a, Metadata> {
            self.inner.setattr(c, h, s)
        }
        fn read_dir<'a>(&'a self, c: &'a Cred, d: &'a Handle) -> BoxFuture<'a, Vec<DirEntry>> {
            self.inner.read_dir(c, d)
        }
        fn read_link<'a>(&'a self, c: &'a Cred, h: &'a Handle) -> BoxFuture<'a, String> {
            self.inner.read_link(c, h)
        }
        fn create<'a>(&'a self, c: &'a Cred, d: &'a Handle, n: &'a str, m: u16, o: &'a OpenOptions) -> BoxFuture<'a, (Entry, OpenRef)> {
            if self.fail_mutations.get() {
                return Box::pin(async { Err(Errno::ENOSPC) });
            }
            self.inner.create(c, d, n, m, o)
        }
        fn mkdir<'a>(&'a self, c: &'a Cred, d: &'a Handle, n: &'a str, m: u16) -> BoxFuture<'a, Entry> {
            self.inner.mkdir(c, d, n, m)
        }
        fn mknod<'a>(&'a self, c: &'a Cred, d: &'a Handle, n: &'a str, m: u16, r: &'a str) -> BoxFuture<'a, Entry> {
            if self.fail_mutations.get() {
                return Box::pin(async { Err(Errno::ENOSPC) });
            }
            self.inner.mknod(c, d, n, m, r)
        }
        fn mksock<'a>(&'a self, c: &'a Cred, d: &'a Handle, n: &'a str, m: u16) -> BoxFuture<'a, Entry> {
            if self.fail_mutations.get() {
                return Box::pin(async { Err(Errno::ENOSPC) });
            }
            self.inner.mksock(c, d, n, m)
        }
        fn symlink<'a>(&'a self, c: &'a Cred, d: &'a Handle, n: &'a str, t: &'a str) -> BoxFuture<'a, Entry> {
            if self.fail_mutations.get() {
                return Box::pin(async { Err(Errno::ENOSPC) });
            }
            self.inner.symlink(c, d, n, t)
        }
        fn link<'a>(&'a self, c: &'a Cred, t: &'a Handle, d: &'a Handle, n: &'a str) -> BoxFuture<'a, Entry> {
            self.inner.link(c, t, d, n)
        }
        fn unlink<'a>(&'a self, c: &'a Cred, d: &'a Handle, n: &'a str) -> BoxFuture<'a, ()> {
            self.inner.unlink(c, d, n)
        }
        fn rmdir<'a>(&'a self, c: &'a Cred, d: &'a Handle, n: &'a str) -> BoxFuture<'a, ()> {
            self.inner.rmdir(c, d, n)
        }
        fn rename<'a>(&'a self, c: &'a Cred, fd: &'a Handle, f: &'a str, td: &'a Handle, t: &'a str, fl: RenameFlags) -> BoxFuture<'a, ()> {
            self.inner.rename(c, fd, f, td, t, fl)
        }
        fn getxattr<'a>(&'a self, c: &'a Cred, h: &'a Handle, n: &'a str) -> BoxFuture<'a, Vec<u8>> {
            self.inner.getxattr(c, h, n)
        }
        fn setxattr<'a>(&'a self, c: &'a Cred, h: &'a Handle, n: &'a str, v: &'a [u8], f: XattrFlags) -> BoxFuture<'a, ()> {
            self.inner.setxattr(c, h, n, v, f)
        }
        fn listxattr<'a>(&'a self, c: &'a Cred, h: &'a Handle) -> BoxFuture<'a, Vec<String>> {
            self.inner.listxattr(c, h)
        }
        fn removexattr<'a>(&'a self, c: &'a Cred, h: &'a Handle, n: &'a str) -> BoxFuture<'a, ()> {
            self.inner.removexattr(c, h, n)
        }
        fn statfs<'a>(&'a self, c: &'a Cred) -> BoxFuture<'a, StatFs> {
            self.inner.statfs(c)
        }
        fn open<'a>(&'a self, c: &'a Cred, h: &'a Handle, o: &'a OpenOptions) -> BoxFuture<'a, OpenRef> {
            self.inner.open(c, h, o)
        }
        fn open_metadata<'a>(&'a self, o: &'a OpenRef) -> BoxFuture<'a, Metadata> {
            self.inner.open_metadata(o)
        }
        fn read_at<'a>(&'a self, o: &'a OpenRef, b: &'a mut [u8], off: u64) -> BoxFuture<'a, usize> {
            self.inner.read_at(o, b, off)
        }
        fn write_at<'a>(&'a self, o: &'a OpenRef, b: &'a [u8], at: WriteAt) -> BoxFuture<'a, Written> {
            self.inner.write_at(o, b, at)
        }
        fn set_len<'a>(&'a self, o: &'a OpenRef, l: u64) -> BoxFuture<'a, ()> {
            self.inner.set_len(o, l)
        }
        fn sync_all<'a>(&'a self, o: &'a OpenRef) -> BoxFuture<'a, ()> {
            self.inner.sync_all(o)
        }
        fn release<'a>(&'a self, o: &'a OpenRef) -> BoxFuture<'a, ()> {
            self.inner.release(o)
        }
        fn lock<'a>(&'a self, o: &'a OpenRef, f: LockFamily, k: LockKind, r: LockRange) -> BoxFuture<'a, ()> {
            self.inner.lock(o, f, k, r)
        }
        fn try_lock<'a>(&'a self, o: &'a OpenRef, f: LockFamily, k: LockKind, r: LockRange) -> BoxFuture<'a, ()> {
            self.inner.try_lock(o, f, k, r)
        }
        fn unlock<'a>(&'a self, o: &'a OpenRef, f: LockFamily, r: LockRange) -> BoxFuture<'a, ()> {
            self.inner.unlock(o, f, r)
        }
        fn test_lock<'a>(&'a self, o: &'a OpenRef, k: LockKind, r: LockRange) -> BoxFuture<'a, Option<Conflict>> {
            self.inner.test_lock(o, k, r)
        }
    }

    let rc = root_cred();
    let base = memfs("h14-base");
    for name in ["f", "dev", "sock", "sym"] {
        write_file(&*base, &base.root(), name, 0o644, b"deleted-lower-secret");
    }

    let raw_upper = memfs("h14-upper");
    let upper_root = run(raw_upper.mkdir(&rc, &raw_upper.root(), "upper", 0o755))
        .unwrap()
        .handle;
    let work_root = run(raw_upper.mkdir(&rc, &raw_upper.root(), "work", 0o755))
        .unwrap()
        .handle;
    for wh in [".wh.f", ".wh.dev", ".wh.sock", ".wh.sym"] {
        write_file(&*raw_upper, &upper_root, wh, 0o644, b"");
    }

    let fail_fs = Rc::new(FailCreateFs {
        inner: Rc::clone(&raw_upper),
        fail_mutations: Cell::new(true),
    });
    let ovl = OverlayFs::new_rw(
        vec![make_layer(&base, base.root(), "base")],
        OverlayUpper {
            fs: Rc::clone(&fail_fs) as Rc<dyn Filesystem>,
            upper_root: upper_root.clone(),
            work_root,
        },
        OverlayConfig {
            allow_volatile_upper: true,
            ..OverlayConfig::default()
        },
    )
    .unwrap();
    let root = ovl.root();

    // All four lower files start hidden by OCI `.wh.<name>` whiteouts.
    for name in ["f", "dev", "sock", "sym"] {
        assert_eq!(run(ovl.lookup(&rc, &root, name)), Err(Errno::ENOENT));
    }

    // Inject ENOSPC on create/mknod/mksock/symlink -> NONE may unlink `.wh.<name>` or resurrect lower!
    let mut create_opts = OpenOptions::new();
    create_opts.write(true).create(true);
    assert_eq!(
        run(ovl.create(&rc, &root, "f", 0o644, &create_opts)),
        Err(Errno::ENOSPC)
    );
    assert_eq!(
        run(ovl.mknod(&rc, &root, "dev", 0o644, "1:3")),
        Err(Errno::ENOSPC)
    );
    assert_eq!(
        run(ovl.mksock(&rc, &root, "sock", 0o644)),
        Err(Errno::ENOSPC)
    );
    assert_eq!(
        run(ovl.symlink(&rc, &root, "sym", "/target")),
        Err(Errno::ENOSPC)
    );

    for (name, wh) in [
        ("f", ".wh.f"),
        ("dev", ".wh.dev"),
        ("sock", ".wh.sock"),
        ("sym", ".wh.sym"),
    ] {
        assert_eq!(
            run(ovl.lookup(&rc, &root, name)),
            Err(Errno::ENOENT),
            "deleted lower entry {name} was resurrected after failed creation!"
        );
        assert!(
            run(raw_upper.lookup(&rc, &upper_root, wh)).is_ok(),
            "OCI whiteout {wh} must remain intact after failed creation"
        );
    }

    // Clear fault injection -> all four creations now succeed atomically and clear `.wh.<name>`.
    fail_fs.fail_mutations.set(false);
    let (_fe, f_open) = run(ovl.create(&rc, &root, "f", 0o644, &create_opts)).unwrap();
    run(ovl.write_at(&f_open, b"brand-new", WriteAt::Offset(0))).unwrap();
    run(ovl.release(&f_open)).unwrap();
    let dev_e = run(ovl.mknod(&rc, &root, "dev", 0o644, "1:3")).unwrap();
    assert_eq!(dev_e.metadata.file_type, FileType::CharDevice);
    assert_eq!(dev_e.metadata.rdev.as_deref(), Some("1:3"));
    let sock_e = run(ovl.mksock(&rc, &root, "sock", 0o644)).unwrap();
    assert_eq!(sock_e.metadata.file_type, FileType::Socket);
    let sym_e = run(ovl.symlink(&rc, &root, "sym", "/target")).unwrap();
    assert_eq!(sym_e.metadata.file_type, FileType::Symlink);
    assert_eq!(read_path_str(&ovl, &["f"]), "brand-new");
    for wh in [".wh.f", ".wh.dev", ".wh.sock", ".wh.sym"] {
        assert_eq!(
            run(raw_upper.lookup(&rc, &upper_root, wh)),
            Err(Errno::ENOENT)
        );
    }
}

#[test]
fn vfs_non_volatile_overlay_and_canonical_locked_mount_target_policy() {
    let vfs = boot_vfs_with_root();
    assert!(!vfs.volatile_overlay_allowed());

    for dir in [
        "/base_etc",
        "/run",
        "/etc",
        "/etc/os",
        "/etc/os/homed-keys",
        "/etc/os-trust",
        "/usr",
        "/usr/lib",
        "/tmp",
        "/mnt",
        "/mnt/ok",
    ] {
        run(vfs.mkdirat(1, StartAnchor::Root, dir, 0o755)).unwrap();
    }
    run(vfs.mount(1, "tmpfs", "/run", Some("tmpfs"), 0, None)).unwrap();
    run(vfs.mkdirat(1, StartAnchor::Root, "/run/u", 0o755)).unwrap();
    run(vfs.mkdirat(1, StartAnchor::Root, "/run/w", 0o755)).unwrap();
    for (p, body) in [
        ("/etc/os-release", b"ID=os\n" as &[u8]),
        ("/tmp/fake-os-release", b"ID=evil\n"),
    ] {
        let fd = run(vfs.openat(
            1,
            StartAnchor::Root,
            p,
            O_CREAT | O_WRONLY | O_TRUNC,
            0o644,
        ))
        .unwrap();
        run(vfs.write(1, fd, body)).unwrap();
        run(vfs.close(1, fd)).unwrap();
    }

    // Canonical target resolver defeats aliased and relative spellings.
    assert_eq!(run(vfs.resolve_canonical_mount_target(1, "//etc")).unwrap(), "/etc");
    assert_eq!(run(vfs.resolve_canonical_mount_target(1, "/etc/.")).unwrap(), "/etc");
    assert_eq!(
        run(vfs.resolve_canonical_mount_target(1, "/etc/./os-release")).unwrap(),
        "/etc/os-release"
    );
    assert_eq!(run(vfs.resolve_canonical_mount_target(1, "/")).unwrap(), "/");
    run(vfs.chdir(1, "/etc")).unwrap();
    assert_eq!(run(vfs.resolve_canonical_mount_target(1, ".")).unwrap(), "/etc");

    // 1. Default (`volatile_overlay_allowed == false`): `upperdir=` MUST fail EROFS on all spellings!
    for target in [".", "//etc", "/etc/.", "/", "/mnt/ok"] {
        assert_eq!(
            run(vfs.mount_overlay_from_options(
                1,
                target,
                0,
                "lowerdir=/base_etc,upperdir=/run/u,workdir=/run/w",
            )),
            Err(Errno::EROFS),
            "non-volatile upperdir= on {target:?} must fail EROFS"
        );
    }
    run(vfs.chdir(1, "/")).unwrap();

    // 2. Direct overmount onto locked base paths MUST fail EPERM regardless of volatile mode or fstype!
    vfs.set_volatile_overlay_allowed(true);
    for locked_dir in ["//etc/os-trust", "/etc/./os/homed-keys"] {
        assert_eq!(
            run(vfs.mount_overlay_from_options(1, locked_dir, 0, "lowerdir=/base_etc")),
            Err(Errno::EPERM),
            "overlay onto locked {locked_dir} must fail EPERM"
        );
        assert_eq!(
            run(vfs.mount(1, "tmpfs", locked_dir, Some("tmpfs"), 0, None)),
            Err(Errno::EPERM),
            "tmpfs onto locked {locked_dir} must fail EPERM"
        );
    }
    assert_eq!(
        run(vfs.mount(
            1,
            "/tmp/fake-os-release",
            "/etc/./os-release",
            None,
            mount_flags::MS_BIND,
            None,
        )),
        Err(Errno::EPERM),
        "bind mount onto /etc/./os-release must fail EPERM"
    );

    // 3. Non-overlay mounts shadowing locked descendants (`"/"`, `"//etc"`, `"/etc/."`, `"/etc/os"`, `"/usr/lib"`) MUST fail EPERM!
    for shadow_target in ["/", "//etc", "/etc/.", "/etc/os", "/usr/lib"] {
        assert_eq!(
            run(vfs.mount(1, "tmpfs", shadow_target, Some("tmpfs"), 0, None)),
            Err(Errno::EPERM),
            "tmpfs shadowing locked descendants at {shadow_target} must fail EPERM"
        );
        assert_eq!(
            run(vfs.mount(
                1,
                "/tmp",
                shadow_target,
                None,
                mount_flags::MS_BIND,
                None,
            )),
            Err(Errno::EPERM),
            "bind mount shadowing locked descendants at {shadow_target} must fail EPERM"
        );
    }

    // 4. RO overlay on `/etc/os` auto-locks `/homed-keys`!
    assert_eq!(
        default_locked_base_paths_for_target("/etc/os"),
        vec!["/homed-keys".to_string()]
    );
    assert_eq!(
        default_locked_base_paths_for_target("/sysroot/etc/os"),
        vec!["/homed-keys".to_string()]
    );
}

#[test]
fn lower_hardlinks_preserve_inode_rename_noop_and_shared_advisory_locks() {
    let rc = root_cred();

    // 1. Read-only overlay: lower hardlinks share identical `NodeId` and ONE advisory lock domain!
    {
        let base = memfs("ro-hl-base");
        let a_h = write_file(&*base, &base.root(), "a", 0o644, b"shared-ro");
        run(base.link(&rc, &a_h, &base.root(), "b")).unwrap();

        let ovl = OverlayFs::new_ro(
            vec![make_layer(&base, base.root(), "base")],
            OverlayConfig::default(),
        )
        .unwrap();
        let root = ovl.root();
        let ea = run(ovl.lookup(&rc, &root, "a")).unwrap();
        let eb = run(ovl.lookup(&rc, &root, "b")).unwrap();
        assert_eq!(ea.handle.node, eb.handle.node, "lower hardlinks must share st_ino on RO mount");

        let ro = OpenOptions::from_flags(O_RDONLY).unwrap();
        let fa = run(ovl.open(&rc, &ea.handle, &ro)).unwrap();
        let fb = run(ovl.open(&rc, &eb.handle, &ro)).unwrap();
        run(ovl.try_lock(&fa, LockFamily::Flock, LockKind::Exclusive, LockRange::WHOLE)).unwrap();
        assert_eq!(
            run(ovl.try_lock(&fb, LockFamily::Flock, LockKind::Exclusive, LockRange::WHOLE)),
            Err(Errno::EAGAIN),
            "lower hardlinks must share one advisory flock domain on RO mount"
        );
        run(ovl.unlock(&fa, LockFamily::Flock, LockRange::WHOLE)).unwrap();
        run(ovl.try_lock(&fb, LockFamily::Flock, LockKind::Exclusive, LockRange::WHOLE)).unwrap();
        run(ovl.release(&fa)).unwrap();
        run(ovl.release(&fb)).unwrap();
    }

    // 2. Read-write overlay: `rename("a", "b")` on two lower hardlinks MUST be a same-inode no-op
    //    (NO copy-up, NO whiteout, both `"a"` and `"b"` remain intact!) AND advisory locks share one domain!
    {
        let base = memfs("rw-hl-base");
        let (ufs, upper) = make_upper("rw-hl-upper");
        let upper_root = upper.upper_root.clone();
        let a_h = write_file(&*base, &base.root(), "a", 0o644, b"shared-rw");
        run(base.link(&rc, &a_h, &base.root(), "b")).unwrap();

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
        let ea = run(ovl.lookup(&rc, &root, "a")).unwrap();
        let eb = run(ovl.lookup(&rc, &root, "b")).unwrap();
        assert_eq!(ea.handle.node, eb.handle.node);

        // Shared flock domain across `"a"` and `"b"`.
        let ro = OpenOptions::from_flags(O_RDONLY).unwrap();
        let fa = run(ovl.open(&rc, &ea.handle, &ro)).unwrap();
        let fb = run(ovl.open(&rc, &eb.handle, &ro)).unwrap();
        run(ovl.try_lock(&fa, LockFamily::Flock, LockKind::Exclusive, LockRange::WHOLE)).unwrap();
        assert_eq!(
            run(ovl.try_lock(&fb, LockFamily::Flock, LockKind::Exclusive, LockRange::WHOLE)),
            Err(Errno::EAGAIN)
        );
        run(ovl.release(&fa)).unwrap();
        run(ovl.release(&fb)).unwrap();

        // POSIX same-file `rename("a", "b")` is a no-op!
        run(ovl.rename(&rc, &root, "a", &root, "b", RenameFlags::empty())).unwrap();
        assert_eq!(read_path_str(&ovl, &["a"]), "shared-rw");
        assert_eq!(read_path_str(&ovl, &["b"]), "shared-rw");
        assert_eq!(run(ufs.lookup(&rc, &upper_root, "a")), Err(Errno::ENOENT));
        assert_eq!(run(ufs.lookup(&rc, &upper_root, "b")), Err(Errno::ENOENT));
        // `RENAME_NOREPLACE` still returns EEXIST.
        assert_eq!(
            run(ovl.rename(&rc, &root, "a", &root, "b", RenameFlags::NOREPLACE)),
            Err(Errno::EEXIST)
        );
    }
}

#[test]
fn rename_whiteout_enospc_rolls_back_both_dir_and_file_overwrites() {
    use abi::contract::FsCapabilities;
    use abi::fs::{Conflict, DirEntry, Entry, Metadata, OpenRef, StatFs, Walked, Written};
    use os_vfs::BoxFuture;
    use std::cell::Cell;

    struct FailWhiteoutMknodFs {
        inner: Rc<MemFs>,
        fail_whiteout: Cell<bool>,
    }

    impl Filesystem for FailWhiteoutMknodFs {
        fn id(&self) -> &FsId { self.inner.id() }
        fn capabilities(&self) -> FsCapabilities { self.inner.capabilities() }
        fn root(&self) -> Handle { self.inner.root() }
        fn lookup<'a>(&'a self, c: &'a Cred, d: &'a Handle, n: &'a str) -> BoxFuture<'a, Entry> {
            self.inner.lookup(c, d, n)
        }
        fn walk<'a>(&'a self, c: &'a Cred, d: &'a Handle, ns: &'a [String]) -> BoxFuture<'a, Walked> {
            self.inner.walk(c, d, ns)
        }
        fn parent<'a>(&'a self, c: &'a Cred, h: &'a Handle) -> BoxFuture<'a, Option<(Entry, String)>> {
            self.inner.parent(c, h)
        }
        fn metadata<'a>(&'a self, c: &'a Cred, h: &'a Handle) -> BoxFuture<'a, Metadata> {
            self.inner.metadata(c, h)
        }
        fn setattr<'a>(&'a self, c: &'a Cred, h: &'a Handle, s: &'a SetAttr) -> BoxFuture<'a, Metadata> {
            self.inner.setattr(c, h, s)
        }
        fn read_dir<'a>(&'a self, c: &'a Cred, d: &'a Handle) -> BoxFuture<'a, Vec<DirEntry>> {
            self.inner.read_dir(c, d)
        }
        fn read_link<'a>(&'a self, c: &'a Cred, h: &'a Handle) -> BoxFuture<'a, String> {
            self.inner.read_link(c, h)
        }
        fn create<'a>(&'a self, c: &'a Cred, d: &'a Handle, n: &'a str, m: u16, o: &'a OpenOptions) -> BoxFuture<'a, (Entry, OpenRef)> {
            self.inner.create(c, d, n, m, o)
        }
        fn mkdir<'a>(&'a self, c: &'a Cred, d: &'a Handle, n: &'a str, m: u16) -> BoxFuture<'a, Entry> {
            self.inner.mkdir(c, d, n, m)
        }
        fn mknod<'a>(&'a self, c: &'a Cred, d: &'a Handle, n: &'a str, m: u16, r: &'a str) -> BoxFuture<'a, Entry> {
            if self.fail_whiteout.get() && r == "0:0" {
                return Box::pin(async { Err(Errno::ENOSPC) });
            }
            self.inner.mknod(c, d, n, m, r)
        }
        fn mksock<'a>(&'a self, c: &'a Cred, d: &'a Handle, n: &'a str, m: u16) -> BoxFuture<'a, Entry> {
            self.inner.mksock(c, d, n, m)
        }
        fn symlink<'a>(&'a self, c: &'a Cred, d: &'a Handle, n: &'a str, t: &'a str) -> BoxFuture<'a, Entry> {
            self.inner.symlink(c, d, n, t)
        }
        fn link<'a>(&'a self, c: &'a Cred, t: &'a Handle, d: &'a Handle, n: &'a str) -> BoxFuture<'a, Entry> {
            self.inner.link(c, t, d, n)
        }
        fn unlink<'a>(&'a self, c: &'a Cred, d: &'a Handle, n: &'a str) -> BoxFuture<'a, ()> {
            self.inner.unlink(c, d, n)
        }
        fn rmdir<'a>(&'a self, c: &'a Cred, d: &'a Handle, n: &'a str) -> BoxFuture<'a, ()> {
            self.inner.rmdir(c, d, n)
        }
        fn rename<'a>(&'a self, c: &'a Cred, fd: &'a Handle, f: &'a str, td: &'a Handle, t: &'a str, fl: RenameFlags) -> BoxFuture<'a, ()> {
            self.inner.rename(c, fd, f, td, t, fl)
        }
        fn getxattr<'a>(&'a self, c: &'a Cred, h: &'a Handle, n: &'a str) -> BoxFuture<'a, Vec<u8>> {
            self.inner.getxattr(c, h, n)
        }
        fn setxattr<'a>(&'a self, c: &'a Cred, h: &'a Handle, n: &'a str, v: &'a [u8], fl: XattrFlags) -> BoxFuture<'a, ()> {
            self.inner.setxattr(c, h, n, v, fl)
        }
        fn listxattr<'a>(&'a self, c: &'a Cred, h: &'a Handle) -> BoxFuture<'a, Vec<String>> {
            self.inner.listxattr(c, h, )
        }
        fn removexattr<'a>(&'a self, c: &'a Cred, h: &'a Handle, n: &'a str) -> BoxFuture<'a, ()> {
            self.inner.removexattr(c, h, n)
        }
        fn statfs<'a>(&'a self, c: &'a Cred) -> BoxFuture<'a, StatFs> {
            self.inner.statfs(c)
        }
        fn open<'a>(&'a self, c: &'a Cred, h: &'a Handle, o: &'a OpenOptions) -> BoxFuture<'a, OpenRef> {
            self.inner.open(c, h, o)
        }
        fn open_metadata<'a>(&'a self, o: &'a OpenRef) -> BoxFuture<'a, Metadata> {
            self.inner.open_metadata(o)
        }
        fn read_at<'a>(&'a self, o: &'a OpenRef, b: &'a mut [u8], off: u64) -> BoxFuture<'a, usize> {
            self.inner.read_at(o, b, off)
        }
        fn write_at<'a>(&'a self, o: &'a OpenRef, b: &'a [u8], at: WriteAt) -> BoxFuture<'a, Written> {
            self.inner.write_at(o, b, at)
        }
        fn set_len<'a>(&'a self, o: &'a OpenRef, sz: u64) -> BoxFuture<'a, ()> {
            self.inner.set_len(o, sz)
        }
        fn sync_all<'a>(&'a self, o: &'a OpenRef) -> BoxFuture<'a, ()> {
            self.inner.sync_all(o)
        }
        fn lock<'a>(&'a self, o: &'a OpenRef, f: LockFamily, k: LockKind, r: LockRange) -> BoxFuture<'a, ()> {
            self.inner.lock(o, f, k, r)
        }
        fn try_lock<'a>(&'a self, o: &'a OpenRef, f: LockFamily, k: LockKind, r: LockRange) -> BoxFuture<'a, ()> {
            self.inner.try_lock(o, f, k, r)
        }
        fn unlock<'a>(&'a self, o: &'a OpenRef, f: LockFamily, r: LockRange) -> BoxFuture<'a, ()> {
            self.inner.unlock(o, f, r)
        }
        fn test_lock<'a>(&'a self, o: &'a OpenRef, k: LockKind, r: LockRange) -> BoxFuture<'a, Option<Conflict>> {
            self.inner.test_lock(o, k, r)
        }
        fn release<'a>(&'a self, o: &'a OpenRef) -> BoxFuture<'a, ()> {
            self.inner.release(o)
        }
    }

    let rc = root_cred();
    let base = memfs("r2-h13-base");
    // Lower has file `src_f` AND directory `src_d` (so renaming either requires a `0:0` whiteout at source!).
    write_file(&*base, &base.root(), "src_f", 0o644, b"from-lower");
    run(base.mkdir(&rc, &base.root(), "src_d", 0o755)).unwrap();

    let raw_upper = memfs("r2-h13-upper");
    let upper_root = run(raw_upper.mkdir(&rc, &raw_upper.root(), "upper", 0o755))
        .unwrap()
        .handle;
    let work_root = run(raw_upper.mkdir(&rc, &raw_upper.root(), "work", 0o755))
        .unwrap()
        .handle;
    // Upper has `dst_f` (file to be overwritten) and opaque pure-upper `src_d` + empty `dst_d`.
    write_file(&*raw_upper, &upper_root, "dst_f", 0o644, b"keep-dst-file");
    let u_src_d = run(raw_upper.mkdir(&rc, &upper_root, "src_d", 0o755))
        .unwrap()
        .handle;
    run(raw_upper.setxattr(
        &rc,
        &u_src_d,
        OVERLAY_OPAQUE_XATTR,
        b"y",
        XattrFlags::empty(),
    ))
    .unwrap();
    write_file(&*raw_upper, &u_src_d, "inside.txt", 0o644, b"src-dir-data");
    let _u_dst_d = run(raw_upper.mkdir(&rc, &upper_root, "dst_d", 0o755))
        .unwrap()
        .handle;

    let fail_fs = Rc::new(FailWhiteoutMknodFs {
        inner: raw_upper.clone(),
        fail_whiteout: Cell::new(true),
    });
    let ovl = OverlayFs::new_rw(
        vec![make_layer(&base, base.root(), "base")],
        OverlayUpper {
            fs: fail_fs.clone(),
            upper_root: upper_root.clone(),
            work_root: work_root.clone(),
        },
        OverlayConfig {
            allow_volatile_upper: true,
            ..OverlayConfig::default()
        },
    )
    .unwrap();
    let root = ovl.root();

    // 1. File overwrite `rename("src_f", "dst_f")` fails ENOSPC on source whiteout ->
    //    MUST restore `dst_f` ("keep-dst-file") and `src_f` ("from-lower") with clean `work_root`!
    assert_eq!(
        run(ovl.rename(&rc, &root, "src_f", &root, "dst_f", RenameFlags::empty())),
        Err(Errno::ENOSPC)
    );
    assert_eq!(read_path_str(&ovl, &["dst_f"]), "keep-dst-file");
    assert_eq!(read_path_str(&ovl, &["src_f"]), "from-lower");
    assert!(run(raw_upper.read_dir(&rc, &work_root)).unwrap().is_empty());

    // 2. Directory overwrite `rename("src_d", "dst_d")` fails ENOSPC on source whiteout ->
    //    MUST restore `dst_d` and `src_d/inside.txt` with clean `work_root`!
    assert_eq!(
        run(ovl.rename(&rc, &root, "src_d", &root, "dst_d", RenameFlags::empty())),
        Err(Errno::ENOSPC)
    );
    assert_eq!(read_path_str(&ovl, &["src_d", "inside.txt"]), "src-dir-data");
    assert!(run(ovl.lookup(&rc, &root, "dst_d")).is_ok());
    assert!(run(raw_upper.read_dir(&rc, &work_root)).unwrap().is_empty());

    // 3. Clearing fault injection allows BOTH renames to succeed cleanly (proving `OverlayState` stayed consistent).
    fail_fs.fail_whiteout.set(false);
    run(ovl.rename(&rc, &root, "src_f", &root, "dst_f", RenameFlags::empty())).unwrap();
    assert_eq!(run(ovl.lookup(&rc, &root, "src_f")), Err(Errno::ENOENT));
    assert_eq!(read_path_str(&ovl, &["dst_f"]), "from-lower");

    run(ovl.rename(&rc, &root, "src_d", &root, "dst_d", RenameFlags::empty())).unwrap();
    assert_eq!(run(ovl.lookup(&rc, &root, "src_d")), Err(Errno::ENOENT));
    assert_eq!(read_path_str(&ovl, &["dst_d", "inside.txt"]), "src-dir-data");
}

#[test]
fn overlay_m5_m6_m11_l1_guards_hold() {
    use abi::contract::FsCapabilities;
    use abi::fs::{Conflict, DirEntry, Entry, Metadata, OpenRef, StatFs, Walked, Written};
    use os_core::acl::Entries as AclEntries;
    use os_vfs::BoxFuture;

    let rc = root_cred();

    // 1. R2-M5: Lower socket fails ENXIO before copy-up; O_PATH|O_TRUNC does not copy up or truncate;
    //    `create` rejects Access::Path and Access::Exec.
    {
        let base = memfs("m5-base");
        let (ufs, upper) = make_upper("m5-upper");
        let upper_root = upper.upper_root.clone();
        run(base.mksock(&rc, &base.root(), "sock", 0o666)).unwrap();
        write_file(&*base, &base.root(), "keep", 0o644, b"untouched");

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

        let sock_e = run(ovl.lookup(&rc, &root, "sock")).unwrap();
        assert_eq!(
            run(ovl.open(&rc, &sock_e.handle, &OpenOptions::from_flags(O_RDWR).unwrap())),
            Err(Errno::ENXIO)
        );
        assert_eq!(
            run(ufs.lookup(&rc, &upper_root, "sock")),
            Err(Errno::ENOENT),
            "failed socket open must not copy up lower socket"
        );

        let keep_e = run(ovl.lookup(&rc, &root, "keep")).unwrap();
        let mut path_trunc = OpenOptions::new();
        path_trunc.path(true).truncate(true);
        let pfd = run(ovl.open(&rc, &keep_e.handle, &path_trunc)).unwrap();
        run(ovl.release(&pfd)).unwrap();
        assert_eq!(read_path_str(&ovl, &["keep"]), "untouched");
        assert_eq!(run(ufs.lookup(&rc, &upper_root, "keep")), Err(Errno::ENOENT));

        let mut path_opts = OpenOptions::new();
        path_opts.path(true);
        assert_eq!(
            run(ovl.create(&rc, &root, "bad_path", 0o644, &path_opts)),
            Err(Errno::EINVAL)
        );
        let mut exec_opts = OpenOptions::new();
        exec_opts.exec(true);
        assert_eq!(
            run(ovl.create(&rc, &root, "bad_exec", 0o644, &exec_opts)),
            Err(Errno::EINVAL)
        );
    }

    // 2. R2-M6: Materializing a locked ancestor under an opaque upper directory persists
    //    `trusted.overlay.opaque = b"y"`, keeping non-locked lower entries hidden.
    {
        let base = memfs("m6-base");
        let base_etc = run(base.mkdir(&rc, &base.root(), "etc", 0o755)).unwrap().handle;
        let base_os = run(base.mkdir(&rc, &base_etc, "os", 0o755)).unwrap().handle;
        let base_keys = run(base.mkdir(&rc, &base_os, "homed-keys", 0o755)).unwrap().handle;
        write_file(&*base, &base_keys, "k.json", 0o644, b"{}");
        write_file(&*base, &base_os, "hidden.conf", 0o644, b"should-stay-hidden");

        let (ufs, upper) = make_upper("m6-upper");
        let u_etc = run(ufs.mkdir(&rc, &upper.upper_root, "etc", 0o755)).unwrap().handle;
        run(ufs.setxattr(&rc, &u_etc, OVERLAY_OPAQUE_XATTR, b"y", XattrFlags::empty())).unwrap();

        let ovl = OverlayFs::new_rw(
            vec![make_layer(&base, base.root(), "base")],
            upper,
            OverlayConfig {
                locked_base_paths: vec!["/etc/os/homed-keys".into()],
                allow_volatile_upper: true,
                ..OverlayConfig::default()
            },
        )
        .unwrap();
        let etc_h = run(ovl.lookup(&rc, &ovl.root(), "etc")).unwrap().handle;
        let os_h = run(ovl.lookup(&rc, &etc_h, "os")).unwrap().handle;
        assert_eq!(run(ovl.lookup(&rc, &os_h, "hidden.conf")), Err(Errno::ENOENT));

        // Creating a new file inside `/etc/os` materializes `upper/etc/os` -> MUST stay opaque!
        let mut create_rw = OpenOptions::new();
        create_rw.write(true).create(true);
        let (_e, fd) = run(ovl.create(&rc, &os_h, "added.conf", 0o644, &create_rw)).unwrap();
        run(ovl.write_at(&fd, b"ok", WriteAt::Offset(0))).unwrap();
        run(ovl.release(&fd)).unwrap();

        assert_eq!(
            run(ovl.lookup(&rc, &os_h, "hidden.conf")),
            Err(Errno::ENOENT),
            "non-locked lower child must stay hidden after locked ancestor materialization"
        );
        assert_eq!(read_path_str(&ovl, &["etc", "os", "homed-keys", "k.json"]), "{}");
        assert_eq!(read_path_str(&ovl, &["etc", "os", "added.conf"]), "ok");
    }

    // 3. R2-M11: Recreating a whited-out entry inherits the parent's `ACL_DEFAULT` identically.
    {
        let base = memfs("m11-base");
        let base_dir = run(base.mkdir(&rc, &base.root(), "acl_dir", 0o755)).unwrap().handle;
        write_file(&*base, &base_dir, "victim", 0o644, b"old");

        let (_ufs, upper) = make_upper("m11-upper");
        let ovl = OverlayFs::new_rw(
            vec![make_layer(&base, base.root(), "base")],
            upper,
            OverlayConfig {
                allow_volatile_upper: true,
                ..OverlayConfig::default()
            },
        )
        .unwrap();
        let dir_h = run(ovl.lookup(&rc, &ovl.root(), "acl_dir")).unwrap().handle;
        let mut def = AclEntries::access(0o750, None);
        def.users.insert(2000, 6); // rw- for uid 2000
        def.mask = Some(7);
        let def_bytes = serde_json::to_vec(&def).unwrap();
        run(ovl.setxattr(&rc, &dir_h, abi::ACL_DEFAULT, &def_bytes, XattrFlags::empty())).unwrap();

        // Unlink lower file -> creates native `0:0` whiteout in upper.
        run(ovl.unlink(&rc, &dir_h, "victim")).unwrap();
        // Recreate `victim` over the whiteout (staged in `work_root`) with umask 0o077!
        let mut alice = user_cred(0, 0);
        alice.umask = 0o077;
        let mut create_opts = OpenOptions::new();
        create_opts.write(true).create(true);
        let (recreated, fd) = run(ovl.create(&alice, &dir_h, "victim", 0o660, &create_opts)).unwrap();
        run(ovl.release(&fd)).unwrap();
        assert!(recreated.metadata.acl, "recreated file over whiteout must inherit ACL_DEFAULT");
        let got_acl = run(ovl.getxattr(&rc, &recreated.handle, abi::ACL_ACCESS)).unwrap();
        let parsed: AclEntries = serde_json::from_slice(&got_acl).unwrap();
        assert_eq!(parsed.users.get(&2000), Some(&6));
    }

    // 4. R2-L1: Cyclic `parent()` in `handles_overlap` returns `Err(Errno::ELOOP)` (never `Ok(false)`).
    {
        use os_vfs::{NodeId, Timespec};
        struct CyclicParentFs {
            id: FsId,
        }
        impl Filesystem for CyclicParentFs {
            fn id(&self) -> &FsId { &self.id }
            fn capabilities(&self) -> FsCapabilities { os_vfs::profiles::MEMORY }
            fn root(&self) -> Handle {
                Handle { fs: self.id.clone(), node: NodeId { ino: 1, generation: 1 }, proof: String::new() }
            }
            fn lookup<'a>(&'a self, _: &'a Cred, _: &'a Handle, _: &'a str) -> BoxFuture<'a, Entry> { Box::pin(async { Err(Errno::ENOENT) }) }
            fn walk<'a>(&'a self, _: &'a Cred, _: &'a Handle, _: &'a [String]) -> BoxFuture<'a, Walked> { Box::pin(async { Err(Errno::ENOENT) }) }
            fn parent<'a>(&'a self, _: &'a Cred, h: &'a Handle) -> BoxFuture<'a, Option<(Entry, String)>> {
                let next_ino = if h.node.ino == 2 { 3 } else { 2 };
                let next_h = Handle { fs: self.id.clone(), node: NodeId { ino: next_ino, generation: 1 }, proof: String::new() };
                Box::pin(async move {
                    Ok(Some((
                        Entry {
                            handle: next_h,
                            metadata: Metadata {
                                file_type: FileType::Dir,
                                mode: 0o755,
                                nlink: 2,
                                uid: 0,
                                gid: 0,
                                size: 0,
                                atime: Timespec::default(),
                                mtime: Timespec::default(),
                                ctime: Timespec::default(),
                                rdev: None,
                                acl: false,
                            },
                        },
                        "loop".into(),
                    )))
                })
            }
            fn metadata<'a>(&'a self, _: &'a Cred, _: &'a Handle) -> BoxFuture<'a, Metadata> { Box::pin(async { Err(Errno::ENOSYS) }) }
            fn setattr<'a>(&'a self, _: &'a Cred, _: &'a Handle, _: &'a SetAttr) -> BoxFuture<'a, Metadata> { Box::pin(async { Err(Errno::ENOSYS) }) }
            fn read_dir<'a>(&'a self, _: &'a Cred, _: &'a Handle) -> BoxFuture<'a, Vec<DirEntry>> { Box::pin(async { Ok(vec![]) }) }
            fn read_link<'a>(&'a self, _: &'a Cred, _: &'a Handle) -> BoxFuture<'a, String> { Box::pin(async { Err(Errno::EINVAL) }) }
            fn create<'a>(&'a self, _: &'a Cred, _: &'a Handle, _: &'a str, _: u16, _: &'a OpenOptions) -> BoxFuture<'a, (Entry, OpenRef)> { Box::pin(async { Err(Errno::EROFS) }) }
            fn mkdir<'a>(&'a self, _: &'a Cred, _: &'a Handle, _: &'a str, _: u16) -> BoxFuture<'a, Entry> { Box::pin(async { Err(Errno::EROFS) }) }
            fn mknod<'a>(&'a self, _: &'a Cred, _: &'a Handle, _: &'a str, _: u16, _: &'a str) -> BoxFuture<'a, Entry> { Box::pin(async { Err(Errno::EROFS) }) }
            fn symlink<'a>(&'a self, _: &'a Cred, _: &'a Handle, _: &'a str, _: &'a str) -> BoxFuture<'a, Entry> { Box::pin(async { Err(Errno::EROFS) }) }
            fn link<'a>(&'a self, _: &'a Cred, _: &'a Handle, _: &'a Handle, _: &'a str) -> BoxFuture<'a, Entry> { Box::pin(async { Err(Errno::EROFS) }) }
            fn unlink<'a>(&'a self, _: &'a Cred, _: &'a Handle, _: &'a str) -> BoxFuture<'a, ()> { Box::pin(async { Err(Errno::EROFS) }) }
            fn rmdir<'a>(&'a self, _: &'a Cred, _: &'a Handle, _: &'a str) -> BoxFuture<'a, ()> { Box::pin(async { Err(Errno::EROFS) }) }
            fn rename<'a>(&'a self, _: &'a Cred, _: &'a Handle, _: &'a str, _: &'a Handle, _: &'a str, _: RenameFlags) -> BoxFuture<'a, ()> { Box::pin(async { Err(Errno::EROFS) }) }
            fn getxattr<'a>(&'a self, _: &'a Cred, _: &'a Handle, _: &'a str) -> BoxFuture<'a, Vec<u8>> { Box::pin(async { Err(Errno::ENODATA) }) }
            fn setxattr<'a>(&'a self, _: &'a Cred, _: &'a Handle, _: &'a str, _: &'a [u8], _: XattrFlags) -> BoxFuture<'a, ()> { Box::pin(async { Err(Errno::EROFS) }) }
            fn listxattr<'a>(&'a self, _: &'a Cred, _: &'a Handle) -> BoxFuture<'a, Vec<String>> { Box::pin(async { Ok(vec![]) }) }
            fn removexattr<'a>(&'a self, _: &'a Cred, _: &'a Handle, _: &'a str) -> BoxFuture<'a, ()> { Box::pin(async { Err(Errno::EROFS) }) }
            fn statfs<'a>(&'a self, _: &'a Cred) -> BoxFuture<'a, StatFs> { Box::pin(async { Err(Errno::ENOSYS) }) }
            fn open<'a>(&'a self, _: &'a Cred, _: &'a Handle, _: &'a OpenOptions) -> BoxFuture<'a, OpenRef> { Box::pin(async { Err(Errno::ENOSYS) }) }
            fn open_metadata<'a>(&'a self, _: &'a OpenRef) -> BoxFuture<'a, Metadata> { Box::pin(async { Err(Errno::ENOSYS) }) }
            fn read_at<'a>(&'a self, _: &'a OpenRef, _: &'a mut [u8], _: u64) -> BoxFuture<'a, usize> { Box::pin(async { Err(Errno::ENOSYS) }) }
            fn write_at<'a>(&'a self, _: &'a OpenRef, _: &'a [u8], _: WriteAt) -> BoxFuture<'a, Written> { Box::pin(async { Err(Errno::EROFS) }) }
            fn set_len<'a>(&'a self, _: &'a OpenRef, _: u64) -> BoxFuture<'a, ()> { Box::pin(async { Err(Errno::EROFS) }) }
            fn sync_all<'a>(&'a self, _: &'a OpenRef) -> BoxFuture<'a, ()> { Box::pin(async { Ok(()) }) }
            fn lock<'a>(&'a self, _: &'a OpenRef, _: LockFamily, _: LockKind, _: LockRange) -> BoxFuture<'a, ()> { Box::pin(async { Ok(()) }) }
            fn try_lock<'a>(&'a self, _: &'a OpenRef, _: LockFamily, _: LockKind, _: LockRange) -> BoxFuture<'a, ()> { Box::pin(async { Ok(()) }) }
            fn unlock<'a>(&'a self, _: &'a OpenRef, _: LockFamily, _: LockRange) -> BoxFuture<'a, ()> { Box::pin(async { Ok(()) }) }
            fn test_lock<'a>(&'a self, _: &'a OpenRef, _: LockKind, _: LockRange) -> BoxFuture<'a, Option<Conflict>> { Box::pin(async { Ok(None) }) }
            fn release<'a>(&'a self, _: &'a OpenRef) -> BoxFuture<'a, ()> { Box::pin(async { Ok(()) }) }
        }
        let cyc: Rc<dyn Filesystem> = Rc::new(CyclicParentFs { id: FsId("cyc:1".into()) });
        let h1 = Handle { fs: FsId("cyc:1".into()), node: NodeId { ino: 1, generation: 1 }, proof: String::new() };
        let h2 = Handle { fs: FsId("cyc:1".into()), node: NodeId { ino: 2, generation: 1 }, proof: String::new() };
        assert_eq!(
            run(os_vfs::overlayfs::handles_overlap(&cyc, &h1, &h2)),
            Err(Errno::ELOOP)
        );
    }
}

#[test]
fn r3_b1_overlay_bottom_layer_identity_enforced_on_locked_ancestors_and_stacked_overlays() {
    use os_vfs::{FsType, MountBacking, MountFlags};

    let vfs = boot_vfs_with_root();
    assert!(!vfs.volatile_overlay_allowed());

    for dir in [
        "/etc",
        "/etc/os",
        "/etc/os/homed-keys",
        "/usr",
        "/usr/lib",
        "/sysroot",
        "/sysroot/etc",
        "/sysroot/etc/os",
        "/sysroot/etc/os/homed-keys",
        "/sysroot/usr",
        "/sysroot/usr/lib",
        "/tmp",
        "/tmp/fake_etc",
        "/tmp/fake_usr",
        "/tmp/ext1",
        "/tmp/ext2",
        "/mnt",
        "/mnt/custom",
    ] {
        run(vfs.mkdirat(1, StartAnchor::Root, dir, 0o755)).unwrap();
    }

    let write_vfs = |path: &str, body: &[u8]| {
        let fd = run(vfs.openat(
            1,
            StartAnchor::Root,
            path,
            O_CREAT | O_WRONLY | O_TRUNC,
            0o644,
        ))
        .unwrap();
        run(vfs.write(1, fd, body)).unwrap();
        run(vfs.close(1, fd)).unwrap();
    };
    let read_vfs = |path: &str| -> String {
        let fd = run(vfs.openat(1, StartAnchor::Root, path, O_RDONLY, 0)).unwrap();
        let mut buf = vec![0u8; 256];
        let n = run(vfs.read(1, fd, &mut buf)).unwrap();
        run(vfs.close(1, fd)).unwrap();
        String::from_utf8(buf[..n].to_vec()).unwrap()
    };

    write_vfs("/etc/os-release", b"REAL_ETC_OS\n");
    write_vfs("/etc/os-trust", b"REAL_TRUST\n");
    write_vfs("/etc/os/homed-keys/root.json", b"{\"real\":true}");
    write_vfs("/usr/lib/os-release", b"REAL_USR_OS\n");
    write_vfs("/sysroot/etc/os-release", b"REAL_SYSROOT_ETC\n");
    write_vfs("/tmp/fake_etc/os-release", b"EVIL_FAKE\n");
    write_vfs("/tmp/fake_etc/os-trust", b"EVIL_TRUST\n");
    write_vfs("/tmp/ext1/os-release", b"SPOOF_EXT1\n");
    write_vfs("/tmp/ext1/ext1.conf", b"ext1=ok\n");
    write_vfs("/tmp/ext2/os-release", b"SPOOF_EXT2\n");
    write_vfs("/tmp/ext2/ext2.conf", b"ext2=ok\n");

    // 1. Fresh read-only `-t overlay` with caller-supplied mismatched bottom layer MUST fail EPERM
    //    on all locked ancestors (`/etc`, `/usr`, `/usr/lib`, `/etc/os`, `/sysroot/etc`, `/`, aliases).
    for (target, opts) in [
        ("/etc", "lowerdir=/tmp/fake_etc"),
        ("//etc", "lowerdir=/tmp/fake_etc"),
        ("/etc/.", "lowerdir=/tmp/fake_etc"),
        ("/etc", "lowerdir=/tmp/ext1:/tmp/fake_etc"),
        ("/etc", "lowerdir=/etc:/tmp/fake_etc"),
        ("/etc/os", "lowerdir=/tmp/fake_etc"),
        ("/usr", "lowerdir=/tmp/fake_usr"),
        ("/usr/lib", "lowerdir=/tmp/fake_usr"),
        ("/sysroot/etc", "lowerdir=/tmp/fake_etc"),
        ("/sysroot/usr", "lowerdir=/tmp/fake_usr"),
        ("/", "lowerdir=/tmp/fake_etc"),
    ] {
        assert_eq!(
            run(vfs.mount(1, "overlay", target, Some("overlay"), 0, Some(opts))),
            Err(Errno::EPERM),
            "mismatched bottom layer ({opts}) onto {target} must fail EPERM"
        );
    }

    // 2. Legitimate RO extension overlay onto `/etc` whose bottom layer IS `/etc` succeeds,
    //    exposes `/etc/ext1.conf`, and STILL resolves `/etc/os-release`, `/etc/os-trust`, and
    //    `/etc/os/homed-keys/root.json` strictly from real `/etc` (ignoring `/tmp/ext1/os-release`).
    run(vfs.mount(
        1,
        "overlay",
        "/etc",
        Some("overlay"),
        0,
        Some("lowerdir=/tmp/ext1:/etc"),
    ))
    .unwrap();
    assert_eq!(read_vfs("/etc/os-release"), "REAL_ETC_OS\n");
    assert_eq!(read_vfs("/etc/os-trust"), "REAL_TRUST\n");
    assert_eq!(read_vfs("/etc/os/homed-keys/root.json"), "{\"real\":true}");
    assert_eq!(read_vfs("/etc/ext1.conf"), "ext1=ok\n");

    // 3. Stacking on top of an ALREADY-mounted OverlayFs at `/etc`:
    //    - Mismatched bottom layer (`/tmp/fake_etc` or `/tmp/ext2`) MUST fail EPERM!
    assert_eq!(
        run(vfs.mount(
            1,
            "overlay",
            "/etc",
            Some("overlay"),
            0,
            Some("lowerdir=/tmp/fake_etc"),
        )),
        Err(Errno::EPERM)
    );
    assert_eq!(
        run(vfs.mount(
            1,
            "overlay",
            "/etc",
            Some("overlay"),
            0,
            Some("lowerdir=/tmp/ext2:/tmp/fake_etc"),
        )),
        Err(Errno::EPERM)
    );

    //    - Legitimate stacked overlay (`lowerdir=/tmp/ext2:/etc`) SUCCEEDS and preserves the
    //      original immutable base layer beneath BOTH overlays!
    run(vfs.mount(
        1,
        "overlay",
        "/etc",
        Some("overlay"),
        0,
        Some("lowerdir=/tmp/ext2:/etc"),
    ))
    .unwrap();
    assert_eq!(read_vfs("/etc/os-release"), "REAL_ETC_OS\n");
    assert_eq!(read_vfs("/etc/os-trust"), "REAL_TRUST\n");
    assert_eq!(read_vfs("/etc/ext1.conf"), "ext1=ok\n");
    assert_eq!(read_vfs("/etc/ext2.conf"), "ext2=ok\n");
    run(vfs.umount2(1, "/etc", 0)).unwrap();
    run(vfs.umount2(1, "/etc", 0)).unwrap();

    // 4. Legitimate Stage 1 `/sysroot/etc` overlay with bottom `/sysroot/etc` succeeds and locks base!
    run(vfs.mount(
        1,
        "overlay",
        "/sysroot/etc",
        Some("overlay"),
        0,
        Some("lowerdir=/tmp/ext1:/sysroot/etc"),
    ))
    .unwrap();
    assert_eq!(read_vfs("/sysroot/etc/os-release"), "REAL_SYSROOT_ETC\n");
    assert_eq!(read_vfs("/sysroot/etc/ext1.conf"), "ext1=ok\n");
    run(vfs.umount2(1, "/sysroot/etc", 0)).unwrap();

    // 5. Custom OverlayFs carrying non-default `locked_base_paths` mounted at `/mnt/custom`:
    //    mounting an overlay or tmpfs shadowing `/mnt/custom/secret/key` with a spoofed bottom
    //    layer MUST fail EPERM, while stacking with `/mnt/custom` as bottom preserves `/secret/key`!
    let custom_base = memfs("custom-locked-base");
    let rc = root_cred();
    let sec_dir = run(custom_base.mkdir(&rc, &custom_base.root(), "secret", 0o755))
        .unwrap()
        .handle;
    write_file(&*custom_base, &sec_dir, "key", 0o644, b"ORIGINAL_SECRET");
    let custom_ovl = Rc::new(
        OverlayFs::new_ro(
            vec![make_layer(&custom_base, custom_base.root(), "base")],
            OverlayConfig {
                locked_base_paths: vec!["/secret/key".into()],
                ..OverlayConfig::default()
            },
        )
        .unwrap(),
    );
    let ns = vfs.system_namespace();
    let backing = Rc::new(MountBacking::new(custom_ovl, FsType::Overlay));
    run(vfs.mount_on_namespace(
        &ns,
        &rc,
        backing,
        None,
        "overlay",
        "/mnt/custom",
        MountFlags::default(),
        0,
        None,
    ))
    .unwrap();

    assert_eq!(
        run(vfs.mount(
            1,
            "overlay",
            "/mnt/custom",
            Some("overlay"),
            0,
            Some("lowerdir=/tmp/fake_etc"),
        )),
        Err(Errno::EPERM)
    );
    assert_eq!(
        run(vfs.mount(
            1,
            "overlay",
            "/mnt/custom/secret",
            Some("overlay"),
            0,
            Some("lowerdir=/tmp/fake_etc"),
        )),
        Err(Errno::EPERM)
    );
    assert_eq!(
        run(vfs.mount(1, "tmpfs", "/mnt/custom/secret", Some("tmpfs"), 0, None)),
        Err(Errno::EPERM)
    );

    // Stacking a legitimate extension overlay on `/mnt/custom` inherits `/secret/key` lock!
    run(vfs.mkdirat(1, StartAnchor::Root, "/tmp/ext1/secret", 0o755)).unwrap();
    write_vfs("/tmp/ext1/secret/key", b"SPOOFED_SECRET");
    run(vfs.mount(
        1,
        "overlay",
        "/mnt/custom",
        Some("overlay"),
        0,
        Some("lowerdir=/tmp/ext1:/mnt/custom"),
    ))
    .unwrap();
    assert_eq!(read_vfs("/mnt/custom/secret/key"), "ORIGINAL_SECRET");
    assert_eq!(read_vfs("/mnt/custom/ext1.conf"), "ext1=ok\n");
    run(vfs.umount2(1, "/mnt/custom", 0)).unwrap();
    run(vfs.umount2(1, "/mnt/custom", 0)).unwrap();
}

#[test]
fn r3_m14_copy_up_of_cached_lower_hardlink_keeps_open_fd_lock_domain_unified() {
    let rc = root_cred();

    // Case 1: `fa` holds an exclusive Flock BEFORE `"a"` copies up while sibling `"b"` is cached.
    {
        let base = memfs("m14-base-1");
        let (_ufs, upper) = make_upper("m14-upper-1");
        let a_h = write_file(&*base, &base.root(), "a", 0o644, b"orig-hardlink");
        run(base.link(&rc, &a_h, &base.root(), "b")).unwrap();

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
        let ea = run(ovl.lookup(&rc, &root, "a")).unwrap();
        let eb = run(ovl.lookup(&rc, &root, "b")).unwrap();
        assert_eq!(ea.handle.node, eb.handle.node);

        let ro = OpenOptions::from_flags(O_RDONLY).unwrap();
        let rw = OpenOptions::from_flags(O_RDWR).unwrap();
        let fa = run(ovl.open(&rc, &ea.handle, &ro)).unwrap();
        let fb = run(ovl.open(&rc, &eb.handle, &ro)).unwrap();

        // Hold exclusive flock on `fa` BEFORE copy-up.
        run(ovl.try_lock(&fa, LockFamily::Flock, LockKind::Exclusive, LockRange::WHOLE)).unwrap();
        assert_eq!(
            run(ovl.try_lock(&fb, LockFamily::Flock, LockKind::Exclusive, LockRange::WHOLE)),
            Err(Errno::EAGAIN)
        );

        // Open `"a"` read-write -> triggers diverged copy-up of `"a"` while `"b"` stays lower.
        let fa_rw = run(ovl.open(&rc, &ea.handle, &rw)).unwrap();
        run(ovl.write_at(&fa_rw, b"NEW!", WriteAt::Offset(0))).unwrap();

        // `fa` was redirected to upper AND its lock moved to `fa_rw`'s new upper inode:
        // both `fa_rw` and a fresh open `fa_ro2` on `"a"` MUST see `fa`'s exclusive lock!
        assert_eq!(
            run(ovl.try_lock(&fa_rw, LockFamily::Flock, LockKind::Exclusive, LockRange::WHOLE)),
            Err(Errno::EAGAIN),
            "fa_rw must share lock domain with redirected pre-copy-up fd fa"
        );
        let ea_fresh = run(ovl.lookup(&rc, &root, "a")).unwrap();
        let fa_ro2 = run(ovl.open(&rc, &ea_fresh.handle, &ro)).unwrap();
        assert_eq!(
            run(ovl.try_lock(&fa_ro2, LockFamily::Flock, LockKind::Exclusive, LockRange::WHOLE)),
            Err(Errno::EAGAIN),
            "fresh open of copied-up path must share lock domain with redirected fa"
        );

        // Sibling lower hardlink `"b"` diverged from `"a"` and can now lock independently.
        run(ovl.try_lock(&fb, LockFamily::Flock, LockKind::Exclusive, LockRange::WHOLE)).unwrap();

        // Unlocking `fa` releases the lock on the new upper inode -> `fa_rw` acquires it,
        // and subsequent lock attempts from `fa` conflict with `fa_rw`!
        run(ovl.unlock(&fa, LockFamily::Flock, LockRange::WHOLE)).unwrap();
        run(ovl.try_lock(&fa_rw, LockFamily::Flock, LockKind::Exclusive, LockRange::WHOLE))
            .unwrap();
        assert_eq!(
            run(ovl.try_lock(&fa, LockFamily::Flock, LockKind::Exclusive, LockRange::WHOLE)),
            Err(Errno::EAGAIN),
            "redirected fa must conflict with locks acquired by fa_rw on the copied-up inode"
        );

        // `fa` reads mutated upper contents and stays valid even if `"a"` is unlinked while open.
        run(ovl.unlink(&rc, &root, "a")).unwrap();
        let mut buf = [0u8; 4];
        let n = run(ovl.read_at(&fa, &mut buf, 0)).unwrap();
        assert_eq!(&buf[..n], b"NEW!");

        run(ovl.release(&fa_rw)).unwrap();
        run(ovl.release(&fa_ro2)).unwrap();
        run(ovl.release(&fa)).unwrap();
        run(ovl.release(&fb)).unwrap();
    }

    // Case 2: POSIX advisory locks held across diverged copy-up stay unified with fresh opens.
    {
        let base = memfs("m14-base-2");
        let (_ufs, upper) = make_upper("m14-upper-2");
        let a_h = write_file(&*base, &base.root(), "a", 0o644, b"posix-hl");
        run(base.link(&rc, &a_h, &base.root(), "b")).unwrap();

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
        let ea = run(ovl.lookup(&rc, &root, "a")).unwrap();
        let _eb = run(ovl.lookup(&rc, &root, "b")).unwrap();

        let ro = OpenOptions::from_flags(O_RDONLY).unwrap();
        let rw = OpenOptions::from_flags(O_RDWR).unwrap();
        let fa = run(ovl.open(&rc, &ea.handle, &ro)).unwrap();
        run(ovl.try_lock(&fa, LockFamily::Posix, LockKind::Shared, LockRange::WHOLE)).unwrap();

        // Trigger diverged copy-up via `fa_rw`: `fa`'s POSIX shared lock must block `fa_rw` WRLCK!
        let fa_rw = run(ovl.open(&rc, &ea.handle, &rw)).unwrap();
        assert!(
            run(ovl.test_lock(&fa_rw, LockKind::Exclusive, LockRange::WHOLE))
                .unwrap()
                .is_some(),
            "test_lock on fa_rw must observe migrated POSIX shared lock held by fa"
        );
        assert_eq!(
            run(ovl.try_lock(&fa_rw, LockFamily::Posix, LockKind::Exclusive, LockRange::WHOLE)),
            Err(Errno::EAGAIN)
        );
        run(ovl.release(&fa)).unwrap();
        run(ovl.try_lock(&fa_rw, LockFamily::Posix, LockKind::Exclusive, LockRange::WHOLE))
            .unwrap();
        run(ovl.release(&fa_rw)).unwrap();
    }
}

#[test]
fn r4_m10_rename_double_fault_rollback_preserves_parked_dst_and_invalidates_cache() {
    use abi::contract::FsCapabilities;
    use abi::fs::{Conflict, DirEntry, Entry, Metadata, OpenRef, StatFs, Walked, Written};
    use os_vfs::BoxFuture;
    use std::cell::Cell;

    struct DoubleFaultRenameFs {
        inner: Rc<MemFs>,
        fail_whiteout: Cell<bool>,
        rename_calls: Cell<usize>,
        fail_rename_from_call: Cell<Option<usize>>,
    }

    impl Filesystem for DoubleFaultRenameFs {
        fn id(&self) -> &FsId { self.inner.id() }
        fn capabilities(&self) -> FsCapabilities { self.inner.capabilities() }
        fn root(&self) -> Handle { self.inner.root() }
        fn lookup<'a>(&'a self, c: &'a Cred, d: &'a Handle, n: &'a str) -> BoxFuture<'a, Entry> {
            self.inner.lookup(c, d, n)
        }
        fn walk<'a>(&'a self, c: &'a Cred, d: &'a Handle, ns: &'a [String]) -> BoxFuture<'a, Walked> {
            self.inner.walk(c, d, ns)
        }
        fn parent<'a>(&'a self, c: &'a Cred, h: &'a Handle) -> BoxFuture<'a, Option<(Entry, String)>> {
            self.inner.parent(c, h)
        }
        fn metadata<'a>(&'a self, c: &'a Cred, h: &'a Handle) -> BoxFuture<'a, Metadata> {
            self.inner.metadata(c, h)
        }
        fn setattr<'a>(&'a self, c: &'a Cred, h: &'a Handle, s: &'a SetAttr) -> BoxFuture<'a, Metadata> {
            self.inner.setattr(c, h, s)
        }
        fn read_dir<'a>(&'a self, c: &'a Cred, d: &'a Handle) -> BoxFuture<'a, Vec<DirEntry>> {
            self.inner.read_dir(c, d)
        }
        fn read_link<'a>(&'a self, c: &'a Cred, h: &'a Handle) -> BoxFuture<'a, String> {
            self.inner.read_link(c, h)
        }
        fn create<'a>(&'a self, c: &'a Cred, d: &'a Handle, n: &'a str, m: u16, o: &'a OpenOptions) -> BoxFuture<'a, (Entry, OpenRef)> {
            self.inner.create(c, d, n, m, o)
        }
        fn mkdir<'a>(&'a self, c: &'a Cred, d: &'a Handle, n: &'a str, m: u16) -> BoxFuture<'a, Entry> {
            self.inner.mkdir(c, d, n, m)
        }
        fn mknod<'a>(&'a self, c: &'a Cred, d: &'a Handle, n: &'a str, m: u16, r: &'a str) -> BoxFuture<'a, Entry> {
            if self.fail_whiteout.get() && r == "0:0" {
                return Box::pin(async { Err(Errno::ENOSPC) });
            }
            self.inner.mknod(c, d, n, m, r)
        }
        fn mksock<'a>(&'a self, c: &'a Cred, d: &'a Handle, n: &'a str, m: u16) -> BoxFuture<'a, Entry> {
            self.inner.mksock(c, d, n, m)
        }
        fn symlink<'a>(&'a self, c: &'a Cred, d: &'a Handle, n: &'a str, t: &'a str) -> BoxFuture<'a, Entry> {
            self.inner.symlink(c, d, n, t)
        }
        fn link<'a>(&'a self, c: &'a Cred, t: &'a Handle, d: &'a Handle, n: &'a str) -> BoxFuture<'a, Entry> {
            self.inner.link(c, t, d, n)
        }
        fn unlink<'a>(&'a self, c: &'a Cred, d: &'a Handle, n: &'a str) -> BoxFuture<'a, ()> {
            self.inner.unlink(c, d, n)
        }
        fn rmdir<'a>(&'a self, c: &'a Cred, d: &'a Handle, n: &'a str) -> BoxFuture<'a, ()> {
            self.inner.rmdir(c, d, n)
        }
        fn rename<'a>(&'a self, c: &'a Cred, fd: &'a Handle, f: &'a str, td: &'a Handle, t: &'a str, fl: RenameFlags) -> BoxFuture<'a, ()> {
            let call = self.rename_calls.get() + 1;
            self.rename_calls.set(call);
            if self.fail_rename_from_call.get().is_some_and(|start| call >= start) {
                return Box::pin(async { Err(Errno::EIO) });
            }
            self.inner.rename(c, fd, f, td, t, fl)
        }
        fn getxattr<'a>(&'a self, c: &'a Cred, h: &'a Handle, n: &'a str) -> BoxFuture<'a, Vec<u8>> {
            self.inner.getxattr(c, h, n)
        }
        fn setxattr<'a>(&'a self, c: &'a Cred, h: &'a Handle, n: &'a str, v: &'a [u8], fl: XattrFlags) -> BoxFuture<'a, ()> {
            self.inner.setxattr(c, h, n, v, fl)
        }
        fn listxattr<'a>(&'a self, c: &'a Cred, h: &'a Handle) -> BoxFuture<'a, Vec<String>> {
            self.inner.listxattr(c, h)
        }
        fn removexattr<'a>(&'a self, c: &'a Cred, h: &'a Handle, n: &'a str) -> BoxFuture<'a, ()> {
            self.inner.removexattr(c, h, n)
        }
        fn statfs<'a>(&'a self, c: &'a Cred) -> BoxFuture<'a, StatFs> {
            self.inner.statfs(c)
        }
        fn open<'a>(&'a self, c: &'a Cred, h: &'a Handle, o: &'a OpenOptions) -> BoxFuture<'a, OpenRef> {
            self.inner.open(c, h, o)
        }
        fn open_metadata<'a>(&'a self, o: &'a OpenRef) -> BoxFuture<'a, Metadata> {
            self.inner.open_metadata(o)
        }
        fn read_at<'a>(&'a self, o: &'a OpenRef, b: &'a mut [u8], off: u64) -> BoxFuture<'a, usize> {
            self.inner.read_at(o, b, off)
        }
        fn write_at<'a>(&'a self, o: &'a OpenRef, b: &'a [u8], at: WriteAt) -> BoxFuture<'a, Written> {
            self.inner.write_at(o, b, at)
        }
        fn set_len<'a>(&'a self, o: &'a OpenRef, sz: u64) -> BoxFuture<'a, ()> {
            self.inner.set_len(o, sz)
        }
        fn sync_all<'a>(&'a self, o: &'a OpenRef) -> BoxFuture<'a, ()> {
            self.inner.sync_all(o)
        }
        fn lock<'a>(&'a self, o: &'a OpenRef, f: LockFamily, k: LockKind, r: LockRange) -> BoxFuture<'a, ()> {
            self.inner.lock(o, f, k, r)
        }
        fn try_lock<'a>(&'a self, o: &'a OpenRef, f: LockFamily, k: LockKind, r: LockRange) -> BoxFuture<'a, ()> {
            self.inner.try_lock(o, f, k, r)
        }
        fn unlock<'a>(&'a self, o: &'a OpenRef, f: LockFamily, r: LockRange) -> BoxFuture<'a, ()> {
            self.inner.unlock(o, f, r)
        }
        fn test_lock<'a>(&'a self, o: &'a OpenRef, k: LockKind, r: LockRange) -> BoxFuture<'a, Option<Conflict>> {
            self.inner.test_lock(o, k, r)
        }
        fn release<'a>(&'a self, o: &'a OpenRef) -> BoxFuture<'a, ()> {
            self.inner.release(o)
        }
    }

    let rc = root_cred();

    // 1. File rename double-fault: whiteout fails ENOSPC AND rollback `rename(dst -> src)` fails EIO!
    //    - Must return `Err(Errno::EIO)` (surfacing double-fault, NOT silently returning ENOSPC).
    //    - R4-M10: Must PRESERVE `parked_dst` ("dst-upper") in `work_root` instead of destroying it.
    //    - Must reconcile `OverlayState` cache so `dst_f` reflects moved `src_f` ("src-upper").
    {
        let base = memfs("m10-file-base-1");
        write_file(&*base, &base.root(), "src_f", 0o644, b"src-lower");
        let raw_upper = memfs("m10-file-upper-1");
        let upper_root = run(raw_upper.mkdir(&rc, &raw_upper.root(), "upper", 0o755))
            .unwrap()
            .handle;
        let work_root = run(raw_upper.mkdir(&rc, &raw_upper.root(), "work", 0o755))
            .unwrap()
            .handle;
        write_file(&*raw_upper, &upper_root, "src_f", 0o644, b"src-upper");
        write_file(&*raw_upper, &upper_root, "dst_f", 0o644, b"dst-upper");

        let fault_fs = Rc::new(DoubleFaultRenameFs {
            inner: raw_upper.clone(),
            fail_whiteout: Cell::new(true),
            rename_calls: Cell::new(0),
            // Call 1 = park dst_f -> work; Call 2 = src_f -> dst_f; Call 3 = rollback dst_f -> src_f (FAIL!).
            fail_rename_from_call: Cell::new(Some(3)),
        });
        let ovl = OverlayFs::new_rw(
            vec![make_layer(&base, base.root(), "base")],
            OverlayUpper {
                fs: fault_fs.clone(),
                upper_root: upper_root.clone(),
                work_root: work_root.clone(),
            },
            OverlayConfig {
                allow_volatile_upper: true,
                ..OverlayConfig::default()
            },
        )
        .unwrap();
        let root = ovl.root();
        let _ = run(ovl.lookup(&rc, &root, "src_f")).unwrap();
        let _ = run(ovl.lookup(&rc, &root, "dst_f")).unwrap();

        assert_eq!(
            run(ovl.rename(&rc, &root, "src_f", &root, "dst_f", RenameFlags::empty())),
            Err(Errno::EIO)
        );
        let work_entries = run(raw_upper.read_dir(&rc, &work_root)).unwrap();
        assert_eq!(
            work_entries.len(),
            1,
            "double-fault rollback must preserve parked_dst in work_root"
        );
        let parked_h = run(raw_upper.lookup(&rc, &work_root, &work_entries[0].name))
            .unwrap()
            .handle;
        assert_eq!(read_all(&*raw_upper, &rc, &parked_h), b"dst-upper");
        assert_eq!(read_path_str(&ovl, &["dst_f"]), "src-upper");
        assert_eq!(read_path_str(&ovl, &["src_f"]), "src-lower");
    }

    // 2. File rename double-fault: whiteout fails ENOSPC, rollback Step 1 (`dst -> src`) succeeds,
    //    rollback Step 2 (`work -> dst`) fails EIO!
    //    - Must return `Err(Errno::EIO)`, preserve `parked_dst` ("dst-upper") in `work_root`,
    //      and invalidate stale `dst_f` cache!
    {
        let base = memfs("m10-file-base-2");
        write_file(&*base, &base.root(), "src_f", 0o644, b"src-lower");
        let raw_upper = memfs("m10-file-upper-2");
        let upper_root = run(raw_upper.mkdir(&rc, &raw_upper.root(), "upper", 0o755))
            .unwrap()
            .handle;
        let work_root = run(raw_upper.mkdir(&rc, &raw_upper.root(), "work", 0o755))
            .unwrap()
            .handle;
        write_file(&*raw_upper, &upper_root, "src_f", 0o644, b"src-upper");
        write_file(&*raw_upper, &upper_root, "dst_f", 0o644, b"dst-upper");

        let fault_fs = Rc::new(DoubleFaultRenameFs {
            inner: raw_upper.clone(),
            fail_whiteout: Cell::new(true),
            rename_calls: Cell::new(0),
            // Call 1 = park dst_f -> work; Call 2 = src_f -> dst_f; Call 3 = rollback dst_f -> src_f;
            // Call 4 = restore work -> dst_f (FAIL!).
            fail_rename_from_call: Cell::new(Some(4)),
        });
        let ovl = OverlayFs::new_rw(
            vec![make_layer(&base, base.root(), "base")],
            OverlayUpper {
                fs: fault_fs.clone(),
                upper_root: upper_root.clone(),
                work_root: work_root.clone(),
            },
            OverlayConfig {
                allow_volatile_upper: true,
                ..OverlayConfig::default()
            },
        )
        .unwrap();
        let root = ovl.root();
        let _ = run(ovl.lookup(&rc, &root, "src_f")).unwrap();
        let _ = run(ovl.lookup(&rc, &root, "dst_f")).unwrap();

        assert_eq!(
            run(ovl.rename(&rc, &root, "src_f", &root, "dst_f", RenameFlags::empty())),
            Err(Errno::EIO)
        );
        let work_entries = run(raw_upper.read_dir(&rc, &work_root)).unwrap();
        assert_eq!(
            work_entries.len(),
            1,
            "double-fault file restore failure must preserve parked_dst in work_root"
        );
        let parked_h = run(raw_upper.lookup(&rc, &work_root, &work_entries[0].name))
            .unwrap()
            .handle;
        assert_eq!(read_all(&*raw_upper, &rc, &parked_h), b"dst-upper");
        assert_eq!(read_path_str(&ovl, &["src_f"]), "src-upper");
        assert_eq!(
            run(ovl.lookup(&rc, &root, "dst_f")),
            Err(Errno::ENOENT),
            "stale cached dst_f must be invalidated after failed parked_dst restore"
        );
    }

    // 3. File rename double-fault: initial `src_f -> dst_f` fails EIO AND restore `work -> dst_f` fails EIO!
    //    - Must return `Err(Errno::EIO)`, preserve `parked_dst` ("dst-upper") in `work_root`,
    //      and invalidate stale `dst_f` cache!
    {
        let base = memfs("m10-file-base-3");
        let raw_upper = memfs("m10-file-upper-3");
        let upper_root = run(raw_upper.mkdir(&rc, &raw_upper.root(), "upper", 0o755))
            .unwrap()
            .handle;
        let work_root = run(raw_upper.mkdir(&rc, &raw_upper.root(), "work", 0o755))
            .unwrap()
            .handle;
        write_file(&*raw_upper, &upper_root, "src_f", 0o644, b"src-upper");
        write_file(&*raw_upper, &upper_root, "dst_f", 0o644, b"dst-upper");

        let fault_fs = Rc::new(DoubleFaultRenameFs {
            inner: raw_upper.clone(),
            fail_whiteout: Cell::new(false),
            rename_calls: Cell::new(0),
            // Call 1 = park dst_f -> work; Call 2 = src_f -> dst_f (FAIL!); Call 3 = restore work -> dst_f (FAIL!).
            fail_rename_from_call: Cell::new(Some(2)),
        });
        let ovl = OverlayFs::new_rw(
            vec![make_layer(&base, base.root(), "base")],
            OverlayUpper {
                fs: fault_fs.clone(),
                upper_root: upper_root.clone(),
                work_root: work_root.clone(),
            },
            OverlayConfig {
                allow_volatile_upper: true,
                ..OverlayConfig::default()
            },
        )
        .unwrap();
        let root = ovl.root();
        let _ = run(ovl.lookup(&rc, &root, "src_f")).unwrap();
        let _ = run(ovl.lookup(&rc, &root, "dst_f")).unwrap();

        assert_eq!(
            run(ovl.rename(&rc, &root, "src_f", &root, "dst_f", RenameFlags::empty())),
            Err(Errno::EIO)
        );
        let work_entries = run(raw_upper.read_dir(&rc, &work_root)).unwrap();
        assert_eq!(
            work_entries.len(),
            1,
            "failed rename + failed restore must preserve parked_dst in work_root"
        );
        let parked_h = run(raw_upper.lookup(&rc, &work_root, &work_entries[0].name))
            .unwrap()
            .handle;
        assert_eq!(read_all(&*raw_upper, &rc, &parked_h), b"dst-upper");
        assert_eq!(read_path_str(&ovl, &["src_f"]), "src-upper");
        assert_eq!(
            run(ovl.lookup(&rc, &root, "dst_f")),
            Err(Errno::ENOENT),
            "stale cached dst_f must be invalidated after failed parked_dst restore"
        );
    }

    // 4. Directory rename double-fault: whiteout fails ENOSPC, rollback Step 1 succeeds,
    //    rollback Step 2 (`work -> dst_d`) fails EIO!
    //    - Must return `Err(Errno::EIO)`, preserve `parked_dst` in `work_root`, and invalidate stale `dst_d` cache!
    {
        let base = memfs("m10-dir-base");
        run(base.mkdir(&rc, &base.root(), "src_d", 0o755)).unwrap();
        let raw_upper = memfs("m10-dir-upper");
        let upper_root = run(raw_upper.mkdir(&rc, &raw_upper.root(), "upper", 0o755))
            .unwrap()
            .handle;
        let work_root = run(raw_upper.mkdir(&rc, &raw_upper.root(), "work", 0o755))
            .unwrap()
            .handle;
        let u_src_d = run(raw_upper.mkdir(&rc, &upper_root, "src_d", 0o755))
            .unwrap()
            .handle;
        run(raw_upper.setxattr(
            &rc,
            &u_src_d,
            OVERLAY_OPAQUE_XATTR,
            b"y",
            XattrFlags::empty(),
        ))
        .unwrap();
        write_file(&*raw_upper, &u_src_d, "inside.txt", 0o644, b"dir-body");
        let u_dst_d = run(raw_upper.mkdir(&rc, &upper_root, "dst_d", 0o755))
            .unwrap()
            .handle;
        run(raw_upper.setxattr(&rc, &u_dst_d, "user.tag", b"keep-dst-dir", XattrFlags::empty()))
            .unwrap();

        let fault_fs = Rc::new(DoubleFaultRenameFs {
            inner: raw_upper.clone(),
            fail_whiteout: Cell::new(true),
            rename_calls: Cell::new(0),
            // Call 1 = park dst_d -> work; Call 2 = src_d -> dst_d; Call 3 = rollback dst_d -> src_d;
            // Call 4 = restore work -> dst_d (FAIL!).
            fail_rename_from_call: Cell::new(Some(4)),
        });
        let ovl = OverlayFs::new_rw(
            vec![make_layer(&base, base.root(), "base")],
            OverlayUpper {
                fs: fault_fs.clone(),
                upper_root: upper_root.clone(),
                work_root: work_root.clone(),
            },
            OverlayConfig {
                allow_volatile_upper: true,
                ..OverlayConfig::default()
            },
        )
        .unwrap();
        let root = ovl.root();
        let _ = run(ovl.lookup(&rc, &root, "src_d")).unwrap();
        let _ = run(ovl.lookup(&rc, &root, "dst_d")).unwrap();

        assert_eq!(
            run(ovl.rename(&rc, &root, "src_d", &root, "dst_d", RenameFlags::empty())),
            Err(Errno::EIO)
        );
        let work_entries = run(raw_upper.read_dir(&rc, &work_root)).unwrap();
        assert_eq!(
            work_entries.len(),
            1,
            "double-fault dir rollback must preserve parked_dst in work_root"
        );
        let parked_d = run(raw_upper.lookup(&rc, &work_root, &work_entries[0].name))
            .unwrap()
            .handle;
        assert_eq!(
            run(raw_upper.getxattr(&rc, &parked_d, "user.tag")).unwrap(),
            b"keep-dst-dir"
        );
        assert_eq!(read_path_str(&ovl, &["src_d", "inside.txt"]), "dir-body");
        assert_eq!(
            run(ovl.lookup(&rc, &root, "dst_d")),
            Err(Errno::ENOENT),
            "stale cached dst_d must be invalidated after failed parked_dst restore"
        );
    }
}

#[test]
fn underlying_lower_origin_unwraps_stacked_overlays_and_rejects_upper() {
    let rc = root_cred();

    let base = memfs("origin-base");
    let base_bin = write_file(&*base, &base.root(), "svc.bin", 0o755, b"immutable-base");
    let base_copy = write_file(&*base, &base.root(), "mutable.bin", 0o755, b"lower-orig");

    let ext = memfs("origin-ext");
    let ext_bin = write_file(&*ext, &ext.root(), "ext.bin", 0o755, b"immutable-ext");

    // Non-overlay leaf filesystem defaults to `None`.
    assert_eq!(base.underlying_lower_origin(base_bin.node), None);

    // 1. Single-layer RW OverlayFs (2 lowers: ext over base + volatile upperdir).
    let (_u1_fs, upper1) = make_upper("origin-u1");
    let ovl1 = Rc::new(
        OverlayFs::new_rw(
            vec![
                make_layer(&ext, ext.root(), "ext"),
                make_layer(&base, base.root(), "base"),
            ],
            upper1,
            OverlayConfig {
                allow_volatile_upper: true,
                ..OverlayConfig::default()
            },
        )
        .unwrap(),
    );

    let ovl1_base_h = run(ovl1.lookup(&rc, &ovl1.root(), "svc.bin"))
        .unwrap()
        .handle;
    let ovl1_ext_h = run(ovl1.lookup(&rc, &ovl1.root(), "ext.bin"))
        .unwrap()
        .handle;
    let ovl1_mut_h = run(ovl1.lookup(&rc, &ovl1.root(), "mutable.bin"))
        .unwrap()
        .handle;

    // Untouched lower files return their exact underlying `(FsId, NodeId)`.
    assert_eq!(
        ovl1.underlying_lower_origin(ovl1_base_h.node),
        Some((base.id().clone(), base_bin.node))
    );
    assert_eq!(
        ovl1.underlying_lower_origin(ovl1_ext_h.node),
        Some((ext.id().clone(), ext_bin.node))
    );
    assert_eq!(
        ovl1.underlying_lower_origin(ovl1_mut_h.node),
        Some((base.id().clone(), base_copy.node))
    );

    // Unknown or wrong-generation NodeId returns `None`.
    assert_eq!(
        ovl1.underlying_lower_origin(os_vfs::NodeId {
            ino: ovl1_base_h.node.ino,
            generation: ovl1_base_h.node.generation + 1,
        }),
        None
    );
    assert_eq!(
        ovl1.underlying_lower_origin(os_vfs::NodeId {
            ino: 999_999,
            generation: 1,
        }),
        None
    );

    // Copy-up into volatile upperdir immediately invalidates lower-only origin (`None`).
    let mut w_opts = OpenOptions::new();
    w_opts.write(true);
    let mut_open = run(ovl1.open(&rc, &ovl1_mut_h, &w_opts)).unwrap();
    run(ovl1.write_at(&mut_open, b"tampered", WriteAt::Offset(0))).unwrap();
    run(ovl1.release(&mut_open)).unwrap();
    assert_eq!(ovl1.underlying_lower_origin(ovl1_mut_h.node), None);

    // Newly created file in volatile upperdir returns `None`.
    let ovl1_created_h = write_file(&*ovl1, &ovl1.root(), "upper-only.bin", 0o755, b"volatile");
    assert_eq!(ovl1.underlying_lower_origin(ovl1_created_h.node), None);

    // 2. Two-layer stacked OverlayFs (`ovl2` RW stacked on top of `ovl1` as its lower layer).
    let (_u2_fs, upper2) = make_upper("origin-u2");
    let ovl2 = OverlayFs::new_rw(
        vec![OverlayLayer {
            fs: Rc::clone(&ovl1) as Rc<dyn Filesystem>,
            root: ovl1.root(),
            label: "ovl1".to_string(),
        }],
        upper2,
        OverlayConfig {
            allow_volatile_upper: true,
            ..OverlayConfig::default()
        },
    )
    .unwrap();

    // Untouched files unwrap recursively across both OverlayFs layers to the real leaf origin.
    let ovl2_base_h = run(ovl2.lookup(&rc, &ovl2.root(), "svc.bin"))
        .unwrap()
        .handle;
    let ovl2_ext_h = run(ovl2.lookup(&rc, &ovl2.root(), "ext.bin"))
        .unwrap()
        .handle;
    assert_eq!(
        ovl2.underlying_lower_origin(ovl2_base_h.node),
        Some((base.id().clone(), base_bin.node))
    );
    assert_eq!(
        ovl2.underlying_lower_origin(ovl2_ext_h.node),
        Some((ext.id().clone(), ext_bin.node))
    );

    // Files modified/created in the INNER overlay's volatile upperdir must NOT unwrap to any lower origin.
    let ovl2_inner_mut_h = run(ovl2.lookup(&rc, &ovl2.root(), "mutable.bin"))
        .unwrap()
        .handle;
    let ovl2_inner_new_h = run(ovl2.lookup(&rc, &ovl2.root(), "upper-only.bin"))
        .unwrap()
        .handle;
    assert_eq!(ovl2.underlying_lower_origin(ovl2_inner_mut_h.node), None);
    assert_eq!(ovl2.underlying_lower_origin(ovl2_inner_new_h.node), None);

    // Copying up or creating directly in the OUTER overlay's volatile upperdir returns `None`.
    let outer_open = run(ovl2.open(&rc, &ovl2_base_h, &w_opts)).unwrap();
    run(ovl2.write_at(&outer_open, b"outer-copyup", WriteAt::Offset(0))).unwrap();
    run(ovl2.release(&outer_open)).unwrap();
    assert_eq!(ovl2.underlying_lower_origin(ovl2_base_h.node), None);

    let ovl2_created_h = write_file(&ovl2, &ovl2.root(), "outer-only.bin", 0o755, b"outer-new");
    assert_eq!(ovl2.underlying_lower_origin(ovl2_created_h.node), None);
}
