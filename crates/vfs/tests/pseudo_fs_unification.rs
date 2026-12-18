//! Integration tests for the complete Linux-unified pseudo-filesystem suite under `vfs::fs`:
//! - Mountable: `proc` (`/proc`, incl. `/proc/filesystems`, `/proc/sys/kernel/*`, stats),
//!   `sysfs` (`/sys`, built on `kernfs`), `cgroup2` (`/sys/fs/cgroup`), `devtmpfs`, `devpts`,
//!   `tmpfs`, `ramfs`, `mqueue` (`/dev/mqueue`), `securityfs` (`/sys/kernel/security`),
//!   `debugfs` (`/sys/kernel/debug`, root-only live `KernMounts` diagnostics)
//! - Kernel-internal (`kern_mount`): `pipefs` (incl. `F_SETPIPE_SZ`), `sockfs`, `nsfs`,
//!   `anon_inodefs` (incl. `EventFd`, `TimerFd`, `SignalFd`, `EpollFd`, `PidFd` + `/proc/<pid>/fdinfo`)

use abi::Errno;
use abi::contract::{fs_magic, mount_flags, unshare_flags};
use abi::socket::SOCK_STREAM;
use os_core::permissions::Identity;
use os_vfs::fs::anon_inodes::{QueuedSignal, SIGNALFD_SIGINFO_SIZE};
use os_vfs::fs::cgroupfs::{CgroupFs, InMemoryCgroupBridge};
use os_vfs::fs::debugfs::new_debugfs;
use os_vfs::fs::memfs::MemFs;
use os_vfs::fs::mqueue::MqueueFs;
use os_vfs::fs::pipefs::PIPE_BUF;
use os_vfs::fs::procfs::{EmptyProcProvider, ProcFs};
use os_vfs::fs::securityfs::new_securityfs;
use os_vfs::fs::sockfs::SocketTransport;
use os_vfs::fs::sysfs::{
    SysBlockDevice, SysFsProvider, SysKernelInfo, SysNetDevice, loopback_net_device, new_sysfs,
};
use os_vfs::{
    Cred, DefaultFilesystemFactory, Filesystem, FsId, FsType, MountBacking, MountFlags, SeekFrom,
    StartAnchor, Timespec, Vfs, now_or_never,
};
use std::cell::Cell;
use std::collections::BTreeSet;
use std::future::Future;
use std::rc::Rc;

fn run<F: Future>(fut: F) -> F::Output {
    now_or_never(fut).expect("local in-memory VFS future must complete immediately")
}

fn read_text(vfs: &Vfs, pid: u32, path: &str) -> Result<String, Errno> {
    let fd = run(vfs.openat(pid, StartAnchor::Root, path, abi::O_RDONLY, 0))?;
    let mut out = Vec::new();
    let mut chunk = [0u8; 256];
    loop {
        let n = run(vfs.read(pid, fd, &mut chunk))?;
        if n == 0 {
            break;
        }
        out.extend_from_slice(&chunk[..n]);
    }
    let _ = run(vfs.close(pid, fd));
    Ok(String::from_utf8(out).expect("utf-8"))
}

fn write_text(vfs: &Vfs, pid: u32, path: &str, data: &str) -> Result<usize, Errno> {
    let fd = run(vfs.openat(
        pid,
        StartAnchor::Root,
        path,
        abi::O_WRONLY | abi::O_CREAT | abi::O_TRUNC,
        0o644,
    ))?;
    let res = run(vfs.write(pid, fd, data.as_bytes()));
    let _ = run(vfs.close(pid, fd));
    res
}

struct MockSysProvider;

impl SysFsProvider for MockSysProvider {
    fn block_devices(&self) -> Vec<SysBlockDevice> {
        vec![
            SysBlockDevice {
                name: "vd0".into(),
                dev_major: 254,
                dev_minor: 0,
                read_only: false,
                sectors: 16384,
                logical_block_size: 4096,
                physical_block_size: 4096,
                removable: false,
                backing_file: None,
                partitions: vec![os_vfs::sysfs::SysBlockPartition {
                    name: "vd0p1".into(),
                    partition: 1,
                    start_lba: 2048,
                    sectors: 8192,
                    dev_major: 254,
                    dev_minor: 1,
                    read_only: false,
                }],
                slaves: Vec::new(),
            },
            SysBlockDevice {
                name: "loop0".into(),
                dev_major: 7,
                dev_minor: 0,
                read_only: true,
                sectors: 2048,
                logical_block_size: 512,
                physical_block_size: 512,
                removable: false,
                backing_file: Some("/tmp/disk.img".into()),
                partitions: Vec::new(),
                slaves: Vec::new(),
            },
        ]
    }

    fn net_devices(&self) -> Vec<SysNetDevice> {
        vec![
            loopback_net_device(),
            SysNetDevice {
                name: "tun0".into(),
                ifindex: 2,
                mtu: 1420,
                operstate: "up".into(),
                link_type: 65534,
                flags: 0x1091,
                address: "00:00:00:00:00:00".into(),
            },
        ]
    }

    fn kernel_info(&self) -> SysKernelInfo {
        SysKernelInfo {
            ostype: "OS".into(),
            osrelease: "2.0-test".into(),
            hostname: "unit-host".into(),
            pid_max: 4_194_304,
            cgroup_features: "pids memory io devices kill".into(),
        }
    }
}

fn boot_unified_vfs() -> (Vfs, Rc<MqueueFs>) {
    let clock: Rc<dyn Fn() -> (u64, u32)> = Rc::new(|| (1_700_000_000, 0));
    let factory = Rc::new(DefaultFilesystemFactory::new(Rc::clone(&clock)));
    let root_fs = Rc::new(MemFs::new(
        FsId("root".into()),
        1,
        0,
        0,
        0o755,
        Box::new(|| (1_700_000_000, 0)),
    ));
    let root_backing = Rc::new(MountBacking::new(root_fs, FsType::TmpFs));
    let vfs = run(Vfs::boot("inst-pseudo", root_backing, "tmpfs", factory)).unwrap();

    run(vfs.mkdirat(1, StartAnchor::Root, "/proc", 0o555)).unwrap();
    run(vfs.mkdirat(1, StartAnchor::Root, "/sys", 0o555)).unwrap();
    run(vfs.mkdirat(1, StartAnchor::Root, "/dev", 0o755)).unwrap();
    run(vfs.mkdirat(1, StartAnchor::Root, "/dev/mqueue", 0o1777)).unwrap();
    run(vfs.mkdirat(1, StartAnchor::Root, "/mnt", 0o755)).unwrap();
    run(vfs.mkdirat(1, StartAnchor::Root, "/mnt/ram", 0o755)).unwrap();

    let sys_ns = vfs.system_namespace();
    let cred = Cred::root();
    let ts = Timespec {
        sec: 1_700_000_000,
        nsec: 0,
    };

    let proc_fs = Rc::new(ProcFs::new(FsId("proc".into()), ts, EmptyProcProvider));
    proc_fs.bind_bridge(vfs.proc_bridge());
    run(vfs.mount_on_namespace(
        &sys_ns,
        &cred,
        Rc::new(MountBacking::new(proc_fs as Rc<dyn Filesystem>, FsType::Proc)),
        None,
        "proc",
        "/proc",
        MountFlags {
            rdonly: true,
            nosuid: true,
            nodev: true,
            noexec: true,
            ..MountFlags::default()
        },
        mount_flags::MS_RDONLY
            | mount_flags::MS_NOSUID
            | mount_flags::MS_NODEV
            | mount_flags::MS_NOEXEC,
        None,
    ))
    .unwrap();

    let sys_fs = Rc::new(new_sysfs(FsId("sysfs".into()), ts, MockSysProvider));
    run(vfs.mount_on_namespace(
        &sys_ns,
        &cred,
        Rc::new(MountBacking::new(sys_fs as Rc<dyn Filesystem>, FsType::SysFs)),
        None,
        "sysfs",
        "/sys",
        MountFlags {
            nosuid: true,
            nodev: true,
            noexec: true,
            ..MountFlags::default()
        },
        mount_flags::MS_NOSUID | mount_flags::MS_NODEV | mount_flags::MS_NOEXEC,
        None,
    ))
    .unwrap();

    let cg_fs = Rc::new(CgroupFs::new(
        FsId("cgroup2".into()),
        ts,
        Rc::new(InMemoryCgroupBridge::new()),
    ));
    run(vfs.mount_on_namespace(
        &sys_ns,
        &cred,
        Rc::new(MountBacking::new(
            cg_fs as Rc<dyn Filesystem>,
            FsType::Cgroup2,
        )),
        None,
        "cgroup2",
        "/sys/fs/cgroup",
        MountFlags {
            nosuid: true,
            nodev: true,
            noexec: true,
            ..MountFlags::default()
        },
        mount_flags::MS_NOSUID | mount_flags::MS_NODEV | mount_flags::MS_NOEXEC,
        None,
    ))
    .unwrap();

    let sec_fs = Rc::new(new_securityfs(FsId("securityfs".into()), ts));
    run(vfs.mount_on_namespace(
        &sys_ns,
        &cred,
        Rc::new(MountBacking::new(
            sec_fs as Rc<dyn Filesystem>,
            FsType::SecurityFs,
        )),
        None,
        "securityfs",
        "/sys/kernel/security",
        MountFlags {
            nosuid: true,
            nodev: true,
            noexec: true,
            ..MountFlags::default()
        },
        mount_flags::MS_NOSUID | mount_flags::MS_NODEV | mount_flags::MS_NOEXEC,
        None,
    ))
    .unwrap();

    let dbg_fs = Rc::new(new_debugfs(
        FsId("debugfs".into()),
        ts,
        Some(vfs.kern_mounts().clone()),
    ));
    run(vfs.mount_on_namespace(
        &sys_ns,
        &cred,
        Rc::new(MountBacking::new(
            dbg_fs as Rc<dyn Filesystem>,
            FsType::DebugFs,
        )),
        None,
        "debugfs",
        "/sys/kernel/debug",
        MountFlags {
            nosuid: true,
            nodev: true,
            noexec: true,
            ..MountFlags::default()
        },
        mount_flags::MS_NOSUID | mount_flags::MS_NODEV | mount_flags::MS_NOEXEC,
        None,
    ))
    .unwrap();

    let mq_fs = Rc::new(MqueueFs::new(FsId("mqueue".into()), ts));
    run(vfs.mount_on_namespace(
        &sys_ns,
        &cred,
        Rc::new(MountBacking::new(
            Rc::clone(&mq_fs) as Rc<dyn Filesystem>,
            FsType::Mqueue,
        )),
        None,
        "mqueue",
        "/dev/mqueue",
        MountFlags {
            nosuid: true,
            nodev: true,
            noexec: true,
            ..MountFlags::default()
        },
        mount_flags::MS_NOSUID | mount_flags::MS_NODEV | mount_flags::MS_NOEXEC,
        None,
    ))
    .unwrap();

    (vfs, mq_fs)
}

#[test]
fn sysfs_proc_securityfs_debugfs_ramfs_and_mqueue_match_linux() {
    let (vfs, mq_fs) = boot_unified_vfs();

    // 1. `/proc` standard Linux virtual files (`/proc/filesystems`, `/proc/sys/kernel/*`, stats)
    let filesystems = read_text(&vfs, 1, "/proc/filesystems").unwrap();
    for line in [
        "nodev\tsysfs",
        "nodev\tproc",
        "nodev\tcgroup2",
        "nodev\tmqueue",
        "nodev\tsecurityfs",
        "nodev\tdebugfs",
        "nodev\tpipefs",
        "nodev\tsockfs",
        "nodev\tnsfs",
        "nodev\tanon_inodefs",
        "\tcowfs",
    ] {
        assert!(filesystems.contains(line), "missing {line} in:\n{filesystems}");
    }
    assert!(read_text(&vfs, 1, "/proc/version").unwrap().contains("OS version"));
    assert!(read_text(&vfs, 1, "/proc/meminfo").unwrap().contains("MemTotal:"));
    assert!(read_text(&vfs, 1, "/proc/cpuinfo").unwrap().contains("WasmVM"));
    assert!(read_text(&vfs, 1, "/proc/stat").unwrap().contains("processes "));
    assert!(read_text(&vfs, 1, "/proc/loadavg").unwrap().contains("0.00"));
    assert_eq!(read_text(&vfs, 1, "/proc/sys/kernel/ostype").unwrap(), "OS\n");
    assert_eq!(
        read_text(&vfs, 1, "/proc/sys/kernel/pid_max").unwrap(),
        "4194304\n"
    );

    // 2. `/sys` (`sysfs` over `kernfs`)
    let sf = run(vfs.statfs(1, StartAnchor::Root, "/sys")).unwrap();
    assert_eq!(sf.f_type, fs_magic::SYSFS_MAGIC);
    assert_eq!(sf.fstype, "sysfs");
    assert_eq!(read_text(&vfs, 1, "/sys/block/vd0/dev").unwrap(), "254:0\n");
    assert_eq!(read_text(&vfs, 1, "/sys/block/vd0/size").unwrap(), "16384\n");
    assert_eq!(
        read_text(&vfs, 1, "/sys/block/vd0/vd0p1/dev").unwrap(),
        "254:1\n"
    );
    assert_eq!(
        read_text(&vfs, 1, "/sys/block/vd0/vd0p1/start").unwrap(),
        "2048\n"
    );
    assert_eq!(
        read_text(&vfs, 1, "/sys/block/vd0/vd0p1/size").unwrap(),
        "8192\n"
    );
    assert_eq!(
        read_text(&vfs, 1, "/sys/block/vd0/vd0p1/partition").unwrap(),
        "1\n"
    );
    assert_eq!(
        read_text(&vfs, 1, "/sys/class/block/vd0p1/dev").unwrap(),
        "254:1\n"
    );
    assert_eq!(
        read_text(&vfs, 1, "/sys/block/loop0/loop/backing_file").unwrap(),
        "/tmp/disk.img\n"
    );
    assert_eq!(
        read_text(&vfs, 1, "/sys/class/block/vd0/dev").unwrap(),
        "254:0\n"
    );
    assert_eq!(
        read_text(&vfs, 1, "/sys/bus/virtio/devices/vd0/dev").unwrap(),
        "254:0\n"
    );
    assert_eq!(
        read_text(&vfs, 1, "/sys/class/misc/tun/dev").unwrap(),
        "10:200\n"
    );
    assert_eq!(read_text(&vfs, 1, "/sys/class/net/tun0/mtu").unwrap(), "1420\n");
    assert_eq!(read_text(&vfs, 1, "/sys/kernel/hostname").unwrap(), "unit-host\n");
    assert_eq!(
        write_text(&vfs, 1, "/sys/kernel/hostname", "hacked\n"),
        Err(Errno::EACCES)
    );

    // 3. `/sys/kernel/security` (`securityfs` over `kernfs`)
    let sec_sf = run(vfs.statfs(1, StartAnchor::Root, "/sys/kernel/security")).unwrap();
    assert_eq!(sec_sf.f_type, fs_magic::SECURITYFS_MAGIC);
    assert!(
        read_text(&vfs, 1, "/sys/kernel/security/lsm")
            .unwrap()
            .contains("posix_acl")
    );

    // 4. `/sys/kernel/debug` (`debugfs` over `kernfs`, root-only!)
    let dbg_sf = run(vfs.statfs(1, StartAnchor::Root, "/sys/kernel/debug")).unwrap();
    assert_eq!(dbg_sf.f_type, fs_magic::DEBUGFS_MAGIC);
    let (p_r, p_w) = vfs.pipe(1, true, true).unwrap();
    let km_text = read_text(&vfs, 1, "/sys/kernel/debug/kern_mounts").unwrap();
    assert!(km_text.contains("pipefs\t1\n"), "kern_mounts: {km_text}");
    run(vfs.close(1, p_r)).unwrap();
    run(vfs.close(1, p_w)).unwrap();

    // Non-root cannot access `/sys/kernel/debug` (`EACCES`)
    vfs.fork_process(1, 30, 0).unwrap();
    vfs.set_cred(
        30,
        Cred::new(Identity {
            id: 1000,
            group: 1000,
            groups: BTreeSet::from([1000]),
        }),
    )
    .unwrap();
    assert_eq!(
        read_text(&vfs, 30, "/sys/kernel/debug/kern_mounts"),
        Err(Errno::EACCES)
    );

    // 5. `ramfs` mount via `DefaultFilesystemFactory`
    run(vfs.mount(1, "ramfs", "/mnt/ram", Some("ramfs"), 0, None)).unwrap();
    let ram_sf = run(vfs.statfs(1, StartAnchor::Root, "/mnt/ram")).unwrap();
    assert_eq!(ram_sf.f_type, fs_magic::RAMFS_MAGIC);
    assert_eq!(ram_sf.fstype, "ramfs");
    write_text(&vfs, 1, "/mnt/ram/hello.txt", "ram-ok").unwrap();
    assert_eq!(read_text(&vfs, 1, "/mnt/ram/hello.txt").unwrap(), "ram-ok");

    // 6. `/dev/mqueue` (`mqueue` POSIX message queue FS)
    let mq_sf = run(vfs.statfs(1, StartAnchor::Root, "/dev/mqueue")).unwrap();
    assert_eq!(mq_sf.f_type, fs_magic::MQUEUE_MAGIC);
    assert_eq!(mq_sf.fstype, "mqueue");
    assert_eq!(
        run(vfs.mkdirat(1, StartAnchor::Root, "/dev/mqueue/subdir", 0o755)),
        Err(Errno::EPERM)
    );
    let mq_fd = run(vfs.openat(
        1,
        StartAnchor::Root,
        "/dev/mqueue/jobs",
        abi::O_RDWR | abi::O_CREAT | abi::O_EXCL,
        0o600,
    ))
    .unwrap();
    let mq_open = vfs
        .process_fds(1)
        .unwrap()
        .borrow()
        .get(mq_fd)
        .unwrap()
        .open_ref()
        .clone();
    run(mq_fs.send(&mq_open, 1, b"low".to_vec(), true)).unwrap();
    run(mq_fs.send(&mq_open, 10, b"high".to_vec(), true)).unwrap();
    let status = read_text(&vfs, 1, "/dev/mqueue/jobs").unwrap();
    assert!(status.starts_with("QSIZE:7"), "status: {status}");
    assert_eq!(
        run(mq_fs.receive(&mq_open, true)).unwrap(),
        (10, b"high".to_vec())
    );
    assert_eq!(
        run(mq_fs.receive(&mq_open, true)).unwrap(),
        (1, b"low".to_vec())
    );
    assert_eq!(run(mq_fs.receive(&mq_open, true)), Err(Errno::EAGAIN));
    run(vfs.close(1, mq_fd)).unwrap();
    run(vfs.unlinkat(1, StartAnchor::Root, "/dev/mqueue/jobs", false)).unwrap();
    assert_eq!(read_text(&vfs, 1, "/dev/mqueue/jobs"), Err(Errno::ENOENT));
}

#[test]
fn an_unlinked_queue_keeps_its_open_description_and_private_mode() {
    let (vfs, mq) = boot_unified_vfs();
    let path = "/dev/mqueue/private";
    let create = || {
        run(vfs.openat(
            1,
            StartAnchor::Root,
            path,
            abi::O_RDWR | abi::O_EXCL | abi::O_CREAT,
            0o600,
        ))
        .unwrap()
    };
    let old = create();
    let old_open = vfs
        .process_fds(1)
        .unwrap()
        .borrow()
        .get(old)
        .unwrap()
        .open_ref()
        .clone();
    let user = Cred::new(Identity {
        id: 1000,
        group: 1000,
        groups: BTreeSet::from([1000]),
    });
    vfs.spawn_process(30, 1, user, None, None, None).unwrap();
    for mode in [abi::O_RDONLY, abi::O_WRONLY, abi::O_RDWR] {
        assert_eq!(
            run(vfs.openat(30, StartAnchor::Root, path, mode, 0)),
            Err(Errno::EACCES)
        );
    }
    run(mq.send(&old_open, 1, vec![0; 7], true)).unwrap();
    run(vfs.unlinkat(1, StartAnchor::Root, path, false)).unwrap();
    let new = create();
    let new_open = vfs
        .process_fds(1)
        .unwrap()
        .borrow()
        .get(new)
        .unwrap()
        .open_ref()
        .clone();
    run(mq.send(&new_open, 1, vec![0; 3], true)).unwrap();
    // Sending on the unlinked `old_open` still delivers to the old unlinked queue, not `new`!
    run(mq.send(&old_open, 2, vec![1; 2], true)).unwrap();
    assert_eq!(mq.getattr(&old_open).unwrap().qsize_bytes, 9);
    assert_eq!(mq.getattr(&new_open).unwrap().qsize_bytes, 3);
    assert_eq!(
        run(mq.receive(&old_open, true)).unwrap(),
        (2, vec![1; 2])
    );
    for (fd, bytes, links) in [(old, 7, 0), (new, 3, 1)] {
        let mut status = [0; 128];
        let n = run(vfs.pread(1, fd, &mut status, 0)).unwrap();
        assert!(
            std::str::from_utf8(&status[..n])
                .unwrap()
                .starts_with(&format!("QSIZE:{bytes} "))
        );
        assert_eq!(run(vfs.fstat(1, fd)).unwrap().nlink, links);
        run(vfs.close(1, fd)).unwrap();
    }
}

#[test]
fn debug_metadata_requires_root_and_removed_cgroup_handles_stay_stale() {
    let ts = Timespec { sec: 1, nsec: 0 };
    let root = Cred::root();
    let guest = Cred::new(Identity {
        id: 1000,
        group: 1000,
        groups: BTreeSet::from([1000]),
    });
    let debug = new_debugfs(FsId("debug".into()), ts, None);
    let info = run(debug.lookup(&root, &debug.root(), "vfs_info"))
        .unwrap()
        .handle;
    assert_eq!(run(debug.metadata(&guest, &info)), Err(Errno::EACCES));
    assert_eq!(
        run(debug.setattr(&guest, &info, &Default::default())),
        Err(Errno::EACCES)
    );
    let cg = CgroupFs::new(FsId("cg".into()), ts, Rc::new(InMemoryCgroupBridge::new()));
    let user = run(cg.lookup(&root, &cg.root(), "user")).unwrap().handle;
    let old = run(cg.mkdir(&root, &user, "delegate", 0o755))
        .unwrap()
        .handle;
    let ctl = run(cg.lookup(&root, &old, "pids.max")).unwrap().handle;
    run(cg.rmdir(&root, &user, "delegate")).unwrap();
    let new = run(cg.mkdir(&root, &user, "delegate", 0o755))
        .unwrap()
        .handle;
    assert_ne!(old.node.ino, new.node.ino);
    assert_ne!(
        ctl.node.ino,
        run(cg.lookup(&root, &new, "pids.max"))
            .unwrap()
            .handle
            .node
            .ino
    );
    for dangling in [old, ctl] {
        assert_eq!(run(cg.metadata(&root, &dangling)), Err(Errno::ESTALE));
    }
}

#[test]
fn cgroup2_supports_mkdir_rmdir_controls_pid_attach_and_delegation() {
    let (vfs, _) = boot_unified_vfs();

    let sf = run(vfs.statfs(1, StartAnchor::Root, "/sys/fs/cgroup")).unwrap();
    assert_eq!(sf.f_type, fs_magic::CGROUP2_SUPER_MAGIC);
    assert_eq!(sf.fstype, "cgroup2");

    vfs.fork_process(1, 10, 0).unwrap();
    vfs.set_cred(
        10,
        Cred::new(Identity {
            id: 1000,
            group: 1000,
            groups: BTreeSet::from([1000]),
        }),
    )
    .unwrap();

    assert_eq!(
        run(vfs.mkdirat(10, StartAnchor::Root, "/sys/fs/cgroup/system/nope", 0o755)),
        Err(Errno::EACCES)
    );
    run(vfs.mkdirat(10, StartAnchor::Root, "/sys/fs/cgroup/user/work", 0o755)).unwrap();

    write_text(&vfs, 10, "/sys/fs/cgroup/user/work/pids.max", "32\n").unwrap();
    assert_eq!(
        read_text(&vfs, 10, "/sys/fs/cgroup/user/work/pids.max").unwrap(),
        "32\n"
    );
    write_text(
        &vfs,
        10,
        "/sys/fs/cgroup/user/work/memory.max",
        "67108864\n",
    )
    .unwrap();
    assert_eq!(
        read_text(&vfs, 10, "/sys/fs/cgroup/user/work/memory.max").unwrap(),
        "67108864\n"
    );
    write_text(&vfs, 10, "/sys/fs/cgroup/user/work/cpu.max", "50000 100000\n").unwrap();
    assert_eq!(
        read_text(&vfs, 10, "/sys/fs/cgroup/user/work/cpu.max").unwrap(),
        "50000 100000\n"
    );
    write_text(&vfs, 10, "/sys/fs/cgroup/user/work/cpu.weight", "250\n").unwrap();
    assert_eq!(
        read_text(&vfs, 10, "/sys/fs/cgroup/user/work/cpu.weight").unwrap(),
        "250\n"
    );
    write_text(&vfs, 10, "/sys/fs/cgroup/user/work/cgroup.freeze", "1\n").unwrap();
    assert_eq!(
        read_text(&vfs, 10, "/sys/fs/cgroup/user/work/cgroup.freeze").unwrap(),
        "1\n"
    );
    assert_eq!(
        read_text(&vfs, 10, "/sys/fs/cgroup/user/work/cgroup.events").unwrap(),
        "populated 0\nfrozen 1\n"
    );
    write_text(&vfs, 10, "/sys/fs/cgroup/user/work/cgroup.freeze", "0\n").unwrap();
    assert_eq!(
        read_text(&vfs, 10, "/sys/fs/cgroup/user/work/cgroup.events").unwrap(),
        "populated 0\nfrozen 0\n"
    );

    write_text(&vfs, 10, "/sys/fs/cgroup/user/work/cgroup.procs", "10\n").unwrap();
    assert_eq!(
        read_text(&vfs, 10, "/sys/fs/cgroup/user/work/cgroup.procs").unwrap(),
        "10\n"
    );
    assert_eq!(
        read_text(&vfs, 10, "/sys/fs/cgroup/user/work/pids.current").unwrap(),
        "1\n"
    );
    assert_eq!(
        run(vfs.unlinkat(10, StartAnchor::Root, "/sys/fs/cgroup/user/work", true)),
        Err(Errno::EBUSY)
    );
    assert_eq!(
        run(vfs.unlinkat(
            10,
            StartAnchor::Root,
            "/sys/fs/cgroup/user/work/pids.max",
            false
        )),
        Err(Errno::EPERM)
    );
}

#[test]
fn cgroup2_separates_controllers_from_subtree_control_and_tracks_per_device_io_max() {
    let (vfs, _) = boot_unified_vfs();

    run(vfs.mkdirat(1, StartAnchor::Root, "/sys/fs/cgroup/user/parent", 0o755)).unwrap();
    // Available controllers inherited from `/user`'s `subtree_control`; own `subtree_control` starts empty!
    assert_eq!(
        read_text(&vfs, 1, "/sys/fs/cgroup/user/parent/cgroup.controllers").unwrap(),
        "cpu io memory pids devices\n"
    );
    assert_eq!(
        read_text(&vfs, 1, "/sys/fs/cgroup/user/parent/cgroup.subtree_control").unwrap(),
        ""
    );

    // Non-delta write rejected with EINVAL.
    assert_eq!(
        write_text(
            &vfs,
            1,
            "/sys/fs/cgroup/user/parent/cgroup.subtree_control",
            "pids\n"
        ),
        Err(Errno::EINVAL)
    );

    // `+` deltas accumulate cleanly without changing `cgroup.controllers`.
    write_text(
        &vfs,
        1,
        "/sys/fs/cgroup/user/parent/cgroup.subtree_control",
        "+pids\n",
    )
    .unwrap();
    write_text(
        &vfs,
        1,
        "/sys/fs/cgroup/user/parent/cgroup.subtree_control",
        "+memory +io\n",
    )
    .unwrap();
    assert_eq!(
        read_text(&vfs, 1, "/sys/fs/cgroup/user/parent/cgroup.subtree_control").unwrap(),
        "io memory pids\n"
    );
    assert_eq!(
        read_text(&vfs, 1, "/sys/fs/cgroup/user/parent/cgroup.controllers").unwrap(),
        "cpu io memory pids devices\n"
    );

    // Child's `cgroup.controllers` reflects parent's `subtree_control`; enabling unavailable `+cpu` fails ENOENT.
    run(vfs.mkdirat(
        1,
        StartAnchor::Root,
        "/sys/fs/cgroup/user/parent/child",
        0o755,
    ))
    .unwrap();
    assert_eq!(
        read_text(&vfs, 1, "/sys/fs/cgroup/user/parent/child/cgroup.controllers").unwrap(),
        "io memory pids\n"
    );
    assert_eq!(
        write_text(
            &vfs,
            1,
            "/sys/fs/cgroup/user/parent/child/cgroup.subtree_control",
            "+cpu\n"
        ),
        Err(Errno::ENOENT)
    );
    write_text(
        &vfs,
        1,
        "/sys/fs/cgroup/user/parent/child/cgroup.subtree_control",
        "+pids\n",
    )
    .unwrap();
    // Parent cannot disable `-pids` while child enables it (`EBUSY`), but CAN disable `-io`.
    assert_eq!(
        write_text(
            &vfs,
            1,
            "/sys/fs/cgroup/user/parent/cgroup.subtree_control",
            "-pids\n"
        ),
        Err(Errno::EBUSY)
    );
    write_text(
        &vfs,
        1,
        "/sys/fs/cgroup/user/parent/cgroup.subtree_control",
        "-io\n",
    )
    .unwrap();
    assert_eq!(
        read_text(&vfs, 1, "/sys/fs/cgroup/user/parent/child/cgroup.controllers").unwrap(),
        "memory pids\n"
    );

    // Per-`MAJ:MIN` `io.max` partial updates preserve sibling directions and other devices.
    write_text(&vfs, 1, "/sys/fs/cgroup/user/parent/io.max", "8:0 rbps=4096\n").unwrap();
    write_text(&vfs, 1, "/sys/fs/cgroup/user/parent/io.max", "8:0 wbps=8192\n").unwrap();
    write_text(
        &vfs,
        1,
        "/sys/fs/cgroup/user/parent/io.max",
        "259:0 rbps=1024\n",
    )
    .unwrap();
    assert_eq!(
        read_text(&vfs, 1, "/sys/fs/cgroup/user/parent/io.max").unwrap(),
        "8:0 rbps=4096 wbps=8192 riops=max wiops=max\n259:0 rbps=1024 wbps=max riops=max wiops=max\n"
    );
    write_text(&vfs, 1, "/sys/fs/cgroup/user/parent/io.max", "8:0 rbps=max\n").unwrap();
    assert_eq!(
        read_text(&vfs, 1, "/sys/fs/cgroup/user/parent/io.max").unwrap(),
        "8:0 rbps=max wbps=8192 riops=max wiops=max\n259:0 rbps=1024 wbps=max riops=max wiops=max\n"
    );
    write_text(&vfs, 1, "/sys/fs/cgroup/user/parent/io.max", "8:0 wbps=max\n").unwrap();
    assert_eq!(
        read_text(&vfs, 1, "/sys/fs/cgroup/user/parent/io.max").unwrap(),
        "259:0 rbps=1024 wbps=max riops=max wiops=max\n"
    );
}

#[test]
fn kern_mount_pipefs_sockfs_nsfs_and_all_anon_inodefs_objects() {
    let (vfs, _) = boot_unified_vfs();

    // Kernel-internal pseudo-FSes never appear in `/proc/mounts` and fail `mount(2)` with `ENODEV`
    let mounts = read_text(&vfs, 1, "/proc/mounts").unwrap();
    for internal in ["pipefs", "sockfs", "nsfs", "anon_inodefs"] {
        assert!(!mounts.contains(internal), "mounts leaked {internal}");
        assert_eq!(
            run(vfs.mount(1, internal, "/mnt/ram", Some(internal), 0, None)),
            Err(Errno::ENODEV)
        );
    }

    // 1. `pipefs` (+ `F_SETPIPE_SZ` resize)
    let (rfd, wfd) = vfs.pipe(1, true, true).unwrap();
    let r_st = run(vfs.fstat(1, rfd)).unwrap();
    let w_st = run(vfs.fstat(1, wfd)).unwrap();
    assert!(r_st.is_fifo() && w_st.is_fifo());
    assert_eq!((r_st.dev, r_st.ino), (w_st.dev, w_st.ino));
    assert_eq!(
        run(vfs.fstatfs(1, rfd)).unwrap().f_type,
        fs_magic::PIPEFS_MAGIC
    );
    assert_eq!(run(vfs.lseek(1, rfd, SeekFrom::Start(0))), Err(Errno::ESPIPE));
    let pipe_ch = vfs
        .get_file(1, rfd)
        .unwrap()
        .pipe_file()
        .unwrap()
        .channel
        .clone();
    assert_eq!(pipe_ch.set_capacity(8192).unwrap(), 8192);
    assert_eq!(run(vfs.write(1, wfd, &[b'x'; PIPE_BUF])).unwrap(), PIPE_BUF);
    assert_eq!(pipe_ch.buffered_len(), PIPE_BUF);
    let mut big = [0u8; PIPE_BUF];
    assert_eq!(run(vfs.read(1, rfd, &mut big)).unwrap(), PIPE_BUF);
    run(vfs.close(1, wfd)).unwrap();
    assert_eq!(run(vfs.read(1, rfd, &mut big)).unwrap(), 0);
    run(vfs.close(1, rfd)).unwrap();
    assert_eq!(vfs.kern_mounts().pipefs.live_inodes(), 0);

    // 2. `sockfs`
    let sfd = vfs
        .alloc_socket_fd(
            1,
            SocketTransport::Unix {
                sock_id: 9,
                sock_type: SOCK_STREAM,
            },
            true,
            true,
        )
        .unwrap();
    let s_st = run(vfs.fstat(1, sfd)).unwrap();
    assert!(s_st.is_socket());
    assert_eq!(
        run(vfs.fstatfs(1, sfd)).unwrap().f_type,
        fs_magic::SOCKFS_MAGIC
    );
    assert_eq!(
        run(vfs.readlinkat(1, StartAnchor::Root, &format!("/proc/self/fd/{sfd}"))).unwrap(),
        format!("socket:[{}]", s_st.ino)
    );
    assert_eq!(
        run(vfs.openat(
            1,
            StartAnchor::Root,
            &format!("/proc/self/fd/{sfd}"),
            abi::O_RDONLY,
            0
        )),
        Err(Errno::ENXIO)
    );
    run(vfs.close(1, sfd)).unwrap();
    assert_eq!(vfs.kern_mounts().sockfs.live_inodes(), 0);

    // 3. `nsfs`
    vfs.fork_process(1, 20, unshare_flags::CLONE_NEWNS).unwrap();
    let ns_fd = run(vfs.openat(1, StartAnchor::Root, "/proc/20/ns/mnt", abi::O_RDONLY, 0)).unwrap();
    assert_eq!(
        run(vfs.fstatfs(1, ns_fd)).unwrap().f_type,
        fs_magic::NSFS_MAGIC
    );
    vfs.setns(1, ns_fd, unshare_flags::CLONE_NEWNS).unwrap();
    run(vfs.close(1, ns_fd)).unwrap();
    assert_eq!(vfs.kern_mounts().nsfs.live_inodes(), 0);

    // 4. `anon_inodefs`: EventFd (normal & semaphore), TimerFd, SignalFd, EpollFd, PidFd
    let (efd, _) = vfs.eventfd(1, 2, true, true, true).unwrap();
    assert_eq!(
        run(vfs.fstatfs(1, efd)).unwrap().f_type,
        fs_magic::ANON_INODE_FS_MAGIC
    );
    assert_eq!(
        run(vfs.readlinkat(1, StartAnchor::Root, &format!("/proc/self/fd/{efd}"))).unwrap(),
        "anon_inode:[eventfd]"
    );
    assert!(
        read_text(&vfs, 1, &format!("/proc/self/fdinfo/{efd}"))
            .unwrap()
            .contains("eventfd-count:\t2\n")
    );
    let mut u8_8 = [0u8; 8];
    assert_eq!(run(vfs.read(1, efd, &mut u8_8)).unwrap(), 8);
    assert_eq!(u64::from_le_bytes(u8_8), 1); // EFD_SEMAPHORE decrements by 1
    assert_eq!(run(vfs.write(1, efd, &u64::MAX.to_le_bytes())), Err(Errno::EINVAL));
    assert_eq!(run(vfs.write(1, efd, &5u64.to_le_bytes())).unwrap(), 8);
    assert!(
        read_text(&vfs, 1, &format!("/proc/self/fdinfo/{efd}"))
            .unwrap()
            .contains("eventfd-count:\t6\n")
    );
    run(vfs.close(1, efd)).unwrap();

    // TimerFd
    let now_ns = Rc::new(Cell::new(1_000_000u64));
    let clk = Rc::clone(&now_ns);
    let (tfd, timer) = vfs
        .timerfd(1, 1, Rc::new(move || clk.get()), true, true)
        .unwrap();
    assert_eq!(
        run(vfs.readlinkat(1, StartAnchor::Root, &format!("/proc/self/fd/{tfd}"))).unwrap(),
        "anon_inode:[timerfd]"
    );
    timer.settime(500, 100);
    assert_eq!(run(vfs.read(1, tfd, &mut u8_8)), Err(Errno::EAGAIN));
    now_ns.set(1_000_750); // initial@1_000_500 + 2 intervals (600, 700) = 3 expirations
    assert_eq!(run(vfs.read(1, tfd, &mut u8_8)).unwrap(), 8);
    assert_eq!(u64::from_le_bytes(u8_8), 3);
    run(vfs.close(1, tfd)).unwrap();

    // SignalFd
    let mask = 1u64 << (15 - 1); // SIGTERM
    let (sig_fd, sig) = vfs.signalfd(1, mask, true, true).unwrap();
    assert_eq!(
        run(vfs.readlinkat(1, StartAnchor::Root, &format!("/proc/self/fd/{sig_fd}"))).unwrap(),
        "anon_inode:[signalfd]"
    );
    assert!(sig.deliver(QueuedSignal {
        signo: 15,
        sender_pid: 42,
        sender_uid: 1000,
    }));
    let mut ssi = [0u8; SIGNALFD_SIGINFO_SIZE];
    assert_eq!(run(vfs.read(1, sig_fd, &mut ssi)).unwrap(), SIGNALFD_SIGINFO_SIZE);
    assert_eq!(u32::from_le_bytes(ssi[0..4].try_into().unwrap()), 15);
    assert_eq!(u32::from_le_bytes(ssi[12..16].try_into().unwrap()), 42);
    assert_eq!(u32::from_le_bytes(ssi[16..20].try_into().unwrap()), 1000);
    run(vfs.close(1, sig_fd)).unwrap();

    // EpollFd
    let (ep_fd, ep) = vfs.epoll_create(1, true).unwrap();
    ep.ctl_add(3, 0x001, 0xdead_beef).unwrap();
    assert_eq!(ep.ctl_add(3, 0x001, 0), Err(Errno::EEXIST));
    let ep_info = read_text(&vfs, 1, &format!("/proc/self/fdinfo/{ep_fd}")).unwrap();
    assert!(ep_info.contains("tfd:\t3 events:\t1 data:\tdeadbeef\n"), "{ep_info}");
    ep.ctl_del(3).unwrap();
    run(vfs.close(1, ep_fd)).unwrap();

    // PidFd
    let (pfd, pid_obj) = vfs.pidfd_open(1, 20, true, true).unwrap();
    assert_eq!(pid_obj.pid(), 20);
    assert_eq!(
        run(vfs.readlinkat(1, StartAnchor::Root, &format!("/proc/self/fd/{pfd}"))).unwrap(),
        "anon_inode:[pidfd]"
    );
    assert!(
        read_text(&vfs, 1, &format!("/proc/self/fdinfo/{pfd}"))
            .unwrap()
            .contains("Pid:\t20\n")
    );
    run(vfs.close(1, pfd)).unwrap();

    assert_eq!(vfs.kern_mounts().anon_inodefs.live_inodes(), 0);
}

#[test]
fn cgroup2_full_control_files_and_vfs_io_hook_pacing_accounting() {
    use os_vfs::VfsIoHook;
    use std::cell::RefCell;

    const O_NONBLOCK: u32 = 0o4000;

    struct RecordingIoHook {
        nonblock_throttle: Cell<bool>,
        paced: RefCell<Vec<(u32, String, bool, u64, bool)>>,
        recorded: RefCell<Vec<(u32, String, bool, u64)>>,
    }

    impl VfsIoHook for RecordingIoHook {
        fn pace_io<'a>(
            &'a self,
            pid: u32,
            dev_key: &'a str,
            is_write: bool,
            bytes: u64,
            nonblock: bool,
        ) -> os_vfs::BoxFuture<'a, ()> {
            self.paced
                .borrow_mut()
                .push((pid, dev_key.to_owned(), is_write, bytes, nonblock));
            let fail = nonblock && self.nonblock_throttle.get();
            Box::pin(async move {
                if fail {
                    Err(Errno::EAGAIN)
                } else {
                    Ok(())
                }
            })
        }

        fn record_io(&self, pid: u32, dev_key: &str, is_write: bool, bytes: u64) {
            self.recorded
                .borrow_mut()
                .push((pid, dev_key.to_owned(), is_write, bytes));
        }
    }

    let clock: Rc<dyn Fn() -> (u64, u32)> = Rc::new(|| (1_700_000_000, 0));
    let factory = Rc::new(DefaultFilesystemFactory::new(Rc::clone(&clock)));
    let root_fs = Rc::new(MemFs::new(
        FsId("root".into()),
        1,
        0,
        0,
        0o755,
        Box::new(|| (1_700_000_000, 0)),
    ));
    let vfs = run(Vfs::boot(
        "inst-cg-io",
        Rc::new(MountBacking::new(root_fs, FsType::TmpFs)),
        "tmpfs",
        factory,
    ))
    .unwrap();
    run(vfs.mkdirat(1, StartAnchor::Root, "/proc", 0o555)).unwrap();
    run(vfs.mkdirat(1, StartAnchor::Root, "/sys", 0o555)).unwrap();
    run(vfs.mkdirat(1, StartAnchor::Root, "/tmp", 0o1777)).unwrap();
    let sys_ns = vfs.system_namespace();
    let cred = Cred::root();
    let ts = Timespec {
        sec: 1_700_000_000,
        nsec: 0,
    };
    let proc_fs = Rc::new(ProcFs::new(FsId("proc".into()), ts, EmptyProcProvider));
    proc_fs.bind_bridge(vfs.proc_bridge());
    run(vfs.mount_on_namespace(
        &sys_ns,
        &cred,
        Rc::new(MountBacking::new(proc_fs as Rc<dyn Filesystem>, FsType::Proc)),
        None,
        "proc",
        "/proc",
        MountFlags::default(),
        0,
        None,
    ))
    .unwrap();
    let sys_fs = Rc::new(new_sysfs(FsId("sysfs".into()), ts, MockSysProvider));
    run(vfs.mount_on_namespace(
        &sys_ns,
        &cred,
        Rc::new(MountBacking::new(sys_fs as Rc<dyn Filesystem>, FsType::SysFs)),
        None,
        "sysfs",
        "/sys",
        MountFlags::default(),
        0,
        None,
    ))
    .unwrap();
    let cg_fs = Rc::new(CgroupFs::new(
        FsId("cgroup2".into()),
        ts,
        Rc::new(InMemoryCgroupBridge::new()),
    ));
    run(vfs.mount_on_namespace(
        &sys_ns,
        &cred,
        Rc::new(MountBacking::new(cg_fs as Rc<dyn Filesystem>, FsType::Cgroup2)),
        None,
        "cgroup2",
        "/sys/fs/cgroup",
        MountFlags::default(),
        0,
        None,
    ))
    .unwrap();

    let hook = Rc::new(RecordingIoHook {
        nonblock_throttle: Cell::new(false),
        paced: RefCell::new(Vec::new()),
        recorded: RefCell::new(Vec::new()),
    });
    vfs.set_io_hook(Rc::clone(&hook) as Rc<dyn VfsIoHook>);

    // 1. Verify all cgroup v2 control files exist and enforce real semantics via `/sys/fs/cgroup`.
    run(vfs.mkdirat(1, StartAnchor::Root, "/sys/fs/cgroup/user/sub", 0o755)).unwrap();
    write_text(&vfs, 1, "/sys/fs/cgroup/user/sub/cpu.max", "25000 100000\n").unwrap();
    assert_eq!(
        read_text(&vfs, 1, "/sys/fs/cgroup/user/sub/cpu.max").unwrap(),
        "25000 100000\n"
    );
    write_text(&vfs, 1, "/sys/fs/cgroup/user/sub/cpu.weight", "400\n").unwrap();
    assert_eq!(
        read_text(&vfs, 1, "/sys/fs/cgroup/user/sub/cpu.weight").unwrap(),
        "400\n"
    );
    let cpu_stat = read_text(&vfs, 1, "/sys/fs/cgroup/user/sub/cpu.stat").unwrap();
    assert!(cpu_stat.contains("usage_usec 0\n") && cpu_stat.contains("nr_throttled 0\n"));
    assert_eq!(
        read_text(&vfs, 1, "/sys/fs/cgroup/user/sub/memory.peak").unwrap(),
        "0\n"
    );
    let mem_ev = read_text(&vfs, 1, "/sys/fs/cgroup/user/sub/memory.events").unwrap();
    assert!(mem_ev.contains("max 0\n") && mem_ev.contains("oom_kill 0\n"));
    assert_eq!(
        read_text(&vfs, 1, "/sys/fs/cgroup/user/sub/pids.events").unwrap(),
        "max 0\n"
    );
    assert_eq!(read_text(&vfs, 1, "/sys/fs/cgroup/user/sub/io.stat").unwrap(), "");

    // `cgroup.freeze` propagates to child cgroup and updates `cgroup.events frozen`.
    run(vfs.mkdirat(1, StartAnchor::Root, "/sys/fs/cgroup/user/sub/leaf", 0o755)).unwrap();
    write_text(&vfs, 1, "/sys/fs/cgroup/user/sub/cgroup.freeze", "1\n").unwrap();
    assert_eq!(
        read_text(&vfs, 1, "/sys/fs/cgroup/user/sub/cgroup.freeze").unwrap(),
        "1\n"
    );
    assert_eq!(
        read_text(&vfs, 1, "/sys/fs/cgroup/user/sub/cgroup.events").unwrap(),
        "populated 0\nfrozen 1\n"
    );
    assert_eq!(
        read_text(&vfs, 1, "/sys/fs/cgroup/user/sub/leaf/cgroup.events").unwrap(),
        "populated 0\nfrozen 1\n"
    );

    // `io.max` supports rbps, wbps, riops, wiops!
    write_text(
        &vfs,
        1,
        "/sys/fs/cgroup/user/sub/io.max",
        "254:0 rbps=8192 wbps=4096 riops=20 wiops=10\n",
    )
    .unwrap();
    assert_eq!(
        read_text(&vfs, 1, "/sys/fs/cgroup/user/sub/io.max").unwrap(),
        "254:0 rbps=8192 wbps=4096 riops=20 wiops=10\n"
    );

    // 2. Pseudo-FS (`/sys/fs/cgroup`, `/proc`) MUST NOT trigger `VfsIoHook`!
    assert!(
        hook.paced.borrow().is_empty() && hook.recorded.borrow().is_empty(),
        "cgroupfs reads/writes must not be charged to VfsIoHook"
    );
    let _ = read_text(&vfs, 1, "/proc/uptime").unwrap();
    assert!(hook.paced.borrow().is_empty());

    // 3. Regular non-pseudo file I/O invokes `pace_io` + `record_io` and honors `O_NONBLOCK` `EAGAIN`!
    let fd = run(vfs.openat(
        1,
        StartAnchor::Root,
        "/tmp/io-hook-test.bin",
        abi::O_CREAT | abi::O_RDWR | abi::O_TRUNC | O_NONBLOCK,
        0o644,
    ))
    .unwrap();
    assert_eq!(run(vfs.write(1, fd, b"payload-1234")).unwrap(), 12);
    assert_eq!(hook.paced.borrow().len(), 1);
    assert_eq!(hook.recorded.borrow().len(), 1);
    assert_eq!(hook.recorded.borrow()[0].0, 1);
    assert!(hook.recorded.borrow()[0].2); // is_write
    assert_eq!(hook.recorded.borrow()[0].3, 12);

    hook.nonblock_throttle.set(true);
    assert_eq!(run(vfs.write(1, fd, b"blocked")), Err(Errno::EAGAIN));
    assert_eq!(
        hook.recorded.borrow().len(),
        1,
        "EAGAIN-throttled transfer must not charge record_io"
    );
    run(vfs.close(1, fd)).unwrap();
}
