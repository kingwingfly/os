//! /usr: the system's own files, read-only, as an image-based system mounts its /usr (systemd's
//! hermetic /usr): what the build put there (the Worker's assets), not R2's. Its tree is Arch's:
//! /bin and /sbin are links to usr/bin, /lib and /lib64 to usr/lib, /usr/sbin to bin and
//! /usr/lib64 to lib, as on merged-/usr distributions; /sys is sysfs's place, empty here.
//!
//! Only executable WASI images are installed in /usr/bin: coreutils and additional shared
//! user-space utilities, with applet symlinks. Browser dialogs and previews are shell/UI
//! actions, not fake executables. The kernel authorizes every exec and resource operation.
//!
//! The store answers for these names itself (db.rs), so that the kernel resolves, lists, stats
//! and permits them as it does any; changing any of them fails with EROFS (sys.rs).
use std::cell::Cell;

/// What each binary's content is, as a node names it (none of R2's), and where the Worker's
/// assets have it.
pub const COREUTILS: &str = "usr:coreutils";
pub const OS: &str = "usr:os";
/// Additional WASI user-space programs.
pub const UTILITIES: &str = "usr:utilities";
/// Pinned source-built WASIX shell.
pub const DASH: &str = "usr:dash";
/// Ordinary WASI service supervisor.
pub const SUPERVISE: &str = "usr:supervise";
/// Restricted boot reaper, also installed as an ordinary executable image.
pub const INIT: &str = "usr:init";
pub const MOUNTD: &str = "usr:mountd";
pub const EXPORTD: &str = "usr:exportd";
pub const KUBELET: &str = "usr:kubelet";
pub const NETD: &str = "usr:netd";
pub fn asset(content: &str) -> Option<&'static str> {
    match content {
        COREUTILS => Some("/usr/bin/coreutils.wasm"),
        UTILITIES => Some("/usr/bin/utilities.wasm"),
        DASH => Some("/usr/bin/dash.wasm"),
        SUPERVISE => Some("/usr/bin/supervise.wasm"),
        MOUNTD => Some("/usr/bin/mountd.wasm"),
        EXPORTD => Some("/usr/bin/exportd.wasm"),
        KUBELET => Some("/usr/bin/kubelet.wasm"),
        NETD => Some("/usr/bin/netd.wasm"),
        INIT => Some("/usr/bin/init.wasm"),
        OS => Some("/pkg/frontend_bg.wasm"),
        _ => None,
    }
}
/// How many bytes the binary `content` is.
pub fn size(content: &str) -> u64 {
    let (sizes, frontend) = SIZES.with(Cell::get);
    match content {
        COREUTILS => sizes.coreutils,
        OS => frontend,
        UTILITIES => sizes.utilities,
        DASH => sizes.dash,
        SUPERVISE => sizes.supervise,
        INIT => sizes.init,
        MOUNTD => sizes.mountd,
        EXPORTD => sizes.exportd,
        KUBELET => sizes.kubelet,
        NETD => sizes.netd,
        _ => 0,
    }
}
/// What the build says of the binaries: their sizes (scripts/build.mjs).
pub const MANIFEST: &str = "/usr/manifest.json";

thread_local! {
    static SIZES: Cell<(os_vfs::imagefs::BuildAssetSizes, u64)> = Cell::default();
}

/// Mount the build's images. Legacy frontend content IDs remain readable for existing clones,
/// but no /usr/bin name advertises the frontend as an executable.
pub fn mount(sizes: os_vfs::imagefs::BuildAssetSizes, frontend: u64) {
    SIZES.with(|cell| cell.set((sizes, frontend)));
}

/// The image's names outside /usr/bin, each a directory (None) or a link to its target, in /
/// and /usr, as Arch has them.
const TREE: &[(&str, Option<&str>)] = &[
    ("/bin", Some("usr/bin")),
    ("/lib", Some("usr/lib")),
    ("/lib64", Some("usr/lib")),
    ("/sbin", Some("usr/bin")),
    ("/sys", None),
    ("/usr", None),
    ("/usr/bin", None),
    ("/usr/include", None),
    ("/usr/lib", None),
    ("/usr/lib64", Some("lib")),
    ("/usr/libexec", None),
    ("/usr/local", None),
    ("/usr/sbin", Some("bin")),
    ("/usr/share", None),
    ("/usr/src", None),
];

/// Whether `path`, as the kernel resolved it, is the image's: /usr and what is in it, and its
/// names in /.
pub fn is(path: &str) -> bool {
    path.starts_with("/usr/")
        || path.starts_with("/sys/")
        || TREE.iter().any(|(name, _)| *name == path)
}

/// Number of core `/usr/bin` entries directly backed by `worker::usr`:
/// the 9 core WASI images (`coreutils`, `utilities`, `dash`, `supervise`, `init`,
/// `mountd`, `exportd`, `kubelet`, `netd`) plus the `/usr/bin/sh` symlink.
const CORE_USR_BIN_ENTRIES: usize = 10;

/// What statfs tells of the image: its blocks, all used.
pub fn statfs() -> abi::StatFs {
    let (sizes, _) = SIZES.with(Cell::get);
    let blocks = [
        sizes.coreutils,
        sizes.utilities,
        sizes.dash,
        sizes.supervise,
        sizes.init,
        sizes.mountd,
        sizes.exportd,
        sizes.kubelet,
        sizes.netd,
    ]
    .iter()
    .map(|size| size.div_ceil(4096))
    .sum();
    abi::StatFs {
        bsize: 4096,
        blocks,
        files: (TREE.len()
            + CORE_USR_BIN_ENTRIES
            + os_core::bin::PROGRAMS.len()
            + os_core::bin::UTILITIES.len()) as u64,
        namelen: abi::NAME_MAX as u64,
        ..abi::StatFs::default()
    }
}
