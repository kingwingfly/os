//! The programs of /usr/bin that the page runs as processes of their own, built for
//! wasm32-wasip1 (uutils' coreutils, crates/coreutils, one binary as busybox is), in its WASI
//! engine (web/wasi/). Explicit executable paths always run their image through execve. Bare
//! external names resolve through PATH (default /usr/bin). Shell builtins and browser actions
//! are separate from this installed catalog.
//! `coreutils NAME` invokes the multicall binary with NAME as its own argument.

/// The utilities coreutils has, as crates/coreutils builds them: uutils', and `syscall`, which
/// makes the kernel's own calls through the engine's `os.sys`.
pub const PROGRAMS: &[&str] = &[
    "arch",
    "base32",
    "base64",
    "basename",
    "basenc",
    "cat",
    "cksum",
    "b2sum",
    "md5sum",
    "nice",
    "sha1sum",
    "sha224sum",
    "sha256sum",
    "sha384sum",
    "sha512sum",
    "comm",
    "csplit",
    "cut",
    "date",
    "dd",
    "dir",
    "dircolors",
    "dirname",
    "echo",
    "expand",
    "expr",
    "factor",
    "false",
    "fmt",
    "fold",
    "head",
    "hostid",
    "join",
    "link",
    "ln",
    "ls",
    "mkdir",
    "mktemp",
    "nl",
    "numfmt",
    "od",
    "paste",
    "pathchk",
    "pr",
    "printenv",
    "printf",
    "ptx",
    "pwd",
    "readlink",
    "realpath",
    "rmdir",
    "seq",
    "shred",
    "shuf",
    "sleep",
    "sort",
    "split",
    "sum",
    "tail",
    "tee",
    "test",
    "touch",
    "tr",
    "true",
    "truncate",
    "tsort",
    "tty",
    "stty",
    "uname",
    "unexpand",
    "uniq",
    "unlink",
    "vdir",
    "wc",
    "yes",
    "nproc",
    "syscall",
];

/// Those that may change files, after which the shell looks at its directory again.
const WRITING: &[&str] = &[
    "cp",
    "mv",
    "rm",
    "rmdir",
    "mkdir",
    "touch",
    "ln",
    "link",
    "unlink",
    "truncate",
    "shred",
    "split",
    "csplit",
    "tee",
    "dd",
    "mktemp",
    "zip",
    "unzip",
    "tar",
    "faststart",
    "imagectl",
    "importctl",
    "providerctl",
    "mount",
    "umount",
    "bootctl",
    "os-strap",
    "reboot",
    "poweroff",
    "cryptsetup",
    "chroot",
    "switch_root",
    "mkfs.cowfs",
    "cowfs",
    "passwd",
    "useradd",
    "usermod",
    "userdel",
    "groupadd",
    "groupmod",
    "groupdel",
    "service",
    "systemctl",
    "systemd-sysext",
    "systemd-confext",
    "systemd-bless-boot",
    "systemd-factory-reset",
    "systemd-creds",
    "systemd-repart",
    "updatectl",
    "systemd-sysupdate",
    "homectl",
    "systemd-cryptenroll",
    "varlinkctl",
];

/// The utility of coreutils named `name`.
pub fn program(name: &str) -> Option<&'static str> {
    PROGRAMS.iter().copied().find(|program| *program == name)
}

/// Whether the utility `name` may change files.
pub fn writes(name: &str) -> bool {
    WRITING.contains(&name)
}

/// Installed OS-native programs, compiled from shared user-space code.
pub const UTILITIES: &[&str] = &[
    "stat",
    "df",
    "chmod",
    "chown",
    "chgrp",
    "getfacl",
    "setfacl",
    "getfattr",
    "setfattr",
    "ps",
    "kill",
    "whoami",
    "id",
    "groups",
    "users",
    "useradd",
    "usermod",
    "userdel",
    "groupadd",
    "groupmod",
    "groupdel",
    "grep",
    "cp",
    "mv",
    "rm",
    "fd",
    "xargs",
    "zip",
    "unzip",
    "tar",
    "faststart",
    "imagectl",
    "importctl",
    "providerctl",
    "exportctl",
    "netctl",
    "sysrootctl",
    "iamctl",
    "tunctl",
    "mount",
    "umount",
    "findmnt",
    "mountctl",
    "bootctl",
    "os-strap",
    "genfstab",
    "reboot",
    "poweroff",
    "cryptsetup",
    "chroot",
    "switch_root",
    "cowfsck",
    "mkfs.cowfs",
    "cowfs",
    "losetup",
    "su",
    "sudo",
    "passwd",
    "login",
    "newgrp",
    "service",
    "systemctl",
    "systemd-sysext",
    "systemd-confext",
    "systemd-bless-boot",
    "systemd-factory-reset",
    "systemd-creds",
    "systemd-repart",
    "updatectl",
    "systemd-sysupdate",
    "homectl",
    "systemd-cryptenroll",
    "varlinkd",
    "varlinkctl",
    "open",
    "vim",
    "man",
    "present",
    "stream",
    "upload",
];

/// The installed multicall image that owns a program; UI actions have no executable image.
pub fn image(name: &str) -> Option<&'static str> {
    if name == "init" {
        Some("init")
    } else if name == "mountd" {
        Some("mountd")
    } else if name == "exportd" {
        Some("exportd")
    } else if name == "kubelet" {
        Some("kubelet")
    } else if name == "netd" {
        Some("netd")
    } else if name == "early_init" {
        Some("early_init")
    } else if name == "supervise" {
        Some("supervise")
    } else if name == "coreutils" || PROGRAMS.contains(&name) {
        Some("coreutils")
    } else if name == "utilities" || UTILITIES.contains(&name) {
        Some("utilities")
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use regex::Regex;
    use std::collections::BTreeSet;

    #[test]
    fn release_multicall_links_match_the_built_applets() {
        let coreutils = include_str!("../../coreutils/src/main.rs");
        let (_, table) = coreutils
            .split_once("pub const UTILITIES: &[&str] = &[")
            .unwrap();
        let (table, _) = table.split_once("];").unwrap();
        let quoted = Regex::new(r#""([a-z0-9_.-]+)""#).unwrap();
        let built: Vec<_> = quoted
            .captures_iter(table)
            .map(|c| c.get(1).unwrap().as_str())
            .collect();
        assert_eq!(built, PROGRAMS);

        // Release packaging links every entry in UTILITIES. Compare it with the names
        // dispatched by the two multicall entry points, including grouped match arms.
        let main = include_str!("../../utilities/src/main.rs");
        let userland = include_str!("../../userland/src/lib.rs");
        let mut dispatched = BTreeSet::new();
        for (source, pattern) in [
            (main, r#"if args\[0\] == ("[^"]+")"#),
            (
                main,
                r#"matches!\(\s*args\[0\]\.as_str\(\),\s*((?:"[^"]+"(?:\s*\|\s*)?)+)"#,
            ),
            (userland, r#"(?m)^\s*("[^"]+") => [a-z]+::"#),
        ] {
            for arm in Regex::new(pattern).unwrap().captures_iter(source) {
                dispatched.extend(
                    quoted
                        .captures_iter(arm.get(1).unwrap().as_str())
                        .map(|c| c.get(1).unwrap().as_str()),
                );
            }
        }
        assert_eq!(dispatched, UTILITIES.iter().copied().collect());
        assert_eq!(dispatched.len(), UTILITIES.len(), "duplicate release link");
        for name in dispatched {
            assert_eq!(image(name), Some("utilities"), "release link for {name}");
        }
    }
}
