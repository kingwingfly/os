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

/// The utility of coreutils named `name`.
pub fn program(name: &str) -> Option<&'static str> {
    PROGRAMS.iter().copied().find(|program| *program == name)
}

/// Standalone WASI/WASIX executables installed directly in `/usr/bin` (each backed by its own
/// `.wasm` image rather than the `coreutils` or `utilities` multicall binary).
pub const STANDALONE_BINS: &[&str] = &[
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
];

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
    "genfstab",
    "pacstrap",
    "pacman",
    "appctl",
    "reboot",
    "poweroff",
    "cryptsetup",
    "chroot",
    "switch_root",
    "cowfsck",
    "mkfs.cowfs",
    "mkfs.fat",
    "lsblk",
    "fdisk",
    "cfdisk",
    "btrfs",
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

/// The installed WASI image that owns a `/usr/bin/<name>` program; UI actions have no image.
pub fn image(name: &str) -> Option<&'static str> {
    if name == "sh" {
        Some("dash")
    } else if let Some(&bin) = STANDALONE_BINS.iter().find(|&&bin| bin == name) {
        Some(bin)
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
    use std::collections::BTreeSet;

    fn is_applet_name(s: &str) -> bool {
        !s.is_empty()
            && s.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'.' | b'-')
            })
    }

    fn quoted_names(mut text: &str) -> Vec<&str> {
        let mut out = Vec::new();
        while let Some(start) = text.find('"') {
            let rest = &text[start + 1..];
            let Some(end) = rest.find('"') else {
                break;
            };
            let inner = &rest[..end];
            if is_applet_name(inner) {
                out.push(inner);
            }
            text = &rest[end + 1..];
        }
        out
    }

    #[test]
    fn release_multicall_links_match_the_built_applets() {
        let coreutils = include_str!("../../coreutils/src/main.rs");
        let (_, table) = coreutils
            .split_once("pub const UTILITIES: &[&str] = &[")
            .unwrap();
        let (table, _) = table.split_once("];").unwrap();
        let built = quoted_names(table);
        assert_eq!(built, PROGRAMS);

        // Release packaging links every entry in UTILITIES. Compare it with the names
        // dispatched by the two multicall entry points, including grouped match arms.
        let main = include_str!("../../utilities/src/main.rs");
        let userland = include_str!("../../userland/src/lib.rs");
        let mut dispatched = BTreeSet::new();

        // `if args[0] == "<name>"`
        let mut rest = main;
        while let Some(pos) = rest.find("if args[0] == \"") {
            let after = &rest[pos + "if args[0] == \"".len()..];
            if let Some(end) = after.find('"') {
                let name = &after[..end];
                if is_applet_name(name) {
                    dispatched.insert(name);
                }
                rest = &after[end + 1..];
            } else {
                break;
            }
        }

        // `matches!(args[0].as_str(), "<name>" | ...)`
        let mut rest = main;
        while let Some(pos) = rest.find("matches!(") {
            let after = &rest[pos + "matches!(".len()..];
            let trimmed = after.trim_start();
            if let Some(after_arg) = trimmed.strip_prefix("args[0].as_str(),")
                && let Some(close) = after_arg.find(')')
            {
                dispatched.extend(quoted_names(&after_arg[..close]));
            }
            rest = after;
        }

        // `^\s*"<name>" => [a-z]+::` in userland/src/lib.rs
        for line in userland.lines() {
            let trimmed = line.trim_start();
            if let Some(after_quote) = trimmed.strip_prefix('"')
                && let Some((name, rhs)) = after_quote.split_once("\" => ")
                && is_applet_name(name)
                && let Some((module, _)) = rhs.split_once("::")
                && !module.is_empty()
                && module.bytes().all(|b| b.is_ascii_lowercase())
            {
                dispatched.insert(name);
            }
        }

        assert_eq!(dispatched, UTILITIES.iter().copied().collect());
        assert_eq!(dispatched.len(), UTILITIES.len(), "duplicate release link");
        for name in dispatched {
            assert_eq!(image(name), Some("utilities"), "release link for {name}");
        }
        assert_eq!(image("sh"), Some("dash"));
        for &bin in STANDALONE_BINS {
            assert_eq!(image(bin), Some(bin), "standalone image for {bin}");
        }
        assert_eq!(image("sysmon"), Some("sysmon"));
    }
}
