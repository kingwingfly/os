//! Single authoritative root-only fresh bootstrap templates shared by `pacstrap`,
//! `sysrootctl`, and Amutable local root provisioning.
//!
//! Fresh local installs start strictly root-only:
//! - Zero pre-seeded UID 1000 `user` account (human accounts live in `systemd-homed` `60001..=60513`).
//! - Passwordless `root` strictly for trusted local TTY/seat bootstrap.
//! - Empty `wheel` group and authenticated `%wheel ALL=(ALL:ALL) ALL` (zero `NOPASSWD` sudoers).

/// Clean root-only `/etc/passwd` template (mode `0644`).
pub const ROOT_ONLY_PASSWD: &str = "\
root:x:0:0:root:/root:/bin/sh
exportd:x:998:998:Export service:/nonexistent:/sbin/nologin
nobody:x:65534:65534:nobody:/nonexistent:/sbin/nologin
";

/// Clean root-only `/etc/group` template (mode `0644`).
pub const ROOT_ONLY_GROUP: &str = "\
root:x:0:
wheel:x:10:
exportd:x:998:
nogroup:x:65534:
";

/// Clean root-only `/etc/shadow` template (mode `0600`).
pub const ROOT_ONLY_SHADOW: &str = "\
root::0:0:99999:7:::
exportd:*:0:0:99999:7:::
nobody:*:0:0:99999:7:::
";

/// Clean root-only `/etc/sudoers` template (mode `0440`, strictly zero `NOPASSWD`).
pub const ROOT_ONLY_SUDOERS: &str = "\
root ALL=(ALL:ALL) ALL
%wheel ALL=(ALL:ALL) ALL
";

/// Default `/etc/fuse.conf` template (mode `0644`).
pub const DEFAULT_FUSE_CONF: &str = "\
# Allow non-root shared FUSE mounts when explicitly configured.
# user_allow_other
";

/// Standard Amutable FHS directory hierarchy created by `pacstrap` and root bootstrap.
pub const FHS_BOOTSTRAP_DIRS: &[(&str, u16)] = &[
    ("etc", 0o755),
    ("etc/cryptsetup-keys.d", 0o700),
    ("etc/os-trust", 0o755),
    ("boot", 0o755),
    ("usr", 0o755),
    ("usr/lib", 0o755),
    ("proc", 0o555),
    ("sys", 0o555),
    ("dev", 0o755),
    ("run", 0o755),
    ("tmp", 0o1777),
    ("var", 0o755),
    ("var/lib", 0o755),
    ("var/lib/extensions", 0o755),
    ("var/lib/confexts", 0o755),
    ("var/lib/apps", 0o755),
    ("var/lib/machines", 0o755),
    ("var/lib/pacman", 0o755),
    ("var/lib/pacman/local", 0o755),
    ("var/lib/pacman/sync", 0o755),
    ("var/lib/pacman/journal", 0o700),
    ("var/cache", 0o755),
    ("var/cache/pacman", 0o755),
    ("var/cache/pacman/pkg", 0o755),
    ("var/log", 0o755),
    ("var/tmp", 0o1777),
    ("srv", 0o755),
    ("home", 0o755),
    ("root", 0o700),
    ("mnt", 0o755),
    ("mnt/local", 0o755),
    ("mnt/shared", 0o755),
    ("mnt/public", 0o755),
    ("mnt/sysroots", 0o755),
    ("opt", 0o755),
    ("opt/private", 0o755),
    (".extra", 0o755),
];

/// Standard usr-merge compatibility symlinks created at the target root.
pub const USR_MERGE_SYMLINKS: &[(&str, &str)] = &[
    ("bin", "usr/bin"),
    ("sbin", "usr/bin"),
    ("lib", "usr/lib"),
    ("lib64", "usr/lib"),
];

/// Default `/etc/pacman.conf` seeded during fresh offline `pacstrap`.
pub const DEFAULT_PACMAN_CONF: &str = "\
# Immutable DDI-native pacman configuration.
# Every repository index and package DDI requires dual ML-DSA-87 + SLH-DSA-SHA2-256s signatures.
# Live /usr is never mutated; packages stage into /var/lib/{extensions,confexts,apps,machines}.
[options]
TrustFile = /etc/os-trust/os.trust.json
PinsFile = /etc/os-trust/publisher-pins.json
MetadataTtlSecs = 86400

[core]
Scope = official_public
Server = cloud://official

[extra]
Scope = official_public
Server = cloud://official

[apps]
Scope = official_public
Server = cloud://official
";

/// Verify that a bootstrapped `/etc/passwd` and `/etc/sudoers` satisfy the strict root-only
/// invariant (single `root` uid=0, zero human UIDs `1000..=65533` or `> 65534`, zero `user`,
/// zero `NOPASSWD` sudoers).
pub fn verify_root_only_etc(passwd_text: &str, sudoers_text: &str) -> Result<(), String> {
    let mut root_count = 0usize;
    let mut seen_names = std::collections::BTreeSet::new();
    for line in passwd_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let cols: Vec<&str> = trimmed.split(':').collect();
        if cols.len() != 7 {
            return Err(format!("malformed /etc/passwd line: {trimmed}"));
        }
        let name = cols[0];
        let uid: u32 = cols[2]
            .parse()
            .map_err(|_| format!("invalid UID in /etc/passwd line: {trimmed}"))?;
        let gid: u32 = cols[3]
            .parse()
            .map_err(|_| format!("invalid GID in /etc/passwd line: {trimmed}"))?;
        if !seen_names.insert(name.to_string()) {
            return Err(format!(
                "root-only bootstrap violation: duplicate /etc/passwd account '{name}'"
            ));
        }
        if uid == 0 {
            if name != "root" {
                return Err(format!(
                    "root-only bootstrap violation: non-root uid=0 account '{name}' in /etc/passwd"
                ));
            }
            root_count += 1;
        }
        if name == "user" || (uid >= 1000 && uid != 65534) || (gid >= 1000 && gid != 65534) {
            return Err(format!(
                "root-only bootstrap violation: pre-seeded non-system account '{name}' (uid={uid}, gid={gid}) found in /etc/passwd"
            ));
        }
    }
    if root_count != 1 {
        return Err("root-only bootstrap violation: root (uid=0) missing from /etc/passwd".into());
    }
    for line in sudoers_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.to_ascii_uppercase().contains("NOPASSWD") {
            return Err(
                "root-only bootstrap violation: NOPASSWD rule forbidden in fresh /etc/sudoers"
                    .into(),
            );
        }
    }
    Ok(())
}

/// Strictly verify all four fresh root-only account files (`/etc/{passwd,group,shadow,sudoers}`).
pub fn verify_root_only_accounts(
    passwd_text: &str,
    group_text: &str,
    shadow_text: &str,
    sudoers_text: &str,
) -> Result<(), String> {
    verify_root_only_etc(passwd_text, sudoers_text)?;
    let mut passwd_names = std::collections::BTreeSet::new();
    for line in passwd_text.lines() {
        let t = line.trim();
        if !t.is_empty() && !t.starts_with('#') {
            if let Some((name, _)) = t.split_once(':') {
                passwd_names.insert(name.to_string());
            }
        }
    }

    let mut has_root_group = false;
    for line in group_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let cols: Vec<&str> = trimmed.split(':').collect();
        if cols.len() != 4 {
            return Err(format!("malformed /etc/group line: {trimmed}"));
        }
        let name = cols[0];
        let gid: u32 = cols[2]
            .parse()
            .map_err(|_| format!("invalid GID in /etc/group line: {trimmed}"))?;
        let members = cols[3].trim();
        if gid == 0 {
            if name != "root" {
                return Err(format!(
                    "root-only bootstrap violation: non-root gid=0 group '{name}' in /etc/group"
                ));
            }
            has_root_group = true;
        }
        if name == "user" || (gid >= 1000 && gid != 65534) {
            return Err(format!(
                "root-only bootstrap violation: non-system group '{name}' (gid={gid}) in /etc/group"
            ));
        }
        if name == "wheel" && !members.is_empty() {
            return Err(format!(
                "root-only bootstrap violation: fresh /etc/group wheel must be empty (found '{members}')"
            ));
        }
    }
    if !has_root_group {
        return Err("root-only bootstrap violation: root (gid=0) missing from /etc/group".into());
    }

    let mut has_root_shadow = false;
    for line in shadow_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let cols: Vec<&str> = trimmed.split(':').collect();
        if cols.len() != 9 {
            return Err(format!("malformed /etc/shadow line: {trimmed}"));
        }
        let name = cols[0];
        let hash = cols[1];
        if !passwd_names.contains(name) {
            return Err(format!(
                "root-only bootstrap violation: unexpected /etc/shadow account '{name}' not in /etc/passwd"
            ));
        }
        if name == "root" {
            has_root_shadow = true;
        } else if !matches!(hash, "*" | "!" | "!*" | "!!") {
            return Err(format!(
                "root-only bootstrap violation: system account '{name}' must be locked in /etc/shadow"
            ));
        }
    }
    if !has_root_shadow {
        return Err("root-only bootstrap violation: root missing from /etc/shadow".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_only_templates_satisfy_core_invariants() {
        verify_root_only_accounts(
            ROOT_ONLY_PASSWD,
            ROOT_ONLY_GROUP,
            ROOT_ONLY_SHADOW,
            ROOT_ONLY_SUDOERS,
        )
        .unwrap();
        assert!(!ROOT_ONLY_PASSWD.contains("user:"));
        assert!(!ROOT_ONLY_PASSWD.contains(":1000:"));
        assert!(!ROOT_ONLY_SUDOERS.contains("NOPASSWD"));
        assert!(ROOT_ONLY_GROUP.contains("wheel:x:10:\n"));
        assert!(verify_root_only_etc("root:x:0:0:root:/root:/bin/sh\nuser:x:1000:1000::/home/user:/bin/sh\n", ROOT_ONLY_SUDOERS).is_err());
        assert!(verify_root_only_etc("root:x:0:0:root:/root:/bin/sh\nalice:x:60001:60001::/home/alice:/bin/sh\n", ROOT_ONLY_SUDOERS).is_err());
        assert!(verify_root_only_etc("root:x:0:0:root:/root:/bin/sh\ntoort:x:0:0::/root:/bin/sh\n", ROOT_ONLY_SUDOERS).is_err());
        assert!(verify_root_only_etc(ROOT_ONLY_PASSWD, "%wheel ALL=(ALL:ALL) NOPASSWD: ALL\n").is_err());
        assert!(verify_root_only_accounts(
            ROOT_ONLY_PASSWD,
            "root:x:0:\nwheel:x:10:alice\n",
            ROOT_ONLY_SHADOW,
            ROOT_ONLY_SUDOERS,
        ).is_err());
        assert!(verify_root_only_accounts(
            ROOT_ONLY_PASSWD,
            ROOT_ONLY_GROUP,
            "root::0:0:99999:7:::\nexportd::0:0:99999:7:::\nnobody:*:0:0:99999:7:::\n",
            ROOT_ONLY_SUDOERS,
        ).is_err());
    }
}
