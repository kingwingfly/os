//! Pure deterministic NSS / `userdb` mergers combining read-only `/etc/{passwd,group}` with
//! dynamic `systemd-homed` projections from `/run/systemd/userdb/{passwd,group}` (Phase 4 #135).
//!
//! Security invariants:
//! - Dynamic entries MUST have `uid` and `gid` inside `60001..=60513` (`abi::homed::HOMED_UID_MIN..=HOMED_UID_MAX`).
//! - Dynamic usernames and group names MUST pass [`abi::homed::valid_homed_username`] (rejecting
//!   reserved names and prefixes).
//! - Any dynamic username, group name, UID, or GID colliding with `static_etc` or an earlier
//!   dynamic entry is strictly rejected.
//! - Password fields are unconditionally stripped to `"x"` so hashes are never exposed.
//! - Malformed lines and lines containing NUL or control characters are safely skipped.

use abi::homed::{
    valid_homed_real_name, valid_homed_shell, valid_homed_uid, valid_homed_username,
};
use std::collections::BTreeSet;

/// Parsed public `passwd` entry (password field is intentionally omitted and always emitted as `"x"`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PasswdEntry {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    pub gecos: String,
    pub home: String,
    pub shell: String,
}

/// Parsed public `group` entry (password field is intentionally omitted and always emitted as `"x"`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupEntry {
    pub name: String,
    pub gid: u32,
    pub members: Vec<String>,
}

fn has_control_or_nul(s: &str) -> bool {
    s.chars().any(|c| c == '\0' || c.is_control())
}

fn parse_strict_u32(raw: &str) -> Option<u32> {
    let b = raw.as_bytes();
    if b.is_empty() || !b.iter().all(u8::is_ascii_digit) {
        return None;
    }
    if b.len() > 1 && b[0] == b'0' {
        return None;
    }
    raw.parse::<u32>().ok()
}

fn valid_static_name(name: &str) -> bool {
    let b = name.as_bytes();
    !b.is_empty()
        && b.len() <= 32
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.'))
}

fn valid_abs_field_path(path: &str) -> bool {
    path.starts_with('/')
        && path.len() <= abi::PATH_MAX
        && !path.contains(':')
        && !has_control_or_nul(path)
        && !path.bytes().any(|b| b.is_ascii_whitespace())
        && (path == "/"
            || path[1..]
                .split('/')
                .all(|seg| !seg.is_empty() && seg != "." && seg != ".." && seg.len() <= abi::NAME_MAX))
}

fn parse_member_list(raw: &str) -> Option<Vec<String>> {
    if raw.is_empty() {
        return Some(Vec::new());
    }
    let mut members = Vec::new();
    let mut seen = BTreeSet::new();
    for part in raw.split(',') {
        if !valid_static_name(part) {
            return None;
        }
        if seen.insert(part) {
            members.push(part.to_owned());
        }
    }
    Some(members)
}

/// Parse a single line of `passwd` (`name:passwd:uid:gid:gecos:home:shell`), ignoring the password
/// field (never retaining hashes) and rejecting control characters or malformed fields.
pub fn parse_passwd_line(line: &str) -> Option<PasswdEntry> {
    if has_control_or_nul(line) {
        return None;
    }
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    let mut parts = line.split(':');
    let name = parts.next()?;
    let _passwd = parts.next()?;
    let uid_str = parts.next()?;
    let gid_str = parts.next()?;
    let gecos = parts.next()?;
    let home = parts.next()?;
    let shell = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    if !valid_static_name(name) {
        return None;
    }
    let uid = parse_strict_u32(uid_str)?;
    let gid = parse_strict_u32(gid_str)?;
    if gecos.len() > 256 || home.len() > abi::PATH_MAX || shell.len() > abi::PATH_MAX {
        return None;
    }
    Some(PasswdEntry {
        name: name.to_owned(),
        uid,
        gid,
        gecos: gecos.to_owned(),
        home: home.to_owned(),
        shell: shell.to_owned(),
    })
}

/// Parse a single line of `group` (`name:passwd:gid:members`), ignoring the password field and
/// rejecting control characters or malformed fields.
pub fn parse_group_line(line: &str) -> Option<GroupEntry> {
    if has_control_or_nul(line) {
        return None;
    }
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    let mut parts = line.split(':');
    let name = parts.next()?;
    let _passwd = parts.next()?;
    let gid_str = parts.next()?;
    let members_str = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    if !valid_static_name(name) {
        return None;
    }
    let gid = parse_strict_u32(gid_str)?;
    let members = parse_member_list(members_str)?;
    Some(GroupEntry {
        name: name.to_owned(),
        gid,
        members,
    })
}

/// Parse all valid entries from a `passwd` table string, skipping comments and malformed lines.
pub fn parse_passwd(text: &str) -> Vec<PasswdEntry> {
    text.split('\n').filter_map(parse_passwd_line).collect()
}

/// Parse all valid entries from a `group` table string, skipping comments and malformed lines.
pub fn parse_group(text: &str) -> Vec<GroupEntry> {
    text.split('\n').filter_map(parse_group_line).collect()
}

/// Format a [`PasswdEntry`] canonically with the password field stripped to `"x"`.
pub fn format_passwd_entry(entry: &PasswdEntry) -> String {
    format!(
        "{}:x:{}:{}:{}:{}:{}",
        entry.name, entry.uid, entry.gid, entry.gecos, entry.home, entry.shell
    )
}

/// Format a [`GroupEntry`] canonically with the password field stripped to `"x"`.
pub fn format_group_entry(entry: &GroupEntry) -> String {
    format!("{}:x:{}:{}", entry.name, entry.gid, entry.members.join(","))
}

/// Merge parsed entries from static `/etc/passwd` and dynamic `/run/systemd/userdb/passwd`.
///
/// Dynamic records are admitted **only** when:
/// - `valid_homed_username(&entry.name)` (POSIX syntax and non-reserved),
/// - both `uid` and `gid` are in `60001..=60513`,
/// - `home` and `shell` are clean canonical absolute paths (no `..`, `:`, or control chars),
/// - neither `name` nor `uid` collides with `static_etc` or an earlier dynamic entry.
pub fn merge_passwd_entries(static_etc: &str, dynamic_userdb: &str) -> Vec<PasswdEntry> {
    let mut out = Vec::new();
    let mut seen_names = BTreeSet::new();
    let mut seen_uids = BTreeSet::new();

    for entry in parse_passwd(static_etc) {
        seen_names.insert(entry.name.clone());
        seen_uids.insert(entry.uid);
        out.push(entry);
    }

    for entry in parse_passwd(dynamic_userdb) {
        let expected_home = format!("/home/{}", entry.name);
        if !valid_homed_username(&entry.name)
            || !valid_homed_uid(entry.uid)
            || !valid_homed_uid(entry.gid)
            || !valid_homed_real_name(&entry.gecos)
            || entry.home != expected_home
            || !valid_abs_field_path(&entry.home)
            || !valid_homed_shell(&entry.shell)
            || !valid_abs_field_path(&entry.shell)
        {
            continue;
        }
        if seen_names.contains(&entry.name) || seen_uids.contains(&entry.uid) {
            continue;
        }
        seen_names.insert(entry.name.clone());
        seen_uids.insert(entry.uid);
        out.push(entry);
    }

    out
}

/// Merge parsed entries from static `/etc/group` and dynamic `/run/systemd/userdb/group`.
///
/// Dynamic records are admitted **only** when:
/// - `valid_homed_username(&entry.name)` (POSIX syntax and non-reserved),
/// - `gid` is in `60001..=60513`,
/// - neither `name` nor `gid` collides with `static_etc` or an earlier dynamic entry.
pub fn merge_group_entries(static_etc: &str, dynamic_userdb: &str) -> Vec<GroupEntry> {
    let mut out = Vec::new();
    let mut seen_names = BTreeSet::new();
    let mut seen_gids = BTreeSet::new();

    for entry in parse_group(static_etc) {
        seen_names.insert(entry.name.clone());
        seen_gids.insert(entry.gid);
        out.push(entry);
    }

    for entry in parse_group(dynamic_userdb) {
        if !valid_homed_username(&entry.name) || !valid_homed_uid(entry.gid) {
            continue;
        }
        if seen_names.contains(&entry.name) || seen_gids.contains(&entry.gid) {
            continue;
        }
        seen_names.insert(entry.name.clone());
        seen_gids.insert(entry.gid);
        out.push(entry);
    }

    out
}

/// Merge static `/etc/passwd` and dynamic `/run/systemd/userdb/passwd` into canonical
/// newline-terminated `passwd(5)` text with every password field stripped to `"x"`.
pub fn merge_passwd(static_etc: &str, dynamic_userdb: &str) -> String {
    let entries = merge_passwd_entries(static_etc, dynamic_userdb);
    if entries.is_empty() {
        return String::new();
    }
    let mut out = String::new();
    for entry in &entries {
        out.push_str(&format_passwd_entry(entry));
        out.push('\n');
    }
    out
}

/// Merge static `/etc/group` and dynamic `/run/systemd/userdb/group` into canonical
/// newline-terminated `group(5)` text with every password field stripped to `"x"`.
pub fn merge_group(static_etc: &str, dynamic_userdb: &str) -> String {
    let entries = merge_group_entries(static_etc, dynamic_userdb);
    if entries.is_empty() {
        return String::new();
    }
    let mut out = String::new();
    for entry in &entries {
        out.push_str(&format_group_entry(entry));
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const STATIC_PASSWD: &str = "\
root:x:0:0:root:/root:/bin/sh
exportd:x:998:998:Export service:/nonexistent:/sbin/nologin
nobody:x:65534:65534:nobody:/nonexistent:/sbin/nologin
";

    const STATIC_GROUP: &str = "\
root:x:0:
wheel:x:10:
exportd:x:998:
nogroup:x:65534:
";

    #[test]
    fn merge_passwd_appends_valid_homed_users_and_strips_hashes() {
        let dynamic = "\
alice:$argon2id$v=19$m=47104,t=1,p=1$SECRET_HASH:60001:60001:Alice:/home/alice:/bin/sh
bob:!:60513:60513:Bob:/home/bob:/usr/bin/sh
";
        let merged = merge_passwd(STATIC_PASSWD, dynamic);
        assert!(!merged.contains("SECRET_HASH"));
        assert!(!merged.contains("$argon2id$"));
        assert_eq!(
            merged,
            "\
root:x:0:0:root:/root:/bin/sh
exportd:x:998:998:Export service:/nonexistent:/sbin/nologin
nobody:x:65534:65534:nobody:/nonexistent:/sbin/nologin
alice:x:60001:60001:Alice:/home/alice:/bin/sh
bob:x:60513:60513:Bob:/home/bob:/usr/bin/sh
"
        );

        // Even a leaked hash in static_etc is stripped to "x".
        let leaked_static = "root:$6$STATIC_SECRET:0:0:root:/root:/bin/sh\n";
        let cleaned = merge_passwd(leaked_static, "");
        assert_eq!(cleaned, "root:x:0:0:root:/root:/bin/sh\n");
        assert!(!cleaned.contains("STATIC_SECRET"));
    }

    #[test]
    fn merge_passwd_rejects_out_of_range_reserved_collisions_and_malformed() {
        let static_with_pin = format!(
            "{STATIC_PASSWD}pinned:x:60010:60010:Pinned:/home/pinned:/bin/sh\n"
        );
        let dynamic = "\
# comment line

lowuid:x:60000:60001:Low:/home/lowuid:/bin/sh
highuid:x:60514:60001:High:/home/highuid:/bin/sh
lowgid:x:60002:60000:LowG:/home/lowgid:/bin/sh
highgid:x:60002:60514:HighG:/home/highgid:/bin/sh
zero:x:0:0:FakeRoot:/root:/bin/sh
root:x:60003:60003:Root:/home/root:/bin/sh
admin:x:60004:60004:Admin:/home/admin:/bin/sh
systemd-evil:x:60005:60005:Sysd:/home/systemd-evil:/bin/sh
guest-1:x:60006:60006:Guest:/home/guest-1:/bin/sh
pinned:x:60011:60011:DupNameStatic:/home/pinned:/bin/sh
dupuidstatic:x:60010:60012:DupUidStatic:/home/dup:/bin/sh
alice:x:60020:60020:Alice1:/home/alice:/bin/sh
alice:x:60021:60021:Alice2:/home/alice:/bin/sh
aliceclone:x:60020:60022:DupUidDyn:/home/aliceclone:/bin/sh
leadingzero:x:060023:60023:Oct:/home/leadingzero:/bin/sh
badhome:x:60024:60024:Rel:home/badhome:/bin/sh
traverser:x:60025:60025:Dot:/home/../root:/bin/sh
badshell:x:60026:60026:NoSh:/home/badshell:
ctrlchar:x:60027:60027:Bad\x1bName:/home/ctrlchar:/bin/sh
nulchar:x:60028:60028:Bad\0Name:/home/nulchar:/bin/sh
crchar:x:60029:60029:Bad:/home/crchar:/bin/sh\r
spacehome:x:60033:60033:Space:/home/space home:/bin/sh
otherhome:x:60034:60034:Other:/home/alice:/bin/sh
roothome:x:60035:60035:RootH:/root:/bin/sh
evilshell:x:60036:60036:Evil:/home/evilshell:/tmp/evilsh
spaceshell:x:60037:60037:SpaceSh:/home/spaceshell:/bin/sh -i
too:few:fields:60030
too:x:60031:60031:many:fields:/bin/sh:extra
carol:x:60032:60032:Carol:/home/carol:/bin/sh
";
        let entries = merge_passwd_entries(&static_with_pin, dynamic);
        let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(
            names,
            vec!["root", "exportd", "nobody", "pinned", "alice", "carol"]
        );
        assert_eq!(entries[4].gecos, "Alice1");
        assert_eq!(entries[4].uid, 60020);
        assert_eq!(entries[5].uid, 60032);
    }

    #[test]
    fn merge_group_enforces_range_collisions_hash_stripping_and_members() {
        let static_with_pin = format!("{STATIC_GROUP}team:x:60050:alice\n");
        let dynamic = "\
alice:$argon2id$SECRET:60001:alice,alice
bob:*:60513:
wheel:x:10:alice
root:x:60002:alice
admin:x:60003:alice
lowgid:x:60000:
highgid:x:60514:
team:x:60051:bob
dupgidstatic:x:60050:bob
alice:x:60052:bob
dupgiddyn:x:60001:bob
badmem:x:60053:alice,,bob
badtrail:x:60054:alice,
ctrl:x:60055:ali\x07ce
nul:x:60056:ali\0ce
cr:x:60057:alice\r
carol:x:60058:carol,alice
";
        let merged = merge_group(&static_with_pin, dynamic);
        assert!(!merged.contains("SECRET"));
        assert_eq!(
            merged,
            "\
root:x:0:
wheel:x:10:
exportd:x:998:
nogroup:x:65534:
team:x:60050:alice
alice:x:60001:alice
bob:x:60513:
carol:x:60058:carol,alice
"
        );
    }

    #[test]
    fn empty_tables_produce_empty_string() {
        assert_eq!(merge_passwd("", ""), "");
        assert_eq!(merge_group("", ""), "");
        assert_eq!(merge_passwd("# only comment\n\n", "# dyn\n"), "");
        assert_eq!(merge_group("# only comment\n", "bad\n"), "");
    }
}
