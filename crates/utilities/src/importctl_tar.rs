//! Bounded OCI `.tar` / `.tar.gz` reader for `importctl` extension staging (`--class=confext|sysext`),
//! backed by workspace `flate2` (`MultiGzDecoder`) and `tar` (`tar::Header`).
//!
//! Reads tar / gzipped-tar streams directly into deterministic [`CowPackEntry`] vectors
//! without extracting to a temporary filesystem directory, preserving valid OCI `.wh.<name>`
//! whiteouts (`CowPackEntryKind::Whiteout`) and `.wh..wh..opq` opaque directory markers
//! (`trusted.overlay.opaque = "y"`) while failing closed on protected-path whiteouts,
//! `S_ISUID|S_ISGID` (`0o6000`), special device/FIFO entries, symlink escapes, malformed PAX
//! records, and decompression/entry/inode/byte bombs.

use abi::fs::Timespec;
use cowfs::archive_pack::{CowPackEntry, CowPackEntryKind, CowPackLimits};
use cowfs::oci_client::{DdiKind, is_forbidden_extension_entry};
use cowfs::oci_tar::{OciTarImportOptions, SetuidPolicy, SymlinkPolicy};
use flate2::read::MultiGzDecoder;
use std::cell::Cell;
use std::collections::BTreeMap;
use std::io::{self, Cursor, Read};
use std::rc::Rc;

/// Maximum bytes for a single PAX extended header (`x` / `g`).
const MAX_PAX_HEADER_BYTES: usize = 256 * 1024;

fn is_gzip(bytes: &[u8]) -> bool {
    bytes.len() >= 2 && bytes[0] == 0x1f && bytes[1] == 0x8b
}

/// Strict uncompressed byte-budgeting reader that aborts gzip/tar bombs immediately on the first
/// byte past `limit` without buffering the full decompressed archive in memory.
struct BudgetReader<R: Read> {
    inner: R,
    read_bytes: u64,
    limit: u64,
    exceeded: Rc<Cell<bool>>,
}

impl<R: Read> BudgetReader<R> {
    fn new(inner: R, limit: u64, exceeded: Rc<Cell<bool>>) -> Self {
        Self {
            inner,
            read_bytes: 0,
            limit,
            exceeded,
        }
    }

    /// Drain remaining bytes past the tar EOF markers so `MultiGzDecoder` verifies the RFC 1952
    /// CRC-32/ISIZE trailer and trailing gzip bombs still trip the uncompressed byte budget.
    fn drain(mut self) -> Result<(), String> {
        let mut scratch = [0u8; 16 * 1024];
        loop {
            match self.read(&mut scratch) {
                Ok(0) => return Ok(()),
                Ok(_) => {}
                Err(_) if self.exceeded.get() => {
                    return Err("EFBIG: archive exceeds uncompressed byte budget".into());
                }
                Err(e) => return Err(format!("corrupt archive stream: {e}")),
            }
        }
    }
}

impl<R: Read> Read for BudgetReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let max_allowed = self.limit.saturating_sub(self.read_bytes);
        // Probe up to max_allowed + 1 so exceeding the budget by even 1 byte trips EFBIG.
        let probe_cap = max_allowed.saturating_add(1).min(buf.len() as u64) as usize;
        if probe_cap == 0 {
            self.exceeded.set(true);
            return Err(io::Error::other("budget_exceeded"));
        }
        let n = self.inner.read(&mut buf[..probe_cap])?;
        if n == 0 {
            return Ok(0);
        }
        let n64 = n as u64;
        if n64 > max_allowed {
            self.exceeded.set(true);
            return Err(io::Error::other("budget_exceeded"));
        }
        self.read_bytes += n64;
        Ok(n)
    }
}

fn map_archive_io_err(exceeded: &Cell<bool>, context: &str, err: io::Error) -> String {
    if exceeded.get() {
        "EFBIG: archive exceeds uncompressed byte budget".into()
    } else {
        format!("{context}: {err}")
    }
}

fn parse_pax_records(
    data: &[u8],
    out: &mut BTreeMap<String, Vec<u8>>,
) -> Result<(), String> {
    let mut pos = 0usize;
    while pos < data.len() {
        let space_rel = data[pos..]
            .iter()
            .position(|&b| b == b' ')
            .ok_or_else(|| "malformed PAX record (missing length space)".to_string())?;
        let len_str = std::str::from_utf8(&data[pos..pos + space_rel])
            .map_err(|_| "non-UTF-8 PAX record length".to_string())?;
        let rec_len: usize = len_str
            .parse()
            .map_err(|_| format!("invalid PAX record length '{len_str}'"))?;
        let min_len = space_rel
            .checked_add(3)
            .ok_or_else(|| "PAX record length out of bounds".to_string())?;
        let end = pos
            .checked_add(rec_len)
            .ok_or_else(|| "PAX record length out of bounds".to_string())?;
        if rec_len < min_len || end > data.len() {
            return Err("PAX record length out of bounds".into());
        }
        let rec = &data[pos..end];
        if rec.last() != Some(&b'\n') {
            return Err("PAX record missing trailing newline".into());
        }
        let body = &rec[space_rel + 1..rec_len - 1];
        let eq = body
            .iter()
            .position(|&b| b == b'=')
            .ok_or_else(|| "PAX record missing '='".to_string())?;
        let key = std::str::from_utf8(&body[..eq])
            .map_err(|_| "non-UTF-8 PAX key".to_string())?
            .to_owned();
        let val = body[eq + 1..].to_vec();
        out.insert(key, val);
        pos = end;
    }
    Ok(())
}

fn normalize_tar_path_components(
    raw: &[u8],
    max_path_bytes: usize,
    max_component_bytes: usize,
) -> Result<Vec<String>, String> {
    if raw.is_empty() || raw.len() > max_path_bytes || raw.contains(&0) {
        return Err("EINVAL: invalid or overlong tar entry path".into());
    }
    let s = std::str::from_utf8(raw).map_err(|_| "EINVAL: non-UTF-8 tar entry path".to_string())?;
    if s.contains('\\') || s.starts_with("//") {
        return Err(format!("EACCES: forbidden tar path '{s}'"));
    }
    let trimmed = s.trim_end_matches('/');
    let mut comps = Vec::new();
    for part in trimmed.split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            return Err(format!("EACCES: path traversal '..' in tar entry '{s}'"));
        }
        if part.len() > max_component_bytes {
            return Err(format!("ENAMETOOLONG: tar path component too long in '{s}'"));
        }
        if part.contains(['\0', '/']) {
            return Err(format!("EINVAL: invalid tar path component '{part}'"));
        }
        comps.push(part.to_owned());
    }
    Ok(comps)
}

fn validate_tar_symlink_target(
    target: &str,
    parent_depth: usize,
    policy: SymlinkPolicy,
    max_path_bytes: usize,
) -> Result<(), String> {
    if target.is_empty() || target.len() > max_path_bytes || target.contains('\0') {
        return Err("EINVAL: invalid symlink target in tar".into());
    }
    if target.contains('\\') || target.starts_with("//") || target.contains("//") {
        return Err(format!("EACCES: forbidden symlink target '{target}'"));
    }
    let first_seg = target.split('/').next().unwrap_or("");
    if first_seg.contains(':') {
        return Err(format!("EACCES: forbidden scheme/drive symlink target '{target}'"));
    }
    if let Some(stripped) = target.strip_prefix('/') {
        match policy {
            SymlinkPolicy::StrictConfined => {
                return Err(format!(
                    "EACCES: absolute symlink target '{target}' rejected (pass --rooted-symlinks if intended)"
                ));
            }
            SymlinkPolicy::RootedAbsolute => {
                for comp in stripped.split('/') {
                    if comp == ".." {
                        return Err(format!(
                            "EACCES: '..' inside absolute symlink target '{target}'"
                        ));
                    }
                }
                return Ok(());
            }
        }
    }
    let mut depth = parent_depth as isize;
    for comp in target.split('/') {
        match comp {
            "" | "." => {}
            ".." => {
                depth -= 1;
                if depth < 0 {
                    return Err(format!(
                        "EACCES: relative symlink target '{target}' escapes archive root"
                    ));
                }
            }
            _ => depth += 1,
        }
    }
    Ok(())
}

fn ensure_parent_dirs_in_map(
    entries: &mut BTreeMap<String, CowPackEntry>,
    parent_comps: &[String],
    max_inodes: u64,
) -> Result<(), String> {
    let zero_time = Timespec { sec: 0, nsec: 0 };
    let mut prefix = String::new();
    for comp in parent_comps {
        if !prefix.is_empty() {
            prefix.push('/');
        }
        prefix.push_str(comp);
        if let Some(existing) = entries.get(&prefix) {
            if !matches!(existing.kind, CowPackEntryKind::Directory) {
                return Err(format!(
                    "ENOTDIR: parent path '/{prefix}' conflicts with non-directory entry in tar"
                ));
            }
        } else {
            if (entries.len() as u64) + 2 > max_inodes {
                return Err(format!(
                    "EFBIG: tar archive exceeds maximum inode count ({max_inodes})"
                ));
            }
            entries.insert(
                prefix.clone(),
                CowPackEntry {
                    path: prefix.clone(),
                    kind: CowPackEntryKind::Directory,
                    mode: 0o755,
                    uid: 0,
                    gid: 0,
                    mtime: zero_time,
                    xattrs: BTreeMap::new(),
                },
            );
        }
    }
    Ok(())
}

fn remove_subtree_from_map(entries: &mut BTreeMap<String, CowPackEntry>, rel: &str) {
    let Some(existing) = entries.remove(rel) else {
        return;
    };
    if !matches!(existing.kind, CowPackEntryKind::Directory) {
        return;
    }
    let prefix = format!("{rel}/");
    let descendants: Vec<String> = entries
        .range(prefix.clone()..)
        .take_while(|(k, _)| k.starts_with(&prefix))
        .map(|(k, _)| k.clone())
        .collect();
    for key in descendants {
        entries.remove(&key);
    }
}

fn parse_pax_size(raw: &[u8]) -> Result<u64, String> {
    let s = std::str::from_utf8(raw).map_err(|_| "EINVAL: non-UTF-8 PAX size".to_string())?;
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("EINVAL: invalid PAX size '{s}'"));
    }
    s.parse::<u64>()
        .map_err(|_| format!("EFBIG: PAX size overflow '{s}'"))
}

fn effective_entry_size(
    header: &tar::Header,
    local_pax: Option<&BTreeMap<String, Vec<u8>>>,
    global_pax: &BTreeMap<String, Vec<u8>>,
) -> Result<u64, String> {
    if let Some(raw) = local_pax.and_then(|m| m.get("size")) {
        return parse_pax_size(raw);
    }
    if let Some(raw) = global_pax.get("size") {
        return parse_pax_size(raw);
    }
    header
        .entry_size()
        .map_err(|e| format!("invalid tar entry size: {e}"))
}

fn read_tar_header<R: Read>(
    reader: &mut R,
    exceeded: &Cell<bool>,
) -> Result<Option<tar::Header>, String> {
    let mut header = tar::Header::new_old();
    let buf = header.as_mut_bytes();
    let mut read = 0usize;
    while read < buf.len() {
        match reader.read(&mut buf[read..]) {
            Ok(0) => {
                if read == 0 {
                    return Ok(None);
                }
                return Err("truncated tar header".into());
            }
            Ok(n) => read += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(map_archive_io_err(exceeded, "corrupt tar header", e)),
        }
    }
    if buf.iter().all(|&b| b == 0) {
        return Ok(None);
    }
    let sum = buf[..148]
        .iter()
        .chain(&buf[156..])
        .fold(0u32, |acc, &b| acc + u32::from(b))
        + 8 * 32;
    let cksum = header
        .cksum()
        .map_err(|e| format!("invalid tar header checksum: {e}"))?;
    if sum != cksum {
        return Err("archive header checksum mismatch".into());
    }
    Ok(Some(header))
}

fn skip_exact_bytes<R: Read>(
    reader: &mut R,
    mut remaining: u64,
    exceeded: &Cell<bool>,
    what: &str,
) -> Result<(), String> {
    let mut scratch = [0u8; 4096];
    while remaining > 0 {
        let want = (remaining as usize).min(scratch.len());
        match reader.read(&mut scratch[..want]) {
            Ok(0) => return Err(format!("truncated {what}")),
            Ok(n) => remaining -= n as u64,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(map_archive_io_err(exceeded, what, e)),
        }
    }
    Ok(())
}

fn read_padded_payload<R: Read>(
    reader: &mut R,
    size: u64,
    exceeded: &Cell<bool>,
    what: &str,
) -> Result<Vec<u8>, String> {
    let size_usize =
        usize::try_from(size).map_err(|_| format!("EFBIG: {what} size overflow"))?;
    let mut payload = Vec::with_capacity(size_usize);
    let mut remaining = size_usize;
    let mut chunk = [0u8; 8192];
    while remaining > 0 {
        let want = remaining.min(chunk.len());
        match reader.read(&mut chunk[..want]) {
            Ok(0) => return Err(format!("truncated {what}")),
            Ok(n) => {
                payload.extend_from_slice(&chunk[..n]);
                remaining -= n;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(map_archive_io_err(exceeded, what, e)),
        }
    }
    let pad = (512 - (size % 512)) % 512;
    skip_exact_bytes(reader, pad, exceeded, "tar entry padding")?;
    Ok(payload)
}

fn skip_padded_payload<R: Read>(
    reader: &mut R,
    size: u64,
    exceeded: &Cell<bool>,
    what: &str,
) -> Result<(), String> {
    let padded = size
        .checked_add(511)
        .map(|v| v & !511)
        .ok_or_else(|| format!("EFBIG: {what} size overflow"))?;
    skip_exact_bytes(reader, padded, exceeded, what)
}

/// Read an OCI `.tar` or `.tar.gz` archive directly into [`CowPackEntry`] records for a
/// `sysext` or `confext` extension image, preserving valid `.wh.<name>` whiteouts and
/// `.wh..wh..opq` opaque markers while enforcing all archive safety and extension security rules.
pub(super) fn read_extension_tar_entries(
    raw: &[u8],
    class: DdiKind,
    opts: &OciTarImportOptions,
    pack_limits: &CowPackLimits,
) -> Result<Vec<CowPackEntry>, String> {
    let max_uncompressed = opts
        .max_layer_uncompressed_bytes
        .min(opts.max_total_uncompressed_bytes);
    if !is_gzip(raw) && raw.len() as u64 > max_uncompressed {
        return Err("EFBIG: tar archive exceeds uncompressed byte budget".into());
    }

    let exceeded = Rc::new(Cell::new(false));
    let reader: Box<dyn Read + '_> = if is_gzip(raw) {
        Box::new(MultiGzDecoder::new(Cursor::new(raw)))
    } else {
        Box::new(Cursor::new(raw))
    };
    let mut budget = BudgetReader::new(reader, max_uncompressed, Rc::clone(&exceeded));

    let max_inodes = pack_limits.max_inodes.min(opts.max_inodes as u64);
    let max_file_bytes = pack_limits.max_file_bytes.min(opts.max_file_bytes);
    let max_total_bytes = pack_limits.max_total_bytes.min(max_uncompressed);
    let zero_time = Timespec { sec: 0, nsec: 0 };

    let mut entries: BTreeMap<String, CowPackEntry> = BTreeMap::new();
    let mut global_pax: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut pending_pax: Option<BTreeMap<String, Vec<u8>>> = None;
    let mut pending_long_name: Option<Vec<u8>> = None;
    let mut pending_long_link: Option<Vec<u8>> = None;
    let mut total_entries = 0usize;
    let mut total_payload_bytes: u64 = 0;

    while let Some(header) = read_tar_header(&mut budget, &exceeded)? {
        total_entries += 1;
        if total_entries > opts.max_entries {
            return Err(format!(
                "EFBIG: tar archive exceeds maximum entry count ({})",
                opts.max_entries
            ));
        }

        let etype = header.entry_type();

        if etype == tar::EntryType::XGlobalHeader {
            let sz = header
                .entry_size()
                .map_err(|e| format!("invalid PAX global header size: {e}"))?;
            if sz > MAX_PAX_HEADER_BYTES as u64 {
                return Err("EFBIG: PAX global header exceeds 256 KiB limit".into());
            }
            let payload = read_padded_payload(&mut budget, sz, &exceeded, "PAX global header")?;
            parse_pax_records(&payload, &mut global_pax)?;
            continue;
        }

        if etype == tar::EntryType::XHeader {
            if pending_pax.is_some() {
                return Err("corrupt tar entry: duplicate PAX extended header".into());
            }
            let sz = header
                .entry_size()
                .map_err(|e| format!("invalid PAX extended header size: {e}"))?;
            if sz > MAX_PAX_HEADER_BYTES as u64 {
                return Err("EFBIG: PAX extended header exceeds 256 KiB limit".into());
            }
            let payload = read_padded_payload(&mut budget, sz, &exceeded, "PAX extended header")?;
            let mut local = BTreeMap::new();
            parse_pax_records(&payload, &mut local)?;
            pending_pax = Some(local);
            continue;
        }

        if etype == tar::EntryType::GNULongName {
            if pending_long_name.is_some() {
                return Err("corrupt tar entry: duplicate GNU long name header".into());
            }
            let sz = header
                .entry_size()
                .map_err(|e| format!("invalid GNU long name size: {e}"))?;
            let max_gnu = (opts.max_path_bytes as u64).saturating_add(1);
            if sz > max_gnu {
                return Err("EINVAL: GNU long name exceeds maximum path length".into());
            }
            let mut payload = read_padded_payload(&mut budget, sz, &exceeded, "GNU long name")?;
            while payload.last() == Some(&0) {
                payload.pop();
            }
            pending_long_name = Some(payload);
            continue;
        }

        if etype == tar::EntryType::GNULongLink {
            if pending_long_link.is_some() {
                return Err("corrupt tar entry: duplicate GNU long link header".into());
            }
            let sz = header
                .entry_size()
                .map_err(|e| format!("invalid GNU long link size: {e}"))?;
            let max_gnu = (opts.max_path_bytes as u64).saturating_add(1);
            if sz > max_gnu {
                return Err("EINVAL: GNU long link exceeds maximum path length".into());
            }
            let mut payload = read_padded_payload(&mut budget, sz, &exceeded, "GNU long link")?;
            while payload.last() == Some(&0) {
                payload.pop();
            }
            pending_long_link = Some(payload);
            continue;
        }

        let local_pax = pending_pax.take();
        let long_name = pending_long_name.take();
        let long_link = pending_long_link.take();

        if matches!(
            etype,
            tar::EntryType::Char | tar::EntryType::Block | tar::EntryType::Fifo
        ) {
            return Err(
                "EPERM: character device, block device, and FIFO entries are forbidden in extension tar archives"
                    .into(),
            );
        }

        let effective_size = effective_entry_size(&header, local_pax.as_ref(), &global_pax)?;

        let raw_path_owned: Vec<u8> = if let Some(p) = local_pax.as_ref().and_then(|m| m.get("path")) {
            p.clone()
        } else if let Some(ln) = long_name {
            ln
        } else {
            let path_bytes = header.path_bytes();
            if path_bytes.is_empty()
                && let Some(gp) = global_pax.get("path")
            {
                gp.clone()
            } else {
                path_bytes.into_owned()
            }
        };

        let comps = normalize_tar_path_components(
            &raw_path_owned,
            opts.max_path_bytes,
            opts.max_component_bytes,
        )?;
        if comps.is_empty() {
            skip_padded_payload(&mut budget, effective_size, &exceeded, "tar root entry payload")?;
            continue;
        }
        if comps.len() > pack_limits.max_depth {
            return Err(format!(
                "tar archive exceeds maximum nesting depth ({})",
                pack_limits.max_depth
            ));
        }

        let (parent_comps, name) = (&comps[..comps.len() - 1], &comps[comps.len() - 1]);
        if parent_comps.iter().any(|c| c.starts_with(".wh.")) {
            return Err(format!(
                "EINVAL: nested whiteout component in '/{}'",
                comps.join("/")
            ));
        }

        // Handle OCI whiteout / opaque directory markers BEFORE mode checks, preserving valid
        // overlayfs whiteouts/opaque markers and rejecting any whiteout targeting protected paths.
        if name == ".wh..wh..opq" {
            if parent_comps.is_empty() {
                return Err("EPERM: opaque whiteout marker on root '/' is forbidden".into());
            }
            let parent_rel = parent_comps.join("/");
            let parent_abs = format!("/{parent_rel}");
            if matches!(class, DdiKind::Sysext | DdiKind::Confext)
                && is_forbidden_extension_entry(&parent_abs, class, true, None, true)
            {
                return Err(format!(
                    "forbidden {} opaque whiteout marker on '{parent_abs}' rejected",
                    class.as_str()
                ));
            }
            ensure_parent_dirs_in_map(&mut entries, parent_comps, max_inodes)?;
            if let Some(dir_entry) = entries.get_mut(&parent_rel) {
                dir_entry
                    .xattrs
                    .insert("trusted.overlay.opaque".to_owned(), b"y".to_vec());
            }
            skip_padded_payload(&mut budget, effective_size, &exceeded, "whiteout entry payload")?;
            continue;
        }
        if name.starts_with(".wh..wh.") {
            return Err(format!(
                "EINVAL: unsupported OCI whiteout marker '/{}'",
                comps.join("/")
            ));
        }
        if let Some(victim) = name.strip_prefix(".wh.") {
            if victim.is_empty()
                || victim == "."
                || victim == ".."
                || victim.starts_with(".wh.")
            {
                return Err(format!(
                    "EINVAL: malformed OCI whiteout marker '/{}'",
                    comps.join("/")
                ));
            }
            let victim_rel = if parent_comps.is_empty() {
                victim.to_owned()
            } else {
                format!("{}/{victim}", parent_comps.join("/"))
            };
            let victim_abs = format!("/{victim_rel}");
            if matches!(class, DdiKind::Sysext | DdiKind::Confext)
                && is_forbidden_extension_entry(&victim_abs, class, false, None, false)
            {
                return Err(format!(
                    "forbidden {} whiteout targeting '{victim_abs}' rejected",
                    class.as_str()
                ));
            }
            ensure_parent_dirs_in_map(&mut entries, parent_comps, max_inodes)?;
            remove_subtree_from_map(&mut entries, &victim_rel);
            if (entries.len() as u64) + 2 > max_inodes {
                return Err(format!(
                    "EFBIG: tar archive exceeds maximum inode count ({max_inodes})"
                ));
            }
            entries.insert(
                victim_rel.clone(),
                CowPackEntry {
                    path: victim_rel,
                    kind: CowPackEntryKind::Whiteout,
                    mode: 0,
                    uid: 0,
                    gid: 0,
                    mtime: zero_time,
                    xattrs: BTreeMap::new(),
                },
            );
            skip_padded_payload(&mut budget, effective_size, &exceeded, "whiteout entry payload")?;
            continue;
        }

        let raw_mode = (header
            .mode()
            .map_err(|e| format!("invalid tar mode field: {e}"))?
            & 0o7777) as u16;
        if raw_mode & 0o6000 != 0 {
            match opts.setuid_policy {
                SetuidPolicy::Reject => {
                    return Err(format!(
                        "EPERM: setuid/setgid mode bits (0o{raw_mode:04o}) forbidden on extension tar entry '/{}'",
                        comps.join("/")
                    ));
                }
                SetuidPolicy::Strip => {}
            }
        }
        let mode = raw_mode & 0o1777;

        let mut xattrs: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        for (k, v) in global_pax
            .iter()
            .chain(local_pax.iter().flat_map(|m| m.iter()))
        {
            if let Some(xname) = k.strip_prefix("SCHILY.xattr.") {
                if xname.is_empty() || xname.contains('\0') {
                    return Err("EINVAL: invalid PAX xattr name".into());
                }
                if xattrs.len() >= pack_limits.max_xattrs_per_inode {
                    return Err("EFBIG: tar entry exceeds maximum xattrs per inode".into());
                }
                if v.len() > pack_limits.max_xattr_value_bytes {
                    return Err("EFBIG: tar entry xattr exceeds size limit".into());
                }
                total_payload_bytes = total_payload_bytes
                    .checked_add((xname.len() + v.len()) as u64)
                    .ok_or_else(|| "EFBIG: total byte count overflow".to_string())?;
                if total_payload_bytes > max_total_bytes {
                    return Err(format!(
                        "EFBIG: tar archive exceeds maximum total bytes ({max_total_bytes})"
                    ));
                }
                xattrs.insert(xname.to_owned(), v.clone());
            }
        }

        ensure_parent_dirs_in_map(&mut entries, parent_comps, max_inodes)?;
        let rel = comps.join("/");

        match etype {
            tar::EntryType::Directory => {
                skip_padded_payload(&mut budget, effective_size, &exceeded, "directory entry payload")?;
                if let Some(existing) = entries.get_mut(&rel) {
                    if matches!(existing.kind, CowPackEntryKind::Directory) {
                        existing.mode = mode;
                        for (xk, xv) in xattrs {
                            existing.xattrs.insert(xk, xv);
                        }
                        continue;
                    }
                    remove_subtree_from_map(&mut entries, &rel);
                }
                if (entries.len() as u64) + 2 > max_inodes {
                    return Err(format!(
                        "EFBIG: tar archive exceeds maximum inode count ({max_inodes})"
                    ));
                }
                entries.insert(
                    rel.clone(),
                    CowPackEntry {
                        path: rel,
                        kind: CowPackEntryKind::Directory,
                        mode,
                        uid: 0,
                        gid: 0,
                        mtime: zero_time,
                        xattrs,
                    },
                );
            }
            tar::EntryType::Regular | tar::EntryType::Continuous => {
                if effective_size > max_file_bytes {
                    return Err(format!(
                        "EFBIG: tar file '/{rel}' exceeds maximum file size ({max_file_bytes} bytes)"
                    ));
                }
                total_payload_bytes = total_payload_bytes
                    .checked_add(effective_size)
                    .ok_or_else(|| "EFBIG: total byte count overflow".to_string())?;
                if total_payload_bytes > max_total_bytes {
                    return Err(format!(
                        "EFBIG: tar archive exceeds maximum total bytes ({max_total_bytes})"
                    ));
                }
                let payload =
                    read_padded_payload(&mut budget, effective_size, &exceeded, "tar entry payload")?;
                remove_subtree_from_map(&mut entries, &rel);
                if (entries.len() as u64) + 2 > max_inodes {
                    return Err(format!(
                        "EFBIG: tar archive exceeds maximum inode count ({max_inodes})"
                    ));
                }
                entries.insert(
                    rel.clone(),
                    CowPackEntry {
                        path: rel,
                        kind: CowPackEntryKind::File(payload),
                        mode,
                        uid: 0,
                        gid: 0,
                        mtime: zero_time,
                        xattrs,
                    },
                );
            }
            tar::EntryType::Symlink => {
                skip_padded_payload(&mut budget, effective_size, &exceeded, "symlink entry payload")?;
                let raw_target: Vec<u8> =
                    if let Some(lp) = local_pax.as_ref().and_then(|m| m.get("linkpath")) {
                        lp.clone()
                    } else if let Some(ll) = long_link {
                        ll
                    } else if let Some(lp) = header.link_name_bytes() {
                        lp.into_owned()
                    } else if let Some(lp) = global_pax.get("linkpath") {
                        lp.clone()
                    } else {
                        Vec::new()
                    };
                let target = std::str::from_utf8(&raw_target)
                    .map_err(|_| "EINVAL: non-UTF-8 symlink target in tar".to_string())?
                    .to_owned();
                validate_tar_symlink_target(
                    &target,
                    parent_comps.len(),
                    opts.symlink_policy,
                    opts.max_path_bytes,
                )?;
                total_payload_bytes = total_payload_bytes
                    .checked_add(target.len() as u64)
                    .ok_or_else(|| "EFBIG: total byte count overflow".to_string())?;
                if total_payload_bytes > max_total_bytes {
                    return Err(format!(
                        "EFBIG: tar archive exceeds maximum total bytes ({max_total_bytes})"
                    ));
                }
                remove_subtree_from_map(&mut entries, &rel);
                if (entries.len() as u64) + 2 > max_inodes {
                    return Err(format!(
                        "EFBIG: tar archive exceeds maximum inode count ({max_inodes})"
                    ));
                }
                entries.insert(
                    rel.clone(),
                    CowPackEntry {
                        path: rel,
                        kind: CowPackEntryKind::Symlink(target),
                        mode: 0o777,
                        uid: 0,
                        gid: 0,
                        mtime: zero_time,
                        xattrs,
                    },
                );
            }
            tar::EntryType::Link => {
                skip_padded_payload(&mut budget, effective_size, &exceeded, "hardlink entry payload")?;
                let raw_target: Vec<u8> =
                    if let Some(lp) = local_pax.as_ref().and_then(|m| m.get("linkpath")) {
                        lp.clone()
                    } else if let Some(ll) = long_link {
                        ll
                    } else if let Some(lp) = header.link_name_bytes() {
                        lp.into_owned()
                    } else if let Some(lp) = global_pax.get("linkpath") {
                        lp.clone()
                    } else {
                        Vec::new()
                    };
                let target_comps = normalize_tar_path_components(
                    &raw_target,
                    opts.max_path_bytes,
                    opts.max_component_bytes,
                )?;
                if target_comps.is_empty() {
                    return Err("EACCES: invalid hardlink target in tar".into());
                }
                let target_rel = target_comps.join("/");
                let (cloned_bytes, target_mode) = match entries.get(&target_rel) {
                    Some(CowPackEntry {
                        kind: CowPackEntryKind::File(bytes),
                        mode: tmode,
                        ..
                    }) => (bytes.clone(), *tmode),
                    Some(_) => {
                        return Err(format!(
                            "EPERM: hardlink '/{rel}' targets non-regular entry '/{target_rel}'"
                        ));
                    }
                    None => {
                        return Err(format!(
                            "ENOENT: hardlink '/{rel}' targets missing entry '/{target_rel}'"
                        ));
                    }
                };
                if cloned_bytes.len() as u64 > max_file_bytes {
                    return Err(format!(
                        "EFBIG: hardlink target '/{target_rel}' exceeds file size limit"
                    ));
                }
                total_payload_bytes = total_payload_bytes
                    .checked_add(cloned_bytes.len() as u64)
                    .ok_or_else(|| "EFBIG: total byte count overflow".to_string())?;
                if total_payload_bytes > max_total_bytes {
                    return Err(format!(
                        "EFBIG: tar archive exceeds maximum total bytes ({max_total_bytes})"
                    ));
                }
                remove_subtree_from_map(&mut entries, &rel);
                if (entries.len() as u64) + 2 > max_inodes {
                    return Err(format!(
                        "EFBIG: tar archive exceeds maximum inode count ({max_inodes})"
                    ));
                }
                entries.insert(
                    rel.clone(),
                    CowPackEntry {
                        path: rel,
                        kind: CowPackEntryKind::File(cloned_bytes),
                        mode: target_mode,
                        uid: 0,
                        gid: 0,
                        mtime: zero_time,
                        xattrs,
                    },
                );
            }
            other => {
                return Err(format!(
                    "EINVAL: unsupported tar entry type 0x{:02x} at '/{rel}'",
                    other.as_byte()
                ));
            }
        }
    }

    if pending_pax.is_some() || pending_long_name.is_some() || pending_long_link.is_some() {
        return Err("corrupt tar entry: metadata header without following member".into());
    }

    budget.drain()?;
    Ok(entries.into_values().collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use std::io::Write;

    fn build_tar_bytes(f: impl FnOnce(&mut tar::Builder<Vec<u8>>)) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        f(&mut builder);
        builder.into_inner().unwrap()
    }

    fn write_raw_ustar_entry(
        out: &mut Vec<u8>,
        path: &str,
        body: &[u8],
        mode: u32,
        typeflag: u8,
    ) {
        let mut hdr = [0u8; 512];
        hdr[..path.len()].copy_from_slice(path.as_bytes());
        let mode_s = format!("{mode:07o}\0");
        hdr[100..108].copy_from_slice(mode_s.as_bytes());
        hdr[108..116].copy_from_slice(b"0000000\0");
        hdr[116..124].copy_from_slice(b"0000000\0");
        let size_s = format!("{:011o}\0", body.len());
        hdr[124..136].copy_from_slice(size_s.as_bytes());
        hdr[136..148].copy_from_slice(b"00000000000\0");
        hdr[148..156].fill(b' ');
        hdr[156] = typeflag;
        hdr[257..263].copy_from_slice(b"ustar\0");
        hdr[263..265].copy_from_slice(b"00");
        let sum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
        let chk = format!("{sum:06o}\0 ");
        hdr[148..156].copy_from_slice(chk.as_bytes());
        out.extend_from_slice(&hdr);
        out.extend_from_slice(body);
        let rem = body.len() % 512;
        if rem != 0 {
            out.extend(std::iter::repeat_n(0u8, 512 - rem));
        }
    }

    #[test]
    fn enforces_gzip_bomb_budget_and_corrupt_crc_trailer() {
        let tar_data = build_tar_bytes(|b| {
            let mut h = tar::Header::new_ustar();
            h.set_path("etc/app/big.bin").unwrap();
            h.set_size(128 * 1024);
            h.set_mode(0o644);
            h.set_entry_type(tar::EntryType::Regular);
            h.set_cksum();
            b.append(&h, Cursor::new(vec![0u8; 128 * 1024])).unwrap();
        });
        let mut gz = GzEncoder::new(Vec::new(), Compression::best());
        gz.write_all(&tar_data).unwrap();
        let gz_bytes = gz.finish().unwrap();
        assert!(gz_bytes.len() < 4096, "expected highly compressible payload");

        // Tight uncompressed budget trips EFBIG immediately without full decompression.
        let opts = OciTarImportOptions {
            max_layer_uncompressed_bytes: 32 * 1024,
            max_total_uncompressed_bytes: 32 * 1024,
            ..Default::default()
        };
        let err = read_extension_tar_entries(
            &gz_bytes,
            DdiKind::Confext,
            &opts,
            &CowPackLimits::default(),
        )
        .unwrap_err();
        assert!(err.contains("EFBIG"), "expected EFBIG, got {err}");

        // Valid gzip passes with normal budget.
        let ok = read_extension_tar_entries(
            &gz_bytes,
            DdiKind::Confext,
            &OciTarImportOptions::default(),
            &CowPackLimits::default(),
        )
        .unwrap();
        assert!(ok.iter().any(|e| e.path == "etc/app/big.bin"));

        // Corrupt gzip CRC-32 trailer fails closed during drain.
        let mut corrupt_crc = gz_bytes.clone();
        let idx = corrupt_crc.len() - 6;
        corrupt_crc[idx] ^= 0xff;
        assert!(
            read_extension_tar_entries(
                &corrupt_crc,
                DdiKind::Confext,
                &OciTarImportOptions::default(),
                &CowPackLimits::default(),
            )
            .is_err()
        );
    }

    #[test]
    fn enforces_pax_overflow_entry_cap_traversal_and_symlink_escape() {
        // 1. Crafted PAX overflow before a regular entry fails cleanly without panicking.
        let mut overflow_tar = Vec::new();
        let pax_payload = format!("6 a=b\n{} c=d\n", usize::MAX);
        write_raw_ustar_entry(
            &mut overflow_tar,
            "PaxHeader",
            pax_payload.as_bytes(),
            0o644,
            b'x',
        );
        write_raw_ustar_entry(&mut overflow_tar, "etc/app/a.conf", b"ok\n", 0o644, b'0');
        overflow_tar.extend(std::iter::repeat_n(0u8, 1024));
        let err = read_extension_tar_entries(
            &overflow_tar,
            DdiKind::Confext,
            &OciTarImportOptions::default(),
            &CowPackLimits::default(),
        )
        .unwrap_err();
        assert!(
            err.contains("PAX record length out of bounds"),
            "unexpected err={err}"
        );

        // 2. Entry count cap enforced.
        let many = build_tar_bytes(|b| {
            for i in 0..5 {
                let mut h = tar::Header::new_ustar();
                h.set_path(format!("etc/app/f{i}.conf")).unwrap();
                h.set_size(1);
                h.set_mode(0o644);
                h.set_entry_type(tar::EntryType::Regular);
                h.set_cksum();
                b.append(&h, Cursor::new(b"x")).unwrap();
            }
        });
        let cap_opts = OciTarImportOptions {
            max_entries: 3,
            ..Default::default()
        };
        let cap_err = read_extension_tar_entries(
            &many,
            DdiKind::Confext,
            &cap_opts,
            &CowPackLimits::default(),
        )
        .unwrap_err();
        assert!(cap_err.contains("maximum entry count"), "cap_err={cap_err}");

        // 3. Path traversal `..` rejected.
        let mut trav = Vec::new();
        write_raw_ustar_entry(&mut trav, "etc/../escape.conf", b"no", 0o644, b'0');
        trav.extend(std::iter::repeat_n(0u8, 1024));
        let trav_err = read_extension_tar_entries(
            &trav,
            DdiKind::Confext,
            &OciTarImportOptions::default(),
            &CowPackLimits::default(),
        )
        .unwrap_err();
        assert!(trav_err.contains("path traversal"), "trav_err={trav_err}");

        // 4. Relative symlink escape rejected.
        let mut sym = Vec::new();
        let mut hdr = [0u8; 512];
        let name = b"etc/app/badlink";
        hdr[..name.len()].copy_from_slice(name);
        hdr[100..108].copy_from_slice(b"0000777\0");
        hdr[108..116].copy_from_slice(b"0000000\0");
        hdr[116..124].copy_from_slice(b"0000000\0");
        hdr[124..136].copy_from_slice(b"00000000000\0");
        hdr[136..148].copy_from_slice(b"00000000000\0");
        hdr[148..156].fill(b' ');
        hdr[156] = b'2';
        let target = b"../../../etc/shadow";
        hdr[157..157 + target.len()].copy_from_slice(target);
        hdr[257..263].copy_from_slice(b"ustar\0");
        hdr[263..265].copy_from_slice(b"00");
        let sum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
        let chk = format!("{sum:06o}\0 ");
        hdr[148..156].copy_from_slice(chk.as_bytes());
        sym.extend_from_slice(&hdr);
        sym.extend(std::iter::repeat_n(0u8, 1024));
        let sym_err = read_extension_tar_entries(
            &sym,
            DdiKind::Confext,
            &OciTarImportOptions::default(),
            &CowPackLimits::default(),
        )
        .unwrap_err();
        assert!(sym_err.contains("escapes archive root"), "sym_err={sym_err}");

        // 5. Oversized PAX extended header rejected BEFORE buffering (even when header declares huge size with no body).
        let mut huge_pax = Vec::new();
        let mut pax_hdr = tar::Header::new_ustar();
        pax_hdr.set_path("PaxHeader").unwrap();
        pax_hdr.set_size((MAX_PAX_HEADER_BYTES as u64) + 1);
        pax_hdr.set_mode(0o644);
        pax_hdr.set_entry_type(tar::EntryType::XHeader);
        pax_hdr.set_cksum();
        huge_pax.extend_from_slice(pax_hdr.as_bytes());
        let huge_pax_err = read_extension_tar_entries(
            &huge_pax,
            DdiKind::Confext,
            &OciTarImportOptions::default(),
            &CowPackLimits::default(),
        )
        .unwrap_err();
        assert!(
            huge_pax_err.contains("256 KiB"),
            "expected pre-allocation 256 KiB rejection, got {huge_pax_err}"
        );

        // 6. Oversized GNU long name rejected BEFORE buffering.
        let mut huge_gnu = Vec::new();
        let mut gnu_hdr = tar::Header::new_gnu();
        gnu_hdr.set_path("././@LongLink").unwrap();
        gnu_hdr.set_size(100_000);
        gnu_hdr.set_mode(0o644);
        gnu_hdr.set_entry_type(tar::EntryType::GNULongName);
        gnu_hdr.set_cksum();
        huge_gnu.extend_from_slice(gnu_hdr.as_bytes());
        let huge_gnu_err = read_extension_tar_entries(
            &huge_gnu,
            DdiKind::Confext,
            &OciTarImportOptions::default(),
            &CowPackLimits::default(),
        )
        .unwrap_err();
        assert!(
            huge_gnu_err.contains("maximum path length"),
            "expected pre-allocation GNU long name rejection, got {huge_gnu_err}"
        );

        // 7. Malformed PAX `size` fails closed (never silently falls back to octal header size).
        let mut bad_pax_size = Vec::new();
        let bad_pax_body = b"15 size=notnum\n";
        write_raw_ustar_entry(&mut bad_pax_size, "PaxHeader", bad_pax_body, 0o644, b'x');
        write_raw_ustar_entry(&mut bad_pax_size, "etc/app/x.conf", b"ok\n", 0o644, b'0');
        bad_pax_size.extend(std::iter::repeat_n(0u8, 1024));
        let bad_size_err = read_extension_tar_entries(
            &bad_pax_size,
            DdiKind::Confext,
            &OciTarImportOptions::default(),
            &CowPackLimits::default(),
        )
        .unwrap_err();
        assert!(
            bad_size_err.contains("invalid PAX size"),
            "expected strict PAX size rejection, got {bad_size_err}"
        );

        // 8. PAX/GNU metadata headers count toward `max_entries`.
        let mut pax_count_tar = Vec::new();
        write_raw_ustar_entry(&mut pax_count_tar, "PaxHeader", b"6 a=1\n", 0o644, b'x');
        write_raw_ustar_entry(&mut pax_count_tar, "etc/app/x.conf", b"ok\n", 0o644, b'0');
        pax_count_tar.extend(std::iter::repeat_n(0u8, 1024));
        let one_entry_opts = OciTarImportOptions {
            max_entries: 1,
            ..Default::default()
        };
        let meta_cap_err = read_extension_tar_entries(
            &pax_count_tar,
            DdiKind::Confext,
            &one_entry_opts,
            &CowPackLimits::default(),
        )
        .unwrap_err();
        assert!(
            meta_cap_err.contains("maximum entry count"),
            "expected metadata headers counted against max_entries, got {meta_cap_err}"
        );
    }
}
