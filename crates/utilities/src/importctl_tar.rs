//! Self-contained, bounded pure-Rust OCI `.tar` / `.tar.gz` reader for `importctl`
//! extension staging (`--class=confext|sysext`, Phase 4 R2 H8 + M31).
//!
//! Reads tar / gzipped-tar streams directly into deterministic [`CowPackEntry`] vectors
//! without extracting to a temporary filesystem directory, preserving valid OCI `.wh.<name>`
//! whiteouts (`CowPackEntryKind::Whiteout`) and `.wh..wh..opq` opaque directory markers
//! (`trusted.overlay.opaque = "y"`) while failing closed on protected-path whiteouts,
//! `S_ISUID|S_ISGID` (`0o6000`), special device/FIFO entries, symlink escapes, and
//! decompression/entry/inode/byte bombs.

use abi::fs::Timespec;
use cowfs::archive_pack::{CowPackEntry, CowPackEntryKind, CowPackLimits};
use cowfs::oci_client::{DdiKind, is_forbidden_extension_entry};
use cowfs::oci_tar::{OciTarImportOptions, SetuidPolicy, SymlinkPolicy};
use std::collections::BTreeMap;

/// Maximum bytes for a single PAX extended header (`x` / `g`).
const MAX_PAX_HEADER_BYTES: usize = 256 * 1024;
/// Maximum DEFLATE Huffman code bit length (RFC 1951 §3.2.2).
const MAX_HUFF_BITS: usize = 15;

// ============================================================================
// Pure-Rust Bounded RFC 1952 (GZIP) + RFC 1951 (DEFLATE) Decompressor
// ============================================================================

fn is_gzip(bytes: &[u8]) -> bool {
    bytes.len() >= 2 && bytes[0] == 0x1f && bytes[1] == 0x8b
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xffff_ffff;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
    buf: u64,
    bits: u32,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            buf: 0,
            bits: 0,
        }
    }

    fn ensure(&mut self, n: u32) -> Result<(), String> {
        while self.bits < n {
            if self.pos >= self.data.len() {
                return Err("truncated deflate stream".into());
            }
            self.buf |= u64::from(self.data[self.pos]) << self.bits;
            self.pos += 1;
            self.bits += 8;
        }
        Ok(())
    }

    fn read_bits(&mut self, n: u32) -> Result<u32, String> {
        if n == 0 {
            return Ok(0);
        }
        self.ensure(n)?;
        let val = (self.buf & ((1u64 << n) - 1)) as u32;
        self.buf >>= n;
        self.bits -= n;
        Ok(val)
    }

    fn align_byte(&mut self) {
        let drop_bits = self.bits & 7;
        if drop_bits != 0 {
            self.buf >>= drop_bits;
            self.bits -= drop_bits;
        }
    }

    fn read_aligned_u16_le(&mut self) -> Result<u16, String> {
        let lo = self.read_bits(8)? as u16;
        let hi = self.read_bits(8)? as u16;
        Ok(lo | (hi << 8))
    }

    fn read_aligned_bytes(&mut self, len: usize, out: &mut Vec<u8>) -> Result<(), String> {
        // Drain any whole bytes already sitting in the bit buffer first.
        let mut remaining = len;
        while remaining > 0 && self.bits >= 8 {
            out.push((self.buf & 0xff) as u8);
            self.buf >>= 8;
            self.bits -= 8;
            remaining -= 1;
        }
        if remaining > 0 {
            if self.data.len().saturating_sub(self.pos) < remaining {
                return Err("truncated stored deflate block".into());
            }
            out.extend_from_slice(&self.data[self.pos..self.pos + remaining]);
            self.pos += remaining;
        }
        Ok(())
    }

    fn consumed_bytes(&self) -> usize {
        self.pos.saturating_sub((self.bits / 8) as usize)
    }
}

struct HuffmanTable {
    counts: [u16; MAX_HUFF_BITS + 1],
    symbols: Vec<u16>,
}

impl HuffmanTable {
    fn from_lengths(lengths: &[u8], allow_empty: bool) -> Result<Self, String> {
        let mut counts = [0u16; MAX_HUFF_BITS + 1];
        for &len in lengths {
            let l = usize::from(len);
            if l > MAX_HUFF_BITS {
                return Err("invalid Huffman code length".into());
            }
            if l > 0 {
                counts[l] = counts[l]
                    .checked_add(1)
                    .ok_or_else(|| "Huffman symbol count overflow".to_string())?;
            }
        }
        let total: usize = counts[1..].iter().map(|&c| usize::from(c)).sum();
        if total == 0 {
            if allow_empty {
                return Ok(Self {
                    counts,
                    symbols: Vec::new(),
                });
            }
            return Err("empty Huffman table".into());
        }

        // Check for oversubscribed tree (Kraft sum > 1).
        let mut left: i32 = 1;
        for &c in &counts[1..] {
            left = (left << 1) - i32::from(c);
            if left < 0 {
                return Err("oversubscribed Huffman table".into());
            }
        }
        if left > 0 && !(total == 1 && counts[1] == 1) {
            // Standard DEFLATE allows incomplete 1-symbol tables (length 1) for distance codes;
            // reject other incomplete tables unless single-symbol.
            if total != 1 {
                return Err("incomplete Huffman table".into());
            }
        }

        let mut offsets = [0u16; MAX_HUFF_BITS + 1];
        let mut acc: u16 = 0;
        for bits in 1..=MAX_HUFF_BITS {
            offsets[bits] = acc;
            acc = acc.saturating_add(counts[bits]);
        }
        let mut symbols = vec![0u16; total];
        for (sym, &len) in lengths.iter().enumerate() {
            let l = usize::from(len);
            if l > 0 {
                let idx = usize::from(offsets[l]);
                symbols[idx] = sym as u16;
                offsets[l] += 1;
            }
        }
        Ok(Self { counts, symbols })
    }

    fn decode(&self, reader: &mut BitReader<'_>) -> Result<u16, String> {
        if self.symbols.is_empty() {
            return Err("invalid symbol in empty Huffman table".into());
        }
        let mut code: i32 = 0;
        let mut first: i32 = 0;
        let mut index: i32 = 0;
        for len in 1..=MAX_HUFF_BITS {
            let bit = reader.read_bits(1)? as i32;
            code |= bit;
            let count = i32::from(self.counts[len]);
            if code - count < first {
                let sym_idx = (index + (code - first)) as usize;
                return self
                    .symbols
                    .get(sym_idx)
                    .copied()
                    .ok_or_else(|| "invalid Huffman symbol".into());
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        Err("invalid Huffman code".into())
    }
}

fn fixed_huffman_tables() -> Result<(HuffmanTable, HuffmanTable), String> {
    let mut litlen = [0u8; 288];
    litlen[..=143].fill(8);
    litlen[144..=255].fill(9);
    litlen[256..=279].fill(7);
    litlen[280..=287].fill(8);
    let dist = [5u8; 32];
    Ok((
        HuffmanTable::from_lengths(&litlen, false)?,
        HuffmanTable::from_lengths(&dist, false)?,
    ))
}

fn read_dynamic_huffman_tables(
    reader: &mut BitReader<'_>,
) -> Result<(HuffmanTable, HuffmanTable), String> {
    const CL_ORDER: [usize; 19] = [
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
    ];
    let hlit = (reader.read_bits(5)? as usize) + 257;
    let hdist = (reader.read_bits(5)? as usize) + 1;
    let hclen = (reader.read_bits(4)? as usize) + 4;
    if hlit > 286 || hdist > 32 {
        return Err("invalid dynamic Huffman header counts".into());
    }
    let mut cl_lens = [0u8; 19];
    for &idx in &CL_ORDER[..hclen] {
        cl_lens[idx] = reader.read_bits(3)? as u8;
    }
    let cl_table = HuffmanTable::from_lengths(&cl_lens, false)?;
    let total = hlit + hdist;
    let mut lengths = Vec::with_capacity(total);
    while lengths.len() < total {
        let sym = cl_table.decode(reader)?;
        match sym {
            0..=15 => lengths.push(sym as u8),
            16 => {
                let prev = *lengths
                    .last()
                    .ok_or_else(|| "dynamic Huffman repeat with no previous length".to_string())?;
                let rep = (reader.read_bits(2)? as usize) + 3;
                if lengths.len() + rep > total {
                    return Err("dynamic Huffman length overflow".into());
                }
                lengths.resize(lengths.len() + rep, prev);
            }
            17 => {
                let rep = (reader.read_bits(3)? as usize) + 3;
                if lengths.len() + rep > total {
                    return Err("dynamic Huffman zero-repeat overflow".into());
                }
                lengths.resize(lengths.len() + rep, 0);
            }
            18 => {
                let rep = (reader.read_bits(7)? as usize) + 11;
                if lengths.len() + rep > total {
                    return Err("dynamic Huffman long-zero-repeat overflow".into());
                }
                lengths.resize(lengths.len() + rep, 0);
            }
            _ => return Err("invalid code-length Huffman symbol".into()),
        }
    }
    if lengths[256] == 0 {
        return Err("dynamic Huffman table missing end-of-block symbol".into());
    }
    let litlen = HuffmanTable::from_lengths(&lengths[..hlit], false)?;
    let dist = HuffmanTable::from_lengths(&lengths[hlit..], true)?;
    Ok((litlen, dist))
}

fn inflate_deflate_member(
    input: &[u8],
    out: &mut Vec<u8>,
    max_total_bytes: usize,
) -> Result<usize, String> {
    const LEN_BASE: [usize; 29] = [
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115,
        131, 163, 195, 227, 258,
    ];
    const LEN_EXTRA: [u32; 29] = [
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
    ];
    const DIST_BASE: [usize; 30] = [
        1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
        2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
    ];
    const DIST_EXTRA: [u32; 30] = [
        0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12,
        13, 13,
    ];

    let member_start = out.len();
    let mut reader = BitReader::new(input);
    loop {
        let bfinal = reader.read_bits(1)?;
        let btype = reader.read_bits(2)?;
        match btype {
            0 => {
                reader.align_byte();
                let len = reader.read_aligned_u16_le()?;
                let nlen = reader.read_aligned_u16_le()?;
                if len != !nlen {
                    return Err("corrupt stored deflate block length complement".into());
                }
                let len_usize = usize::from(len);
                if out.len().saturating_add(len_usize) > max_total_bytes {
                    return Err("EFBIG: archive exceeds uncompressed byte budget".into());
                }
                reader.read_aligned_bytes(len_usize, out)?;
            }
            1 | 2 => {
                let (litlen, dist_tbl) = if btype == 1 {
                    fixed_huffman_tables()?
                } else {
                    read_dynamic_huffman_tables(&mut reader)?
                };
                loop {
                    let sym = litlen.decode(&mut reader)?;
                    if sym < 256 {
                        if out.len() >= max_total_bytes {
                            return Err("EFBIG: archive exceeds uncompressed byte budget".into());
                        }
                        out.push(sym as u8);
                    } else if sym == 256 {
                        break;
                    } else if sym <= 285 {
                        let lidx = usize::from(sym - 257);
                        let extra = reader.read_bits(LEN_EXTRA[lidx])? as usize;
                        let length = LEN_BASE[lidx] + extra;
                        let dsym = dist_tbl.decode(&mut reader)?;
                        if dsym >= 30 {
                            return Err("invalid deflate distance symbol".into());
                        }
                        let didx = usize::from(dsym);
                        let dextra = reader.read_bits(DIST_EXTRA[didx])? as usize;
                        let distance = DIST_BASE[didx] + dextra;
                        let member_len = out.len() - member_start;
                        if distance == 0 || distance > member_len {
                            return Err("deflate back-reference exceeds window".into());
                        }
                        if out.len().saturating_add(length) > max_total_bytes {
                            return Err("EFBIG: archive exceeds uncompressed byte budget".into());
                        }
                        for _ in 0..length {
                            let b = out[out.len() - distance];
                            out.push(b);
                        }
                    } else {
                        return Err("invalid deflate literal/length symbol".into());
                    }
                }
            }
            _ => return Err("invalid deflate block type".into()),
        }
        if bfinal != 0 {
            break;
        }
    }
    reader.align_byte();
    Ok(reader.consumed_bytes())
}

fn gunzip_bounded(input: &[u8], max_uncompressed: usize) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < input.len() {
        if input.len() - pos < 18 {
            return Err("truncated gzip member".into());
        }
        if input[pos] != 0x1f || input[pos + 1] != 0x8b {
            return Err("invalid gzip magic".into());
        }
        if input[pos + 2] != 8 {
            return Err("unsupported gzip compression method".into());
        }
        let flg = input[pos + 3];
        if flg & 0xe0 != 0 {
            return Err("invalid gzip reserved flag bits".into());
        }
        pos += 10;
        if flg & 0x04 != 0 {
            if input.len() - pos < 2 {
                return Err("truncated gzip FEXTRA length".into());
            }
            let xlen = usize::from(u16::from_le_bytes([input[pos], input[pos + 1]]));
            pos += 2;
            if input.len() - pos < xlen {
                return Err("truncated gzip FEXTRA payload".into());
            }
            pos += xlen;
        }
        if flg & 0x08 != 0 {
            let nul = input[pos..]
                .iter()
                .position(|&b| b == 0)
                .ok_or_else(|| "unterminated gzip FNAME".to_string())?;
            pos += nul + 1;
        }
        if flg & 0x10 != 0 {
            let nul = input[pos..]
                .iter()
                .position(|&b| b == 0)
                .ok_or_else(|| "unterminated gzip FCOMMENT".to_string())?;
            pos += nul + 1;
        }
        if flg & 0x02 != 0 {
            if input.len() - pos < 2 {
                return Err("truncated gzip FHCRC".into());
            }
            pos += 2;
        }

        let member_start = out.len();
        let consumed = inflate_deflate_member(&input[pos..], &mut out, max_uncompressed)?;
        pos += consumed;
        if input.len() - pos < 8 {
            return Err("truncated gzip trailer".into());
        }
        let want_crc = u32::from_le_bytes([
            input[pos],
            input[pos + 1],
            input[pos + 2],
            input[pos + 3],
        ]);
        let want_isize = u32::from_le_bytes([
            input[pos + 4],
            input[pos + 5],
            input[pos + 6],
            input[pos + 7],
        ]);
        pos += 8;
        let member_slice = &out[member_start..];
        let got_crc = crc32_ieee(member_slice);
        let got_isize = (member_slice.len() & 0xffff_ffff) as u32;
        if got_crc != want_crc || got_isize != want_isize {
            return Err("gzip CRC32/ISIZE verification failed".into());
        }
    }
    Ok(out)
}

// ============================================================================
// POSIX ustar / GNU / PAX Tar Parser -> Vec<CowPackEntry>
// ============================================================================

fn parse_tar_num(field: &[u8]) -> Result<u64, String> {
    if field.is_empty() {
        return Ok(0);
    }
    // GNU base-256 (high bit set on first byte).
    if field[0] & 0x80 != 0 {
        if field[0] & 0x40 != 0 {
            return Err("negative GNU base-256 tar header number".into());
        }
        let mut val: u64 = u64::from(field[0] & 0x7f);
        for &b in &field[1..] {
            val = val
                .checked_shl(8)
                .and_then(|v| v.checked_add(u64::from(b)))
                .ok_or_else(|| "tar header base-256 overflow".to_string())?;
        }
        return Ok(val);
    }
    let trimmed = field
        .iter()
        .take_while(|&&b| b != 0)
        .copied()
        .collect::<Vec<u8>>();
    let s = std::str::from_utf8(&trimmed)
        .map_err(|_| "non-UTF-8 numeric tar header field".to_string())?
        .trim();
    if s.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(s, 8).map_err(|_| format!("invalid octal tar field '{s}'"))
}

fn verify_tar_checksum(block: &[u8; 512]) -> Result<(), String> {
    let want = parse_tar_num(&block[148..156])?;
    let mut unsigned_sum: u64 = 0;
    let mut signed_sum: i64 = 0;
    for (i, &b) in block.iter().enumerate() {
        let eff = if (148..156).contains(&i) { b' ' } else { b };
        unsigned_sum += u64::from(eff);
        signed_sum += i64::from(eff as i8);
    }
    if unsigned_sum == want || (signed_sum >= 0 && (signed_sum as u64) == want) {
        Ok(())
    } else {
        Err("corrupt tar header checksum".into())
    }
}

fn cstr_slice(field: &[u8]) -> &[u8] {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    &field[..end]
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
    let max_uncompressed_usize = usize::try_from(max_uncompressed).unwrap_or(usize::MAX);
    let decompressed_owned: Vec<u8>;
    let tar_bytes: &[u8] = if is_gzip(raw) {
        decompressed_owned = gunzip_bounded(raw, max_uncompressed_usize)?;
        &decompressed_owned
    } else {
        if raw.len() as u64 > max_uncompressed {
            return Err("EFBIG: tar archive exceeds uncompressed byte budget".into());
        }
        raw
    };

    let max_inodes = pack_limits.max_inodes.min(opts.max_inodes as u64);
    let max_file_bytes = pack_limits.max_file_bytes.min(opts.max_file_bytes);
    let max_total_bytes = pack_limits.max_total_bytes.min(max_uncompressed);
    let zero_time = Timespec { sec: 0, nsec: 0 };

    let mut entries: BTreeMap<String, CowPackEntry> = BTreeMap::new();
    let mut global_pax: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut next_pax: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut next_gnu_longname: Option<Vec<u8>> = None;
    let mut next_gnu_longlink: Option<Vec<u8>> = None;

    let mut pos = 0usize;
    let mut total_entries = 0usize;
    let mut total_payload_bytes: u64 = 0;

    while pos < tar_bytes.len() {
        if tar_bytes.len() - pos < 512 {
            return Err("truncated tar header block".into());
        }
        let block: &[u8; 512] = tar_bytes[pos..pos + 512]
            .try_into()
            .map_err(|_| "tar header slice mismatch".to_string())?;
        pos += 512;

        if block.iter().all(|&b| b == 0) {
            // Two consecutive zero blocks mark end-of-archive (or trailing zero blocks).
            if pos + 512 <= tar_bytes.len() && tar_bytes[pos..pos + 512].iter().all(|&b| b == 0) {
                break;
            }
            continue;
        }
        verify_tar_checksum(block)?;

        total_entries += 1;
        if total_entries > opts.max_entries {
            return Err(format!(
                "EFBIG: tar archive exceeds maximum entry count ({})",
                opts.max_entries
            ));
        }

        let typeflag = block[156];
        let hdr_size = parse_tar_num(&block[124..136])?;
        let effective_size = if let Some(pax_size) = next_pax
            .get("size")
            .or_else(|| global_pax.get("size"))
            .filter(|_| !matches!(typeflag, b'x' | b'g' | b'L' | b'K'))
        {
            let s = std::str::from_utf8(pax_size)
                .map_err(|_| "non-UTF-8 PAX size".to_string())?;
            s.parse::<u64>()
                .map_err(|_| format!("invalid PAX size '{s}'"))?
        } else {
            hdr_size
        };

        let size_usize =
            usize::try_from(effective_size).map_err(|_| "EFBIG: tar entry size overflow".to_string())?;
        let padded = size_usize
            .checked_add(511)
            .map(|n| n & !511)
            .ok_or_else(|| "EFBIG: tar entry padding overflow".to_string())?;
        if tar_bytes.len() - pos < padded {
            return Err("truncated tar entry payload".into());
        }
        let payload = &tar_bytes[pos..pos + size_usize];
        pos += padded;

        match typeflag {
            b'L' => {
                if payload.len() > opts.max_path_bytes + 1 {
                    return Err("ENAMETOOLONG: GNU longname exceeds path limit".into());
                }
                let trimmed = cstr_slice(payload);
                next_gnu_longname = Some(trimmed.to_vec());
                continue;
            }
            b'K' => {
                if payload.len() > opts.max_path_bytes + 1 {
                    return Err("ENAMETOOLONG: GNU longlink exceeds path limit".into());
                }
                let trimmed = cstr_slice(payload);
                next_gnu_longlink = Some(trimmed.to_vec());
                continue;
            }
            b'x' => {
                if payload.len() > MAX_PAX_HEADER_BYTES {
                    return Err("EFBIG: PAX extended header exceeds 256 KiB limit".into());
                }
                parse_pax_records(payload, &mut next_pax)?;
                continue;
            }
            b'g' => {
                if payload.len() > MAX_PAX_HEADER_BYTES {
                    return Err("EFBIG: PAX global header exceeds 256 KiB limit".into());
                }
                parse_pax_records(payload, &mut global_pax)?;
                continue;
            }
            _ => {}
        }

        let pax_entry = std::mem::take(&mut next_pax);
        let gnu_name = next_gnu_longname.take();
        let gnu_link = next_gnu_longlink.take();

        if matches!(typeflag, b'3' | b'4' | b'6') {
            return Err(
                "EPERM: character device, block device, and FIFO entries are forbidden in extension tar archives"
                    .into(),
            );
        }

        let raw_path_owned: Vec<u8> = if let Some(p) = pax_entry
            .get("path")
            .or_else(|| global_pax.get("path"))
        {
            p.clone()
        } else if let Some(p) = gnu_name {
            p
        } else {
            let name_part = cstr_slice(&block[0..100]);
            let is_ustar = &block[257..263] == b"ustar\0" || &block[257..263] == b"ustar ";
            let prefix_part = if is_ustar {
                cstr_slice(&block[345..500])
            } else {
                &[]
            };
            if prefix_part.is_empty() {
                name_part.to_vec()
            } else {
                let mut combined = Vec::with_capacity(prefix_part.len() + 1 + name_part.len());
                combined.extend_from_slice(prefix_part);
                combined.push(b'/');
                combined.extend_from_slice(name_part);
                combined
            }
        };

        let comps = normalize_tar_path_components(
            &raw_path_owned,
            opts.max_path_bytes,
            opts.max_component_bytes,
        )?;
        if comps.is_empty() {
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
            // Phase 4 R3 (R2-M27): In the OCI layer spec, `.wh..wh..opq` hides all prior-layer
            // entries beneath `parent_rel` while preserving sibling entries in the SAME tar layer
            // regardless of tar entry ordering. Setting `trusted.overlay.opaque = "y"` without
            // deleting already-collected same-layer children ensures order independence.
            ensure_parent_dirs_in_map(&mut entries, parent_comps, max_inodes)?;
            if let Some(dir_entry) = entries.get_mut(&parent_rel) {
                dir_entry
                    .xattrs
                    .insert("trusted.overlay.opaque".to_owned(), b"y".to_vec());
            }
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
            continue;
        }

        let raw_mode = (parse_tar_num(&block[100..108])? & 0o7777) as u16;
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
        for (k, v) in global_pax.iter().chain(pax_entry.iter()) {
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

        match typeflag {
            b'5' => {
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
            b'0' | 0 | b'7' => {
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
                        kind: CowPackEntryKind::File(payload.to_vec()),
                        mode,
                        uid: 0,
                        gid: 0,
                        mtime: zero_time,
                        xattrs,
                    },
                );
            }
            b'2' => {
                let raw_target: Vec<u8> = if let Some(lp) = pax_entry
                    .get("linkpath")
                    .or_else(|| global_pax.get("linkpath"))
                {
                    lp.clone()
                } else if let Some(lp) = gnu_link {
                    lp
                } else {
                    cstr_slice(&block[157..257]).to_vec()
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
            b'1' => {
                let raw_target: Vec<u8> = if let Some(lp) = pax_entry
                    .get("linkpath")
                    .or_else(|| global_pax.get("linkpath"))
                {
                    lp.clone()
                } else if let Some(lp) = gnu_link {
                    lp
                } else {
                    cstr_slice(&block[157..257]).to_vec()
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
                    "EINVAL: unsupported tar entry type 0x{other:02x} at '/{rel}'"
                ));
            }
        }
    }

    Ok(entries.into_values().collect())
}
