//! Pure-Rust FIPS 180-4 SHA-256 and SHA-384 implementations with serializable resumable state:
//! - [`ResumableSha256`] (117-byte validated envelope wrapping `sha2::Sha256`'s 104-byte state;
//!   required for OCI Distribution v1.1 chunked uploads)
//! - [`ResumableSha384`] (221-byte validated envelope wrapping `sha2::Sha384`'s 208-byte state)

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use sha2::digest::common::hazmat::{SerializableState, SerializedState};
use sha2::{Digest, Sha256, Sha384};

/// FIPS 180-4 SHA-256 initial hash values (`H256_0`).
const SHA256_IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

const RESUMABLE_SHA256_MAGIC: [u8; 4] = *b"S256";
const RESUMABLE_SHA256_VERSION: u8 = 1;
const SHA256_INNER_STATE_BYTES: usize = 104;

/// Serialized byte length of [`ResumableSha256`] versioned envelope:
/// `magic (4 B) + version (1 B) + total_len (8 B BE) + sha2::Sha256 state (104 B) = 117 bytes`.
pub const RESUMABLE_SHA256_STATE_BYTES: usize = 4 + 1 + 8 + SHA256_INNER_STATE_BYTES;

/// Incremental FIPS 180-4 SHA-256 hasher whose intermediate state is persisted inside a
/// validated, versioned 117-byte envelope wrapping `sha2::Sha256`'s 104-byte `SerializableState`
/// (e.g., for stateless OCI chunked `PATCH` blob uploads).
#[derive(Clone, Debug)]
pub struct ResumableSha256 {
    inner: Sha256,
    total_len: u64,
}

impl Default for ResumableSha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl PartialEq for ResumableSha256 {
    fn eq(&self, other: &Self) -> bool {
        self.to_bytes() == other.to_bytes()
    }
}

impl Eq for ResumableSha256 {}

impl ResumableSha256 {
    pub fn new() -> Self {
        Self {
            inner: Sha256::new(),
            total_len: 0,
        }
    }

    pub const fn total_len(&self) -> u64 {
        self.total_len
    }

    pub fn update(&mut self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        self.total_len = self
            .total_len
            .checked_add(u64::try_from(data.len()).expect("slice length fits in u64"))
            .expect("SHA-256 total byte count overflow");
        self.inner.update(data);
    }

    pub fn finalize_bytes(self) -> [u8; 32] {
        self.inner.finalize().into()
    }

    pub fn finalize_hex(self) -> String {
        bytes_to_hex(&self.finalize_bytes())
    }

    pub fn to_bytes(&self) -> [u8; RESUMABLE_SHA256_STATE_BYTES] {
        let mut out = [0u8; RESUMABLE_SHA256_STATE_BYTES];
        out[0..4].copy_from_slice(&RESUMABLE_SHA256_MAGIC);
        out[4] = RESUMABLE_SHA256_VERSION;
        out[5..13].copy_from_slice(&self.total_len.to_be_bytes());
        let serialized = self.inner.serialize();
        debug_assert_eq!(serialized.len(), SHA256_INNER_STATE_BYTES);
        out[13..].copy_from_slice(&serialized);
        out
    }

    pub fn from_bytes(raw: &[u8]) -> Option<Self> {
        if raw.len() != RESUMABLE_SHA256_STATE_BYTES {
            return None;
        }
        if raw[0..4] != RESUMABLE_SHA256_MAGIC || raw[4] != RESUMABLE_SHA256_VERSION {
            return None;
        }
        let total_len = u64::from_be_bytes(raw[5..13].try_into().ok()?);
        let state_bytes = &raw[13..];

        // Parse inner sha2 0.11 Sha256 serialized layout:
        // [0..32]   8 x u32 LE chaining words
        // [32..40]  u64 LE compressed 64-byte block count (`block_len`)
        // [40]      u8 buffered byte count (`pos`, strictly `< 64`)
        // [41..104] 63-byte eager block buffer (trailing bytes past `pos` must be zero)
        let mut state_words = [0u32; 8];
        for (i, word) in state_words.iter_mut().enumerate() {
            let chunk: [u8; 4] = state_bytes[i * 4..i * 4 + 4].try_into().ok()?;
            *word = u32::from_le_bytes(chunk);
        }
        let block_len = u64::from_le_bytes(state_bytes[32..40].try_into().ok()?);
        let buf_pos = state_bytes[40];
        if buf_pos >= 64 {
            return None;
        }
        // Verify exact byte count consistency between envelope total_len and (block_len, buf_pos).
        let expected_total = u128::from(block_len)
            .checked_mul(64)?
            .checked_add(u128::from(buf_pos))?;
        if expected_total != u128::from(total_len) {
            return None;
        }
        // Before the first full 64-byte block is compressed, chaining state MUST equal SHA-256 IV.
        if block_len == 0 && state_words != SHA256_IV {
            return None;
        }
        // Trailing bytes past `buf_pos` in the eager buffer MUST be canonical zeros.
        if !state_bytes[41 + usize::from(buf_pos)..]
            .iter()
            .all(|&b| b == 0)
        {
            return None;
        }

        let mut serialized = SerializedState::<Sha256>::default();
        serialized.copy_from_slice(state_bytes);
        let inner = Sha256::deserialize(&serialized).ok()?;
        Some(Self { inner, total_len })
    }

    pub fn to_base64(&self) -> String {
        STANDARD.encode(self.to_bytes())
    }

    pub fn from_base64(encoded: &str) -> Option<Self> {
        let raw = STANDARD.decode(encoded).ok()?;
        Self::from_bytes(&raw)
    }
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// FIPS 180-4 SHA-256 bytes digest (`32` bytes).
pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// FIPS 180-4 SHA-256 lowercase hex digest (`64` characters).
pub fn sha256_hex(data: &[u8]) -> String {
    bytes_to_hex(&sha256_bytes(data))
}

/// FIPS 180-4 SHA-384 initial hash values (`H512_384`).
const SHA384_IV: [u64; 8] = [
    0xcbbb9d5dc1059ed8,
    0x629a292a367cd507,
    0x9159015a3070dd17,
    0x152fecd8f70e5939,
    0x67332667ffc00b31,
    0x8eb44a8768581511,
    0xdb0c2e0d64f98fa7,
    0x47b5481dbefa4fa4,
];

const RESUMABLE_SHA384_MAGIC: [u8; 4] = *b"S384";
const RESUMABLE_SHA384_VERSION: u8 = 1;
const SHA384_INNER_STATE_BYTES: usize = 208;

/// Serialized byte length of [`ResumableSha384`] versioned envelope:
/// `magic (4 B) + version (1 B) + total_len (8 B BE) + sha2::Sha384 state (208 B) = 221 bytes`.
pub const RESUMABLE_SHA384_STATE_BYTES: usize = 4 + 1 + 8 + SHA384_INNER_STATE_BYTES;

/// Incremental FIPS 180-4 SHA-384 hasher whose intermediate state is persisted inside a
/// validated, versioned 221-byte envelope wrapping `sha2::Sha384`'s 208-byte `SerializableState`.
#[derive(Clone, Debug)]
pub struct ResumableSha384 {
    inner: Sha384,
    total_len: u64,
}

impl Default for ResumableSha384 {
    fn default() -> Self {
        Self::new()
    }
}

impl PartialEq for ResumableSha384 {
    fn eq(&self, other: &Self) -> bool {
        self.to_bytes() == other.to_bytes()
    }
}

impl Eq for ResumableSha384 {}

impl ResumableSha384 {
    pub fn new() -> Self {
        Self {
            inner: Sha384::new(),
            total_len: 0,
        }
    }

    pub const fn total_len(&self) -> u64 {
        self.total_len
    }

    pub fn update(&mut self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        self.total_len = self
            .total_len
            .checked_add(u64::try_from(data.len()).expect("slice length fits in u64"))
            .expect("SHA-384 total byte count overflow");
        self.inner.update(data);
    }

    pub fn finalize_bytes(self) -> [u8; 48] {
        self.inner.finalize().into()
    }

    pub fn finalize_hex(self) -> String {
        bytes_to_hex(&self.finalize_bytes())
    }

    pub fn to_bytes(&self) -> [u8; RESUMABLE_SHA384_STATE_BYTES] {
        let mut out = [0u8; RESUMABLE_SHA384_STATE_BYTES];
        out[0..4].copy_from_slice(&RESUMABLE_SHA384_MAGIC);
        out[4] = RESUMABLE_SHA384_VERSION;
        out[5..13].copy_from_slice(&self.total_len.to_be_bytes());
        let serialized = self.inner.serialize();
        debug_assert_eq!(serialized.len(), SHA384_INNER_STATE_BYTES);
        out[13..].copy_from_slice(&serialized);
        out
    }

    pub fn from_bytes(raw: &[u8]) -> Option<Self> {
        if raw.len() != RESUMABLE_SHA384_STATE_BYTES {
            return None;
        }
        if raw[0..4] != RESUMABLE_SHA384_MAGIC || raw[4] != RESUMABLE_SHA384_VERSION {
            return None;
        }
        let total_len = u64::from_be_bytes(raw[5..13].try_into().ok()?);
        let state_bytes = &raw[13..];

        // Parse inner sha2 0.11 Sha384 serialized layout:
        // [0..64]   8 x u64 LE chaining words
        // [64..80]  u128 LE compressed 128-byte block count (`block_len`)
        // [80]      u8 buffered byte count (`pos`, strictly `< 128`)
        // [81..208] 127-byte eager block buffer (trailing bytes past `pos` must be zero)
        let mut state_words = [0u64; 8];
        for (i, word) in state_words.iter_mut().enumerate() {
            let chunk: [u8; 8] = state_bytes[i * 8..i * 8 + 8].try_into().ok()?;
            *word = u64::from_le_bytes(chunk);
        }
        let block_len = u128::from_le_bytes(state_bytes[64..80].try_into().ok()?);
        let buf_pos = state_bytes[80];
        if buf_pos >= 128 {
            return None;
        }
        // Verify exact byte count consistency between envelope total_len and (block_len, buf_pos).
        let expected_total = block_len.checked_mul(128)?.checked_add(u128::from(buf_pos))?;
        if expected_total != u128::from(total_len) {
            return None;
        }
        // Before the first full 128-byte block is compressed, chaining state MUST equal SHA-384 IV.
        if block_len == 0 && state_words != SHA384_IV {
            return None;
        }
        // Trailing bytes past `buf_pos` in the eager buffer MUST be canonical zeros.
        if !state_bytes[81 + usize::from(buf_pos)..]
            .iter()
            .all(|&b| b == 0)
        {
            return None;
        }

        let mut serialized = SerializedState::<Sha384>::default();
        serialized.copy_from_slice(state_bytes);
        let inner = Sha384::deserialize(&serialized).ok()?;
        Some(Self { inner, total_len })
    }

    pub fn to_base64(&self) -> String {
        STANDARD.encode(self.to_bytes())
    }

    pub fn from_base64(encoded: &str) -> Option<Self> {
        let raw = STANDARD.decode(encoded).ok()?;
        Self::from_bytes(&raw)
    }
}

/// FIPS 180-4 SHA-384 bytes digest (`48` bytes).
pub fn sha384_bytes(data: &[u8]) -> [u8; 48] {
    Sha384::digest(data).into()
}

/// FIPS 180-4 SHA-384 lowercase hex digest (`96` characters).
pub fn sha384_hex(data: &[u8]) -> String {
    bytes_to_hex(&sha384_bytes(data))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resumable_sha256_matches_fips_vectors_and_chunk_splits() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"{}"),
            "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"
        );

        for len in [0usize, 1, 55, 56, 63, 64, 65, 119, 120, 128, 1024, 4097] {
            let payload: Vec<u8> = (0..len).map(|i| ((i * 31 + 7) & 0xff) as u8).collect();
            let expected = sha256_hex(&payload);
            for chunk_size in [1usize, 7, 19, 63, 64, 65, 257] {
                let mut h = ResumableSha256::new();
                let init_b64 = h.to_base64();
                h = ResumableSha256::from_base64(&init_b64).expect("valid initial state");
                for chunk in payload.chunks(chunk_size) {
                    h.update(chunk);
                    let raw = h.to_bytes();
                    assert_eq!(raw.len(), RESUMABLE_SHA256_STATE_BYTES);
                    let restored = ResumableSha256::from_bytes(&raw).expect("valid bytes state");
                    assert_eq!(restored, h);
                    let encoded = restored.to_base64();
                    h = ResumableSha256::from_base64(&encoded).expect("valid state");
                }
                assert_eq!(h.total_len(), len as u64);
                assert_eq!(
                    h.finalize_hex(),
                    expected,
                    "len={len} chunk_size={chunk_size}"
                );
            }
        }
    }

    #[test]
    fn resumable_sha256_rejects_malformed_state() {
        let mut h = ResumableSha256::new();
        h.update(b"abc");
        let valid = h.to_bytes();
        assert!(ResumableSha256::from_bytes(&valid).is_some());

        // Truncated & trailing bytes rejected (including raw 104-byte un-enveloped state).
        assert!(ResumableSha256::from_bytes(&[]).is_none());
        assert!(ResumableSha256::from_bytes(&valid[..104]).is_none());
        assert!(ResumableSha256::from_bytes(&valid[..RESUMABLE_SHA256_STATE_BYTES - 1]).is_none());
        let mut trailing = valid.to_vec();
        trailing.push(0);
        assert!(ResumableSha256::from_bytes(&trailing).is_none());

        // Wrong magic & version rejected.
        let mut bad_magic = valid;
        bad_magic[3] = b'5';
        assert!(ResumableSha256::from_bytes(&bad_magic).is_none());
        for bad_ver in [0u8, 2, 255] {
            let mut v = valid;
            v[4] = bad_ver;
            assert!(ResumableSha256::from_bytes(&v).is_none());
        }

        // Reject buf_pos >= 64 even if envelope total_len matches.
        let mut bad_pos = valid;
        bad_pos[5..13].copy_from_slice(&64u64.to_be_bytes());
        bad_pos[13 + 40] = 64;
        assert!(ResumableSha256::from_bytes(&bad_pos).is_none());

        // Reject arbitrary chaining state `h != IV` when `block_len == 0` (< 64 bytes hashed).
        let mut forged = valid;
        forged[13] ^= 0x01;
        assert!(ResumableSha256::from_bytes(&forged).is_none());

        // Reject all-zero state with valid header (IV != SHA256_IV).
        let mut zero_all = [0u8; RESUMABLE_SHA256_STATE_BYTES];
        zero_all[0..4].copy_from_slice(&RESUMABLE_SHA256_MAGIC);
        zero_all[4] = RESUMABLE_SHA256_VERSION;
        assert!(ResumableSha256::from_bytes(&zero_all).is_none());

        // Reject non-zero trailing bytes past `buf_pos`.
        let mut non_canonical = valid;
        non_canonical[13 + 41 + 3] = 0xff;
        assert!(ResumableSha256::from_bytes(&non_canonical).is_none());

        // Reject envelope total_len mismatch vs `(block_len * 64 + buf_pos)`.
        let mut bad_total = valid;
        bad_total[5..13].copy_from_slice(&4u64.to_be_bytes());
        assert!(ResumableSha256::from_bytes(&bad_total).is_none());

        let mut bad_blocks = valid;
        bad_blocks[13 + 32..13 + 40].copy_from_slice(&1u64.to_le_bytes());
        assert!(ResumableSha256::from_bytes(&bad_blocks).is_none());

        let mut huge_blocks = valid;
        huge_blocks[13 + 32..13 + 40].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(ResumableSha256::from_bytes(&huge_blocks).is_none());

        assert!(ResumableSha256::from_base64("!!!not-base64!!!").is_none());
    }

    #[test]
    fn resumable_sha384_matches_fips_vectors_and_boundary_chunk_splits() {
        assert_eq!(
            sha384_hex(b""),
            "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b"
        );
        assert_eq!(
            sha384_hex(b"abc"),
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"
        );
        assert_eq!(
            sha384_hex(
                b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"
            ),
            "09330c33f71147e83d192fc782cd1b4753111b173b3b05d22fa08086e3b0f712fcc7c71a557e2db966c3e9fa91746039"
        );

        // Cover empty, 111/112 (SHA-384 16-byte length padding boundary), 127/128 (block boundary),
        // multi-block boundaries, and large payloads with interrupted serialize/deserialize cycles.
        for len in [
            0usize, 1, 110, 111, 112, 113, 126, 127, 128, 129, 239, 240, 255, 256, 257, 1024, 4097,
        ] {
            let payload: Vec<u8> = (0..len).map(|i| ((i * 37 + 13) & 0xff) as u8).collect();
            let expected_bytes: [u8; 48] = Sha384::digest(&payload).into();
            let expected_hex = bytes_to_hex(&expected_bytes);
            assert_eq!(sha384_bytes(&payload), expected_bytes);
            assert_eq!(sha384_hex(&payload), expected_hex);

            for chunk_size in [1usize, 7, 19, 111, 112, 127, 128, 129, 257] {
                let mut h = ResumableSha384::new();
                // Also verify round-tripping the pristine initial state.
                let init_b64 = h.to_base64();
                h = ResumableSha384::from_base64(&init_b64).expect("valid initial state");
                for chunk in payload.chunks(chunk_size) {
                    h.update(chunk);
                    let raw = h.to_bytes();
                    assert_eq!(raw.len(), RESUMABLE_SHA384_STATE_BYTES);
                    let restored = ResumableSha384::from_bytes(&raw).expect("valid bytes state");
                    assert_eq!(restored, h);
                    let encoded = restored.to_base64();
                    h = ResumableSha384::from_base64(&encoded).expect("valid base64 state");
                }
                assert_eq!(h.total_len(), len as u64);
                assert_eq!(
                    h.finalize_bytes(),
                    expected_bytes,
                    "len={len} chunk_size={chunk_size}"
                );
            }
        }
    }

    #[test]
    fn resumable_sha384_rejects_corrupt_truncated_trailing_and_inconsistent_state() {
        let mut h = ResumableSha384::new();
        h.update(b"hello world");
        let valid = h.to_bytes();
        assert!(ResumableSha384::from_bytes(&valid).is_some());

        // Truncated & trailing bytes rejected (including raw 208-byte un-enveloped state).
        assert!(ResumableSha384::from_bytes(&[]).is_none());
        assert!(ResumableSha384::from_bytes(&valid[..208]).is_none());
        assert!(ResumableSha384::from_bytes(&valid[..RESUMABLE_SHA384_STATE_BYTES - 1]).is_none());
        let mut trailing = valid.to_vec();
        trailing.push(0);
        assert!(ResumableSha384::from_bytes(&trailing).is_none());

        // Wrong magic rejected.
        let mut bad_magic = valid;
        bad_magic[3] = b'5';
        assert!(ResumableSha384::from_bytes(&bad_magic).is_none());

        // Wrong version rejected.
        for bad_ver in [0u8, 2, 255] {
            let mut v = valid;
            v[4] = bad_ver;
            assert!(ResumableSha384::from_bytes(&v).is_none());
        }

        // Forged chaining IV when block_len == 0 (< 128 bytes hashed) rejected.
        let mut forged_iv = valid;
        forged_iv[13] ^= 0x01;
        assert!(ResumableSha384::from_bytes(&forged_iv).is_none());

        // All-zero state with valid header rejected (IV != SHA384_IV).
        let mut zero_state = [0u8; RESUMABLE_SHA384_STATE_BYTES];
        zero_state[0..4].copy_from_slice(&RESUMABLE_SHA384_MAGIC);
        zero_state[4] = RESUMABLE_SHA384_VERSION;
        assert!(ResumableSha384::from_bytes(&zero_state).is_none());

        // Envelope total_len disagrees with inner (block_len * 128 + pos).
        let mut bad_total = valid;
        bad_total[5..13].copy_from_slice(&12u64.to_be_bytes());
        assert!(ResumableSha384::from_bytes(&bad_total).is_none());

        // Inner block_len disagrees with envelope total_len.
        let mut bad_blocks = valid;
        bad_blocks[13 + 64..13 + 80].copy_from_slice(&1u128.to_le_bytes());
        assert!(ResumableSha384::from_bytes(&bad_blocks).is_none());

        // Overflowing block_len (e.g. u128::MAX) rejected cleanly without panic.
        let mut huge_blocks = valid;
        huge_blocks[13 + 64..13 + 80].copy_from_slice(&u128::MAX.to_le_bytes());
        assert!(ResumableSha384::from_bytes(&huge_blocks).is_none());

        // Invalid buf_pos >= 128 rejected even if envelope total_len matches.
        let mut bad_pos = valid;
        bad_pos[5..13].copy_from_slice(&128u64.to_be_bytes());
        bad_pos[13 + 80] = 128;
        assert!(ResumableSha384::from_bytes(&bad_pos).is_none());

        // Non-zero trailing byte past `buf_pos` in eager buffer rejected.
        let mut non_canonical_tail = valid;
        non_canonical_tail[13 + 81 + 11] = 0xff;
        assert!(ResumableSha384::from_bytes(&non_canonical_tail).is_none());

        // Invalid base64 rejected.
        assert!(ResumableSha384::from_base64("!!!not-base64!!!").is_none());
    }
}
