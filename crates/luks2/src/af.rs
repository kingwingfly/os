//! LUKS1/LUKS2 Anti-Forensic (AF) Information Splitter.
//!
//! Implements the exact LUKS AF-split / AF-merge diffusion algorithm (TKS1 / LUKS1 / LUKS2 spec)
//! using [`sha2::Sha512`] exclusively, with [`Zeroizing`] on all sensitive buffers.

use crate::Luks2Error;
use sha2::{Digest, Sha512};
use zeroize::Zeroizing;

/// Standard LUKS1/LUKS2 stripe count (`4000`).
pub const DEFAULT_AF_STRIPES: u32 = 4000;

/// Maximum permitted stripe count on unlock (protects against OOM/CPU DoS).
pub const MAX_AF_STRIPES: u32 = 8000;

/// Supported hash algorithms for the LUKS1 AF-splitter (`sha512` only).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AfHash {
    Sha512,
}

impl AfHash {
    /// Parse a LUKS2 JSON `af.hash` string (strictly requires `"sha512"`).
    pub fn parse(name: &str) -> Result<Self, Luks2Error> {
        match name {
            "sha512" => Ok(Self::Sha512),
            other => Err(Luks2Error::Unsupported(format!(
                "unsupported AF hash '{other}' (only 'sha512' is supported)"
            ))),
        }
    }

    /// Canonical LUKS2 JSON name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sha512 => "sha512",
        }
    }

    const fn digest_len(self) -> usize {
        match self {
            Self::Sha512 => 64,
        }
    }
}

/// Compute the byte length of an AF-split buffer (`key_len * stripes`) with overflow checks.
pub fn af_split_len(key_len: usize, stripes: u32) -> Result<usize, Luks2Error> {
    if key_len == 0 {
        return Err(Luks2Error::InvalidArgument(
            "AF key length must be non-zero".into(),
        ));
    }
    if stripes == 0 || stripes > MAX_AF_STRIPES {
        return Err(Luks2Error::InvalidHeader(format!(
            "AF stripes {stripes} out of allowed range 1..={MAX_AF_STRIPES}"
        )));
    }
    key_len
        .checked_mul(stripes as usize)
        .ok_or_else(|| Luks2Error::InvalidHeader("AF-split length overflow".into()))
}

/// LUKS AF-diffuse transform: hashes `BE32(block_idx) || block` for each digest-sized chunk.
fn diffuse(src: &[u8], dst: &mut [u8], hash: AfHash) {
    debug_assert_eq!(src.len(), dst.len());
    let digest_size = hash.digest_len();
    let full_blocks = src.len() / digest_size;
    let padding = src.len() % digest_size;

    for i in 0..full_blocks {
        let start = i * digest_size;
        let end = start + digest_size;
        hash_block(i as u32, &src[start..end], &mut dst[start..end], hash);
    }

    if padding > 0 {
        let start = full_blocks * digest_size;
        let mut full_out = Zeroizing::new([0u8; 64]);
        hash_block(
            full_blocks as u32,
            &src[start..],
            &mut full_out[..digest_size],
            hash,
        );
        dst[start..].copy_from_slice(&full_out[..padding]);
    }
}

fn hash_block(iv: u32, input: &[u8], out: &mut [u8], hash: AfHash) {
    let iv_be = iv.to_be_bytes();
    match hash {
        AfHash::Sha512 => {
            let mut hasher = Sha512::new();
            hasher.update(iv_be);
            hasher.update(input);
            let digest = Zeroizing::new(<[u8; 64]>::from(hasher.finalize()));
            out.copy_from_slice(&digest[..]);
        }
    }
}

#[inline]
fn xor_into(dst: &mut [u8], rhs: &[u8]) {
    debug_assert_eq!(dst.len(), rhs.len());
    for (d, r) in dst.iter_mut().zip(rhs.iter()) {
        *d ^= *r;
    }
}

/// Split `key` into `stripes` anti-forensic stripes using CSPRNG randomness from `getrandom`.
pub fn af_split(
    key: &[u8],
    stripes: u32,
    hash: AfHash,
) -> Result<Zeroizing<Vec<u8>>, Luks2Error> {
    let total_len = af_split_len(key.len(), stripes)?;
    let rand_len = key.len() * (stripes as usize - 1);
    let mut random_stripes = Zeroizing::new(vec![0u8; rand_len]);
    if !random_stripes.is_empty() {
        getrandom::fill(&mut random_stripes)
            .map_err(|e| Luks2Error::Rng(format!("getrandom failed during AF-split: {e}")))?;
    }
    let out = af_split_with_random(key, stripes, hash, &random_stripes)?;
    debug_assert_eq!(out.len(), total_len);
    Ok(out)
}

/// Deterministic AF-split using caller-supplied random bytes (`key.len() * (stripes - 1)` bytes).
pub fn af_split_with_random(
    key: &[u8],
    stripes: u32,
    hash: AfHash,
    random_stripes: &[u8],
) -> Result<Zeroizing<Vec<u8>>, Luks2Error> {
    let key_len = key.len();
    let total_len = af_split_len(key_len, stripes)?;
    let expected_rand = key_len * (stripes as usize - 1);
    if random_stripes.len() != expected_rand {
        return Err(Luks2Error::InvalidArgument(format!(
            "AF-split random buffer length mismatch: got {}, expected {expected_rand}",
            random_stripes.len()
        )));
    }

    let mut out = Zeroizing::new(vec![0u8; total_len]);
    let mut d = Zeroizing::new(vec![0u8; key_len]);
    let mut diffused = Zeroizing::new(vec![0u8; key_len]);

    for i in 0..(stripes as usize - 1) {
        let start = i * key_len;
        let end = start + key_len;
        let stripe = &random_stripes[start..end];
        out[start..end].copy_from_slice(stripe);
        xor_into(&mut d, stripe);
        diffuse(&d, &mut diffused, hash);
        d.copy_from_slice(&diffused);
    }

    let last_start = (stripes as usize - 1) * key_len;
    let last_slice = &mut out[last_start..last_start + key_len];
    last_slice.copy_from_slice(&d);
    xor_into(last_slice, key);

    Ok(out)
}

/// Reconstruct the original `key_len`-byte key from an AF-split buffer of `key_len * stripes` bytes.
pub fn af_merge(
    split: &[u8],
    key_len: usize,
    stripes: u32,
    hash: AfHash,
) -> Result<Zeroizing<Vec<u8>>, Luks2Error> {
    let total_len = af_split_len(key_len, stripes)?;
    if split.len() != total_len {
        return Err(Luks2Error::InvalidArgument(format!(
            "AF-merge buffer length mismatch: got {}, expected {total_len}",
            split.len()
        )));
    }

    let mut d = Zeroizing::new(vec![0u8; key_len]);
    let mut diffused = Zeroizing::new(vec![0u8; key_len]);

    for i in 0..(stripes as usize - 1) {
        let start = i * key_len;
        let end = start + key_len;
        xor_into(&mut d, &split[start..end]);
        diffuse(&d, &mut diffused, hash);
        d.copy_from_slice(&diffused);
    }

    let last_start = (stripes as usize - 1) * key_len;
    xor_into(&mut d, &split[last_start..last_start + key_len]);
    Ok(d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn af_split_merge_roundtrip_sha512() {
        for key_len in [64usize, 48usize, 96usize] {
            let key: Vec<u8> = (0..key_len)
                .map(|i| (i as u8).wrapping_mul(7).wrapping_add(3))
                .collect();
            let split = af_split(&key, 4000, AfHash::Sha512).unwrap();
            assert_eq!(split.len(), key_len * 4000);
            let merged = af_merge(&split, key_len, 4000, AfHash::Sha512).unwrap();
            assert_eq!(&merged[..], &key[..]);
        }
    }

    #[test]
    fn af_hash_parse_strictly_requires_sha512() {
        assert_eq!(AfHash::parse("sha512").unwrap(), AfHash::Sha512);
        assert!(matches!(
            AfHash::parse("sha256"),
            Err(Luks2Error::Unsupported(_))
        ));
        assert!(matches!(
            AfHash::parse("sha1"),
            Err(Luks2Error::Unsupported(_))
        ));
        assert!(matches!(
            AfHash::parse("sha384"),
            Err(Luks2Error::Unsupported(_))
        ));
    }

    #[test]
    fn af_single_bit_flip_corrupts_recovered_key() {
        let key = [0x5a_u8; 64];
        let mut split = af_split(&key, 64, AfHash::Sha512).unwrap();
        split[17] ^= 0x01;
        let merged = af_merge(&split, 64, 64, AfHash::Sha512).unwrap();
        assert_ne!(&merged[..], &key[..]);
    }

    #[test]
    fn af_rejects_invalid_stripes() {
        assert!(af_split(&[1u8; 64], 0, AfHash::Sha512).is_err());
        assert!(af_split(&[1u8; 64], MAX_AF_STRIPES + 1, AfHash::Sha512).is_err());
        assert!(af_merge(&[0u8; 64], 64, 0, AfHash::Sha512).is_err());
        assert!(af_merge(&[0u8; 63], 64, 1, AfHash::Sha512).is_err());
    }
}
