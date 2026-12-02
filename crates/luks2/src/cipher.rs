//! AES-XTS-plain64 sector cipher for Linux LUKS2 (`aes-xts-plain64`).
//!
//! Uses audited RustCrypto [`aes`] (`zeroize` feature auto-wipes AES round keys on drop) and
//! [`xts_mode`] (`Xts128` with IEEE P1619 little-endian 128-bit tweak matching Linux `plain64`).

use crate::Luks2Error;
use aes::cipher::KeyInit;
use aes::{Aes128, Aes256};
use std::fmt;
use xts_mode::{Xts128, get_tweak_default};

/// Canonical LUKS2 / `dm-crypt` cipher specification string.
pub const CIPHER_AES_XTS_PLAIN64: &str = "aes-xts-plain64";

/// Standard 512-byte sector size (also used unconditionally for LUKS2 raw keyslot areas).
pub const KEYSLOT_SECTOR_SIZE: usize = 512;

/// Minimum XTS data unit size (one 128-bit AES block).
pub const XTS_BLOCK_SIZE: usize = 16;

/// Supported key lengths (in bytes) for `aes-xts-plain64`.
///
/// XTS splits the key into two independent AES keys (`key1 || key2`), so a 512-bit XTS key (64
/// bytes) uses two AES-256 ciphers, and a 256-bit XTS key (32 bytes) uses two AES-128 ciphers.
pub const XTS_AES256_KEY_LEN: usize = 64;
pub const XTS_AES128_KEY_LEN: usize = 32;

enum InnerXts {
    Aes256(Box<Xts128<Aes256>>),
    Aes128(Box<Xts128<Aes128>>),
}

/// Sector-addressable `aes-xts-plain64` cipher instance.
///
/// AES round keys are automatically zeroized on [`Drop`] via `aes`'s `zeroize` feature.
pub struct XtsCipher {
    inner: InnerXts,
}

impl fmt::Debug for XtsCipher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("XtsCipher")
            .field("cipher", &CIPHER_AES_XTS_PLAIN64)
            .field("key_bits", &self.key_bits())
            .field("key", &"<redacted>")
            .finish()
    }
}

impl XtsCipher {
    /// Construct an `aes-xts-plain64` cipher from a cipher spec and raw volume/area key bytes.
    ///
    /// Supports 64-byte keys (AES-256-XTS, 512-bit) and 32-byte keys (AES-128-XTS, 256-bit).
    pub fn new(cipher_name: &str, key: &[u8]) -> Result<Self, Luks2Error> {
        if cipher_name != CIPHER_AES_XTS_PLAIN64 {
            return Err(Luks2Error::Unsupported(format!(
                "unsupported cipher '{cipher_name}' (only '{CIPHER_AES_XTS_PLAIN64}' is supported)"
            )));
        }
        Self::new_aes_xts_plain64(key)
    }

    /// Construct an `aes-xts-plain64` cipher directly from 64-byte (AES-256) or 32-byte (AES-128)
    /// key material.
    pub fn new_aes_xts_plain64(key: &[u8]) -> Result<Self, Luks2Error> {
        match key.len() {
            XTS_AES256_KEY_LEN => {
                let c1 = Aes256::new_from_slice(&key[..32])
                    .map_err(|_| Luks2Error::InvalidArgument("invalid AES-256 key length".into()))?;
                let c2 = Aes256::new_from_slice(&key[32..64]).map_err(|_| {
                    Luks2Error::InvalidArgument("invalid AES-256 tweak key length".into())
                })?;
                Ok(Self {
                    inner: InnerXts::Aes256(Box::new(Xts128::new(c1, c2))),
                })
            }
            XTS_AES128_KEY_LEN => {
                let c1 = Aes128::new_from_slice(&key[..16])
                    .map_err(|_| Luks2Error::InvalidArgument("invalid AES-128 key length".into()))?;
                let c2 = Aes128::new_from_slice(&key[16..32]).map_err(|_| {
                    Luks2Error::InvalidArgument("invalid AES-128 tweak key length".into())
                })?;
                Ok(Self {
                    inner: InnerXts::Aes128(Box::new(Xts128::new(c1, c2))),
                })
            }
            other => Err(Luks2Error::InvalidArgument(format!(
                "invalid aes-xts-plain64 key length: {other} bytes (expected 64 or 32)"
            ))),
        }
    }

    /// Return the total XTS key size in bits (`512` for AES-256-XTS or `256` for AES-128-XTS).
    pub fn key_bits(&self) -> u32 {
        match self.inner {
            InnerXts::Aes256(_) => 512,
            InnerXts::Aes128(_) => 256,
        }
    }

    /// Return the total XTS key size in bytes (`64` or `32`).
    pub fn key_bytes(&self) -> usize {
        match self.inner {
            InnerXts::Aes256(_) => XTS_AES256_KEY_LEN,
            InnerXts::Aes128(_) => XTS_AES128_KEY_LEN,
        }
    }

    /// Encrypt a single sector in place using `plain64` tweak `iv_tweak + sector_idx` (LE 128-bit).
    pub fn encrypt_sector(
        &self,
        sector_idx: u64,
        iv_tweak: u64,
        sector_buf: &mut [u8],
    ) -> Result<(), Luks2Error> {
        if sector_buf.len() < XTS_BLOCK_SIZE {
            return Err(Luks2Error::InvalidArgument(format!(
                "XTS sector buffer too short: {} bytes (minimum {XTS_BLOCK_SIZE})",
                sector_buf.len()
            )));
        }
        let plain64_sector = iv_tweak
            .checked_add(sector_idx)
            .ok_or_else(|| Luks2Error::InvalidArgument("plain64 sector IV overflow".into()))?;
        let tweak = get_tweak_default(u128::from(plain64_sector));
        match &self.inner {
            InnerXts::Aes256(xts) => xts.encrypt_sector(sector_buf, tweak),
            InnerXts::Aes128(xts) => xts.encrypt_sector(sector_buf, tweak),
        }
        Ok(())
    }

    /// Decrypt a single sector in place using `plain64` tweak `iv_tweak + sector_idx` (LE 128-bit).
    pub fn decrypt_sector(
        &self,
        sector_idx: u64,
        iv_tweak: u64,
        sector_buf: &mut [u8],
    ) -> Result<(), Luks2Error> {
        if sector_buf.len() < XTS_BLOCK_SIZE {
            return Err(Luks2Error::InvalidArgument(format!(
                "XTS sector buffer too short: {} bytes (minimum {XTS_BLOCK_SIZE})",
                sector_buf.len()
            )));
        }
        let plain64_sector = iv_tweak
            .checked_add(sector_idx)
            .ok_or_else(|| Luks2Error::InvalidArgument("plain64 sector IV overflow".into()))?;
        let tweak = get_tweak_default(u128::from(plain64_sector));
        match &self.inner {
            InnerXts::Aes256(xts) => xts.decrypt_sector(sector_buf, tweak),
            InnerXts::Aes128(xts) => xts.decrypt_sector(sector_buf, tweak),
        }
        Ok(())
    }

    /// Encrypt a contiguous multi-sector buffer in place.
    ///
    /// `buf.len()` must be a multiple of `sector_size` (`>= 16`).
    pub fn encrypt_area(
        &self,
        first_sector_idx: u64,
        iv_tweak: u64,
        sector_size: usize,
        buf: &mut [u8],
    ) -> Result<(), Luks2Error> {
        validate_area_args(first_sector_idx, iv_tweak, sector_size, buf.len())?;
        for (i, sector) in buf.chunks_exact_mut(sector_size).enumerate() {
            let idx = first_sector_idx
                .checked_add(i as u64)
                .ok_or_else(|| Luks2Error::InvalidArgument("sector index overflow".into()))?;
            self.encrypt_sector(idx, iv_tweak, sector)?;
        }
        Ok(())
    }

    /// Decrypt a contiguous multi-sector buffer in place.
    ///
    /// `buf.len()` must be a multiple of `sector_size` (`>= 16`).
    pub fn decrypt_area(
        &self,
        first_sector_idx: u64,
        iv_tweak: u64,
        sector_size: usize,
        buf: &mut [u8],
    ) -> Result<(), Luks2Error> {
        validate_area_args(first_sector_idx, iv_tweak, sector_size, buf.len())?;
        for (i, sector) in buf.chunks_exact_mut(sector_size).enumerate() {
            let idx = first_sector_idx
                .checked_add(i as u64)
                .ok_or_else(|| Luks2Error::InvalidArgument("sector index overflow".into()))?;
            self.decrypt_sector(idx, iv_tweak, sector)?;
        }
        Ok(())
    }
}

fn validate_area_args(
    first_sector_idx: u64,
    iv_tweak: u64,
    sector_size: usize,
    buf_len: usize,
) -> Result<(), Luks2Error> {
    if sector_size < XTS_BLOCK_SIZE {
        return Err(Luks2Error::InvalidArgument(format!(
            "invalid XTS sector size: {sector_size} (minimum {XTS_BLOCK_SIZE})"
        )));
    }
    if !buf_len.is_multiple_of(sector_size) {
        return Err(Luks2Error::InvalidArgument(format!(
            "area length {buf_len} is not a multiple of sector size {sector_size}"
        )));
    }
    let sectors = (buf_len / sector_size) as u64;
    if sectors > 0 {
        let last_offset = sectors - 1;
        first_sector_idx
            .checked_add(last_offset)
            .and_then(|s| s.checked_add(iv_tweak))
            .ok_or_else(|| Luks2Error::InvalidArgument("plain64 sector IV overflow".into()))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_to_bytes(hex: &str) -> Vec<u8> {
        let clean: String = hex.chars().filter(|c| !c.is_whitespace()).collect();
        assert_eq!(clean.len() % 2, 0);
        (0..clean.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).unwrap())
            .collect()
    }

    /// IEEE Std 1619-2007 Annex B, Test Vector 1 (XTS-AES-128, 256-bit key, tweak = 0).
    #[test]
    fn ieee_p1619_aes128_vector_1() {
        let key = hex_to_bytes(
            "00000000000000000000000000000000 00000000000000000000000000000000",
        );
        let pt = hex_to_bytes(
            "00000000000000000000000000000000 00000000000000000000000000000000",
        );
        let expected_ct = hex_to_bytes(
            "917cf69ebd68b2ec9b9fe9a3eadda692 cd43d2f59598ed858c02c2652fbf922e",
        );

        let cipher = XtsCipher::new(CIPHER_AES_XTS_PLAIN64, &key).unwrap();
        assert_eq!(cipher.key_bits(), 256);

        let mut buf = pt.clone();
        cipher.encrypt_sector(0, 0, &mut buf).unwrap();
        assert_eq!(buf, expected_ct);

        cipher.decrypt_sector(0, 0, &mut buf).unwrap();
        assert_eq!(buf, pt);
    }

    /// IEEE Std 1619-2007 Annex B, Test Vector 2 (XTS-AES-128, tweak = 0x123456789a).
    #[test]
    fn ieee_p1619_aes128_vector_2() {
        let key = hex_to_bytes(
            "11111111111111111111111111111111 22222222222222222222222222222222",
        );
        let pt = hex_to_bytes(
            "44444444444444444444444444444444 44444444444444444444444444444444",
        );
        let expected_ct = hex_to_bytes(
            "c454185e6a16936e39334038acef838b fb186fff7480adc4289382ecd6d394f0",
        );

        let cipher = XtsCipher::new(CIPHER_AES_XTS_PLAIN64, &key).unwrap();
        let mut buf = pt.clone();
        // Tweak sequence number = 0x3333333333 (LE: 33 33 33 33 33 00 ...).
        cipher.encrypt_sector(0x33_3333_3333, 0, &mut buf).unwrap();
        assert_eq!(buf, expected_ct);

        cipher.decrypt_sector(0x33_3333_3333, 0, &mut buf).unwrap();
        assert_eq!(buf, pt);
    }

    /// IEEE P1619 AES-128-XTS 512-byte sector KAT (tweak = 0xff, cross-verified with OpenSSL EVP).
    #[test]
    fn ieee_p1619_aes128_512b_sector_kat() {
        let key = hex_to_bytes(
            "27182818284590452353602874713526 31415926535897932384626433832795",
        );
        let pt: Vec<u8> = (0..512).map(|i| (i & 0xff) as u8).collect();
        let expected_first_64 = hex_to_bytes(
            "555f52df35547853ce1f81fc4443ed13 7dce0af67816811ddde3021309edaf66 \
             cc688ea58ce1b36dfcccb6d0cfd2875f 352d80c80c66dd8e3245593ec49a4a26",
        );
        let expected_last_32 = hex_to_bytes(
            "12301c3689a639917422200c835aa75d 24c56bf3d68c8cc43c41b52db819717a",
        );

        let cipher = XtsCipher::new(CIPHER_AES_XTS_PLAIN64, &key).unwrap();
        let mut buf = pt.clone();
        cipher.encrypt_sector(0xff, 0, &mut buf).unwrap();
        assert_eq!(&buf[..64], &expected_first_64[..]);
        assert_eq!(&buf[480..512], &expected_last_32[..]);

        cipher.decrypt_sector(0xff, 0, &mut buf).unwrap();
        assert_eq!(buf, pt);
    }

    /// IEEE Std 1619-2007 Annex B, Test Vector 10 (XTS-AES-256, 512-bit key, tweak = 0xff).
    #[test]
    fn ieee_p1619_aes256_vector_10() {
        let key = hex_to_bytes(
            "27182818284590452353602874713526 62497757247093699959574966967627 \
             31415926535897932384626433832795 02884197169399375105820974944592",
        );
        let pt = hex_to_bytes(
            "000102030405060708090a0b0c0d0e0f 101112131415161718191a1b1c1d1e1f",
        );
        let expected_ct = hex_to_bytes(
            "1c3b3a102f770386e4836c99e370cf9b ea00803f5e482357a4ae12d414a3e63b",
        );

        let cipher = XtsCipher::new(CIPHER_AES_XTS_PLAIN64, &key).unwrap();
        assert_eq!(cipher.key_bits(), 512);

        let mut buf = pt.clone();
        cipher.encrypt_sector(0xff, 0, &mut buf).unwrap();
        assert_eq!(buf, expected_ct);

        cipher.decrypt_sector(0xff, 0, &mut buf).unwrap();
        assert_eq!(buf, pt);

        // Also verify full 512-byte sector prefix against OpenSSL EVP_aes_256_xts.
        let pt512: Vec<u8> = (0..512).map(|i| (i & 0xff) as u8).collect();
        let expected_512_first_64 = hex_to_bytes(
            "1c3b3a102f770386e4836c99e370cf9b ea00803f5e482357a4ae12d414a3e63b \
             5d31e276f8fe4a8d66b317f9ac683f44 680a86ac35adfc3345befecb4bb188fd",
        );
        let mut buf512 = pt512.clone();
        cipher.encrypt_sector(0xff, 0, &mut buf512).unwrap();
        assert_eq!(&buf512[..64], &expected_512_first_64[..]);
        cipher.decrypt_sector(0xff, 0, &mut buf512).unwrap();
        assert_eq!(buf512, pt512);
    }

    /// IEEE P1619 AES-256-XTS KAT (512-bit key, tweak = 0x3333333333, cross-verified with OpenSSL).
    #[test]
    fn ieee_p1619_aes256_vector_11() {
        let key = hex_to_bytes(
            "11111111111111111111111111111111 11111111111111111111111111111111 \
             22222222222222222222222222222222 22222222222222222222222222222222",
        );
        let pt = hex_to_bytes(
            "44444444444444444444444444444444 44444444444444444444444444444444",
        );
        let expected_ct = hex_to_bytes(
            "e622334f184bbce129a25b2ac76b3d92 abf98e22df5bdd15af471f3db8946a85",
        );

        let cipher = XtsCipher::new(CIPHER_AES_XTS_PLAIN64, &key).unwrap();
        let mut buf = pt.clone();
        cipher.encrypt_sector(0x33_3333_3333, 0, &mut buf).unwrap();
        assert_eq!(buf, expected_ct);

        // Verify iv_tweak + sector_idx yields identical tweak.
        let mut buf2 = pt.clone();
        cipher
            .encrypt_sector(0x33_3333_3300, 0x33, &mut buf2)
            .unwrap();
        assert_eq!(buf2, expected_ct);

        cipher.decrypt_sector(0x33_3333_3333, 0, &mut buf).unwrap();
        assert_eq!(buf, pt);
    }

    #[test]
    fn debug_redacts_key_material() {
        let key = [0xab_u8; 64];
        let cipher = XtsCipher::new(CIPHER_AES_XTS_PLAIN64, &key).unwrap();
        let dbg = format!("{cipher:?}");
        assert!(dbg.contains("<redacted>"));
        assert!(!dbg.contains("abab"));
        assert!(!dbg.contains("171"));
    }

    #[test]
    fn rejects_short_sector_and_iv_overflow() {
        let cipher = XtsCipher::new(CIPHER_AES_XTS_PLAIN64, &[0x11; 64]).unwrap();
        let mut short = [0u8; 15];
        assert!(cipher.encrypt_sector(0, 0, &mut short).is_err());
        let mut sector = [0u8; 512];
        assert!(cipher.encrypt_sector(u64::MAX, 1, &mut sector).is_err());
        assert!(cipher.decrypt_sector(u64::MAX, 1, &mut sector).is_err());
    }
}
