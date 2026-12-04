#![no_std]
#![forbid(unsafe_code)]

//! Canonical length-prefixed framing and HKDF-SHA-384 helpers shared across
//! native crates, the Cloudflare Worker, and browser WASM modules.

extern crate alloc;

use alloc::vec::Vec;
use hkdf::Hkdf;
use sha2::Sha384;

/// Maximum output length of RFC 5869 HKDF-Expand with SHA-384 (`255 * 48 = 12_240` bytes).
pub const HKDF_SHA384_MAX_OUTPUT_LEN: usize = 255 * 48;

/// Canonically encode an ordered slice of byte fields with big-endian `u32` length prefixes:
/// `u32::to_be_bytes(fields.len()) || (u32::to_be_bytes(field.len()) || field)*`.
///
/// This eliminates delimiter-ambiguity attacks (e.g., `["a:b", "c"]` vs `["a", "b:c"]`)
/// in signing transcripts, HKDF `info` parameters, and AEAD additional authenticated data.
///
/// # Panics
/// Panics if `fields.len() > u32::MAX`, any field length exceeds `u32::MAX`,
/// or the total encoded length overflows `usize`.
pub fn encode_fields(fields: &[&[u8]]) -> Vec<u8> {
    let count = u32::try_from(fields.len()).expect("encode_fields: field count exceeds u32::MAX");
    let mut total_len: usize = 4;
    for field in fields {
        let _ = u32::try_from(field.len()).expect("encode_fields: field length exceeds u32::MAX");
        total_len = total_len
            .checked_add(4)
            .and_then(|n| n.checked_add(field.len()))
            .expect("encode_fields: total encoded length overflow");
    }

    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&count.to_be_bytes());
    for field in fields {
        out.extend_from_slice(&(field.len() as u32).to_be_bytes());
        out.extend_from_slice(field);
    }
    out
}

/// Strictly decode a buffer produced by [`encode_fields`].
///
/// Returns `None` if the input is truncated, contains invalid/overflowing lengths,
/// or has any trailing bytes after the declared fields.
pub fn decode_fields(input: &[u8]) -> Option<Vec<&[u8]>> {
    let header: [u8; 4] = input.get(..4)?.try_into().ok()?;
    let count = u32::from_be_bytes(header) as usize;
    let remaining = input.len() - 4;
    // Each field requires at least a 4-byte length prefix; cap preallocation against bogus counts.
    if count > remaining / 4 {
        return None;
    }

    let mut out = Vec::with_capacity(count);
    let mut pos: usize = 4;
    for _ in 0..count {
        let len_end = pos.checked_add(4)?;
        let len_bytes: [u8; 4] = input.get(pos..len_end)?.try_into().ok()?;
        let field_len = u32::from_be_bytes(len_bytes) as usize;
        pos = len_end;

        let field_end = pos.checked_add(field_len)?;
        let field = input.get(pos..field_end)?;
        out.push(field);
        pos = field_end;
    }

    if pos != input.len() {
        return None;
    }
    Some(out)
}

/// RFC 5869 HKDF-Extract with SHA-384, returning the 48-byte pseudorandom key (PRK).
///
/// An empty `salt` is treated as `HashLen` (48) zero bytes per RFC 5869 §2.2.
pub fn hkdf_sha384_extract(salt: &[u8], ikm: &[u8]) -> [u8; 48] {
    let opt_salt = (!salt.is_empty()).then_some(salt);
    let (prk, _) = Hkdf::<Sha384>::extract(opt_salt, ikm);
    prk.into()
}

/// RFC 5869 HKDF-Extract + HKDF-Expand with SHA-384 into `out`, encoding `info_fields`
/// canonically via [`encode_fields`].
///
/// Returns `Err` if `out.len() > 255 * 48`.
pub fn hkdf_sha384_expand(
    ikm: &[u8],
    salt: &[u8],
    info_fields: &[&[u8]],
    out: &mut [u8],
) -> Result<(), &'static str> {
    let opt_salt = (!salt.is_empty()).then_some(salt);
    let hk = Hkdf::<Sha384>::new(opt_salt, ikm);
    let info = encode_fields(info_fields);
    hk.expand(&info, out)
        .map_err(|_| "hkdf-sha384 output length exceeds 255 * 48 bytes")
}

/// RFC 5869 HKDF-Extract + HKDF-Expand with SHA-384 returning a fixed-size `[u8; N]`,
/// encoding `info_fields` canonically via [`encode_fields`].
///
/// Compile-time asserts `N <= 255 * 48`.
pub fn hkdf_sha384_derive<const N: usize>(
    ikm: &[u8],
    salt: &[u8],
    info_fields: &[&[u8]],
) -> [u8; N] {
    const {
        assert!(
            N <= HKDF_SHA384_MAX_OUTPUT_LEN,
            "hkdf_sha384_derive output length N exceeds 255 * 48 bytes"
        );
    }
    let mut out = [0u8; N];
    hkdf_sha384_expand(ikm, salt, info_fields, &mut out)
        .expect("N <= 255 * 48 checked at compile time");
    out
}

/// RFC 5869 HKDF-Expand from an existing 48-byte SHA-384 PRK returning a fixed-size `[u8; N]`,
/// encoding `info_fields` canonically via [`encode_fields`].
///
/// Compile-time asserts `N <= 255 * 48`.
pub fn hkdf_sha384_expand_prk<const N: usize>(
    prk: &[u8; 48],
    info_fields: &[&[u8]],
) -> [u8; N] {
    const {
        assert!(
            N <= HKDF_SHA384_MAX_OUTPUT_LEN,
            "hkdf_sha384_expand_prk output length N exceeds 255 * 48 bytes"
        );
    }
    let hk = Hkdf::<Sha384>::from_prk(prk).expect("48-byte PRK matches SHA-384 HashLen");
    let info = encode_fields(info_fields);
    let mut out = [0u8; N];
    hk.expand(&info, &mut out)
        .expect("N <= 255 * 48 checked at compile time");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn decode_hex(hex: &str) -> Vec<u8> {
        assert_eq!(hex.len() % 2, 0);
        let bytes = hex.as_bytes();
        let mut out = Vec::with_capacity(bytes.len() / 2);
        for chunk in bytes.as_chunks::<2>().0 {
            let hi = (chunk[0] as char).to_digit(16).expect("hex") as u8;
            let lo = (chunk[1] as char).to_digit(16).expect("hex") as u8;
            out.push((hi << 4) | lo);
        }
        out
    }

    #[test]
    fn encode_fields_prevents_delimiter_ambiguity() {
        assert_ne!(
            encode_fields(&[b"a:b", b"c"]),
            encode_fields(&[b"a", b"b:c"])
        );
        assert_ne!(
            encode_fields(&[b"ab", b""]),
            encode_fields(&[b"a", b"b"])
        );
        assert_ne!(encode_fields(&[]), encode_fields(&[b""]));
        assert_ne!(
            encode_fields(&[b"a", b"b", b"c"]),
            encode_fields(&[b"a", b"bc"])
        );
    }

    #[test]
    fn encode_decode_round_trip() {
        let large = vec![0xA5u8; 300];
        let cases: &[&[&[u8]]] = &[
            &[],
            &[b""],
            &[b"", b""],
            &[b"a:b", b"c"],
            &[b"os.pqc.domain.v1", b"\x00\xff\x01", large.as_slice()],
        ];
        for &case in cases {
            let encoded = encode_fields(case);
            let decoded = decode_fields(&encoded).expect("valid canonical encoding");
            assert_eq!(decoded.as_slice(), case);
        }

        // Exact wire format check: count=2, len=3 "a:b", len=1 "c".
        assert_eq!(
            encode_fields(&[b"a:b", b"c"]),
            vec![
                0, 0, 0, 2, // field count
                0, 0, 0, 3, b'a', b':', b'b', // field 0
                0, 0, 0, 1, b'c', // field 1
            ]
        );
    }

    #[test]
    fn decode_fields_rejects_malformed_truncated_and_trailing() {
        // Too short for field count header.
        assert!(decode_fields(&[]).is_none());
        assert!(decode_fields(&[0, 0, 0]).is_none());

        // Bogus huge count (must reject cleanly without OOM).
        assert!(decode_fields(&[0xff, 0xff, 0xff, 0xff]).is_none());
        assert!(decode_fields(&[0x7f, 0xff, 0xff, 0xff, 0, 0, 0, 0]).is_none());

        // Trailing bytes rejected.
        let mut with_trailing = encode_fields(&[b"hello", b"world"]);
        with_trailing.push(0x00);
        assert!(decode_fields(&with_trailing).is_none());

        // Every strict prefix of a non-empty encoding is rejected.
        let valid = encode_fields(&[b"hello", b"world"]);
        for cut in 0..valid.len() {
            assert!(
                decode_fields(&valid[..cut]).is_none(),
                "prefix of length {cut} must be rejected"
            );
        }

        // Field length overflow / beyond end of buffer.
        assert!(decode_fields(&[0, 0, 0, 1, 0xff, 0xff, 0xff, 0xff, b'x']).is_none());
        // Declared count=1, missing field length prefix.
        assert!(decode_fields(&[0, 0, 0, 1, 0, 0]).is_none());
    }

    #[test]
    fn hkdf_sha384_matches_rfc4231_and_rfc5869_kat_vectors() {
        // RFC 4231 Test Case 2: HKDF-Extract(salt="Jefe", ikm="what do ya want for nothing?")
        // is defined directly as HMAC-SHA-384(key=salt, data=ikm).
        let rfc4231_prk = hkdf_sha384_extract(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            rfc4231_prk.as_slice(),
            decode_hex(
                "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e\
                 8e2240ca5e69e2c78b3239ecfab21649"
            )
            .as_slice()
        );

        // RFC 5869 TC1-style inputs (salt = 0x00..=0x0c, ikm = 0x0b * 22) with SHA-384
        // and canonical length-prefixed info_fields, cross-checked against Python hmac+hashlib.
        let ikm1 = [0x0bu8; 22];
        let salt1: [u8; 13] = core::array::from_fn(|i| i as u8);
        let info_tail: [u8; 10] = core::array::from_fn(|i| 0xf0 + i as u8);
        let info_fields: [&[u8]; 2] = [b"os.pqc.kat.v1", &info_tail];

        let expected_prk1 = decode_hex(
            "704b39990779ce1dc548052c7dc39f303570dd13fb39f7acc564680bef80e8de\
             c70ee9a7e1f3e293ef68eceb072a5ade",
        );
        let expected_okm1 = decode_hex(
            "9587105d7f18fc908b35939e9056e36a8212b4d09170f95041dac8aab3da5c87\
             d972e17e84eb2f81f49cf03b7ea0298ef975029dde5ce57ebaf43d069e3bdf76\
             6681b1d25f96d8dbadd3639d8486a447",
        );

        let prk1 = hkdf_sha384_extract(&salt1, &ikm1);
        assert_eq!(prk1.as_slice(), expected_prk1.as_slice());

        let derived: [u8; 80] = hkdf_sha384_derive(&ikm1, &salt1, &info_fields);
        assert_eq!(derived.as_slice(), expected_okm1.as_slice());

        let from_prk: [u8; 80] = hkdf_sha384_expand_prk(&prk1, &info_fields);
        assert_eq!(from_prk, derived);

        let mut expanded = [0u8; 80];
        hkdf_sha384_expand(&ikm1, &salt1, &info_fields, &mut expanded).expect("valid length");
        assert_eq!(expanded, derived);

        // Domain separation: ambiguous-delimiter info_fields MUST produce distinct keys.
        let k1: [u8; 32] = hkdf_sha384_derive(&ikm1, &salt1, &[b"a:b", b"c"]);
        let k2: [u8; 32] = hkdf_sha384_derive(&ikm1, &salt1, &[b"a", b"b:c"]);
        assert_ne!(k1, k2);
    }

    #[test]
    fn hkdf_sha384_empty_salt_matches_zero_salt_and_rejects_oversized_output() {
        let prk_empty = hkdf_sha384_extract(b"", b"ikm-empty-salt");
        let prk_zeros = hkdf_sha384_extract(&[0u8; 48], b"ikm-empty-salt");
        assert_eq!(prk_empty, prk_zeros);
        assert_eq!(
            prk_empty.as_slice(),
            decode_hex(
                "cf1c4f655577d9e1b81680f618d72954e28be6ecd2ff40356f0886e6dc63601c\
                 e48abeb50ba0f8f663a3e606f50bccbe"
            )
            .as_slice()
        );

        let okm: [u8; 64] = hkdf_sha384_derive(b"ikm-empty-salt", b"", &[]);
        assert_eq!(
            okm.as_slice(),
            decode_hex(
                "c511eb927df924e09558e28985cf4d783a3b859523c74ce39b84ece7a6380e86\
                 b5ea5a9d2622bc476c0cd76eb27119433818013b4181c73be5c6580f4542cf5c"
            )
            .as_slice()
        );

        // Exact max output (255 * 48 = 12_240 bytes) succeeds; max + 1 fails.
        let mut max_buf = vec![0u8; HKDF_SHA384_MAX_OUTPUT_LEN];
        assert!(hkdf_sha384_expand(b"ikm", b"salt", &[b"max"], &mut max_buf).is_ok());
        let mut too_big = vec![0u8; HKDF_SHA384_MAX_OUTPUT_LEN + 1];
        assert!(hkdf_sha384_expand(b"ikm", b"salt", &[b"max"], &mut too_big).is_err());
    }
}
