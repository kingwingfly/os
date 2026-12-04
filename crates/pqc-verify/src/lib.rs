#![forbid(unsafe_code)]

//! Verification-only post-quantum signature and SHA-384 primitives shared across
//! native Rust crates and browser WASM (`wasm-bindgen`).
//!
//! Intentionally carries ZERO RNG, ZERO `getrandom`, ZERO `argon2`, ZERO `ml-kem`,
//! and ZERO signing exports.

use sha2::{Digest, Sha384};
use wasm_bindgen::prelude::*;

/// FIPS 204 ML-DSA-87 encoded public key length in bytes.
pub const ML_DSA_87_PUBLIC_KEY_LEN: usize = 2592;
/// FIPS 204 ML-DSA-87 encoded signature length in bytes.
pub const ML_DSA_87_SIGNATURE_LEN: usize = 4627;
/// FIPS 205 SLH-DSA-SHA2-256s encoded public key length in bytes.
pub const SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN: usize = 64;
/// FIPS 205 SLH-DSA-SHA2-256s encoded signature length in bytes.
pub const SLH_DSA_SHA2_256S_SIGNATURE_LEN: usize = 29_792;
/// Maximum FIPS 204 §5.2 / FIPS 205 §10.2 context string length in bytes.
pub const MAX_CONTEXT_LEN: usize = 255;

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Verify an ML-DSA-87 (FIPS 204) signature using explicit context/domain binding
/// (`verify_with_context`).
///
/// Enforces strict byte lengths before decoding (`pubkey.len() == 2592`,
/// `sig.len() == 4627`, `domain.len() <= 255`).
#[wasm_bindgen]
pub fn verify_ml_dsa_87(domain: &str, msg: &[u8], pubkey: &[u8], sig: &[u8]) -> bool {
    if domain.len() > MAX_CONTEXT_LEN
        || pubkey.len() != ML_DSA_87_PUBLIC_KEY_LEN
        || sig.len() != ML_DSA_87_SIGNATURE_LEN
    {
        return false;
    }

    let Ok(encoded_vk) = ml_dsa::EncodedVerifyingKey::<ml_dsa::MlDsa87>::try_from(pubkey) else {
        return false;
    };
    let vk = ml_dsa::VerifyingKey::<ml_dsa::MlDsa87>::decode(&encoded_vk);

    let Ok(signature) = ml_dsa::Signature::<ml_dsa::MlDsa87>::try_from(sig) else {
        return false;
    };

    vk.verify_with_context(msg, domain.as_bytes(), &signature)
}

/// Verify an SLH-DSA-SHA2-256s (FIPS 205) signature using explicit context/domain binding
/// (`try_verify_with_context`).
///
/// Enforces strict byte lengths before decoding (`pubkey.len() == 64`,
/// `sig.len() == 29792`, `domain.len() <= 255`).
#[wasm_bindgen]
pub fn verify_slh_dsa_sha2_256s(domain: &str, msg: &[u8], pubkey: &[u8], sig: &[u8]) -> bool {
    if domain.len() > MAX_CONTEXT_LEN
        || pubkey.len() != SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN
        || sig.len() != SLH_DSA_SHA2_256S_SIGNATURE_LEN
    {
        return false;
    }

    let Ok(vk) = slh_dsa::VerifyingKey::<slh_dsa::Sha2_256s>::try_from(pubkey) else {
        return false;
    };
    let Ok(signature) = slh_dsa::Signature::<slh_dsa::Sha2_256s>::try_from(sig) else {
        return false;
    };

    vk.try_verify_with_context(msg, domain.as_bytes(), &signature)
        .is_ok()
}

/// Compute the lowercase 96-hex key identifier:
/// `SHA-384(pqc_common::encode_fields(&[alg.as_bytes(), pubkey]))`.
#[wasm_bindgen]
pub fn key_id_hex(alg: &str, pubkey: &[u8]) -> String {
    let framed = pqc_common::encode_fields(&[alg.as_bytes(), pubkey]);
    let digest = Sha384::digest(&framed);
    encode_hex(&digest)
}

/// Streaming SHA-384 hasher exposed to both Rust and JavaScript via `wasm-bindgen`.
#[wasm_bindgen]
pub struct IncrementalSha384 {
    hasher: Sha384,
}

impl Default for IncrementalSha384 {
    fn default() -> Self {
        Self::new()
    }
}

#[wasm_bindgen]
impl IncrementalSha384 {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Self {
        Self {
            hasher: Sha384::new(),
        }
    }

    pub fn update(&mut self, chunk: &[u8]) {
        self.hasher.update(chunk);
    }

    pub fn finalize_hex(self) -> String {
        let digest = self.hasher.finalize();
        encode_hex(&digest)
    }

    pub fn finalize_bytes(self) -> Vec<u8> {
        self.hasher.finalize().to_vec()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ml_dsa::{Keypair, MlDsa87, Seed, SigningKey as MlSigningKey};
    use slh_dsa::{Sha2_256s, SigningKey as SlhSigningKey};

    #[test]
    fn ml_dsa_87_sign_verify_and_rejections() {
        let seed = Seed::from([0x42u8; 32]);
        let sk = MlSigningKey::<MlDsa87>::from_seed(&seed);
        let pk_arr = sk.verifying_key().encode();
        let pk = pk_arr.as_slice();
        assert_eq!(pk.len(), ML_DSA_87_PUBLIC_KEY_LEN);

        let domain = "os.release.v3";
        let msg = b"canonical release manifest bytes";
        let sig_arr = sk
            .expanded_key()
            .sign_deterministic(msg, domain.as_bytes())
            .expect("deterministic ML-DSA-87 sign")
            .encode();
        let sig = sig_arr.as_slice();
        assert_eq!(sig.len(), ML_DSA_87_SIGNATURE_LEN);

        // Valid verification passes.
        assert!(verify_ml_dsa_87(domain, msg, pk, sig));

        // Wrong domain (different domain or empty context) fails.
        assert!(!verify_ml_dsa_87("os.image.v3", msg, pk, sig));
        assert!(!verify_ml_dsa_87("", msg, pk, sig));

        // Empty-context signature must not validate under a non-empty domain.
        let empty_ctx_sig = sk
            .expanded_key()
            .sign_deterministic(msg, b"")
            .expect("empty-context sign")
            .encode();
        assert!(!verify_ml_dsa_87(domain, msg, pk, empty_ctx_sig.as_slice()));

        // Oversized domain (> 255 bytes per FIPS 204 §5.2) fails.
        let oversized_domain = "d".repeat(256);
        assert!(!verify_ml_dsa_87(&oversized_domain, msg, pk, sig));

        // Max-length domain (255 bytes) succeeds.
        let max_domain = "m".repeat(255);
        let max_sig = sk
            .expanded_key()
            .sign_deterministic(msg, max_domain.as_bytes())
            .expect("max-context sign")
            .encode();
        assert!(verify_ml_dsa_87(&max_domain, msg, pk, max_sig.as_slice()));

        // Tampered message fails.
        let mut bad_msg = msg.to_vec();
        bad_msg[0] ^= 0x01;
        assert!(!verify_ml_dsa_87(domain, &bad_msg, pk, sig));

        // Tampered signature fails.
        let mut bad_sig = sig.to_vec();
        bad_sig[0] ^= 0x80;
        assert!(!verify_ml_dsa_87(domain, msg, pk, &bad_sig));
        let mut bad_sig_tail = sig.to_vec();
        *bad_sig_tail.last_mut().unwrap() ^= 0x01;
        assert!(!verify_ml_dsa_87(domain, msg, pk, &bad_sig_tail));

        // Tampered public key fails.
        let mut bad_pk = pk.to_vec();
        bad_pk[0] ^= 0x01;
        assert!(!verify_ml_dsa_87(domain, msg, &bad_pk, sig));

        // Wrong-length public key and signature fail before decode.
        assert!(!verify_ml_dsa_87(domain, msg, &[], sig));
        assert!(!verify_ml_dsa_87(domain, msg, &pk[..pk.len() - 1], sig));
        let mut long_pk = pk.to_vec();
        long_pk.push(0);
        assert!(!verify_ml_dsa_87(domain, msg, &long_pk, sig));

        assert!(!verify_ml_dsa_87(domain, msg, pk, &[]));
        assert!(!verify_ml_dsa_87(domain, msg, pk, &sig[..sig.len() - 1]));
        let mut long_sig = sig.to_vec();
        long_sig.push(0);
        assert!(!verify_ml_dsa_87(domain, msg, pk, &long_sig));
    }

    #[test]
    fn slh_dsa_sha2_256s_sign_verify_and_rejections() {
        let sk = SlhSigningKey::<Sha2_256s>::slh_keygen_internal(
            &[0x11u8; 32],
            &[0x22u8; 32],
            &[0x33u8; 32],
        );
        let pk = sk.as_ref().to_vec();
        assert_eq!(pk.len(), SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN);

        let domain = "os.image.v3";
        let msg = b"canonical image manifest bytes";
        let sig = sk
            .try_sign_with_context(msg, domain.as_bytes(), None)
            .expect("deterministic SLH-DSA-SHA2-256s sign")
            .to_vec();
        assert_eq!(sig.len(), SLH_DSA_SHA2_256S_SIGNATURE_LEN);

        // Valid verification passes.
        assert!(verify_slh_dsa_sha2_256s(domain, msg, &pk, &sig));

        // Wrong domain fails.
        assert!(!verify_slh_dsa_sha2_256s("os.release.v3", msg, &pk, &sig));
        assert!(!verify_slh_dsa_sha2_256s("", msg, &pk, &sig));

        // Oversized domain (> 255 bytes per FIPS 205 §10.2) fails.
        let oversized_domain = "s".repeat(256);
        assert!(!verify_slh_dsa_sha2_256s(&oversized_domain, msg, &pk, &sig));

        // Tampered message fails.
        let mut bad_msg = msg.to_vec();
        *bad_msg.last_mut().unwrap() ^= 0x01;
        assert!(!verify_slh_dsa_sha2_256s(domain, &bad_msg, &pk, &sig));

        // Tampered signature fails.
        let mut bad_sig = sig.clone();
        bad_sig[0] ^= 0x40;
        assert!(!verify_slh_dsa_sha2_256s(domain, msg, &pk, &bad_sig));
        let mut bad_sig_tail = sig.clone();
        *bad_sig_tail.last_mut().unwrap() ^= 0x01;
        assert!(!verify_slh_dsa_sha2_256s(domain, msg, &pk, &bad_sig_tail));

        // Tampered public key fails.
        let mut bad_pk = pk.clone();
        bad_pk[0] ^= 0x01;
        assert!(!verify_slh_dsa_sha2_256s(domain, msg, &bad_pk, &sig));

        // Wrong-length public key and signature fail before decode.
        assert!(!verify_slh_dsa_sha2_256s(domain, msg, &[], &sig));
        assert!(!verify_slh_dsa_sha2_256s(
            domain,
            msg,
            &pk[..pk.len() - 1],
            &sig
        ));
        let mut long_pk = pk.clone();
        long_pk.push(0);
        assert!(!verify_slh_dsa_sha2_256s(domain, msg, &long_pk, &sig));

        assert!(!verify_slh_dsa_sha2_256s(domain, msg, &pk, &[]));
        assert!(!verify_slh_dsa_sha2_256s(
            domain,
            msg,
            &pk,
            &sig[..sig.len() - 1]
        ));
        let mut long_sig = sig.clone();
        long_sig.push(0);
        assert!(!verify_slh_dsa_sha2_256s(domain, msg, &pk, &long_sig));
    }

    #[test]
    fn key_id_hex_domain_separation() {
        let pk = [0xabu8; 64];
        let id_ml = key_id_hex("ml-dsa-87", &pk);
        let id_slh = key_id_hex("slh-dsa-sha2-256s", &pk);

        assert_ne!(id_ml, id_slh);
        assert_eq!(id_ml.len(), 96);
        assert_eq!(id_slh.len(), 96);
        assert!(
            id_ml
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        );

        let expected = encode_hex(&Sha384::digest(pqc_common::encode_fields(&[
            b"ml-dsa-87",
            &pk,
        ])));
        assert_eq!(id_ml, expected);

        // Canonical framing prevents delimiter ambiguity.
        assert_ne!(key_id_hex("a:b", b"c"), key_id_hex("a", b"b:c"));
    }

    #[test]
    fn incremental_sha384_streaming_matches_oneshot() {
        // FIPS 180-4 empty string SHA-384 KAT.
        let empty = IncrementalSha384::new();
        assert_eq!(
            empty.finalize_hex(),
            "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b"
        );

        let data: Vec<u8> = (0u32..1025).map(|i| ((i * 73 + 19) & 0xff) as u8).collect();
        let test_lens = [0usize, 1, 63, 64, 127, 128, 129, 254, 255, 256, 257, 1025];
        let chunk_sizes = [1usize, 7, 127, 128, 255, 256];

        for &len in &test_lens {
            let slice = &data[..len];
            let expected_bytes = Sha384::digest(slice).to_vec();
            let expected_hex = encode_hex(&expected_bytes);

            for &chunk_size in &chunk_sizes {
                let mut h_hex = IncrementalSha384::new();
                let mut h_bytes = IncrementalSha384::default();
                h_hex.update(&[]);
                h_bytes.update(&[]);
                for chunk in slice.chunks(chunk_size) {
                    h_hex.update(chunk);
                    h_bytes.update(chunk);
                }
                h_hex.update(&[]);
                h_bytes.update(&[]);

                assert_eq!(
                    h_hex.finalize_hex(),
                    expected_hex,
                    "hex mismatch for len={len}, chunk_size={chunk_size}"
                );
                assert_eq!(
                    h_bytes.finalize_bytes(),
                    expected_bytes,
                    "bytes mismatch for len={len}, chunk_size={chunk_size}"
                );
            }
        }
    }
}
