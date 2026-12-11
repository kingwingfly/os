//! Re-exports `os_kernel::homed` and `os_kernel::accounts` `homed`/local-bootstrap helpers.

pub use os_kernel::accounts::{
    authenticate_local_bootstrap_at, validate_argon2id_phc, verify_argon2id_phc,
};
pub use os_kernel::homed::*;

/// Compute lowercase 96-hex `key_id_hex("ml-dsa-87", pk)` matching `pqc_verify::key_id_hex`.
pub fn ml_dsa_87_key_id_hex(pubkey: &[u8]) -> String {
    use sha2::{Digest as _, Sha384};
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let framed = pqc_common::encode_fields(&[
        abi::homed::HOMED_SIG_ALG_ML_DSA_87.as_bytes(),
        pubkey,
    ]);
    let digest = Sha384::digest(&framed);
    let mut out = String::with_capacity(digest.len() * 2);
    for &b in &digest {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}
