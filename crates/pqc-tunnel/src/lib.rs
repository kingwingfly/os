#![forbid(unsafe_code)]

//! Pure-PQC (CNSA 2.0) Authenticated Tunnel v2 (`ML-KEM-1024` + `ML-DSA-87` +
//! `HKDF-SHA-384` + `HMAC-SHA-384` + `AES-256-GCM`).
//!
//! Shared identically across native (`os-native`) and lazily loaded browser/Worker WASM
//! (`dist/pqc_tunnel_bg.wasm` + `dist/pqc-tunnel.js`, keeping `client_kernel_bg.wasm`
//! untouched and well under Cloudflare's 25 MiB cap).
//!
//! Security invariants:
//! - `#![forbid(unsafe_code)]` across the entire crate.
//! - Zero classical ECC anywhere in the protocol or dependency graph.
//! - Zero RNG calls at module initialization / global scope (`workerd` / WASM safe).
//! - Explicit FIPS 204 ML-DSA-87 context strings (`expanded_key().sign_deterministic` /
//!   `verify_with_context`) — never `signature::Signer`/`Verifier` traits.
//! - Strict canonical binary length checks BEFORE heap allocation.
//! - Responder checks bounded [`NonceReplayCache`] on `nonce_i` BEFORE verifying `sig_i`
//!   and refuses to expose `is_established()` or decrypt application data until
//!   `ClientFinished` verifies in constant time.
//! - Replay windows (ordered stream & 256-packet datagram bitmap) update strictly AFTER
//!   AES-256-GCM tag verification succeeds; 64 failed auth attempts fail-closed and zeroize.

mod handshake;
mod primitives;
mod session;
#[cfg(feature = "wasm")]
mod wasm;
#[cfg(test)]
mod tests;

pub use handshake::{NonceReplayCache, PeerAuth, TunnelConfig, TunnelInitiator, TunnelResponder};
pub use primitives::{
    AES_GCM_IV_PREFIX_LEN, AES_GCM_KEY_LEN, AES_GCM_NONCE_LEN, AES_GCM_TAG_LEN,
    CLIENT_FINISHED_LEN, CLIENT_HELLO_MAX_LEN, CLIENT_HELLO_MIN_LEN, CONFIRM_MAC_LEN,
    CTX_INITIATOR, CTX_RESPONDER, DATAGRAM_REPLAY_WINDOW, DEFAULT_NONCE_CACHE_CAPACITY, DIR_I2R,
    DIR_R2I, EXPORT_PSK_LEN, EXPORT_PSK_M_KIB, EXPORT_PSK_MAX_SALT_LEN, EXPORT_PSK_MIN_SALT_LEN,
    EXPORT_PSK_P, EXPORT_PSK_T, FLAG_INCLUDES_PK, FLAG_REQUEST_PEER_PK, FRAME_DATA,
    FRAME_HEADER_LEN, FRAME_OVERHEAD, FRAME_REKEY_INIT, FRAME_REKEY_RESP, HANDSHAKE_NONCE_LEN,
    IdentityKeypair, KEY_ID_LEN, LABEL_CLIENT_FINISHED, LABEL_CONFIRM_I, LABEL_CONFIRM_R,
    LABEL_IV_I2R, LABEL_IV_R2I, LABEL_KEY_I2R, LABEL_KEY_R2I, LABEL_REKEY_SECRET, LABEL_SAS,
    LABEL_SERVER_FINISHED, MAX_BYTES_PER_EPOCH, MAX_FAILED_AUTH_PER_EPOCH, MAX_FRAME_PLAINTEXT_LEN,
    MAX_ML_DSA_CONTEXT_LEN, MAX_PROLOGUE_LEN, MAX_RECORDS_PER_EPOCH, ML_DSA_87_PUBLIC_KEY_LEN,
    ML_DSA_87_SEED_LEN, ML_DSA_87_SIGNATURE_LEN, ML_KEM_1024_CIPHERTEXT_LEN,
    ML_KEM_1024_PUBLIC_KEY_LEN, ML_KEM_1024_SEED_LEN, ML_KEM_1024_SHARED_KEY_LEN,
    MSG_CLIENT_FINISHED, MSG_CLIENT_HELLO, MSG_SERVER_HELLO, PROLOGUE_DOMAIN, PROTOCOL_VERSION,
    SERVER_HELLO_MAX_LEN, SERVER_HELLO_MIN_LEN, SHA384_LEN, TunnelError, build_prologue,
    decode_base64url, decode_base64url_bounded, derive_export_psk, encode_base64url,
    encode_hex_lower, format_key_id_hex, format_sas_fingerprint, is_initiator, key_id,
    ml_dsa_87_generate_keypair, ml_dsa_87_public_from_seed, ml_dsa_87_sign, ml_dsa_87_verify,
    ml_kem_1024_decaps, ml_kem_1024_encaps, ml_kem_1024_generate_keypair,
    ml_kem_1024_public_from_seed, parse_key_id_hex, sha384,
};
#[cfg(any(test, feature = "fast-test-kdf"))]
pub use primitives::derive_export_psk_fast_for_test;
pub use session::{
    FramingMode, MAX_CONTROL_BYTES_PER_EPOCH, MAX_CONTROL_RECORDS_PER_EPOCH,
    REKEY_CONTROL_FRAME_LEN, REKEY_CONTROL_PAYLOAD_LEN, REKEY_SOFT_BYTES_THRESHOLD,
    REKEY_SOFT_RECORDS_THRESHOLD, ReceivedFrame, Role, TunnelSession,
};
#[cfg(feature = "wasm")]
pub use wasm::*;
