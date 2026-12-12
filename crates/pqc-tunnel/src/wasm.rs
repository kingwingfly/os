//! `#[wasm_bindgen]` browser & Worker bindings for `crates/pqc-tunnel`
//! (`dist/pqc_tunnel_bg.wasm` + `dist/pqc-tunnel.js`).
//!
//! Security invariants:
//! - Every secret input (`identity_seed`, `psk`, `password`, `export_salt`, `dk_seed`, `seed`)
//!   is accepted as an owned `Vec<u8>` or `String` so `wasm-bindgen` transfers linear-memory
//!   buffer ownership to Rust, which immediately wraps it in [`Zeroizing`] BEFORE any fallible
//!   validation and wipes it before deallocation.
//! - Responder handshake acceptance strictly requires a caller-managed [`WasmNonceReplayCache`]
//!   (`accept_with_cache`); there is no cacheless single-use shortcut.
//! - Every secret output (`seed`, `dk_seed`, `ss`, `psk`) is returned strictly as a raw
//!   `Uint8Array` — never as a JS string.

use crate::{
    handshake::{NonceReplayCache, PeerAuth, TunnelConfig, TunnelInitiator, TunnelResponder},
    primitives::{
        FRAME_OVERHEAD, IdentityKeypair, KEY_ID_LEN, ML_DSA_87_PUBLIC_KEY_LEN, TunnelError,
        build_prologue, decode_base64url, derive_export_psk, encode_base64url, format_key_id_hex,
        is_initiator, key_id, ml_dsa_87_generate_keypair, ml_dsa_87_public_from_seed,
        ml_dsa_87_sign, ml_dsa_87_verify, ml_kem_1024_decaps, ml_kem_1024_encaps,
        ml_kem_1024_generate_keypair, ml_kem_1024_public_from_seed,
    },
    session::{FramingMode, ReceivedFrame, TunnelSession},
};
use subtle::ConstantTimeEq;
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

fn to_js_err(err: TunnelError) -> JsValue {
    JsValue::from_str(&err.to_string())
}

fn parse_mode(mode: &str) -> Result<FramingMode, JsValue> {
    match mode {
        "stream" => Ok(FramingMode::Stream),
        "datagram" => Ok(FramingMode::Datagram),
        _ => Err(JsValue::from_str(
            "invalid tunnel framing mode: expected 'stream' or 'datagram'",
        )),
    }
}

fn parse_peer_auth(
    peer_public_key: Option<Vec<u8>>,
    peer_key_id: Option<Vec<u8>>,
) -> Result<PeerAuth, JsValue> {
    match (peer_public_key, peer_key_id) {
        (Some(pk), Some(kid)) => {
            if pk.len() != ML_DSA_87_PUBLIC_KEY_LEN {
                return Err(JsValue::from_str(
                    "peer_public_key must be 2592 bytes (ML-DSA-87)",
                ));
            }
            let kid_arr: [u8; KEY_ID_LEN] = kid
                .try_into()
                .map_err(|_| JsValue::from_str("peer_key_id must be 48 bytes (SHA-384)"))?;
            let derived = key_id(&pk);
            if !bool::from(derived.ct_eq(&kid_arr)) {
                return Err(JsValue::from_str(
                    "peer_public_key SHA-384 does not match peer_key_id",
                ));
            }
            Ok(PeerAuth::PinnedPublicKey(pk))
        }
        (Some(pk), None) => Ok(PeerAuth::PinnedPublicKey(pk)),
        (None, Some(kid)) => {
            let kid_arr: [u8; KEY_ID_LEN] = kid
                .try_into()
                .map_err(|_| JsValue::from_str("peer_key_id must be 48 bytes (SHA-384)"))?;
            Ok(PeerAuth::PinnedKeyId(kid_arr))
        }
        (None, None) => Ok(PeerAuth::Tofu),
    }
}

fn build_config(
    prologue: &[u8],
    mode: &str,
    peer_public_key: Option<Vec<u8>>,
    peer_key_id: Option<Vec<u8>>,
    include_local_pk: bool,
    psk: Option<Zeroizing<Vec<u8>>>,
) -> Result<TunnelConfig, JsValue> {
    Ok(TunnelConfig {
        prologue: prologue.to_vec(),
        mode: parse_mode(mode)?,
        peer_auth: parse_peer_auth(peer_public_key, peer_key_id)?,
        include_local_pk,
        psk,
    })
}

fn set_prop(obj: &js_sys::Object, key: &str, val: JsValue) -> Result<(), JsValue> {
    js_sys::Reflect::set(obj, &JsValue::from_str(key), &val)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Bounded Nonce Replay Cache
// ---------------------------------------------------------------------------

/// Bounded FIFO replay cache for Responder `ClientHello` nonces (`nonce_i`).
#[wasm_bindgen]
pub struct WasmNonceReplayCache {
    inner: NonceReplayCache,
}

#[wasm_bindgen]
impl WasmNonceReplayCache {
    /// Construct a bounded replay cache (`0` selects default capacity `4096`).
    #[wasm_bindgen(constructor)]
    pub fn new(capacity: usize) -> Self {
        let inner = if capacity == 0 {
            NonceReplayCache::with_default_capacity()
        } else {
            NonceReplayCache::new(capacity)
        };
        Self { inner }
    }

    pub fn len(&self) -> usize {
        self.inner.len()
    }

    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    pub fn capacity(&self) -> usize {
        self.inner.capacity()
    }

    pub fn clear(&mut self) {
        self.inner.clear();
    }
}

// ---------------------------------------------------------------------------
// Initiator, Responder, and Established Session Handles
// ---------------------------------------------------------------------------

/// Browser/Worker Initiator handle for Flight 1 (`ClientHello`) -> Flight 2 (`ServerHello`).
#[wasm_bindgen]
pub struct WasmTunnelInitiator {
    inner: Option<TunnelInitiator>,
    client_hello: Vec<u8>,
}

#[wasm_bindgen]
impl WasmTunnelInitiator {
    /// Start a Pure-PQC tunnel handshake as Initiator.
    #[wasm_bindgen(constructor)]
    pub fn new(
        identity_seed: Vec<u8>,
        prologue: &[u8],
        mode: &str,
        peer_public_key: Option<Vec<u8>>,
        peer_key_id: Option<Vec<u8>>,
        include_local_pk: bool,
        psk: Option<Vec<u8>>,
    ) -> Result<WasmTunnelInitiator, JsValue> {
        let identity_seed = Zeroizing::new(identity_seed);
        let psk = psk.map(Zeroizing::new);
        let identity = IdentityKeypair::from_seed_slice(identity_seed.as_slice())
            .map_err(to_js_err)?;
        let config = build_config(
            prologue,
            mode,
            peer_public_key,
            peer_key_id,
            include_local_pk,
            psk,
        )?;
        let (initiator, client_hello) =
            TunnelInitiator::start(&identity, config).map_err(to_js_err)?;
        Ok(Self {
            inner: Some(initiator),
            client_hello,
        })
    }

    /// Return the Flight 1 (`ClientHello`) binary wire bytes.
    pub fn client_hello(&self) -> js_sys::Uint8Array {
        js_sys::Uint8Array::from(self.client_hello.as_slice())
    }

    /// Verify Flight 2 (`ServerHello`), decapsulate and zeroize ephemeral `dk_e`, and
    /// return the established [`WasmTunnelSession`] (carrying pending `ClientFinished`
    /// for standalone `take_client_finished()` or piggybacked `seal_with_client_finished()`).
    pub fn finish(&mut self, server_hello: &[u8]) -> Result<WasmTunnelSession, JsValue> {
        let initiator = self
            .inner
            .take()
            .ok_or_else(|| to_js_err(TunnelError::AlreadyEstablished))?;
        let (session, _cf) = initiator.finish(server_hello).map_err(to_js_err)?;
        Ok(WasmTunnelSession { inner: session })
    }
}

/// Browser/Worker Responder handle for Flight 2 (`ServerHello`) -> Flight 3 (`ClientFinished`).
///
/// Strictly refuses application data (`is_established() == false`) until `ClientFinished`
/// verifies in constant time via `finish()` or `open_after_client_finished()`.
#[wasm_bindgen]
pub struct WasmTunnelResponder {
    inner: TunnelResponder,
    server_hello: Vec<u8>,
}

#[wasm_bindgen]
impl WasmTunnelResponder {
    /// Accept a `ClientHello`, checking and updating a shared bounded [`WasmNonceReplayCache`]
    /// BEFORE verifying the Initiator's ML-DSA-87 signature.
    #[allow(clippy::too_many_arguments)]
    pub fn accept_with_cache(
        identity_seed: Vec<u8>,
        prologue: &[u8],
        mode: &str,
        peer_public_key: Option<Vec<u8>>,
        peer_key_id: Option<Vec<u8>>,
        include_local_pk: bool,
        psk: Option<Vec<u8>>,
        client_hello: &[u8],
        nonce_cache: &mut WasmNonceReplayCache,
    ) -> Result<WasmTunnelResponder, JsValue> {
        let identity_seed = Zeroizing::new(identity_seed);
        let psk = psk.map(Zeroizing::new);
        let identity = IdentityKeypair::from_seed_slice(identity_seed.as_slice())
            .map_err(to_js_err)?;
        let config = build_config(
            prologue,
            mode,
            peer_public_key,
            peer_key_id,
            include_local_pk,
            psk,
        )?;
        let (responder, server_hello) =
            TunnelResponder::accept(&identity, config, client_hello, &mut nonce_cache.inner)
                .map_err(to_js_err)?;
        Ok(Self {
            inner: responder,
            server_hello,
        })
    }

    /// Return the Flight 2 (`ServerHello`) binary wire bytes.
    pub fn server_hello(&self) -> js_sys::Uint8Array {
        js_sys::Uint8Array::from(self.server_hello.as_slice())
    }

    /// Always `false` until `ClientFinished` verifies and returns a [`WasmTunnelSession`].
    pub fn is_established(&self) -> bool {
        self.inner.is_established()
    }

    pub fn peer_public_key(&self) -> js_sys::Uint8Array {
        js_sys::Uint8Array::from(self.inner.peer_public_key())
    }

    pub fn peer_key_id(&self) -> js_sys::Uint8Array {
        js_sys::Uint8Array::from(self.inner.peer_key_id().as_slice())
    }

    pub fn peer_key_id_hex(&self) -> String {
        self.inner.peer_key_id_hex()
    }

    pub fn sas_fingerprint(&self) -> String {
        self.inner.sas_fingerprint()
    }

    /// Always errors (`NotEstablished`) before `ClientFinished`.
    ///
    /// Accepts owned `plaintext: Vec<u8>` wrapped in [`Zeroizing`] so caller plaintext is wiped
    /// from WASM linear memory even on early `NotEstablished` error (H11).
    pub fn seal(&mut self, plaintext: Vec<u8>) -> Result<js_sys::Uint8Array, JsValue> {
        let plaintext = Zeroizing::new(plaintext);
        self.inner
            .seal(plaintext.as_slice())
            .map(|b| js_sys::Uint8Array::from(b.as_slice()))
            .map_err(to_js_err)
    }

    /// Always errors (`NotEstablished`) before `ClientFinished`.
    pub fn open(&mut self, frame: &[u8]) -> Result<JsValue, JsValue> {
        self.inner.open(frame).map_err(to_js_err)?;
        unreachable!("TunnelResponder::open always fails before ClientFinished")
    }

    /// Verify standalone Flight 3 (`ClientFinished`, 49 bytes) in constant time and return
    /// the established [`WasmTunnelSession`].
    pub fn finish(&mut self, client_finished: &[u8]) -> Result<WasmTunnelSession, JsValue> {
        let session = self.inner.finish(client_finished).map_err(to_js_err)?;
        Ok(WasmTunnelSession { inner: session })
    }

    /// Verify piggybacked `ClientFinished || first_frame` in constant time and return
    /// `{ session: WasmTunnelSession, plaintext: Uint8Array }`.
    pub fn open_after_client_finished(&mut self, piggybacked: &[u8]) -> Result<JsValue, JsValue> {
        let (session, plaintext) = self
            .inner
            .open_after_client_finished(piggybacked)
            .map_err(to_js_err)?;
        let plaintext = Zeroizing::new(plaintext);
        let obj = js_sys::Object::new();
        set_prop(&obj, "session", JsValue::from(WasmTunnelSession { inner: session }))?;
        set_prop(
            &obj,
            "plaintext",
            js_sys::Uint8Array::from(plaintext.as_slice()).into(),
        )?;
        Ok(obj.into())
    }
}

/// Established browser/Worker Pure-PQC tunnel session.
#[wasm_bindgen]
pub struct WasmTunnelSession {
    inner: TunnelSession,
}

#[wasm_bindgen]
impl WasmTunnelSession {
    pub fn is_established(&self) -> bool {
        self.inner.is_established()
    }

    pub fn is_initiator(&self) -> bool {
        self.inner.is_initiator()
    }

    pub fn send_epoch(&self) -> u32 {
        self.inner.send_epoch()
    }

    pub fn recv_epoch(&self) -> u32 {
        self.inner.recv_epoch()
    }

    pub fn needs_rekey(&self) -> bool {
        self.inner.needs_rekey()
    }

    pub fn would_exceed_epoch(&self, plaintext_len: usize) -> bool {
        self.inner.would_exceed_epoch(plaintext_len)
    }

    pub fn has_pending_rekey(&self) -> bool {
        self.inner.has_pending_rekey()
    }

    pub fn sas_fingerprint(&self) -> String {
        self.inner.sas_fingerprint()
    }

    pub fn peer_public_key(&self) -> js_sys::Uint8Array {
        js_sys::Uint8Array::from(self.inner.peer_public_key())
    }

    pub fn peer_key_id(&self) -> js_sys::Uint8Array {
        js_sys::Uint8Array::from(self.inner.peer_key_id().as_slice())
    }

    pub fn peer_key_id_hex(&self) -> String {
        self.inner.peer_key_id_hex()
    }

    /// Non-destructively peek at pending 49-byte `ClientFinished` (Initiator only).
    pub fn client_finished(&self) -> Option<js_sys::Uint8Array> {
        self.inner
            .client_finished()
            .map(|cf| js_sys::Uint8Array::from(cf.as_slice()))
    }

    /// Consume and return the 49-byte `ClientFinished` message once (for standalone Flight 3).
    pub fn take_client_finished(&mut self) -> Option<js_sys::Uint8Array> {
        self.inner
            .take_client_finished()
            .map(|cf| js_sys::Uint8Array::from(cf.as_slice()))
    }

    /// Encrypt application `plaintext` into a `FRAME_DATA` (`0x10`) wire frame.
    ///
    /// Takes owned `plaintext: Vec<u8>` wrapped in [`Zeroizing`] so WASM linear-memory plaintext
    /// is zeroized before deallocation (H11).
    pub fn seal(&mut self, plaintext: Vec<u8>) -> Result<js_sys::Uint8Array, JsValue> {
        let plaintext = Zeroizing::new(plaintext);
        let frame = self.inner.seal(plaintext.as_slice()).map_err(to_js_err)?;
        Ok(js_sys::Uint8Array::from(frame.as_slice()))
    }

    /// Piggyback `ClientFinished` onto the first outbound `FRAME_DATA` frame.
    ///
    /// Takes owned `plaintext: Vec<u8>` wrapped in [`Zeroizing`] so WASM linear-memory plaintext
    /// is zeroized before deallocation (H11).
    pub fn seal_with_client_finished(
        &mut self,
        plaintext: Vec<u8>,
    ) -> Result<js_sys::Uint8Array, JsValue> {
        let plaintext = Zeroizing::new(plaintext);
        let combined = self
            .inner
            .seal_with_client_finished(plaintext.as_slice())
            .map_err(to_js_err)?;
        Ok(js_sys::Uint8Array::from(combined.as_slice()))
    }

    /// Decrypt and authenticate an inbound wire frame (`Data`, `RekeyInit`, or `RekeyResp`).
    ///
    /// Returns a JS object discriminated by `kind`:
    /// - `{ kind: "data", plaintext: Uint8Array }`
    /// - `{ kind: "rekey_response", new_epoch: number, response_frame: Uint8Array }`
    /// - `{ kind: "rekey_completed", new_epoch: number }`
    /// - `{ kind: "rekey_ignored" }`
    pub fn open(&mut self, frame: &[u8]) -> Result<JsValue, JsValue> {
        let obj = js_sys::Object::new();
        match self.inner.open(frame).map_err(to_js_err)? {
            ReceivedFrame::Data(pt) => {
                let pt = Zeroizing::new(pt);
                set_prop(&obj, "kind", JsValue::from_str("data"))?;
                set_prop(
                    &obj,
                    "plaintext",
                    js_sys::Uint8Array::from(pt.as_slice()).into(),
                )?;
            }
            ReceivedFrame::RekeyResponse {
                new_epoch,
                response_frame,
            } => {
                set_prop(&obj, "kind", JsValue::from_str("rekey_response"))?;
                set_prop(&obj, "new_epoch", JsValue::from_f64(f64::from(new_epoch)))?;
                set_prop(
                    &obj,
                    "response_frame",
                    js_sys::Uint8Array::from(response_frame.as_slice()).into(),
                )?;
            }
            ReceivedFrame::RekeyCompleted { new_epoch } => {
                set_prop(&obj, "kind", JsValue::from_str("rekey_completed"))?;
                set_prop(&obj, "new_epoch", JsValue::from_f64(f64::from(new_epoch)))?;
            }
            ReceivedFrame::RekeyIgnored => {
                set_prop(&obj, "kind", JsValue::from_str("rekey_ignored"))?;
            }
        }
        Ok(obj.into())
    }

    /// Initiate a fresh ephemeral ML-KEM-1024 PCS rekey, returning the encrypted `RekeyInit` frame.
    pub fn initiate_rekey(&mut self) -> Result<js_sys::Uint8Array, JsValue> {
        let frame = self.inner.initiate_rekey().map_err(to_js_err)?;
        Ok(js_sys::Uint8Array::from(frame.as_slice()))
    }

    /// Re-seal the pending `RekeyInit` (`ek_new`) under a fresh monotonic nonce (`datagram` mode),
    /// returning `undefined` when no rekey is awaiting `RekeyResp`.
    pub fn retransmit_rekey(&mut self) -> Result<Option<js_sys::Uint8Array>, JsValue> {
        self.inner
            .retransmit_rekey()
            .map(|opt| opt.map(|frame| js_sys::Uint8Array::from(frame.as_slice())))
            .map_err(to_js_err)
    }

    /// Cancel an in-flight PCS rekey and immediately zeroize its ephemeral decapsulation key.
    pub fn cancel_pending_rekey(&mut self) {
        self.inner.cancel_pending_rekey();
    }

    /// Explicitly close the session and zeroize all keys immediately without waiting for JS GC.
    pub fn close(&mut self) {
        self.inner.close();
    }
}

// ---------------------------------------------------------------------------
// Tunnel Helper Exports
// ---------------------------------------------------------------------------

/// Constant per-frame overhead in bytes (`29`).
#[wasm_bindgen]
pub fn wasm_frame_overhead() -> usize {
    FRAME_OVERHEAD
}

/// Build the canonical length-prefixed handshake prologue.
#[wasm_bindgen]
pub fn wasm_build_prologue(
    channel_kind: &str,
    channel_id: &str,
    relay_session_nonce: &[u8],
    initiator_id: &str,
    responder_id: &str,
) -> js_sys::Uint8Array {
    let prologue = build_prologue(
        channel_kind,
        channel_id,
        relay_session_nonce,
        initiator_id,
        responder_id,
    );
    js_sys::Uint8Array::from(prologue.as_slice())
}

/// Deterministic glare tie-break: `true` if `local_id < remote_id`; throws on empty/equal IDs.
#[wasm_bindgen]
pub fn wasm_is_initiator(local_id: &str, remote_id: &str) -> Result<bool, JsValue> {
    is_initiator(local_id, remote_id).map_err(to_js_err)
}

/// Derive a 48-byte Argon2id (`m=65536 KiB, t=3, p=1`) export password PSK as `Uint8Array(48)`.
///
/// Takes owned `password: String` and `export_salt: Vec<u8>` so `wasm-bindgen` transfers
/// linear-memory buffers into Rust where both are wrapped in [`Zeroizing`] before validation.
#[wasm_bindgen]
pub fn wasm_derive_export_psk(
    password: String,
    export_salt: Vec<u8>,
) -> Result<js_sys::Uint8Array, JsValue> {
    let password = Zeroizing::new(password);
    let export_salt = Zeroizing::new(export_salt);
    let psk = derive_export_psk(password.as_str(), export_salt.as_slice()).map_err(to_js_err)?;
    Ok(js_sys::Uint8Array::from(psk.as_slice()))
}

/// Generate a fresh ML-DSA-87 identity keypair:
/// `{ seed: Uint8Array(32), public_key: Uint8Array(2592), key_id: Uint8Array(48), key_id_hex: string }`.
#[wasm_bindgen]
pub fn wasm_generate_identity_keypair() -> Result<JsValue, JsValue> {
    let id = IdentityKeypair::generate().map_err(to_js_err)?;
    let obj = js_sys::Object::new();
    set_prop(&obj, "seed", js_sys::Uint8Array::from(id.seed().as_slice()).into())?;
    set_prop(
        &obj,
        "public_key",
        js_sys::Uint8Array::from(id.public_key()).into(),
    )?;
    set_prop(
        &obj,
        "key_id",
        js_sys::Uint8Array::from(id.key_id().as_slice()).into(),
    )?;
    set_prop(&obj, "key_id_hex", JsValue::from_str(&id.key_id_hex()))?;
    Ok(obj.into())
}

/// Expand a 32-byte ML-DSA-87 seed into `{ public_key: Uint8Array(2592), key_id: Uint8Array(48), key_id_hex: string }`.
#[wasm_bindgen]
pub fn wasm_identity_from_seed(seed: Vec<u8>) -> Result<JsValue, JsValue> {
    let seed = Zeroizing::new(seed);
    let id = IdentityKeypair::from_seed_slice(seed.as_slice()).map_err(to_js_err)?;
    let obj = js_sys::Object::new();
    set_prop(
        &obj,
        "public_key",
        js_sys::Uint8Array::from(id.public_key()).into(),
    )?;
    set_prop(
        &obj,
        "key_id",
        js_sys::Uint8Array::from(id.key_id().as_slice()).into(),
    )?;
    set_prop(&obj, "key_id_hex", JsValue::from_str(&id.key_id_hex()))?;
    Ok(obj.into())
}

/// Compute the 48-byte `SHA-384(pk)` identity key ID from a 2592-byte ML-DSA-87 public key.
#[wasm_bindgen]
pub fn wasm_identity_key_id(public_key: &[u8]) -> Result<js_sys::Uint8Array, JsValue> {
    if public_key.len() != ML_DSA_87_PUBLIC_KEY_LEN {
        return Err(JsValue::from_str(
            "ML-DSA-87 public key must be exactly 2592 bytes",
        ));
    }
    let kid = key_id(public_key);
    Ok(js_sys::Uint8Array::from(kid.as_slice()))
}

/// Maximum input length accepted by [`wasm_decode_base64url`] (16 MiB encoded, M13 DoS guard).
const MAX_WASM_B64URL_INPUT_LEN: usize = 16 * 1024 * 1024;

/// Encode bytes as canonical unpadded base64url.
#[wasm_bindgen]
pub fn wasm_encode_base64url(bytes: &[u8]) -> String {
    encode_base64url(bytes)
}

/// Decode canonical unpadded base64url into `Uint8Array`.
#[wasm_bindgen]
pub fn wasm_decode_base64url(input: &str) -> Result<js_sys::Uint8Array, JsValue> {
    if input.len() > MAX_WASM_B64URL_INPUT_LEN {
        return Err(JsValue::from_str("base64url input exceeds maximum length"));
    }
    let raw = Zeroizing::new(decode_base64url(input).map_err(to_js_err)?);
    Ok(js_sys::Uint8Array::from(raw.as_slice()))
}

// ---------------------------------------------------------------------------
// Standalone ML-KEM-1024 & ML-DSA-87 Helpers (for Live Audio SFrame E2EE)
// ---------------------------------------------------------------------------

/// Generate a fresh ML-KEM-1024 keypair: `{ dk_seed: Uint8Array(64), ek: Uint8Array(1568) }`.
#[wasm_bindgen(js_name = ml_kem_1024_generate_keypair)]
pub fn wasm_ml_kem_1024_generate_keypair() -> Result<JsValue, JsValue> {
    let (dk_seed, ek) = ml_kem_1024_generate_keypair().map_err(to_js_err)?;
    let obj = js_sys::Object::new();
    set_prop(
        &obj,
        "dk_seed",
        js_sys::Uint8Array::from(dk_seed.as_slice()).into(),
    )?;
    set_prop(&obj, "ek", js_sys::Uint8Array::from(ek.as_slice()).into())?;
    Ok(obj.into())
}

/// Derive the 1568-byte ML-KEM-1024 encapsulation key from a 64-byte `(d, z)` seed.
#[wasm_bindgen(js_name = ml_kem_1024_public_from_seed)]
pub fn wasm_ml_kem_1024_public_from_seed(dk_seed: Vec<u8>) -> Result<js_sys::Uint8Array, JsValue> {
    let dk_seed = Zeroizing::new(dk_seed);
    let ek = ml_kem_1024_public_from_seed(dk_seed.as_slice()).map_err(to_js_err)?;
    Ok(js_sys::Uint8Array::from(ek.as_slice()))
}

/// Encapsulate a fresh 32-byte shared secret to a 1568-byte ML-KEM-1024 encapsulation key:
/// `{ ct: Uint8Array(1568), ss: Uint8Array(32) }`.
#[wasm_bindgen(js_name = ml_kem_1024_encaps)]
pub fn wasm_ml_kem_1024_encaps(ek: &[u8]) -> Result<JsValue, JsValue> {
    let (ct, ss) = ml_kem_1024_encaps(ek).map_err(to_js_err)?;
    let obj = js_sys::Object::new();
    set_prop(&obj, "ct", js_sys::Uint8Array::from(ct.as_slice()).into())?;
    set_prop(&obj, "ss", js_sys::Uint8Array::from(ss.as_slice()).into())?;
    Ok(obj.into())
}

/// Decapsulate a 1568-byte ML-KEM-1024 ciphertext with a 64-byte `(d, z)` seed -> `Uint8Array(32)`.
#[wasm_bindgen(js_name = ml_kem_1024_decaps)]
pub fn wasm_ml_kem_1024_decaps(
    dk_seed: Vec<u8>,
    ct: &[u8],
) -> Result<js_sys::Uint8Array, JsValue> {
    let dk_seed = Zeroizing::new(dk_seed);
    let ss = ml_kem_1024_decaps(dk_seed.as_slice(), ct).map_err(to_js_err)?;
    Ok(js_sys::Uint8Array::from(ss.as_slice()))
}

/// Generate a fresh ML-DSA-87 keypair:
/// `{ seed: Uint8Array(32), pk: Uint8Array(2592), key_id: Uint8Array(48), key_id_hex: string }`.
#[wasm_bindgen(js_name = ml_dsa_87_generate_keypair)]
pub fn wasm_ml_dsa_87_generate_keypair() -> Result<JsValue, JsValue> {
    let (seed, pk) = ml_dsa_87_generate_keypair().map_err(to_js_err)?;
    let kid = key_id(&pk);
    let obj = js_sys::Object::new();
    set_prop(&obj, "seed", js_sys::Uint8Array::from(seed.as_slice()).into())?;
    set_prop(&obj, "pk", js_sys::Uint8Array::from(pk.as_slice()).into())?;
    set_prop(&obj, "key_id", js_sys::Uint8Array::from(kid.as_slice()).into())?;
    set_prop(&obj, "key_id_hex", JsValue::from_str(&format_key_id_hex(&kid)))?;
    Ok(obj.into())
}

/// Derive the 2592-byte ML-DSA-87 public key from a 32-byte seed.
#[wasm_bindgen(js_name = ml_dsa_87_public_from_seed)]
pub fn wasm_ml_dsa_87_public_from_seed(seed: Vec<u8>) -> Result<js_sys::Uint8Array, JsValue> {
    let seed = Zeroizing::new(seed);
    let pk = ml_dsa_87_public_from_seed(seed.as_slice()).map_err(to_js_err)?;
    Ok(js_sys::Uint8Array::from(pk.as_slice()))
}

/// Sign `msg` deterministically under ML-DSA-87 with explicit FIPS 204 context `ctx` -> `Uint8Array(4627)`.
#[wasm_bindgen(js_name = ml_dsa_87_sign)]
pub fn wasm_ml_dsa_87_sign(
    seed: Vec<u8>,
    msg: &[u8],
    ctx: &[u8],
) -> Result<js_sys::Uint8Array, JsValue> {
    let seed = Zeroizing::new(seed);
    let sig = ml_dsa_87_sign(seed.as_slice(), msg, ctx).map_err(to_js_err)?;
    Ok(js_sys::Uint8Array::from(sig.as_slice()))
}

/// Verify an ML-DSA-87 signature with explicit FIPS 204 context `ctx`.
#[wasm_bindgen(js_name = ml_dsa_87_verify)]
pub fn wasm_ml_dsa_87_verify(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    ml_dsa_87_verify(pk, msg, ctx, sig)
}
