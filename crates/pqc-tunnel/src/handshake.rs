//! Pure-PQC 3-flight authenticated handshake (`ClientHello` -> `ServerHello` ->
//! standalone or piggybacked `ClientFinished`) with bounded `NonceReplayCache`,
//! pinned & TOFU peer authentication policies, and optional PSK binding.

use crate::{
    primitives::{
        AES_GCM_IV_PREFIX_LEN, AES_GCM_KEY_LEN, CLIENT_FINISHED_LEN, CLIENT_HELLO_MAX_LEN,
        CLIENT_HELLO_MIN_LEN, CONFIRM_MAC_LEN, CTX_INITIATOR, CTX_RESPONDER,
        DEFAULT_NONCE_CACHE_CAPACITY, FLAG_INCLUDES_PK, FLAG_REQUEST_PEER_PK, FRAME_DATA,
        FRAME_OVERHEAD, FRAME_REKEY_INIT, FRAME_REKEY_RESP, HANDSHAKE_NONCE_LEN, IdentityKeypair,
        KEY_ID_LEN, LABEL_CLIENT_FINISHED, LABEL_CONFIRM_I, LABEL_CONFIRM_R, LABEL_IV_I2R,
        LABEL_IV_R2I, LABEL_KEY_I2R, LABEL_KEY_R2I, LABEL_REKEY_SECRET, LABEL_SERVER_FINISHED,
        MAX_FAILED_AUTH_PER_EPOCH, MAX_PROLOGUE_LEN, ML_DSA_87_PUBLIC_KEY_LEN,
        ML_DSA_87_SIGNATURE_LEN, ML_KEM_1024_CIPHERTEXT_LEN, ML_KEM_1024_PUBLIC_KEY_LEN,
        ML_KEM_1024_SHARED_KEY_LEN, MSG_CLIENT_FINISHED, MSG_CLIENT_HELLO, MSG_SERVER_HELLO,
        PROTOCOL_VERSION, SERVER_HELLO_MAX_LEN, SERVER_HELLO_MIN_LEN, SHA384_LEN, TunnelError,
        fill_random, format_key_id_hex, format_sas_fingerprint, hmac_sha384, kem_decaps_raw,
        kem_encaps_raw, kem_generate_dk, key_id, ml_dsa_87_verify, sha384,
    },
    session::{EpochKey, FramingMode, Role, SessionInit, TunnelSession},
};
use std::{
    collections::{HashSet, VecDeque},
    fmt,
};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

/// Bounded FIFO replay cache for `ClientHello` 32-byte nonces (`nonce_i`).
///
/// Checked by [`TunnelResponder::accept`] BEFORE verifying `sig_i`, rejecting replayed
/// handshakes in O(1) without spending ML-DSA-87 verification or ML-KEM-1024 CPU.
#[derive(Clone, Debug)]
pub struct NonceReplayCache {
    capacity: usize,
    set: HashSet<[u8; HANDSHAKE_NONCE_LEN]>,
    order: VecDeque<[u8; HANDSHAKE_NONCE_LEN]>,
}

impl Default for NonceReplayCache {
    fn default() -> Self {
        Self::with_default_capacity()
    }
}

impl NonceReplayCache {
    /// Create a bounded replay cache holding at most `capacity.max(1)` nonces.
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            capacity: cap,
            set: HashSet::new(),
            order: VecDeque::new(),
        }
    }

    /// Create a bounded replay cache with [`DEFAULT_NONCE_CACHE_CAPACITY`] (`4096`).
    pub fn with_default_capacity() -> Self {
        Self::new(DEFAULT_NONCE_CACHE_CAPACITY)
    }

    /// Returns `true` if `nonce` is already present in the replay cache.
    pub fn contains(&self, nonce: &[u8; HANDSHAKE_NONCE_LEN]) -> bool {
        self.set.contains(nonce)
    }

    /// Insert `nonce` into the cache. Returns `false` if it was already present,
    /// or `true` if newly inserted (evicting the oldest entry when at capacity).
    pub fn insert(&mut self, nonce: [u8; HANDSHAKE_NONCE_LEN]) -> bool {
        if self.set.contains(&nonce) {
            return false;
        }
        if self.order.len() >= self.capacity
            && let Some(evicted) = self.order.pop_front()
        {
            self.set.remove(&evicted);
        }
        self.set.insert(nonce);
        self.order.push_back(nonce);
        true
    }

    /// Current number of cached nonces.
    pub fn len(&self) -> usize {
        self.set.len()
    }

    /// Returns `true` if the cache is empty.
    pub fn is_empty(&self) -> bool {
        self.set.is_empty()
    }

    /// Maximum number of nonces retained before FIFO eviction.
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// Clear all cached nonces.
    pub fn clear(&mut self) {
        self.set.clear();
        self.order.clear();
    }
}

/// Remote peer authentication policy enforced during the handshake.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PeerAuth {
    /// Full 2592-byte ML-DSA-87 public key is pinned out-of-band.
    /// The peer need only send its 48-byte `key_id` on the wire (~2.6 KiB smaller flight).
    PinnedPublicKey(Vec<u8>),
    /// Only the 48-byte `SHA-384(pk)` key identifier is pinned out-of-band (e.g., CLI `--pin`).
    /// The peer MUST include its 2592-byte public key on the wire, which is verified against
    /// this key ID before verifying the signature.
    PinnedKeyId([u8; KEY_ID_LEN]),
    /// Trust-On-First-Use / unpinned mode (e.g., first-time connect or PSK + SAS confirmation).
    /// The peer MUST include its 2592-byte public key on the wire, verified `SHA-384(pk) == id_kid`.
    Tofu,
}

/// Handshake configuration supplied to [`TunnelInitiator::start`] and [`TunnelResponder::accept`].
#[derive(Clone)]
pub struct TunnelConfig {
    /// Canonical prologue built via [`crate::build_prologue`].
    pub prologue: Vec<u8>,
    /// Ordered stream or unordered 256-packet datagram framing mode.
    pub mode: FramingMode,
    /// Policy for authenticating the remote peer's ML-DSA-87 identity.
    pub peer_auth: PeerAuth,
    /// Include our own 2592-byte ML-DSA-87 public key in our Hello message.
    /// Set `false` in pinned-public-key mode to keep Hello messages compact.
    pub include_local_pk: bool,
    /// Optional Pre-Shared Key mixed into HKDF `ikm = ss_e || psk` (e.g., 48-byte
    /// Argon2id Shared Mount export password PSK). Automatically zeroized on drop.
    pub psk: Option<Zeroizing<Vec<u8>>>,
}

impl fmt::Debug for TunnelConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TunnelConfig")
            .field("prologue_len", &self.prologue.len())
            .field("mode", &self.mode)
            .field("peer_auth", &self.peer_auth)
            .field("include_local_pk", &self.include_local_pk)
            .field("has_psk", &self.psk.is_some())
            .finish()
    }
}

fn validate_config(config: &TunnelConfig) -> Result<(), TunnelError> {
    if config.prologue.is_empty() || config.prologue.len() > MAX_PROLOGUE_LEN {
        return Err(TunnelError::InvalidArgument(
            "prologue must be non-empty and <= 64 KiB",
        ));
    }
    match &config.peer_auth {
        PeerAuth::PinnedPublicKey(pk) => {
            if pk.len() != ML_DSA_87_PUBLIC_KEY_LEN
                || ml_dsa::EncodedVerifyingKey::<ml_dsa::MlDsa87>::try_from(pk.as_slice()).is_err()
            {
                return Err(TunnelError::InvalidArgument(
                    "pinned peer public key must be a valid 2592-byte ML-DSA-87 key",
                ));
            }
        }
        PeerAuth::PinnedKeyId(kid) => {
            if bool::from(kid.ct_eq(&[0u8; KEY_ID_LEN])) {
                return Err(TunnelError::InvalidArgument(
                    "pinned peer key_id must not be all-zeros",
                ));
            }
        }
        PeerAuth::Tofu => {}
    }
    if let Some(psk) = &config.psk
        && psk.is_empty()
    {
        return Err(TunnelError::InvalidArgument(
            "optional PSK must not be empty when Some",
        ));
    }
    Ok(())
}

fn resolve_peer_public_key(
    policy: &PeerAuth,
    wire_id_kid: &[u8; KEY_ID_LEN],
    wire_opt_pk: Option<&[u8]>,
) -> Result<(Vec<u8>, [u8; KEY_ID_LEN]), TunnelError> {
    match policy {
        PeerAuth::PinnedPublicKey(pinned_pk) => {
            let expected_kid = key_id(pinned_pk);
            if !bool::from(wire_id_kid.ct_eq(&expected_kid)) {
                return Err(TunnelError::IdentityMismatch);
            }
            if let Some(opt_pk) = wire_opt_pk
                && !bool::from(opt_pk.ct_eq(pinned_pk.as_slice()))
            {
                return Err(TunnelError::IdentityMismatch);
            }
            Ok((pinned_pk.clone(), expected_kid))
        }
        PeerAuth::PinnedKeyId(expected_kid) => {
            if !bool::from(wire_id_kid.ct_eq(expected_kid)) {
                return Err(TunnelError::IdentityMismatch);
            }
            let Some(opt_pk) = wire_opt_pk else {
                return Err(TunnelError::MissingPeerPublicKey);
            };
            let actual_kid = key_id(opt_pk);
            if !bool::from(actual_kid.ct_eq(expected_kid)) {
                return Err(TunnelError::IdentityMismatch);
            }
            Ok((opt_pk.to_vec(), *expected_kid))
        }
        PeerAuth::Tofu => {
            let Some(opt_pk) = wire_opt_pk else {
                return Err(TunnelError::MissingPeerPublicKey);
            };
            let actual_kid = key_id(opt_pk);
            if !bool::from(actual_kid.ct_eq(wire_id_kid)) {
                return Err(TunnelError::IdentityMismatch);
            }
            Ok((opt_pk.to_vec(), actual_kid))
        }
    }
}

struct HandshakeSecrets {
    k_i2r: Zeroizing<[u8; AES_GCM_KEY_LEN]>,
    iv_i2r: Zeroizing<[u8; AES_GCM_IV_PREFIX_LEN]>,
    k_r2i: Zeroizing<[u8; AES_GCM_KEY_LEN]>,
    iv_r2i: Zeroizing<[u8; AES_GCM_IV_PREFIX_LEN]>,
    confirm_r: [u8; CONFIRM_MAC_LEN],
    confirm_i: Zeroizing<[u8; CONFIRM_MAC_LEN]>,
    rekey_secret_0: Zeroizing<[u8; SHA384_LEN]>,
}

fn derive_handshake_secrets(
    transcript_hash: &[u8; SHA384_LEN],
    ss_e: &Zeroizing<[u8; ML_KEM_1024_SHARED_KEY_LEN]>,
    psk: Option<&[u8]>,
) -> HandshakeSecrets {
    let psk_len = psk.map_or(0, |p| p.len());
    let mut ikm = Zeroizing::new(Vec::with_capacity(ML_KEM_1024_SHARED_KEY_LEN + psk_len));
    ikm.extend_from_slice(&ss_e[..]);
    if let Some(psk_bytes) = psk {
        ikm.extend_from_slice(psk_bytes);
    }

    let prk = Zeroizing::new(pqc_common::hkdf_sha384_extract(transcript_hash, &ikm));
    drop(ikm);

    let epoch0 = 0u32.to_be_bytes();
    let k_i2r = Zeroizing::new(pqc_common::hkdf_sha384_expand_prk::<AES_GCM_KEY_LEN>(
        &prk,
        &[LABEL_KEY_I2R, &epoch0],
    ));
    let iv_i2r = Zeroizing::new(pqc_common::hkdf_sha384_expand_prk::<AES_GCM_IV_PREFIX_LEN>(
        &prk,
        &[LABEL_IV_I2R, &epoch0],
    ));
    let k_r2i = Zeroizing::new(pqc_common::hkdf_sha384_expand_prk::<AES_GCM_KEY_LEN>(
        &prk,
        &[LABEL_KEY_R2I, &epoch0],
    ));
    let iv_r2i = Zeroizing::new(pqc_common::hkdf_sha384_expand_prk::<AES_GCM_IV_PREFIX_LEN>(
        &prk,
        &[LABEL_IV_R2I, &epoch0],
    ));
    let k_confirm_r = Zeroizing::new(pqc_common::hkdf_sha384_expand_prk::<CONFIRM_MAC_LEN>(
        &prk,
        &[LABEL_CONFIRM_R],
    ));
    let k_confirm_i = Zeroizing::new(pqc_common::hkdf_sha384_expand_prk::<CONFIRM_MAC_LEN>(
        &prk,
        &[LABEL_CONFIRM_I],
    ));
    let rekey_secret_0 = Zeroizing::new(pqc_common::hkdf_sha384_expand_prk::<SHA384_LEN>(
        &prk,
        &[LABEL_REKEY_SECRET],
    ));
    drop(prk);

    let server_fin_msg = pqc_common::encode_fields(&[LABEL_SERVER_FINISHED, transcript_hash]);
    let confirm_r = hmac_sha384(&k_confirm_r[..], &server_fin_msg);

    let client_fin_msg = pqc_common::encode_fields(&[LABEL_CLIENT_FINISHED, transcript_hash]);
    let confirm_i = Zeroizing::new(hmac_sha384(&k_confirm_i[..], &client_fin_msg));

    HandshakeSecrets {
        k_i2r,
        iv_i2r,
        k_r2i,
        iv_r2i,
        confirm_r,
        confirm_i,
        rekey_secret_0,
    }
}

struct ParsedClientHello<'a> {
    flags: u8,
    nonce_i: [u8; HANDSHAKE_NONCE_LEN],
    id_kid_i: [u8; KEY_ID_LEN],
    expected_id_kid_r: [u8; KEY_ID_LEN],
    ek_e: &'a [u8],
    opt_id_pk_i: Option<&'a [u8]>,
    sig_i: &'a [u8],
}

fn parse_client_hello(raw: &[u8]) -> Result<ParsedClientHello<'_>, TunnelError> {
    if raw.len() < CLIENT_HELLO_MIN_LEN || raw.len() > CLIENT_HELLO_MAX_LEN {
        return Err(TunnelError::InvalidWireFormat(
            "ClientHello length out of valid bounds",
        ));
    }
    if raw[0] != MSG_CLIENT_HELLO {
        return Err(TunnelError::InvalidWireFormat(
            "expected ClientHello (0x01) message type",
        ));
    }
    if raw[1] != PROTOCOL_VERSION {
        return Err(TunnelError::UnsupportedVersion(raw[1]));
    }
    let flags = raw[2];
    if (flags & !(FLAG_INCLUDES_PK | FLAG_REQUEST_PEER_PK)) != 0 {
        return Err(TunnelError::InvalidWireFormat(
            "ClientHello contains unsupported flag bits",
        ));
    }
    let mut pos = 3usize;
    let nonce_i: [u8; HANDSHAKE_NONCE_LEN] = raw[pos..pos + HANDSHAKE_NONCE_LEN]
        .try_into()
        .expect("bounds checked");
    pos += HANDSHAKE_NONCE_LEN;
    let id_kid_i: [u8; KEY_ID_LEN] = raw[pos..pos + KEY_ID_LEN]
        .try_into()
        .expect("bounds checked");
    pos += KEY_ID_LEN;
    let expected_id_kid_r: [u8; KEY_ID_LEN] = raw[pos..pos + KEY_ID_LEN]
        .try_into()
        .expect("bounds checked");
    pos += KEY_ID_LEN;
    let ek_e = &raw[pos..pos + ML_KEM_1024_PUBLIC_KEY_LEN];
    pos += ML_KEM_1024_PUBLIC_KEY_LEN;
    let opt_pk_len = u16::from_be_bytes([raw[pos], raw[pos + 1]]) as usize;
    pos += 2;

    if opt_pk_len != 0 && opt_pk_len != ML_DSA_87_PUBLIC_KEY_LEN {
        return Err(TunnelError::InvalidWireFormat(
            "ClientHello opt_pk_len must be 0 or 2592",
        ));
    }
    if (flags & FLAG_INCLUDES_PK != 0) != (opt_pk_len == ML_DSA_87_PUBLIC_KEY_LEN) {
        return Err(TunnelError::InvalidWireFormat(
            "ClientHello FLAG_INCLUDES_PK does not match opt_pk_len",
        ));
    }
    let expected_total = pos + opt_pk_len + ML_DSA_87_SIGNATURE_LEN;
    if raw.len() != expected_total {
        return Err(TunnelError::InvalidWireFormat(
            "ClientHello exact length mismatch",
        ));
    }
    let opt_id_pk_i = if opt_pk_len == 0 {
        None
    } else {
        Some(&raw[pos..pos + opt_pk_len])
    };
    pos += opt_pk_len;
    let sig_i = &raw[pos..pos + ML_DSA_87_SIGNATURE_LEN];

    Ok(ParsedClientHello {
        flags,
        nonce_i,
        id_kid_i,
        expected_id_kid_r,
        ek_e,
        opt_id_pk_i,
        sig_i,
    })
}

struct ParsedServerHello<'a> {
    nonce_r: [u8; HANDSHAKE_NONCE_LEN],
    id_kid_r: [u8; KEY_ID_LEN],
    ct_e: &'a [u8],
    opt_id_pk_r: Option<&'a [u8]>,
    confirm_r: [u8; CONFIRM_MAC_LEN],
    sig_r: &'a [u8],
}

fn parse_server_hello(raw: &[u8]) -> Result<ParsedServerHello<'_>, TunnelError> {
    if raw.len() < SERVER_HELLO_MIN_LEN || raw.len() > SERVER_HELLO_MAX_LEN {
        return Err(TunnelError::InvalidWireFormat(
            "ServerHello length out of valid bounds",
        ));
    }
    if raw[0] != MSG_SERVER_HELLO {
        return Err(TunnelError::InvalidWireFormat(
            "expected ServerHello (0x02) message type",
        ));
    }
    if raw[1] != PROTOCOL_VERSION {
        return Err(TunnelError::UnsupportedVersion(raw[1]));
    }
    let flags = raw[2];
    if (flags & !FLAG_INCLUDES_PK) != 0 {
        return Err(TunnelError::InvalidWireFormat(
            "ServerHello contains unsupported flag bits",
        ));
    }
    let mut pos = 3usize;
    let nonce_r: [u8; HANDSHAKE_NONCE_LEN] = raw[pos..pos + HANDSHAKE_NONCE_LEN]
        .try_into()
        .expect("bounds checked");
    pos += HANDSHAKE_NONCE_LEN;
    let id_kid_r: [u8; KEY_ID_LEN] = raw[pos..pos + KEY_ID_LEN]
        .try_into()
        .expect("bounds checked");
    pos += KEY_ID_LEN;
    let ct_e = &raw[pos..pos + ML_KEM_1024_CIPHERTEXT_LEN];
    pos += ML_KEM_1024_CIPHERTEXT_LEN;
    let opt_pk_len = u16::from_be_bytes([raw[pos], raw[pos + 1]]) as usize;
    pos += 2;

    if opt_pk_len != 0 && opt_pk_len != ML_DSA_87_PUBLIC_KEY_LEN {
        return Err(TunnelError::InvalidWireFormat(
            "ServerHello opt_pk_len must be 0 or 2592",
        ));
    }
    if (flags & FLAG_INCLUDES_PK != 0) != (opt_pk_len == ML_DSA_87_PUBLIC_KEY_LEN) {
        return Err(TunnelError::InvalidWireFormat(
            "ServerHello FLAG_INCLUDES_PK does not match opt_pk_len",
        ));
    }
    let expected_total = pos + opt_pk_len + CONFIRM_MAC_LEN + ML_DSA_87_SIGNATURE_LEN;
    if raw.len() != expected_total {
        return Err(TunnelError::InvalidWireFormat(
            "ServerHello exact length mismatch",
        ));
    }
    let opt_id_pk_r = if opt_pk_len == 0 {
        None
    } else {
        Some(&raw[pos..pos + opt_pk_len])
    };
    pos += opt_pk_len;
    let confirm_r: [u8; CONFIRM_MAC_LEN] = raw[pos..pos + CONFIRM_MAC_LEN]
        .try_into()
        .expect("bounds checked");
    pos += CONFIRM_MAC_LEN;
    let sig_r = &raw[pos..pos + ML_DSA_87_SIGNATURE_LEN];

    Ok(ParsedServerHello {
        nonce_r,
        id_kid_r,
        ct_e,
        opt_id_pk_r,
        confirm_r,
        sig_r,
    })
}

fn client_hello_sign_digest(
    prologue: &[u8],
    nonce_i: &[u8; HANDSHAKE_NONCE_LEN],
    id_kid_i: &[u8; KEY_ID_LEN],
    expected_id_kid_r: &[u8; KEY_ID_LEN],
    ek_e: &[u8],
) -> [u8; SHA384_LEN] {
    let encoded = pqc_common::encode_fields(&[
        prologue,
        &[MSG_CLIENT_HELLO],
        nonce_i,
        id_kid_i,
        expected_id_kid_r,
        ek_e,
    ]);
    sha384(&encoded)
}

fn server_hello_transcript_hash(
    prologue: &[u8],
    raw_msg1: &[u8],
    nonce_r: &[u8; HANDSHAKE_NONCE_LEN],
    id_kid_r: &[u8; KEY_ID_LEN],
    ct_e: &[u8],
) -> [u8; SHA384_LEN] {
    let encoded = pqc_common::encode_fields(&[
        prologue,
        raw_msg1,
        &[MSG_SERVER_HELLO],
        nonce_r,
        id_kid_r,
        ct_e,
    ]);
    sha384(&encoded)
}

// ---------------------------------------------------------------------------
// Initiator Handshake State
// ---------------------------------------------------------------------------

/// Initiator state between Flight 1 (`ClientHello`) and Flight 2 (`ServerHello`).
///
/// Ephemeral `ML-KEM-1024` decapsulation key `dk_e` and optional `psk` are zeroized on
/// completion or drop. Consumed by [`TunnelInitiator::finish`] so `dk_e` can never be reused.
pub struct TunnelInitiator {
    config: TunnelConfig,
    raw_msg1: Vec<u8>,
    dk_e: ml_kem::DecapsulationKey1024,
}

impl fmt::Debug for TunnelInitiator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TunnelInitiator")
            .field("config", &self.config)
            .field("raw_msg1_len", &self.raw_msg1.len())
            .finish()
    }
}

impl TunnelInitiator {
    /// Start a 3-flight Pure-PQC tunnel handshake as Initiator, returning
    /// `(TunnelInitiator, client_hello_wire_bytes)`.
    pub fn start(
        local_identity: &IdentityKeypair,
        config: TunnelConfig,
    ) -> Result<(Self, Vec<u8>), TunnelError> {
        validate_config(&config)?;

        let mut nonce_i = [0u8; HANDSHAKE_NONCE_LEN];
        fill_random(&mut nonce_i)?;
        let (dk_e, ek_e) = kem_generate_dk()?;

        let id_kid_i = local_identity.key_id();
        let expected_id_kid_r = match &config.peer_auth {
            PeerAuth::PinnedPublicKey(pk) => key_id(pk),
            PeerAuth::PinnedKeyId(kid) => *kid,
            PeerAuth::Tofu => [0u8; KEY_ID_LEN],
        };

        let digest =
            client_hello_sign_digest(&config.prologue, &nonce_i, &id_kid_i, &expected_id_kid_r, &ek_e);
        let sig_i = local_identity.sign(&digest, CTX_INITIATOR)?;

        let mut flags = 0u8;
        if config.include_local_pk {
            flags |= FLAG_INCLUDES_PK;
        }
        if matches!(config.peer_auth, PeerAuth::PinnedKeyId(_) | PeerAuth::Tofu) {
            flags |= FLAG_REQUEST_PEER_PK;
        }
        let opt_pk_len: u16 = if config.include_local_pk {
            ML_DSA_87_PUBLIC_KEY_LEN as u16
        } else {
            0
        };

        let mut raw_msg1 = Vec::with_capacity(CLIENT_HELLO_MIN_LEN + usize::from(opt_pk_len));
        raw_msg1.push(MSG_CLIENT_HELLO);
        raw_msg1.push(PROTOCOL_VERSION);
        raw_msg1.push(flags);
        raw_msg1.extend_from_slice(&nonce_i);
        raw_msg1.extend_from_slice(&id_kid_i);
        raw_msg1.extend_from_slice(&expected_id_kid_r);
        raw_msg1.extend_from_slice(&ek_e);
        raw_msg1.extend_from_slice(&opt_pk_len.to_be_bytes());
        if config.include_local_pk {
            raw_msg1.extend_from_slice(local_identity.public_key());
        }
        raw_msg1.extend_from_slice(&sig_i);

        let wire = raw_msg1.clone();
        Ok((
            Self {
                config,
                raw_msg1,
                dk_e,
            },
            wire,
        ))
    }

    /// Process Flight 2 (`ServerHello`), verify Responder's ML-DSA-87 signature and
    /// constant-time `confirm_r`, decapsulate `ss_e` and immediately zeroize ephemeral `dk_e`,
    /// and return `(established_session, client_finished_49_bytes)`.
    ///
    /// Flight 3 (`client_finished`) can be sent standalone OR piggybacked onto the first
    /// outbound data frame via [`TunnelSession::seal_with_client_finished`].
    pub fn finish(
        self,
        server_hello: &[u8],
    ) -> Result<(TunnelSession, [u8; CLIENT_FINISHED_LEN]), TunnelError> {
        let parsed = parse_server_hello(server_hello)?;
        let (peer_public_key, peer_key_id) =
            resolve_peer_public_key(&self.config.peer_auth, &parsed.id_kid_r, parsed.opt_id_pk_r)?;

        let transcript_hash = server_hello_transcript_hash(
            &self.config.prologue,
            &self.raw_msg1,
            &parsed.nonce_r,
            &parsed.id_kid_r,
            parsed.ct_e,
        );

        if !ml_dsa_87_verify(
            &peer_public_key,
            &transcript_hash,
            CTX_RESPONDER,
            parsed.sig_r,
        ) {
            return Err(TunnelError::SignatureVerificationFailed);
        }

        // Decapsulate shared secret and immediately drop/zeroize ephemeral `dk_e`.
        let ss_e = kem_decaps_raw(&self.dk_e, parsed.ct_e)?;
        drop(self.dk_e);

        let secrets = derive_handshake_secrets(
            &transcript_hash,
            &ss_e,
            self.config.psk.as_deref().map(Vec::as_slice),
        );
        drop(ss_e);

        if !bool::from(secrets.confirm_r.ct_eq(&parsed.confirm_r)) {
            return Err(TunnelError::KeyConfirmationFailed);
        }

        let mut client_finished = Zeroizing::new([0u8; CLIENT_FINISHED_LEN]);
        client_finished[0] = MSG_CLIENT_FINISHED;
        client_finished[1..].copy_from_slice(&secrets.confirm_i[..]);
        let wire_client_finished = *client_finished;

        let session = TunnelSession::from_init(SessionInit {
            role: Role::Initiator,
            mode: self.config.mode,
            prologue: self.config.prologue,
            transcript_hash,
            peer_public_key,
            peer_key_id,
            send_key: EpochKey {
                epoch: 0,
                key: *secrets.k_i2r,
                iv_prefix: *secrets.iv_i2r,
            },
            recv_key: EpochKey {
                epoch: 0,
                key: *secrets.k_r2i,
                iv_prefix: *secrets.iv_r2i,
            },
            rekey_secret: secrets.rekey_secret_0,
            pending_client_finished: Some(client_finished),
        });

        Ok((session, wire_client_finished))
    }
}

// ---------------------------------------------------------------------------
// Responder Handshake State
// ---------------------------------------------------------------------------

/// Unestablished Responder state between Flight 2 (`ServerHello`) and Flight 3 (`ClientFinished`).
///
/// **Security invariant**: `is_established()` is strictly `false` and `seal()` / `open()`
/// strictly return `Err(TunnelError::NotEstablished)` until `ClientFinished` verifies in
/// constant time via [`TunnelResponder::finish`] or [`TunnelResponder::open_after_client_finished`].
pub struct TunnelResponder {
    pending_session: Option<TunnelSession>,
    expected_confirm_i: Zeroizing<[u8; CONFIRM_MAC_LEN]>,
    transcript_hash: [u8; SHA384_LEN],
    peer_public_key: Vec<u8>,
    peer_key_id: [u8; KEY_ID_LEN],
    failed_attempts: u32,
    completed: bool,
}

impl Drop for TunnelResponder {
    fn drop(&mut self) {
        self.expected_confirm_i.zeroize();
        self.pending_session = None;
    }
}

impl fmt::Debug for TunnelResponder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TunnelResponder")
            .field("peer_key_id", &format_key_id_hex(&self.peer_key_id))
            .field("completed", &self.completed)
            .field("failed_attempts", &self.failed_attempts)
            .finish()
    }
}

impl TunnelResponder {
    /// Process Flight 1 (`ClientHello`) and emit Flight 2 (`ServerHello`).
    ///
    /// Strictly checks `nonce_cache` on `nonce_i` BEFORE verifying `sig_i`, validates the
    /// peer identity policy and optional `expected_id_kid_r`, verifies `sig_i`, encapsulates
    /// a fresh ML-KEM-1024 shared secret, and derives the pending session keys (not usable
    /// for application data until `ClientFinished` verifies in constant time!).
    pub fn accept(
        local_identity: &IdentityKeypair,
        config: TunnelConfig,
        client_hello: &[u8],
        nonce_cache: &mut NonceReplayCache,
    ) -> Result<(Self, Vec<u8>), TunnelError> {
        validate_config(&config)?;
        let parsed = parse_client_hello(client_hello)?;

        // Check bounded NonceReplayCache on `nonce_i` BEFORE verifying ML-DSA-87 `sig_i`.
        if nonce_cache.contains(&parsed.nonce_i) {
            return Err(TunnelError::ReplayDetected);
        }

        // Verify `expected_id_kid_r` (when non-zero) matches our own identity key ID.
        let id_kid_r = local_identity.key_id();
        let is_tofu_target = bool::from(parsed.expected_id_kid_r.ct_eq(&[0u8; KEY_ID_LEN]));
        if !is_tofu_target && !bool::from(parsed.expected_id_kid_r.ct_eq(&id_kid_r)) {
            return Err(TunnelError::IdentityMismatch);
        }

        // Resolve & validate Initiator public key per Responder's policy.
        let (peer_public_key, peer_key_id) =
            resolve_peer_public_key(&config.peer_auth, &parsed.id_kid_i, parsed.opt_id_pk_i)?;

        // Verify Initiator's ML-DSA-87 signature with explicit domain context.
        let msg1_digest = client_hello_sign_digest(
            &config.prologue,
            &parsed.nonce_i,
            &parsed.id_kid_i,
            &parsed.expected_id_kid_r,
            parsed.ek_e,
        );
        if !ml_dsa_87_verify(
            &peer_public_key,
            &msg1_digest,
            CTX_INITIATOR,
            parsed.sig_i,
        ) {
            return Err(TunnelError::SignatureVerificationFailed);
        }

        // Validate and encapsulate to `ek_e` before recording nonce so malformed KEM keys fail cleanly.
        let (ct_e, ss_e) = kem_encaps_raw(parsed.ek_e)?;

        // Record authenticated `nonce_i` in the bounded replay cache.
        let _ = nonce_cache.insert(parsed.nonce_i);

        let mut nonce_r = [0u8; HANDSHAKE_NONCE_LEN];
        fill_random(&mut nonce_r)?;

        let transcript_hash = server_hello_transcript_hash(
            &config.prologue,
            client_hello,
            &nonce_r,
            &id_kid_r,
            &ct_e,
        );
        let sig_r = local_identity.sign(&transcript_hash, CTX_RESPONDER)?;

        let secrets = derive_handshake_secrets(
            &transcript_hash,
            &ss_e,
            config.psk.as_deref().map(Vec::as_slice),
        );
        drop(ss_e);

        let include_r_pk = config.include_local_pk
            || (parsed.flags & FLAG_REQUEST_PEER_PK != 0)
            || is_tofu_target;
        let flags_r = if include_r_pk { FLAG_INCLUDES_PK } else { 0 };
        let opt_pk_len: u16 = if include_r_pk {
            ML_DSA_87_PUBLIC_KEY_LEN as u16
        } else {
            0
        };

        let mut server_hello = Vec::with_capacity(SERVER_HELLO_MIN_LEN + usize::from(opt_pk_len));
        server_hello.push(MSG_SERVER_HELLO);
        server_hello.push(PROTOCOL_VERSION);
        server_hello.push(flags_r);
        server_hello.extend_from_slice(&nonce_r);
        server_hello.extend_from_slice(&id_kid_r);
        server_hello.extend_from_slice(&ct_e);
        server_hello.extend_from_slice(&opt_pk_len.to_be_bytes());
        if include_r_pk {
            server_hello.extend_from_slice(local_identity.public_key());
        }
        server_hello.extend_from_slice(&secrets.confirm_r);
        server_hello.extend_from_slice(&sig_r);

        let pending_session = TunnelSession::from_init(SessionInit {
            role: Role::Responder,
            mode: config.mode,
            prologue: config.prologue,
            transcript_hash,
            peer_public_key: peer_public_key.clone(),
            peer_key_id,
            send_key: EpochKey {
                epoch: 0,
                key: *secrets.k_r2i,
                iv_prefix: *secrets.iv_r2i,
            },
            recv_key: EpochKey {
                epoch: 0,
                key: *secrets.k_i2r,
                iv_prefix: *secrets.iv_i2r,
            },
            rekey_secret: secrets.rekey_secret_0,
            pending_client_finished: None,
        });

        Ok((
            Self {
                pending_session: Some(pending_session),
                expected_confirm_i: secrets.confirm_i,
                transcript_hash,
                peer_public_key,
                peer_key_id,
                failed_attempts: 0,
                completed: false,
            },
            server_hello,
        ))
    }

    /// Always returns `false`: a [`TunnelResponder`] is NOT established until `ClientFinished`
    /// verifies in constant time and yields a [`TunnelSession`].
    pub fn is_established(&self) -> bool {
        false
    }

    /// Always returns `Err(TunnelError::NotEstablished)` — Responder refuses to encrypt
    /// application data before `ClientFinished` verifies.
    pub fn seal(&mut self, _plaintext: &[u8]) -> Result<Vec<u8>, TunnelError> {
        Err(TunnelError::NotEstablished)
    }

    /// Always returns `Err(TunnelError::NotEstablished)` — Responder refuses to decrypt or
    /// accept raw application frames before `ClientFinished` verifies.
    pub fn open(&mut self, _frame: &[u8]) -> Result<Vec<u8>, TunnelError> {
        Err(TunnelError::NotEstablished)
    }

    /// Verified 2592-byte ML-DSA-87 public key of the Initiator.
    pub fn peer_public_key(&self) -> &[u8] {
        &self.peer_public_key
    }

    /// Verified 48-byte `SHA-384(peer_public_key)` key identifier of the Initiator.
    pub fn peer_key_id(&self) -> [u8; KEY_ID_LEN] {
        self.peer_key_id
    }

    /// Verified 96-hex-character SHA-384 key identifier of the Initiator.
    pub fn peer_key_id_hex(&self) -> String {
        format_key_id_hex(&self.peer_key_id)
    }

    /// 48-byte canonical handshake `transcript_hash`.
    pub fn transcript_hash(&self) -> &[u8; SHA384_LEN] {
        &self.transcript_hash
    }

    /// Human-verifiable Short Authentication String (SAS) derived from `transcript_hash`.
    pub fn sas_fingerprint(&self) -> String {
        format_sas_fingerprint(&self.transcript_hash)
    }

    fn verify_confirm_i(&mut self, confirm_slice: &[u8]) -> Result<(), TunnelError> {
        if !bool::from(self.expected_confirm_i[..].ct_eq(confirm_slice)) {
            self.failed_attempts = self.failed_attempts.saturating_add(1);
            if self.failed_attempts >= MAX_FAILED_AUTH_PER_EPOCH {
                self.expected_confirm_i.zeroize();
                self.pending_session = None;
                return Err(TunnelError::FailedAuthLimitExceeded);
            }
            return Err(TunnelError::KeyConfirmationFailed);
        }
        Ok(())
    }

    fn check_ready_for_finish(&self) -> Result<(), TunnelError> {
        if self.completed {
            return Err(TunnelError::AlreadyEstablished);
        }
        if self.failed_attempts >= MAX_FAILED_AUTH_PER_EPOCH || self.pending_session.is_none() {
            return Err(TunnelError::FailedAuthLimitExceeded);
        }
        Ok(())
    }

    /// Complete the handshake by verifying a standalone 49-byte `ClientFinished`
    /// (`[0x03][confirm_i: 48B]`) in constant time, returning the established [`TunnelSession`].
    pub fn finish(&mut self, client_finished: &[u8]) -> Result<TunnelSession, TunnelError> {
        self.check_ready_for_finish()?;
        let Some(&first) = client_finished.first() else {
            return Err(TunnelError::InvalidWireFormat("empty ClientFinished"));
        };
        if matches!(first, FRAME_DATA | FRAME_REKEY_INIT | FRAME_REKEY_RESP) {
            return Err(TunnelError::NotEstablished);
        }
        if first != MSG_CLIENT_FINISHED {
            return Err(TunnelError::InvalidWireFormat(
                "expected ClientFinished (0x03)",
            ));
        }
        if client_finished.len() != CLIENT_FINISHED_LEN {
            return Err(TunnelError::InvalidWireFormat(
                "ClientFinished must be exactly 49 bytes",
            ));
        }
        self.verify_confirm_i(&client_finished[1..CLIENT_FINISHED_LEN])?;

        self.completed = true;
        self.expected_confirm_i.zeroize();
        self.pending_session
            .take()
            .ok_or(TunnelError::AlreadyEstablished)
    }

    /// Complete the handshake and decrypt the piggybacked first application frame in one step:
    /// `[0x03][confirm_i: 48B][0x10][epoch: u32 BE][seq: u64 BE][ciphertext || tag_16B]`.
    ///
    /// Strictly verifies `ClientFinished` in constant time BEFORE attempting AEAD decryption;
    /// rejects bare application data frames (`0x10...`) with `Err(TunnelError::NotEstablished)`.
    pub fn open_after_client_finished(
        &mut self,
        piggybacked: &[u8],
    ) -> Result<(TunnelSession, Vec<u8>), TunnelError> {
        self.check_ready_for_finish()?;
        let Some(&first) = piggybacked.first() else {
            return Err(TunnelError::InvalidWireFormat(
                "empty piggybacked ClientFinished payload",
            ));
        };
        if matches!(first, FRAME_DATA | FRAME_REKEY_INIT | FRAME_REKEY_RESP) {
            return Err(TunnelError::NotEstablished);
        }
        if first != MSG_CLIENT_FINISHED {
            return Err(TunnelError::InvalidWireFormat(
                "expected piggybacked ClientFinished (0x03)",
            ));
        }
        if piggybacked.len() < CLIENT_FINISHED_LEN + FRAME_OVERHEAD {
            return Err(TunnelError::InvalidWireFormat(
                "piggybacked ClientFinished payload truncated",
            ));
        }
        self.verify_confirm_i(&piggybacked[1..CLIENT_FINISHED_LEN])?;

        // Strictly verify the piggybacked frame is `FRAME_DATA` (`0x10`) BEFORE taking or
        // dispatching into `pending_session` so an authenticated control frame (`0x11` / `0x12`)
        // can never mutate epoch or replay state.
        let inner_type = piggybacked[CLIENT_FINISHED_LEN];
        if inner_type != FRAME_DATA {
            return Err(TunnelError::UnexpectedFrameType(inner_type));
        }

        let mut session = self
            .pending_session
            .take()
            .ok_or(TunnelError::AlreadyEstablished)?;
        match session.open_data(&piggybacked[CLIENT_FINISHED_LEN..]) {
            Ok(plaintext) => {
                self.completed = true;
                self.expected_confirm_i.zeroize();
                Ok((session, plaintext))
            }
            Err(err) => {
                if !session.is_established() {
                    self.failed_attempts = MAX_FAILED_AUTH_PER_EPOCH;
                    self.expected_confirm_i.zeroize();
                } else {
                    self.pending_session = Some(session);
                }
                Err(err)
            }
        }
    }
}
