//! Established Pure-PQC tunnel data framing (ordered stream & unordered 256-packet
//! datagram modes), per-epoch key limits, fail-closed auth accounting, and fresh
//! ephemeral ML-KEM-1024 Post-Compromise Security (PCS) rekeying.

use crate::primitives::{
    AES_GCM_IV_PREFIX_LEN, AES_GCM_KEY_LEN, AES_GCM_NONCE_LEN, CLIENT_FINISHED_LEN, DIR_I2R,
    DIR_R2I, FRAME_DATA, FRAME_HEADER_LEN, FRAME_OVERHEAD, FRAME_REKEY_INIT, FRAME_REKEY_RESP,
    KEY_ID_LEN, LABEL_IV_I2R, LABEL_IV_R2I, LABEL_KEY_I2R, LABEL_KEY_R2I, MAX_BYTES_PER_EPOCH,
    MAX_FAILED_AUTH_PER_EPOCH, MAX_FRAME_PLAINTEXT_LEN, MAX_RECORDS_PER_EPOCH,
    ML_KEM_1024_CIPHERTEXT_LEN, ML_KEM_1024_PUBLIC_KEY_LEN, SHA384_LEN, TunnelError,
    format_key_id_hex, format_sas_fingerprint, kem_decaps_raw, kem_encaps_raw, kem_generate_dk,
};
use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Reserved sequence headroom beyond `MAX_RECORDS_PER_EPOCH` strictly for encrypted PCS
/// rekey control frames (`0x11` / `0x12`), ensuring peers can still rotate keys right at
/// the application data record limit without ever reusing a nonce.
const CONTROL_FRAME_HEADROOM: u64 = 16;

/// Endpoint role within an established tunnel session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Initiator,
    Responder,
}

/// Transport delivery semantics enforced by a [`TunnelSession`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FramingMode {
    /// Strictly monotonic ordered stream (`seq == expected_recv_seq`).
    /// Used by Shared Mounts and Native Seat Server/CLI.
    Stream,
    /// Unordered datagram with a 256-packet sliding anti-replay window updated strictly
    /// after AEAD tag verification succeeds. Used by Tenant L3 Overlay.
    Datagram,
}

/// Decoded output of [`TunnelSession::open`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReceivedFrame {
    /// Decrypted application payload from a `FRAME_DATA` (`0x10`) frame.
    Data(Vec<u8>),
    /// Peer initiated a PCS rekey (`0x11`). The caller MUST send `response_frame` (`0x12`)
    /// back to the peer; this endpoint's send epoch has rotated to `new_epoch` while
    /// retaining `new_epoch - 1` in the 2-epoch receive window.
    RekeyResponse {
        new_epoch: u32,
        response_frame: Vec<u8>,
    },
    /// Peer completed our PCS rekey (`0x12`). Both endpoints now send on `new_epoch` while
    /// retaining `new_epoch - 1` in the 2-epoch receive window.
    RekeyCompleted { new_epoch: u32 },
    /// Concurrent rekey glare resolved deterministically: the Initiator ignored the
    /// Responder's simultaneous `RekeyInit` while waiting for `RekeyResp` to its own.
    RekeyIgnored,
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub(crate) struct EpochKey {
    pub(crate) epoch: u32,
    pub(crate) key: [u8; AES_GCM_KEY_LEN],
    pub(crate) iv_prefix: [u8; AES_GCM_IV_PREFIX_LEN],
}

/// 256-packet sliding anti-replay bitmap for unordered datagram delivery.
#[derive(Clone, Debug, Default)]
struct ReplayWindow {
    initialized: bool,
    highest_seq: u64,
    /// Bit `delta = highest_seq - seq` (`0 <= delta < 256`) lives at
    /// `bitmap[delta / 64] & (1u64 << (delta % 64))`.
    bitmap: [u64; 4],
}

impl ReplayWindow {
    /// Read-only replay check executed BEFORE AEAD decryption. Never mutates state.
    fn check(&self, seq: u64) -> Result<(), TunnelError> {
        if !self.initialized || seq > self.highest_seq {
            return Ok(());
        }
        let delta = self.highest_seq - seq;
        if delta >= 256 {
            return Err(TunnelError::ReplayDetected);
        }
        let word = (delta / 64) as usize;
        let bit = (delta % 64) as u32;
        if (self.bitmap[word] & (1u64 << bit)) != 0 {
            return Err(TunnelError::ReplayDetected);
        }
        Ok(())
    }

    /// Record `seq` as accepted. MUST ONLY be called AFTER AEAD tag verification succeeds.
    fn accept(&mut self, seq: u64) {
        if !self.initialized {
            self.initialized = true;
            self.highest_seq = seq;
            self.bitmap = [1, 0, 0, 0];
            return;
        }
        if seq > self.highest_seq {
            let shift = seq - self.highest_seq;
            if shift >= 256 {
                self.bitmap = [1, 0, 0, 0];
            } else {
                let mut next = [0u64; 4];
                let ws = (shift / 64) as usize;
                let bs = (shift % 64) as u32;
                for i in 0..4 {
                    if i + ws < 4 {
                        next[i + ws] |= self.bitmap[i] << bs;
                    }
                    if bs != 0 && i + ws + 1 < 4 {
                        next[i + ws + 1] |= self.bitmap[i] >> (64 - bs);
                    }
                }
                next[0] |= 1;
                self.bitmap = next;
            }
            self.highest_seq = seq;
        } else {
            let delta = self.highest_seq - seq;
            debug_assert!(delta < 256);
            self.bitmap[(delta / 64) as usize] |= 1u64 << (delta % 64);
        }
    }
}

struct SendEpochState {
    key: EpochKey,
    next_seq: u64,
    data_records_sent: u64,
    data_bytes_sent: u64,
}

impl SendEpochState {
    fn new(key: EpochKey) -> Self {
        Self {
            key,
            next_seq: 0,
            data_records_sent: 0,
            data_bytes_sent: 0,
        }
    }
}

struct RecvEpochState {
    key: EpochKey,
    expected_stream_seq: u64,
    replay_window: ReplayWindow,
    data_records_recv: u64,
    data_bytes_recv: u64,
    failed_auth: u32,
}

impl RecvEpochState {
    fn new(key: EpochKey) -> Self {
        Self {
            key,
            expected_stream_seq: 0,
            replay_window: ReplayWindow::default(),
            data_records_recv: 0,
            data_bytes_recv: 0,
            failed_auth: 0,
        }
    }
}

struct PendingRekey {
    base_epoch: u32,
    dk_new: ml_kem::DecapsulationKey1024,
}

pub(crate) struct SessionInit {
    pub(crate) role: Role,
    pub(crate) mode: FramingMode,
    pub(crate) prologue: Vec<u8>,
    pub(crate) transcript_hash: [u8; SHA384_LEN],
    pub(crate) peer_public_key: Vec<u8>,
    pub(crate) peer_key_id: [u8; KEY_ID_LEN],
    pub(crate) send_key: EpochKey,
    pub(crate) recv_key: EpochKey,
    pub(crate) rekey_secret: Zeroizing<[u8; SHA384_LEN]>,
    pub(crate) pending_client_finished: Option<Zeroizing<[u8; CLIENT_FINISHED_LEN]>>,
}

/// Established Pure-PQC authenticated tunnel session (`AES-256-GCM`, `HKDF-SHA-384`,
/// fresh ephemeral `ML-KEM-1024` PCS rekeying).
///
/// All active and previous epoch keys, `rekey_secret`, and any pending ephemeral
/// `ML-KEM-1024` decapsulation key are automatically zeroized on rotation, explicit
/// [`TunnelSession::close`], fail-closed auth exhaustion, and [`Drop`].
pub struct TunnelSession {
    role: Role,
    mode: FramingMode,
    prologue: Vec<u8>,
    transcript_hash: [u8; SHA384_LEN],
    peer_public_key: Vec<u8>,
    peer_key_id: [u8; KEY_ID_LEN],
    send: SendEpochState,
    curr_recv: RecvEpochState,
    prev_recv: Option<RecvEpochState>,
    rekey_secret: Zeroizing<[u8; SHA384_LEN]>,
    pending_rekey: Option<PendingRekey>,
    pending_client_finished: Option<Zeroizing<[u8; CLIENT_FINISHED_LEN]>>,
    closed: bool,
    failed_auth_closed: bool,
}

impl Drop for TunnelSession {
    fn drop(&mut self) {
        self.zeroize_all_secrets();
    }
}

impl fmt::Debug for TunnelSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TunnelSession")
            .field("role", &self.role)
            .field("mode", &self.mode)
            .field("send_epoch", &self.send.key.epoch)
            .field("recv_epoch", &self.curr_recv.key.epoch)
            .field("peer_key_id", &format_key_id_hex(&self.peer_key_id))
            .field("closed", &self.closed)
            .finish()
    }
}

impl TunnelSession {
    pub(crate) fn from_init(init: SessionInit) -> Self {
        Self {
            role: init.role,
            mode: init.mode,
            prologue: init.prologue,
            transcript_hash: init.transcript_hash,
            peer_public_key: init.peer_public_key,
            peer_key_id: init.peer_key_id,
            send: SendEpochState::new(init.send_key),
            curr_recv: RecvEpochState::new(init.recv_key),
            prev_recv: None,
            rekey_secret: init.rekey_secret,
            pending_rekey: None,
            pending_client_finished: init.pending_client_finished,
            closed: false,
            failed_auth_closed: false,
        }
    }

    fn zeroize_all_secrets(&mut self) {
        self.send.key.zeroize();
        self.curr_recv.key.zeroize();
        self.prev_recv = None;
        self.rekey_secret.zeroize();
        self.pending_rekey = None;
        self.pending_client_finished = None;
    }

    fn fail_close(&mut self) {
        self.zeroize_all_secrets();
        self.closed = true;
        self.failed_auth_closed = true;
    }

    fn check_active(&self) -> Result<(), TunnelError> {
        if self.failed_auth_closed {
            return Err(TunnelError::FailedAuthLimitExceeded);
        }
        if self.closed {
            return Err(TunnelError::NotEstablished);
        }
        Ok(())
    }

    fn send_dir(&self) -> u8 {
        match self.role {
            Role::Initiator => DIR_I2R,
            Role::Responder => DIR_R2I,
        }
    }

    fn recv_dir(&self) -> u8 {
        match self.role {
            Role::Initiator => DIR_R2I,
            Role::Responder => DIR_I2R,
        }
    }

    /// Returns `true` while the session is established and open.
    pub fn is_established(&self) -> bool {
        !self.closed
    }

    /// Close the session and immediately zeroize all key material in memory.
    pub fn close(&mut self) {
        self.zeroize_all_secrets();
        self.closed = true;
    }

    /// Local endpoint role (`Initiator` or `Responder`).
    pub fn role(&self) -> Role {
        self.role
    }

    /// Convenience helper: `true` if this endpoint is the tunnel Initiator.
    pub fn is_initiator(&self) -> bool {
        self.role == Role::Initiator
    }

    /// Framing mode (`Stream` or `Datagram`).
    pub fn mode(&self) -> FramingMode {
        self.mode
    }

    /// Current outbound encryption epoch.
    pub fn send_epoch(&self) -> u32 {
        self.send.key.epoch
    }

    /// Highest installed inbound decryption epoch.
    pub fn recv_epoch(&self) -> u32 {
        self.curr_recv.key.epoch
    }

    /// Number of authenticated data records sent in the current send epoch.
    pub fn records_sent_in_epoch(&self) -> u64 {
        self.send.data_records_sent
    }

    /// Number of authenticated plaintext bytes sent in the current send epoch.
    pub fn bytes_sent_in_epoch(&self) -> u64 {
        self.send.data_bytes_sent
    }

    /// Number of failed AEAD authentication attempts recorded in the current receive epoch.
    pub fn failed_auth_in_epoch(&self) -> u32 {
        self.curr_recv.failed_auth
    }

    /// Returns `true` if the current send epoch has reached its record or byte limit and
    /// requires a PCS rekey via [`TunnelSession::initiate_rekey`].
    pub fn needs_rekey(&self) -> bool {
        self.send.data_records_sent >= MAX_RECORDS_PER_EPOCH
            || self.send.data_bytes_sent >= MAX_BYTES_PER_EPOCH
    }

    /// Returns `true` if an outbound PCS rekey (`RekeyInit`) is currently awaiting `RekeyResp`.
    pub fn has_pending_rekey(&self) -> bool {
        self.pending_rekey.is_some()
    }

    /// Cancel a pending outbound PCS rekey (e.g., after a datagram loss timeout),
    /// immediately zeroizing the ephemeral ML-KEM-1024 decapsulation key.
    pub fn cancel_pending_rekey(&mut self) {
        self.pending_rekey = None;
    }

    /// 48-byte canonical handshake `transcript_hash`.
    pub fn transcript_hash(&self) -> &[u8; SHA384_LEN] {
        &self.transcript_hash
    }

    /// Human-verifiable Short Authentication String (SAS) derived from `transcript_hash`.
    pub fn sas_fingerprint(&self) -> String {
        format_sas_fingerprint(&self.transcript_hash)
    }

    /// Verified 2592-byte ML-DSA-87 public key of the remote peer.
    pub fn peer_public_key(&self) -> &[u8] {
        &self.peer_public_key
    }

    /// Verified 48-byte `SHA-384(peer_public_key)` key identifier of the remote peer.
    pub fn peer_key_id(&self) -> [u8; KEY_ID_LEN] {
        self.peer_key_id
    }

    /// Verified 96-hex-character SHA-384 key identifier of the remote peer.
    pub fn peer_key_id_hex(&self) -> String {
        format_key_id_hex(&self.peer_key_id)
    }

    /// Non-destructively peek at the pending 49-byte `ClientFinished` message (Initiator only).
    pub fn client_finished(&self) -> Option<&[u8; CLIENT_FINISHED_LEN]> {
        self.pending_client_finished.as_deref()
    }

    /// Take the pending 49-byte `ClientFinished` message once (for standalone Flight 3 send).
    pub fn take_client_finished(&mut self) -> Option<[u8; CLIENT_FINISHED_LEN]> {
        self.pending_client_finished.take().map(|z| *z)
    }

    /// Encrypt application `plaintext` into a `FRAME_DATA` (`0x10`) wire frame:
    /// `[0x10][epoch: u32 BE][seq: u64 BE][ciphertext || tag_16B]`.
    pub fn seal(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, TunnelError> {
        self.check_active()?;
        self.seal_frame(FRAME_DATA, plaintext)
    }

    /// Piggyback Flight 3 (`ClientFinished`, 49 bytes) onto the first Initiator -> Responder
    /// `FRAME_DATA` frame for zero extra handshake RTT:
    /// `[0x03][confirm_i: 48B][0x10][epoch: u32 BE][seq: u64 BE][ciphertext || tag_16B]`.
    ///
    /// Unwrapped on the Responder via [`crate::TunnelResponder::open_after_client_finished`].
    pub fn seal_with_client_finished(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, TunnelError> {
        self.check_active()?;
        if self.pending_client_finished.is_none() {
            return Err(TunnelError::InvalidArgument(
                "ClientFinished already consumed or session is Responder",
            ));
        }
        let frame = self.seal_frame(FRAME_DATA, plaintext)?;
        let cf = self
            .pending_client_finished
            .take()
            .expect("checked pending_client_finished.is_some()");
        let mut out = Vec::with_capacity(CLIENT_FINISHED_LEN + frame.len());
        out.extend_from_slice(&cf[..]);
        out.extend_from_slice(&frame);
        Ok(out)
    }

    /// Initiate a fresh ephemeral ML-KEM-1024 Post-Compromise Security (PCS) rekey,
    /// returning an authenticated encrypted `FRAME_REKEY_INIT` (`0x11`) wire frame carrying
    /// the fresh 1568-byte `ek_new`.
    pub fn initiate_rekey(&mut self) -> Result<Vec<u8>, TunnelError> {
        self.check_active()?;
        if self.pending_rekey.is_some() {
            return Err(TunnelError::RekeyInProgress);
        }
        let base_epoch = self.send.key.epoch;
        if base_epoch == u32::MAX {
            return Err(TunnelError::RekeyEpochOverflow);
        }
        let (dk_new, ek_new) = kem_generate_dk()?;
        let frame = self.seal_frame(FRAME_REKEY_INIT, &ek_new)?;
        self.pending_rekey = Some(PendingRekey { base_epoch, dk_new });
        Ok(frame)
    }

    /// Decrypt and authenticate an inbound wire frame (`Data`, `RekeyInit`, or `RekeyResp`).
    ///
    /// Enforces strict length checks before allocation, replay protection updated strictly
    /// after AEAD verification succeeds, per-epoch record/byte/failed-auth limits, and
    /// 2-epoch receive windowing across PCS rekeys.
    pub fn open(&mut self, frame: &[u8]) -> Result<ReceivedFrame, TunnelError> {
        self.check_active()?;
        if frame.len() < FRAME_OVERHEAD {
            return Err(TunnelError::InvalidWireFormat(
                "frame shorter than 29-byte overhead",
            ));
        }
        let pt_len = frame.len() - FRAME_OVERHEAD;
        if pt_len > MAX_FRAME_PLAINTEXT_LEN {
            return Err(TunnelError::InvalidWireFormat(
                "frame exceeds maximum plaintext length",
            ));
        }
        let frame_type = frame[0];
        if !matches!(frame_type, FRAME_DATA | FRAME_REKEY_INIT | FRAME_REKEY_RESP) {
            return Err(TunnelError::UnexpectedFrameType(frame_type));
        }
        let epoch = u32::from_be_bytes([frame[1], frame[2], frame[3], frame[4]]);
        let seq = u64::from_be_bytes([
            frame[5], frame[6], frame[7], frame[8], frame[9], frame[10], frame[11], frame[12],
        ]);
        let ciphertext = &frame[FRAME_HEADER_LEN..];

        let recv_dir = self.recv_dir();
        let mode = self.mode;
        let is_curr = self.curr_recv.key.epoch == epoch;
        let is_prev = self
            .prev_recv
            .as_ref()
            .is_some_and(|prev| prev.key.epoch == epoch);
        if !is_curr && !is_prev {
            return Err(TunnelError::EpochUnknown(epoch));
        }

        let aad = build_frame_aad(&self.prologue, recv_dir, frame_type, epoch, seq);

        let decrypt_result = {
            let recv_state = if is_curr {
                &mut self.curr_recv
            } else {
                self.prev_recv.as_mut().expect("checked is_prev")
            };

            if recv_state.failed_auth >= MAX_FAILED_AUTH_PER_EPOCH {
                Err(TunnelError::FailedAuthLimitExceeded)
            } else if frame_type == FRAME_DATA {
                if recv_state.data_records_recv >= MAX_RECORDS_PER_EPOCH {
                    Err(TunnelError::EpochLimitReached(
                        "max received records per epoch reached",
                    ))
                } else if recv_state
                    .data_bytes_recv
                    .checked_add(pt_len as u64)
                    .is_none_or(|total| total > MAX_BYTES_PER_EPOCH)
                {
                    Err(TunnelError::EpochLimitReached(
                        "max received bytes per epoch reached",
                    ))
                } else {
                    Ok(())
                }
            } else if seq >= MAX_RECORDS_PER_EPOCH + CONTROL_FRAME_HEADROOM {
                Err(TunnelError::EpochLimitReached(
                    "control frame sequence limit exceeded",
                ))
            } else {
                Ok(())
            }
            .and_then(|()| match mode {
                FramingMode::Stream => {
                    if seq < recv_state.expected_stream_seq {
                        Err(TunnelError::ReplayDetected)
                    } else if seq > recv_state.expected_stream_seq {
                        Err(TunnelError::OutOfOrder {
                            expected: recv_state.expected_stream_seq,
                            got: seq,
                        })
                    } else {
                        Ok(())
                    }
                }
                FramingMode::Datagram => recv_state.replay_window.check(seq),
            })
            .and_then(|()| {
                let nonce = build_frame_nonce(&recv_state.key.iv_prefix, seq);
                let cipher = <Aes256Gcm as KeyInit>::new((&recv_state.key.key).into());
                match cipher.decrypt(
                    &Nonce::from(nonce),
                    Payload {
                        msg: ciphertext,
                        aad: &aad,
                    },
                ) {
                    Ok(pt) => {
                        // Update replay state and counters STRICTLY AFTER AEAD verification.
                        match mode {
                            FramingMode::Stream => {
                                recv_state.expected_stream_seq = seq.checked_add(1).ok_or(
                                    TunnelError::EpochLimitReached("sequence counter overflow"),
                                )?;
                            }
                            FramingMode::Datagram => {
                                recv_state.replay_window.accept(seq);
                            }
                        }
                        if frame_type == FRAME_DATA {
                            recv_state.data_records_recv += 1;
                            recv_state.data_bytes_recv += pt.len() as u64;
                        }
                        Ok(pt)
                    }
                    Err(_) => {
                        recv_state.failed_auth = recv_state.failed_auth.saturating_add(1);
                        if recv_state.failed_auth >= MAX_FAILED_AUTH_PER_EPOCH {
                            Err(TunnelError::FailedAuthLimitExceeded)
                        } else {
                            Err(TunnelError::AuthenticationFailed)
                        }
                    }
                }
            })
        };

        let plaintext = match decrypt_result {
            Ok(pt) => pt,
            Err(TunnelError::FailedAuthLimitExceeded) => {
                self.fail_close();
                return Err(TunnelError::FailedAuthLimitExceeded);
            }
            Err(e) => return Err(e),
        };

        // In ordered Stream mode, once a valid frame arrives on the newer receive epoch,
        // the peer has permanently moved past `prev_recv`; drop and zeroize it immediately.
        if mode == FramingMode::Stream && is_curr && self.prev_recv.is_some() {
            self.prev_recv = None;
        }

        match frame_type {
            FRAME_DATA => Ok(ReceivedFrame::Data(plaintext)),
            FRAME_REKEY_INIT => self.handle_rekey_init(epoch, &plaintext),
            FRAME_REKEY_RESP => self.handle_rekey_resp(epoch, &plaintext),
            _ => unreachable!("frame_type validated above"),
        }
    }

    /// Convenience wrapper around [`TunnelSession::open`] requiring a `FRAME_DATA` (`0x10`) frame.
    pub fn open_data(&mut self, frame: &[u8]) -> Result<Vec<u8>, TunnelError> {
        match self.open(frame)? {
            ReceivedFrame::Data(pt) => Ok(pt),
            ReceivedFrame::RekeyResponse { .. } => {
                Err(TunnelError::UnexpectedFrameType(FRAME_REKEY_INIT))
            }
            ReceivedFrame::RekeyCompleted { .. } => {
                Err(TunnelError::UnexpectedFrameType(FRAME_REKEY_RESP))
            }
            ReceivedFrame::RekeyIgnored => {
                Err(TunnelError::UnexpectedFrameType(FRAME_REKEY_INIT))
            }
        }
    }

    fn seal_frame(&mut self, frame_type: u8, plaintext: &[u8]) -> Result<Vec<u8>, TunnelError> {
        if plaintext.len() > MAX_FRAME_PLAINTEXT_LEN {
            return Err(TunnelError::InvalidArgument(
                "plaintext exceeds maximum frame length",
            ));
        }
        if frame_type == FRAME_DATA {
            if self.send.data_records_sent >= MAX_RECORDS_PER_EPOCH {
                return Err(TunnelError::EpochLimitReached(
                    "max records per epoch reached; rekey required",
                ));
            }
            if self
                .send
                .data_bytes_sent
                .checked_add(plaintext.len() as u64)
                .is_none_or(|total| total > MAX_BYTES_PER_EPOCH)
            {
                return Err(TunnelError::EpochLimitReached(
                    "max bytes per epoch reached; rekey required",
                ));
            }
        } else if self.send.next_seq >= MAX_RECORDS_PER_EPOCH + CONTROL_FRAME_HEADROOM {
            return Err(TunnelError::EpochLimitReached(
                "control frame sequence headroom exhausted",
            ));
        }

        let epoch = self.send.key.epoch;
        let seq = self.send.next_seq;
        let nonce = build_frame_nonce(&self.send.key.iv_prefix, seq);
        let aad = build_frame_aad(&self.prologue, self.send_dir(), frame_type, epoch, seq);

        let cipher = <Aes256Gcm as KeyInit>::new((&self.send.key.key).into());
        let ciphertext = cipher
            .encrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| TunnelError::AuthenticationFailed)?;

        self.send.next_seq = seq
            .checked_add(1)
            .ok_or(TunnelError::EpochLimitReached("sequence counter overflow"))?;
        if frame_type == FRAME_DATA {
            self.send.data_records_sent += 1;
            self.send.data_bytes_sent += plaintext.len() as u64;
        }

        let mut out = Vec::with_capacity(FRAME_HEADER_LEN + ciphertext.len());
        out.push(frame_type);
        out.extend_from_slice(&epoch.to_be_bytes());
        out.extend_from_slice(&seq.to_be_bytes());
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    fn handle_rekey_init(
        &mut self,
        frame_epoch: u32,
        ek_new: &[u8],
    ) -> Result<ReceivedFrame, TunnelError> {
        if frame_epoch != self.send.key.epoch {
            return Err(TunnelError::EpochUnknown(frame_epoch));
        }
        if ek_new.len() != ML_KEM_1024_PUBLIC_KEY_LEN {
            return Err(TunnelError::InvalidWireFormat(
                "RekeyInit payload must be 1568-byte ML-KEM-1024 encapsulation key",
            ));
        }
        // Deterministic glare tie-break if both endpoints initiated rekey simultaneously:
        // Initiator wins; Responder aborts its own pending rekey and honors Initiator's.
        if self.pending_rekey.is_some() {
            match self.role {
                Role::Initiator => return Ok(ReceivedFrame::RekeyIgnored),
                Role::Responder => {
                    self.pending_rekey = None;
                }
            }
        }

        let next_epoch = self
            .send
            .key
            .epoch
            .checked_add(1)
            .ok_or(TunnelError::RekeyEpochOverflow)?;
        let (ct_new, ss_new) = kem_encaps_raw(ek_new)?;

        // Encrypt RekeyResp under the current epoch BEFORE rotating to next_epoch.
        let response_frame = self.seal_frame(FRAME_REKEY_RESP, &ct_new)?;

        self.rotate_to_epoch(next_epoch, &ss_new);
        Ok(ReceivedFrame::RekeyResponse {
            new_epoch: next_epoch,
            response_frame,
        })
    }

    fn handle_rekey_resp(
        &mut self,
        frame_epoch: u32,
        ct_new: &[u8],
    ) -> Result<ReceivedFrame, TunnelError> {
        if ct_new.len() != ML_KEM_1024_CIPHERTEXT_LEN {
            return Err(TunnelError::InvalidWireFormat(
                "RekeyResp payload must be 1568-byte ML-KEM-1024 ciphertext",
            ));
        }
        let Some(pending) = &self.pending_rekey else {
            return Err(TunnelError::NoRekeyInProgress);
        };
        if frame_epoch != pending.base_epoch {
            return Err(TunnelError::EpochUnknown(frame_epoch));
        }
        let next_epoch = pending
            .base_epoch
            .checked_add(1)
            .ok_or(TunnelError::RekeyEpochOverflow)?;
        let pending = self
            .pending_rekey
            .take()
            .expect("checked pending_rekey.is_some()");
        let ss_new = kem_decaps_raw(&pending.dk_new, ct_new)?;
        drop(pending); // Immediately zeroize ephemeral ML-KEM-1024 decapsulation key.

        self.rotate_to_epoch(next_epoch, &ss_new);
        Ok(ReceivedFrame::RekeyCompleted {
            new_epoch: next_epoch,
        })
    }

    fn rotate_to_epoch(&mut self, next_epoch: u32, ss_new: &Zeroizing<[u8; 32]>) {
        // rekey_secret_{e+1} = HKDF-SHA-384-Extract(salt = rekey_secret_e, ikm = ss_new)
        let next_rekey_secret = Zeroizing::new(pqc_common::hkdf_sha384_extract(
            &self.rekey_secret[..],
            &ss_new[..],
        ));
        let epoch_be = next_epoch.to_be_bytes();
        let k_i2r = Zeroizing::new(pqc_common::hkdf_sha384_expand_prk::<AES_GCM_KEY_LEN>(
            &next_rekey_secret,
            &[LABEL_KEY_I2R, &epoch_be],
        ));
        let iv_i2r = Zeroizing::new(pqc_common::hkdf_sha384_expand_prk::<AES_GCM_IV_PREFIX_LEN>(
            &next_rekey_secret,
            &[LABEL_IV_I2R, &epoch_be],
        ));
        let k_r2i = Zeroizing::new(pqc_common::hkdf_sha384_expand_prk::<AES_GCM_KEY_LEN>(
            &next_rekey_secret,
            &[LABEL_KEY_R2I, &epoch_be],
        ));
        let iv_r2i = Zeroizing::new(pqc_common::hkdf_sha384_expand_prk::<AES_GCM_IV_PREFIX_LEN>(
            &next_rekey_secret,
            &[LABEL_IV_R2I, &epoch_be],
        ));

        let (send_key, recv_key) = match self.role {
            Role::Initiator => (
                EpochKey {
                    epoch: next_epoch,
                    key: *k_i2r,
                    iv_prefix: *iv_i2r,
                },
                EpochKey {
                    epoch: next_epoch,
                    key: *k_r2i,
                    iv_prefix: *iv_r2i,
                },
            ),
            Role::Responder => (
                EpochKey {
                    epoch: next_epoch,
                    key: *k_r2i,
                    iv_prefix: *iv_r2i,
                },
                EpochKey {
                    epoch: next_epoch,
                    key: *k_i2r,
                    iv_prefix: *iv_i2r,
                },
            ),
        };

        // Old `rekey_secret` and old `send.key` are zeroized on replacement.
        self.rekey_secret = next_rekey_secret;
        self.send = SendEpochState::new(send_key);

        // Maintain a 2-epoch receive window (`curr_recv` + `prev_recv`) for in-flight
        // datagrams; any epoch < `next_epoch - 1` is dropped and immediately zeroized.
        let old_curr = std::mem::replace(&mut self.curr_recv, RecvEpochState::new(recv_key));
        self.prev_recv = Some(old_curr);
    }

    #[cfg(test)]
    pub(crate) fn set_send_counters_for_test(&mut self, records: u64, bytes: u64) {
        self.send.data_records_sent = records;
        self.send.data_bytes_sent = bytes;
    }
}

fn build_frame_nonce(iv_prefix: &[u8; AES_GCM_IV_PREFIX_LEN], seq: u64) -> [u8; AES_GCM_NONCE_LEN] {
    let mut nonce = [0u8; AES_GCM_NONCE_LEN];
    nonce[..AES_GCM_IV_PREFIX_LEN].copy_from_slice(iv_prefix);
    nonce[AES_GCM_IV_PREFIX_LEN..].copy_from_slice(&seq.to_be_bytes());
    nonce
}

fn build_frame_aad(
    prologue: &[u8],
    dir_u8: u8,
    frame_type: u8,
    epoch: u32,
    seq: u64,
) -> Vec<u8> {
    pqc_common::encode_fields(&[
        prologue,
        &[dir_u8],
        &[frame_type],
        &epoch.to_be_bytes(),
        &seq.to_be_bytes(),
    ])
}
