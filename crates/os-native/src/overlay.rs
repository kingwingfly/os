//! Native L3 overlay switch, Worker `OverlayRelay` binary WebSocket uplink, optional Linux
//! host `/dev/net/tun` driver, and `os-cni` attachment descriptor loading (`Phase 10b #87`).
//!
//! **Zero-boot-network invariant**: by default [`NativeOverlayConfig`] has `overlay_url = None`
//! and performs ZERO network calls at boot or until a process explicitly calls `TUNSETIFF`
//! while an uplink URL is configured.

use crate::dev_backend::try_new_uuid_v4;
use crate::http_client::{HttpClient, WsClientConn, WsClientMessage};
use crate::kernel_rpc::WakeBus;
use abi::Errno;
use abi::overlay::{
    DropReason, IpCidr, Ipv4Cidr, Ipv6Cidr, OVERLAY_FRAME_L3_PACKET, OVERLAY_MAX_PEER_CIDRS,
    OVERLAY_ML_DSA_87_PUBLIC_KEY_LEN, OVERLAY_OUTER_WIRE_MAX_BYTES, OVERLAY_PROLOGUE_CHANNEL_KIND,
    OVERLAY_SIGNAL_MAX_BYTES, OVERLAY_VERSION, OverlayAttachReply, OverlayAttachRequest,
    OverlayClientFrame, OverlayDetachRequest, OverlayRenewRequest, OverlayServerFrame, PeerInfo,
    TUN_DEFAULT_MTU, TUN_MAX_MTU, TUN_MIN_MTU, decode_overlay_pqc_envelope,
    encode_overlay_pqc_envelope, negotiated_pqc_inner_mtu, overlay_channel_id,
    valid_overlay_network_name,
};
use os_net_policy::overlay::{
    OVERLAY_V4_SUPERNET, OverlayEndpointPolicy, OverlayFirewall, derive_tenant_v4_cidr,
    derive_tenant_v6_cidr, parse_l3_packet,
};
use pqc_tunnel::{
    CLIENT_FINISHED_LEN, CLIENT_HELLO_MAX_LEN, FRAME_REKEY_INIT, FRAME_REKEY_RESP, FramingMode,
    IdentityKeypair, MSG_CLIENT_FINISHED, NonceReplayCache, PeerAuth, ReceivedFrame, Role,
    SERVER_HELLO_MAX_LEN, TunnelConfig, TunnelError, TunnelInitiator, TunnelResponder,
    TunnelSession, build_prologue, decode_base64url, decode_base64url_bounded, encode_base64url,
    is_initiator, key_id, parse_key_id_hex,
};
use serde::{Deserialize, Serialize};
use std::cell::RefCell;
use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::CString;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::io::FromRawFd;
use std::path::{Component, Path, PathBuf};
use std::rc::{Rc, Weak};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use vfs::tundev::{PreparedTunAttach, TunBinding, TunHostSink, TunRegistry};

/// Bounded channel capacity for actor RX events and remote WS TX frames.
const OVERLAY_CHAN_CAP: usize = 1024;
/// Maximum buffered outbound L3 packets per peer while a PQC handshake or PCS rekey completes.
const MAX_PENDING_TX_PER_PEER: usize = 16;
/// Maximum buffered reliable WS control envelopes awaiting channel backpressure relief.
const MAX_PENDING_WS_CONTROL: usize = 64;
/// Bounded retransmit cap for an unacknowledged datagram `RekeyInit` (`<= MAX_CONTROL_RECORDS_PER_EPOCH`).
const MAX_REKEY_RETRANSMITS: u32 = 8;
/// Initial exponential-backoff interval (ms) for datagram `RekeyInit` retransmission.
const REKEY_RETRY_BASE_MS: u64 = 250;
/// Maximum exponential-backoff interval (ms) for datagram `RekeyInit` retransmission.
const REKEY_RETRY_MAX_MS: u64 = 4_000;
/// Recovery cooldown (ms) after exhausting [`MAX_REKEY_RETRANSMITS`] before re-initiating a fresh
/// rekey (or restarting a fresh 3-flight PQC handshake if epochs diverged) (H5).
const REKEY_RECOVERY_COOLDOWN_MS: u64 = 1_000;
/// Maximum queued outbound `OverlayClientFrame::Signal` frames awaiting local channel / relay space.
const MAX_SIGNAL_QUEUE_LEN: usize = 256;
/// Maximum tracked recently sent signals for targeted relay `EAGAIN` retry (M5).
const MAX_RECENT_SIGNALS: usize = 64;
/// Retention TTL (ms) for recently sent signals awaiting relay `EAGAIN` feedback.
const RECENT_SIGNAL_TTL_MS: u64 = 5_000;
/// Maximum retries for a transiently failed or relay-`EAGAIN`-rejected signal (M5).
const MAX_SIGNAL_RETRIES: u32 = 6;
/// Initial exponential-backoff interval (ms) for signal retries.
const SIGNAL_RETRY_BASE_MS: u64 = 150;
/// Maximum exponential-backoff interval (ms) for signal retries.
const SIGNAL_RETRY_MAX_MS: u64 = 4_000;
/// Maximum signals sent per drain burst before pacing.
const SIGNAL_PACE_BURST: usize = 8;
/// Pacing delay (ms) between outbound signal bursts.
const SIGNAL_PACE_DELAY_MS: u64 = 25;

/// Underlying datagram path carrying Wave D `[0x02]` encrypted `pqc-tunnel` envelopes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OverlayDatagramPath {
    WebRtcDataChannel,
    WebTransportDatagram,
    RelayWebSocket,
}

/// Outbound frame sent to the remote `OverlayRelay` WebSocket writer task.
#[derive(Clone, Debug)]
pub enum RemoteWsOut {
    Text(String),
    Binary(Vec<u8>),
    Pong(Vec<u8>),
}

/// Diagnostic & security counters tracked by [`NativeOverlayPqcManager`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NativePqcOverlayStats {
    pub handshakes_completed: u64,
    pub rekeys_initiated: u64,
    pub rekeys_retransmitted: u64,
    pub rekeys_completed: u64,
    pub rekey_dispatch_failures: u64,
    pub rekey_retries_exhausted: u64,
    pub signal_retries_scheduled: u64,
    pub signal_retries_exhausted: u64,
    pub glare_ignored: u64,
    pub plaintext_dropped: u64,
    pub pre_established_dropped: u64,
    pub spoofed_inner_ip_dropped: u64,
    pub cidr_policy_dropped: u64,
    pub auth_failures: u64,
    pub rtc_tx_packets: u64,
    pub rtc_rx_packets: u64,
    pub wt_tx_packets: u64,
    pub wt_rx_packets: u64,
    pub ws_tx_packets: u64,
    pub ws_rx_packets: u64,
}

/// Decrypted and authenticated inbound L3 packet produced by [`NativeOverlayPqcManager`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedInboundL3 {
    pub from_endpoint_id: String,
    pub peer_ip: Option<Ipv4Addr>,
    pub peer_ipv6: Option<Ipv6Addr>,
    pub packet: Vec<u8>,
}

/// Side-effect actions emitted by [`NativeOverlayPqcManager`] state transitions.
#[derive(Debug, Default)]
pub struct PqcOverlayActions {
    pub signals: Vec<OverlayClientFrame>,
    pub envelopes: Vec<(String, Vec<u8>)>,
    pub inbound_l3: Option<VerifiedInboundL3>,
    pub dropped: Option<DropReason>,
    pub backpressure: bool,
}

/// Error returned when sealing an outbound L3 packet in [`NativeOverlayPqcManager`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutboundSealError {
    Drop(DropReason),
    NoRoute,
    Backpressure,
}

struct NativePeerPqcState {
    endpoint_id: String,
    ip: Option<Ipv4Addr>,
    ipv6: Option<Ipv6Addr>,
    peer_auth: PeerAuth,
    include_local_pk: bool,
    role: Role,
    prologue: Vec<u8>,
    initiator: Option<TunnelInitiator>,
    responder: Option<TunnelResponder>,
    session: Option<TunnelSession>,
    pending_tx: VecDeque<Vec<u8>>,
    rekey_attempts: u32,
    next_rekey_retry_at: Option<Instant>,
    rekey_cooldown_until: Option<Instant>,
    rekey_exhausted_cycles: u32,
    rekey_desired: bool,
    last_rehandshake_at: Option<Instant>,
    last_completed_rekey_epoch: u32,
    last_client_hello: Option<Vec<u8>>,
    last_server_hello: Option<Vec<u8>>,
    last_client_finished: Option<Vec<u8>>,
    handshake_recovery_at: Option<Instant>,
}

/// Pure-PQC (`ML-KEM-1024` + `ML-DSA-87` + `HKDF-SHA-384` + `AES-256-GCM`) `Datagram` tunnel
/// state machine for `os-native` overlay endpoints across WebRTC DataChannel, WebTransport
/// datagrams, and `OverlayRelay` WebSocket uplinks.
pub struct NativeOverlayPqcManager {
    local_id: String,
    tenant: String,
    network: String,
    local_ip: Ipv4Addr,
    local_ipv6: Option<Ipv6Addr>,
    inner_mtu: u16,
    local_allowed_peer_cidrs: Vec<IpCidr>,
    credential_allowed_peer_cidrs: Vec<IpCidr>,
    identity: IdentityKeypair,
    relay_session_nonce_b64: String,
    relay_session_nonce: Vec<u8>,
    nonce_cache: NonceReplayCache,
    peers: HashMap<String, NativePeerPqcState>,
    peer_by_ip: HashMap<IpAddr, String>,
    rtc_senders: HashMap<String, mpsc::Sender<Vec<u8>>>,
    wt_sender: Option<(mpsc::Sender<Vec<u8>>, Option<usize>)>,
    stats: NativePqcOverlayStats,
}

impl NativeOverlayPqcManager {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        local_id: String,
        tenant: String,
        network: String,
        local_ip: Ipv4Addr,
        local_ipv6: Option<Ipv6Addr>,
        inner_mtu: u16,
        identity: IdentityKeypair,
        relay_session_nonce_b64: String,
    ) -> Result<Self, Errno> {
        let nonce_bytes = decode_base64url(&relay_session_nonce_b64).map_err(|_| Errno::EINVAL)?;
        if nonce_bytes.len() < 16 {
            return Err(Errno::EINVAL);
        }
        if !(TUN_MIN_MTU..=TUN_MAX_MTU).contains(&inner_mtu) {
            return Err(Errno::EINVAL);
        }
        Ok(Self {
            local_id,
            tenant,
            network,
            local_ip,
            local_ipv6,
            inner_mtu,
            local_allowed_peer_cidrs: Vec::new(),
            credential_allowed_peer_cidrs: Vec::new(),
            identity,
            relay_session_nonce_b64,
            relay_session_nonce: nonce_bytes,
            nonce_cache: NonceReplayCache::with_default_capacity(),
            peers: HashMap::new(),
            peer_by_ip: HashMap::new(),
            rtc_senders: HashMap::new(),
            wt_sender: None,
            stats: NativePqcOverlayStats::default(),
        })
    }

    pub fn local_pk_b64(&self) -> String {
        encode_base64url(self.identity.public_key())
    }

    pub fn local_key_id_hex(&self) -> String {
        self.identity.key_id_hex()
    }

    pub fn inner_mtu(&self) -> u16 {
        self.inner_mtu
    }

    /// Install BOTH the local firewall `allowed_peer_cidrs` config and the authoritative
    /// server-provided credential `allowed_peer_cidrs` policy (from `Welcome`). Both lists are
    /// enforced independently per actual inner packet IP family (never collapsing disjoint
    /// non-empty lists into an allow-all wildcard).
    pub fn set_peer_cidr_policies(&mut self, local: Vec<IpCidr>, credential: Vec<IpCidr>) {
        self.local_allowed_peer_cidrs = local;
        self.credential_allowed_peer_cidrs = credential;
    }

    pub fn stats(&self) -> NativePqcOverlayStats {
        self.stats.clone()
    }

    pub fn is_peer_established(&self, peer_id: &str) -> bool {
        self.peers
            .get(peer_id)
            .and_then(|p| p.session.as_ref())
            .is_some_and(TunnelSession::is_established)
    }

    pub fn peer_epochs(&self, peer_id: &str) -> Option<(u32, u32)> {
        let s = self.peers.get(peer_id)?.session.as_ref()?;
        Some((s.send_epoch(), s.recv_epoch()))
    }

    pub fn has_pending_rekey(&self, peer_id: &str) -> bool {
        self.peers
            .get(peer_id)
            .and_then(|p| p.session.as_ref())
            .is_some_and(TunnelSession::has_pending_rekey)
    }

    fn is_pqc_signal_relevant(&self, peer_id: &str, kind: &str) -> bool {
        let Some(st) = self.peers.get(peer_id) else {
            return false;
        };
        match kind {
            "pqc_hello" => st.initiator.is_some() && st.session.is_none(),
            "pqc_server_hello" => st.responder.is_some() && st.session.is_none(),
            "pqc_client_finished" => st.session.as_ref().is_some_and(TunnelSession::is_established),
            "pqc_rehandshake" => {
                st.role == Role::Responder && (st.session.is_some() || st.responder.is_none())
            }
            _ => true,
        }
    }

    fn materialize_pqc_signal(&self, peer_id: &str, kind: &str) -> Option<OverlayClientFrame> {
        let st = self.peers.get(peer_id)?;
        let data = match kind {
            "pqc_hello" if st.initiator.is_some() && st.session.is_none() => {
                st.last_client_hello.as_deref()?
            }
            "pqc_server_hello" if st.responder.is_some() && st.session.is_none() => {
                st.last_server_hello.as_deref()?
            }
            "pqc_client_finished"
                if st.session.as_ref().is_some_and(TunnelSession::is_established) =>
            {
                st.last_client_finished.as_deref()?
            }
            "pqc_rehandshake" if st.role == Role::Responder && st.session.is_some() => {
                return Some(OverlayClientFrame::Signal {
                    to_endpoint_id: peer_id.to_string(),
                    payload: serde_json::json!({ "type": "pqc_rehandshake" }),
                });
            }
            _ => return None,
        };
        Some(OverlayClientFrame::Signal {
            to_endpoint_id: peer_id.to_string(),
            payload: serde_json::json!({
                "type": kind,
                "data": encode_base64url(data),
            }),
        })
    }

    fn clear_peer_handshake_cache(state: &mut NativePeerPqcState, kinds: &[&str]) {
        for &k in kinds {
            let slot = match k {
                "pqc_hello" => &mut state.last_client_hello,
                "pqc_server_hello" => &mut state.last_server_hello,
                "pqc_client_finished" => &mut state.last_client_finished,
                _ => continue,
            };
            if let Some(mut buf) = slot.take() {
                buf.fill(0);
            }
        }
    }

    pub fn peer_sas_fingerprint(&self, peer_id: &str) -> Option<String> {
        let s = self.peers.get(peer_id)?.session.as_ref()?;
        Some(s.sas_fingerprint())
    }

    /// Attach a direct per-peer unordered WebRTC DataChannel datagram sink.
    pub fn attach_webrtc_peer(&mut self, peer_id: String, tx: mpsc::Sender<Vec<u8>>) {
        self.rtc_senders.insert(peer_id, tx);
    }

    /// Remove a direct per-peer WebRTC DataChannel datagram sink (falling back to WT/WS).
    pub fn detach_webrtc_peer(&mut self, peer_id: &str) {
        self.rtc_senders.remove(peer_id);
    }

    /// Attach a WebTransport datagram sink with optional QUIC `max_datagram_size` cap.
    pub fn attach_webtransport(
        &mut self,
        tx: mpsc::Sender<Vec<u8>>,
        max_datagram_size: Option<usize>,
    ) {
        self.wt_sender = Some((tx, max_datagram_size));
    }

    /// Detach the WebTransport datagram sink (falling back to `OverlayRelay` WS).
    pub fn detach_webtransport(&mut self) {
        self.wt_sender = None;
    }

    /// Dispatch a sealed `[0x02]` encrypted envelope across WebRTC DataChannel ->
    /// WebTransport datagrams (when within `max_datagram_size`) -> `OverlayRelay` WS.
    ///
    /// PCS rekey control envelopes (`FRAME_REKEY_INIT` `0x11` and `FRAME_REKEY_RESP` `0x12`)
    /// are ALWAYS routed strictly over the reliable `OverlayRelay` WebSocket and never sent
    /// on unordered/lossy WebRTC DataChannel (`maxRetransmits: 0`) or WebTransport datagrams.
    pub fn dispatch_envelope(
        &mut self,
        dst_peer_id: &str,
        envelope: Vec<u8>,
        ws_tx: Option<&mpsc::Sender<RemoteWsOut>>,
    ) -> Option<OverlayDatagramPath> {
        let is_rekey_ctrl = is_rekey_control_envelope(&envelope);
        if !is_rekey_ctrl {
            if let Some(rtc_tx) = self.rtc_senders.get(dst_peer_id) {
                match rtc_tx.try_send(envelope.clone()) {
                    Ok(()) => {
                        self.stats.rtc_tx_packets += 1;
                        return Some(OverlayDatagramPath::WebRtcDataChannel);
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        self.rtc_senders.remove(dst_peer_id);
                    }
                    Err(mpsc::error::TrySendError::Full(_)) => {}
                }
            }
            if let Some((ref wt_tx, max_dg)) = self.wt_sender
                && max_dg.is_none_or(|limit| envelope.len() <= limit)
            {
                match wt_tx.try_send(envelope.clone()) {
                    Ok(()) => {
                        self.stats.wt_tx_packets += 1;
                        return Some(OverlayDatagramPath::WebTransportDatagram);
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        self.wt_sender = None;
                    }
                    Err(mpsc::error::TrySendError::Full(_)) => {}
                }
            }
        }
        if let Some(tx) = ws_tx
            && tx.try_send(RemoteWsOut::Binary(envelope)).is_ok()
        {
            self.stats.ws_tx_packets += 1;
            return Some(OverlayDatagramPath::RelayWebSocket);
        }
        if is_rekey_ctrl {
            self.stats.rekey_dispatch_failures += 1;
        }
        None
    }

    /// Register or refresh a peer from `Welcome.peers` / `PeerJoined` directory record.
    /// Initiates a 3-flight `pqc-tunnel` `Datagram` handshake when `is_initiator(local, remote)`.
    pub fn on_peer_joined(&mut self, peer: PeerInfo) -> PqcOverlayActions {
        let mut actions = PqcOverlayActions::default();
        if peer.endpoint_id.is_empty() || peer.endpoint_id == self.local_id {
            return actions;
        }
        if let Some(ref peer_nonce) = peer.relay_session_nonce
            && peer_nonce != &self.relay_session_nonce_b64
        {
            self.stats.auth_failures += 1;
            return actions;
        }
        let ip = match peer.ip.as_deref().filter(|s| !s.is_empty()) {
            Some(raw) => match raw.parse::<Ipv4Addr>() {
                Ok(v4) => Some(v4),
                Err(_) => {
                    self.remove_peer_inner(&peer.endpoint_id);
                    return actions;
                }
            },
            None => None,
        };
        let ipv6 = match peer.ipv6.as_deref().filter(|s| !s.is_empty()) {
            Some(raw) => match raw.parse::<Ipv6Addr>() {
                Ok(v6) => Some(v6),
                Err(_) => {
                    self.remove_peer_inner(&peer.endpoint_id);
                    return actions;
                }
            },
            None => None,
        };
        if ip.is_none() && ipv6.is_none() {
            // Fail closed when neither IP family is mutually permitted (H3).
            self.remove_peer_inner(&peer.endpoint_id);
            return actions;
        }
        let Some((peer_auth, include_local_pk)) = parse_directory_peer_auth(&peer) else {
            self.stats.auth_failures += 1;
            return actions;
        };
        let Ok(local_is_init) = is_initiator(&self.local_id, &peer.endpoint_id) else {
            return actions;
        };
        let (initiator_id, responder_id) = if local_is_init {
            (self.local_id.as_str(), peer.endpoint_id.as_str())
        } else {
            (peer.endpoint_id.as_str(), self.local_id.as_str())
        };
        let channel_id = overlay_channel_id(&self.tenant, &self.network);
        let prologue = build_prologue(
            OVERLAY_PROLOGUE_CHANNEL_KIND,
            &channel_id,
            &self.relay_session_nonce,
            initiator_id,
            responder_id,
        );

        self.remove_peer_inner(&peer.endpoint_id);
        let mut state = NativePeerPqcState {
            endpoint_id: peer.endpoint_id.clone(),
            ip,
            ipv6,
            peer_auth: peer_auth.clone(),
            include_local_pk,
            role: if local_is_init {
                Role::Initiator
            } else {
                Role::Responder
            },
            prologue: prologue.clone(),
            initiator: None,
            responder: None,
            session: None,
            pending_tx: VecDeque::new(),
            rekey_attempts: 0,
            next_rekey_retry_at: None,
            rekey_cooldown_until: None,
            rekey_exhausted_cycles: 0,
            rekey_desired: false,
            last_rehandshake_at: None,
            last_completed_rekey_epoch: 0,
            last_client_hello: None,
            last_server_hello: None,
            last_client_finished: None,
            handshake_recovery_at: None,
        };

        if local_is_init {
            let cfg = TunnelConfig {
                prologue,
                mode: FramingMode::Datagram,
                peer_auth,
                include_local_pk,
                psk: None,
            };
            match TunnelInitiator::start(&self.identity, cfg) {
                Ok((init, msg1)) => {
                    state.initiator = Some(init);
                    state.last_client_hello = Some(msg1.clone());
                    actions.signals.push(OverlayClientFrame::Signal {
                        to_endpoint_id: peer.endpoint_id.clone(),
                        payload: serde_json::json!({
                            "type": "pqc_hello",
                            "data": encode_base64url(&msg1),
                        }),
                    });
                }
                Err(_) => {
                    self.stats.auth_failures += 1;
                    return actions;
                }
            }
        }

        if let Some(v4) = ip {
            self.peer_by_ip
                .insert(IpAddr::V4(v4), peer.endpoint_id.clone());
        }
        if let Some(v6) = ipv6 {
            self.peer_by_ip
                .insert(IpAddr::V6(v6), peer.endpoint_id.clone());
        }
        self.peers.insert(peer.endpoint_id, state);
        actions
    }

    pub fn on_peer_left(&mut self, peer_id: &str) {
        self.remove_peer_inner(peer_id);
        self.rtc_senders.remove(peer_id);
    }

    fn remove_peer_inner(&mut self, peer_id: &str) {
        if let Some(mut old) = self.peers.remove(peer_id) {
            Self::clear_peer_handshake_cache(
                &mut old,
                &["pqc_hello", "pqc_server_hello", "pqc_client_finished"],
            );
            if let Some(ref mut sess) = old.session {
                sess.close();
            }
            if let Some(v4) = old.ip
                && self
                    .peer_by_ip
                    .get(&IpAddr::V4(v4))
                    .is_some_and(|id| id == peer_id)
            {
                self.peer_by_ip.remove(&IpAddr::V4(v4));
            }
            if let Some(v6) = old.ipv6
                && self
                    .peer_by_ip
                    .get(&IpAddr::V6(v6))
                    .is_some_and(|id| id == peer_id)
            {
                self.peer_by_ip.remove(&IpAddr::V6(v6));
            }
        }
    }

    /// Process an intra-tenant `OverlayServerFrame::Signal` payload
    /// (`pqc_hello`, `pqc_server_hello`, `pqc_client_finished`).
    pub fn on_signal(
        &mut self,
        from_endpoint_id: &str,
        payload: &serde_json::Value,
    ) -> PqcOverlayActions {
        let mut actions = PqcOverlayActions::default();
        let Some(kind) = payload.get("type").and_then(serde_json::Value::as_str) else {
            return actions;
        };
        if kind == "pqc_rehandshake" {
            let now = Instant::now();
            if let Some(state) = self.peers.get_mut(from_endpoint_id)
                && state.role == Role::Initiator
                && state.last_rehandshake_at.is_none_or(|prev| {
                    now.saturating_duration_since(prev)
                        >= Duration::from_millis(REKEY_RECOVERY_COOLDOWN_MS)
                })
            {
                Self::recover_peer_via_fresh_handshake(
                    &self.identity,
                    state,
                    &mut self.stats,
                    &mut actions,
                    now,
                );
            }
            return actions;
        }
        let Some(data_b64) = payload.get("data").and_then(serde_json::Value::as_str) else {
            return actions;
        };

        match kind {
            "pqc_hello" => {
                // Deterministic glare tie-break: ONLY the lexicographically lower ID initiates!
                match is_initiator(from_endpoint_id, &self.local_id) {
                    Ok(true) => {}
                    Ok(false) => {
                        self.stats.glare_ignored += 1;
                        return actions;
                    }
                    Err(_) => return actions,
                }
                let Ok(msg1) = decode_base64url_bounded(data_b64, CLIENT_HELLO_MAX_LEN) else {
                    self.stats.auth_failures += 1;
                    return actions;
                };
                let Some(state) = self.peers.get_mut(from_endpoint_id) else {
                    self.stats.auth_failures += 1;
                    return actions;
                };
                let cfg = TunnelConfig {
                    prologue: state.prologue.clone(),
                    mode: FramingMode::Datagram,
                    peer_auth: state.peer_auth.clone(),
                    include_local_pk: state.include_local_pk,
                    psk: None,
                };
                match TunnelResponder::accept(&self.identity, cfg, &msg1, &mut self.nonce_cache) {
                    Ok((resp, msg2)) => {
                        debug_assert!(!resp.is_established());
                        if let Some(ref mut prev) = state.session {
                            prev.close();
                        }
                        state.session = None;
                        state.responder = Some(resp);
                        state.rekey_attempts = 0;
                        state.next_rekey_retry_at = None;
                        state.rekey_cooldown_until = None;
                        state.rekey_exhausted_cycles = 0;
                        state.rekey_desired = false;
                        state.last_completed_rekey_epoch = 0;
                        state.last_server_hello = Some(msg2.clone());
                        actions.signals.push(OverlayClientFrame::Signal {
                            to_endpoint_id: from_endpoint_id.to_string(),
                            payload: serde_json::json!({
                                "type": "pqc_server_hello",
                                "data": encode_base64url(&msg2),
                            }),
                        });
                    }
                    Err(_) => {
                        self.stats.auth_failures += 1;
                    }
                }
            }
            "pqc_server_hello" => {
                let Ok(msg2) = decode_base64url_bounded(data_b64, SERVER_HELLO_MAX_LEN) else {
                    self.stats.auth_failures += 1;
                    return actions;
                };
                let Some(state) = self.peers.get_mut(from_endpoint_id) else {
                    self.stats.auth_failures += 1;
                    return actions;
                };
                if state.role != Role::Initiator {
                    self.stats.auth_failures += 1;
                    return actions;
                }
                let Some(init) = state.initiator.take() else {
                    self.stats.auth_failures += 1;
                    return actions;
                };
                match init.finish(&msg2) {
                    Ok((mut session, client_finished)) => {
                        // Consume standalone ClientFinished since we send it in `pqc_client_finished`.
                        let _ = session.take_client_finished();
                        Self::clear_peer_handshake_cache(state, &["pqc_hello"]);
                        state.last_client_finished = Some(client_finished.to_vec());
                        actions.signals.push(OverlayClientFrame::Signal {
                            to_endpoint_id: from_endpoint_id.to_string(),
                            payload: serde_json::json!({
                                "type": "pqc_client_finished",
                                "data": encode_base64url(&client_finished),
                            }),
                        });
                        state.session = Some(session);
                        self.stats.handshakes_completed += 1;
                        Self::flush_peer_pending(
                            &self.local_id,
                            &self.identity,
                            state,
                            &mut self.stats,
                            &mut actions,
                        );
                    }
                    Err(_) => {
                        self.stats.auth_failures += 1;
                    }
                }
            }
            "pqc_client_finished" => {
                let Ok(cf) = decode_base64url_bounded(data_b64, CLIENT_FINISHED_LEN) else {
                    self.stats.auth_failures += 1;
                    return actions;
                };
                let Some(state) = self.peers.get_mut(from_endpoint_id) else {
                    self.stats.auth_failures += 1;
                    return actions;
                };
                if state.role != Role::Responder {
                    self.stats.auth_failures += 1;
                    return actions;
                }
                let Some(ref mut resp) = state.responder else {
                    self.stats.auth_failures += 1;
                    return actions;
                };
                match resp.finish(&cf) {
                    Ok(session) => {
                        debug_assert!(session.is_established());
                        state.responder = None;
                        state.session = Some(session);
                        Self::clear_peer_handshake_cache(state, &["pqc_server_hello"]);
                        self.stats.handshakes_completed += 1;
                        Self::flush_peer_pending(
                            &self.local_id,
                            &self.identity,
                            state,
                            &mut self.stats,
                            &mut actions,
                        );
                    }
                    Err(_) => {
                        self.stats.auth_failures += 1;
                    }
                }
            }
            _ => {}
        }
        actions
    }

    fn recover_peer_via_fresh_handshake(
        identity: &IdentityKeypair,
        state: &mut NativePeerPqcState,
        stats: &mut NativePqcOverlayStats,
        actions: &mut PqcOverlayActions,
        now: Instant,
    ) {
        state.last_rehandshake_at = Some(now);
        state.handshake_recovery_at = None;
        if state.role == Role::Initiator {
            Self::clear_peer_handshake_cache(
                state,
                &["pqc_hello", "pqc_server_hello", "pqc_client_finished"],
            );
            if let Some(ref mut sess) = state.session {
                sess.close();
            }
            state.session = None;
            state.responder = None;
            state.initiator = None;
            state.rekey_attempts = 0;
            state.next_rekey_retry_at = None;
            state.rekey_cooldown_until = None;
            state.rekey_exhausted_cycles = 0;
            state.rekey_desired = false;
            state.last_completed_rekey_epoch = 0;
            let cfg = TunnelConfig {
                prologue: state.prologue.clone(),
                mode: FramingMode::Datagram,
                peer_auth: state.peer_auth.clone(),
                include_local_pk: state.include_local_pk,
                psk: None,
            };
            match TunnelInitiator::start(identity, cfg) {
                Ok((init, msg1)) => {
                    state.initiator = Some(init);
                    state.last_client_hello = Some(msg1.clone());
                    actions.signals.push(OverlayClientFrame::Signal {
                        to_endpoint_id: state.endpoint_id.clone(),
                        payload: serde_json::json!({
                            "type": "pqc_hello",
                            "data": encode_base64url(&msg1),
                        }),
                    });
                }
                Err(_) => {
                    stats.auth_failures += 1;
                }
            }
        } else {
            state.rekey_cooldown_until =
                Some(now + Duration::from_millis(REKEY_RECOVERY_COOLDOWN_MS));
            actions.signals.push(OverlayClientFrame::Signal {
                to_endpoint_id: state.endpoint_id.clone(),
                payload: serde_json::json!({ "type": "pqc_rehandshake" }),
            });
        }
    }

    /// Codex M5: When a critical initial handshake flight (`pqc_hello`, `pqc_server_hello`,
    /// or `pqc_client_finished`) exhausts `MAX_SIGNAL_RETRIES` under prolonged congestion,
    /// clear the stuck pending handshake state (preserving `pending_tx`) and schedule a slow
    /// recovery retry so queued traffic automatically initiates a fresh pinned handshake once
    /// congestion clears.
    pub(crate) fn on_handshake_signal_exhausted(
        &mut self,
        peer_id: &str,
        kind: &str,
        now: Instant,
    ) {
        if !matches!(
            kind,
            "pqc_hello" | "pqc_server_hello" | "pqc_client_finished"
        ) {
            return;
        }
        let Some(state) = self.peers.get_mut(peer_id) else {
            return;
        };
        match kind {
            "pqc_hello" if state.session.is_none() => {
                state.initiator = None;
                state.last_client_hello = None;
            }
            "pqc_server_hello" if state.session.is_none() => {
                state.responder = None;
                state.last_server_hello = None;
            }
            "pqc_client_finished" => {
                if let Some(ref mut sess) = state.session {
                    sess.close();
                }
                state.session = None;
                state.initiator = None;
                state.last_client_hello = None;
                state.last_client_finished = None;
            }
            _ => return,
        }
        if state.session.is_none()
            && state.initiator.is_none()
            && state.responder.is_none()
            && state.handshake_recovery_at.is_none()
        {
            state.handshake_recovery_at =
                Some(now + Duration::from_millis(SIGNAL_RETRY_MAX_MS));
        }
    }

    fn maybe_start_rekey(
        local_id: &str,
        identity: &IdentityKeypair,
        state: &mut NativePeerPqcState,
        stats: &mut NativePqcOverlayStats,
        actions: &mut PqcOverlayActions,
        now: Instant,
    ) {
        if state.rekey_cooldown_until.is_some_and(|until| now < until) {
            return;
        }
        let Some(ref mut session) = state.session else {
            return;
        };
        if session.has_pending_rekey() {
            return;
        }
        match session.initiate_rekey() {
            Ok(rk) => {
                if let Ok(env) = encode_overlay_pqc_envelope(local_id, &state.endpoint_id, &rk) {
                    stats.rekeys_initiated += 1;
                    state.rekey_attempts = 1;
                    state.rekey_cooldown_until = None;
                    state.next_rekey_retry_at =
                        Some(now + Duration::from_millis(REKEY_RETRY_BASE_MS));
                    actions.envelopes.push((state.endpoint_id.clone(), env));
                } else {
                    session.cancel_pending_rekey();
                    stats.rekey_dispatch_failures += 1;
                }
            }
            Err(TunnelError::RekeyInProgress) => {}
            Err(_) => {
                stats.rekey_dispatch_failures += 1;
                Self::recover_peer_via_fresh_handshake(identity, state, stats, actions, now);
            }
        }
    }

    fn flush_peer_pending(
        local_id: &str,
        identity: &IdentityKeypair,
        state: &mut NativePeerPqcState,
        stats: &mut NativePqcOverlayStats,
        actions: &mut PqcOverlayActions,
    ) {
        let now = Instant::now();
        while let Some(pkt_len) = state.pending_tx.front().map(Vec::len) {
            let (established, needs_rekey, at_hard_limit, has_pending) = match state.session {
                Some(ref s) => (
                    s.is_established(),
                    s.needs_rekey(),
                    s.would_exceed_epoch(pkt_len),
                    s.has_pending_rekey(),
                ),
                None => return,
            };
            if !established {
                return;
            }
            if (needs_rekey || at_hard_limit) && !has_pending {
                Self::maybe_start_rekey(local_id, identity, state, stats, actions, now);
                if state.session.is_none() {
                    return;
                }
            }
            if at_hard_limit {
                // Keep queued packet until PCS rotation finishes; RekeyInit is already emitted.
                break;
            }
            let seal_res = {
                let pkt = state.pending_tx.front().expect("checked front");
                state
                    .session
                    .as_mut()
                    .expect("checked session")
                    .seal(pkt)
            };
            match seal_res {
                Ok(ct) => {
                    let _ = state.pending_tx.pop_front();
                    if let Ok(env) = encode_overlay_pqc_envelope(local_id, &state.endpoint_id, &ct)
                    {
                        actions.envelopes.push((state.endpoint_id.clone(), env));
                    }
                }
                Err(TunnelError::EpochLimitReached(_)) => {
                    Self::maybe_start_rekey(local_id, identity, state, stats, actions, now);
                    break;
                }
                Err(_) => {
                    let _ = state.pending_tx.pop_front();
                    stats.auth_failures += 1;
                    break;
                }
            }
        }
    }

    /// Initiate a fresh ephemeral ML-KEM-1024 PCS rekey for `peer_id` returning the `[0x02]` wire envelope.
    pub fn initiate_rekey(&mut self, peer_id: &str) -> Result<Vec<u8>, Errno> {
        let state = self.peers.get_mut(peer_id).ok_or(Errno::ENOENT)?;
        let session = state.session.as_mut().ok_or(Errno::ENOTCONN)?;
        if !session.is_established() {
            return Err(Errno::ENOTCONN);
        }
        let rk_init = session.initiate_rekey().map_err(|_| Errno::EAGAIN)?;
        let env = encode_overlay_pqc_envelope(&self.local_id, peer_id, &rk_init)
            .map_err(|_| Errno::EMSGSIZE)?;
        self.stats.rekeys_initiated += 1;
        state.rekey_attempts = 1;
        state.rekey_desired = true;
        state.rekey_cooldown_until = None;
        state.next_rekey_retry_at = Some(Instant::now() + Duration::from_millis(REKEY_RETRY_BASE_MS));
        Ok(env)
    }

    /// Emit bounded exponential-backoff `RekeyInit` retransmissions (carrying the same pending
    /// `ek_new` under fresh monotonic AEAD nonces) for peers still awaiting `RekeyResp`.
    ///
    /// When retries exhaust under prolonged transient backpressure, immediately calls
    /// [`TunnelSession::cancel_pending_rekey`] (never leaving `pending_rekey` stranded!) and
    /// schedules a recovery cooldown to re-initiate a fresh rekey or restart a pinned 3-flight PQC
    /// handshake if epochs diverged or the control reserve is exhausted (H5).
    pub fn poll_rekey_retransmits(&mut self, now: Instant) -> PqcOverlayActions {
        let mut actions = PqcOverlayActions::default();
        for (peer_id, state) in &mut self.peers {
            if state.session.is_none()
                && state.initiator.is_none()
                && state.responder.is_none()
                && let Some(due) = state.handshake_recovery_at
                && now >= due
            {
                state.handshake_recovery_at = None;
                Self::recover_peer_via_fresh_handshake(
                    &self.identity,
                    state,
                    &mut self.stats,
                    &mut actions,
                    now,
                );
                continue;
            }
            if let Some(due) = state.next_rekey_retry_at {
                if now < due {
                    continue;
                }
                let Some(ref mut session) = state.session else {
                    state.next_rekey_retry_at = None;
                    state.rekey_attempts = 0;
                    continue;
                };
                if !session.is_established() || !session.has_pending_rekey() {
                    state.next_rekey_retry_at = None;
                    state.rekey_attempts = 0;
                    continue;
                }
                if state.rekey_attempts >= MAX_REKEY_RETRANSMITS {
                    session.cancel_pending_rekey();
                    state.next_rekey_retry_at = None;
                    state.rekey_attempts = 0;
                    state.rekey_exhausted_cycles = state.rekey_exhausted_cycles.saturating_add(1);
                    state.rekey_cooldown_until =
                        Some(now + Duration::from_millis(REKEY_RECOVERY_COOLDOWN_MS));
                    self.stats.rekey_retries_exhausted += 1;
                    continue;
                }
                match session.retransmit_rekey() {
                    Ok(Some(frame)) => {
                        if let Ok(env) =
                            encode_overlay_pqc_envelope(&self.local_id, peer_id, &frame)
                        {
                            actions.envelopes.push((peer_id.clone(), env));
                            self.stats.rekeys_retransmitted += 1;
                        }
                        state.rekey_attempts = state.rekey_attempts.saturating_add(1);
                        let shift = state.rekey_attempts.saturating_sub(1).min(4);
                        let delay_ms = (REKEY_RETRY_BASE_MS << shift).min(REKEY_RETRY_MAX_MS);
                        state.next_rekey_retry_at = Some(now + Duration::from_millis(delay_ms));
                    }
                    Ok(None) => {
                        state.next_rekey_retry_at = None;
                        state.rekey_attempts = 0;
                    }
                    Err(_) => {
                        session.cancel_pending_rekey();
                        state.next_rekey_retry_at = None;
                        state.rekey_attempts = 0;
                        state.rekey_exhausted_cycles = state.rekey_exhausted_cycles.max(2);
                        state.rekey_cooldown_until =
                            Some(now + Duration::from_millis(REKEY_RECOVERY_COOLDOWN_MS));
                        self.stats.rekey_retries_exhausted += 1;
                        self.stats.auth_failures += 1;
                    }
                }
                continue;
            }

            if let Some(cooldown_until) = state.rekey_cooldown_until
                && now >= cooldown_until
            {
                state.rekey_cooldown_until = None;
                let (established, has_pending, needs_rekey) = match state.session {
                    Some(ref s) => (s.is_established(), s.has_pending_rekey(), s.needs_rekey()),
                    None => continue,
                };
                if !established || has_pending {
                    continue;
                }
                if state.rekey_exhausted_cycles >= 2 {
                    Self::recover_peer_via_fresh_handshake(
                        &self.identity,
                        state,
                        &mut self.stats,
                        &mut actions,
                        now,
                    );
                } else if state.rekey_desired || !state.pending_tx.is_empty() || needs_rekey {
                    Self::maybe_start_rekey(
                        &self.local_id,
                        &self.identity,
                        state,
                        &mut self.stats,
                        &mut actions,
                        now,
                    );
                }
            }
        }
        actions
    }

    /// Seal an outbound validated L3 packet into a `[0x02]` encrypted envelope for its destination peer.
    ///
    /// - Enforces BOTH local firewall config AND authoritative credential `allowed_peer_cidrs`
    ///   against the packet's actual inner destination IP family.
    /// - Buffers up to `MAX_PENDING_TX_PER_PEER` packets while the 3-flight handshake or a hard
    ///   epoch-cap PCS rekey completes — NEVER emits plaintext and NEVER drops `RekeyInit` behind
    ///   a failing `seal()`.
    pub fn seal_outbound_l3(&mut self, pkt: &[u8]) -> Result<PqcOverlayActions, OutboundSealError> {
        let meta = parse_l3_packet(pkt, self.inner_mtu).map_err(OutboundSealError::Drop)?;
        if !ip_allowed_by_policies(
            &self.local_allowed_peer_cidrs,
            &self.credential_allowed_peer_cidrs,
            meta.dst,
        ) {
            self.stats.cidr_policy_dropped += 1;
            return Err(OutboundSealError::Drop(DropReason::OutsideCidr));
        }
        let Some(dst_peer_id) = self.peer_by_ip.get(&meta.dst).cloned() else {
            return Err(OutboundSealError::NoRoute);
        };
        let Some(state) = self.peers.get_mut(&dst_peer_id) else {
            return Err(OutboundSealError::NoRoute);
        };
        let mut actions = PqcOverlayActions::default();
        let (established, needs_rekey, at_hard_limit, has_pending) = match state.session {
            None => {
                if state.pending_tx.len() >= MAX_PENDING_TX_PER_PEER {
                    return Err(OutboundSealError::Backpressure);
                }
                state.pending_tx.push_back(pkt.to_vec());
                return Ok(actions);
            }
            Some(ref s) => (
                s.is_established(),
                s.needs_rekey(),
                s.would_exceed_epoch(pkt.len()),
                s.has_pending_rekey(),
            ),
        };
        if !established {
            return Err(OutboundSealError::Backpressure);
        }
        let now = Instant::now();
        if (needs_rekey || at_hard_limit) && !has_pending {
            Self::maybe_start_rekey(
                &self.local_id,
                &self.identity,
                state,
                &mut self.stats,
                &mut actions,
                now,
            );
        }
        if state.session.is_none() || at_hard_limit || !state.pending_tx.is_empty() {
            if state.pending_tx.len() < MAX_PENDING_TX_PER_PEER {
                state.pending_tx.push_back(pkt.to_vec());
                return Ok(actions);
            }
            if !actions.envelopes.is_empty() || !actions.signals.is_empty() {
                actions.backpressure = true;
                return Ok(actions);
            }
            return Err(OutboundSealError::Backpressure);
        }
        match state.session.as_mut().expect("checked session").seal(pkt) {
            Ok(ct) => match encode_overlay_pqc_envelope(&self.local_id, &dst_peer_id, &ct) {
                Ok(env) => {
                    actions.envelopes.push((dst_peer_id, env));
                    Ok(actions)
                }
                Err(reason) => {
                    if actions.envelopes.is_empty() {
                        Err(OutboundSealError::Drop(reason))
                    } else {
                        actions.dropped = Some(reason);
                        Ok(actions)
                    }
                }
            },
            Err(TunnelError::EpochLimitReached(_)) => {
                Self::maybe_start_rekey(
                    &self.local_id,
                    &self.identity,
                    state,
                    &mut self.stats,
                    &mut actions,
                    now,
                );
                if state.pending_tx.len() < MAX_PENDING_TX_PER_PEER {
                    state.pending_tx.push_back(pkt.to_vec());
                } else {
                    actions.backpressure = true;
                }
                Ok(actions)
            }
            Err(_) => {
                if actions.envelopes.is_empty() {
                    Err(OutboundSealError::Drop(DropReason::ExceedsMtu))
                } else {
                    actions.dropped = Some(DropReason::ExceedsMtu);
                    Ok(actions)
                }
            }
        }
    }

    /// Decrypt, authenticate, and verify an inbound `[0x02]` binary datagram arriving via
    /// WebRTC DataChannel, WebTransport datagrams, or `OverlayRelay` WebSocket.
    ///
    /// - Rejects legacy plaintext `[0x01]` frames (zero backwards compatibility).
    /// - Refuses bare data frames prior to mandatory `ClientFinished` verification.
    /// - Verifies decrypted inner `src_ip == peer_assigned_lease_ip` AND `dst_ip == local_assigned_lease_ip`.
    pub fn open_inbound_datagram(
        &mut self,
        path: OverlayDatagramPath,
        bound_peer_id: Option<&str>,
        raw: &[u8],
    ) -> PqcOverlayActions {
        let mut actions = PqcOverlayActions::default();
        if raw.first() == Some(&OVERLAY_FRAME_L3_PACKET) {
            self.stats.plaintext_dropped += 1;
            actions.dropped = Some(DropReason::RxPolicyDenied);
            return actions;
        }
        let env = match decode_overlay_pqc_envelope(raw) {
            Ok(e) => e,
            Err(r) => {
                actions.dropped = Some(r);
                return actions;
            }
        };
        if env.dst_id != self.local_id {
            actions.dropped = Some(DropReason::RxPolicyDenied);
            return actions;
        }
        if let Some(expected_src) = bound_peer_id
            && env.src_id != expected_src
        {
            self.stats.auth_failures += 1;
            actions.dropped = Some(DropReason::RxPolicyDenied);
            return actions;
        }
        let src_id = env.src_id.to_string();
        let Some(state) = self.peers.get_mut(&src_id) else {
            self.stats.pre_established_dropped += 1;
            actions.dropped = Some(DropReason::RxPolicyDenied);
            return actions;
        };

        let plaintext = if let Some(ref mut session) = state.session {
            match session.open(env.payload) {
                Ok(ReceivedFrame::Data(pt)) => {
                    Self::clear_peer_handshake_cache(
                        state,
                        &["pqc_hello", "pqc_server_hello", "pqc_client_finished"],
                    );
                    pt
                }
                Ok(ReceivedFrame::RekeyResponse {
                    new_epoch,
                    response_frame,
                }) => {
                    Self::clear_peer_handshake_cache(
                        state,
                        &["pqc_hello", "pqc_server_hello", "pqc_client_finished"],
                    );
                    state.rekey_attempts = 0;
                    state.next_rekey_retry_at = None;
                    state.rekey_cooldown_until = None;
                    state.rekey_exhausted_cycles = 0;
                    state.rekey_desired = false;
                    if new_epoch > state.last_completed_rekey_epoch {
                        state.last_completed_rekey_epoch = new_epoch;
                        self.stats.rekeys_completed += 1;
                    }
                    if let Ok(resp_env) =
                        encode_overlay_pqc_envelope(&self.local_id, &src_id, &response_frame)
                    {
                        actions.envelopes.push((src_id, resp_env));
                    }
                    Self::flush_peer_pending(
                        &self.local_id,
                        &self.identity,
                        state,
                        &mut self.stats,
                        &mut actions,
                    );
                    return actions;
                }
                Ok(ReceivedFrame::RekeyCompleted { new_epoch }) => {
                    Self::clear_peer_handshake_cache(
                        state,
                        &["pqc_hello", "pqc_server_hello", "pqc_client_finished"],
                    );
                    state.rekey_attempts = 0;
                    state.next_rekey_retry_at = None;
                    state.rekey_cooldown_until = None;
                    state.rekey_exhausted_cycles = 0;
                    state.rekey_desired = false;
                    if new_epoch > state.last_completed_rekey_epoch {
                        state.last_completed_rekey_epoch = new_epoch;
                        self.stats.rekeys_completed += 1;
                    }
                    Self::flush_peer_pending(
                        &self.local_id,
                        &self.identity,
                        state,
                        &mut self.stats,
                        &mut actions,
                    );
                    return actions;
                }
                Ok(ReceivedFrame::RekeyIgnored) => return actions,
                Err(_) => {
                    self.stats.auth_failures += 1;
                    if !session.is_established() {
                        state.session = None;
                    }
                    actions.dropped = Some(DropReason::RxPolicyDenied);
                    return actions;
                }
            }
        } else if let Some(ref mut resp) = state.responder {
            if env.payload.first() != Some(&MSG_CLIENT_FINISHED) {
                self.stats.pre_established_dropped += 1;
                actions.dropped = Some(DropReason::RxPolicyDenied);
                return actions;
            }
            match resp.open_after_client_finished(env.payload) {
                Ok((session, pt)) => {
                    debug_assert!(session.is_established());
                    state.responder = None;
                    state.session = Some(session);
                    Self::clear_peer_handshake_cache(state, &["pqc_server_hello"]);
                    self.stats.handshakes_completed += 1;
                    Self::flush_peer_pending(
                        &self.local_id,
                        &self.identity,
                        state,
                        &mut self.stats,
                        &mut actions,
                    );
                    pt
                }
                Err(_) => {
                    self.stats.pre_established_dropped += 1;
                    self.stats.auth_failures += 1;
                    actions.dropped = Some(DropReason::RxPolicyDenied);
                    return actions;
                }
            }
        } else {
            self.stats.pre_established_dropped += 1;
            actions.dropped = Some(DropReason::RxPolicyDenied);
            return actions;
        };

        let peer_ip = state.ip;
        let peer_ipv6 = state.ipv6;
        let Ok(meta) = parse_l3_packet(&plaintext, self.inner_mtu) else {
            self.stats.spoofed_inner_ip_dropped += 1;
            actions.dropped = Some(DropReason::RxPolicyDenied);
            return actions;
        };
        let ip_matches = match (meta.src, meta.dst) {
            (IpAddr::V4(s), IpAddr::V4(d)) => peer_ip == Some(s) && d == self.local_ip && s != d,
            (IpAddr::V6(s), IpAddr::V6(d)) => {
                peer_ipv6 == Some(s) && self.local_ipv6 == Some(d) && s != d
            }
            _ => false,
        };
        if !ip_matches {
            self.stats.spoofed_inner_ip_dropped += 1;
            actions.dropped = Some(DropReason::RxPolicyDenied);
            return actions;
        }
        if !ip_allowed_by_policies(
            &self.local_allowed_peer_cidrs,
            &self.credential_allowed_peer_cidrs,
            meta.src,
        ) {
            self.stats.cidr_policy_dropped += 1;
            actions.dropped = Some(DropReason::RxPolicyDenied);
            return actions;
        }

        match path {
            OverlayDatagramPath::WebRtcDataChannel => self.stats.rtc_rx_packets += 1,
            OverlayDatagramPath::WebTransportDatagram => self.stats.wt_rx_packets += 1,
            OverlayDatagramPath::RelayWebSocket => self.stats.ws_rx_packets += 1,
        }
        actions.inbound_l3 = Some(VerifiedInboundL3 {
            from_endpoint_id: src_id,
            peer_ip,
            peer_ipv6,
            packet: plaintext,
        });
        actions
    }
}

fn parse_directory_peer_auth(peer: &PeerInfo) -> Option<(PeerAuth, bool)> {
    let kid_hex = peer.key_id_hex.as_deref()?;
    let expected_kid = parse_key_id_hex(kid_hex).ok()?;
    if let Some(pk_b64) = peer.ml_dsa_87_pk_b64.as_deref().filter(|s| !s.is_empty()) {
        let pk = decode_base64url_bounded(pk_b64, OVERLAY_ML_DSA_87_PUBLIC_KEY_LEN).ok()?;
        if pk.len() != OVERLAY_ML_DSA_87_PUBLIC_KEY_LEN || key_id(&pk) != expected_kid {
            return None;
        }
        Some((PeerAuth::PinnedPublicKey(pk), false))
    } else {
        Some((PeerAuth::PinnedKeyId(expected_kid), true))
    }
}

/// Host-side TUN data-plane driver selection.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum HostTunMode {
    /// Pure userspace L3 switching + remote Worker WS uplink (default, works unprivileged).
    #[default]
    Userspace,
    /// Attempt host Linux `/dev/net/tun` when `CAP_NET_ADMIN` is present, falling back to userspace.
    LinuxAuto,
    /// Require host Linux `/dev/net/tun` (fails if unavailable).
    LinuxRequired,
}

/// CNI attachment descriptor read from `$CNI_STATE/attachments/<container_id>.json`
/// (exact wire match with `os_cni::spec::CniAttachmentDescriptor`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeCniAttachment {
    pub version: u32,
    pub container_id: String,
    pub ifname: String,
    pub netns: String,
    pub tenant: String,
    pub cluster: String,
    pub network: String,
    pub node_id: String,
    pub ip: String,
    pub prefix_len: u8,
    pub gateway: String,
    pub cidr: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv6: Option<String>,
    pub mtu: u16,
    pub lease_id: u64,
    pub fence_epoch: u64,
    pub driver: String,
    pub created_at: u64,
}

impl NativeCniAttachment {
    /// Safely load `$state_dir/attachments/<container_id>.json` enforcing no `..` and `O_NOFOLLOW`.
    pub fn load_nofollow(state_dir: &Path, container_id: &str) -> Result<Option<Self>, Errno> {
        if container_id.is_empty()
            || !abi::auth_v2::valid_cluster_record_id(container_id)
            || state_dir
                .components()
                .any(|c| matches!(c, Component::ParentDir))
        {
            return Err(Errno::EINVAL);
        }
        check_no_symlinks(state_dir)?;
        let attach_dir = state_dir.join("attachments");
        let path = attach_dir.join(format!("{container_id}.json"));
        match std::fs::symlink_metadata(&path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err(Errno::EACCES);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(Errno::EIO),
        }
        check_no_symlinks(&attach_dir)?;
        let c_path = CString::new(path.as_os_str().as_bytes()).map_err(|_| Errno::EINVAL)?;
        // SAFETY: `c_path` is a valid NUL-terminated path string.
        let fd = unsafe {
            libc::open(
                c_path.as_ptr(),
                libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            )
        };
        if fd < 0 {
            return Err(Errno::EIO);
        }
        // SAFETY: `fd` is a newly opened owned file descriptor.
        let mut file = unsafe { std::fs::File::from_raw_fd(fd) };
        let mut buf = Vec::new();
        std::io::Read::by_ref(&mut file)
            .take(65_537)
            .read_to_end(&mut buf)
            .map_err(|_| Errno::EIO)?;
        if buf.len() > 65_536 {
            return Err(Errno::EFBIG);
        }
        let parsed: Self = serde_json::from_slice(&buf).map_err(|_| Errno::EINVAL)?;
        if parsed.version != OVERLAY_VERSION
            || parsed.container_id != container_id
            || !abi::cluster_state::valid_tenant_name(&parsed.tenant)
            || !valid_overlay_network_name(&parsed.network)
            || !(TUN_MIN_MTU..=TUN_MAX_MTU).contains(&parsed.mtu)
        {
            return Err(Errno::EINVAL);
        }
        let cidr_v4 = Ipv4Cidr::parse(&parsed.cidr).ok_or(Errno::EINVAL)?;
        if !OVERLAY_V4_SUPERNET.covers(cidr_v4) {
            return Err(Errno::EINVAL);
        }
        let ip_v4: Ipv4Addr = parsed.ip.parse().map_err(|_| Errno::EINVAL)?;
        if !cidr_v4.is_valid_host_ip(ip_v4) {
            return Err(Errno::EINVAL);
        }
        Ok(Some(parsed))
    }
}

fn check_no_symlinks(path: &Path) -> Result<(), Errno> {
    let mut cur = PathBuf::new();
    for comp in path.components() {
        cur.push(comp);
        if matches!(comp, Component::RootDir | Component::CurDir) {
            continue;
        }
        match std::fs::symlink_metadata(&cur) {
            Ok(m) if m.file_type().is_symlink() => return Err(Errno::ELOOP),
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
            Err(_) => return Err(Errno::EIO),
        }
    }
    Ok(())
}

/// Optional overlay configuration attached to `os-native` hosts or pod sandboxes.
#[derive(Clone, Debug)]
pub struct NativeOverlayConfig {
    /// Optional Worker base HTTP(S) URL (`https://...`, or loopback `http://...`) for remote
    /// `OverlayRelay` uplink. `None` by default -> ZERO boot or runtime network calls.
    pub overlay_url: Option<String>,
    /// Optional ServiceAuth v2 token for remote `/api/overlay/*`.
    pub token: Option<String>,
    /// Optional `X-OS-Instance` header for remote `/api/overlay/*`.
    pub instance_id: Option<String>,
    /// Tenant identifier for local-only switching (ignored when remote Worker assigns tenant).
    pub tenant: String,
    pub cluster: String,
    pub network: String,
    pub cni_state_dir: Option<PathBuf>,
    pub cni_attachment: Option<NativeCniAttachment>,
    pub shared_switch: Option<Arc<NativeOverlaySwitch>>,
    pub host_driver: HostTunMode,
    pub allowed_peer_cidrs: Vec<String>,
    /// Optional TLS 1.3 client configuration for `https://` / `wss://` overlay uplink calls
    /// (`None` -> [`crate::tls::default_third_party_tls_config`]).
    pub tls_config: Option<Arc<rustls::ClientConfig>>,
}

impl Default for NativeOverlayConfig {
    fn default() -> Self {
        Self {
            overlay_url: None,
            token: None,
            instance_id: None,
            tenant: "u0".to_string(),
            cluster: "default".to_string(),
            network: "default".to_string(),
            cni_state_dir: None,
            cni_attachment: None,
            shared_switch: None,
            host_driver: HostTunMode::Userspace,
            allowed_peer_cidrs: Vec::new(),
            tls_config: None,
        }
    }
}

/// Events delivered from `NativeOverlaySwitch` or remote `OverlayRelay` WS tasks into the
/// owning `KernelActor`'s single-threaded event loop.
pub enum OverlayActorEvent {
    RxPacket { tun_id: u64, pkt: Vec<u8> },
    DropNotice { tun_id: u64, reason: DropReason },
    Hangup { tun_id: u64, errno: Errno },
}

#[derive(Clone)]
struct SwitchPort {
    endpoint_id: String,
    tenant: String,
    network: String,
    ip: Ipv4Addr,
    cidr: Ipv4Cidr,
    ipv6: Option<Ipv6Addr>,
    cidr_v6: Option<Ipv6Cidr>,
    mtu: u16,
    allowed_peer_cidrs: Vec<IpCidr>,
    tun_id: u64,
    actor_tx: mpsc::Sender<OverlayActorEvent>,
    wake: Arc<WakeBus>,
    remote_tx: Option<mpsc::Sender<Vec<u8>>>,
    host_tun_tx: Option<mpsc::Sender<Vec<u8>>>,
}

impl SwitchPort {
    fn policy(&self) -> OverlayEndpointPolicy {
        OverlayEndpointPolicy {
            tenant: self.tenant.clone(),
            leased_ip: self.ip,
            tenant_cidr_v4: self.cidr,
            leased_ipv6: self.ipv6,
            tenant_cidr_v6: self.cidr_v6,
            mtu: self.mtu,
            allowed_peer_cidrs: self.allowed_peer_cidrs.clone(),
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct SwitchCounters {
    pub forwarded_local: u64,
    pub forwarded_remote: u64,
    pub dropped_spoofed_src: u64,
    pub dropped_cross_tenant: u64,
    pub dropped_outside_cidr: u64,
    pub dropped_other: u64,
    pub no_route: u64,
}

#[derive(Default)]
struct SwitchInner {
    /// Keyed strictly by `(tenant, network, ip)` (IPv4 or IPv6) -> structurally prevents cross-tenant routing.
    ports: HashMap<(String, String, IpAddr), SwitchPort>,
    by_endpoint: HashMap<String, Vec<(String, String, IpAddr)>>,
    counters: SwitchCounters,
}

/// Result of submitting a validated TX L3 packet into [`NativeOverlaySwitch`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForwardOutcome {
    DeliveredLocal,
    ForwardedRemote,
    Backpressure,
    NoRoute,
}

/// Thread-safe L3 overlay switch shared across host `KernelActor` and isolated pod sandboxes.
///
/// Enforces the exact same [`OverlayFirewall`] anti-spoofing + cross-tenant rules as `os-vfs`
/// `TunRegistry` and Worker `OverlayRelay` DO (defense in depth).
#[derive(Default)]
pub struct NativeOverlaySwitch {
    inner: Mutex<SwitchInner>,
}

impl std::fmt::Debug for NativeOverlaySwitch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let g = self.inner.lock().unwrap();
        f.debug_struct("NativeOverlaySwitch")
            .field("active_ports", &g.ports.len())
            .field("counters", &g.counters)
            .finish()
    }
}

impl NativeOverlaySwitch {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn counters(&self) -> SwitchCounters {
        self.inner.lock().unwrap().counters.clone()
    }

    pub fn active_port_count(&self) -> usize {
        self.inner.lock().unwrap().by_endpoint.len()
    }

    /// Allocate the lowest unused IPv4 host address inside `cidr` for local-only mode.
    pub fn alloc_local_ip(
        &self,
        tenant: &str,
        network: &str,
        cidr: Ipv4Cidr,
    ) -> Result<Ipv4Addr, Errno> {
        let g = self.inner.lock().unwrap();
        let used: HashSet<Ipv4Addr> = g
            .ports
            .keys()
            .filter(|(t, n, _)| t == tenant && n == network)
            .filter_map(|(_, _, ip)| match *ip {
                IpAddr::V4(v4) => Some(v4),
                IpAddr::V6(_) => None,
            })
            .collect();
        let mut idx = 0u32;
        while let Some(ip) = cidr.host_ip(idx) {
            if !used.contains(&ip) {
                return Ok(ip);
            }
            idx += 1;
        }
        Err(Errno::ENOSPC)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn register_port(
        &self,
        endpoint_id: String,
        tenant: String,
        network: String,
        ip: Ipv4Addr,
        cidr: Ipv4Cidr,
        ipv6: Option<Ipv6Addr>,
        cidr_v6: Option<Ipv6Cidr>,
        mtu: u16,
        allowed_peer_cidrs: Vec<IpCidr>,
        tun_id: u64,
        actor_tx: mpsc::Sender<OverlayActorEvent>,
        wake: Arc<WakeBus>,
        remote_tx: Option<mpsc::Sender<Vec<u8>>>,
        host_tun_tx: Option<mpsc::Sender<Vec<u8>>>,
    ) -> Result<(), Errno> {
        let mut g = self.inner.lock().unwrap();
        let key_v4 = (tenant.clone(), network.clone(), IpAddr::V4(ip));
        if let Some(prev) = g.ports.get(&key_v4)
            && prev.endpoint_id != endpoint_id
        {
            return Err(Errno::EADDRINUSE);
        }
        let key_v6 = ipv6.map(|ip6| (tenant.clone(), network.clone(), IpAddr::V6(ip6)));
        if let Some(ref k6) = key_v6
            && let Some(prev) = g.ports.get(k6)
            && prev.endpoint_id != endpoint_id
        {
            return Err(Errno::EADDRINUSE);
        }
        // Clean up any stale keys previously registered for this same `endpoint_id`.
        if let Some(old_keys) = g.by_endpoint.remove(&endpoint_id) {
            for ok in old_keys {
                if g.ports
                    .get(&ok)
                    .is_some_and(|p| p.endpoint_id == endpoint_id)
                {
                    g.ports.remove(&ok);
                }
            }
        }
        let port = SwitchPort {
            endpoint_id: endpoint_id.clone(),
            tenant,
            network,
            ip,
            cidr,
            ipv6,
            cidr_v6,
            mtu,
            allowed_peer_cidrs,
            tun_id,
            actor_tx,
            wake,
            remote_tx,
            host_tun_tx,
        };
        let mut keys = vec![key_v4.clone()];
        g.ports.insert(key_v4, port.clone());
        if let Some(k6) = key_v6 {
            keys.push(k6.clone());
            g.ports.insert(k6, port);
        }
        g.by_endpoint.insert(endpoint_id, keys);
        Ok(())
    }

    pub fn unregister_endpoint(&self, endpoint_id: &str) {
        let mut g = self.inner.lock().unwrap();
        if let Some(keys) = g.by_endpoint.remove(endpoint_id) {
            for key in keys {
                g.ports.remove(&key);
            }
        }
    }

    pub fn update_port_mtu(&self, endpoint_id: &str, mtu: u16) {
        let mut g = self.inner.lock().unwrap();
        if let Some(keys) = g.by_endpoint.get(endpoint_id).cloned() {
            for key in keys {
                if let Some(port) = g.ports.get_mut(&key) {
                    port.mtu = mtu;
                }
            }
        }
    }

    /// Validate and forward an outbound L3 packet from `sender_endpoint_id`.
    pub fn forward_from_port(
        &self,
        sender_endpoint_id: &str,
        pkt: &[u8],
    ) -> Result<ForwardOutcome, DropReason> {
        let (target_opt, remote_opt, host_tun_opt) = {
            let mut g = self.inner.lock().unwrap();
            let Some(sender_key) = g
                .by_endpoint
                .get(sender_endpoint_id)
                .and_then(|v| v.first())
                .cloned()
            else {
                g.counters.dropped_other += 1;
                return Err(DropReason::MalformedHeader);
            };
            let Some(sender) = g.ports.get(&sender_key) else {
                g.counters.dropped_other += 1;
                return Err(DropReason::MalformedHeader);
            };
            let sender_policy = sender.policy();
            let sender_tenant = sender.tenant.clone();
            let sender_network = sender.network.clone();
            let sender_remote = sender.remote_tx.clone();
            let sender_host_tun = sender.host_tun_tx.clone();

            match OverlayFirewall::check_tx(&sender_policy, pkt) {
                Ok(meta) => {
                    let dst_key = (sender_tenant.clone(), sender_network.clone(), meta.dst);
                    if let Some(dst_port) = g.ports.get(&dst_key) {
                        let dst_policy = dst_port.policy();
                        if let Err(rx_err) = OverlayFirewall::check_rx(&dst_policy, pkt) {
                            g.counters.dropped_other += 1;
                            return Err(rx_err);
                        }
                        let delivered = (
                            dst_port.tun_id,
                            dst_port.actor_tx.clone(),
                            Arc::clone(&dst_port.wake),
                        );
                        g.counters.forwarded_local += 1;
                        (Some(delivered), None, None)
                    } else if let Some(rtx) = sender_remote {
                        g.counters.forwarded_remote += 1;
                        (None, Some(rtx), None)
                    } else if let Some(htx) = sender_host_tun {
                        g.counters.forwarded_remote += 1;
                        (None, None, Some(htx))
                    } else {
                        g.counters.no_route += 1;
                        (None, None, None)
                    }
                }
                Err(mut reason) => {
                    // Explicitly detect targeting another tenant's active port on the switch.
                    if reason == DropReason::OutsideCidr
                        && let Ok(meta) = parse_l3_packet(pkt, sender_policy.mtu)
                        && g.ports
                            .keys()
                            .any(|(t, _, ip)| *ip == meta.dst && t != &sender_tenant)
                    {
                        reason = DropReason::CrossTenant;
                    }
                    match reason {
                        DropReason::SpoofedSource => g.counters.dropped_spoofed_src += 1,
                        DropReason::CrossTenant => g.counters.dropped_cross_tenant += 1,
                        DropReason::OutsideCidr => g.counters.dropped_outside_cidr += 1,
                        _ => g.counters.dropped_other += 1,
                    }
                    return Err(reason);
                }
            }
        };

        if let Some((tun_id, actor_tx, wake)) = target_opt {
            // Bounded drop-tail RX delivery (never grows unboundedly).
            let _ = actor_tx.try_send(OverlayActorEvent::RxPacket {
                tun_id,
                pkt: pkt.to_vec(),
            });
            wake.notify();
            return Ok(ForwardOutcome::DeliveredLocal);
        }
        if let Some(rtx) = remote_opt {
            // Pass raw validated L3 packet to the in-process PQC encryption coordinator,
            // which encrypts via `pqc_tunnel` (`Datagram` mode) and wraps in `[0x02]`.
            return match rtx.try_send(pkt.to_vec()) {
                Ok(()) => Ok(ForwardOutcome::ForwardedRemote),
                Err(mpsc::error::TrySendError::Full(_)) => Ok(ForwardOutcome::Backpressure),
                Err(mpsc::error::TrySendError::Closed(_)) => Ok(ForwardOutcome::NoRoute),
            };
        }
        if let Some(htx) = host_tun_opt {
            return match htx.try_send(pkt.to_vec()) {
                Ok(()) => Ok(ForwardOutcome::ForwardedRemote),
                Err(mpsc::error::TrySendError::Full(_)) => Ok(ForwardOutcome::Backpressure),
                Err(mpsc::error::TrySendError::Closed(_)) => Ok(ForwardOutcome::NoRoute),
            };
        }
        Ok(ForwardOutcome::NoRoute)
    }

    /// Inject a packet arriving from a PQC-authenticated remote peer into `endpoint_id`,
    /// enforcing `OverlayFirewall::check_rx` AND verifying inner `src_ip == peer_assigned_lease_ip`
    /// and `dst_ip == local_assigned_lease_ip` before queuing for TUN read.
    pub fn inject_from_remote_peer(
        &self,
        tenant: &str,
        endpoint_id: &str,
        peer_ip: Option<Ipv4Addr>,
        peer_ipv6: Option<Ipv6Addr>,
        pkt: &[u8],
    ) -> bool {
        let dest = {
            let g = self.inner.lock().unwrap();
            let Some(key) = g.by_endpoint.get(endpoint_id).and_then(|v| v.first()) else {
                return false;
            };
            let Some(port) = g.ports.get(key) else {
                return false;
            };
            if port.tenant != tenant {
                return false;
            }
            let Ok(meta) = OverlayFirewall::check_rx(&port.policy(), pkt) else {
                return false;
            };
            let bound_ok = match (meta.src, meta.dst) {
                (IpAddr::V4(s), IpAddr::V4(d)) => peer_ip == Some(s) && d == port.ip,
                (IpAddr::V6(s), IpAddr::V6(d)) => peer_ipv6 == Some(s) && port.ipv6 == Some(d),
                _ => false,
            };
            if !bound_ok {
                return false;
            }
            (port.tun_id, port.actor_tx.clone(), Arc::clone(&port.wake))
        };
        if dest
            .1
            .try_send(OverlayActorEvent::RxPacket {
                tun_id: dest.0,
                pkt: pkt.to_vec(),
            })
            .is_ok()
        {
            dest.2.notify();
            true
        } else {
            false
        }
    }

    /// Inject a packet arriving from the host Linux TUN interface into `endpoint_id`.
    pub fn inject_from_remote(&self, tenant: &str, endpoint_id: &str, pkt: &[u8]) -> bool {
        let dest = {
            let g = self.inner.lock().unwrap();
            let Some(key) = g.by_endpoint.get(endpoint_id).and_then(|v| v.first()) else {
                return false;
            };
            let Some(port) = g.ports.get(key) else {
                return false;
            };
            if port.tenant != tenant {
                return false;
            }
            if OverlayFirewall::check_rx(&port.policy(), pkt).is_err() {
                return false;
            }
            (port.tun_id, port.actor_tx.clone(), Arc::clone(&port.wake))
        };
        if dest
            .1
            .try_send(OverlayActorEvent::RxPacket {
                tun_id: dest.0,
                pkt: pkt.to_vec(),
            })
            .is_ok()
        {
            dest.2.notify();
            true
        } else {
            false
        }
    }
}

struct RemoteDetachInfo {
    base_url: String,
    token: String,
    instance_id: String,
    cluster: String,
    network: String,
    endpoint_id: String,
    lease_id: u64,
    tls_config: Option<Arc<rustls::ClientConfig>>,
}

struct PendingRemoteUplink {
    ws: WsClientConn,
    lease_ttl_secs: u64,
    detach: RemoteDetachInfo,
    identity: IdentityKeypair,
    relay_session_nonce: String,
    initial_peers: Vec<PeerInfo>,
    local_allowed_cidrs: Vec<IpCidr>,
    credential_allowed_cidrs: Vec<IpCidr>,
}

/// Prepared attachment ready to be committed into [`TunRegistry::commit_set_iff`] and then
/// activated on [`NativeOverlaySwitch`] with its final assigned `tun_id`.
pub struct PendingNativeAttach {
    pub binding: TunBinding,
    remote: Option<PendingRemoteUplink>,
    host_tun_file: Option<std::fs::File>,
}

impl PendingNativeAttach {
    pub fn abort(self) {
        if let Some(rem) = self.remote {
            spawn_detach_request(rem.detach);
        }
    }
}

struct ActiveNativeTun {
    endpoint_id: String,
    tasks: Vec<tokio::task::JoinHandle<()>>,
    host_tun_stop: Option<Arc<AtomicBool>>,
    detach: Option<RemoteDetachInfo>,
}

/// Per-`KernelActor` runtime bridging `vfs::tundev::TunRegistry` to `NativeOverlaySwitch`
/// and (when explicitly configured) the remote Worker `OverlayRelay` WebSocket uplink.
pub struct NativeOverlayRuntime {
    pub cfg: NativeOverlayConfig,
    pub switch: Arc<NativeOverlaySwitch>,
    actor_tx: mpsc::Sender<OverlayActorEvent>,
    pub actor_rx: mpsc::Receiver<OverlayActorEvent>,
    wake: Arc<WakeBus>,
    active: Rc<RefCell<HashMap<u64, ActiveNativeTun>>>,
    sink_tun_weak: Rc<RefCell<Weak<TunRegistry>>>,
}

impl NativeOverlayRuntime {
    pub fn new(cfg: NativeOverlayConfig, wake: Arc<WakeBus>) -> (Self, Rc<dyn TunHostSink>) {
        let switch = cfg.shared_switch.clone().unwrap_or_default();
        let (actor_tx, actor_rx) = mpsc::channel(OVERLAY_CHAN_CAP);
        let active: Rc<RefCell<HashMap<u64, ActiveNativeTun>>> =
            Rc::new(RefCell::new(HashMap::new()));
        let sink_tun_weak: Rc<RefCell<Weak<TunRegistry>>> = Rc::new(RefCell::new(Weak::new()));
        let sink = Rc::new(NativeTunSink {
            switch: Arc::clone(&switch),
            wake: Arc::clone(&wake),
            active: Rc::clone(&active),
            tun_weak: Rc::clone(&sink_tun_weak),
        });
        let rt = Self {
            cfg,
            switch,
            actor_tx,
            actor_rx,
            wake,
            active,
            sink_tun_weak,
        };
        (rt, sink)
    }

    pub fn bind_tun_registry(&self, reg: &Rc<TunRegistry>) {
        *self.sink_tun_weak.borrow_mut() = Rc::downgrade(reg);
    }

    /// Process a single event delivered from the switch or remote uplink into `tun_reg`.
    pub fn apply_event(&self, tun_reg: &TunRegistry, ev: OverlayActorEvent) {
        match ev {
            OverlayActorEvent::RxPacket { tun_id, pkt } => {
                let _ = tun_reg.inject_rx(tun_id, &pkt);
                self.wake.notify();
            }
            OverlayActorEvent::DropNotice { tun_id, reason } => {
                tun_reg.record_tx_drop(tun_id, reason);
            }
            OverlayActorEvent::Hangup { tun_id, errno } => {
                tun_reg.mark_hungup(tun_id, errno);
                self.wake.notify();
            }
        }
    }

    /// Drain all currently queued overlay events without blocking.
    pub fn drain_pending(&mut self, tun_reg: &TunRegistry) -> bool {
        let mut any = false;
        while let Ok(ev) = self.actor_rx.try_recv() {
            self.apply_event(tun_reg, ev);
            any = true;
        }
        any
    }

    pub fn update_mtu(&self, tun_id: u64, mtu: u16) {
        if let Some(ent) = self.active.borrow().get(&tun_id) {
            self.switch.update_port_mtu(&ent.endpoint_id, mtu);
        }
    }

    /// Abort all background remote WS/renewal tasks on `KernelActor` shutdown.
    pub fn shutdown_all(&self) {
        let entries: Vec<(u64, ActiveNativeTun)> = self.active.borrow_mut().drain().collect();
        for (_tun_id, ent) in entries {
            self.switch.unregister_endpoint(&ent.endpoint_id);
            if let Some(ref stop) = ent.host_tun_stop {
                stop.store(true, Ordering::Relaxed);
            }
            for t in ent.tasks {
                t.abort();
            }
            if let Some(d) = ent.detach {
                spawn_detach_request(d);
            }
        }
    }

    /// Phase 1: obtain binding (remote Worker IPAM+WS, CNI descriptor, or local switch IP).
    pub async fn prepare_attach(
        &self,
        prepared: &PreparedTunAttach,
    ) -> Result<PendingNativeAttach, Errno> {
        let mtu = prepared
            .requested_mtu
            .unwrap_or(TUN_DEFAULT_MTU)
            .clamp(TUN_MIN_MTU, TUN_MAX_MTU);
        let allowed_cidrs = parse_allowed_cidrs(&self.cfg.allowed_peer_cidrs)?;

        // 1. Remote Worker `OverlayRelay` uplink (explicit opt-in via `--overlay-url`).
        if let Some(ref base_url) = self.cfg.overlay_url {
            return self
                .prepare_remote_worker(base_url, prepared, mtu, allowed_cidrs)
                .await;
        }

        // 2. Explicit CNI attachment descriptor (either pre-loaded or lazily resolved from `--cni-state`).
        let loaded_cni = if self.cfg.cni_attachment.is_some() {
            self.cfg.cni_attachment.clone()
        } else if let Some(ref cni_dir) = self.cfg.cni_state_dir {
            let lookup_id = self
                .cfg
                .instance_id
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or(&prepared.name);
            NativeCniAttachment::load_nofollow(cni_dir, lookup_id)?
        } else {
            None
        };
        if let Some(cni) = loaded_cni {
            let ip: Ipv4Addr = cni.ip.parse().map_err(|_| Errno::EINVAL)?;
            let cidr_v4 = Ipv4Cidr::parse(&cni.cidr).ok_or(Errno::EINVAL)?;
            let gateway: Ipv4Addr = cni
                .gateway
                .parse()
                .ok()
                .or_else(|| cidr_v4.gateway_addr())
                .ok_or(Errno::EINVAL)?;
            let ipv6: Option<Ipv6Addr> = cni.ipv6.as_deref().and_then(|s| s.parse().ok());
            let cidr_v6 = ipv6.map(|_| derive_tenant_v6_cidr(&cni.tenant));
            let eff_mtu = mtu.min(cni.mtu).clamp(TUN_MIN_MTU, TUN_MAX_MTU);
            let ep_id = if cni.container_id.is_empty() {
                format!("cni-{}", try_new_uuid_v4()?)
            } else {
                cni.container_id.clone()
            };
            let host_tun_file = maybe_open_host_tun(
                self.cfg.host_driver,
                &prepared.name,
                ip,
                cidr_v4.prefix_len,
                eff_mtu,
            )?;
            return Ok(PendingNativeAttach {
                binding: TunBinding {
                    tenant: cni.tenant,
                    network: cni.network,
                    endpoint_id: ep_id,
                    ip,
                    prefix_len: cidr_v4.prefix_len,
                    gateway,
                    cidr_v4,
                    ipv6,
                    cidr_v6,
                    mtu: eff_mtu,
                    max_mtu: cni.mtu.clamp(TUN_MIN_MTU, TUN_MAX_MTU),
                    lease_id: cni.lease_id,
                    allowed_peer_cidrs: allowed_cidrs,
                },
                remote: None,
                host_tun_file,
            });
        }

        // 3. Local-only in-memory `NativeOverlaySwitch` (ZERO network calls!).
        let tenant = self.cfg.tenant.clone();
        let network = if prepared.network.is_empty() {
            self.cfg.network.clone()
        } else {
            prepared.network.clone()
        };
        let cidr_v4 = derive_tenant_v4_cidr(&tenant);
        let gateway = cidr_v4.gateway_addr().ok_or(Errno::EINVAL)?;
        let ip = if let Some(ref req_ip) = prepared.static_ip {
            let parsed: Ipv4Addr = req_ip.parse().map_err(|_| Errno::EINVAL)?;
            if !cidr_v4.is_valid_host_ip(parsed) {
                return Err(Errno::EINVAL);
            }
            parsed
        } else {
            self.switch.alloc_local_ip(&tenant, &network, cidr_v4)?
        };
        let ep_id = format!("local-{}", try_new_uuid_v4()?);
        let host_tun_file = maybe_open_host_tun(
            self.cfg.host_driver,
            &prepared.name,
            ip,
            cidr_v4.prefix_len,
            mtu,
        )?;
        Ok(PendingNativeAttach {
            binding: TunBinding {
                tenant,
                network,
                endpoint_id: ep_id,
                ip,
                prefix_len: cidr_v4.prefix_len,
                gateway,
                cidr_v4,
                ipv6: None,
                cidr_v6: None,
                mtu,
                max_mtu: TUN_MAX_MTU,
                lease_id: 0,
                allowed_peer_cidrs: allowed_cidrs,
            },
            remote: None,
            host_tun_file,
        })
    }

    /// Phase 2: after `TunRegistry::commit_set_iff` assigns `tun_id`, register port on
    /// `NativeOverlaySwitch` and spawn remote WS + renewal tasks (if remote-attached).
    pub fn activate_committed(
        &self,
        tun_id: u64,
        pending: PendingNativeAttach,
    ) -> Result<(), Errno> {
        let PendingNativeAttach {
            binding,
            remote,
            host_tun_file,
        } = pending;

        let mut host_tun_tasks = Vec::new();
        let mut host_tun_stop: Option<Arc<AtomicBool>> = None;
        let host_tun_tx = if let Some(file) = host_tun_file {
            let (tx_chan, mut rx_chan) = mpsc::channel::<Vec<u8>>(OVERLAY_CHAN_CAP);
            let read_file = file.try_clone().map_err(|_| Errno::EIO)?;
            let mut write_file = file;
            let stop = Arc::new(AtomicBool::new(false));
            let reader_stop = Arc::clone(&stop);
            host_tun_stop = Some(stop);
            let writer_h = tokio::task::spawn_blocking(move || {
                use std::io::Write;
                while let Some(pkt) = rx_chan.blocking_recv() {
                    let _ = write_file.write(&pkt);
                }
            });
            let rx_switch = Arc::clone(&self.switch);
            let rx_tenant = binding.tenant.clone();
            let rx_ep = binding.endpoint_id.clone();
            let reader_h = tokio::task::spawn_blocking(move || {
                let mut f = read_file;
                let mut buf = vec![0u8; 65_536];
                while !reader_stop.load(Ordering::Relaxed) {
                    match f.read(&mut buf) {
                        Ok(n) if n > 0 => {
                            let _ = rx_switch.inject_from_remote(&rx_tenant, &rx_ep, &buf[..n]);
                        }
                        Ok(_) => break,
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            if reader_stop.load(Ordering::Relaxed) {
                                break;
                            }
                            std::thread::sleep(Duration::from_millis(5));
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(_) => break,
                    }
                }
            });
            host_tun_tasks.push(writer_h);
            host_tun_tasks.push(reader_h);
            Some(tx_chan)
        } else {
            None
        };

        if let Some(rem) = remote {
            let (mut ws_reader, mut ws_writer) = rem.ws.into_split();
            let (remote_tx, mut remote_rx) = mpsc::channel::<Vec<u8>>(OVERLAY_CHAN_CAP);
            let (ws_out_tx, mut ws_out_rx) = mpsc::channel::<RemoteWsOut>(OVERLAY_CHAN_CAP);
            let (ws_in_tx, mut ws_in_rx) = mpsc::channel::<WsClientMessage>(OVERLAY_CHAN_CAP);

            let mut pqc_mgr = NativeOverlayPqcManager::new(
                binding.endpoint_id.clone(),
                binding.tenant.clone(),
                binding.network.clone(),
                binding.ip,
                binding.ipv6,
                binding.mtu,
                rem.identity,
                rem.relay_session_nonce,
            )?;
            pqc_mgr.set_peer_cidr_policies(rem.local_allowed_cidrs, rem.credential_allowed_cidrs);

            if let Err(e) = self.switch.register_port(
                binding.endpoint_id.clone(),
                binding.tenant.clone(),
                binding.network.clone(),
                binding.ip,
                binding.cidr_v4,
                binding.ipv6,
                binding.cidr_v6,
                binding.mtu,
                binding.allowed_peer_cidrs.clone(),
                tun_id,
                self.actor_tx.clone(),
                Arc::clone(&self.wake),
                Some(remote_tx),
                host_tun_tx,
            ) {
                if let Some(ref stop) = host_tun_stop {
                    stop.store(true, Ordering::Relaxed);
                }
                for t in host_tun_tasks {
                    t.abort();
                }
                spawn_detach_request(rem.detach);
                return Err(e);
            }

            // Seed initial peers from `Welcome` and enqueue `pqc_hello` signals where we initiate.
            let mut pending_ws_control: VecDeque<Vec<u8>> = VecDeque::new();
            let mut signal_queue = NativeSignalQueue::new(MAX_SIGNAL_QUEUE_LEN);
            let seed_now = Instant::now();
            for peer in rem.initial_peers {
                let actions = pqc_mgr.on_peer_joined(peer);
                emit_pqc_ws_actions(
                    &mut pqc_mgr,
                    actions,
                    &ws_out_tx,
                    &mut pending_ws_control,
                    &mut signal_queue,
                    seed_now,
                );
            }

            let writer_task = tokio::spawn(async move {
                while let Some(msg) = ws_out_rx.recv().await {
                    let res = match msg {
                        RemoteWsOut::Text(t) => ws_writer.send_text(&t).await,
                        RemoteWsOut::Binary(b) => ws_writer.send_binary(&b).await,
                        RemoteWsOut::Pong(p) => ws_writer.send_pong(&p).await,
                    };
                    if res.is_err() {
                        break;
                    }
                }
                ws_writer.close().await;
            });

            // Dedicated cancel-safe reader task feeding `pqc_task`.
            let reader_task = tokio::spawn(async move {
                while let Ok(Some(msg)) = ws_reader.recv_message().await {
                    let is_close = matches!(msg, WsClientMessage::Close);
                    if ws_in_tx.send(msg).await.is_err() || is_close {
                        break;
                    }
                }
            });

            let rx_switch = Arc::clone(&self.switch);
            let rx_actor_tx = self.actor_tx.clone();
            let rx_wake = Arc::clone(&self.wake);
            let rx_tenant = binding.tenant.clone();
            let rx_ep = binding.endpoint_id.clone();
            let pqc_task = tokio::spawn(async move {
                let mut hangup_errno = Errno::ENOTCONN;
                let mut rekey_ticker =
                    tokio::time::interval(Duration::from_millis(REKEY_RETRY_BASE_MS));
                rekey_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                rekey_ticker.tick().await;
                let mut signal_ticker =
                    tokio::time::interval(Duration::from_millis(SIGNAL_PACE_DELAY_MS));
                signal_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                signal_ticker.tick().await;
                loop {
                    let loop_now = Instant::now();
                    drain_pending_ws_control(&mut pending_ws_control, &ws_out_tx);
                    signal_queue.drain(&mut pqc_mgr, &ws_out_tx, loop_now);
                    tokio::select! {
                        _ = signal_ticker.tick() => {
                            let now = Instant::now();
                            drain_pending_ws_control(&mut pending_ws_control, &ws_out_tx);
                            signal_queue.drain(&mut pqc_mgr, &ws_out_tx, now);
                        }
                        _ = rekey_ticker.tick() => {
                            let now = Instant::now();
                            let actions = pqc_mgr.poll_rekey_retransmits(now);
                            emit_pqc_ws_actions(&mut pqc_mgr, actions, &ws_out_tx, &mut pending_ws_control, &mut signal_queue, now);
                        }
                        maybe_tx = remote_rx.recv() => {
                            let Some(pkt) = maybe_tx else { break };
                            let now = Instant::now();
                            match pqc_mgr.seal_outbound_l3(&pkt) {
                                Ok(actions) => {
                                    if let Some(reason) = actions.dropped {
                                        let _ = rx_actor_tx.try_send(OverlayActorEvent::DropNotice {
                                            tun_id,
                                            reason,
                                        });
                                    }
                                    emit_pqc_ws_actions(&mut pqc_mgr, actions, &ws_out_tx, &mut pending_ws_control, &mut signal_queue, now);
                                }
                                Err(OutboundSealError::Drop(reason)) => {
                                    let _ = rx_actor_tx.try_send(OverlayActorEvent::DropNotice {
                                        tun_id,
                                        reason,
                                    });
                                }
                                Err(OutboundSealError::NoRoute | OutboundSealError::Backpressure) => {}
                            }
                        }
                        maybe_in = ws_in_rx.recv() => {
                            let Some(msg) = maybe_in else { break };
                            let now = Instant::now();
                            match msg {
                                WsClientMessage::Binary(frame) => {
                                    let src_for_ack = decode_overlay_pqc_envelope(&frame)
                                        .ok()
                                        .map(|e| e.src_id.to_string());
                                    let actions = pqc_mgr.open_inbound_datagram(
                                        OverlayDatagramPath::RelayWebSocket,
                                        None,
                                        &frame,
                                    );
                                    if actions.dropped.is_none()
                                        && let Some(ref src_id) = src_for_ack
                                    {
                                        signal_queue.ack_peer(
                                            src_id,
                                            &["pqc_hello", "pqc_server_hello", "pqc_client_finished"],
                                        );
                                    }
                                    if let Some(ref verified) = actions.inbound_l3 {
                                        if !rx_switch.inject_from_remote_peer(
                                            &rx_tenant,
                                            &rx_ep,
                                            verified.peer_ip,
                                            verified.peer_ipv6,
                                            &verified.packet,
                                        ) {
                                            let _ = rx_actor_tx.try_send(OverlayActorEvent::DropNotice {
                                                tun_id,
                                                reason: DropReason::RxPolicyDenied,
                                            });
                                        }
                                    } else if let Some(reason) = actions.dropped {
                                        let _ = rx_actor_tx.try_send(OverlayActorEvent::DropNotice {
                                            tun_id,
                                            reason,
                                        });
                                    }
                                    emit_pqc_ws_actions(&mut pqc_mgr, actions, &ws_out_tx, &mut pending_ws_control, &mut signal_queue, now);
                                }
                                WsClientMessage::Text(txt) => {
                                    if let Ok(frame) = serde_json::from_str::<OverlayServerFrame>(&txt) {
                                        match frame {
                                            OverlayServerFrame::PeerJoined(peer) => {
                                                signal_queue.clear_peer(&peer.endpoint_id);
                                                let actions = pqc_mgr.on_peer_joined(peer);
                                                emit_pqc_ws_actions(&mut pqc_mgr, actions, &ws_out_tx, &mut pending_ws_control, &mut signal_queue, now);
                                            }
                                            OverlayServerFrame::PeerLeft { endpoint_id, .. } => {
                                                signal_queue.clear_peer(&endpoint_id);
                                                pqc_mgr.on_peer_left(&endpoint_id);
                                            }
                                            OverlayServerFrame::Signal { from_endpoint_id, payload } => {
                                                match payload.get("type").and_then(serde_json::Value::as_str) {
                                                    Some("pqc_server_hello") => {
                                                        signal_queue.ack_peer(&from_endpoint_id, &["pqc_hello"]);
                                                    }
                                                    Some("pqc_client_finished") => {
                                                        signal_queue.ack_peer(&from_endpoint_id, &["pqc_server_hello"]);
                                                    }
                                                    _ => {}
                                                }
                                                let actions = pqc_mgr.on_signal(&from_endpoint_id, &payload);
                                                emit_pqc_ws_actions(&mut pqc_mgr, actions, &ws_out_tx, &mut pending_ws_control, &mut signal_queue, now);
                                            }
                                            OverlayServerFrame::Error {
                                                errno,
                                                message,
                                                to_endpoint_id,
                                                signal_kind,
                                            } => {
                                                if errno == Errno::EAGAIN {
                                                    signal_queue.on_relay_eagain(
                                                        &mut pqc_mgr,
                                                        to_endpoint_id.as_deref(),
                                                        signal_kind.as_deref(),
                                                        &message,
                                                        now,
                                                    );
                                                } else if errno != Errno::EINTR {
                                                    hangup_errno = errno;
                                                }
                                            }
                                            OverlayServerFrame::DropNotice { reason, .. } => {
                                                let _ = rx_actor_tx.try_send(OverlayActorEvent::DropNotice {
                                                    tun_id,
                                                    reason,
                                                });
                                            }
                                            _ => {}
                                        }
                                    }
                                }
                                WsClientMessage::Ping(p) => {
                                    let _ = ws_out_tx.try_send(RemoteWsOut::Pong(p));
                                }
                                WsClientMessage::Close => break,
                            }
                        }
                    }
                }
                let _ = rx_actor_tx
                    .send(OverlayActorEvent::Hangup {
                        tun_id,
                        errno: hangup_errno,
                    })
                    .await;
                rx_wake.notify();
            });

            let renew_secs = (rem.lease_ttl_secs / 3).max(5);
            let renew_base = rem.detach.base_url.clone();
            let renew_tok = rem.detach.token.clone();
            let renew_inst = rem.detach.instance_id.clone();
            let renew_cluster = rem.detach.cluster.clone();
            let renew_net = rem.detach.network.clone();
            let renew_ep = rem.detach.endpoint_id.clone();
            let renew_lease = rem.detach.lease_id;
            let renew_tls = rem.detach.tls_config.clone();
            let renew_actor_tx = self.actor_tx.clone();
            let renew_wake = Arc::clone(&self.wake);
            let renew_task = tokio::spawn(async move {
                let Ok(_) = validate_overlay_base_origin(&renew_base) else {
                    return;
                };
                let client = HttpClient {
                    timeout: Duration::from_secs(10),
                    tls_config: renew_tls,
                    ..HttpClient::default()
                };
                let url = HttpClient::resolve_url(&renew_base, "/api/overlay/renew");
                let hdrs = vec![
                    ("Content-Type".to_string(), "application/json".to_string()),
                    ("X-Process-Token".to_string(), renew_tok),
                    ("X-OS-Instance".to_string(), renew_inst),
                ];
                let body = serde_json::to_vec(&OverlayRenewRequest {
                    cluster: Some(renew_cluster),
                    network: renew_net,
                    endpoint_id: renew_ep,
                    lease_id: renew_lease,
                })
                .unwrap_or_default();
                let mut ticker = tokio::time::interval(Duration::from_secs(renew_secs));
                ticker.tick().await;
                loop {
                    ticker.tick().await;
                    match client.request("POST", &url, &hdrs, &body).await {
                        Ok(r) if r.status == 200 => {}
                        Ok(r) if r.status == 401 || r.status == 403 => {
                            let _ = renew_actor_tx
                                .send(OverlayActorEvent::Hangup {
                                    tun_id,
                                    errno: Errno::EACCES,
                                })
                                .await;
                            renew_wake.notify();
                            break;
                        }
                        Ok(r) if r.status == 404 || r.status == 412 => {
                            let _ = renew_actor_tx
                                .send(OverlayActorEvent::Hangup {
                                    tun_id,
                                    errno: Errno::ESTALE,
                                })
                                .await;
                            renew_wake.notify();
                            break;
                        }
                        _ => {}
                    }
                }
            });

            let mut tasks = vec![writer_task, reader_task, pqc_task, renew_task];
            tasks.extend(host_tun_tasks);
            self.active.borrow_mut().insert(
                tun_id,
                ActiveNativeTun {
                    endpoint_id: binding.endpoint_id,
                    tasks,
                    host_tun_stop,
                    detach: Some(rem.detach),
                },
            );
            return Ok(());
        }

        if let Err(e) = self.switch.register_port(
            binding.endpoint_id.clone(),
            binding.tenant,
            binding.network,
            binding.ip,
            binding.cidr_v4,
            binding.ipv6,
            binding.cidr_v6,
            binding.mtu,
            binding.allowed_peer_cidrs,
            tun_id,
            self.actor_tx.clone(),
            Arc::clone(&self.wake),
            None,
            host_tun_tx,
        ) {
            if let Some(ref stop) = host_tun_stop {
                stop.store(true, Ordering::Relaxed);
            }
            for t in host_tun_tasks {
                t.abort();
            }
            return Err(e);
        }
        self.active.borrow_mut().insert(
            tun_id,
            ActiveNativeTun {
                endpoint_id: binding.endpoint_id,
                tasks: host_tun_tasks,
                host_tun_stop,
                detach: None,
            },
        );
        Ok(())
    }

    async fn prepare_remote_worker(
        &self,
        base_url: &str,
        prepared: &PreparedTunAttach,
        mtu: u16,
        allowed_cidrs: Vec<IpCidr>,
    ) -> Result<PendingNativeAttach, Errno> {
        let _base_origin = validate_overlay_base_origin(base_url)?;
        let token = self.cfg.token.clone().ok_or(Errno::EACCES)?;
        let instance_id = match &self.cfg.instance_id {
            Some(id) => id.clone(),
            None => format!("native-{}", try_new_uuid_v4()?),
        };
        let network = if prepared.network.is_empty() {
            self.cfg.network.clone()
        } else {
            prepared.network.clone()
        };
        let http = HttpClient {
            timeout: Duration::from_secs(15),
            tls_config: self.cfg.tls_config.clone(),
            ..HttpClient::default()
        };

        let attach_req = OverlayAttachRequest {
            cluster: Some(self.cfg.cluster.clone()),
            network: network.clone(),
            ifname: Some(prepared.name.clone()),
            mtu: Some(mtu),
            endpoint_id: None,
            static_ip: prepared.static_ip.clone(),
            host_kind: Some("native".to_string()),
        };
        let req_bytes = serde_json::to_vec(&attach_req).map_err(|_| Errno::EINVAL)?;
        let attach_url = HttpClient::resolve_url(base_url, "/api/overlay/attach");
        let headers = vec![
            ("Content-Type".to_string(), "application/json".to_string()),
            ("X-Process-Token".to_string(), token.clone()),
            ("X-OS-Instance".to_string(), instance_id.clone()),
        ];
        let resp = http
            .request("POST", &attach_url, &headers, &req_bytes)
            .await
            .map_err(|_| Errno::EIO)?;
        if resp.status == 401 || resp.status == 403 {
            return Err(Errno::EACCES);
        }
        if resp.status == 507 {
            return Err(Errno::ENOSPC);
        }
        if resp.status != 200 {
            return Err(Errno::EIO);
        }
        let attached: OverlayAttachReply =
            serde_json::from_slice(&resp.body).map_err(|_| Errno::EIO)?;

        // Prepare detach info immediately after `/api/overlay/attach` succeeded so any subsequent
        // WS connect / Welcome failure releases the IPAM lease instead of leaking it!
        let detach = RemoteDetachInfo {
            base_url: base_url.to_string(),
            token: token.clone(),
            instance_id: instance_id.clone(),
            cluster: self.cfg.cluster.clone(),
            network: attached.network.clone(),
            endpoint_id: attached.endpoint_id.clone(),
            lease_id: attached.lease_id,
            tls_config: self.cfg.tls_config.clone(),
        };

        let parse_res: Result<(Ipv4Addr, Ipv4Cidr, Ipv4Addr, Option<Ipv6Addr>), Errno> = (|| {
            let ip: Ipv4Addr = attached.ip.parse().map_err(|_| Errno::EIO)?;
            let cidr_v4 = Ipv4Cidr::parse(&attached.cidr).ok_or(Errno::EIO)?;
            let gateway: Ipv4Addr = attached
                .gateway
                .parse()
                .ok()
                .or_else(|| cidr_v4.gateway_addr())
                .ok_or(Errno::EIO)?;
            let ipv6 = attached.ipv6.as_deref().and_then(|s| s.parse().ok());
            Ok((ip, cidr_v4, gateway, ipv6))
        })(
        );
        let (ip, cidr_v4, gateway, ipv6) = match parse_res {
            Ok(v) => v,
            Err(e) => {
                spawn_detach_request(detach);
                return Err(e);
            }
        };

        let ws_url = match resolve_validated_overlay_ws_url(base_url, &attached.ws_url) {
            Ok(u) => u,
            Err(e) => {
                spawn_detach_request(detach);
                return Err(e);
            }
        };
        let ws_headers = vec![
            ("X-Process-Token".to_string(), token),
            ("X-OS-Instance".to_string(), instance_id),
        ];
        let mut ws = match http.connect_ws(&ws_url, &ws_headers).await {
            Ok(w) => w,
            Err(_) => {
                spawn_detach_request(detach);
                return Err(Errno::EIO);
            }
        };
        let identity = match IdentityKeypair::generate() {
            Ok(id) => id,
            Err(_) => {
                spawn_detach_request(detach);
                return Err(Errno::EIO);
            }
        };
        let hello = match serde_json::to_string(&OverlayClientFrame::Hello {
            versions: vec![OVERLAY_VERSION],
            ml_dsa_87_pk_b64: Some(encode_base64url(identity.public_key())),
        }) {
            Ok(h) => h,
            Err(_) => {
                spawn_detach_request(detach);
                return Err(Errno::EINVAL);
            }
        };
        if ws.send_text(&hello).await.is_err() {
            spawn_detach_request(detach);
            return Err(Errno::EIO);
        }
        let welcome_res = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                match ws.recv_message().await {
                    Ok(Some(WsClientMessage::Text(txt))) => {
                        if let Ok(OverlayServerFrame::Welcome {
                            mtu: welcome_mtu,
                            relay_session_nonce,
                            allowed_peer_cidrs: welcome_allowed_cidrs,
                            peers,
                            ..
                        }) = serde_json::from_str(&txt)
                        {
                            let Some(nonce) = relay_session_nonce else {
                                return Err(Errno::EIO);
                            };
                            let Ok(decoded) = decode_base64url(&nonce) else {
                                return Err(Errno::EINVAL);
                            };
                            if decoded.len() < 16 {
                                return Err(Errno::EINVAL);
                            }
                            if welcome_allowed_cidrs.len() > OVERLAY_MAX_PEER_CIDRS {
                                return Err(Errno::EINVAL);
                            }
                            let cred_cidrs = parse_allowed_cidrs(&welcome_allowed_cidrs)?;
                            return Ok((welcome_mtu, nonce, cred_cidrs, peers));
                        }
                        if let Ok(OverlayServerFrame::Error { errno, .. }) =
                            serde_json::from_str(&txt)
                        {
                            return Err(errno);
                        }
                    }
                    Ok(Some(WsClientMessage::Ping(_))) | Ok(Some(WsClientMessage::Binary(_))) => {}
                    Ok(Some(WsClientMessage::Close)) | Ok(None) | Err(_) => {
                        return Err(Errno::ECONNRESET);
                    }
                }
            }
        })
        .await;
        let (welcome_mtu, relay_session_nonce, credential_allowed_cidrs, initial_peers) =
            match welcome_res {
                Ok(Ok(v)) => v,
                Ok(Err(e)) => {
                    spawn_detach_request(detach);
                    return Err(e);
                }
                Err(_) => {
                    spawn_detach_request(detach);
                    return Err(Errno::ETIMEDOUT);
                }
            };

        let Some(effective_cidrs) = intersect_peer_cidrs(&allowed_cidrs, &credential_allowed_cidrs)
        else {
            spawn_detach_request(detach);
            return Err(Errno::EACCES);
        };

        let cidr_v6 = ipv6.map(|_| derive_tenant_v6_cidr(&attached.tenant));
        let requested_inner_mtu = attached.mtu.min(welcome_mtu);
        let Some(eff_mtu) = negotiated_pqc_inner_mtu(
            requested_inner_mtu,
            OVERLAY_OUTER_WIRE_MAX_BYTES as u16,
            attached.endpoint_id.len(),
        ) else {
            spawn_detach_request(detach);
            return Err(Errno::EINVAL);
        };
        Ok(PendingNativeAttach {
            binding: TunBinding {
                tenant: attached.tenant,
                network: attached.network,
                endpoint_id: attached.endpoint_id,
                ip,
                prefix_len: attached.prefix_len,
                gateway,
                cidr_v4,
                ipv6,
                cidr_v6,
                mtu: eff_mtu,
                max_mtu: eff_mtu,
                lease_id: attached.lease_id,
                allowed_peer_cidrs: effective_cidrs,
            },
            remote: Some(PendingRemoteUplink {
                ws,
                lease_ttl_secs: attached.lease_ttl_secs,
                detach,
                identity,
                relay_session_nonce,
                initial_peers,
                local_allowed_cidrs: allowed_cidrs,
                credential_allowed_cidrs,
            }),
            host_tun_file: None,
        })
    }
}

struct NativeTunSink {
    switch: Arc<NativeOverlaySwitch>,
    wake: Arc<WakeBus>,
    active: Rc<RefCell<HashMap<u64, ActiveNativeTun>>>,
    tun_weak: Rc<RefCell<Weak<TunRegistry>>>,
}

impl TunHostSink for NativeTunSink {
    fn on_tx(&self, tun_id: u64, pkt: &[u8]) -> vfs::Result<bool> {
        let ep_id = {
            let g = self.active.borrow();
            match g.get(&tun_id) {
                Some(ent) => ent.endpoint_id.clone(),
                None => return Ok(false),
            }
        };
        match self.switch.forward_from_port(&ep_id, pkt) {
            Ok(ForwardOutcome::DeliveredLocal | ForwardOutcome::ForwardedRemote) => Ok(true),
            Ok(ForwardOutcome::Backpressure) => Err(Errno::EAGAIN),
            Ok(ForwardOutcome::NoRoute) => {
                if let Some(reg) = self.tun_weak.borrow().upgrade() {
                    reg.record_tx_no_route(tun_id);
                }
                Ok(true)
            }
            Err(reason) => {
                if let Some(reg) = self.tun_weak.borrow().upgrade() {
                    reg.record_tx_drop(tun_id, reason);
                }
                Ok(true)
            }
        }
    }

    fn on_wake(&self, _tun_id: u64) {
        self.wake.notify();
    }

    fn on_close(&self, tun_id: u64, _endpoint_id: &str) {
        if let Some(ent) = self.active.borrow_mut().remove(&tun_id) {
            self.switch.unregister_endpoint(&ent.endpoint_id);
            if let Some(ref stop) = ent.host_tun_stop {
                stop.store(true, Ordering::Relaxed);
            }
            for t in ent.tasks {
                t.abort();
            }
            if let Some(d) = ent.detach {
                spawn_detach_request(d);
            }
        }
        self.wake.notify();
    }
}

fn validate_overlay_base_origin(base_url: &str) -> Result<String, Errno> {
    crate::cluster_http::canonical_origin(base_url).map_err(|_| Errno::EACCES)
}

fn resolve_validated_overlay_ws_url(base_url: &str, ws_url: &str) -> Result<String, Errno> {
    let base_origin = validate_overlay_base_origin(base_url)?;
    let trimmed = ws_url.trim();
    if trimmed.is_empty()
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_control() || b == b' ' || b == b'\\')
        || trimmed.contains('#')
    {
        return Err(Errno::EACCES);
    }
    let candidate_http = if let Some(rest) = trimmed.strip_prefix("ws://") {
        format!("http://{rest}")
    } else if let Some(rest) = trimmed.strip_prefix("wss://") {
        format!("https://{rest}")
    } else if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        trimmed.to_string()
    } else if trimmed.starts_with('/') && !trimmed.starts_with("//") {
        HttpClient::resolve_url(base_url, trimmed)
    } else {
        return Err(Errno::EACCES);
    };
    let ws_origin =
        crate::cluster_http::canonical_origin(&candidate_http).map_err(|_| Errno::EACCES)?;
    if ws_origin != base_origin {
        return Err(Errno::EACCES);
    }
    if let Some(rest) = candidate_http.strip_prefix("https://") {
        Ok(format!("wss://{rest}"))
    } else if let Some(rest) = candidate_http.strip_prefix("http://") {
        Ok(format!("ws://{rest}"))
    } else {
        Err(Errno::EACCES)
    }
}

fn spawn_detach_request(info: RemoteDetachInfo) {
    if validate_overlay_base_origin(&info.base_url).is_err() {
        return;
    }
    tokio::spawn(async move {
        let client = HttpClient {
            timeout: Duration::from_secs(5),
            tls_config: info.tls_config,
            ..HttpClient::default()
        };
        let url = HttpClient::resolve_url(&info.base_url, "/api/overlay/detach");
        let hdrs = vec![
            ("Content-Type".to_string(), "application/json".to_string()),
            ("X-Process-Token".to_string(), info.token),
            ("X-OS-Instance".to_string(), info.instance_id),
        ];
        let body = serde_json::to_vec(&OverlayDetachRequest {
            cluster: Some(info.cluster),
            network: info.network,
            endpoint_id: info.endpoint_id,
            lease_id: info.lease_id,
        })
        .unwrap_or_default();
        let _ = client.request("POST", &url, &hdrs, &body).await;
    });
}

fn maybe_open_host_tun(
    mode: HostTunMode,
    ifname: &str,
    ip: Ipv4Addr,
    prefix_len: u8,
    mtu: u16,
) -> Result<Option<std::fs::File>, Errno> {
    if mode == HostTunMode::Userspace {
        return Ok(None);
    }
    #[cfg(target_os = "linux")]
    {
        match open_linux_host_tun(ifname, ip, prefix_len, mtu) {
            Ok(f) => Ok(Some(f)),
            Err(_) if mode == HostTunMode::LinuxAuto => Ok(None),
            Err(e) => Err(e),
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (ifname, ip, prefix_len, mtu);
        if mode == HostTunMode::LinuxRequired {
            return Err(Errno::ENOSYS);
        }
        Ok(None)
    }
}

#[cfg(target_os = "linux")]
fn open_linux_host_tun(
    ifname: &str,
    ip: Ipv4Addr,
    prefix_len: u8,
    mtu: u16,
) -> Result<std::fs::File, Errno> {
    if !(1..=32).contains(&prefix_len) {
        return Err(Errno::EINVAL);
    }
    let dev = CString::new("/dev/net/tun").map_err(|_| Errno::EINVAL)?;
    let fd = unsafe {
        libc::open(
            dev.as_ptr(),
            libc::O_RDWR | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(Errno::EPERM);
    }
    let mut ifr = [0u8; 40];
    let nb = ifname.as_bytes();
    let n = nb.len().min(15);
    ifr[..n].copy_from_slice(&nb[..n]);
    let flags: u16 = 0x1001; // IFF_TUN | IFF_NO_PI
    ifr[16..18].copy_from_slice(&flags.to_ne_bytes());
    const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
    if unsafe { libc::ioctl(fd, TUNSETIFF as _, ifr.as_mut_ptr()) } < 0 {
        unsafe { libc::close(fd) };
        return Err(Errno::EPERM);
    }
    let sock = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if sock < 0 {
        unsafe { libc::close(fd) };
        return Err(Errno::EIO);
    }
    let cfg_res: Result<(), Errno> = (|| {
        let mut req = [0u8; 40];
        req[..n].copy_from_slice(&nb[..n]);
        req[16..18].copy_from_slice(&(libc::AF_INET as u16).to_ne_bytes());
        req[20..24].copy_from_slice(&ip.octets());
        if unsafe { libc::ioctl(sock, libc::SIOCSIFADDR as _, req.as_mut_ptr()) } < 0 {
            return Err(Errno::EPERM);
        }

        let mask = !0u32 << (32 - u32::from(prefix_len));
        let mut req = [0u8; 40];
        req[..n].copy_from_slice(&nb[..n]);
        req[16..18].copy_from_slice(&(libc::AF_INET as u16).to_ne_bytes());
        req[20..24].copy_from_slice(&Ipv4Addr::from(mask).octets());
        if unsafe { libc::ioctl(sock, libc::SIOCSIFNETMASK as _, req.as_mut_ptr()) } < 0 {
            return Err(Errno::EPERM);
        }

        let mut req = [0u8; 40];
        req[..n].copy_from_slice(&nb[..n]);
        req[16..20].copy_from_slice(&(mtu as i32).to_ne_bytes());
        if unsafe { libc::ioctl(sock, libc::SIOCSIFMTU as _, req.as_mut_ptr()) } < 0 {
            return Err(Errno::EPERM);
        }

        // Preserve existing interface flags before bringing link UP.
        let mut req = [0u8; 40];
        req[..n].copy_from_slice(&nb[..n]);
        if unsafe { libc::ioctl(sock, libc::SIOCGIFFLAGS as _, req.as_mut_ptr()) } < 0 {
            return Err(Errno::EPERM);
        }
        let cur_flags = i16::from_ne_bytes([req[16], req[17]]);
        let new_flags = cur_flags | ((libc::IFF_UP | libc::IFF_RUNNING) as i16);
        req[16..18].copy_from_slice(&new_flags.to_ne_bytes());
        if unsafe { libc::ioctl(sock, libc::SIOCSIFFLAGS as _, req.as_mut_ptr()) } < 0 {
            return Err(Errno::EPERM);
        }
        Ok(())
    })();
    unsafe { libc::close(sock) };
    if let Err(e) = cfg_res {
        unsafe { libc::close(fd) };
        return Err(e);
    }
    // SAFETY: `fd` is a live owned file descriptor.
    Ok(unsafe { std::fs::File::from_raw_fd(fd) })
}

fn is_rekey_control_envelope(envelope: &[u8]) -> bool {
    decode_overlay_pqc_envelope(envelope)
        .ok()
        .and_then(|env| env.payload.first().copied())
        .is_some_and(|t| matches!(t, FRAME_REKEY_INIT | FRAME_REKEY_RESP))
}

fn drain_pending_ws_control(
    pending: &mut VecDeque<Vec<u8>>,
    ws_out_tx: &mpsc::Sender<RemoteWsOut>,
) {
    while let Some(front) = pending.front() {
        match ws_out_tx.try_send(RemoteWsOut::Binary(front.clone())) {
            Ok(()) => {
                let _ = pending.pop_front();
            }
            Err(_) => break,
        }
    }
}

#[derive(Clone, Debug)]
struct QueuedOverlaySignal {
    to_endpoint_id: String,
    signal_kind: Option<String>,
    is_pqc: bool,
    serialized: String,
    attempts: u32,
}

#[derive(Clone, Debug)]
struct SentOverlaySignal {
    item: QueuedOverlaySignal,
    sent_at: Instant,
}

/// Bounded paced outbound `OverlayClientFrame::Signal` queue for `os-native` overlay uplinks:
/// - Retries local `ws_out_tx` backpressure (`Full`) with exponential backoff instead of discarding
///   initial `pqc_hello` / `pqc_server_hello` / `pqc_client_finished` flights (M5).
/// - Targets exact `(to_endpoint_id, signal_kind)` from `OverlayRelay` `EAGAIN` error responses
///   without replaying another peer's already-accepted `pqc_hello` nonce (M5).
/// - Prioritizes critical PQC handshake signals ahead of non-PQC signals and holds bare
///   `FRAME_DATA` envelopes locally while `pqc_client_finished` for that peer is still unsent (`#850`).
struct NativeSignalQueue {
    max_len: usize,
    pending: VecDeque<QueuedOverlaySignal>,
    recent_sent: VecDeque<SentOverlaySignal>,
    deferred_pqc: HashMap<(String, String), (u32, Instant)>,
    held_data_envelopes: VecDeque<(String, Vec<u8>)>,
    backoff_until: Option<Instant>,
}

impl NativeSignalQueue {
    fn new(max_len: usize) -> Self {
        Self {
            max_len: max_len.max(1),
            pending: VecDeque::new(),
            recent_sent: VecDeque::new(),
            deferred_pqc: HashMap::new(),
            held_data_envelopes: VecDeque::new(),
            backoff_until: None,
        }
    }

    fn classify_signal(sig: &OverlayClientFrame) -> Option<(String, Option<String>, bool)> {
        let OverlayClientFrame::Signal {
            to_endpoint_id,
            payload,
        } = sig
        else {
            return None;
        };
        let kind = payload
            .get("type")
            .and_then(serde_json::Value::as_str)
            .or_else(|| {
                payload
                    .get("sdp")
                    .and_then(|s| s.get("type"))
                    .and_then(serde_json::Value::as_str)
            })
            .or_else(|| payload.get("candidate").map(|_| "candidate"))
            .map(ToOwned::to_owned);
        let is_pqc = matches!(
            kind.as_deref(),
            Some("pqc_hello" | "pqc_server_hello" | "pqc_client_finished" | "pqc_rehandshake")
        );
        Some((to_endpoint_id.clone(), kind, is_pqc))
    }

    fn insert_prioritized(&mut self, item: QueuedOverlaySignal) {
        if !item.is_pqc {
            self.pending.push_back(item);
            return;
        }
        if let Some(pos) = self.pending.iter().position(|e| !e.is_pqc) {
            self.pending.insert(pos, item);
        } else {
            self.pending.push_back(item);
        }
    }

    fn schedule_deferred_pqc(
        &mut self,
        mgr: &mut NativeOverlayPqcManager,
        peer_id: &str,
        kind: &str,
        now: Instant,
    ) {
        let key = (peer_id.to_string(), kind.to_string());
        let next_attempts = self.deferred_pqc.get(&key).map_or(1, |(a, _)| a.saturating_add(1));
        if next_attempts > MAX_SIGNAL_RETRIES {
            self.deferred_pqc.remove(&key);
            mgr.stats.signal_retries_exhausted += 1;
            mgr.on_handshake_signal_exhausted(peer_id, kind, now);
            return;
        }
        let shift = next_attempts.saturating_sub(1).min(5);
        let delay_ms = (SIGNAL_RETRY_BASE_MS << shift).min(SIGNAL_RETRY_MAX_MS);
        self.deferred_pqc
            .insert(key, (next_attempts, now + Duration::from_millis(delay_ms)));
        mgr.stats.signal_retries_scheduled += 1;
    }

    fn enqueue(
        &mut self,
        mgr: &mut NativeOverlayPqcManager,
        sig: OverlayClientFrame,
        now: Instant,
    ) -> bool {
        let Ok(serialized) = serde_json::to_string(&sig) else {
            return false;
        };
        if serialized.len() > OVERLAY_SIGNAL_MAX_BYTES {
            return false;
        }
        let Some((to_endpoint_id, signal_kind, is_pqc)) = Self::classify_signal(&sig) else {
            return false;
        };
        if is_pqc && let Some(ref k) = signal_kind {
            self.pending
                .retain(|e| !(e.to_endpoint_id == to_endpoint_id && e.signal_kind.as_deref() == Some(k.as_str())));
        }
        if self.pending.len() >= self.max_len && is_pqc {
            if let Some(drop_pos) = self.pending.iter().position(|e| !e.is_pqc) {
                self.pending.remove(drop_pos);
            }
        }
        if self.pending.len() >= self.max_len {
            if is_pqc && let Some(ref k) = signal_kind {
                self.schedule_deferred_pqc(mgr, &to_endpoint_id, k, now);
            }
            return false;
        }
        if is_pqc && let Some(ref k) = signal_kind {
            self.deferred_pqc.remove(&(to_endpoint_id.clone(), k.clone()));
        }
        self.insert_prioritized(QueuedOverlaySignal {
            to_endpoint_id,
            signal_kind,
            is_pqc,
            serialized,
            attempts: 0,
        });
        true
    }

    fn has_pending_client_finished(&self, peer_id: &str) -> bool {
        self.deferred_pqc
            .contains_key(&(peer_id.to_string(), "pqc_client_finished".to_string()))
            || self.pending.iter().any(|e| {
                e.to_endpoint_id == peer_id && e.signal_kind.as_deref() == Some("pqc_client_finished")
            })
    }

    fn hold_data_envelope(&mut self, peer_id: String, env: Vec<u8>) {
        if self.held_data_envelopes.len() < MAX_PENDING_WS_CONTROL {
            self.held_data_envelopes.push_back((peer_id, env));
        }
    }

    fn clear_peer(&mut self, peer_id: &str) {
        self.pending.retain(|e| e.to_endpoint_id != peer_id);
        self.recent_sent.retain(|e| e.item.to_endpoint_id != peer_id);
        self.deferred_pqc.retain(|(p, _), _| p != peer_id);
        self.held_data_envelopes.retain(|(p, _)| p != peer_id);
    }

    fn ack_peer(&mut self, peer_id: &str, kinds: &[&str]) {
        self.pending.retain(|e| {
            !(e.to_endpoint_id == peer_id
                && e.signal_kind.as_deref().is_some_and(|k| kinds.contains(&k)))
        });
        self.recent_sent.retain(|e| {
            !(e.item.to_endpoint_id == peer_id
                && e.item.signal_kind.as_deref().is_some_and(|k| kinds.contains(&k)))
        });
        self.deferred_pqc
            .retain(|(p, k), _| !(p == peer_id && kinds.contains(&k.as_str())));
    }

    fn is_relevant(mgr: &NativeOverlayPqcManager, item: &QueuedOverlaySignal) -> bool {
        if !mgr.peers.contains_key(&item.to_endpoint_id) {
            return false;
        }
        if item.is_pqc
            && let Some(ref kind) = item.signal_kind
        {
            return mgr.is_pqc_signal_relevant(&item.to_endpoint_id, kind);
        }
        true
    }

    fn requeue_with_backoff(
        &mut self,
        mgr: &mut NativeOverlayPqcManager,
        mut item: QueuedOverlaySignal,
        now: Instant,
    ) {
        item.attempts = item.attempts.saturating_add(1);
        if item.attempts > MAX_SIGNAL_RETRIES {
            mgr.stats.signal_retries_exhausted += 1;
            if let Some(ref kind) = item.signal_kind {
                mgr.on_handshake_signal_exhausted(&item.to_endpoint_id, kind, now);
            }
            return;
        }
        let shift = item.attempts.saturating_sub(1).min(5);
        let delay_ms = (SIGNAL_RETRY_BASE_MS << shift).min(SIGNAL_RETRY_MAX_MS);
        let target = now + Duration::from_millis(delay_ms);
        self.backoff_until = Some(self.backoff_until.map_or(target, |cur| cur.max(target)));
        if self.pending.len() >= self.max_len {
            if let Some(pos) = self.pending.iter().position(|e| !e.is_pqc) {
                self.pending.remove(pos);
            } else if item.is_pqc
                && let Some(ref kind) = item.signal_kind
            {
                self.deferred_pqc.insert(
                    (item.to_endpoint_id.clone(), kind.clone()),
                    (item.attempts, target),
                );
                mgr.stats.signal_retries_scheduled += 1;
                return;
            }
        }
        self.pending.push_front(item);
        mgr.stats.signal_retries_scheduled += 1;
    }

    fn on_relay_eagain(
        &mut self,
        mgr: &mut NativeOverlayPqcManager,
        to_endpoint_id: Option<&str>,
        signal_kind: Option<&str>,
        message: &str,
        now: Instant,
    ) {
        // Ignore binary datagram `max_bytes_per_sec` EAGAIN responses.
        if signal_kind.is_none() && message.contains("max_bytes_per_sec") {
            return;
        }
        let ttl = Duration::from_millis(RECENT_SIGNAL_TTL_MS);
        while self
            .recent_sent
            .front()
            .is_some_and(|e| now.saturating_duration_since(e.sent_at) > ttl)
        {
            self.recent_sent.pop_front();
        }
        if let Some(target_peer) = to_endpoint_id.filter(|s| !s.is_empty()) {
            let match_pos = self.recent_sent.iter().rposition(|e| {
                e.item.to_endpoint_id == target_peer
                    && signal_kind
                        .filter(|s| !s.is_empty())
                        .is_none_or(|want| e.item.signal_kind.as_deref() == Some(want))
            });
            if let Some(pos) = match_pos {
                let sent = self.recent_sent.remove(pos).expect("checked pos");
                if Self::is_relevant(mgr, &sent.item) {
                    self.requeue_with_backoff(mgr, sent.item, now);
                }
                return;
            }
            if let Some(kind) = signal_kind.filter(|s| {
                matches!(
                    *s,
                    "pqc_hello" | "pqc_server_hello" | "pqc_client_finished" | "pqc_rehandshake"
                )
            }) && mgr.materialize_pqc_signal(target_peer, kind).is_some()
            {
                self.schedule_deferred_pqc(mgr, target_peer, kind, now);
            }
            return;
        }
        // Legacy relay without `to_endpoint_id` metadata: retry most recent unacked signal.
        while let Some(sent) = self.recent_sent.pop_back() {
            if Self::is_relevant(mgr, &sent.item) {
                self.requeue_with_backoff(mgr, sent.item, now);
                return;
            }
        }
    }

    fn drain(
        &mut self,
        mgr: &mut NativeOverlayPqcManager,
        ws_out_tx: &mpsc::Sender<RemoteWsOut>,
        now: Instant,
    ) {
        let due_deferred: Vec<(String, String, u32)> = self
            .deferred_pqc
            .iter()
            .filter(|(_, (_, due))| now >= *due)
            .map(|((p, k), (a, _))| (p.clone(), k.clone(), *a))
            .collect();
        for (peer_id, kind, attempts) in due_deferred {
            if self.pending.len() >= self.max_len {
                break;
            }
            let Some(frame) = mgr.materialize_pqc_signal(&peer_id, &kind) else {
                self.deferred_pqc.remove(&(peer_id, kind));
                continue;
            };
            let Ok(serialized) = serde_json::to_string(&frame) else {
                self.deferred_pqc.remove(&(peer_id, kind));
                continue;
            };
            if serialized.len() > OVERLAY_SIGNAL_MAX_BYTES {
                self.deferred_pqc.remove(&(peer_id, kind));
                continue;
            }
            self.deferred_pqc.remove(&(peer_id.clone(), kind.clone()));
            self.insert_prioritized(QueuedOverlaySignal {
                to_endpoint_id: peer_id,
                signal_kind: Some(kind),
                is_pqc: true,
                serialized,
                attempts,
            });
        }

        if self.backoff_until.is_some_and(|until| now < until) {
            return;
        }
        let mut sent_this_burst = 0usize;
        let ttl = Duration::from_millis(RECENT_SIGNAL_TTL_MS);
        while let Some(front) = self.pending.front() {
            if !Self::is_relevant(mgr, front) {
                self.pending.pop_front();
                continue;
            }
            if sent_this_burst >= SIGNAL_PACE_BURST {
                self.backoff_until = Some(now + Duration::from_millis(SIGNAL_PACE_DELAY_MS));
                break;
            }
            match ws_out_tx.try_send(RemoteWsOut::Text(front.serialized.clone())) {
                Ok(()) => {
                    let item = self.pending.pop_front().expect("checked front");
                    sent_this_burst += 1;
                    self.recent_sent.push_back(SentOverlaySignal {
                        item,
                        sent_at: now,
                    });
                    while self.recent_sent.len() > MAX_RECENT_SIGNALS
                        || self
                            .recent_sent
                            .front()
                            .is_some_and(|e| now.saturating_duration_since(e.sent_at) > ttl)
                    {
                        self.recent_sent.pop_front();
                    }
                }
                Err(mpsc::error::TrySendError::Full(_)) => {
                    let mut item = self.pending.pop_front().expect("checked front");
                    item.attempts = item.attempts.saturating_add(1);
                    if item.attempts > MAX_SIGNAL_RETRIES {
                        mgr.stats.signal_retries_exhausted += 1;
                        if let Some(ref kind) = item.signal_kind {
                            mgr.on_handshake_signal_exhausted(&item.to_endpoint_id, kind, now);
                        }
                        continue;
                    }
                    let shift = item.attempts.saturating_sub(1).min(5);
                    let delay_ms = (SIGNAL_RETRY_BASE_MS << shift).min(SIGNAL_RETRY_MAX_MS);
                    self.backoff_until = Some(now + Duration::from_millis(delay_ms));
                    mgr.stats.signal_retries_scheduled += 1;
                    self.pending.push_front(item);
                    break;
                }
                Err(mpsc::error::TrySendError::Closed(_)) => break,
            }
        }

        // Flush any bare data envelopes that were held waiting on `pqc_client_finished`!
        let mut still_held = VecDeque::new();
        while let Some((dst_peer_id, env)) = self.held_data_envelopes.pop_front() {
            if !mgr.peers.contains_key(&dst_peer_id) {
                continue;
            }
            if self.has_pending_client_finished(&dst_peer_id) {
                still_held.push_back((dst_peer_id, env));
            } else {
                let _ = mgr.dispatch_envelope(&dst_peer_id, env, Some(ws_out_tx));
            }
        }
        self.held_data_envelopes = still_held;
    }
}

fn emit_pqc_ws_actions(
    mgr: &mut NativeOverlayPqcManager,
    actions: PqcOverlayActions,
    ws_out_tx: &mpsc::Sender<RemoteWsOut>,
    pending_ws_control: &mut VecDeque<Vec<u8>>,
    signal_queue: &mut NativeSignalQueue,
    now: Instant,
) {
    drain_pending_ws_control(pending_ws_control, ws_out_tx);
    for sig in actions.signals {
        let _ = signal_queue.enqueue(mgr, sig, now);
    }
    signal_queue.drain(mgr, ws_out_tx, now);
    for (dst_peer_id, env) in actions.envelopes {
        let is_ctrl = is_rekey_control_envelope(&env);
        if is_ctrl {
            if (!pending_ws_control.is_empty()
                || mgr
                    .dispatch_envelope(&dst_peer_id, env.clone(), Some(ws_out_tx))
                    .is_none())
                && pending_ws_control.len() < MAX_PENDING_WS_CONTROL
            {
                pending_ws_control.push_back(env);
            }
        } else if signal_queue.has_pending_client_finished(&dst_peer_id) {
            signal_queue.hold_data_envelope(dst_peer_id, env);
        } else {
            let _ = mgr.dispatch_envelope(&dst_peer_id, env, Some(ws_out_tx));
        }
    }
}

fn parse_allowed_cidrs(entries: &[String]) -> Result<Vec<IpCidr>, Errno> {
    entries
        .iter()
        .map(|s| IpCidr::parse(s).ok_or(Errno::EINVAL))
        .collect()
}

/// Strictly check `ip` against BOTH local firewall config and authoritative server credential
/// CIDR allowlists for `ip`'s actual IP family (`V4` vs `V6`).
fn ip_allowed_by_policies(local: &[IpCidr], credential: &[IpCidr], ip: IpAddr) -> bool {
    let local_ok = local.is_empty() || local.iter().any(|c| c.contains(ip));
    let cred_ok = credential.is_empty() || credential.iter().any(|c| c.contains(ip));
    local_ok && cred_ok
}

/// Intersect local and credential `allowed_peer_cidrs` lists monotonically.
/// Returns `None` (fail closed!) when both lists are non-empty and share NO common CIDR overlap
/// (never collapsing a disjoint intersection into an empty allow-all list).
fn intersect_peer_cidrs(local: &[IpCidr], credential: &[IpCidr]) -> Option<Vec<IpCidr>> {
    if local.is_empty() {
        return Some(credential.to_vec());
    }
    if credential.is_empty() {
        return Some(local.to_vec());
    }
    let mut out = Vec::new();
    for lc in local {
        for cc in credential {
            if let Some(inter) = lc.intersect(*cc)
                && !out.contains(&inter)
            {
                out.push(inter);
            }
        }
    }
    if out.is_empty() || out.len() > OVERLAY_MAX_PEER_CIDRS {
        None
    } else {
        Some(out)
    }
}

#[test]
fn invalid_allowlist_entries_fail_closed() {
    for entries in [
        vec!["invalid".into()],
        vec!["10.0.0.0/8".into(), "bad".into()],
    ] {
        assert_eq!(parse_allowed_cidrs(&entries), Err(Errno::EINVAL));
    }
}

#[test]
fn overlay_rejects_non_loopback_base_and_cross_origin_ws_url() {
    // Non-loopback cleartext base_url must fail closed before transmitting X-Process-Token.
    assert_eq!(
        validate_overlay_base_origin("http://192.0.2.10:8787"),
        Err(Errno::EACCES)
    );
    assert_eq!(
        validate_overlay_base_origin("http://evil.example.com:8787"),
        Err(Errno::EACCES)
    );
    // Both loopback and non-loopback `https://` base URLs are accepted (default port 443).
    assert_eq!(
        validate_overlay_base_origin("https://127.0.0.1:8787"),
        Ok("https://127.0.0.1:8787".to_string())
    );
    assert_eq!(
        validate_overlay_base_origin("https://relay.example.com"),
        Ok("https://relay.example.com:443".to_string())
    );
    assert_eq!(
        validate_overlay_base_origin("https://192.0.2.10:8787"),
        Ok("https://192.0.2.10:8787".to_string())
    );

    // Loopback http:// base_url + relative or exact same-origin ws:// succeeds.
    assert_eq!(
        resolve_validated_overlay_ws_url("http://127.0.0.1:8787", "/api/overlay/ws?lease=1"),
        Ok("ws://127.0.0.1:8787/api/overlay/ws?lease=1".to_string())
    );
    assert_eq!(
        resolve_validated_overlay_ws_url(
            "http://127.0.0.1:8787",
            "ws://127.0.0.1:8787/api/overlay/ws"
        ),
        Ok("ws://127.0.0.1:8787/api/overlay/ws".to_string())
    );

    // https:// base_url + relative or exact same-origin wss:// (default port 443) succeeds.
    assert_eq!(
        resolve_validated_overlay_ws_url("https://relay.example.com", "/api/overlay/ws?lease=1"),
        Ok("wss://relay.example.com/api/overlay/ws?lease=1".to_string())
    );
    assert_eq!(
        resolve_validated_overlay_ws_url(
            "https://relay.example.com",
            "wss://relay.example.com:443/api/overlay/ws"
        ),
        Ok("wss://relay.example.com:443/api/overlay/ws".to_string())
    );
    assert_eq!(
        resolve_validated_overlay_ws_url(
            "https://127.0.0.1:8787",
            "wss://127.0.0.1:8787/api/overlay/ws"
        ),
        Ok("wss://127.0.0.1:8787/api/overlay/ws".to_string())
    );

    // Cross-origin, scheme-mismatch, different-port, protocol-relative, or CRLF ws_url MUST fail!
    for bad in [
        "ws://evil.example.com:8787/ws",
        "http://evil.example.com:8787/ws",
        "ws://127.0.0.1:9999/ws",
        "ws://localhost:8787/ws",
        "//evil.example.com/ws",
        "wss://127.0.0.1:8787/ws",
        "/api/overlay/ws\r\nX-Evil: 1",
        "relative-no-slash",
    ] {
        assert_eq!(
            resolve_validated_overlay_ws_url("http://127.0.0.1:8787", bad),
            Err(Errno::EACCES),
            "expected ws_url={bad:?} to be rejected for http:// base"
        );
    }

    // Downgrade from https:// base to cleartext ws:// or http:// (and cross-origin wss://) MUST fail!
    for bad in [
        "ws://127.0.0.1:8787/ws",
        "http://127.0.0.1:8787/ws",
        "wss://evil.example.com:8787/ws",
        "wss://127.0.0.1:9999/ws",
        "wss://localhost:8787/ws",
        "//evil.example.com/ws",
    ] {
        assert_eq!(
            resolve_validated_overlay_ws_url("https://127.0.0.1:8787", bad),
            Err(Errno::EACCES),
            "expected ws_url={bad:?} to be rejected for https:// base"
        );
    }
}

#[tokio::test]
async fn overlay_loopback_https_attach_and_wss_uplink_os_strict() {
    use crate::seat_server::{
        WS_HDR_LINE_MAX, read_bounded_line, ws_accept_key, ws_read_event, ws_write_frame,
    };
    use crate::tls::test_certs::loopback_ml_dsa_87_bundle;
    use crate::tls::{os_strict_server_config, os_strict_tls_config};
    use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    let bundle = loopback_ml_dsa_87_bundle();
    let srv_cfg = os_strict_server_config(bundle.leaf_chain.clone(), bundle.clone_key()).unwrap();
    let cli_cfg = os_strict_tls_config(bundle.root_store()).unwrap();
    let acceptor = TlsAcceptor::from(srv_cfg);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let base_url = format!("https://127.0.0.1:{port}");

    let srv = tokio::spawn(async move {
        // 1. POST /api/overlay/attach over TLS 1.3
        let (sock, _) = listener.accept().await.unwrap();
        let mut tls = acceptor.accept(sock).await.unwrap();
        let mut reader = BufReader::new(&mut tls);
        let req_line = read_bounded_line(&mut reader, WS_HDR_LINE_MAX)
            .await
            .unwrap()
            .unwrap();
        assert!(req_line.starts_with("POST /api/overlay/attach "));
        let mut cl = 0usize;
        loop {
            let line = read_bounded_line(&mut reader, WS_HDR_LINE_MAX)
                .await
                .unwrap()
                .unwrap();
            if line.trim().is_empty() {
                break;
            }
            if let Some((k, v)) = line.split_once(':')
                && k.eq_ignore_ascii_case("content-length")
            {
                cl = v.trim().parse().unwrap_or(0);
            }
        }
        let mut body = vec![0u8; cl];
        reader.read_exact(&mut body).await.unwrap();
        let attach_reply = serde_json::to_vec(&OverlayAttachReply {
            version: OVERLAY_VERSION,
            ticket: "tkt-1".into(),
            tenant: "u1000".into(),
            network: "default".into(),
            endpoint_id: "ep-tls-1".into(),
            ip: "10.64.10.2".into(),
            prefix_len: 24,
            gateway: "10.64.10.1".into(),
            cidr: "10.64.10.0/24".into(),
            ipv6: None,
            mtu: 1420,
            lease_id: 7,
            lease_ttl_secs: 60,
            expires_at: 9_999_999_999,
            ws_url: "/api/overlay/ws?ticket=tkt-1".into(),
            webtransport_url: None,
        })
        .unwrap();
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            attach_reply.len()
        );
        tls.write_all(head.as_bytes()).await.unwrap();
        tls.write_all(&attach_reply).await.unwrap();
        tls.flush().await.unwrap();
        let _ = tls.shutdown().await;

        // 2. GET /api/overlay/ws over wss:// (TLS 1.3 os_strict)
        let (sock2, _) = listener.accept().await.unwrap();
        let tls2 = acceptor.accept(sock2).await.unwrap();
        let (r, mut w) = tokio::io::split(tls2);
        let mut ws_reader = BufReader::new(r);
        let mut ws_key = String::new();
        loop {
            let line = read_bounded_line(&mut ws_reader, WS_HDR_LINE_MAX)
                .await
                .unwrap()
                .unwrap();
            let t = line.trim();
            if t.is_empty() {
                break;
            }
            if let Some((k, v)) = t.split_once(':')
                && k.eq_ignore_ascii_case("sec-websocket-key")
            {
                ws_key = v.trim().to_string();
            }
        }
        let accept = ws_accept_key(&ws_key);
        let resp = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
        );
        w.write_all(resp.as_bytes()).await.unwrap();
        w.flush().await.unwrap();
        let mut frag = None;
        let _hello = ws_read_event(&mut ws_reader, true, &mut frag).await.unwrap();
        let nonce = encode_base64url(&[0x42u8; 32]);
        let welcome = serde_json::to_string(&OverlayServerFrame::Welcome {
            version: OVERLAY_VERSION,
            tenant: "u1000".into(),
            network: "default".into(),
            endpoint_id: "ep-tls-1".into(),
            ip: "10.64.10.2".into(),
            cidr: "10.64.10.0/24".into(),
            gateway: "10.64.10.1".into(),
            mtu: 1420,
            lease_id: 7,
            relay_session_nonce: Some(nonce),
            allowed_peer_cidrs: Vec::new(),
            peers: Vec::new(),
        })
        .unwrap();
        ws_write_frame(&mut w, 0x1, welcome.as_bytes(), false)
            .await
            .unwrap();
        let _ = w.shutdown().await;
    });

    let cfg = NativeOverlayConfig {
        overlay_url: Some(base_url.clone()),
        token: Some("tok-overlay".into()),
        instance_id: Some("inst-overlay".into()),
        tls_config: Some(cli_cfg),
        ..NativeOverlayConfig::default()
    };
    let (rt, _sink) = NativeOverlayRuntime::new(cfg, WakeBus::new());
    let prepared = PreparedTunAttach {
        open_id: 1,
        name: "tun0".into(),
        flags: 0,
        requested_mtu: Some(1420),
        network: "default".into(),
        static_ip: None,
    };
    let pending = rt
        .prepare_remote_worker(&base_url, &prepared, 1420, Vec::new())
        .await
        .expect("https attach + wss uplink must succeed with os_strict");
    assert_eq!(pending.binding.endpoint_id, "ep-tls-1");
    assert!(pending.remote.is_some());
    drop(pending);
    srv.await.unwrap();
}

#[cfg(test)]
mod pqc_overlay_tests {
    use super::*;
    use os_net_policy::overlay::build_ipv4_packet;

    fn make_ipv6_packet(src: Ipv6Addr, dst: Ipv6Addr, payload: &[u8]) -> Vec<u8> {
        let mut pkt = vec![0u8; 40 + payload.len()];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&(payload.len() as u16).to_be_bytes());
        pkt[6] = 17;
        pkt[7] = 64;
        pkt[8..24].copy_from_slice(&src.octets());
        pkt[24..40].copy_from_slice(&dst.octets());
        pkt[40..].copy_from_slice(payload);
        pkt
    }

    fn make_peer_pair() -> (
        NativeOverlayPqcManager,
        NativeOverlayPqcManager,
        Ipv4Addr,
        Ipv4Addr,
        Ipv6Addr,
        Ipv6Addr,
        String,
    ) {
        let nonce_b64 = encode_base64url(&[0x5Au8; 32]);
        let ip_a = Ipv4Addr::new(10, 64, 10, 2);
        let ip_b = Ipv4Addr::new(10, 64, 10, 3);
        let ip6_a: Ipv6Addr = "fd50:6f73:1111:2222::2".parse().unwrap();
        let ip6_b: Ipv6Addr = "fd50:6f73:1111:2222::3".parse().unwrap();
        let inner_mtu = abi::overlay::negotiated_pqc_inner_mtu(
            1420,
            OVERLAY_OUTER_WIRE_MAX_BYTES as u16,
            "ep_alpha".len(),
        )
        .unwrap();
        assert_eq!(inner_mtu, 1420);

        let id_a = IdentityKeypair::generate().unwrap();
        let id_b = IdentityKeypair::generate().unwrap();
        let mgr_a = NativeOverlayPqcManager::new(
            "ep_alpha".into(),
            "u1000".into(),
            "default".into(),
            ip_a,
            Some(ip6_a),
            inner_mtu,
            id_a,
            nonce_b64.clone(),
        )
        .unwrap();
        let mgr_b = NativeOverlayPqcManager::new(
            "ep_beta".into(),
            "u1000".into(),
            "default".into(),
            ip_b,
            Some(ip6_b),
            inner_mtu,
            id_b,
            nonce_b64.clone(),
        )
        .unwrap();
        (mgr_a, mgr_b, ip_a, ip_b, ip6_a, ip6_b, nonce_b64)
    }

    fn peer_info_for(
        id: &str,
        ip: Ipv4Addr,
        ipv6: Option<Ipv6Addr>,
        mgr: &NativeOverlayPqcManager,
        nonce_b64: &str,
    ) -> PeerInfo {
        PeerInfo {
            endpoint_id: id.into(),
            ip: Some(ip.to_string()),
            ipv6: ipv6.map(|v| v.to_string()),
            host_kind: "native".into(),
            mtu: 1420,
            ml_dsa_87_pk_b64: Some(mgr.local_pk_b64()),
            key_id_hex: Some(mgr.local_key_id_hex()),
            relay_session_nonce: Some(nonce_b64.into()),
        }
    }

    #[test]
    fn pqc_datagram_handshake_glare_pre_finished_drop_and_spoofed_inner_ip() {
        let (mut a, mut b, ip_a, ip_b, ip6_a, ip6_b, nonce_b64) = make_peer_pair();
        let info_a = peer_info_for("ep_alpha", ip_a, Some(ip6_a), &a, &nonce_b64);
        let info_b = peer_info_for("ep_beta", ip_b, Some(ip6_b), &b, &nonce_b64);

        // Responder (`ep_beta` > `ep_alpha`) does NOT emit `pqc_hello`.
        let b_join = b.on_peer_joined(info_a);
        assert!(b_join.signals.is_empty());
        assert!(!b.is_peer_established("ep_alpha"));

        // Glare: if `ep_beta` illicitly sends `pqc_hello` to `ep_alpha`, `ep_alpha` ignores it.
        let a_join = a.on_peer_joined(info_b);
        assert_eq!(a_join.signals.len(), 1);
        let glare = a.on_signal(
            "ep_beta",
            &serde_json::json!({ "type": "pqc_hello", "data": encode_base64url(&[0u8; 64]) }),
        );
        assert!(glare.signals.is_empty());
        assert_eq!(a.stats().glare_ignored, 1);

        // Outbound L3 packet queued (NEVER sent as plaintext!) while handshake is pending.
        let early_pkt = build_ipv4_packet(ip_a, ip_b, 17, 64, b"queued-during-handshake");
        let queued = a.seal_outbound_l3(&early_pkt).unwrap();
        assert!(queued.envelopes.is_empty());

        // Flight 1: `ep_alpha` -> `ep_beta` (`pqc_hello`).
        let OverlayClientFrame::Signal { payload: msg1, .. } = &a_join.signals[0] else {
            panic!("expected pqc_hello signal");
        };
        assert_eq!(msg1["type"], "pqc_hello");
        let b_shello = b.on_signal("ep_alpha", msg1);
        assert_eq!(b_shello.signals.len(), 1);
        assert!(
            !b.is_peer_established("ep_alpha"),
            "responder MUST NOT be established before ClientFinished"
        );

        // Replayed `pqc_hello` rejected by NonceReplayCache!
        let replay_out = b.on_signal("ep_alpha", msg1);
        assert!(replay_out.signals.is_empty());
        assert_eq!(b.stats().auth_failures, 1);

        // Flight 2: `ep_beta` -> `ep_alpha` (`pqc_server_hello`).
        let OverlayClientFrame::Signal { payload: msg2, .. } = &b_shello.signals[0] else {
            panic!("expected pqc_server_hello signal");
        };
        assert_eq!(msg2["type"], "pqc_server_hello");
        let a_fin = a.on_signal("ep_beta", msg2);
        assert_eq!(a_fin.signals.len(), 1);
        assert!(a.is_peer_established("ep_beta"));
        // Queued early packet flushed as an encrypted `[0x02]` envelope!
        assert_eq!(a_fin.envelopes.len(), 1);
        let (dst, early_env) = &a_fin.envelopes[0];
        assert_eq!(dst, "ep_beta");
        assert_eq!(early_env[0], abi::overlay::OVERLAY_FRAME_PQC_DATAGRAM);
        assert!(
            !early_env
                .windows(b"queued-during-handshake".len())
                .any(|w| w == b"queued-during-handshake"),
            "plaintext must never appear in encrypted overlay envelope"
        );

        // Delivering that bare `FRAME_DATA` envelope to `ep_beta` BEFORE `ClientFinished` MUST DROP!
        let pre_fin =
            b.open_inbound_datagram(OverlayDatagramPath::RelayWebSocket, None, early_env);
        assert!(pre_fin.inbound_l3.is_none());
        assert_eq!(pre_fin.dropped, Some(DropReason::RxPolicyDenied));
        assert_eq!(b.stats().pre_established_dropped, 1);

        // Legacy plaintext `[0x01]` packet MUST DROP!
        let mut legacy = vec![OVERLAY_FRAME_L3_PACKET];
        legacy.extend_from_slice(&early_pkt);
        let leg_res = b.open_inbound_datagram(OverlayDatagramPath::RelayWebSocket, None, &legacy);
        assert!(leg_res.inbound_l3.is_none());
        assert_eq!(b.stats().plaintext_dropped, 1);

        // Flight 3: `ep_alpha` -> `ep_beta` (`pqc_client_finished`).
        let OverlayClientFrame::Signal { payload: msg3, .. } = &a_fin.signals[0] else {
            panic!("expected pqc_client_finished signal");
        };
        assert_eq!(msg3["type"], "pqc_client_finished");
        let _ = b.on_signal("ep_alpha", msg3);
        assert!(b.is_peer_established("ep_alpha"));
        assert_eq!(
            a.peer_sas_fingerprint("ep_beta"),
            b.peer_sas_fingerprint("ep_alpha")
        );

        // Valid encrypted IPv4 & IPv6 packets across RelayWS, WebTransport, and WebRTC paths!
        let pkt_ws = build_ipv4_packet(ip_a, ip_b, 17, 64, b"over-relay-ws");
        let env_ws = a.seal_outbound_l3(&pkt_ws).unwrap().envelopes.pop().unwrap().1;
        let rx_ws = b.open_inbound_datagram(OverlayDatagramPath::RelayWebSocket, None, &env_ws);
        assert_eq!(rx_ws.inbound_l3.unwrap().packet, pkt_ws);

        let pkt_wt = build_ipv4_packet(ip_b, ip_a, 17, 64, b"over-webtransport");
        let env_wt = b.seal_outbound_l3(&pkt_wt).unwrap().envelopes.pop().unwrap().1;
        let rx_wt =
            a.open_inbound_datagram(OverlayDatagramPath::WebTransportDatagram, None, &env_wt);
        assert_eq!(rx_wt.inbound_l3.unwrap().packet, pkt_wt);

        let pkt_rtc_v6 = make_ipv6_packet(ip6_a, ip6_b, b"over-webrtc-v6");
        let env_rtc = a
            .seal_outbound_l3(&pkt_rtc_v6)
            .unwrap()
            .envelopes
            .pop()
            .unwrap()
            .1;
        // Wrong bound peer on direct WebRTC DataChannel MUST reject!
        let bad_bound = b.open_inbound_datagram(
            OverlayDatagramPath::WebRtcDataChannel,
            Some("ep_other"),
            &env_rtc,
        );
        assert!(bad_bound.inbound_l3.is_none());
        let rx_rtc = b.open_inbound_datagram(
            OverlayDatagramPath::WebRtcDataChannel,
            Some("ep_alpha"),
            &env_rtc,
        );
        assert_eq!(rx_rtc.inbound_l3.unwrap().packet, pkt_rtc_v6);

        // Spoofed inner source IP (signed by compromised `ep_alpha` claiming to be `10.64.10.99`) MUST DROP!
        let spoof_src =
            build_ipv4_packet(Ipv4Addr::new(10, 64, 10, 99), ip_b, 17, 64, b"spoofed");
        let spoof_ct = a
            .peers
            .get_mut("ep_beta")
            .unwrap()
            .session
            .as_mut()
            .unwrap()
            .seal(&spoof_src)
            .unwrap();
        let spoof_env = encode_overlay_pqc_envelope("ep_alpha", "ep_beta", &spoof_ct).unwrap();
        let drop_src =
            b.open_inbound_datagram(OverlayDatagramPath::RelayWebSocket, None, &spoof_env);
        assert!(drop_src.inbound_l3.is_none());
        assert_eq!(drop_src.dropped, Some(DropReason::RxPolicyDenied));
        assert_eq!(b.stats().spoofed_inner_ip_dropped, 1);

        // Spoofed inner destination IP (`10.64.10.55` != `ip_b`) MUST ALSO DROP!
        let spoof_dst =
            build_ipv4_packet(ip_a, Ipv4Addr::new(10, 64, 10, 55), 17, 64, b"wrong-dst");
        let spoof_dst_ct = a
            .peers
            .get_mut("ep_beta")
            .unwrap()
            .session
            .as_mut()
            .unwrap()
            .seal(&spoof_dst)
            .unwrap();
        let spoof_dst_env =
            encode_overlay_pqc_envelope("ep_alpha", "ep_beta", &spoof_dst_ct).unwrap();
        let drop_dst =
            b.open_inbound_datagram(OverlayDatagramPath::RelayWebSocket, None, &spoof_dst_env);
        assert!(drop_dst.inbound_l3.is_none());
        assert_eq!(b.stats().spoofed_inner_ip_dropped, 2);

        // Defense-in-depth switch `inject_from_remote_peer` also drops mismatched peer IP!
        let sw = NativeOverlaySwitch::new();
        let wake = WakeBus::new();
        let (tx_b, mut rx_b) = mpsc::channel(8);
        sw.register_port(
            "ep_beta".into(),
            "u1000".into(),
            "default".into(),
            ip_b,
            Ipv4Cidr::parse("10.64.10.0/24").unwrap(),
            Some(ip6_b),
            Some(Ipv6Cidr::parse("fd50:6f73:1111:2222::/64").unwrap()),
            1292,
            Vec::new(),
            7,
            tx_b,
            wake,
            None,
            None,
        )
        .unwrap();
        assert!(!sw.inject_from_remote_peer("u1000", "ep_beta", Some(ip_a), Some(ip6_a), &spoof_src));
        assert!(rx_b.try_recv().is_err());
        assert!(sw.inject_from_remote_peer("u1000", "ep_beta", Some(ip_a), Some(ip6_a), &pkt_ws));
        assert!(rx_b.try_recv().is_ok());
        // H3: stripped IPv4 (`peer_ip: None`) drops IPv4 even with unrestricted switch port policy!
        assert!(!sw.inject_from_remote_peer("u1000", "ep_beta", None, Some(ip6_a), &pkt_ws));
    }

    #[test]
    fn pqc_datagram_pcs_rekey_two_epoch_window_and_path_dispatch() {
        let (mut a, mut b, ip_a, ip_b, ip6_a, ip6_b, nonce_b64) = make_peer_pair();
        b.on_peer_joined(peer_info_for("ep_alpha", ip_a, Some(ip6_a), &a, &nonce_b64));
        let f1 = a.on_peer_joined(peer_info_for("ep_beta", ip_b, Some(ip6_b), &b, &nonce_b64));
        let OverlayClientFrame::Signal { payload: m1, .. } = &f1.signals[0] else {
            panic!();
        };
        let f2 = b.on_signal("ep_alpha", m1);
        let OverlayClientFrame::Signal { payload: m2, .. } = &f2.signals[0] else {
            panic!();
        };
        let f3 = a.on_signal("ep_beta", m2);
        let OverlayClientFrame::Signal { payload: m3, .. } = &f3.signals[0] else {
            panic!();
        };
        b.on_signal("ep_alpha", m3);

        // Capture two in-flight epoch-0 datagrams before rekeying.
        let p0_a = build_ipv4_packet(ip_a, ip_b, 17, 64, b"e0-pkt-1");
        let p0_b = build_ipv4_packet(ip_a, ip_b, 17, 64, b"e0-pkt-2");
        let env0_a = a.seal_outbound_l3(&p0_a).unwrap().envelopes.pop().unwrap().1;
        let env0_b = a.seal_outbound_l3(&p0_b).unwrap().envelopes.pop().unwrap().1;

        // Rekey 0 -> 1.
        let rk1_init = a.initiate_rekey("ep_beta").unwrap();
        let rk1_resp_actions =
            b.open_inbound_datagram(OverlayDatagramPath::RelayWebSocket, None, &rk1_init);
        assert_eq!(rk1_resp_actions.envelopes.len(), 1);
        let rk1_resp = &rk1_resp_actions.envelopes[0].1;
        a.open_inbound_datagram(OverlayDatagramPath::RelayWebSocket, None, rk1_resp);
        assert_eq!(a.peer_epochs("ep_beta"), Some((1, 1)));
        assert_eq!(b.peer_epochs("ep_alpha"), Some((1, 1)));

        // In-flight epoch-0 packet still accepted during epoch 1 (2-epoch receive window).
        let ok_old = b.open_inbound_datagram(OverlayDatagramPath::RelayWebSocket, None, &env0_a);
        assert_eq!(ok_old.inbound_l3.unwrap().packet, p0_a);

        // Rekey 1 -> 2.
        let rk2_init = b.initiate_rekey("ep_alpha").unwrap();
        let rk2_resp = a
            .open_inbound_datagram(OverlayDatagramPath::RelayWebSocket, None, &rk2_init)
            .envelopes
            .pop()
            .unwrap()
            .1;
        b.open_inbound_datagram(OverlayDatagramPath::RelayWebSocket, None, &rk2_resp);
        assert_eq!(a.peer_epochs("ep_beta"), Some((2, 2)));
        assert_eq!(b.peer_epochs("ep_alpha"), Some((2, 2)));

        // Epoch 0 is now evicted and rejected!
        let evicted = b.open_inbound_datagram(OverlayDatagramPath::RelayWebSocket, None, &env0_b);
        assert!(evicted.inbound_l3.is_none());

        // Dispatch precedence: WebRTC DC -> WebTransport (respecting max_datagram_size) -> WS.
        let (rtc_tx, mut rtc_rx) = mpsc::channel(4);
        let (wt_tx, mut wt_rx) = mpsc::channel(4);
        let (ws_tx, mut ws_rx) = mpsc::channel(4);
        a.attach_webrtc_peer("ep_beta".into(), rtc_tx);
        a.attach_webtransport(wt_tx, Some(200));

        assert_eq!(
            a.dispatch_envelope("ep_beta", vec![0x02; 80], Some(&ws_tx)),
            Some(OverlayDatagramPath::WebRtcDataChannel)
        );
        assert!(rtc_rx.try_recv().is_ok());

        a.detach_webrtc_peer("ep_beta");
        assert_eq!(
            a.dispatch_envelope("ep_beta", vec![0x02; 80], Some(&ws_tx)),
            Some(OverlayDatagramPath::WebTransportDatagram)
        );
        assert!(wt_rx.try_recv().is_ok());

        // Oversized PCS rekey frame (> 200B QUIC max_datagram_size) falls back cleanly to WS!
        assert_eq!(
            a.dispatch_envelope("ep_beta", vec![0x02; 1620], Some(&ws_tx)),
            Some(OverlayDatagramPath::RelayWebSocket)
        );
        assert!(matches!(ws_rx.try_recv(), Ok(RemoteWsOut::Binary(v)) if v.len() == 1620));

        // Directory mismatch checks: wrong `key_id_hex` or mismatched `relay_session_nonce` fail closed.
        let (mut c, d, ip_c, ip_d, _, _, nonce_c) = make_peer_pair();
        let mut bad_kid = peer_info_for("ep_beta", ip_d, None, &d, &nonce_c);
        bad_kid.key_id_hex = Some("ff".repeat(48));
        assert!(c.on_peer_joined(bad_kid).signals.is_empty());
        assert!(!c.peers.contains_key("ep_beta"));

        let mut bad_nonce = peer_info_for("ep_beta", ip_d, None, &d, &nonce_c);
        bad_nonce.relay_session_nonce = Some(encode_base64url(&[0x11u8; 32]));
        assert!(c.on_peer_joined(bad_nonce).signals.is_empty());
        assert!(!c.peers.contains_key("ep_beta"));
        let _ = ip_c;
    }

    fn connect_pair(
        a: &mut NativeOverlayPqcManager,
        b: &mut NativeOverlayPqcManager,
        ip_a: Ipv4Addr,
        ip_b: Ipv4Addr,
        ip6_a: Ipv6Addr,
        ip6_b: Ipv6Addr,
        nonce_b64: &str,
    ) {
        b.on_peer_joined(peer_info_for("ep_alpha", ip_a, Some(ip6_a), a, nonce_b64));
        let f1 = a.on_peer_joined(peer_info_for("ep_beta", ip_b, Some(ip6_b), b, nonce_b64));
        let OverlayClientFrame::Signal { payload: m1, .. } = &f1.signals[0] else {
            panic!();
        };
        let f2 = b.on_signal("ep_alpha", m1);
        let OverlayClientFrame::Signal { payload: m2, .. } = &f2.signals[0] else {
            panic!();
        };
        let f3 = a.on_signal("ep_beta", m2);
        let OverlayClientFrame::Signal { payload: m3, .. } = &f3.signals[0] else {
            panic!();
        };
        b.on_signal("ep_alpha", m3);
    }

    #[test]
    fn h3_native_overlay_enforces_local_and_credential_cidrs_per_ip_family() {
        let (mut a, mut b, ip_a, ip_b, ip6_a, ip6_b, nonce_b64) = make_peer_pair();
        connect_pair(&mut a, &mut b, ip_a, ip_b, ip6_a, ip6_b, &nonce_b64);

        // Intersecting disjoint non-empty local and credential CIDR lists MUST fail closed (`None`)!
        assert_eq!(
            intersect_peer_cidrs(
                &[IpCidr::parse("10.64.10.2/32").unwrap()],
                &[IpCidr::parse("10.64.10.3/32").unwrap()],
            ),
            None
        );
        assert_eq!(
            intersect_peer_cidrs(
                &[IpCidr::parse("10.64.10.0/24").unwrap()],
                &[IpCidr::parse("10.64.10.3/32").unwrap()],
            ),
            Some(vec![IpCidr::parse("10.64.10.3/32").unwrap()])
        );

        // Peer B has unrestricted local config (`[]`) and IPv6-only authoritative credential CIDR.
        b.set_peer_cidr_policies(vec![], vec![IpCidr::parse("fd50:6f73:1111:2222::/64").unwrap()]);

        // Peer A sends IPv4 packet -> Peer B decrypts and DROPS it (violates IPv6-only credential policy).
        let v4_pkt = build_ipv4_packet(ip_a, ip_b, 17, 64, b"v4-denied-by-cred");
        let v4_env = a.seal_outbound_l3(&v4_pkt).unwrap().envelopes.pop().unwrap().1;
        let rx_v4 = b.open_inbound_datagram(OverlayDatagramPath::RelayWebSocket, None, &v4_env);
        assert!(rx_v4.inbound_l3.is_none());
        assert_eq!(rx_v4.dropped, Some(DropReason::RxPolicyDenied));
        assert_eq!(b.stats().cidr_policy_dropped, 1);

        // Peer B trying to send IPv4 egress is ALSO blocked before sealing!
        let v4_out = build_ipv4_packet(ip_b, ip_a, 17, 64, b"v4-egress-denied");
        assert_eq!(
            b.seal_outbound_l3(&v4_out).unwrap_err(),
            OutboundSealError::Drop(DropReason::OutsideCidr)
        );

        // IPv6 traffic in BOTH directions succeeds cleanly!
        let v6_a_to_b = make_ipv6_packet(ip6_a, ip6_b, b"v6-allowed");
        let v6_env = a.seal_outbound_l3(&v6_a_to_b).unwrap().envelopes.pop().unwrap().1;
        let rx_v6 = b.open_inbound_datagram(OverlayDatagramPath::RelayWebSocket, None, &v6_env);
        assert_eq!(rx_v6.inbound_l3.unwrap().packet, v6_a_to_b);

        let v6_b_to_a = make_ipv6_packet(ip6_b, ip6_a, b"v6-reply-allowed");
        let v6_rep = b.seal_outbound_l3(&v6_b_to_a).unwrap().envelopes.pop().unwrap().1;
        let rx_rep = a.open_inbound_datagram(OverlayDatagramPath::RelayWebSocket, None, &v6_rep);
        assert_eq!(rx_rep.inbound_l3.unwrap().packet, v6_b_to_a);

        // Disjoint local (IPv4-only) + credential (IPv6-only) denies BOTH IPv4 and IPv6!
        b.set_peer_cidr_policies(
            vec![IpCidr::parse("10.64.10.0/24").unwrap()],
            vec![IpCidr::parse("fd50:6f73:1111:2222::/64").unwrap()],
        );
        assert_eq!(
            b.seal_outbound_l3(&v6_b_to_a).unwrap_err(),
            OutboundSealError::Drop(DropReason::OutsideCidr)
        );
        assert_eq!(
            b.seal_outbound_l3(&v4_out).unwrap_err(),
            OutboundSealError::Drop(DropReason::OutsideCidr)
        );
    }

    #[test]
    fn h4_and_h5_native_overlay_rekey_at_epoch_cap_flushes_and_retransmits_over_ws_only() {
        let (mut a, mut b, ip_a, ip_b, ip6_a, ip6_b, nonce_b64) = make_peer_pair();
        connect_pair(&mut a, &mut b, ip_a, ip_b, ip6_a, ip6_b, &nonce_b64);

        // Attach direct WebRTC DC + WebTransport on `a` to prove rekey control frames STILL route
        // strictly over reliable `OverlayRelay` WebSocket (never over lossy WebRTC/WT!).
        let (rtc_tx, mut rtc_rx) = mpsc::channel(8);
        let (wt_tx, mut wt_rx) = mpsc::channel(8);
        let (ws_tx, mut ws_rx) = mpsc::channel(8);
        a.attach_webrtc_peer("ep_beta".into(), rtc_tx);
        a.attach_webtransport(wt_tx, Some(4096));

        // Drive `a`'s session right up to the HARD record cap (MAX_RECORDS_PER_EPOCH).
        a.peers
            .get_mut("ep_beta")
            .unwrap()
            .session
            .as_mut()
            .unwrap()
            .tighten_send_epoch_usage(pqc_tunnel::MAX_RECORDS_PER_EPOCH, 1024);

        // Sealing an outbound packet at the hard cap MUST emit `RekeyInit` independently AND
        // retain the application packet without returning an error or dropping `RekeyInit`!
        let pending_pkt = build_ipv4_packet(ip_a, ip_b, 17, 64, b"queued-at-epoch-cap");
        let actions = a.seal_outbound_l3(&pending_pkt).expect("must not stall at cap");
        assert_eq!(actions.envelopes.len(), 1, "expected standalone RekeyInit envelope");
        let (dst, rk_init_1) = actions.envelopes.into_iter().next().unwrap();
        assert_eq!(dst, "ep_beta");
        assert!(is_rekey_control_envelope(&rk_init_1));

        // Verify dispatch routes `RekeyInit` strictly to `RelayWebSocket` even when WebRTC is open!
        assert_eq!(
            a.dispatch_envelope("ep_beta", rk_init_1.clone(), Some(&ws_tx)),
            Some(OverlayDatagramPath::RelayWebSocket)
        );
        assert!(rtc_rx.try_recv().is_err(), "RekeyInit must NEVER use lossy WebRTC DC");
        assert!(wt_rx.try_recv().is_err(), "RekeyInit must NEVER use lossy WebTransport");
        assert!(ws_rx.try_recv().is_ok());

        // Responder processes `rk_init_1` and rotates to epoch 1, but its FIRST `RekeyResp` is LOST!
        let lost_resp = b.open_inbound_datagram(OverlayDatagramPath::RelayWebSocket, None, &rk_init_1);
        assert_eq!(lost_resp.envelopes.len(), 1);
        assert!(is_rekey_control_envelope(&lost_resp.envelopes[0].1));
        assert_eq!(b.peer_epochs("ep_alpha"), Some((1, 1)));
        assert_eq!(a.peer_epochs("ep_beta"), Some((0, 0)));

        // Initiator backoff timer fires -> retransmits `RekeyInit` with same `ek_new`, fresh nonce!
        let retry_actions = a.poll_rekey_retransmits(Instant::now() + Duration::from_secs(1));
        assert_eq!(retry_actions.envelopes.len(), 1);
        let rk_init_2 = &retry_actions.envelopes[0].1;
        assert_ne!(rk_init_1, *rk_init_2);
        assert_eq!(a.stats().rekeys_retransmitted, 1);

        // Responder serves cached `RekeyResp` WITHOUT re-rotating (stays at epoch 1)!
        let cached_resp_actions =
            b.open_inbound_datagram(OverlayDatagramPath::RelayWebSocket, None, rk_init_2);
        assert_eq!(cached_resp_actions.envelopes.len(), 1);
        assert_eq!(b.peer_epochs("ep_alpha"), Some((1, 1)));
        let rk_resp_2 = &cached_resp_actions.envelopes[0].1;

        // Initiator receives `rk_resp_2` -> rotates to epoch 1 AND auto-flushes `pending_pkt`!
        let done_actions =
            a.open_inbound_datagram(OverlayDatagramPath::RelayWebSocket, None, rk_resp_2);
        assert_eq!(a.peer_epochs("ep_beta"), Some((1, 1)));
        assert_eq!(
            done_actions.envelopes.len(),
            1,
            "buffered packet must flush automatically after rotation completes"
        );
        let delivered = b.open_inbound_datagram(
            OverlayDatagramPath::RelayWebSocket,
            None,
            &done_actions.envelopes[0].1,
        );
        assert_eq!(delivered.inbound_l3.unwrap().packet, pending_pkt);
    }

    #[test]
    fn wave_d_r2_rfc8200_mtu_1280_and_h3_stripped_peer_info_families() {
        let nonce_b64 = encode_base64url(&[0x3Cu8; 32]);
        let ip_a = Ipv4Addr::new(10, 64, 10, 2);
        let ip_b = Ipv4Addr::new(10, 64, 10, 3);
        let ip6_a: Ipv6Addr = "fd50:6f73:1111:2222::2".parse().unwrap();
        let ip6_b: Ipv6Addr = "fd50:6f73:1111:2222::3".parse().unwrap();

        // Any inner MTU below RFC 8200 §5 (1280 B) is rejected!
        for bad in [68u16, 1132, 1212, 1279] {
            let id = IdentityKeypair::generate().unwrap();
            assert!(
                NativeOverlayPqcManager::new(
                    "ep_alpha".into(),
                    "u1000".into(),
                    "default".into(),
                    ip_a,
                    Some(ip6_a),
                    bad,
                    id,
                    nonce_b64.clone(),
                )
                .is_err(),
                "inner MTU {bad} < 1280 must be rejected"
            );
        }

        // Minimum valid inner MTU 1280 B carries a full 1280-byte IPv6 packet within 2048 B wire cap!
        let mut a = NativeOverlayPqcManager::new(
            "ep_alpha".into(),
            "u1000".into(),
            "default".into(),
            ip_a,
            Some(ip6_a),
            1280,
            IdentityKeypair::generate().unwrap(),
            nonce_b64.clone(),
        )
        .unwrap();
        let mut b = NativeOverlayPqcManager::new(
            "ep_beta".into(),
            "u1000".into(),
            "default".into(),
            ip_b,
            Some(ip6_b),
            1280,
            IdentityKeypair::generate().unwrap(),
            nonce_b64.clone(),
        )
        .unwrap();

        // H3: `a` has UNRESTRICTED local/credential CIDRs (`[]`), yet relay stripped `ipv6` from
        // `b`'s `PeerInfo` (IPv4-only mutual policy). Even if a rogue `b` seals an IPv6 packet
        // (with `b`'s real leased IPv6!), `a` MUST drop it strictly!
        let b_v4_only_for_a = PeerInfo {
            endpoint_id: "ep_beta".into(),
            ip: Some(ip_b.to_string()),
            ipv6: None,
            host_kind: "native".into(),
            mtu: 1280,
            ml_dsa_87_pk_b64: Some(b.local_pk_b64()),
            key_id_hex: Some(b.local_key_id_hex()),
            relay_session_nonce: Some(nonce_b64.clone()),
        };
        let a_full_for_rogue_b = peer_info_for("ep_alpha", ip_a, Some(ip6_a), &a, &nonce_b64);
        b.on_peer_joined(a_full_for_rogue_b);
        let f1 = a.on_peer_joined(b_v4_only_for_a);
        let OverlayClientFrame::Signal { payload: m1, .. } = &f1.signals[0] else {
            panic!("expected pqc_hello");
        };
        let f2 = b.on_signal("ep_alpha", m1);
        let OverlayClientFrame::Signal { payload: m2, .. } = &f2.signals[0] else {
            panic!("expected pqc_server_hello");
        };
        let f3 = a.on_signal("ep_beta", m2);
        let OverlayClientFrame::Signal { payload: m3, .. } = &f3.signals[0] else {
            panic!("expected pqc_client_finished");
        };
        b.on_signal("ep_alpha", m3);

        let rogue_v6 = make_ipv6_packet(ip6_b, ip6_a, &vec![0xAB; 1240]);
        assert_eq!(rogue_v6.len(), 1280);
        let rogue_env = b.seal_outbound_l3(&rogue_v6).unwrap().envelopes.pop().unwrap().1;
        assert!(rogue_env.len() <= OVERLAY_OUTER_WIRE_MAX_BYTES);
        let rx_rogue_v6 = a.open_inbound_datagram(OverlayDatagramPath::RelayWebSocket, None, &rogue_env);
        assert!(rx_rogue_v6.inbound_l3.is_none(), "stripped ipv6 MUST drop rogue IPv6 packet");
        assert_eq!(rx_rogue_v6.dropped, Some(DropReason::RxPolicyDenied));

        // Symmetric H3: IPv6-only mutual `PeerInfo` (`ip: None`) establishes cleanly, carries a
        // full 1,280-byte IPv6 packet, and drops any rogue IPv4 packet on unrestricted receiver `a`!
        let b_v6_only_for_a = PeerInfo {
            endpoint_id: "ep_beta".into(),
            ip: None,
            ipv6: Some(ip6_b.to_string()),
            host_kind: "native".into(),
            mtu: 1280,
            ml_dsa_87_pk_b64: Some(b.local_pk_b64()),
            key_id_hex: Some(b.local_key_id_hex()),
            relay_session_nonce: Some(nonce_b64.clone()),
        };
        b.on_peer_joined(peer_info_for("ep_alpha", ip_a, Some(ip6_a), &a, &nonce_b64));
        let g1 = a.on_peer_joined(b_v6_only_for_a);
        let OverlayClientFrame::Signal { payload: gm1, .. } = &g1.signals[0] else { panic!() };
        let g2 = b.on_signal("ep_alpha", gm1);
        let OverlayClientFrame::Signal { payload: gm2, .. } = &g2.signals[0] else { panic!() };
        let g3 = a.on_signal("ep_beta", gm2);
        let OverlayClientFrame::Signal { payload: gm3, .. } = &g3.signals[0] else { panic!() };
        b.on_signal("ep_alpha", gm3);

        let ok_v6_env = b.seal_outbound_l3(&rogue_v6).unwrap().envelopes.pop().unwrap().1;
        let rx_ok_v6 = a.open_inbound_datagram(OverlayDatagramPath::RelayWebSocket, None, &ok_v6_env);
        assert_eq!(rx_ok_v6.inbound_l3.unwrap().packet, rogue_v6);

        let rogue_v4 = build_ipv4_packet(ip_b, ip_a, 17, 64, b"rogue-v4");
        let rogue_v4_env = b.seal_outbound_l3(&rogue_v4).unwrap().envelopes.pop().unwrap().1;
        let rx_rogue_v4 =
            a.open_inbound_datagram(OverlayDatagramPath::RelayWebSocket, None, &rogue_v4_env);
        assert!(rx_rogue_v4.inbound_l3.is_none(), "stripped ip MUST drop rogue IPv4 packet");
        assert_eq!(rx_rogue_v4.dropped, Some(DropReason::RxPolicyDenied));

        // PeerInfo with BOTH ip and ipv6 omitted fails closed and removes peer.
        let empty_peer = PeerInfo {
            endpoint_id: "ep_beta".into(),
            ip: None,
            ipv6: None,
            host_kind: "native".into(),
            mtu: 1280,
            ml_dsa_87_pk_b64: Some(b.local_pk_b64()),
            key_id_hex: Some(b.local_key_id_hex()),
            relay_session_nonce: Some(nonce_b64),
        };
        a.on_peer_joined(empty_peer);
        assert!(!a.is_peer_established("ep_beta"));
    }

    #[test]
    fn wave_d_r2_h5_rekey_exhaustion_cancels_pending_and_recovers() {
        let (mut a, mut b, ip_a, ip_b, ip6_a, ip6_b, nonce_b64) = make_peer_pair();
        connect_pair(&mut a, &mut b, ip_a, ip_b, ip6_a, ip6_b, &nonce_b64);

        // Drive `a` to the hard record limit so an outbound packet triggers rekey and queues.
        a.peers
            .get_mut("ep_beta")
            .unwrap()
            .session
            .as_mut()
            .unwrap()
            .tighten_send_epoch_usage(pqc_tunnel::MAX_RECORDS_PER_EPOCH, 0);
        let pkt1 = build_ipv4_packet(ip_a, ip_b, 17, 64, b"survives-rekey-exhaustion");
        let init_act = a.seal_outbound_l3(&pkt1).unwrap();
        assert_eq!(init_act.envelopes.len(), 1);
        assert!(a.has_pending_rekey("ep_beta"));

        // Subcase 1: Drop ALL `RekeyInit` frames until all 8 retries exhaust!
        let mut t = Instant::now();
        for _ in 0..MAX_REKEY_RETRANSMITS {
            t += Duration::from_secs(5);
            let _ = a.poll_rekey_retransmits(t);
        }
        assert!(
            !a.has_pending_rekey("ep_beta"),
            "exhausted rekey MUST call cancel_pending_rekey() immediately"
        );
        assert_eq!(a.stats().rekey_retries_exhausted, 1);

        // After recovery cooldown elapses, poll re-initiates a fresh rekey and converges!
        t += Duration::from_millis(REKEY_RECOVERY_COOLDOWN_MS + 10);
        let rec_act = a.poll_rekey_retransmits(t);
        assert_eq!(rec_act.envelopes.len(), 1, "expected fresh RekeyInit after cooldown");
        let b_resp = b.open_inbound_datagram(
            OverlayDatagramPath::RelayWebSocket,
            None,
            &rec_act.envelopes[0].1,
        );
        let a_done = a.open_inbound_datagram(
            OverlayDatagramPath::RelayWebSocket,
            None,
            &b_resp.envelopes[0].1,
        );
        assert_eq!(a.peer_epochs("ep_beta"), Some((1, 1)));
        assert_eq!(b.peer_epochs("ep_alpha"), Some((1, 1)));
        assert_eq!(a_done.envelopes.len(), 1, "buffered pkt1 must flush after recovery");
        let rx1 = b.open_inbound_datagram(
            OverlayDatagramPath::RelayWebSocket,
            None,
            &a_done.envelopes[0].1,
        );
        assert_eq!(rx1.inbound_l3.unwrap().packet, pkt1);

        // Subcase 2: Responder ALREADY rotates (epoch 1 -> 2), all `RekeyResp` are dropped across
        // 2 cycles -> recovery restarts a fresh pinned 3-flight PQC handshake preserving `pending_tx`!
        let rk_env = a.initiate_rekey("ep_beta").unwrap();
        let _dropped_resp = b.open_inbound_datagram(OverlayDatagramPath::RelayWebSocket, None, &rk_env);
        assert_eq!(b.peer_epochs("ep_alpha"), Some((2, 2)));
        assert_eq!(a.peer_epochs("ep_beta"), Some((1, 1)));
        // Queue a packet at hard limit while stuck.
        a.peers
            .get_mut("ep_beta")
            .unwrap()
            .session
            .as_mut()
            .unwrap()
            .tighten_send_epoch_usage(pqc_tunnel::MAX_RECORDS_PER_EPOCH, 0);
        let pkt2 = build_ipv4_packet(ip_a, ip_b, 17, 64, b"survives-diverged-epoch");
        let _ = a.seal_outbound_l3(&pkt2).unwrap();

        // Cycle 1 exhaustion -> cooldown emits cycle 2 RekeyInit (new ek_new rejected by b at epoch 2).
        for _ in 0..MAX_REKEY_RETRANSMITS {
            t += Duration::from_secs(5);
            let _ = a.poll_rekey_retransmits(t);
        }
        assert_eq!(a.stats().rekey_retries_exhausted, 2);
        t += Duration::from_millis(REKEY_RECOVERY_COOLDOWN_MS + 10);
        let cyc2 = a.poll_rekey_retransmits(t);
        assert_eq!(cyc2.envelopes.len(), 1);
        // Cycle 2 exhaustion -> cooldown emits fresh `pqc_hello` signal!
        for _ in 0..MAX_REKEY_RETRANSMITS {
            t += Duration::from_secs(5);
            let _ = a.poll_rekey_retransmits(t);
        }
        assert_eq!(a.stats().rekey_retries_exhausted, 3);
        t += Duration::from_millis(REKEY_RECOVERY_COOLDOWN_MS + 10);
        let rehs = a.poll_rekey_retransmits(t);
        assert_eq!(rehs.signals.len(), 1, "expected fresh pqc_hello on diverged epoch recovery");
        let OverlayClientFrame::Signal { payload: rm1, .. } = &rehs.signals[0] else { panic!() };
        assert_eq!(rm1["type"], "pqc_hello");
        let rf2 = b.on_signal("ep_alpha", rm1);
        let OverlayClientFrame::Signal { payload: rm2, .. } = &rf2.signals[0] else { panic!() };
        let rf3 = a.on_signal("ep_beta", rm2);
        let OverlayClientFrame::Signal { payload: rm3, .. } = &rf3.signals[0] else { panic!() };
        b.on_signal("ep_alpha", rm3);
        assert_eq!(a.peer_epochs("ep_beta"), Some((0, 0)));
        assert_eq!(b.peer_epochs("ep_alpha"), Some((0, 0)));
        assert_eq!(rf3.envelopes.len(), 1, "preserved pkt2 must flush after fresh handshake");
        let rx2 = b.open_inbound_datagram(
            OverlayDatagramPath::RelayWebSocket,
            None,
            &rf3.envelopes[0].1,
        );
        assert_eq!(rx2.inbound_l3.unwrap().packet, pkt2);
    }

    #[test]
    fn wave_d_r2_m5_signal_queue_retries_local_full_and_targeted_eagain() {
        let (mut a, b, _ip_a, ip_b, _ip6_a, ip6_b, nonce_b64) = make_peer_pair();
        let ip_c = Ipv4Addr::new(10, 64, 10, 4);
        let c = NativeOverlayPqcManager::new(
            "ep_gamma".into(),
            "u1000".into(),
            "default".into(),
            ip_c,
            None,
            1420,
            IdentityKeypair::generate().unwrap(),
            nonce_b64.clone(),
        )
        .unwrap();

        let (ws_tx, mut ws_rx) = mpsc::channel::<RemoteWsOut>(1);
        let mut pending_ctrl = VecDeque::new();
        let mut sq = NativeSignalQueue::new(1);
        let t0 = Instant::now();

        // Fill the 1-slot channel so initial `pqc_hello` enqueue hits `TrySendError::Full`!
        ws_tx.try_send(RemoteWsOut::Pong(vec![1])).unwrap();
        let act_b = a.on_peer_joined(peer_info_for("ep_beta", ip_b, Some(ip6_b), &b, &nonce_b64));
        emit_pqc_ws_actions(&mut a, act_b, &ws_tx, &mut pending_ctrl, &mut sq, t0);
        // Second peer joins while the 1-slot queue already holds `ep_beta`'s `pqc_hello` -> deferred!
        let act_c = a.on_peer_joined(peer_info_for("ep_gamma", ip_c, None, &c, &nonce_b64));
        emit_pqc_ws_actions(&mut a, act_c, &ws_tx, &mut pending_ctrl, &mut sq, t0);
        assert!(a.stats().signal_retries_scheduled >= 2);

        // Drain the channel blocker and advance past backoff: BOTH initial hellos MUST deliver!
        let _ = ws_rx.try_recv().unwrap();
        let t1 = t0 + Duration::from_secs(1);
        sq.drain(&mut a, &ws_tx, t1);
        let msg_first = match ws_rx.try_recv().unwrap() {
            RemoteWsOut::Text(t) => serde_json::from_str::<serde_json::Value>(&t).unwrap(),
            other => panic!("expected text signal, got {other:?}"),
        };
        assert_eq!(msg_first["to_endpoint_id"], "ep_beta");
        assert_eq!(msg_first["payload"]["type"], "pqc_hello");

        let t2 = t1 + Duration::from_secs(1);
        sq.drain(&mut a, &ws_tx, t2);
        let msg_second = match ws_rx.try_recv().unwrap() {
            RemoteWsOut::Text(t) => serde_json::from_str::<serde_json::Value>(&t).unwrap(),
            other => panic!("expected text signal, got {other:?}"),
        };
        assert_eq!(msg_second["to_endpoint_id"], "ep_gamma");
        assert_eq!(msg_second["payload"]["type"], "pqc_hello");

        // Targeted EAGAIN for `ep_beta` (NOT the most-recently-sent `ep_gamma`!) MUST retry ONLY `ep_beta`!
        sq.on_relay_eagain(
            &mut a,
            Some("ep_beta"),
            Some("pqc_hello"),
            "overlay signal rate limit exceeded",
            t2,
        );
        // Binary `max_bytes_per_sec` EAGAIN MUST be ignored by the signal queue!
        let retries_before = a.stats().signal_retries_scheduled;
        sq.on_relay_eagain(
            &mut a,
            Some("ep_gamma"),
            None,
            "overlay max_bytes_per_sec exceeded",
            t2,
        );
        assert_eq!(a.stats().signal_retries_scheduled, retries_before);

        let t3 = t2 + Duration::from_secs(2);
        sq.drain(&mut a, &ws_tx, t3);
        let retried = match ws_rx.try_recv().unwrap() {
            RemoteWsOut::Text(t) => serde_json::from_str::<serde_json::Value>(&t).unwrap(),
            other => panic!("expected retried text signal, got {other:?}"),
        };
        assert_eq!(retried["to_endpoint_id"], "ep_beta");
        assert!(ws_rx.try_recv().is_err(), "ep_gamma hello must NOT be replayed");

        // Even after `recent_sent` eviction, targeted EAGAIN recovers `ep_beta`'s `pqc_hello`!
        sq.recent_sent.clear();
        sq.on_relay_eagain(
            &mut a,
            Some("ep_beta"),
            Some("pqc_hello"),
            "overlay signal rate limit exceeded",
            t3,
        );
        let t4 = t3 + Duration::from_secs(2);
        sq.drain(&mut a, &ws_tx, t4);
        let recovered = match ws_rx.try_recv().unwrap() {
            RemoteWsOut::Text(t) => serde_json::from_str::<serde_json::Value>(&t).unwrap(),
            other => panic!("expected recovered text signal, got {other:?}"),
        };
        assert_eq!(recovered["to_endpoint_id"], "ep_beta");
        assert_eq!(recovered["payload"]["type"], "pqc_hello");
    }

    #[test]
    fn m5_initial_hello_exhaustion_clears_stuck_handshake_and_recovers_queued_tx() {
        let (mut a, mut b, ip_a, ip_b, ip6_a, ip6_b, nonce_b64) = make_peer_pair();
        let _ = b.on_peer_joined(peer_info_for("ep_alpha", ip_a, Some(ip6_a), &a, &nonce_b64));
        let join_act = a.on_peer_joined(peer_info_for("ep_beta", ip_b, Some(ip6_b), &b, &nonce_b64));
        assert_eq!(join_act.signals.len(), 1);

        // Queue an outbound L3 packet while `pqc_hello` is blocked by a full channel.
        let pkt = build_ipv4_packet(ip_a, ip_b, 17, 64, b"recover-after-exhaustion");
        let seal_act = a.seal_outbound_l3(&pkt).unwrap();
        assert!(seal_act.envelopes.is_empty());

        let (ws_tx, mut ws_rx) = mpsc::channel(1);
        ws_tx.try_send(RemoteWsOut::Text("fill".into())).unwrap();
        let mut sq = NativeSignalQueue::new(16);
        let mut now = Instant::now();
        for sig in join_act.signals {
            assert!(sq.enqueue(&mut a, sig, now));
        }
        // Exhaust MAX_SIGNAL_RETRIES while ws_tx remains completely full.
        for _ in 0..=MAX_SIGNAL_RETRIES {
            sq.drain(&mut a, &ws_tx, now);
            now += Duration::from_millis(SIGNAL_RETRY_MAX_MS + 10);
        }
        assert_eq!(a.stats().signal_retries_exhausted, 1);
        {
            let st = a.peers.get("ep_beta").unwrap();
            assert!(st.initiator.is_none(), "stuck initiator must be cleared on exhaustion");
            assert!(st.last_client_hello.is_none());
            assert_eq!(st.pending_tx.len(), 1, "pending_tx must be preserved across recovery");
            assert!(st.handshake_recovery_at.is_some());
        }

        // Unblock channel and advance to the recovery deadline: fresh handshake initiates and flushes `pkt`!
        let _ = ws_rx.try_recv();
        let rec_act = a.poll_rekey_retransmits(now + Duration::from_millis(SIGNAL_RETRY_MAX_MS + 10));
        assert_eq!(rec_act.signals.len(), 1);
        let OverlayClientFrame::Signal { payload: p1, .. } = &rec_act.signals[0] else {
            panic!("expected fresh pqc_hello signal");
        };
        assert_eq!(p1["type"], "pqc_hello");
        let b_act = b.on_signal("ep_alpha", p1);
        assert_eq!(b_act.signals.len(), 1);
        let OverlayClientFrame::Signal { payload: p2, .. } = &b_act.signals[0] else {
            panic!("expected pqc_server_hello signal");
        };
        let a_act = a.on_signal("ep_beta", p2);
        assert!(a.is_peer_established("ep_beta"));
        assert_eq!(a_act.signals.len(), 1);
        let OverlayClientFrame::Signal { payload: p3, .. } = &a_act.signals[0] else {
            panic!("expected pqc_client_finished signal");
        };
        let _ = b.on_signal("ep_alpha", p3);
        assert!(b.is_peer_established("ep_alpha"));
        assert_eq!(a_act.envelopes.len(), 1, "queued L3 packet must flush after recovery handshake");
        let rx = b.open_inbound_datagram(
            OverlayDatagramPath::RelayWebSocket,
            None,
            &a_act.envelopes[0].1,
        );
        assert_eq!(rx.inbound_l3.unwrap().packet, pkt);
    }
}
