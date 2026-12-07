//! SQLite-backed `OverlayRelay` Durable Object (`Boundary::Network` v1, Phase 10b `#87`,
//! Wave D Pure-PQC CNSA 2.0 encrypted relay).
//!
//! Sharded strictly per `overlay:{cluster}:{tenant}:{network}`:
//! - Hibernatable WebSockets (`state.accept_web_socket`) with compact `< 512 B` attachment
//!   (stores only compact identity/lease refs + 48B SHA-384 `key_id`, NEVER 2592B ML-DSA-87 PKs).
//! - Peer ML-DSA-87 public keys (`2592 B`) and fresh 32B `relay_session_nonce` stored in DO SQLite
//!   and served via `Welcome` / `PeerJoined` peer directory.
//! - Binary frames `[0x02][src_id_len: u8][src_id][dst_id_len: u8][dst_id][pqc_tunnel_datagram]`:
//!   strict `src_id == attachment.endpoint_id` authentication, legacy `[0x01]` plaintext rejection,
//!   fail-closed CIDR policy parsing, mutual egress+ingress peer CIDR allowlists over authoritative
//!   assigned lease IPs, `dst_id` routing, `Machine` `io.max` batch charging (`32 KiB` / `250ms` +
//!   teardown flush), and periodic live credential revocation.
//! - Text JSON control & intra-tenant `Signal` frames (`<= 32 KiB`, per-peer rate-limited,
//!   `#[serde(deny_unknown_fields)]`).
//! - Alarm-driven ticket & lease expiration cleanup.

use crate::auth;
use crate::db::{self, Db, int, text};
use crate::overlay_gateway::{
    self, OverlayErr, OverlayIssueTicket, OverlaySessionCheck, OverlayTicketCreated,
};
use crate::resources::{self, IoRequest};
use abi::Errno;
use abi::overlay::{
    DropReason, IpCidr, Ipv4Cidr, OVERLAY_FRAME_PQC_DATAGRAM, OVERLAY_MAX_PEER_CIDRS,
    OVERLAY_MAX_SOCKETS_PER_DO, OVERLAY_ML_DSA_87_PUBLIC_KEY_LEN, OVERLAY_PQC_FRAME_OVERHEAD,
    OVERLAY_SESSION_NONCE_LEN, OVERLAY_SIGNAL_MAX_BYTES, OVERLAY_TICKET_TTL_SECS, OVERLAY_VERSION,
    OverlayClientFrame, OverlayPqcEnvelope, OverlayServerFrame, OverlayStats, PeerInfo,
    decode_overlay_pqc_envelope,
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use os_cluster_state::ClusterCall;
use os_net_policy::overlay::{OverlayEndpointPolicy, derive_tenant_v6_cidr};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha384};
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::pin::Pin;
use std::rc::Rc;
use std::task::{Context, Poll, Waker};
use worker::*;

const CHARGE_BATCH_BYTES: u64 = 32 * 1024;
const CHARGE_BATCH_INTERVAL_MS: u64 = 250;
const REVOCATION_POLL_INTERVAL_MS: u64 = 2_000;
const DROP_NOTICE_MIN_INTERVAL_MS: u64 = 250;
const RATE_WINDOW_MS: u64 = 1_000;
const SIGNAL_RATE_WINDOW_MS: u64 = 1_000;
const SIGNAL_RATE_MAX_COUNT: u64 = 32;
const SIGNAL_RATE_MAX_BYTES: u64 = 256 * 1024;
const OVERLAY_WS_ATTACHMENT_MAX_BYTES: usize = 512;
const PQC_MSG_CLIENT_FINISHED: u8 = 0x03;
const PQC_CLIENT_FINISHED_LEN: usize = 49;
const PQC_FRAME_DATA: u8 = 0x10;
const PQC_FRAME_REKEY_INIT: u8 = 0x11;
const PQC_FRAME_REKEY_RESP: u8 = 0x12;
/// Exact `pqc-tunnel` wire payload length of `FRAME_REKEY_INIT` (`0x11`) / `FRAME_REKEY_RESP`
/// (`0x12`): 29B framing/AEAD overhead + 1568B ML-KEM-1024 ek/ct = `1597` B.
const PQC_REKEY_CONTROL_FRAME_LEN: usize = (OVERLAY_PQC_FRAME_OVERHEAD as usize) + 1568;
/// Dedicated per-second byte reserve strictly for exact `1597`-byte PCS rekey control envelopes
/// (`0x11` / `0x12`), fitting two worst-case `1856`-byte `[0x02]` envelopes (`259 + 1597` B) even
/// when an endpoint's data `max_bytes_per_sec` is configured below `1597` B/s (H5).
const OVERLAY_REKEY_CONTROL_RESERVE_BYTES: u64 = 4096;
/// Maximum echoed `signal_kind` length in `OverlayServerFrame::Error` (M5).
const SIGNAL_KIND_MAX_LEN: usize = 64;
const ML_DSA_87_PK_B64U_LEN: usize = (OVERLAY_ML_DSA_87_PUBLIC_KEY_LEN / 3) * 4; // 3456

const OVERLAY_SCHEMA_SQL: &str = "
CREATE TABLE IF NOT EXISTS overlay_meta (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    cluster TEXT NOT NULL,
    tenant TEXT NOT NULL,
    network TEXT NOT NULL,
    relay_session_nonce TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS overlay_tickets (
    ticket_hash TEXT PRIMARY KEY,
    endpoint_id TEXT NOT NULL,
    tenant TEXT NOT NULL,
    network TEXT NOT NULL,
    ip TEXT NOT NULL,
    prefix_len INTEGER NOT NULL,
    gateway TEXT NOT NULL,
    cidr TEXT NOT NULL,
    ipv6 TEXT,
    mtu INTEGER NOT NULL,
    lease_id INTEGER NOT NULL,
    lease_expires_at INTEGER NOT NULL,
    host_kind TEXT NOT NULL,
    ns TEXT NOT NULL,
    cred_hash TEXT NOT NULL,
    instance_id TEXT NOT NULL,
    allowed_peer_cidrs_json TEXT NOT NULL,
    max_bytes_per_sec INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_overlay_tickets_exp ON overlay_tickets(expires_at);
CREATE TABLE IF NOT EXISTS overlay_endpoints (
    endpoint_id TEXT PRIMARY KEY,
    conn_id TEXT NOT NULL DEFAULT '',
    tenant TEXT NOT NULL,
    network TEXT NOT NULL,
    ip TEXT NOT NULL,
    prefix_len INTEGER NOT NULL,
    gateway TEXT NOT NULL,
    cidr TEXT NOT NULL,
    ipv6 TEXT,
    mtu INTEGER NOT NULL,
    lease_id INTEGER NOT NULL,
    lease_expires_at INTEGER NOT NULL,
    host_kind TEXT NOT NULL,
    ns TEXT NOT NULL,
    cred_hash TEXT NOT NULL,
    instance_id TEXT NOT NULL,
    allowed_peer_cidrs_json TEXT NOT NULL,
    max_bytes_per_sec INTEGER NOT NULL,
    ml_dsa_87_pk_b64 TEXT NOT NULL DEFAULT '',
    ml_dsa_87_kid_hex TEXT NOT NULL DEFAULT '',
    signal_window_ms INTEGER NOT NULL DEFAULT 0,
    signal_window_count INTEGER NOT NULL DEFAULT 0,
    signal_window_bytes INTEGER NOT NULL DEFAULT 0,
    unbilled_tx INTEGER NOT NULL DEFAULT 0,
    unbilled_rx INTEGER NOT NULL DEFAULT 0,
    last_charge_ms INTEGER NOT NULL DEFAULT 0,
    last_rx_charge_ms INTEGER NOT NULL DEFAULT 0,
    last_revocation_check_ms INTEGER NOT NULL DEFAULT 0,
    rate_window_ms INTEGER NOT NULL DEFAULT 0,
    rate_window_bytes INTEGER NOT NULL DEFAULT 0,
    rekey_window_ms INTEGER NOT NULL DEFAULT 0,
    rekey_window_bytes INTEGER NOT NULL DEFAULT 0,
    last_drop_notice_ms INTEGER NOT NULL DEFAULT 0,
    connected_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS overlay_pending_io (
    seq INTEGER PRIMARY KEY AUTOINCREMENT, conn_id TEXT NOT NULL, direction INTEGER NOT NULL,
    ns TEXT NOT NULL, cred_hash TEXT NOT NULL, instance_id TEXT NOT NULL DEFAULT '', bytes INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS overlay_stats (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    rx_packets INTEGER NOT NULL DEFAULT 0,
    rx_bytes INTEGER NOT NULL DEFAULT 0,
    tx_packets INTEGER NOT NULL DEFAULT 0,
    tx_bytes INTEGER NOT NULL DEFAULT 0,
    dropped_spoofed_src INTEGER NOT NULL DEFAULT 0,
    dropped_cross_tenant INTEGER NOT NULL DEFAULT 0,
    dropped_outside_cidr INTEGER NOT NULL DEFAULT 0,
    dropped_malformed INTEGER NOT NULL DEFAULT 0,
    dropped_no_route INTEGER NOT NULL DEFAULT 0
);
INSERT OR IGNORE INTO overlay_stats(singleton) VALUES(1);
";

/// Compact Hibernatable WebSocket attachment (strictly `< 512 B`, well below the 2 KiB DO cap).
///
/// Stores ONLY compact endpoint identity, lease IP, lease ref, and 48B SHA-384 `key_id` hex.
/// NEVER embeds 2592B ML-DSA-87 public keys (stored strictly in SQLite `overlay_endpoints`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct RelayWsAttachment {
    #[serde(rename = "ep", alias = "endpoint_id")]
    endpoint_id: String,
    #[serde(default, rename = "cid", alias = "conn_id")]
    conn_id: String,
    #[serde(rename = "t", alias = "tenant")]
    tenant: String,
    #[serde(rename = "n", alias = "network")]
    network: String,
    ip: String,
    #[serde(default, skip_serializing_if = "Option::is_none", rename = "ip6", alias = "ipv6")]
    ipv6: Option<String>,
    #[serde(rename = "lid", alias = "lease_id")]
    lease_id: u64,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        rename = "kid",
        alias = "ml_dsa_87_kid_hex"
    )]
    ml_dsa_87_kid_hex: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
struct MetaRow {
    cluster: String,
    tenant: String,
    network: String,
    #[serde(default)]
    relay_session_nonce: String,
}

#[derive(Clone, Debug, Deserialize)]
struct TicketRow {
    endpoint_id: String,
    tenant: String,
    network: String,
    ip: String,
    prefix_len: u8,
    gateway: String,
    cidr: String,
    ipv6: Option<String>,
    mtu: u16,
    #[serde(deserialize_with = "db::exact_u64")]
    lease_id: u64,
    #[serde(deserialize_with = "db::exact_u64")]
    lease_expires_at: u64,
    host_kind: String,
    ns: String,
    cred_hash: String,
    instance_id: String,
    allowed_peer_cidrs_json: String,
    #[serde(deserialize_with = "db::exact_u64")]
    max_bytes_per_sec: u64,
    #[serde(deserialize_with = "db::exact_u64")]
    expires_at: u64,
}

#[derive(Clone, Debug, Deserialize)]
struct EndpointRow {
    endpoint_id: String,
    conn_id: String,
    tenant: String,
    network: String,
    ip: String,
    #[allow(dead_code)]
    prefix_len: u8,
    gateway: String,
    cidr: String,
    ipv6: Option<String>,
    mtu: u16,
    #[serde(deserialize_with = "db::exact_u64")]
    lease_id: u64,
    #[serde(deserialize_with = "db::exact_u64")]
    lease_expires_at: u64,
    host_kind: String,
    ns: String,
    cred_hash: String,
    instance_id: String,
    allowed_peer_cidrs_json: String,
    #[serde(deserialize_with = "db::exact_u64")]
    max_bytes_per_sec: u64,
    #[serde(default)]
    ml_dsa_87_pk_b64: String,
    #[serde(default)]
    ml_dsa_87_kid_hex: String,
    #[serde(default, deserialize_with = "db::exact_u64")]
    signal_window_ms: u64,
    #[serde(default, deserialize_with = "db::exact_u64")]
    signal_window_count: u64,
    #[serde(default, deserialize_with = "db::exact_u64")]
    signal_window_bytes: u64,
    #[serde(deserialize_with = "db::exact_u64")]
    unbilled_tx: u64,
    #[serde(deserialize_with = "db::exact_u64")]
    unbilled_rx: u64,
    #[serde(deserialize_with = "db::exact_u64")]
    last_charge_ms: u64,
    #[serde(deserialize_with = "db::exact_u64")]
    last_rx_charge_ms: u64,
    #[serde(deserialize_with = "db::exact_u64")]
    last_revocation_check_ms: u64,
    #[serde(deserialize_with = "db::exact_u64")]
    rate_window_ms: u64,
    #[serde(deserialize_with = "db::exact_u64")]
    rate_window_bytes: u64,
    #[serde(default, deserialize_with = "db::exact_u64")]
    rekey_window_ms: u64,
    #[serde(default, deserialize_with = "db::exact_u64")]
    rekey_window_bytes: u64,
    #[serde(deserialize_with = "db::exact_u64")]
    last_drop_notice_ms: u64,
}

#[derive(Deserialize)]
struct PendingIo {
    seq: u64,
    conn_id: String,
    direction: u8,
    ns: String,
    cred_hash: String,
    #[serde(default)]
    instance_id: String,
    bytes: u64,
}

fn drain_io(
    db: &mut Db,
    row: &EndpointRow,
    write: bool,
    added: u64,
    now_ms: u64,
    flush: bool,
) -> Option<PendingIo> {
    let (counter, clock, total, last) = if write {
        (
            "unbilled_tx",
            "last_charge_ms",
            row.unbilled_tx + added,
            row.last_charge_ms,
        )
    } else {
        (
            "unbilled_rx",
            "last_rx_charge_ms",
            row.unbilled_rx + added,
            row.last_rx_charge_ms,
        )
    };
    if total == 0 {
        return None;
    }
    if !flush
        && total < CHARGE_BATCH_BYTES
        && now_ms.saturating_sub(last) < CHARGE_BATCH_INTERVAL_MS
    {
        db.run(
            &format!("UPDATE overlay_endpoints SET {counter}=? WHERE conn_id=?"),
            vec![int(total), text(&row.conn_id)],
        );
        return None;
    }
    db.run(
        &format!("UPDATE overlay_endpoints SET {counter}=0,{clock}=? WHERE conn_id=?"),
        vec![int(now_ms), text(&row.conn_id)],
    );
    db.rows(
        "INSERT INTO overlay_pending_io(conn_id,direction,ns,cred_hash,instance_id,bytes) VALUES(?,?,?,?,?,?) RETURNING *",
        vec![
            text(&row.conn_id),
            int(u8::from(write)),
            text(&row.ns),
            text(&row.cred_hash),
            text(&row.instance_id),
            int(total),
        ],
    )
    .pop()
}

fn remove_connection(db: &mut Db, endpoint: &str, conn_id: &str) -> Option<EndpointRow> {
    let row = load_endpoint(db, endpoint).filter(|r| r.conn_id == conn_id)?;
    let now = now_ms();
    for write in [true, false] {
        drain_io(db, &row, write, 0, now, true);
    }
    db.run(
        "DELETE FROM overlay_endpoints WHERE endpoint_id=? AND conn_id=?",
        vec![text(endpoint), text(conn_id)],
    );
    rotate_relay_session_nonce_if_idle(db);
    Some(row)
}

fn ensure_overlay_columns(db: &mut Db) {
    #[derive(Deserialize)]
    struct ColRow {
        name: String,
    }
    let meta_cols: Vec<ColRow> = db.rows("PRAGMA table_info(overlay_meta)", vec![]);
    if !meta_cols.iter().any(|c| c.name == "relay_session_nonce") {
        db.run(
            "ALTER TABLE overlay_meta ADD COLUMN relay_session_nonce TEXT NOT NULL DEFAULT ''",
            vec![],
        );
    }
    let ep_cols: Vec<ColRow> = db.rows("PRAGMA table_info(overlay_endpoints)", vec![]);
    for (col, decl) in [
        ("ml_dsa_87_pk_b64", "TEXT NOT NULL DEFAULT ''"),
        ("ml_dsa_87_kid_hex", "TEXT NOT NULL DEFAULT ''"),
        ("signal_window_ms", "INTEGER NOT NULL DEFAULT 0"),
        ("signal_window_count", "INTEGER NOT NULL DEFAULT 0"),
        ("signal_window_bytes", "INTEGER NOT NULL DEFAULT 0"),
        ("rekey_window_ms", "INTEGER NOT NULL DEFAULT 0"),
        ("rekey_window_bytes", "INTEGER NOT NULL DEFAULT 0"),
    ] {
        if !ep_cols.iter().any(|c| c.name == col) {
            db.run(
                &format!("ALTER TABLE overlay_endpoints ADD COLUMN {col} {decl}"),
                vec![],
            );
        }
    }
}

fn generate_relay_session_nonce() -> std::result::Result<String, OverlayErr> {
    let mut raw = [0u8; OVERLAY_SESSION_NONCE_LEN];
    getrandom::fill(&mut raw)
        .map_err(|_| OverlayErr::new(Errno::EIO, "CSPRNG unavailable for relay_session_nonce"))?;
    Ok(URL_SAFE_NO_PAD.encode(raw))
}

fn is_valid_session_nonce_b64u(raw: &str) -> bool {
    URL_SAFE_NO_PAD
        .decode(raw)
        .is_ok_and(|b| b.len() == OVERLAY_SESSION_NONCE_LEN)
}

fn ensure_relay_session_nonce(db: &mut Db) -> std::result::Result<String, OverlayErr> {
    if let Some(meta) = db
        .rows::<MetaRow>(
            "SELECT cluster, tenant, network, relay_session_nonce FROM overlay_meta WHERE singleton = 1",
            vec![],
        )
        .pop()
        && is_valid_session_nonce_b64u(&meta.relay_session_nonce)
    {
        return Ok(meta.relay_session_nonce);
    }
    let fresh = generate_relay_session_nonce()?;
    db.run(
        "UPDATE overlay_meta SET relay_session_nonce = ?1 WHERE singleton = 1",
        vec![text(&fresh)],
    );
    Ok(fresh)
}

fn rotate_relay_session_nonce_if_idle(db: &mut Db) {
    let any_live = !db
        .rows::<OptNumRow>(
            "SELECT CAST(1 AS TEXT) AS n FROM overlay_endpoints LIMIT 1",
            vec![],
        )
        .is_empty();
    if !any_live && let Ok(fresh) = generate_relay_session_nonce() {
        db.run(
            "UPDATE overlay_meta SET relay_session_nonce = ?1 WHERE singleton = 1",
            vec![text(&fresh)],
        );
    }
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Strictly decode a 2592-byte ML-DSA-87 public key from canonical unpadded base64url
/// and return `(canonical_pk_b64, sha384_key_id_hex)`.
fn parse_and_hash_ml_dsa_87_pk(pk_b64: &str) -> std::result::Result<(String, String), OverlayErr> {
    if pk_b64.len() != ML_DSA_87_PK_B64U_LEN {
        return Err(OverlayErr::new(
            Errno::EINVAL,
            "ml_dsa_87_pk_b64 must encode a 2592-byte ML-DSA-87 public key (unpadded base64url)",
        ));
    }
    let decoded = URL_SAFE_NO_PAD
        .decode(pk_b64)
        .map_err(|_| OverlayErr::new(Errno::EINVAL, "invalid ml_dsa_87_pk_b64 encoding"))?;
    if decoded.len() != OVERLAY_ML_DSA_87_PUBLIC_KEY_LEN
        || URL_SAFE_NO_PAD.encode(&decoded) != pk_b64
    {
        return Err(OverlayErr::new(
            Errno::EINVAL,
            "non-canonical or invalid ML-DSA-87 public key",
        ));
    }
    let digest = Sha384::digest(&decoded);
    Ok((pk_b64.to_string(), encode_hex_lower(&digest)))
}

/// Strictly parse stored `allowed_peer_cidrs_json`. ALWAYS fails closed on malformed JSON,
/// excess entries, or any unparseable CIDR entry — NEVER falls back to an empty allow-all list!
fn parse_stored_peer_cidrs_strict(
    json_str: &str,
) -> std::result::Result<Vec<IpCidr>, OverlayErr> {
    let raw: Vec<String> = serde_json::from_str(json_str)
        .map_err(|_| OverlayErr::new(Errno::EINVAL, "malformed allowed_peer_cidrs JSON"))?;
    if raw.len() > OVERLAY_MAX_PEER_CIDRS {
        return Err(OverlayErr::new(
            Errno::EINVAL,
            "allowed_peer_cidrs exceeds maximum entry limit",
        ));
    }
    let mut out = Vec::with_capacity(raw.len());
    for entry in &raw {
        let parsed = IpCidr::parse(entry).ok_or_else(|| {
            OverlayErr::new(
                Errno::EINVAL,
                format!("invalid CIDR '{entry}' in allowed_peer_cidrs"),
            )
        })?;
        out.push(parsed);
    }
    Ok(out)
}

/// Validate and canonicalize `allowed_peer_cidrs` on write (returns `Errno::EINVAL` -> HTTP 400).
fn validate_and_canonicalize_peer_cidrs(
    entries: &[String],
) -> std::result::Result<String, OverlayErr> {
    if entries.len() > OVERLAY_MAX_PEER_CIDRS {
        return Err(OverlayErr::new(
            Errno::EINVAL,
            "allowed_peer_cidrs exceeds maximum entry limit",
        ));
    }
    let mut canonical = Vec::with_capacity(entries.len());
    for entry in entries {
        let parsed = IpCidr::parse(entry).ok_or_else(|| {
            OverlayErr::new(
                Errno::EINVAL,
                format!("invalid CIDR '{entry}' in allowed_peer_cidrs"),
            )
        })?;
        let s = parsed.to_string();
        if !canonical.contains(&s) {
            canonical.push(s);
        }
    }
    serde_json::to_string(&canonical).map_err(|_| {
        OverlayErr::new(Errno::EINVAL, "failed to serialize canonical allowed_peer_cidrs")
    })
}

/// Validate `OverlayIssueTicket` policy fields fail-closed on `/internal/ticket` writes.
fn validate_issue_ticket_cmd(cmd: &OverlayIssueTicket) -> std::result::Result<String, OverlayErr> {
    let ip: Ipv4Addr = cmd
        .ip
        .parse()
        .map_err(|_| OverlayErr::new(Errno::EINVAL, "invalid endpoint ipv4 address"))?;
    let cidr = Ipv4Cidr::parse(&cmd.cidr)
        .ok_or_else(|| OverlayErr::new(Errno::EINVAL, "invalid endpoint ipv4 cidr"))?;
    if !cidr.is_valid_host_ip(ip) {
        return Err(OverlayErr::new(
            Errno::EINVAL,
            "endpoint ip is outside assigned subnet host range",
        ));
    }
    if let Some(ref raw_v6) = cmd.ipv6 {
        raw_v6
            .parse::<Ipv6Addr>()
            .map_err(|_| OverlayErr::new(Errno::EINVAL, "invalid endpoint ipv6 address"))?;
    }
    validate_and_canonicalize_peer_cidrs(&cmd.allowed_peer_cidrs)
}

/// Enforce the hard `< 512 B` Durable Object WebSocket hibernation attachment budget.
fn check_attachment_size(att: &RelayWsAttachment) -> std::result::Result<usize, OverlayErr> {
    let bytes = serde_json::to_vec(att)
        .map_err(|_| OverlayErr::new(Errno::EIO, "failed to serialize ws attachment"))?;
    if bytes.len() >= OVERLAY_WS_ATTACHMENT_MAX_BYTES {
        return Err(OverlayErr::new(
            Errno::E2BIG,
            format!(
                "ws hibernation attachment {} B exceeds < {} B limit",
                bytes.len(),
                OVERLAY_WS_ATTACHMENT_MAX_BYTES
            ),
        ));
    }
    Ok(bytes.len())
}

/// Validate an inbound Wave D `[0x02]` encrypted binary frame against the authenticated socket ID.
///
/// Rejects legacy plaintext `[0x01]` packets, spoofed `src_id != authenticated_endpoint_id`,
/// self-loops, malformed envelopes, and invalid `pqc-tunnel` datagram frame tags.
fn validate_relay_binary_frame<'a>(
    raw: &'a [u8],
    authenticated_endpoint_id: &str,
) -> std::result::Result<OverlayPqcEnvelope<'a>, DropReason> {
    if raw.is_empty() || raw[0] != OVERLAY_FRAME_PQC_DATAGRAM {
        return Err(DropReason::MalformedHeader);
    }
    let env = decode_overlay_pqc_envelope(raw)?;
    if env.src_id != authenticated_endpoint_id {
        return Err(DropReason::SpoofedSource);
    }
    if env.dst_id == authenticated_endpoint_id {
        return Err(DropReason::SelfLoop);
    }
    let min_overhead = usize::from(OVERLAY_PQC_FRAME_OVERHEAD);
    match env.payload.first().copied() {
        Some(PQC_FRAME_DATA | PQC_FRAME_REKEY_INIT | PQC_FRAME_REKEY_RESP) => {
            if env.payload.len() < min_overhead {
                return Err(DropReason::MalformedHeader);
            }
        }
        Some(PQC_MSG_CLIENT_FINISHED) => {
            if env.payload.len() < PQC_CLIENT_FINISHED_LEN + min_overhead
                || env.payload[PQC_CLIENT_FINISHED_LEN] != PQC_FRAME_DATA
            {
                return Err(DropReason::MalformedHeader);
            }
        }
        _ => return Err(DropReason::MalformedHeader),
    }
    Ok(env)
}

/// Enforce exact `OVERLAY_SIGNAL_MAX_BYTES` (`32 KiB`) limit on raw incoming WS text frames
/// (zero extra allowance for routing fields or JSON whitespace).
fn check_raw_control_frame_len(raw: &str) -> std::result::Result<(), OverlayErr> {
    if raw.len() > OVERLAY_SIGNAL_MAX_BYTES {
        return Err(OverlayErr::new(
            Errno::E2BIG,
            "control frame exceeds 32 KiB limit",
        ));
    }
    Ok(())
}

/// Returns `true` iff `payload` is an exact-length (`1597` B) `pqc-tunnel` PCS rekey control
/// frame (`FRAME_REKEY_INIT` `0x11` or `FRAME_REKEY_RESP` `0x12`), eligible for the dedicated
/// `OVERLAY_REKEY_CONTROL_RESERVE_BYTES` (`4096` B/s) bucket (H5).
fn is_rekey_control_payload(payload: &[u8]) -> bool {
    matches!(
        payload.first().copied(),
        Some(PQC_FRAME_REKEY_INIT | PQC_FRAME_REKEY_RESP)
    ) && payload.len() == PQC_REKEY_CONTROL_FRAME_LEN
}

/// Extract a bounded printable-ASCII signal kind label from an `OverlayClientFrame::Signal`
/// JSON payload so `OverlayServerFrame::Error` (`EAGAIN`, etc.) identifies the exact flight (M5).
fn extract_signal_kind(payload: &serde_json::Value) -> Option<String> {
    let raw = payload
        .get("type")
        .and_then(serde_json::Value::as_str)
        .or_else(|| {
            payload
                .get("sdp")
                .and_then(|s| s.get("type"))
                .and_then(serde_json::Value::as_str)
        })
        .or_else(|| payload.get("candidate").map(|_| "candidate"))?;
    if raw.is_empty()
        || raw.len() > SIGNAL_KIND_MAX_LEN
        || !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return None;
    }
    Some(raw.to_string())
}

/// Fixed-window per-endpoint binary frame byte-rate check with a dedicated
/// [`OVERLAY_REKEY_CONTROL_RESERVE_BYTES`] (`4096` B/s) control reserve for exact `1597`-byte
/// PCS rekey frames (`0x11` / `0x12`). Tight `max_bytes_per_sec` limits (even `< 1597` B/s) or
/// saturated data buckets can never starve key rotation, while data frames remain strictly capped.
fn check_and_record_binary_rate(
    db: &mut Db,
    endpoint_id: &str,
    conn_id: &str,
    limit: u64,
    wire_len: u64,
    is_rekey_ctrl: bool,
    cur_ms: u64,
) -> bool {
    if limit == 0 {
        return true;
    }
    let Some(cur) = load_endpoint(db, endpoint_id).filter(|r| r.conn_id == conn_id) else {
        return false;
    };
    if is_rekey_ctrl {
        let same_rk_win = cur_ms.saturating_sub(cur.rekey_window_ms) < RATE_WINDOW_MS;
        let next_rk_bytes = if same_rk_win {
            cur.rekey_window_bytes.saturating_add(wire_len)
        } else {
            wire_len
        };
        if next_rk_bytes <= OVERLAY_REKEY_CONTROL_RESERVE_BYTES {
            let next_rk_ms = if same_rk_win {
                cur.rekey_window_ms
            } else {
                cur_ms
            };
            db.run(
                "UPDATE overlay_endpoints
                 SET rekey_window_ms = ?1, rekey_window_bytes = ?2
                 WHERE endpoint_id = ?3 AND conn_id = ?4",
                vec![
                    int(next_rk_ms),
                    int(next_rk_bytes),
                    text(endpoint_id),
                    text(conn_id),
                ],
            );
            return true;
        }
        // Reserve exhausted for this 1s window; allow high-rate hub endpoints to overflow into
        // their normal `max_bytes_per_sec` bucket when headroom exists.
    }
    let in_same_window = cur_ms.saturating_sub(cur.rate_window_ms) < RATE_WINDOW_MS;
    let next_window_bytes = if in_same_window {
        cur.rate_window_bytes.saturating_add(wire_len)
    } else {
        wire_len
    };
    if next_window_bytes > limit {
        return false;
    }
    let next_win_ms = if in_same_window {
        cur.rate_window_ms
    } else {
        cur_ms
    };
    db.run(
        "UPDATE overlay_endpoints
         SET rate_window_ms = ?1, rate_window_bytes = ?2
         WHERE endpoint_id = ?3 AND conn_id = ?4",
        vec![
            int(next_win_ms),
            int(next_window_bytes),
            text(endpoint_id),
            text(conn_id),
        ],
    );
    true
}

/// Per-IP-family mutual allowability between two endpoints within the same `(tenant, network)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct MutualIpFamilies {
    ipv4: bool,
    ipv6: bool,
}

/// Compute symmetric per-family mutual allowability between `sender` and `receiver` using
/// `OverlayRelay`'s authoritative assigned lease IPs. Never allows cross-family authorization
/// (e.g. sender IPv4 egress + receiver IPv6 ingress).
fn mutual_peer_families(
    sender: &OverlayEndpointPolicy,
    receiver: &OverlayEndpointPolicy,
) -> std::result::Result<MutualIpFamilies, DropReason> {
    if sender.tenant != receiver.tenant {
        return Err(DropReason::CrossTenant);
    }
    if sender.leased_ip == receiver.leased_ip {
        return Err(DropReason::SelfLoop);
    }
    if !sender.tenant_cidr_v4.contains(receiver.leased_ip)
        || !receiver.tenant_cidr_v4.contains(sender.leased_ip)
    {
        return Err(DropReason::CrossTenant);
    }

    let sender_allows_v4 = sender.allowed_peer_cidrs.is_empty()
        || sender
            .allowed_peer_cidrs
            .iter()
            .any(|c| c.contains(IpAddr::V4(receiver.leased_ip)));
    let receiver_allows_v4 = receiver.allowed_peer_cidrs.is_empty()
        || receiver
            .allowed_peer_cidrs
            .iter()
            .any(|c| c.contains(IpAddr::V4(sender.leased_ip)));
    let v4_common = sender_allows_v4 && receiver_allows_v4;

    let v6_pair_valid = match (
        sender.leased_ipv6,
        sender.tenant_cidr_v6,
        receiver.leased_ipv6,
        receiver.tenant_cidr_v6,
    ) {
        (Some(sv6), Some(sc6), Some(rv6), Some(rc6)) => {
            sv6 != rv6 && sc6.contains(rv6) && rc6.contains(sv6)
        }
        _ => false,
    };
    let sender_allows_v6 = v6_pair_valid
        && (sender.allowed_peer_cidrs.is_empty()
            || receiver.leased_ipv6.is_some_and(|rv6| {
                sender
                    .allowed_peer_cidrs
                    .iter()
                    .any(|c| c.contains(IpAddr::V6(rv6)))
            }));
    let receiver_allows_v6 = v6_pair_valid
        && (receiver.allowed_peer_cidrs.is_empty()
            || sender.leased_ipv6.is_some_and(|sv6| {
                receiver
                    .allowed_peer_cidrs
                    .iter()
                    .any(|c| c.contains(IpAddr::V6(sv6)))
            }));
    let v6_common = sender_allows_v6 && receiver_allows_v6;

    if v4_common || v6_common {
        return Ok(MutualIpFamilies {
            ipv4: v4_common,
            ipv6: v6_common,
        });
    }
    if !sender_allows_v4 && !sender_allows_v6 {
        return Err(DropReason::OutsideCidr);
    }
    Err(DropReason::RxPolicyDenied)
}

/// Enforce MUTUAL sender egress + receiver ingress peer CIDR allowlists using `OverlayRelay`'s
/// authoritative assigned lease IPs for BOTH `src_id` and `dst_id`, strictly requiring at least
/// ONE **common permitted IP family** (both permit IPv4 OR both permit IPv6).
fn check_mutual_peer_policy(
    sender: &OverlayEndpointPolicy,
    receiver: &OverlayEndpointPolicy,
) -> std::result::Result<(), DropReason> {
    mutual_peer_families(sender, receiver).map(|_| ())
}

/// Fixed-window per-peer `Signal` rate limiter (count and total payload bytes per second).
fn check_and_record_signal_rate(
    db: &mut Db,
    endpoint_id: &str,
    conn_id: &str,
    payload_len: u64,
    cur_ms: u64,
) -> bool {
    let Some(cur) = load_endpoint(db, endpoint_id).filter(|r| r.conn_id == conn_id) else {
        return false;
    };
    let same_window = cur_ms.saturating_sub(cur.signal_window_ms) < SIGNAL_RATE_WINDOW_MS;
    let next_count = if same_window {
        cur.signal_window_count.saturating_add(1)
    } else {
        1
    };
    let next_bytes = if same_window {
        cur.signal_window_bytes.saturating_add(payload_len)
    } else {
        payload_len
    };
    if next_count > SIGNAL_RATE_MAX_COUNT || next_bytes > SIGNAL_RATE_MAX_BYTES {
        return false;
    }
    let next_win_ms = if same_window {
        cur.signal_window_ms
    } else {
        cur_ms
    };
    db.run(
        "UPDATE overlay_endpoints
         SET signal_window_ms = ?1, signal_window_count = ?2, signal_window_bytes = ?3
         WHERE endpoint_id = ?4 AND conn_id = ?5",
        vec![
            int(next_win_ms),
            int(next_count),
            int(next_bytes),
            text(endpoint_id),
            text(conn_id),
        ],
    );
    true
}

impl EndpointRow {
    /// Build a recipient-tailored [`PeerInfo`] exposing **only** IP address families mutually
    /// permitted between `self` and `recipient` (H3). Returns `None` when neither IPv4 nor IPv6 is
    /// mutually allowed, when `(tenant, network)` differs, or when either stored policy is corrupt
    /// (fail-closed).
    fn to_peer_info_for(
        &self,
        recipient: &EndpointRow,
        relay_session_nonce: &str,
    ) -> Option<PeerInfo> {
        if self.tenant != recipient.tenant || self.network != recipient.network {
            return None;
        }
        let peer_pol = self.to_policy().ok()?;
        let rcpt_pol = recipient.to_policy().ok()?;
        let fams = mutual_peer_families(&rcpt_pol, &peer_pol).ok()?;
        let ip = fams.ipv4.then(|| self.ip.clone());
        let ipv6 = if fams.ipv6 { self.ipv6.clone() } else { None };
        if ip.is_none() && ipv6.is_none() {
            return None;
        }
        Some(PeerInfo {
            endpoint_id: self.endpoint_id.clone(),
            ip,
            ipv6,
            host_kind: self.host_kind.clone(),
            mtu: self.mtu,
            ml_dsa_87_pk_b64: (!self.ml_dsa_87_pk_b64.is_empty())
                .then(|| self.ml_dsa_87_pk_b64.clone()),
            key_id_hex: (!self.ml_dsa_87_kid_hex.is_empty())
                .then(|| self.ml_dsa_87_kid_hex.clone()),
            relay_session_nonce: (!relay_session_nonce.is_empty())
                .then(|| relay_session_nonce.to_string()),
        })
    }

    fn to_policy(&self) -> std::result::Result<OverlayEndpointPolicy, OverlayErr> {
        let leased_ip: Ipv4Addr = self
            .ip
            .parse()
            .map_err(|_| OverlayErr::new(Errno::EIO, "corrupt endpoint ip"))?;
        let tenant_cidr_v4 = Ipv4Cidr::parse(&self.cidr)
            .ok_or_else(|| OverlayErr::new(Errno::EIO, "corrupt endpoint cidr"))?;
        let leased_ipv6 = match self.ipv6.as_deref() {
            Some(raw) => Some(
                raw.parse::<Ipv6Addr>()
                    .map_err(|_| OverlayErr::new(Errno::EIO, "corrupt endpoint ipv6"))?,
            ),
            None => None,
        };
        let tenant_cidr_v6 = leased_ipv6.map(|_| derive_tenant_v6_cidr(&self.tenant));
        let allowed_peer_cidrs = parse_stored_peer_cidrs_strict(&self.allowed_peer_cidrs_json)?;
        Ok(OverlayEndpointPolicy {
            tenant: self.tenant.clone(),
            leased_ip,
            tenant_cidr_v4,
            leased_ipv6,
            tenant_cidr_v6,
            mtu: self.mtu,
            allowed_peer_cidrs,
        })
    }

    fn to_check(&self) -> OverlaySessionCheck {
        OverlaySessionCheck {
            endpoint_id: self.endpoint_id.clone(),
            tenant: self.tenant.clone(),
            ns: self.ns.clone(),
            cred_hash: self.cred_hash.clone(),
            instance_id: self.instance_id.clone(),
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
struct StatsRow {
    #[serde(deserialize_with = "db::exact_u64")]
    rx_packets: u64,
    #[serde(deserialize_with = "db::exact_u64")]
    rx_bytes: u64,
    #[serde(deserialize_with = "db::exact_u64")]
    tx_packets: u64,
    #[serde(deserialize_with = "db::exact_u64")]
    tx_bytes: u64,
    #[serde(deserialize_with = "db::exact_u64")]
    dropped_spoofed_src: u64,
    #[serde(deserialize_with = "db::exact_u64")]
    dropped_cross_tenant: u64,
    #[serde(deserialize_with = "db::exact_u64")]
    dropped_outside_cidr: u64,
    #[serde(deserialize_with = "db::exact_u64")]
    dropped_malformed: u64,
    #[serde(deserialize_with = "db::exact_u64")]
    dropped_no_route: u64,
}

#[derive(Deserialize)]
struct OptNumRow {
    n: Option<String>,
}

fn now_ms() -> u64 {
    js_sys::Date::now().max(0.0) as u64
}

fn tx<T: 'static>(
    state: &State,
    f: impl FnOnce(&mut Db) -> std::result::Result<T, OverlayErr> + 'static,
) -> std::result::Result<T, OverlayErr> {
    db::transact(state, move |db| {
        let r = f(db);
        let commit = r.is_ok();
        (r, commit)
    })
    .map_err(|_| OverlayErr::new(Errno::EIO, "overlay storage transaction failed"))?
}

fn send_server_frame(ws: &WebSocket, frame: &OverlayServerFrame) {
    if let Ok(text) = serde_json::to_string(frame) {
        let _ = ws.send_with_str(text);
    }
}

fn read_attachment(ws: &WebSocket) -> Option<RelayWsAttachment> {
    ws.deserialize_attachment::<RelayWsAttachment>()
        .ok()
        .flatten()
}

const ENDPOINT_SELECT_COLS: &str =
    "endpoint_id, conn_id, tenant, network, ip, prefix_len, gateway, cidr, ipv6, mtu,
                CAST(lease_id AS TEXT) AS lease_id,
                CAST(lease_expires_at AS TEXT) AS lease_expires_at,
                host_kind, ns, cred_hash, instance_id, allowed_peer_cidrs_json,
                CAST(max_bytes_per_sec AS TEXT) AS max_bytes_per_sec,
                ml_dsa_87_pk_b64, ml_dsa_87_kid_hex,
                CAST(signal_window_ms AS TEXT) AS signal_window_ms,
                CAST(signal_window_count AS TEXT) AS signal_window_count,
                CAST(signal_window_bytes AS TEXT) AS signal_window_bytes,
                CAST(unbilled_tx AS TEXT) AS unbilled_tx,
                CAST(unbilled_rx AS TEXT) AS unbilled_rx,
                CAST(last_charge_ms AS TEXT) AS last_charge_ms,
                CAST(last_rx_charge_ms AS TEXT) AS last_rx_charge_ms,
                CAST(last_revocation_check_ms AS TEXT) AS last_revocation_check_ms,
                CAST(rate_window_ms AS TEXT) AS rate_window_ms,
                CAST(rate_window_bytes AS TEXT) AS rate_window_bytes,
                CAST(rekey_window_ms AS TEXT) AS rekey_window_ms,
                CAST(rekey_window_bytes AS TEXT) AS rekey_window_bytes,
                CAST(last_drop_notice_ms AS TEXT) AS last_drop_notice_ms";

fn load_endpoint(db: &Db, endpoint_id: &str) -> Option<EndpointRow> {
    let sql =
        format!("SELECT {ENDPOINT_SELECT_COLS} FROM overlay_endpoints WHERE endpoint_id = ?1");
    db.rows::<EndpointRow>(&sql, vec![text(endpoint_id)]).pop()
}

fn load_endpoint_in_shard(
    db: &Db,
    tenant: &str,
    network: &str,
    endpoint_id: &str,
) -> Option<EndpointRow> {
    let sql = format!(
        "SELECT {ENDPOINT_SELECT_COLS}
         FROM overlay_endpoints
         WHERE tenant = ?1 AND network = ?2 AND endpoint_id = ?3
         LIMIT 1"
    );
    db.rows::<EndpointRow>(&sql, vec![text(tenant), text(network), text(endpoint_id)])
        .pop()
}

fn load_all_endpoints(db: &Db) -> Vec<EndpointRow> {
    let sql =
        format!("SELECT {ENDPOINT_SELECT_COLS} FROM overlay_endpoints ORDER BY connected_at ASC");
    db.rows::<EndpointRow>(&sql, vec![])
}

fn load_expired_endpoints(db: &Db, now: u64) -> Vec<EndpointRow> {
    let sql = format!(
        "SELECT {ENDPOINT_SELECT_COLS} FROM overlay_endpoints WHERE lease_expires_at <= ?1"
    );
    db.rows::<EndpointRow>(&sql, vec![int(now)])
}

/// Cancellation-safe per-`conn_id` FIFO async turnstile preserving strict WebSocket message
/// arrival order across `await` points inside `OverlayRelay::websocket_message` (single-threaded
/// DO instance). Prevents a subsequent binary `[0x02]` datagram (which skips revocation RPC inside
/// `REVOCATION_POLL_INTERVAL_MS`) from overtaking a preceding text `Signal(pqc_client_finished)`
/// suspended on `revalidate_overlay_sessions().await` while allowing distinct peers to run in
/// parallel with zero cross-peer head-of-line blocking.
#[derive(Clone, Default)]
struct ConnOrderQueue {
    inner: Rc<RefCell<ConnOrderInner>>,
}

#[derive(Default)]
struct ConnOrderInner {
    next_ticket: u64,
    queues: HashMap<String, VecDeque<(u64, Option<Waker>)>>,
}

impl ConnOrderQueue {
    fn acquire(&self, conn_id: &str) -> ConnOrderWaiter {
        let mut inner = self.inner.borrow_mut();
        let ticket = inner.next_ticket;
        inner.next_ticket = inner.next_ticket.wrapping_add(1);
        inner
            .queues
            .entry(conn_id.to_string())
            .or_default()
            .push_back((ticket, None));
        ConnOrderWaiter {
            inner: Rc::clone(&self.inner),
            conn_id: conn_id.to_string(),
            ticket,
            acquired: false,
        }
    }

    fn release(inner: &Rc<RefCell<ConnOrderInner>>, conn_id: &str, ticket: u64) {
        let wake = {
            let mut st = inner.borrow_mut();
            let Some(q) = st.queues.get_mut(conn_id) else {
                return;
            };
            let Some(pos) = q.iter().position(|(t, _)| *t == ticket) else {
                return;
            };
            q.remove(pos);
            if q.is_empty() {
                st.queues.remove(conn_id);
                None
            } else if pos == 0 {
                q.front_mut().and_then(|(_, w)| w.take())
            } else {
                None
            }
        };
        if let Some(w) = wake {
            w.wake();
        }
    }
}

struct ConnOrderWaiter {
    inner: Rc<RefCell<ConnOrderInner>>,
    conn_id: String,
    ticket: u64,
    acquired: bool,
}

impl Future for ConnOrderWaiter {
    type Output = ConnOrderGuard;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut st = self.inner.borrow_mut();
        let is_front = st
            .queues
            .get(&self.conn_id)
            .and_then(|q| q.front())
            .is_some_and(|(t, _)| *t == self.ticket);
        if is_front {
            drop(st);
            self.acquired = true;
            return Poll::Ready(ConnOrderGuard {
                inner: Rc::clone(&self.inner),
                conn_id: self.conn_id.clone(),
                ticket: self.ticket,
            });
        }
        if let Some(q) = st.queues.get_mut(&self.conn_id)
            && let Some((_, slot)) = q.iter_mut().find(|(t, _)| *t == self.ticket)
        {
            *slot = Some(cx.waker().clone());
        }
        Poll::Pending
    }
}

impl Drop for ConnOrderWaiter {
    fn drop(&mut self) {
        if !self.acquired {
            ConnOrderQueue::release(&self.inner, &self.conn_id, self.ticket);
        }
    }
}

struct ConnOrderGuard {
    inner: Rc<RefCell<ConnOrderInner>>,
    conn_id: String,
    ticket: u64,
}

impl Drop for ConnOrderGuard {
    fn drop(&mut self) {
        ConnOrderQueue::release(&self.inner, &self.conn_id, self.ticket);
    }
}

#[durable_object]
pub struct OverlayRelay {
    state: State,
    env: Env,
    ready: Cell<bool>,
    conn_order: ConnOrderQueue,
}

impl DurableObject for OverlayRelay {
    fn new(state: State, env: Env) -> Self {
        Self {
            state,
            env,
            ready: Cell::new(false),
            conn_order: ConnOrderQueue::default(),
        }
    }

    async fn fetch(&self, mut req: Request) -> Result<Response> {
        let url = req.url()?;
        let path = url.path().to_string();
        match (req.method(), path.as_str()) {
            (Method::Post, "/internal/ticket") => self.handle_issue_ticket(&mut req).await,
            (Method::Post, "/internal/renew") => self.handle_renew(&mut req).await,
            (Method::Post, "/internal/detach") => self.handle_detach(&mut req).await,
            (Method::Get, "/internal/connect") => self.handle_connect(&req).await,
            _ => Response::error("Not found", 404),
        }
    }

    async fn websocket_message(
        &self,
        ws: WebSocket,
        message: WebSocketIncomingMessage,
    ) -> Result<()> {
        if self.ensure_ready(None).is_err() {
            let _ = ws.close(Some(1011), Some("storage error"));
            return Ok(());
        }
        let Some(att) = read_attachment(&ws) else {
            let _ = ws.close(Some(1008), Some("missing attachment"));
            return Ok(());
        };
        // Reserve FIFO slot synchronously BEFORE any `.await` or SQLite load so subsequent frames
        // on the same WebSocket observe fresh state committed by earlier frames and binary `[0x02]`
        // datagrams never overtake `Signal(pqc_client_finished)` during revocation RPCs.
        let _order_guard = self.conn_order.acquire(&att.conn_id).await;
        let ep_id = att.endpoint_id.clone();
        let row = match tx(&self.state, move |db| Ok(load_endpoint(db, &ep_id))) {
            Ok(Some(r)) if r.conn_id == att.conn_id => r,
            Ok(Some(_)) => {
                // Stale replaced WebSocket — close without touching the active connection's row.
                let _ = ws.close(Some(1000), Some("replaced"));
                return Ok(());
            }
            _ => {
                send_server_frame(
                    &ws,
                    &OverlayServerFrame::error(
                        Errno::ESTALE,
                        "overlay endpoint closed or expired",
                    ),
                );
                let _ = ws.close(Some(1008), Some("endpoint gone"));
                return Ok(());
            }
        };

        let now = auth::now();
        if row.lease_expires_at <= now {
            self.disconnect_endpoint(&ws, &row, "lease expired", true)
                .await;
            return Ok(());
        }

        let cur_ms = now_ms();
        let is_text = matches!(message, WebSocketIncomingMessage::String(_));
        if is_text
            || cur_ms.saturating_sub(row.last_revocation_check_ms) >= REVOCATION_POLL_INTERVAL_MS
        {
            let check = row.to_check();
            match overlay_gateway::revalidate_overlay_sessions(&self.env, &[check]).await {
                Ok(revoked) if !revoked.contains(&row.endpoint_id) => {
                    let eid = row.endpoint_id.clone();
                    let _ = tx(&self.state, move |db| {
                        db.run(
                            "UPDATE overlay_endpoints SET last_revocation_check_ms = ?1 WHERE endpoint_id = ?2",
                            vec![int(cur_ms), text(&eid)],
                        );
                        Ok(())
                    });
                }
                _ => {
                    send_server_frame(
                        &ws,
                        &OverlayServerFrame::error(
                            Errno::EACCES,
                            "overlay credential revoked or expired",
                        ),
                    );
                    self.disconnect_endpoint(&ws, &row, "credential revoked", true)
                        .await;
                    return Ok(());
                }
            }
        }

        match message {
            WebSocketIncomingMessage::String(raw) => {
                self.handle_text_frame(&ws, &att, &row, &raw).await;
            }
            WebSocketIncomingMessage::Binary(raw) => {
                self.handle_binary_frame(&ws, &att, &row, &raw).await;
            }
        }
        Ok(())
    }

    async fn websocket_close(
        &self,
        ws: WebSocket,
        _code: usize,
        _reason: String,
        _was_clean: bool,
    ) -> Result<()> {
        self.cleanup_closed_ws(&ws).await;
        Ok(())
    }

    async fn websocket_error(&self, ws: WebSocket, _error: Error) -> Result<()> {
        self.cleanup_closed_ws(&ws).await;
        Ok(())
    }

    async fn alarm(&self) -> Result<Response> {
        if self.ensure_ready(None).is_ok() {
            let now = auth::now();
            let expired: Vec<EndpointRow> = tx(&self.state, move |db| {
                db.run(
                    "DELETE FROM overlay_tickets WHERE expires_at <= ?1",
                    vec![int(now)],
                );
                Ok(load_expired_endpoints(db, now))
            })
            .unwrap_or_default();

            for row in expired {
                let target_ws = self.find_ws_by_endpoint_conn(&row.endpoint_id, &row.conn_id);
                if let Some(ws) = target_ws {
                    self.disconnect_endpoint(&ws, &row, "lease expired", false)
                        .await;
                } else {
                    self.flush_unbilled_io(&row).await;
                    let eid = row.endpoint_id.clone();
                    let cid = row.conn_id.clone();
                    let deleted = tx(&self.state, move |db| {
                        let existed = remove_connection(db, &eid, &cid).is_some();
                        Ok(existed)
                    })
                    .unwrap_or(false);
                    if deleted {
                        self.broadcast_peer_left(&row.endpoint_id, &row.ip, None);
                    }
                }
            }
            // Flush any live endpoints holding unbilled tail bursts past CHARGE_BATCH_INTERVAL_MS
            // so small sub-32 KiB bursts on idle renewed endpoints are always billed.
            let flush_now_ms = now_ms();
            let _ = tx(&self.state, move |db| {
                let sql = format!(
                    "SELECT {ENDPOINT_SELECT_COLS} FROM overlay_endpoints WHERE unbilled_tx > 0 OR unbilled_rx > 0"
                );
                let rows = db.rows::<EndpointRow>(&sql, vec![]);
                for r in rows {
                    if r.unbilled_tx > 0
                        && flush_now_ms.saturating_sub(r.last_charge_ms) >= CHARGE_BATCH_INTERVAL_MS
                    {
                        drain_io(db, &r, true, 0, flush_now_ms, true);
                    }
                    if r.unbilled_rx > 0
                        && flush_now_ms.saturating_sub(r.last_rx_charge_ms)
                            >= CHARGE_BATCH_INTERVAL_MS
                    {
                        drain_io(db, &r, false, 0, flush_now_ms, true);
                    }
                }
                Ok(())
            });
            let pending = tx(&self.state, |db| {
                Ok(db.rows::<PendingIo>(
                    "SELECT * FROM overlay_pending_io ORDER BY seq LIMIT 64",
                    vec![],
                ))
            })
            .unwrap_or_default();
            for batch in pending {
                let _ = self.settle_batch(batch).await;
            }
            let _ = self.reschedule_alarm().await;
        }
        Response::ok("ok")
    }
}

impl OverlayRelay {
    fn ensure_ready(
        &self,
        init_meta: Option<(&str, &str, &str)>,
    ) -> std::result::Result<(), OverlayErr> {
        if !self.ready.get() {
            tx(&self.state, |db| {
                for stmt in OVERLAY_SCHEMA_SQL.split(';') {
                    let s = stmt.trim();
                    if !s.is_empty() {
                        db.run(s, vec![]);
                    }
                }
                ensure_overlay_columns(db);
                Ok(())
            })?;
            self.ready.set(true);
        }
        if let Some((cluster, tenant, network)) = init_meta {
            let c = cluster.to_string();
            let t = tenant.to_string();
            let n = network.to_string();
            tx(&self.state, move |db| {
                if let Some(existing) = db
                    .rows::<MetaRow>(
                        "SELECT cluster, tenant, network, relay_session_nonce FROM overlay_meta WHERE singleton = 1",
                        vec![],
                    )
                    .pop()
                {
                    if existing.cluster != c || existing.tenant != t || existing.network != n {
                        return Err(OverlayErr::new(
                            Errno::EACCES,
                            "overlay relay shard identity mismatch",
                        ));
                    }
                    if !is_valid_session_nonce_b64u(&existing.relay_session_nonce) {
                        let fresh = generate_relay_session_nonce()?;
                        db.run(
                            "UPDATE overlay_meta SET relay_session_nonce = ?1 WHERE singleton = 1",
                            vec![text(&fresh)],
                        );
                    }
                } else {
                    let fresh = generate_relay_session_nonce()?;
                    db.run(
                        "INSERT INTO overlay_meta(singleton, cluster, tenant, network, relay_session_nonce) VALUES(1, ?1, ?2, ?3, ?4)",
                        vec![text(&c), text(&t), text(&n), text(&fresh)],
                    );
                }
                Ok(())
            })?;
        }
        Ok(())
    }

    async fn reschedule_alarm(&self) -> Result<()> {
        let next_exp = tx(&self.state, |db| {
            let t1 = db
                .rows::<OptNumRow>(
                    "SELECT CAST(MIN(expires_at) AS TEXT) AS n FROM overlay_tickets",
                    vec![],
                )
                .pop()
                .and_then(|r| r.n)
                .and_then(|s| s.parse::<u64>().ok());
            let t2 = db
                .rows::<OptNumRow>(
                    "SELECT CAST(MIN(lease_expires_at) AS TEXT) AS n FROM overlay_endpoints",
                    vec![],
                )
                .pop()
                .and_then(|r| r.n)
                .and_then(|s| s.parse::<u64>().ok());
            let next = match (t1, t2) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (Some(a), None) | (None, Some(a)) => Some(a),
                (None, None) => None,
            };
            let pending = !db
                .rows::<PendingIo>("SELECT * FROM overlay_pending_io LIMIT 1", vec![])
                .is_empty();
            let has_unbilled = !db
                .rows::<OptNumRow>(
                    "SELECT CAST(1 AS TEXT) AS n FROM overlay_endpoints WHERE unbilled_tx > 0 OR unbilled_rx > 0 LIMIT 1",
                    vec![],
                )
                .is_empty();
            Ok(if pending || has_unbilled {
                Some(next.unwrap_or(u64::MAX).min(auth::now() + 1))
            } else {
                next
            })
        })
        .ok()
        .flatten();
        if let Some(ts_secs) = next_exp {
            let now = auth::now();
            let delta_ms = ts_secs.saturating_sub(now).max(1).saturating_mul(1000);
            let _ = self
                .state
                .storage()
                .set_alarm(std::time::Duration::from_millis(delta_ms))
                .await;
        }
        Ok(())
    }

    fn find_ws_by_endpoint_conn(&self, endpoint_id: &str, conn_id: &str) -> Option<WebSocket> {
        self.state.get_websockets().into_iter().find(|ws| {
            read_attachment(ws)
                .is_some_and(|a| a.endpoint_id == endpoint_id && a.conn_id == conn_id)
        })
    }

    fn broadcast_peer_joined(&self, joining: &EndpointRow, relay_session_nonce: &str) {
        let rows = tx(&self.state, |db| Ok(load_all_endpoints(db))).unwrap_or_default();
        let by_conn: HashMap<(&str, &str), &EndpointRow> = rows
            .iter()
            .filter(|r| r.endpoint_id != joining.endpoint_id && !r.ml_dsa_87_pk_b64.is_empty())
            .map(|r| ((r.endpoint_id.as_str(), r.conn_id.as_str()), r))
            .collect();
        for ws in self.state.get_websockets() {
            if let Some(att) = read_attachment(&ws)
                && let Some(rcpt_row) =
                    by_conn.get(&(att.endpoint_id.as_str(), att.conn_id.as_str()))
                && let Some(info) = joining.to_peer_info_for(rcpt_row, relay_session_nonce)
            {
                send_server_frame(&ws, &OverlayServerFrame::PeerJoined(info));
            }
        }
    }

    fn broadcast_peer_left(&self, endpoint_id: &str, ip: &str, skip_ep: Option<&str>) {
        let frame = OverlayServerFrame::PeerLeft {
            endpoint_id: endpoint_id.to_string(),
            ip: ip.to_string(),
        };
        for ws in self.state.get_websockets() {
            if let Some(att) = read_attachment(&ws)
                && skip_ep != Some(att.endpoint_id.as_str())
            {
                send_server_frame(&ws, &frame);
            }
        }
    }

    async fn settle_batch(&self, batch: PendingIo) -> std::result::Result<(), abi::Error> {
        let seq = batch.seq;
        let result = resources::checked_io(
            &self.env,
            IoRequest {
                batch_id: Some(format!("{}-{}-{seq}", batch.conn_id, batch.direction)),
                ns: batch.ns,
                token: batch.cred_hash,
                token_is_hash: true,
                pid: None,
                write: batch.direction != 0,
                bytes: batch.bytes,
                settle_admitted: true,
                instance_id: (!batch.instance_id.is_empty()).then_some(batch.instance_id),
            },
        )
        .await;
        // Admitted bytes MUST be settled durably; never discard pending charges on auth errors
        // (Machine settles idempotently even after credential expiry). Only delete on `Ok(())`.
        if result.is_ok() {
            tx(&self.state, move |db| {
                db.run("DELETE FROM overlay_pending_io WHERE seq=?", vec![int(seq)]);
                Ok(())
            })
            .map_err(|_| Errno::EIO)?;
        } else {
            let _ = self.reschedule_alarm().await;
        }
        result
    }

    async fn account_io(
        &self,
        row: &EndpointRow,
        write: bool,
        added: u64,
        flush: bool,
    ) -> std::result::Result<(), abi::Error> {
        let eid = row.endpoint_id.clone();
        let cid = row.conn_id.clone();
        let (batch, buffered_first) = tx(&self.state, move |db| {
            let row = load_endpoint(db, &eid)
                .filter(|r| r.conn_id == cid)
                .ok_or_else(|| OverlayErr::new(Errno::ESTALE, "connection expired"))?;
            let was_zero = if write {
                row.unbilled_tx == 0
            } else {
                row.unbilled_rx == 0
            };
            let batch = drain_io(db, &row, write, added, now_ms(), flush);
            let buffered_first = batch.is_none() && was_zero && added > 0;
            Ok((batch, buffered_first))
        })
        .map_err(|e| e.errno)?;
        if let Some(batch) = batch {
            self.settle_batch(batch).await?;
        } else if buffered_first {
            // Schedule flush alarm when the first unbilled tail byte arrives.
            let _ = self.reschedule_alarm().await;
        }
        Ok(())
    }

    async fn flush_unbilled_io(&self, row: &EndpointRow) {
        for write in [true, false] {
            let _ = self.account_io(row, write, 0, true).await;
        }
    }

    async fn disconnect_endpoint(
        &self,
        ws: &WebSocket,
        row: &EndpointRow,
        reason: &str,
        revoke_cluster_lease: bool,
    ) {
        self.flush_unbilled_io(row).await;
        let eid = row.endpoint_id.clone();
        let cid = row.conn_id.clone();
        let (deleted, meta) = tx(&self.state, move |db| {
            let existed = remove_connection(db, &eid, &cid).is_some();
            let m = db
                .rows::<MetaRow>(
                    "SELECT cluster, tenant, network FROM overlay_meta WHERE singleton = 1",
                    vec![],
                )
                .pop();
            Ok((existed, m))
        })
        .unwrap_or((false, None));
        let _ = ws.close(Some(1008), Some(reason));
        if deleted {
            self.broadcast_peer_left(&row.endpoint_id, &row.ip, Some(&row.endpoint_id));
            if revoke_cluster_lease
                && row.lease_id != 0
                && let Some(m) = meta
            {
                let _ = overlay_gateway::cluster_overlay_rpc(
                    &self.env,
                    &m.cluster,
                    &row.tenant,
                    &row.cred_hash,
                    ClusterCall::LeaseRevoke {
                        lease_id: row.lease_id,
                    },
                )
                .await;
            }
        }
    }

    async fn cleanup_closed_ws(&self, ws: &WebSocket) {
        if self.ensure_ready(None).is_err() {
            return;
        }
        let Some(att) = read_attachment(ws) else {
            return;
        };
        let ep_id = att.endpoint_id.clone();
        let cid = att.conn_id.clone();
        let row = tx(&self.state, move |db| {
            Ok(remove_connection(db, &ep_id, &cid))
        })
        .ok()
        .flatten();
        if let Some(row) = row {
            let _ = self.reschedule_alarm().await;
            self.broadcast_peer_left(&row.endpoint_id, &row.ip, Some(&row.endpoint_id));
        }
    }

    async fn handle_issue_ticket(&self, req: &mut Request) -> Result<Response> {
        let cmd: OverlayIssueTicket = match serde_json::from_str(&req.text().await?) {
            Ok(c) => c,
            Err(_) => {
                return overlay_gateway::error_response(&OverlayErr::new(
                    Errno::EINVAL,
                    "invalid issue ticket request",
                ));
            }
        };
        if let Err(err) = self.ensure_ready(Some((&cmd.cluster, &cmd.tenant, &cmd.network))) {
            return overlay_gateway::error_response(&err);
        }
        // Fail closed with HTTP 400 (`Errno::EINVAL`) on any malformed CIDR / IP policy write!
        let cidrs_json = match validate_issue_ticket_cmd(&cmd) {
            Ok(j) => j,
            Err(err) => return overlay_gateway::error_response(&err),
        };
        let now = auth::now();
        let secret = auth::random_token();
        let ticket_hash = auth::token_hash(&secret);
        let expires_at = now.saturating_add(OVERLAY_TICKET_TTL_SECS);
        let max_bps = cmd.max_bytes_per_sec.unwrap_or(0);
        let inserted = tx(&self.state, move |db| {
            db.run(
                "DELETE FROM overlay_tickets WHERE expires_at <= ?1",
                vec![int(now)],
            );
            db.run(
                "INSERT INTO overlay_tickets(
                   ticket_hash, endpoint_id, tenant, network, ip, prefix_len, gateway, cidr, ipv6,
                   mtu, lease_id, lease_expires_at, host_kind, ns, cred_hash, instance_id,
                   allowed_peer_cidrs_json, max_bytes_per_sec, expires_at
                 ) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19)",
                vec![
                    text(&ticket_hash),
                    text(&cmd.endpoint_id),
                    text(&cmd.tenant),
                    text(&cmd.network),
                    text(&cmd.ip),
                    int(cmd.prefix_len),
                    text(&cmd.gateway),
                    text(&cmd.cidr),
                    cmd.ipv6.as_deref().into(),
                    int(cmd.mtu),
                    int(cmd.lease_id),
                    int(cmd.lease_expires_at),
                    text(&cmd.host_kind),
                    text(&cmd.ns),
                    text(&cmd.cred_hash),
                    text(&cmd.instance_id),
                    text(&cidrs_json),
                    int(max_bps),
                    int(expires_at),
                ],
            );
            Ok(())
        });
        if let Err(err) = inserted {
            return overlay_gateway::error_response(&err);
        }
        let _ = self.reschedule_alarm().await;
        Response::from_json(&OverlayTicketCreated { secret, expires_at })
    }

    async fn handle_renew(&self, req: &mut Request) -> Result<Response> {
        #[derive(Deserialize)]
        struct RenewCmd {
            endpoint_id: String,
            lease_id: u64,
            lease_expires_at: u64,
        }
        let Ok(cmd) = req.json::<RenewCmd>().await else {
            return Response::error("bad renew", 400);
        };
        if self.ensure_ready(None).is_ok() {
            let _ = tx(&self.state, move |db| {
                db.run(
                    "UPDATE overlay_endpoints SET lease_expires_at = ?1 WHERE endpoint_id = ?2 AND lease_id = ?3",
                    vec![int(cmd.lease_expires_at), text(&cmd.endpoint_id), int(cmd.lease_id)],
                );
                Ok(())
            });
            let _ = self.reschedule_alarm().await;
        }
        Response::from_json(&json!({ "ok": true }))
    }

    async fn handle_detach(&self, req: &mut Request) -> Result<Response> {
        #[derive(Deserialize)]
        struct DetachCmd {
            endpoint_id: String,
        }
        let Ok(cmd) = req.json::<DetachCmd>().await else {
            return Response::error("bad detach", 400);
        };
        if self.ensure_ready(None).is_ok() {
            let ep_id = cmd.endpoint_id.clone();
            let row = tx(&self.state, move |db| Ok(load_endpoint(db, &ep_id)))
                .ok()
                .flatten();
            if let Some(r) = row {
                // Close any lingering stale sockets for this endpoint_id first.
                for ws in self.state.get_websockets() {
                    if read_attachment(&ws)
                        .is_some_and(|a| a.endpoint_id == r.endpoint_id && a.conn_id != r.conn_id)
                    {
                        let _ = ws.close(Some(1000), Some("detached"));
                    }
                }
                if let Some(ws) = self.find_ws_by_endpoint_conn(&r.endpoint_id, &r.conn_id) {
                    self.disconnect_endpoint(&ws, &r, "detached", false).await;
                } else {
                    self.flush_unbilled_io(&r).await;
                    let eid = r.endpoint_id.clone();
                    let cid = r.conn_id.clone();
                    let deleted = tx(&self.state, move |db| {
                        let existed = remove_connection(db, &eid, &cid).is_some();
                        Ok(existed)
                    })
                    .unwrap_or(false);
                    if deleted {
                        self.broadcast_peer_left(&r.endpoint_id, &r.ip, None);
                    }
                }
            } else {
                for ws in self.state.get_websockets() {
                    if read_attachment(&ws).is_some_and(|a| a.endpoint_id == cmd.endpoint_id) {
                        let _ = ws.close(Some(1000), Some("detached"));
                    }
                }
            }
        }
        Response::from_json(&json!({ "ok": true }))
    }

    async fn handle_connect(&self, req: &Request) -> Result<Response> {
        if !req
            .headers()
            .get("Upgrade")?
            .is_some_and(|u| u.eq_ignore_ascii_case("websocket"))
        {
            return Response::error("Expected WebSocket", 426);
        }
        let url = req.url()?;
        let qp = |k: &str| {
            url.query_pairs()
                .find(|(key, _)| key == k)
                .map(|(_, v)| v.into_owned())
                .unwrap_or_default()
        };
        let ticket_hash = qp("ticket_hash");
        let cluster = qp("cluster");
        let tenant = qp("tenant");
        let network = qp("network");
        if let Err(err) = self.ensure_ready(Some((&cluster, &tenant, &network))) {
            return overlay_gateway::error_response(&err);
        }
        if ticket_hash.is_empty() {
            return overlay_gateway::error_response(&OverlayErr::new(
                Errno::EACCES,
                "missing overlay ticket",
            ));
        }
        if self.state.get_websockets().len() >= OVERLAY_MAX_SOCKETS_PER_DO {
            return overlay_gateway::error_response(&OverlayErr::new(
                Errno::EAGAIN,
                "too many active overlay peers",
            ));
        }

        // 1. Atomically consume single-use upgrade ticket.
        let now = auth::now();
        let th = ticket_hash.clone();
        let consumed = tx(&self.state, move |db| {
            let row = db
                .rows::<TicketRow>(
                    "DELETE FROM overlay_tickets
                     WHERE ticket_hash = ?1
                     RETURNING endpoint_id, tenant, network, ip, prefix_len, gateway, cidr, ipv6, mtu,
                               CAST(lease_id AS TEXT) AS lease_id,
                               CAST(lease_expires_at AS TEXT) AS lease_expires_at,
                               host_kind, ns, cred_hash, instance_id, allowed_peer_cidrs_json,
                               CAST(max_bytes_per_sec AS TEXT) AS max_bytes_per_sec,
                               CAST(expires_at AS TEXT) AS expires_at",
                    vec![text(&th)],
                )
                .pop();
            Ok(row)
        });
        let ticket = match consumed {
            Ok(Some(t))
                if t.expires_at > now
                    && t.lease_expires_at > now
                    && t.tenant == tenant
                    && t.network == network =>
            {
                t
            }
            Ok(_) => {
                return overlay_gateway::error_response(&OverlayErr::new(
                    Errno::EACCES,
                    "invalid, expired, or already used overlay ticket",
                ));
            }
            Err(err) => return overlay_gateway::error_response(&err),
        };

        // 2. Live-revalidate credential BEFORE accepting WebSocket.
        let check = OverlaySessionCheck {
            endpoint_id: ticket.endpoint_id.clone(),
            tenant: ticket.tenant.clone(),
            ns: ticket.ns.clone(),
            cred_hash: ticket.cred_hash.clone(),
            instance_id: ticket.instance_id.clone(),
        };
        match overlay_gateway::revalidate_overlay_sessions(&self.env, &[check]).await {
            Ok(revoked) if !revoked.contains(&ticket.endpoint_id) => {}
            _ => {
                return overlay_gateway::error_response(&OverlayErr::new(
                    Errno::EACCES,
                    "overlay credential revoked or expired",
                ));
            }
        }

        // Fail closed if the persisted ticket carries malformed CIDR JSON.
        if let Err(err) = parse_stored_peer_cidrs_strict(&ticket.allowed_peer_cidrs_json) {
            return overlay_gateway::error_response(&err);
        }

        // Re-check socket cap synchronously before inserting & accepting.
        if self.state.get_websockets().len() >= OVERLAY_MAX_SOCKETS_PER_DO {
            return overlay_gateway::error_response(&OverlayErr::new(
                Errno::EAGAIN,
                "too many active overlay peers",
            ));
        }

        // Close EVERY stale socket with the same `endpoint_id` (preventing stale socket shadowing).
        for old_ws in self.state.get_websockets() {
            if read_attachment(&old_ws).is_some_and(|a| a.endpoint_id == ticket.endpoint_id) {
                let _ = old_ws.close(Some(1000), Some("replaced"));
            }
        }

        let cur_ms = now_ms();
        let full_tok = auth::random_token();
        let conn_id = full_tok[..full_tok.len().min(32)].to_string();
        let attachment = RelayWsAttachment {
            endpoint_id: ticket.endpoint_id.clone(),
            conn_id: conn_id.clone(),
            tenant: ticket.tenant.clone(),
            network: ticket.network.clone(),
            ip: ticket.ip.clone(),
            ipv6: ticket.ipv6.clone(),
            lease_id: ticket.lease_id,
            ml_dsa_87_kid_hex: None,
        };
        if let Err(err) = check_attachment_size(&attachment) {
            return overlay_gateway::error_response(&err);
        }

        let inserted = tx(&self.state, move |db| {
            let _ = ensure_relay_session_nonce(db)?;
            if let Some(old) = load_endpoint(db, &ticket.endpoint_id) {
                for write in [true, false] {
                    drain_io(db, &old, write, 0, cur_ms, true);
                }
            }
            db.run(
                "INSERT OR REPLACE INTO overlay_endpoints(
                   endpoint_id, conn_id, tenant, network, ip, prefix_len, gateway, cidr, ipv6, mtu,
                   lease_id, lease_expires_at, host_kind, ns, cred_hash, instance_id,
                   allowed_peer_cidrs_json, max_bytes_per_sec,
                   ml_dsa_87_pk_b64, ml_dsa_87_kid_hex,
                   signal_window_ms, signal_window_count, signal_window_bytes,
                   unbilled_tx, unbilled_rx, last_charge_ms, last_rx_charge_ms,
                   last_revocation_check_ms, rate_window_ms, rate_window_bytes,
                   rekey_window_ms, rekey_window_bytes,
                   last_drop_notice_ms, connected_at
                 ) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,'','',0,0,0,0,0,?19,?19,?19,?19,0,?19,0,0,?20)",
                vec![
                    text(&ticket.endpoint_id),
                    text(&conn_id),
                    text(&ticket.tenant),
                    text(&ticket.network),
                    text(&ticket.ip),
                    int(ticket.prefix_len),
                    text(&ticket.gateway),
                    text(&ticket.cidr),
                    ticket.ipv6.as_deref().into(),
                    int(ticket.mtu),
                    int(ticket.lease_id),
                    int(ticket.lease_expires_at),
                    text(&ticket.host_kind),
                    text(&ticket.ns),
                    text(&ticket.cred_hash),
                    text(&ticket.instance_id),
                    text(&ticket.allowed_peer_cidrs_json),
                    int(ticket.max_bytes_per_sec),
                    int(cur_ms),
                    int(now),
                ],
            );
            Ok(())
        });
        if let Err(err) = inserted {
            return overlay_gateway::error_response(&err);
        }

        let pair = WebSocketPair::new()?;
        self.state.accept_web_socket(&pair.server);
        if let Err(err) = pair.server.serialize_attachment(&attachment) {
            let eid = attachment.endpoint_id.clone();
            let cid = attachment.conn_id.clone();
            let _ = tx(&self.state, move |db| {
                remove_connection(db, &eid, &cid);
                Ok(())
            });
            let _ = pair.server.close(Some(1011), Some("attachment error"));
            return Err(err);
        }

        // `PeerJoined` is broadcast once the peer registers its verified 2592B ML-DSA-87 public key
        // in `OverlayClientFrame::Hello` so peers always receive pinned PK + `key_id_hex` + nonce.
        let _ = self.reschedule_alarm().await;
        Response::from_websocket(pair.client)
    }

    async fn handle_text_frame(
        &self,
        ws: &WebSocket,
        att: &RelayWsAttachment,
        row: &EndpointRow,
        raw: &str,
    ) {
        if let Err(err) = check_raw_control_frame_len(raw) {
            send_server_frame(ws, &OverlayServerFrame::error(err.errno, err.message));
            return;
        }
        let frame: OverlayClientFrame = match serde_json::from_str(raw) {
            Ok(f) => f,
            Err(e) => {
                send_server_frame(
                    ws,
                    &OverlayServerFrame::error(
                        Errno::EINVAL,
                        format!("invalid overlay control frame: {e}"),
                    ),
                );
                return;
            }
        };

        match frame {
            OverlayClientFrame::Hello {
                versions,
                ml_dsa_87_pk_b64,
            } => {
                if !versions.contains(&OVERLAY_VERSION) {
                    send_server_frame(
                        ws,
                        &OverlayServerFrame::error(
                            Errno::EPROTONOSUPPORT,
                            format!("overlay protocol v{OVERLAY_VERSION} required"),
                        ),
                    );
                    let _ = ws.close(Some(1002), Some("unsupported version"));
                    return;
                }
                let Some(pk_raw) = ml_dsa_87_pk_b64.as_deref() else {
                    send_server_frame(
                        ws,
                        &OverlayServerFrame::error(
                            Errno::EINVAL,
                            "ml_dsa_87_pk_b64 required for Pure-PQC overlay handshake",
                        ),
                    );
                    let _ = ws.close(Some(1008), Some("missing ml_dsa_87_pk_b64"));
                    return;
                };
                let (canonical_pk_b64, kid_hex) = match parse_and_hash_ml_dsa_87_pk(pk_raw) {
                    Ok(v) => v,
                    Err(err) => {
                        send_server_frame(ws, &OverlayServerFrame::error(err.errno, err.message));
                        let _ = ws.close(Some(1008), Some("invalid ml_dsa_87_pk_b64"));
                        return;
                    }
                };
                let already_registered = !row.ml_dsa_87_kid_hex.is_empty();
                if already_registered && row.ml_dsa_87_kid_hex != kid_hex {
                    send_server_frame(
                        ws,
                        &OverlayServerFrame::error(
                            Errno::EINVAL,
                            "cannot change ML-DSA-87 identity key on active connection",
                        ),
                    );
                    let _ = ws.close(Some(1008), Some("identity key mismatch"));
                    return;
                }
                let mut updated_att = att.clone();
                updated_att.ml_dsa_87_kid_hex = Some(kid_hex.clone());
                if let Err(err) = check_attachment_size(&updated_att) {
                    send_server_frame(ws, &OverlayServerFrame::error(err.errno, err.message));
                    let _ = ws.close(Some(1011), Some("attachment budget exceeded"));
                    return;
                }
                if ws.serialize_attachment(&updated_att).is_err() {
                    let _ = ws.close(Some(1011), Some("attachment update failed"));
                    return;
                }
                let live_conns: std::collections::HashSet<(String, String)> = self
                    .state
                    .get_websockets()
                    .into_iter()
                    .filter_map(|s| read_attachment(&s).map(|a| (a.endpoint_id, a.conn_id)))
                    .collect();
                let mut self_row = row.clone();
                self_row.ml_dsa_87_pk_b64 = canonical_pk_b64.clone();
                self_row.ml_dsa_87_kid_hex = kid_hex.clone();
                let my_id = row.endpoint_id.clone();
                let my_cid = row.conn_id.clone();
                let pk_store = canonical_pk_b64;
                let kid_store = kid_hex;
                let rcpt_row_for_tx = self_row.clone();
                let Ok((session_nonce, peers)) = tx(&self.state, move |db| {
                    let nonce = ensure_relay_session_nonce(db)?;
                    db.run(
                        "UPDATE overlay_endpoints
                         SET ml_dsa_87_pk_b64 = ?1, ml_dsa_87_kid_hex = ?2
                         WHERE endpoint_id = ?3 AND conn_id = ?4",
                        vec![text(&pk_store), text(&kid_store), text(&my_id), text(&my_cid)],
                    );
                    let peers: Vec<PeerInfo> = load_all_endpoints(db)
                        .into_iter()
                        .filter(|e| {
                            e.endpoint_id != my_id
                                && live_conns.contains(&(e.endpoint_id.clone(), e.conn_id.clone()))
                                && !e.ml_dsa_87_pk_b64.is_empty()
                        })
                        .filter_map(|e| e.to_peer_info_for(&rcpt_row_for_tx, &nonce))
                        .collect();
                    Ok((nonce, peers))
                }) else {
                    send_server_frame(
                        ws,
                        &OverlayServerFrame::error(
                            Errno::EIO,
                            "failed to persist overlay peer identity",
                        ),
                    );
                    let _ = ws.close(Some(1011), Some("storage error"));
                    return;
                };
                let welcome_allowed_peer_cidrs: Vec<String> =
                    match parse_stored_peer_cidrs_strict(&row.allowed_peer_cidrs_json) {
                        Ok(cidrs) => cidrs.into_iter().map(|c| c.to_string()).collect(),
                        Err(err) => {
                            send_server_frame(
                                ws,
                                &OverlayServerFrame::error(err.errno, err.message),
                            );
                            let _ = ws.close(Some(1011), Some("corrupt policy"));
                            return;
                        }
                    };
                send_server_frame(
                    ws,
                    &OverlayServerFrame::Welcome {
                        version: OVERLAY_VERSION,
                        tenant: row.tenant.clone(),
                        network: row.network.clone(),
                        endpoint_id: row.endpoint_id.clone(),
                        ip: row.ip.clone(),
                        cidr: row.cidr.clone(),
                        gateway: row.gateway.clone(),
                        mtu: row.mtu,
                        lease_id: row.lease_id,
                        relay_session_nonce: Some(session_nonce.clone()),
                        allowed_peer_cidrs: welcome_allowed_peer_cidrs,
                        peers,
                    },
                );
                if !already_registered {
                    self.broadcast_peer_joined(&self_row, &session_nonce);
                }
            }
            OverlayClientFrame::KeepAlive { seq } => {
                send_server_frame(
                    ws,
                    &OverlayServerFrame::KeepAliveAck {
                        seq,
                        lease_expires_at: row.lease_expires_at,
                    },
                );
            }
            OverlayClientFrame::Stats {} => {
                let active_peers = self.state.get_websockets().len() as u32;
                let stats = tx(&self.state, move |db| {
                    let s = db
                        .rows::<StatsRow>(
                            "SELECT CAST(rx_packets AS TEXT) AS rx_packets,
                                    CAST(rx_bytes AS TEXT) AS rx_bytes,
                                    CAST(tx_packets AS TEXT) AS tx_packets,
                                    CAST(tx_bytes AS TEXT) AS tx_bytes,
                                    CAST(dropped_spoofed_src AS TEXT) AS dropped_spoofed_src,
                                    CAST(dropped_cross_tenant AS TEXT) AS dropped_cross_tenant,
                                    CAST(dropped_outside_cidr AS TEXT) AS dropped_outside_cidr,
                                    CAST(dropped_malformed AS TEXT) AS dropped_malformed,
                                    CAST(dropped_no_route AS TEXT) AS dropped_no_route
                             FROM overlay_stats WHERE singleton = 1",
                            vec![],
                        )
                        .pop()
                        .unwrap_or(StatsRow {
                            rx_packets: 0,
                            rx_bytes: 0,
                            tx_packets: 0,
                            tx_bytes: 0,
                            dropped_spoofed_src: 0,
                            dropped_cross_tenant: 0,
                            dropped_outside_cidr: 0,
                            dropped_malformed: 0,
                            dropped_no_route: 0,
                        });
                    Ok(OverlayStats {
                        rx_packets: s.rx_packets,
                        rx_bytes: s.rx_bytes,
                        tx_packets: s.tx_packets,
                        tx_bytes: s.tx_bytes,
                        dropped_spoofed_src: s.dropped_spoofed_src,
                        dropped_cross_tenant: s.dropped_cross_tenant,
                        dropped_outside_cidr: s.dropped_outside_cidr,
                        dropped_malformed: s.dropped_malformed,
                        dropped_no_route: s.dropped_no_route,
                        active_peers,
                    })
                })
                .unwrap_or_default();
                send_server_frame(ws, &OverlayServerFrame::StatsReply(stats));
            }
            OverlayClientFrame::Signal {
                to_endpoint_id,
                payload,
            } => {
                let signal_kind = extract_signal_kind(&payload);
                if row.ml_dsa_87_kid_hex.is_empty() {
                    send_server_frame(
                        ws,
                        &OverlayServerFrame::Error {
                            errno: Errno::EACCES,
                            message: "must complete hello with ML-DSA-87 public key before signaling"
                                .into(),
                            to_endpoint_id: Some(to_endpoint_id),
                            signal_kind,
                        },
                    );
                    return;
                }
                let raw_len = raw.len();
                let payload_len = serde_json::to_vec(&payload)
                    .map(|v| v.len())
                    .unwrap_or(usize::MAX);
                if raw_len > OVERLAY_SIGNAL_MAX_BYTES || payload_len > OVERLAY_SIGNAL_MAX_BYTES {
                    send_server_frame(
                        ws,
                        &OverlayServerFrame::Error {
                            errno: Errno::E2BIG,
                            message: "signal frame exceeds 32 KiB".into(),
                            to_endpoint_id: Some(to_endpoint_id),
                            signal_kind,
                        },
                    );
                    return;
                }
                let cur_ms = now_ms();
                let sig_eid = row.endpoint_id.clone();
                let sig_cid = row.conn_id.clone();
                let sig_rate_ok = tx(&self.state, move |db| {
                    Ok(check_and_record_signal_rate(
                        db,
                        &sig_eid,
                        &sig_cid,
                        raw_len as u64,
                        cur_ms,
                    ))
                })
                .unwrap_or(false);
                if !sig_rate_ok {
                    send_server_frame(
                        ws,
                        &OverlayServerFrame::Error {
                            errno: Errno::EAGAIN,
                            message: "overlay signal rate limit exceeded".into(),
                            to_endpoint_id: Some(to_endpoint_id),
                            signal_kind,
                        },
                    );
                    return;
                }
                if to_endpoint_id == att.endpoint_id {
                    send_server_frame(
                        ws,
                        &OverlayServerFrame::Error {
                            errno: Errno::EINVAL,
                            message: "cannot signal self".into(),
                            to_endpoint_id: Some(to_endpoint_id),
                            signal_kind,
                        },
                    );
                    return;
                }
                // Strictly intra-tenant lookup within this DO shard + mutual `allowed_peer_cidrs` check!
                let dst_eid = to_endpoint_id.clone();
                let dst_tenant = att.tenant.clone();
                let dst_net = att.network.clone();
                let dst_row = tx(&self.state, move |db| {
                    Ok(load_endpoint_in_shard(db, &dst_tenant, &dst_net, &dst_eid))
                })
                .ok()
                .flatten();
                let now = auth::now();
                let target = dst_row.as_ref().and_then(|dr| {
                    if dr.lease_expires_at <= now || dr.ml_dsa_87_kid_hex.is_empty() {
                        return None;
                    }
                    self.state.get_websockets().into_iter().find(|candidate| {
                        read_attachment(candidate).is_some_and(|ca| {
                            ca.endpoint_id == to_endpoint_id
                                && ca.conn_id == dr.conn_id
                                && ca.tenant == att.tenant
                                && ca.network == att.network
                        })
                    })
                });
                let (Some(dst_ws), Some(dst_row)) = (target, dst_row) else {
                    send_server_frame(
                        ws,
                        &OverlayServerFrame::Error {
                            errno: Errno::EACCES,
                            message: "target peer not present in this tenant overlay".into(),
                            to_endpoint_id: Some(to_endpoint_id),
                            signal_kind,
                        },
                    );
                    return;
                };
                let (Ok(sp), Ok(dp)) = (row.to_policy(), dst_row.to_policy()) else {
                    send_server_frame(
                        ws,
                        &OverlayServerFrame::Error {
                            errno: Errno::EACCES,
                            message: "invalid overlay endpoint policy".into(),
                            to_endpoint_id: Some(to_endpoint_id),
                            signal_kind,
                        },
                    );
                    return;
                };
                if check_mutual_peer_policy(&sp, &dp).is_err() {
                    send_server_frame(
                        ws,
                        &OverlayServerFrame::Error {
                            errno: Errno::EACCES,
                            message: "signaling target denied by allowed_peer_cidrs".into(),
                            to_endpoint_id: Some(to_endpoint_id),
                            signal_kind,
                        },
                    );
                    return;
                }
                send_server_frame(
                    &dst_ws,
                    &OverlayServerFrame::Signal {
                        from_endpoint_id: att.endpoint_id.clone(),
                        payload,
                    },
                );
            }
        }
    }

    fn send_rate_limited_frame(
        &self,
        ws: &WebSocket,
        row: &EndpointRow,
        cur_ms: u64,
        frame: &OverlayServerFrame,
    ) {
        let eid = row.endpoint_id.clone();
        let cid = row.conn_id.clone();
        let should_send = tx(&self.state, move |db| {
            let Some(cur) = load_endpoint(db, &eid).filter(|r| r.conn_id == cid) else {
                return Ok(false);
            };
            if cur_ms.saturating_sub(cur.last_drop_notice_ms) < DROP_NOTICE_MIN_INTERVAL_MS {
                return Ok(false);
            }
            db.run(
                "UPDATE overlay_endpoints SET last_drop_notice_ms = ?1 WHERE endpoint_id = ?2 AND conn_id = ?3",
                vec![int(cur_ms), text(&eid), text(&cid)],
            );
            Ok(true)
        })
        .unwrap_or(false);
        if should_send {
            send_server_frame(ws, frame);
        }
    }

    fn send_drop_notice_rate_limited(
        &self,
        ws: &WebSocket,
        row: &EndpointRow,
        reason: DropReason,
        src: Option<String>,
        dst: Option<String>,
    ) {
        self.send_rate_limited_frame(
            ws,
            row,
            now_ms(),
            &OverlayServerFrame::DropNotice { reason, src, dst },
        );
    }

    async fn handle_binary_frame(
        &self,
        ws: &WebSocket,
        att: &RelayWsAttachment,
        row: &EndpointRow,
        raw: &[u8],
    ) {
        if row.ml_dsa_87_kid_hex.is_empty() {
            self.bump_drop_stat(DropReason::MalformedHeader);
            self.send_drop_notice_rate_limited(ws, row, DropReason::MalformedHeader, None, None);
            return;
        }
        let env = match validate_relay_binary_frame(raw, &att.endpoint_id) {
            Ok(e) => e,
            Err(reason) => {
                self.bump_drop_stat(reason);
                self.send_drop_notice_rate_limited(ws, row, reason, None, None);
                return;
            }
        };

        // Fail CLOSED on any malformed stored policy (NEVER silently allow-all!).
        let Ok(sender_policy) = row.to_policy() else {
            self.bump_drop_stat(DropReason::OutsideCidr);
            self.send_drop_notice_rate_limited(ws, row, DropReason::OutsideCidr, None, None);
            return;
        };

        let wire_len = raw.len() as u64;
        let cur_ms = now_ms();

        // Enforce per-endpoint `max_bytes_per_sec` fixed-window rate cap atomically inside one `tx`,
        // using a dedicated `OVERLAY_REKEY_CONTROL_RESERVE_BYTES` (`4096` B/s) bucket for exact
        // `1597`-byte PCS rekey control frames (`0x11` / `0x12`) so tight byte-rate limits cannot
        // starve key rotation (H5).
        if row.max_bytes_per_sec > 0 {
            let eid = row.endpoint_id.clone();
            let cid = row.conn_id.clone();
            let limit = row.max_bytes_per_sec;
            let is_rekey_ctrl = is_rekey_control_payload(env.payload);
            let rate_ok = tx(&self.state, move |db| {
                Ok(check_and_record_binary_rate(
                    db,
                    &eid,
                    &cid,
                    limit,
                    wire_len,
                    is_rekey_ctrl,
                    cur_ms,
                ))
            })
            .unwrap_or(false);
            if !rate_ok {
                self.send_rate_limited_frame(
                    ws,
                    row,
                    cur_ms,
                    &OverlayServerFrame::Error {
                        errno: Errno::EAGAIN,
                        message: "overlay max_bytes_per_sec exceeded".into(),
                        to_endpoint_id: Some(env.dst_id.to_string()),
                        signal_kind: None,
                    },
                );
                return;
            }
        }

        if let Err(err) = self.account_io(row, true, wire_len, false).await {
            self.send_rate_limited_frame(
                ws,
                row,
                cur_ms,
                &OverlayServerFrame::error(err.errno, "overlay write charge failed"),
            );
            if matches!(err.errno, Errno::EACCES | Errno::EPERM | Errno::ESTALE) {
                self.disconnect_endpoint(ws, row, "credential revoked", true)
                    .await;
            }
            return;
        }

        // Route strictly within `(tenant, network)` by authoritative SQLite `dst_id` + `(endpoint_id, conn_id)`
        // so a stale closing socket can never shadow a replaced live connection.
        let dst_tenant = att.tenant.clone();
        let dst_net = att.network.clone();
        let dst_id = env.dst_id.to_string();
        let dst_row = tx(&self.state, move |db| {
            Ok(load_endpoint_in_shard(db, &dst_tenant, &dst_net, &dst_id))
        })
        .ok()
        .flatten();
        let dst_target = dst_row.and_then(|dr| {
            if dr.ml_dsa_87_kid_hex.is_empty() {
                return None;
            }
            let ws = self.find_ws_by_endpoint_conn(&dr.endpoint_id, &dr.conn_id)?;
            Some((dr, ws))
        });

        let Some((dst_row, dst_ws)) = dst_target else {
            let _ = tx(&self.state, move |db| {
                db.run(
                    "UPDATE overlay_stats SET dropped_no_route = dropped_no_route + 1 WHERE singleton = 1",
                    vec![],
                );
                Ok(())
            });
            return;
        };

        let now = auth::now();
        if dst_row.lease_expires_at <= now {
            self.disconnect_endpoint(&dst_ws, &dst_row, "lease expired", true)
                .await;
            return;
        }
        if cur_ms.saturating_sub(dst_row.last_revocation_check_ms) >= REVOCATION_POLL_INTERVAL_MS {
            let check = dst_row.to_check();
            match overlay_gateway::revalidate_overlay_sessions(&self.env, &[check]).await {
                Ok(revoked) if !revoked.contains(&dst_row.endpoint_id) => {
                    let deid = dst_row.endpoint_id.clone();
                    let dcid = dst_row.conn_id.clone();
                    let _ = tx(&self.state, move |db| {
                        db.run(
                            "UPDATE overlay_endpoints SET last_revocation_check_ms = ?1 WHERE endpoint_id = ?2 AND conn_id = ?3",
                            vec![int(cur_ms), text(&deid), text(&dcid)],
                        );
                        Ok(())
                    });
                }
                _ => {
                    send_server_frame(
                        &dst_ws,
                        &OverlayServerFrame::error(
                            Errno::EACCES,
                            "overlay credential revoked or expired",
                        ),
                    );
                    self.disconnect_endpoint(&dst_ws, &dst_row, "credential revoked", true)
                        .await;
                    return;
                }
            }
        }

        // Fail CLOSED on any malformed stored receiver policy.
        let Ok(dst_policy) = dst_row.to_policy() else {
            self.bump_drop_stat(DropReason::RxPolicyDenied);
            return;
        };
        // Enforce MUTUAL sender egress + receiver ingress peer CIDR allowlists over authoritative
        // assigned lease IPs BEFORE billing receiver RX or forwarding ciphertext!
        if let Err(reason) = check_mutual_peer_policy(&sender_policy, &dst_policy) {
            self.bump_drop_stat(reason);
            self.send_drop_notice_rate_limited(
                ws,
                row,
                reason,
                Some(row.ip.clone()),
                Some(dst_row.ip.clone()),
            );
            return;
        }

        if let Err(err) = self.account_io(&dst_row, false, wire_len, false).await {
            if matches!(err.errno, Errno::EACCES | Errno::EPERM | Errno::ESTALE) {
                self.disconnect_endpoint(&dst_ws, &dst_row, "credential revoked", true)
                    .await;
            }
            return;
        }

        if dst_ws.send_with_bytes(raw).is_ok() {
            let _ = tx(&self.state, move |db| {
                db.run(
                    "UPDATE overlay_stats
                     SET tx_packets = tx_packets + 1, tx_bytes = tx_bytes + ?1,
                         rx_packets = rx_packets + 1, rx_bytes = rx_bytes + ?1
                     WHERE singleton = 1",
                    vec![int(wire_len)],
                );
                Ok(())
            });
        }
    }

    fn bump_drop_stat(&self, reason: DropReason) {
        let col = match reason {
            DropReason::SpoofedSource => "dropped_spoofed_src",
            DropReason::CrossTenant => "dropped_cross_tenant",
            DropReason::OutsideCidr
            | DropReason::ForbiddenAddress
            | DropReason::SelfLoop
            | DropReason::RxPolicyDenied => "dropped_outside_cidr",
            DropReason::MalformedHeader
            | DropReason::UnsupportedIpVersion
            | DropReason::ExceedsMtu => "dropped_malformed",
        };
        let sql = format!("UPDATE overlay_stats SET {col} = {col} + 1 WHERE singleton = 1");
        let _ = tx(&self.state, move |db| {
            db.run(&sql, vec![]);
            Ok(())
        });
    }
}

#[cfg(all(test, unix))]
mod billing_tests {
    use super::*;

    #[test]
    fn concurrent_accounting_drains_independent_durable_batches() {
        let schema: Vec<_> = OVERLAY_SCHEMA_SQL
            .split(';')
            .filter(|s| !s.trim().is_empty())
            .collect();
        let mut db = Db::testing(&[&schema]);
        db.run("INSERT INTO overlay_endpoints(endpoint_id,conn_id,tenant,network,ip,prefix_len,gateway,cidr,mtu,lease_id,lease_expires_at,host_kind,ns,cred_hash,instance_id,allowed_peer_cidrs_json,max_bytes_per_sec,connected_at)
            VALUES('ep','conn','u7','net','10.0.0.2',24,'10.0.0.1','10.0.0.0/24',1500,1,500,'browser','session.s','hash','inst','[]',0,0)",vec![]);
        let mut drain = |write, n, flush| {
            let row = load_endpoint(&db, "ep").unwrap();
            drain_io(&mut db, &row, write, n, 100, flush)
        };
        assert!(drain(true, 10, false).is_none());
        let tx = drain(true, 20, true).unwrap();
        let rx = drain(false, 12, true).unwrap();
        let tx2 = drain(true, 40, true).unwrap();
        assert!(drain(true, 0, true).is_none());
        assert_eq!((tx.bytes, rx.bytes, tx2.bytes), (30, 12, 40));
        assert_eq!((tx.direction, rx.direction), (1, 0));
        assert!(tx.seq < rx.seq && rx.seq < tx2.seq);
        assert_eq!(
            db.rows::<PendingIo>("SELECT * FROM overlay_pending_io", vec![])
                .len(),
            3
        );
    }

    fn make_test_db() -> Db {
        let schema: Vec<_> = OVERLAY_SCHEMA_SQL
            .split(';')
            .filter(|s| !s.trim().is_empty())
            .collect();
        Db::testing(&[&schema])
    }

    fn sample_endpoint_row(ep: &str, ip: &str, allowed_json: &str) -> EndpointRow {
        EndpointRow {
            endpoint_id: ep.to_string(),
            conn_id: "0123456789abcdef0123456789abcdef".to_string(),
            tenant: "u1000".to_string(),
            network: "default".to_string(),
            ip: ip.to_string(),
            prefix_len: 24,
            gateway: "10.64.10.1".to_string(),
            cidr: "10.64.10.0/24".to_string(),
            ipv6: None,
            mtu: 1420,
            lease_id: 1,
            lease_expires_at: 9999,
            host_kind: "browser".to_string(),
            ns: "session.s".to_string(),
            cred_hash: "hash".to_string(),
            instance_id: "inst".to_string(),
            allowed_peer_cidrs_json: allowed_json.to_string(),
            max_bytes_per_sec: 0,
            ml_dsa_87_pk_b64: String::new(),
            ml_dsa_87_kid_hex: String::new(),
            signal_window_ms: 0,
            signal_window_count: 0,
            signal_window_bytes: 0,
            unbilled_tx: 0,
            unbilled_rx: 0,
            last_charge_ms: 0,
            last_rx_charge_ms: 0,
            last_revocation_check_ms: 0,
            rate_window_ms: 0,
            rate_window_bytes: 0,
            rekey_window_ms: 0,
            rekey_window_bytes: 0,
            last_drop_notice_ms: 0,
        }
    }

    #[test]
    fn malformed_cidr_json_fails_closed_on_write_and_read() {
        // Write path rejects invalid CIDR entries and excess entries with Errno::EINVAL (HTTP 400).
        for bad in [
            vec!["not-a-cidr".to_string()],
            vec!["10.64.10.0/24".to_string(), "10.64.10.0/99".to_string()],
            vec!["10.64.10.5".to_string()],
            (0..=OVERLAY_MAX_PEER_CIDRS)
                .map(|i| format!("10.64.10.{}/32", (i % 250) + 2))
                .collect::<Vec<_>>(),
        ] {
            let err = validate_and_canonicalize_peer_cidrs(&bad).unwrap_err();
            assert_eq!(err.errno, Errno::EINVAL, "expected EINVAL (HTTP 400) for {bad:?}");
        }

        let mut ticket = OverlayIssueTicket {
            cluster: "default".into(),
            tenant: "u1000".into(),
            network: "default".into(),
            endpoint_id: "ep_a".into(),
            ip: "10.64.10.2".into(),
            prefix_len: 24,
            gateway: "10.64.10.1".into(),
            cidr: "10.64.10.0/24".into(),
            ipv6: None,
            mtu: 1420,
            lease_id: 1,
            lease_expires_at: 9999,
            host_kind: "browser".into(),
            ns: "session.abc".into(),
            cred_hash: "h".into(),
            instance_id: "inst".into(),
            allowed_peer_cidrs: vec!["bogus/cidr".into()],
            max_bytes_per_sec: None,
        };
        assert_eq!(validate_issue_ticket_cmd(&ticket).unwrap_err().errno, Errno::EINVAL);
        ticket.allowed_peer_cidrs = vec!["10.64.10.3/32".into()];
        assert_eq!(
            validate_issue_ticket_cmd(&ticket).unwrap(),
            r#"["10.64.10.3/32"]"#
        );

        // Stored read path NEVER silently falls back to empty allow-all on corrupt JSON or bad CIDR!
        for corrupt in [
            "",
            "{bad-json",
            "\"10.64.10.0/24\"",
            "null",
            "123",
            r#"["not-a-cidr"]"#,
            r#"["10.64.10.0/24","bad"]"#,
            r#"[42]"#,
        ] {
            let row = sample_endpoint_row("ep_corrupt", "10.64.10.2", corrupt);
            assert!(
                row.to_policy().is_err(),
                "corrupt stored policy {corrupt:?} MUST fail closed, never allow-all"
            );
        }
        // Valid empty array means full tenant subnet; corrupt IPv6 also fails closed.
        let mut ok_row = sample_endpoint_row("ep_ok", "10.64.10.2", "[]");
        assert!(ok_row.to_policy().is_ok());
        ok_row.ipv6 = Some("not-an-ipv6".into());
        assert!(ok_row.to_policy().is_err());
    }

    #[test]
    fn relay_envelope_rejects_legacy_0x01_and_spoofed_src_id() {
        // Legacy plaintext [0x01][ipv4] MUST be rejected (zero backwards compat).
        let mut legacy = vec![abi::overlay::OVERLAY_FRAME_L3_PACKET];
        legacy.extend_from_slice(&[0x45; 40]);
        assert_eq!(
            validate_relay_binary_frame(&legacy, "ep_a"),
            Err(DropReason::MalformedHeader)
        );

        // Valid encrypted [0x02] datagram passes when src_id == attachment.endpoint_id.
        let mut ct = vec![0u8; 64];
        ct[0] = PQC_FRAME_DATA;
        let wire = abi::overlay::encode_overlay_pqc_envelope("ep_a", "ep_b", &ct).unwrap();
        let env = validate_relay_binary_frame(&wire, "ep_a").expect("valid envelope");
        assert_eq!(env.src_id, "ep_a");
        assert_eq!(env.dst_id, "ep_b");
        assert_eq!(env.payload, ct.as_slice());

        // Spoofed src_id != attachment.endpoint_id MUST be dropped as SpoofedSource!
        assert_eq!(
            validate_relay_binary_frame(&wire, "ep_impostor"),
            Err(DropReason::SpoofedSource)
        );

        // Piggybacked ClientFinished + FRAME_DATA accepted; bare ClientFinished or short frame rejected.
        let mut piggy = vec![0u8; PQC_CLIENT_FINISHED_LEN + usize::from(OVERLAY_PQC_FRAME_OVERHEAD)];
        piggy[0] = PQC_MSG_CLIENT_FINISHED;
        piggy[PQC_CLIENT_FINISHED_LEN] = PQC_FRAME_DATA;
        let piggy_wire = abi::overlay::encode_overlay_pqc_envelope("ep_a", "ep_b", &piggy).unwrap();
        assert!(validate_relay_binary_frame(&piggy_wire, "ep_a").is_ok());

        let mut bare_cf = vec![0u8; PQC_CLIENT_FINISHED_LEN];
        bare_cf[0] = PQC_MSG_CLIENT_FINISHED;
        let bare_wire = abi::overlay::encode_overlay_pqc_envelope("ep_a", "ep_b", &bare_cf).unwrap();
        assert_eq!(
            validate_relay_binary_frame(&bare_wire, "ep_a"),
            Err(DropReason::MalformedHeader)
        );

        // PCS RekeyInit (1568 + 29 = 1597 B) passes cleanly within envelope budget.
        let mut rekey = vec![0u8; 1568 + usize::from(OVERLAY_PQC_FRAME_OVERHEAD)];
        rekey[0] = PQC_FRAME_REKEY_INIT;
        let rekey_wire = abi::overlay::encode_overlay_pqc_envelope("ep_a", "ep_b", &rekey).unwrap();
        assert!(validate_relay_binary_frame(&rekey_wire, "ep_a").is_ok());
    }

    #[test]
    fn mutual_egress_and_ingress_cidr_policy_enforced() {
        let a_allow_b = sample_endpoint_row("ep_a", "10.64.10.2", r#"["10.64.10.3/32"]"#)
            .to_policy()
            .unwrap();
        let a_deny_b = sample_endpoint_row("ep_a", "10.64.10.2", r#"["10.64.10.9/32"]"#)
            .to_policy()
            .unwrap();
        let b_allow_a = sample_endpoint_row("ep_b", "10.64.10.3", r#"["10.64.10.2/32"]"#)
            .to_policy()
            .unwrap();
        let b_deny_a = sample_endpoint_row("ep_b", "10.64.10.3", r#"["10.64.10.8/32"]"#)
            .to_policy()
            .unwrap();

        assert_eq!(check_mutual_peer_policy(&a_allow_b, &b_allow_a), Ok(()));
        assert_eq!(
            check_mutual_peer_policy(&a_deny_b, &b_allow_a),
            Err(DropReason::OutsideCidr)
        );
        assert_eq!(
            check_mutual_peer_policy(&a_allow_b, &b_deny_a),
            Err(DropReason::RxPolicyDenied)
        );
        assert_eq!(
            check_mutual_peer_policy(&a_deny_b, &b_deny_a),
            Err(DropReason::OutsideCidr)
        );

        // Cross-tenant denied even when allowlists are empty.
        let mut other_tenant = sample_endpoint_row("ep_c", "10.64.20.2", "[]");
        other_tenant.tenant = "u2000".into();
        other_tenant.cidr = "10.64.20.0/24".into();
        let c_pol = other_tenant.to_policy().unwrap();
        assert_eq!(
            check_mutual_peer_policy(&a_allow_b, &c_pol),
            Err(DropReason::CrossTenant)
        );

        // Dual-stack H3 regression: require a COMMON permitted IP family!
        let v6_cidr = derive_tenant_v6_cidr("u1000");
        let v6_a = v6_cidr.host_ip(0).unwrap();
        let v6_b = v6_cidr.host_ip(1).unwrap();

        let make_dual = |id: &str, v4: &str, v6: Option<Ipv6Addr>, cidrs: &str| {
            let mut r = sample_endpoint_row(id, v4, cidrs);
            r.ipv6 = v6.map(|a| a.to_string());
            r.to_policy().unwrap()
        };

        // Sender allows ONLY IPv4 of receiver; receiver allows ONLY IPv6 of sender -> MUST DENY!
        let a_v4_only = make_dual("ep_a", "10.64.10.2", Some(v6_a), r#"["10.64.10.3/32"]"#);
        let b_v6_only = make_dual(
            "ep_b",
            "10.64.10.3",
            Some(v6_b),
            &format!(r#"["{v6_a}/128"]"#),
        );
        assert_eq!(
            check_mutual_peer_policy(&a_v4_only, &b_v6_only),
            Err(DropReason::RxPolicyDenied)
        );
        // Reverse: sender allows ONLY IPv6, receiver allows ONLY IPv4 -> MUST DENY!
        let a_v6_only = make_dual(
            "ep_a",
            "10.64.10.2",
            Some(v6_a),
            &format!(r#"["{v6_b}/128"]"#),
        );
        let b_v4_only = make_dual("ep_b", "10.64.10.3", Some(v6_b), r#"["10.64.10.2/32"]"#);
        assert_eq!(
            check_mutual_peer_policy(&a_v6_only, &b_v4_only),
            Err(DropReason::RxPolicyDenied)
        );
        // Both allow IPv6 (common family!) -> ALLOWED!
        assert_eq!(check_mutual_peer_policy(&a_v6_only, &b_v6_only), Ok(()));
        // Sender unrestricted, receiver allows ONLY IPv6, both dual-stack -> ALLOWED (IPv6 common).
        let a_unrestricted = make_dual("ep_a", "10.64.10.2", Some(v6_a), "[]");
        assert_eq!(check_mutual_peer_policy(&a_unrestricted, &b_v6_only), Ok(()));
        // Sender unrestricted without IPv6 lease, receiver allows ONLY IPv6 -> MUST DENY!
        let a_no_v6 = make_dual("ep_a", "10.64.10.2", None, "[]");
        assert_eq!(
            check_mutual_peer_policy(&a_no_v6, &b_v6_only),
            Err(DropReason::RxPolicyDenied)
        );
    }

    #[test]
    fn raw_signal_frame_limit_is_exact_32_kib_with_no_extra_allowance() {
        let exact = " ".repeat(OVERLAY_SIGNAL_MAX_BYTES);
        assert!(check_raw_control_frame_len(&exact).is_ok());

        let over_by_one = " ".repeat(OVERLAY_SIGNAL_MAX_BYTES + 1);
        assert_eq!(
            check_raw_control_frame_len(&over_by_one).unwrap_err().errno,
            Errno::E2BIG
        );

        // Even a tiny JSON payload padded with whitespace/routing fields past 32 KiB rejects!
        let tiny_prefix = r#"{"kind":"signal","to_endpoint_id":"ep_b","payload":{"t":1}}"#;
        let pad = OVERLAY_SIGNAL_MAX_BYTES + 1 - tiny_prefix.len();
        let padded = format!("{tiny_prefix}{}", " ".repeat(pad));
        assert_eq!(padded.len(), OVERLAY_SIGNAL_MAX_BYTES + 1);
        assert_eq!(
            check_raw_control_frame_len(&padded).unwrap_err().errno,
            Errno::E2BIG
        );
    }

    #[test]
    fn hibernation_attachment_stays_under_512_bytes_and_pk_stored_in_sqlite() {
        let pk = vec![0x42u8; OVERLAY_ML_DSA_87_PUBLIC_KEY_LEN];
        let pk_b64 = URL_SAFE_NO_PAD.encode(&pk);
        let (canonical_pk, kid_hex) = parse_and_hash_ml_dsa_87_pk(&pk_b64).expect("valid pk");
        assert_eq!(canonical_pk.len(), 3456);
        assert_eq!(kid_hex.len(), 96);

        // Typical and worst-case attachment sizes must stay strictly below 512 bytes.
        let typical = RelayWsAttachment {
            endpoint_id: "ep_0123456789abcdef01234567".into(),
            conn_id: "0123456789abcdef0123456789abcdef".into(),
            tenant: "u1000".into(),
            network: "default".into(),
            ip: "10.64.10.2".into(),
            ipv6: Some("fd50:6f73:1111:2222::2".into()),
            lease_id: 42,
            ml_dsa_87_kid_hex: Some(kid_hex.clone()),
        };
        let typical_len = check_attachment_size(&typical).expect("typical < 512 B");
        assert!(typical_len < 512, "typical attachment was {typical_len} B");

        let worst_case = RelayWsAttachment {
            endpoint_id: "e".repeat(abi::overlay::OVERLAY_ENDPOINT_ID_MAX_LEN),
            conn_id: "c".repeat(32),
            tenant: "t".repeat(32),
            network: "n".repeat(32),
            ip: "10.127.255.254".into(),
            ipv6: Some("fd50:6f73:ffff:ffff::ffff".into()),
            lease_id: u64::MAX,
            ml_dsa_87_kid_hex: Some(kid_hex.clone()),
        };
        let worst_len = check_attachment_size(&worst_case).expect("worst-case < 512 B");
        assert!(worst_len < 512, "worst-case attachment was {worst_len} B");
        let serialized = serde_json::to_string(&worst_case).unwrap();
        assert!(
            !serialized.contains(&canonical_pk),
            "2592B ML-DSA-87 public key must NEVER be embedded in hibernation attachment"
        );
        // Oversized synthetic endpoint_id triggers hard < 512 B rejection.
        let huge = RelayWsAttachment {
            endpoint_id: "x".repeat(400),
            ..worst_case
        };
        assert_eq!(check_attachment_size(&huge).unwrap_err().errno, Errno::E2BIG);

        // Wrong PK length fails closed.
        assert!(parse_and_hash_ml_dsa_87_pk(&URL_SAFE_NO_PAD.encode([1u8; 32])).is_err());
    }

    #[test]
    fn signal_rate_limit_and_session_nonce_rotation() {
        let mut db = make_test_db();
        ensure_overlay_columns(&mut db);
        db.run(
            "INSERT INTO overlay_meta(singleton, cluster, tenant, network, relay_session_nonce) VALUES(1,'default','u1000','default','')",
            vec![],
        );
        let nonce1 = ensure_relay_session_nonce(&mut db).expect("generate nonce");
        assert!(is_valid_session_nonce_b64u(&nonce1));
        assert_eq!(ensure_relay_session_nonce(&mut db).unwrap(), nonce1);

        db.run(
            "INSERT INTO overlay_endpoints(endpoint_id,conn_id,tenant,network,ip,prefix_len,gateway,cidr,mtu,lease_id,lease_expires_at,host_kind,ns,cred_hash,instance_id,allowed_peer_cidrs_json,max_bytes_per_sec,connected_at)
             VALUES('ep1','c1','u1000','default','10.64.10.2',24,'10.64.10.1','10.64.10.0/24',1420,1,500,'browser','session.s','hash','inst','[]',0,0)",
            vec![],
        );
        // Allow up to SIGNAL_RATE_MAX_COUNT small signals in one window, then throttle.
        for _ in 0..SIGNAL_RATE_MAX_COUNT {
            assert!(check_and_record_signal_rate(&mut db, "ep1", "c1", 1024, 10_000));
        }
        assert!(!check_and_record_signal_rate(&mut db, "ep1", "c1", 1024, 10_500));
        // Fresh window resets cleanly and enforces byte budget (8 * 32 KiB = 256 KiB).
        for _ in 0..8 {
            assert!(check_and_record_signal_rate(
                &mut db,
                "ep1",
                "c1",
                OVERLAY_SIGNAL_MAX_BYTES as u64,
                11_000
            ));
        }
        assert!(!check_and_record_signal_rate(&mut db, "ep1", "c1", 1, 11_100));

        // Removing the last endpoint rotates `relay_session_nonce`.
        db.run("DELETE FROM overlay_endpoints WHERE endpoint_id='ep1'", vec![]);
        rotate_relay_session_nonce_if_idle(&mut db);
        let nonce2 = ensure_relay_session_nonce(&mut db).expect("rotated nonce");
        assert_ne!(nonce1, nonce2);
    }

    #[test]
    fn peer_info_strips_non_mutually_allowed_ip_families() {
        let v6_cidr = derive_tenant_v6_cidr("u1000");
        let v6_a = v6_cidr.host_ip(0).unwrap();
        let v6_b = v6_cidr.host_ip(1).unwrap();
        let make_row = |id: &str, v4: &str, v6: Option<Ipv6Addr>, cidrs: &str| {
            let mut r = sample_endpoint_row(id, v4, cidrs);
            r.ipv6 = v6.map(|a| a.to_string());
            r.ml_dsa_87_pk_b64 = "pk".into();
            r.ml_dsa_87_kid_hex = "ab".repeat(48);
            r
        };

        // Peer A is unrestricted; Peer B allows ONLY IPv4 of A.
        // Neither side's `PeerInfo` may advertise IPv6 so A drops any rogue IPv6 packet from B!
        let a_open = make_row("ep_a", "10.64.10.2", Some(v6_a), "[]");
        let b_v4_only = make_row("ep_b", "10.64.10.3", Some(v6_b), r#"["10.64.10.2/32"]"#);
        let b_for_a = b_v4_only.to_peer_info_for(&a_open, "nonce1").unwrap();
        assert_eq!(b_for_a.ip.as_deref(), Some("10.64.10.3"));
        assert_eq!(b_for_a.ipv6, None, "IPv6 MUST be stripped when not mutually allowed");
        let a_for_b = a_open.to_peer_info_for(&b_v4_only, "nonce1").unwrap();
        assert_eq!(a_for_b.ip.as_deref(), Some("10.64.10.2"));
        assert_eq!(a_for_b.ipv6, None, "IPv6 MUST be stripped symmetrically");

        // Peer A is unrestricted; Peer B allows ONLY IPv6 of A.
        // Neither side's `PeerInfo` may advertise IPv4 so A drops any rogue IPv4 packet from B!
        let b_v6_only = make_row(
            "ep_b",
            "10.64.10.3",
            Some(v6_b),
            &format!(r#"["{v6_a}/128"]"#),
        );
        let b_for_a_v6 = b_v6_only.to_peer_info_for(&a_open, "nonce1").unwrap();
        assert_eq!(b_for_a_v6.ip, None, "IPv4 MUST be stripped when only IPv6 is mutual");
        assert_eq!(b_for_a_v6.ipv6, Some(v6_b.to_string()));
        let a_for_b_v6 = a_open.to_peer_info_for(&b_v6_only, "nonce1").unwrap();
        assert_eq!(a_for_b_v6.ip, None);
        assert_eq!(a_for_b_v6.ipv6, Some(v6_a.to_string()));

        // Both unrestricted dual-stack -> both families advertised.
        let b_open = make_row("ep_b", "10.64.10.3", Some(v6_b), "[]");
        let dual = b_open.to_peer_info_for(&a_open, "nonce1").unwrap();
        assert_eq!(dual.ip.as_deref(), Some("10.64.10.3"));
        assert_eq!(dual.ipv6, Some(v6_b.to_string()));

        // Disjoint cross-family (A allows only v4, B allows only v6) -> peer omitted (`None`).
        let a_v4_only = make_row("ep_a", "10.64.10.2", Some(v6_a), r#"["10.64.10.3/32"]"#);
        assert!(b_v6_only.to_peer_info_for(&a_v4_only, "nonce1").is_none());
        assert!(a_v4_only.to_peer_info_for(&b_v6_only, "nonce1").is_none());

        // Different network -> omitted (`None`).
        let mut other_net = b_open.clone();
        other_net.network = "other".into();
        assert!(other_net.to_peer_info_for(&a_open, "nonce1").is_none());

        // Corrupt stored CIDR fails closed (`None`).
        let corrupt = make_row("ep_bad", "10.64.10.4", Some(v6_b), r#"["not/cidr"]"#);
        assert!(corrupt.to_peer_info_for(&a_open, "nonce1").is_none());
        assert!(a_open.to_peer_info_for(&corrupt, "nonce1").is_none());
    }

    #[test]
    fn rekey_control_reserve_survives_tight_byte_rate_limit() {
        let mut db = make_test_db();
        ensure_overlay_columns(&mut db);
        db.run(
            "INSERT INTO overlay_endpoints(endpoint_id,conn_id,tenant,network,ip,prefix_len,gateway,cidr,mtu,lease_id,lease_expires_at,host_kind,ns,cred_hash,instance_id,allowed_peer_cidrs_json,max_bytes_per_sec,connected_at)
             VALUES('ep1','c1','u1000','default','10.64.10.2',24,'10.64.10.1','10.64.10.0/24',1420,1,500,'browser','session.s','hash','inst','[]',512,0)",
            vec![],
        );

        let mut rk_init = vec![0u8; PQC_REKEY_CONTROL_FRAME_LEN];
        rk_init[0] = PQC_FRAME_REKEY_INIT;
        assert!(is_rekey_control_payload(&rk_init));
        let mut rk_resp = vec![0u8; PQC_REKEY_CONTROL_FRAME_LEN];
        rk_resp[0] = PQC_FRAME_REKEY_RESP;
        assert!(is_rekey_control_payload(&rk_resp));
        // Wrong length or data frame type MUST NOT qualify for the rekey control reserve.
        assert!(!is_rekey_control_payload(&rk_init[..PQC_REKEY_CONTROL_FRAME_LEN - 1]));
        let mut fake_data = vec![0u8; PQC_REKEY_CONTROL_FRAME_LEN];
        fake_data[0] = PQC_FRAME_DATA;
        assert!(!is_rekey_control_payload(&fake_data));

        // Saturate the tight 512 B/s data rate limit completely!
        assert!(check_and_record_binary_rate(&mut db, "ep1", "c1", 512, 512, false, 10_000));
        assert!(!check_and_record_binary_rate(&mut db, "ep1", "c1", 512, 1, false, 10_100));

        // Worst-case 1856 B (`259 + 1597`) `RekeyInit` + `RekeyResp` BOTH succeed in the same
        // saturated window via the dedicated `OVERLAY_REKEY_CONTROL_RESERVE_BYTES` (4096 B/s)!
        let worst_rekey_wire = 259u64 + (PQC_REKEY_CONTROL_FRAME_LEN as u64);
        assert_eq!(worst_rekey_wire, 1856);
        assert!(check_and_record_binary_rate(&mut db, "ep1", "c1", 512, worst_rekey_wire, true, 10_200));
        assert!(check_and_record_binary_rate(&mut db, "ep1", "c1", 512, worst_rekey_wire, true, 10_300));
        // Third 1856 B rekey in the same 1s window exceeds 4096 B reserve AND 512 B data limit -> denied.
        assert!(!check_and_record_binary_rate(&mut db, "ep1", "c1", 512, worst_rekey_wire, true, 10_400));
        // Next 1s window refreshes cleanly.
        assert!(check_and_record_binary_rate(&mut db, "ep1", "c1", 512, worst_rekey_wire, true, 11_250));

        // High-rate hub endpoint overflows seamlessly past 4096 B reserve into its data bucket.
        assert!(check_and_record_binary_rate(&mut db, "ep1", "c1", 100_000, worst_rekey_wire, true, 11_300));
        assert!(check_and_record_binary_rate(&mut db, "ep1", "c1", 100_000, worst_rekey_wire, true, 11_350));
    }

    #[test]
    fn signal_error_metadata_extracts_kind_and_bounds_length() {
        assert_eq!(
            extract_signal_kind(&json!({ "type": "pqc_hello", "data": "abc" })).as_deref(),
            Some("pqc_hello")
        );
        assert_eq!(
            extract_signal_kind(&json!({ "sdp": { "type": "offer", "sdp": "v=0" } })).as_deref(),
            Some("offer")
        );
        assert_eq!(
            extract_signal_kind(&json!({ "candidate": { "candidate": "a" } })).as_deref(),
            Some("candidate")
        );
        assert_eq!(extract_signal_kind(&json!({ "type": "" })), None);
        assert_eq!(
            extract_signal_kind(&json!({ "type": "x".repeat(SIGNAL_KIND_MAX_LEN + 1) })),
            None
        );
        assert_eq!(extract_signal_kind(&json!({ "type": "bad\nkind" })), None);
    }

    #[test]
    fn conn_order_queue_preserves_fifo_across_text_await_and_cancellation() {
        let q = ConnOrderQueue::default();
        let waker = futures_util::task::noop_waker();
        let mut cx = Context::from_waker(&waker);

        let mut f_text = q.acquire("conn-a");
        let mut f_bin_cancelled = q.acquire("conn-a");
        let mut f_bin = q.acquire("conn-a");
        let mut f_other = q.acquire("conn-b");

        // Distinct peer `conn-b` acquires immediately without waiting on `conn-a`.
        let Poll::Ready(g_other) = Pin::new(&mut f_other).poll(&mut cx) else {
            panic!("conn-b must not block behind conn-a");
        };
        drop(g_other);

        // First frame (`Text: pqc_client_finished`) acquires immediately; queued `Binary` waits!
        let Poll::Ready(g_text) = Pin::new(&mut f_text).poll(&mut cx) else {
            panic!("first frame on conn-a must acquire immediately");
        };
        assert!(Pin::new(&mut f_bin_cancelled).poll(&mut cx).is_pending());
        assert!(Pin::new(&mut f_bin).poll(&mut cx).is_pending());

        // Dropping a cancelled middle waiter does not deadlock the tail waiter.
        drop(f_bin_cancelled);
        assert!(Pin::new(&mut f_bin).poll(&mut cx).is_pending());

        // Once `Text` finishes and releases its guard, `Binary` acquires cleanly in FIFO order.
        drop(g_text);
        let Poll::Ready(g_bin) = Pin::new(&mut f_bin).poll(&mut cx) else {
            panic!("queued binary frame must acquire once text frame completes");
        };
        drop(g_bin);
        assert!(q.inner.borrow().queues.is_empty(), "released conn entries must be pruned");
    }
}
