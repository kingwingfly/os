//! Generic authenticated & guest-capable WebSocket / Socket Channel Hub (`#122`).
//!
//! Provides application-agnostic pub/sub channels over standard WebSockets (`/api/ws/channels/:name`)
//! and REST channel management (`/api/ws/channels`):
//! - Retained opaque JSON `state` (late joiners receive latest state immediately on connect)
//! - Ephemeral opaque `publish` broadcast messages
//! - Peer presence (`peer_joined` / `peer_left`)
//! - Direct owner <-> peer opaque messaging (`to_owner` / `to_peer`)
//! - Channel visibility (`public` | `authenticated` | `private`) and per-user / per-peer write grants
//!
//! Zero application semantics (no slides, decks, or presentation concepts) live here; apps such as
//! `/usr/bin/present` layer their own protocol on top of these channels over `/run/ws.sock`.

use crate::api::Reply;
use crate::auth;
use crate::db::{Db, int, text, transact};
use abi::ws_ctl::valid_channel_name;
use os_core::permissions::{GUEST, Store, is_guest_id};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use worker::*;

const MAX_WS_PAYLOAD_BYTES: usize = 64 * 1024;
const MAX_CHANNEL_NAME_JSON_BYTES: usize = 64 * 1024;
const CHANNEL_TAG_PREFIX: &str = "ch:";
/// Synthetic `AuthorizedSysroot.ns` prefix marking strictly read-only, single-room `present` deck
/// routing from primary `AUTHORITY("filesystem")` to a host's secondary `cloudfs` DO.
pub(crate) const PRESENT_DECK_NS_PREFIX: &str = "present-deck:";
/// Supplementary GID matching `present.rs` `"authenticated"` POSIX ACL grants.
const CLOUD_USERS_GID: u32 = 100;

/// Match strictly `/srv/present/<room>`, `/srv/present/<room>/deck.pdf`, or
/// `/srv/present/<room>/deck.slides.md` for a valid channel name `<room>`.
pub(crate) fn parse_present_deck_path(path: &str) -> Option<(&str, Option<&str>)> {
    let rest = path.strip_prefix("/srv/present/")?;
    if rest.is_empty() || rest.contains("..") || rest.contains('\\') || rest.ends_with('/') {
        return None;
    }
    match rest.split_once('/') {
        None => valid_channel_name(rest).then_some((rest, None)),
        Some((room, file)) => {
            if valid_channel_name(room) && matches!(file, "deck.pdf" | "deck.slides.md") {
                Some((room, Some(file)))
            } else {
                None
            }
        }
    }
}

/// Server-managed secondary `cloudfs` deck binding persisted strictly in dedicated `ws_channels`
/// columns (`deck_sysroot`, `deck_generation`, `deck_do_name`). Pre-upgrade rows have `NULL` in
/// these columns and never route cross-tenant from legacy `meta_json`.
#[derive(Clone, Debug, PartialEq, Eq)]
struct DeckBinding {
    sysroot: String,
    generation: u64,
    do_name: String,
}

fn read_bound_deck(ch: &ChannelRow) -> Option<DeckBinding> {
    let sr = ch.deck_sysroot.as_deref()?.trim();
    let claim_gen = u64::try_from(ch.deck_generation?).ok()?;
    let do_name = ch.deck_do_name.as_deref()?.trim();
    if sr.is_empty()
        || sr == abi::sysroot::DEFAULT_SYSROOT_ID
        || claim_gen == 0
        || do_name.is_empty()
        || do_name != os_cloud_iam::tenancy::cloudfs_do_name(sr)
    {
        return None;
    }
    Some(DeckBinding {
        sysroot: sr.to_owned(),
        generation: claim_gen,
        do_name: do_name.to_owned(),
    })
}

fn set_bound_deck(ch: &mut ChannelRow, binding: Option<DeckBinding>) {
    match binding {
        Some(b) => {
            ch.deck_sysroot = Some(b.sysroot);
            ch.deck_generation = i64::try_from(b.generation).ok();
            ch.deck_do_name = Some(b.do_name);
        }
        None => {
            ch.deck_sysroot = None;
            ch.deck_generation = None;
            ch.deck_do_name = None;
        }
    }
}

fn deck_binding_sql(
    sysroot: Option<&str>,
    generation: Option<i64>,
    do_name: Option<&str>,
) -> [SqlStorageValue; 3] {
    [
        sysroot.map_or(SqlStorageValue::Null, text),
        generation.map_or(SqlStorageValue::Null, int),
        do_name.map_or(SqlStorageValue::Null, text),
    ]
}

/// Strip untrusted server-managed deck binding fields (`deck_generation`, `deck_do_name`, plus
/// `deck_sysroot` on non-`present` channels) from `meta_json` and compute the server-managed
/// `(deck_sysroot, deck_generation, deck_do_name)` column tuple. Only the channel owner with live
/// write IAM on the active `cloudfs` claim may set, change, or clear a binding.
fn sanitize_and_bind_channel_meta(
    db: &Db,
    kind: &str,
    is_owner: bool,
    existing_binding: Option<&DeckBinding>,
    is_patch: bool,
    mut meta: Value,
    creds: &ReqCreds,
) -> std::result::Result<(String, Option<DeckBinding>), Reply> {
    let binding = if let Some(obj) = meta.as_object_mut() {
        obj.remove("deck_generation");
        obj.remove("deck_do_name");
        if kind != "present" {
            obj.remove("deck_sysroot");
            None
        } else {
            match obj.get("deck_sysroot").cloned() {
                None => {
                    // Non-owner co-writers cannot clear or alter the owner's server-bound deck claim.
                    if is_patch && !is_owner {
                        if let Some(prev) = existing_binding {
                            obj.insert("deck_sysroot".into(), json!(prev.sysroot));
                        }
                        existing_binding.cloned()
                    } else {
                        None
                    }
                }
                Some(Value::Null) => {
                    if is_patch && !is_owner && existing_binding.is_some() {
                        return Err(Reply::error(
                            "Only the channel owner may change deck_sysroot",
                            403,
                        ));
                    }
                    obj.remove("deck_sysroot");
                    None
                }
                Some(Value::String(raw_sr)) => {
                    let sr_trimmed = raw_sr.trim();
                    if is_patch && !is_owner {
                        if let Some(prev) = existing_binding
                            && prev.sysroot == sr_trimmed
                        {
                            obj.insert("deck_sysroot".into(), json!(prev.sysroot));
                            Some(prev.clone())
                        } else {
                            return Err(Reply::error(
                                "Only the channel owner may change deck_sysroot",
                                403,
                            ));
                        }
                    } else {
                        let valid_sr =
                            match crate::cloudfs_claims::validate_explicit_sysroot(Some(sr_trimmed))
                            {
                                Ok(id) => id,
                                Err((status, _, msg)) => return Err(Reply::error(msg, status)),
                            };
                        let grant = crate::tenancy::authorize_sysroot(
                            db,
                            valid_sr,
                            creds.proc_token.as_deref(),
                            creds.instance.as_deref(),
                            creds.key.as_deref(),
                            creds.guest_key.as_deref(),
                        )
                        .map_err(|e| {
                            let status = if e == abi::Errno::ENOENT { 404 } else { 403 };
                            Reply::error("Permission denied for deck_sysroot", status)
                        })?;
                        if grant.read_only {
                            return Err(Reply::error(
                                "Write access is required to bind deck_sysroot",
                                403,
                            ));
                        }
                        let Some(claim) = crate::cloudfs_claims::lookup_active_claim(db, valid_sr)
                        else {
                            return Err(Reply::error(
                                "Active cloudfs claim not found for deck_sysroot",
                                404,
                            ));
                        };
                        if claim.generation == 0 || i64::try_from(claim.generation).is_err() {
                            return Err(Reply::error(
                                "Invalid cloudfs claim generation for deck_sysroot",
                                409,
                            ));
                        }
                        if claim.do_name.is_empty()
                            || claim.do_name != grant.do_name
                            || claim.do_name != os_cloud_iam::tenancy::cloudfs_do_name(&claim.id)
                        {
                            return Err(Reply::error(
                                "Inconsistent cloudfs claim route for deck_sysroot",
                                409,
                            ));
                        }
                        obj.insert("deck_sysroot".into(), json!(claim.id));
                        Some(DeckBinding {
                            sysroot: claim.id,
                            generation: claim.generation,
                            do_name: claim.do_name,
                        })
                    }
                }
                Some(_) => {
                    return Err(Reply::error("Invalid deck_sysroot", 400));
                }
            }
        }
    } else if kind == "present" && is_patch && !is_owner {
        // Non-object metadata from a non-owner co-writer cannot clear the owner's binding.
        existing_binding.cloned()
    } else {
        None
    };
    let s = meta.to_string();
    if !within_channel_json_cap(s.len()) {
        return Err(Reply::error("Channel payload exceeds 64 KiB limit", 413));
    }
    Ok((s, binding))
}

/// Authorize a strictly read-only secondary `cloudfs` DO lookup for a `/srv/present/<room>` deck
/// path registered on an active `kind == "present"` channel.
///
/// Returns:
/// - `Ok(None)` when `req_path` is not a present deck path, no matching active `present` channel
///   with a server-bound `(deck_sysroot, deck_generation)` exists, or the bound claim was deleted
///   or recreated at a newer monotonic generation (`1 -> 2`).
/// - `Err(Errno::EACCES)` when the caller lacks channel read access (`private` / `authenticated`).
/// - `Ok(Some((AuthorizedSysroot, claim_generation)))` pinned strictly read-only to
///   `ns = "present-deck:<room>"` with zero cross-tenant root escalation.
fn authorize_present_deck_read(
    db: &Db,
    req_path: &str,
    creds: &ReqCreds,
) -> std::result::Result<Option<(crate::tenancy::AuthorizedSysroot, u64)>, abi::Errno> {
    if db.meta("sysroot_id").is_some() {
        return Err(abi::Errno::EACCES);
    }
    let Some((room, _)) = parse_present_deck_path(req_path) else {
        return Ok(None);
    };
    let Some(ch) = get_channel(db, room) else {
        return Ok(None);
    };
    if ch.kind != "present" {
        return Ok(None);
    }
    let Some(bound) = read_bound_deck(&ch) else {
        return Ok(None);
    };
    let Some(caller) = resolve_caller(db, creds) else {
        return Err(abi::Errno::EACCES);
    };
    if !can_read(db, &ch, &caller) {
        return Err(abi::Errno::EACCES);
    }
    let Some(claim) = crate::cloudfs_claims::lookup_active_claim(db, &bound.sysroot) else {
        return Ok(None);
    };
    if claim.generation != bound.generation || claim.do_name != bound.do_name {
        return Ok(None);
    }
    #[derive(Deserialize)]
    struct SrRow {
        generation: String,
        do_name: Option<String>,
    }
    let Some(sr) = db
        .rows::<SrRow>(
            "SELECT generation, do_name FROM sysroots \
             WHERE id = ? AND backing = 'cloudfs' AND state = 'ready'",
            vec![text(&bound.sysroot)],
        )
        .pop()
    else {
        return Ok(None);
    };
    let Some(do_name) = sr
        .do_name
        .filter(|d| d == &bound.do_name && d == &claim.do_name)
    else {
        return Ok(None);
    };
    let (uid, gid, groups) = if caller.guest {
        (GUEST, GUEST, vec![GUEST])
    } else if let Ok(member_grant) = crate::tenancy::authorize_sysroot(
        db,
        &bound.sysroot,
        creds.proc_token.as_deref(),
        creds.instance.as_deref(),
        creds.key.as_deref(),
        creds.guest_key.as_deref(),
    ) {
        let mut g = member_grant.groups;
        if !g.contains(&CLOUD_USERS_GID) {
            g.push(CLOUD_USERS_GID);
        }
        (member_grant.uid, member_grant.gid, g)
    } else if caller.uid == 0 {
        // Never confer POSIX uid 0 bypass onto a secondary `cloudfs` DO when `authorize_sysroot`
        // fails, even if uid 0 owns the channel or is a recorded channel writer.
        (GUEST, GUEST, vec![GUEST, CLOUD_USERS_GID])
    } else {
        (caller.uid, caller.uid, vec![caller.uid, CLOUD_USERS_GID])
    };
    Ok(Some((
        crate::tenancy::AuthorizedSysroot {
            sysroot_id: claim.id,
            generation: sr.generation,
            do_name,
            read_only: true,
            root_squashed: true,
            credential: None,
            uid,
            gid,
            groups,
            ns: format!("{PRESENT_DECK_NS_PREFIX}{room}"),
            cloud_uid: None,
            sa_principal: None,
        },
        claim.generation,
    )))
}

/// Primary-DO internal endpoint (`POST /internal/present/authorize-deck`) invoked by Worker edge
/// read handlers (`files::read` and `files::srv_read`) for `/srv/present/<room>[/deck.*]`.
pub(crate) async fn handle_internal_authorize_present_deck(
    req: &mut Request,
    state: &State,
) -> Result<Response> {
    #[derive(Deserialize)]
    struct DeckAuthReq {
        path: String,
    }
    let Ok(body) = req.json::<DeckAuthReq>().await else {
        return Reply::error("Invalid present deck auth request", 400).response();
    };
    let creds = ReqCreds::from_request(req)?;
    let res = transact(state, move |db| {
        (authorize_present_deck_read(db, &body.path, &creds), false)
    })?;
    match res {
        Ok(Some((auth, claim_gen))) => Reply::ok(json!({
            "routed": true,
            "auth": auth,
            "claim_generation": claim_gen,
        }))
        .response(),
        Ok(None) => Reply::ok(json!({ "routed": false })).response(),
        Err(errno) => crate::api::errno_reply(&errno.into()).response(),
    }
}

fn within_payload_cap(len: usize) -> bool {
    len <= MAX_WS_PAYLOAD_BYTES
}

fn within_channel_json_cap(len: usize) -> bool {
    len <= MAX_CHANNEL_NAME_JSON_BYTES
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateReq {
    name: String,
    #[serde(default)]
    access: Option<String>,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    meta: Option<Value>,
    #[serde(default)]
    state: Option<Value>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PatchReq {
    #[serde(default)]
    access: Option<String>,
    #[serde(default)]
    meta: Option<Value>,
    #[serde(default)]
    state: Option<Value>,
    #[serde(default)]
    add_writer: Option<String>,
    #[serde(default)]
    remove_writer: Option<String>,
}

/// Idempotent schema creation inside `OsAuthority` SQLite (no `SCHEMA_VERSION` bump required).
pub fn schema(sql: &SqlStorage) -> Result<()> {
    sql.exec(
        "CREATE TABLE IF NOT EXISTS ws_channels (
            name TEXT PRIMARY KEY,
            owner_uid INTEGER NOT NULL,
            owner_name TEXT NOT NULL,
            access TEXT NOT NULL,
            kind TEXT NOT NULL,
            meta_json TEXT NOT NULL,
            state_json TEXT NOT NULL,
            created_at INTEGER NOT NULL,
            updated_at INTEGER NOT NULL,
            deck_sysroot TEXT,
            deck_generation INTEGER,
            deck_do_name TEXT
        )",
        None,
    )?;
    crate::db::ensure_column(sql, "ws_channels", "deck_sysroot", "TEXT")?;
    crate::db::ensure_column(sql, "ws_channels", "deck_generation", "INTEGER")?;
    crate::db::ensure_column(sql, "ws_channels", "deck_do_name", "TEXT")?;
    sql.exec(
        "CREATE TABLE IF NOT EXISTS ws_channel_writers (
            channel TEXT NOT NULL,
            uid INTEGER NOT NULL,
            username TEXT NOT NULL,
            PRIMARY KEY (channel, uid)
        )",
        None,
    )?;
    Ok(())
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WsChannelPeer {
    /// Marker discriminating channel WebSockets from legacy `/api/events` `Line` attachments.
    pub ws_channel: bool,
    auth: ChannelAuth,
    read_only: bool,
    pub channel: String,
    pub peer_id: String,
    pub uid: u32,
    pub name: String,
    pub is_owner: bool,
    pub writable: bool,
    pub guest: bool,
}

impl WsChannelPeer {
    pub fn of(ws: &WebSocket) -> Option<Self> {
        ws.deserialize_attachment::<WsChannelPeer>()
            .ok()
            .flatten()
            .filter(|p| p.ws_channel)
    }

    fn save(&self, ws: &WebSocket) {
        let _ = ws.serialize_attachment(self);
    }
}

pub fn is_channel_socket(ws: &WebSocket) -> bool {
    WsChannelPeer::of(ws).is_some()
}

#[derive(Deserialize)]
struct ChannelRow {
    name: String,
    owner_uid: u32,
    owner_name: String,
    access: String,
    kind: String,
    meta_json: String,
    state_json: String,
    created_at: u64,
    updated_at: u64,
    #[serde(default)]
    deck_sysroot: Option<String>,
    #[serde(default)]
    deck_generation: Option<i64>,
    #[serde(default)]
    deck_do_name: Option<String>,
}

#[derive(Deserialize)]
struct WriterRow {
    uid: u32,
    username: String,
}

struct ReqCreds {
    key: Option<String>,
    guest_key: Option<String>,
    proc_token: Option<String>,
    instance: Option<String>,
}

impl ReqCreds {
    fn from_request(req: &Request) -> Result<Self> {
        Ok(Self {
            key: auth::token_key(req),
            guest_key: auth::guest_key(req),
            proc_token: req.headers().get("X-Process-Token")?,
            instance: req.headers().get("X-OS-Instance")?,
        })
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
enum ChannelAuth {
    Public,
    Session(String),
    Service {
        ns: String,
        hash: String,
        instance: String,
    },
}
impl ChannelAuth {
    fn live(&self, db: &Db, uid: u32) -> bool {
        match self {
            Self::Public => is_guest_id(uid),
            Self::Session(key) => {
                auth::signed_in(db, Some(key)) && auth::identity(db, Some(key)).id == uid
            }
            Self::Service { ns, hash, instance } => {
                crate::creds::cred_ns_alive(db, ns, auth::now())
                    && db.credential_of(hash, ns).is_some_and(|c| {
                        c.uid == uid && crate::creds::relay_allowed(db, &c, Some(instance))
                    })
            }
        }
    }
}

struct Caller {
    uid: u32,
    name: String,
    guest: bool,
    read_only: bool,
    auth: ChannelAuth,
}

fn resolve_caller(db: &Db, creds: &ReqCreds) -> Option<Caller> {
    if let Some(tok) = creds.proc_token.as_deref() {
        let cred = crate::creds::verify_relay(
            db,
            tok,
            creds.instance.as_deref(),
            creds.key.as_deref(),
            creds.guest_key.as_deref(),
        )?;
        if !cred.ns.starts_with("session.") {
            return None;
        }
        return Some(Caller {
            uid: cred.uid,
            name: db.username(cred.uid),
            guest: false,
            read_only: cred.scope()?.sysroot_ro,
            auth: ChannelAuth::Service {
                instance: cred.instance_id()?,
                ns: cred.ns,
                hash: cred.token,
            },
        });
    }
    let who = auth::identity(db, creds.key.as_deref());
    let guest = is_guest_id(who.id);
    Some(Caller {
        uid: who.id,
        name: if guest {
            "guest".into()
        } else {
            db.username(who.id)
        },
        guest,
        read_only: guest,
        auth: if guest {
            ChannelAuth::Public
        } else {
            ChannelAuth::Session(creds.key.clone()?)
        },
    })
}

fn check_peer(state: &State, ws: &WebSocket, peer: &WsChannelPeer) -> bool {
    let auth = peer.auth.clone();
    let uid = peer.uid;
    let live = transact(state, move |db| (auth.live(db, uid), false)).unwrap_or(false);
    if !live {
        let _ = ws.close(Some(1008), Some("authorization expired"));
    }
    live
}

pub(crate) fn expire_peers(state: &State) {
    for ws in state.get_websockets() {
        if let Some(peer) = WsChannelPeer::of(&ws) {
            check_peer(state, &ws, &peer);
        }
    }
}

fn valid_access(s: &str) -> bool {
    matches!(s, "public" | "authenticated" | "private")
}

fn valid_kind(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
}

fn get_channel(db: &Db, name: &str) -> Option<ChannelRow> {
    db.rows::<ChannelRow>(
        "SELECT name, owner_uid, owner_name, access, kind, meta_json, state_json, created_at, updated_at, \
         deck_sysroot, deck_generation, deck_do_name \
         FROM ws_channels WHERE name = ?",
        vec![text(name)],
    )
    .pop()
}

fn list_writers(db: &Db, channel: &str) -> Vec<WriterRow> {
    db.rows::<WriterRow>(
        "SELECT uid, username FROM ws_channel_writers WHERE channel = ? ORDER BY username",
        vec![text(channel)],
    )
}

fn is_db_writer(db: &Db, channel: &str, uid: u32) -> bool {
    if is_guest_id(uid) {
        return false;
    }
    !db.rows::<WriterRow>(
        "SELECT uid, username FROM ws_channel_writers WHERE channel = ? AND uid = ?",
        vec![text(channel), int(uid)],
    )
    .is_empty()
}

fn can_read_with(
    owner_uid: u32,
    access: &str,
    caller_uid: u32,
    caller_guest: bool,
    global_principal: bool,
    mut is_writer: impl FnMut(u32) -> bool,
) -> bool {
    if !global_principal {
        return false;
    }
    if caller_uid == owner_uid {
        return true;
    }
    if !is_guest_id(caller_uid) && is_writer(caller_uid) {
        return true;
    }
    match access {
        "public" => true,
        "authenticated" => !caller_guest,
        _ => false,
    }
}

fn can_write_with(
    owner_uid: u32,
    caller_uid: u32,
    mut is_writer: impl FnMut(u32) -> bool,
) -> bool {
    if caller_uid == owner_uid {
        return true;
    }
    !is_guest_id(caller_uid) && is_writer(caller_uid)
}

fn peer_can_write_with(
    peer_is_owner: bool,
    peer_writable: bool,
    peer_uid: u32,
    mut is_writer: impl FnMut(u32) -> bool,
) -> bool {
    peer_writable || peer_is_owner || (!is_guest_id(peer_uid) && is_writer(peer_uid))
}

fn can_read(db: &Db, ch: &ChannelRow, caller: &Caller) -> bool {
    can_read_with(
        ch.owner_uid,
        &ch.access,
        caller.uid,
        caller.guest,
        !matches!(&caller.auth, ChannelAuth::Service {ns, ..} if !ns.starts_with("session.")),
        |uid| is_db_writer(db, &ch.name, uid),
    )
}

fn can_write(db: &Db, ch: &ChannelRow, caller: &Caller) -> bool {
    !caller.read_only
        && can_write_with(ch.owner_uid, caller.uid, |uid| {
            is_db_writer(db, &ch.name, uid)
        })
}

fn channel_json(db: &Db, ch: &ChannelRow, caller: &Caller, peer_count: usize) -> Value {
    let meta: Value = serde_json::from_str(&ch.meta_json).unwrap_or_else(|_| json!({}));
    let state: Value = serde_json::from_str(&ch.state_json).unwrap_or_else(|_| json!({}));
    let writers: Vec<Value> = list_writers(db, &ch.name)
        .into_iter()
        .map(|w| json!({ "uid": w.uid, "username": w.username }))
        .collect();
    json!({
        "name": ch.name,
        "owner": ch.owner_name,
        "owner_uid": ch.owner_uid,
        "access": ch.access,
        "kind": ch.kind,
        "meta": meta,
        "state": state,
        "writers": writers,
        "is_owner": caller.uid == ch.owner_uid,
        "writable": can_write(db, ch, caller),
        "peers": peer_count,
        "created_at": ch.created_at,
        "updated_at": ch.updated_at,
    })
}

fn channel_tag(name: &str) -> String {
    format!("{CHANNEL_TAG_PREFIX}{name}")
}

fn channel_sockets(state: &State, name: &str) -> Vec<WebSocket> {
    state.get_websockets_with_tag(&channel_tag(name))
}

fn send_json(ws: &WebSocket, msg: &Value) {
    let _ = ws.send_with_str(msg.to_string());
}

fn broadcast_channel(state: &State, name: &str, msg: &Value, except: Option<&WebSocket>) {
    let encoded = msg.to_string();
    for ws in channel_sockets(state, name) {
        if except.is_some_and(|ex| ex.as_ref() == ws.as_ref()) {
            continue;
        }
        if WsChannelPeer::of(&ws).is_some_and(|p| check_peer(state, &ws, &p)) {
            let _ = ws.send_with_str(&encoded);
        }
    }
}

fn close_all_channel_sockets(state: &State, name: &str, reason_event: &str) {
    let msg = json!({ "event": reason_event, "channel": name }).to_string();
    for ws in channel_sockets(state, name) {
        let _ = ws.send_with_str(&msg);
        let _ = ws.close(Some(1000), Some(reason_event));
    }
}

fn peer_retains_access(peer: &WsChannelPeer, access: &str, writer_uids: &[u32]) -> bool {
    peer.is_owner
        || peer.writable
        || (!peer.guest && writer_uids.contains(&peer.uid))
        || match access {
            "public" => true,
            "authenticated" => !peer.guest,
            _ => false,
        }
}

fn enforce_access_on_connected(state: &State, ch: &ChannelRow, writer_uids: &[u32]) {
    for ws in channel_sockets(state, &ch.name) {
        let Some(peer) = WsChannelPeer::of(&ws) else {
            continue;
        };
        if !peer_retains_access(&peer, &ch.access, writer_uids) {
            send_json(&ws, &json!({ "event": "revoked", "channel": ch.name }));
            let _ = ws.close(Some(1000), Some("revoked"));
        }
    }
}

/// Handle HTTP REST and WebSocket upgrade requests under `/api/ws/...`.
pub async fn handle(req: &mut Request, state: &State) -> Result<Response> {
    let url = req.url()?;
    let path = url.path().to_string();
    let method = req.method();
    let creds = ReqCreds::from_request(req)?;
    let is_upgrade = req
        .headers()
        .get("Upgrade")?
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));

    // WebSocket upgrade: `GET /api/ws/channels/:name`
    if is_upgrade {
        let Some(name) = path.strip_prefix("/api/ws/channels/") else {
            return Reply::error("Invalid WebSocket channel path", 404).response();
        };
        if !valid_channel_name(name) {
            return Reply::error("Invalid channel name", 400).response();
        }
        let name_owned = name.to_string();
        let check = transact(state, move |db| {
            let Some(caller) = resolve_caller(db, &creds) else {
                return (Err(Reply::error("Invalid service credential", 403)), false);
            };
            let Some(ch) = get_channel(db, &name_owned) else {
                return (Err(Reply::error("Channel not found", 404)), false);
            };
            if !can_read(db, &ch, &caller) {
                return (Err(Reply::error("Permission denied", 403)), false);
            }
            let writers: Vec<Value> = list_writers(db, &ch.name)
                .into_iter()
                .map(|w| json!({ "uid": w.uid, "username": w.username }))
                .collect();
            let is_owner = caller.uid == ch.owner_uid;
            let writable = can_write(db, &ch, &caller);
            let meta: Value = serde_json::from_str(&ch.meta_json).unwrap_or_else(|_| json!({}));
            let state_v: Value = serde_json::from_str(&ch.state_json).unwrap_or_else(|_| json!({}));
            let peer = WsChannelPeer {
                ws_channel: true,
                read_only: caller.read_only,
                auth: caller.auth,
                channel: ch.name.clone(),
                peer_id: auth::random_token()[..16].to_string(),
                uid: caller.uid,
                name: caller.name,
                is_owner,
                writable,
                guest: caller.guest,
            };
            let welcome = json!({
                "event": "welcome",
                "channel": ch.name,
                "owner": ch.owner_name,
                "owner_uid": ch.owner_uid,
                "peer_id": peer.peer_id,
                "name": peer.name,
                "uid": peer.uid,
                "is_owner": is_owner,
                "writable": writable,
                "access": ch.access,
                "kind": ch.kind,
                "meta": meta,
                "state": state_v,
                "writers": writers,
            });
            (Ok((peer, welcome)), false)
        })?;
        let (peer, mut welcome) = match check {
            Ok(v) => v,
            Err(r) => return r.response(),
        };

        let existing = channel_sockets(state, name);
        let mut peers_list: Vec<Value> = Vec::new();
        for other in &existing {
            if let Some(op) = WsChannelPeer::of(other) {
                peers_list.push(json!({
                    "peer_id": op.peer_id,
                    "name": op.name,
                    "uid": op.uid,
                    "is_owner": op.is_owner,
                    "writable": op.writable,
                }));
            }
        }
        peers_list.push(json!({
            "peer_id": peer.peer_id,
            "name": peer.name,
            "uid": peer.uid,
            "is_owner": peer.is_owner,
            "writable": peer.writable,
        }));
        welcome["peers"] = Value::Array(peers_list);

        let pair = WebSocketPair::new()?;
        let tag = channel_tag(name);
        state.accept_websocket_with_tags(&pair.server, &["ws-channel", &tag]);
        peer.save(&pair.server);
        send_json(&pair.server, &welcome);
        broadcast_channel(
            state,
            name,
            &json!({
                "event": "peer_joined",
                "channel": name,
                "peer_id": peer.peer_id,
                "name": peer.name,
                "uid": peer.uid,
                "is_owner": peer.is_owner,
                "writable": peer.writable,
            }),
            Some(&pair.server),
        );
        return Response::from_websocket(pair.client);
    }

    // REST: `GET /api/ws/channels`
    if method == Method::Get && path == "/api/ws/channels" {
        let kind_filter = url
            .query_pairs()
            .find(|(k, _)| k == "kind")
            .map(|(_, v)| v.into_owned());
        let result = transact(state, move |db| {
            let Some(caller) = resolve_caller(db, &creds) else {
                return (Err(Reply::error("Invalid service credential", 403)), false);
            };
            let rows = match kind_filter.as_deref() {
                Some(k) if valid_kind(k) => db.rows::<ChannelRow>(
                    "SELECT name, owner_uid, owner_name, access, kind, meta_json, state_json, created_at, updated_at, \
                     deck_sysroot, deck_generation, deck_do_name \
                     FROM ws_channels WHERE kind = ? ORDER BY updated_at DESC",
                    vec![text(k)],
                ),
                _ => db.rows::<ChannelRow>(
                    "SELECT name, owner_uid, owner_name, access, kind, meta_json, state_json, created_at, updated_at, \
                     deck_sysroot, deck_generation, deck_do_name \
                     FROM ws_channels ORDER BY updated_at DESC",
                    vec![],
                ),
            };
            let visible: Vec<(String, Value)> = rows
                .into_iter()
                .filter(|ch| can_read(db, ch, &caller))
                .map(|ch| {
                    let cname = ch.name.clone();
                    let val = channel_json(db, &ch, &caller, 0);
                    (cname, val)
                })
                .collect();
            (Ok((visible, caller.guest, caller.name)), false)
        })?;
        let (rows, is_guest, caller_name) = match result {
            Ok(rows) => rows,
            Err(r) => return r.response(),
        };
        let list: Vec<Value> = rows
            .into_iter()
            .map(|(cname, mut val)| {
                if let Some(obj) = val.as_object_mut() {
                    obj.insert("peers".into(), json!(channel_sockets(state, &cname).len()));
                }
                val
            })
            .collect();
        return Reply::ok(json!({
            "authenticated": !is_guest,
            "user": if is_guest { Value::Null } else { json!(caller_name) },
            "channels": list,
        }))
        .response();
    }

    // REST: `POST /api/ws/channels`
    if method == Method::Post && path == "/api/ws/channels" {
        let Ok(body) = req.json::<CreateReq>().await else {
            return Reply::error("Invalid create channel request", 400).response();
        };
        if !valid_channel_name(&body.name) {
            return Reply::error("Invalid channel name (use [a-z0-9][a-z0-9._-]{0,63})", 400)
                .response();
        }
        let access = body.access.unwrap_or_else(|| "public".into());
        if !valid_access(&access) {
            return Reply::error("Invalid access (use public, authenticated, or private)", 400)
                .response();
        }
        let kind = body.kind.unwrap_or_else(|| "generic".into());
        if !valid_kind(&kind) {
            return Reply::error("Invalid channel kind", 400).response();
        }
        let raw_meta = body.meta.unwrap_or_else(|| json!({}));
        let state_json = body.state.unwrap_or_else(|| json!({})).to_string();
        if !within_channel_json_cap(state_json.len()) {
            return Reply::error("Channel payload exceeds 64 KiB limit", 413).response();
        }
        let name_for_broadcast = body.name.clone();
        let ch_name = body.name;
        let result = transact(state, move |db| {
            let Some(caller) = resolve_caller(db, &creds) else {
                return (Err(Reply::error("Invalid service credential", 403)), false);
            };
            if caller.guest || caller.read_only {
                return (
                    Err(Reply::error(
                        "Sign in to open a channel; guests may only join public channels",
                        403,
                    )),
                    false,
                );
            }
            if let Some(existing) = get_channel(db, &ch_name)
                && existing.owner_uid != caller.uid
            {
                let msg = format!("Channel '{ch_name}' is already owned by another account");
                return (Err(Reply::error(&msg, 409)), false);
            }
            let (meta_json, deck_binding) = match sanitize_and_bind_channel_meta(
                db, &kind, true, None, false, raw_meta, &creds,
            ) {
                Ok(v) => v,
                Err(r) => return (Err(r), false),
            };
            let [deck_sr_sql, deck_gen_sql, deck_do_sql] = deck_binding_sql(
                deck_binding.as_ref().map(|b| b.sysroot.as_str()),
                deck_binding
                    .as_ref()
                    .and_then(|b| i64::try_from(b.generation).ok()),
                deck_binding.as_ref().map(|b| b.do_name.as_str()),
            );
            let now = auth::now();
            let replaced = get_channel(db, &ch_name).is_some();
            db.run(
                "INSERT INTO ws_channels(name, owner_uid, owner_name, access, kind, meta_json, state_json, created_at, updated_at, deck_sysroot, deck_generation, deck_do_name) \
                 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
                 ON CONFLICT(name) DO UPDATE SET \
                   owner_uid = excluded.owner_uid, owner_name = excluded.owner_name, \
                   access = excluded.access, kind = excluded.kind, \
                   meta_json = excluded.meta_json, state_json = excluded.state_json, \
                   deck_sysroot = excluded.deck_sysroot, deck_generation = excluded.deck_generation, \
                   deck_do_name = excluded.deck_do_name, \
                   updated_at = excluded.updated_at",
                vec![
                    text(&ch_name),
                    int(caller.uid),
                    text(&caller.name),
                    text(&access),
                    text(&kind),
                    text(&meta_json),
                    text(&state_json),
                    int(now),
                    int(now),
                    deck_sr_sql,
                    deck_gen_sql,
                    deck_do_sql,
                ],
            );
            let ch = get_channel(db, &ch_name).unwrap();
            let resp = channel_json(db, &ch, &caller, 0);
            (Ok((resp, replaced, ch)), true)
        })?;
        return match result {
            Ok((mut resp, replaced, ch)) => {
                if let Some(obj) = resp.as_object_mut() {
                    obj.insert("peers".into(), json!(channel_sockets(state, &name_for_broadcast).len()));
                }
                if replaced {
                    let meta: Value = serde_json::from_str(&ch.meta_json).unwrap_or_default();
                    let st: Value = serde_json::from_str(&ch.state_json).unwrap_or_default();
                    broadcast_channel(
                        state,
                        &name_for_broadcast,
                        &json!({
                            "event": "state",
                            "channel": name_for_broadcast,
                            "meta": meta,
                            "state": st,
                        }),
                        None,
                    );
                }
                let mut r = Reply::ok(json!({ "channel": resp }));
                r.status = if replaced { 200 } else { 201 };
                r.response()
            }
            Err(r) => r.response(),
        };
    }

    // Channel-specific REST: `/api/ws/channels/:name`
    let Some(name) = path.strip_prefix("/api/ws/channels/") else {
        return Reply::error("Not found", 404).response();
    };
    if !valid_channel_name(name) {
        return Reply::error("Invalid channel name", 400).response();
    }
    let name_owned = name.to_string();

    match method {
        Method::Get => {
            let name_q = name_owned.clone();
            let res = transact(state, move |db| {
                let Some(caller) = resolve_caller(db, &creds) else {
                    return (Err(Reply::error("Invalid service credential", 403)), false);
                };
                let Some(ch) = get_channel(db, &name_q) else {
                    return (Err(Reply::error("Channel not found", 404)), false);
                };
                if !can_read(db, &ch, &caller) {
                    return (Err(Reply::error("Permission denied", 403)), false);
                }
                (Ok(channel_json(db, &ch, &caller, 0)), false)
            })?;
            match res {
                Ok(mut val) => {
                    if let Some(obj) = val.as_object_mut() {
                        obj.insert("peers".into(), json!(channel_sockets(state, &name_owned).len()));
                    }
                    Reply::ok(json!({ "channel": val })).response()
                }
                Err(r) => r.response(),
            }
        }
        Method::Patch => {
            let Ok(body) = req.json::<PatchReq>().await else {
                return Reply::error("Invalid channel update request", 400).response();
            };
            if let Some(ref a) = body.access
                && !valid_access(a)
            {
                return Reply::error("Invalid access value", 400).response();
            }
            let has_state = body.state.is_some();
            let has_access = body.access.is_some();
            let name_q = name_owned.clone();
            let updated = transact(state, move |db| {
                let Some(caller) = resolve_caller(db, &creds) else {
                    return (Err(Reply::error("Invalid service credential", 403)), false);
                };
                let Some(mut ch) = get_channel(db, &name_q) else {
                    return (Err(Reply::error("Channel not found", 404)), false);
                };
                let is_owner = caller.uid == ch.owner_uid;
                let needs_owner = body.access.is_some()
                    || body.add_writer.is_some()
                    || body.remove_writer.is_some();
                if caller.read_only || needs_owner && !is_owner {
                    return (
                        Err(Reply::error(
                            "Only the channel owner may change access or writers",
                            403,
                        )),
                        false,
                    );
                }
                if !needs_owner && !can_write(db, &ch, &caller) {
                    return (Err(Reply::error("Write permission denied", 403)), false);
                }
                if let Some(ref a) = body.access {
                    ch.access = a.clone();
                }
                if let Some(ref m) = body.meta {
                    let prev_binding = read_bound_deck(&ch);
                    let (s, next_binding) = match sanitize_and_bind_channel_meta(
                        db,
                        &ch.kind,
                        is_owner,
                        prev_binding.as_ref(),
                        true,
                        m.clone(),
                        &creds,
                    ) {
                        Ok(v) => v,
                        Err(r) => return (Err(r), false),
                    };
                    ch.meta_json = s;
                    set_bound_deck(&mut ch, next_binding);
                }
                if let Some(ref st) = body.state {
                    let s = st.to_string();
                    if !within_channel_json_cap(s.len()) {
                        return (Err(Reply::error("State exceeds 64 KiB", 413)), false);
                    }
                    ch.state_json = s;
                }
                let mut writer_event: Option<(u32, bool)> = None;
                if let Some(ref uname) = body.add_writer {
                    let Some(u) = db.user(uname) else {
                        let msg = format!("Unknown user '{uname}'");
                        return (Err(Reply::error(&msg, 404)), false);
                    };
                    if u.id == GUEST || is_guest_id(u.id) {
                        return (
                            Err(Reply::error(
                                "Cannot add guest as persistent writer",
                                400,
                            )),
                            false,
                        );
                    }
                    db.run(
                        "INSERT INTO ws_channel_writers(channel, uid, username) VALUES(?, ?, ?) \
                         ON CONFLICT(channel, uid) DO UPDATE SET username = excluded.username",
                        vec![text(&ch.name), int(u.id), text(uname)],
                    );
                    writer_event = Some((u.id, true));
                }
                if let Some(ref uname) = body.remove_writer
                    && let Some(u) = db.user(uname)
                {
                    db.run(
                        "DELETE FROM ws_channel_writers WHERE channel = ? AND uid = ?",
                        vec![text(&ch.name), int(u.id)],
                    );
                    writer_event = Some((u.id, false));
                }
                let [deck_sr_sql, deck_gen_sql, deck_do_sql] = deck_binding_sql(
                    ch.deck_sysroot.as_deref(),
                    ch.deck_generation,
                    ch.deck_do_name.as_deref(),
                );
                let now = auth::now();
                db.run(
                    "UPDATE ws_channels SET access = ?, meta_json = ?, state_json = ?, \
                     deck_sysroot = ?, deck_generation = ?, deck_do_name = ?, updated_at = ? \
                     WHERE name = ?",
                    vec![
                        text(&ch.access),
                        text(&ch.meta_json),
                        text(&ch.state_json),
                        deck_sr_sql,
                        deck_gen_sql,
                        deck_do_sql,
                        int(now),
                        text(&ch.name),
                    ],
                );
                let writer_uids: Vec<u32> = list_writers(db, &ch.name)
                    .into_iter()
                    .map(|w| w.uid)
                    .collect();
                let resp = channel_json(db, &ch, &caller, 0);
                (Ok((resp, ch, writer_event, writer_uids)), true)
            })?;
            match updated {
                Ok((mut resp, ch, writer_event, writer_uids)) => {
                    if has_access {
                        enforce_access_on_connected(state, &ch, &writer_uids);
                    }
                    if let Some((target_uid, writable)) = writer_event {
                        for ws in channel_sockets(state, &name_owned) {
                            if let Some(mut peer) = WsChannelPeer::of(&ws)
                                && peer.uid == target_uid
                                && !peer.is_owner
                            {
                                if !writable {
                                    let _ = ws.close(Some(1008), Some("writer removed"));
                                    continue;
                                }
                                peer.writable = writable && !peer.read_only;
                                peer.save(&ws);
                                send_json(
                                    &ws,
                                    &json!({ "event": "access", "channel": name_owned, "writable": peer.writable }),
                                );
                            }
                        }
                    }
                    if has_state {
                        let st: Value = serde_json::from_str(&ch.state_json).unwrap_or_default();
                        broadcast_channel(
                            state,
                            &name_owned,
                            &json!({ "event": "state", "channel": name_owned, "state": st }),
                            None,
                        );
                    }
                    if has_access {
                        broadcast_channel(
                            state,
                            &name_owned,
                            &json!({ "event": "channel_updated", "channel": name_owned, "access": ch.access }),
                            None,
                        );
                    }
                    if let Some(obj) = resp.as_object_mut() {
                        obj.insert("peers".into(), json!(channel_sockets(state, &name_owned).len()));
                    }
                    Reply::ok(json!({ "channel": resp })).response()
                }
                Err(r) => r.response(),
            }
        }
        Method::Delete => {
            let name_q = name_owned.clone();
            let deleted = transact(state, move |db| {
                let Some(caller) = resolve_caller(db, &creds) else {
                    return (Err(Reply::error("Invalid service credential", 403)), false);
                };
                let Some(ch) = get_channel(db, &name_q) else {
                    return (Err(Reply::error("Channel not found", 404)), false);
                };
                if caller.read_only || ch.owner_uid != caller.uid {
                    return (Err(Reply::error("Permission denied", 403)), false);
                }
                db.run("DELETE FROM ws_channel_writers WHERE channel = ?", vec![text(&name_q)]);
                db.run("DELETE FROM ws_channels WHERE name = ?", vec![text(&name_q)]);
                (Ok(()), true)
            })?;
            match deleted {
                Ok(()) => {
                    close_all_channel_sockets(state, &name_owned, "closed");
                    Reply::ok(json!({ "closed": name_owned })).response()
                }
                Err(r) => r.response(),
            }
        }
        _ => Reply::error("Method not allowed", 405).response(),
    }
}

/// Handle an incoming WebSocket text message on a channel socket.
pub fn on_message(state: &State, ws: &WebSocket, raw: &str) {
    if raw == "ping" {
        let _ = ws.send_with_str("pong");
        return;
    }
    if !within_payload_cap(raw.len()) {
        send_json(ws, &json!({ "event": "error", "error": "message exceeds 64 KiB" }));
        return;
    }
    let Some(peer) = WsChannelPeer::of(ws) else {
        return;
    };
    let Ok(msg) = serde_json::from_str::<Value>(raw) else {
        send_json(ws, &json!({ "event": "error", "error": "invalid json" }));
        return;
    };
    let op = msg.get("op").and_then(Value::as_str).unwrap_or("");
    if !check_peer(state, ws, &peer) {
        return;
    }
    if peer.read_only && !(is_guest_id(peer.uid) && op == "to_owner") {
        send_json(ws, &json!({"event":"error","error":"read-only credential"}));
        return;
    }
    let channel = peer.channel.clone();

    match op {
        "state" => {
            let Some(new_state) = msg.get("state").cloned() else {
                send_json(ws, &json!({ "event": "error", "error": "missing state" }));
                return;
            };
            let state_json = new_state.to_string();
            let ch_q = channel.clone();
            let peer_writable = peer.writable;
            let peer_is_owner = peer.is_owner;
            let peer_uid = peer.uid;
            let allowed = transact(state, move |db| {
                let Some(_ch) = get_channel(db, &ch_q) else {
                    return (Err("channel closed"), false);
                };
                let ok = peer_can_write_with(peer_is_owner, peer_writable, peer_uid, |uid| {
                    is_db_writer(db, &ch_q, uid)
                });
                if !ok {
                    return (Err("write permission denied"), false);
                }
                db.run(
                    "UPDATE ws_channels SET state_json = ?, updated_at = ? WHERE name = ?",
                    vec![text(&state_json), int(auth::now()), text(&ch_q)],
                );
                (Ok(()), true)
            });
            match allowed {
                Ok(Ok(())) => {
                    broadcast_channel(
                        state,
                        &channel,
                        &json!({
                            "event": "state",
                            "channel": channel,
                            "from_peer": peer.peer_id,
                            "from_name": peer.name,
                            "state": new_state,
                        }),
                        Some(ws),
                    );
                }
                Ok(Err(why)) => send_json(ws, &json!({ "event": "error", "error": why })),
                Err(_) => {}
            }
        }
        "publish" => {
            let Some(payload) = msg.get("payload").cloned() else {
                send_json(ws, &json!({ "event": "error", "error": "missing payload" }));
                return;
            };
            let ch_q = channel.clone();
            let peer_writable = peer.writable;
            let peer_is_owner = peer.is_owner;
            let peer_uid = peer.uid;
            let ok = transact(state, move |db| {
                let exists = get_channel(db, &ch_q).is_some();
                let can = exists
                    && peer_can_write_with(peer_is_owner, peer_writable, peer_uid, |uid| {
                        is_db_writer(db, &ch_q, uid)
                    });
                (can, false)
            })
            .unwrap_or(false);
            if !ok {
                send_json(ws, &json!({ "event": "error", "error": "write permission denied" }));
                return;
            }
            broadcast_channel(
                state,
                &channel,
                &json!({
                    "event": "message",
                    "channel": channel,
                    "from_peer": peer.peer_id,
                    "from_name": peer.name,
                    "payload": payload,
                }),
                Some(ws),
            );
        }
        "to_owner" => {
            let Some(payload) = msg.get("payload").cloned() else {
                return;
            };
            let out = json!({
                "event": "from_peer",
                "channel": channel,
                "peer_id": peer.peer_id,
                "name": peer.name,
                "uid": peer.uid,
                "payload": payload,
            });
            for sock in channel_sockets(state, &channel) {
                if let Some(p) = WsChannelPeer::of(&sock)
                    && p.is_owner
                    && check_peer(state, &sock, &p)
                {
                    send_json(&sock, &out);
                }
            }
        }
        "to_peer" => {
            if !peer.is_owner {
                send_json(ws, &json!({ "event": "error", "error": "owner only" }));
                return;
            }
            let Some(target) = msg.get("peer_id").and_then(Value::as_str) else {
                return;
            };
            let Some(payload) = msg.get("payload").cloned() else {
                return;
            };
            let out = json!({
                "event": "from_owner",
                "channel": channel,
                "payload": payload,
            });
            for sock in channel_sockets(state, &channel) {
                if let Some(p) = WsChannelPeer::of(&sock)
                    && p.peer_id == target
                    && check_peer(state, &sock, &p)
                {
                    send_json(&sock, &out);
                }
            }
        }
        "set_access" => {
            if !peer.is_owner {
                send_json(ws, &json!({ "event": "error", "error": "owner only" }));
                return;
            }
            let Some(access) = msg.get("access").and_then(Value::as_str) else {
                return;
            };
            if !valid_access(access) {
                send_json(ws, &json!({ "event": "error", "error": "invalid access" }));
                return;
            }
            let acc = access.to_string();
            let ch_q = channel.clone();
            if let Ok(Some((ch, writer_uids))) = transact(state, move |db| {
                if let Some(mut ch) = get_channel(db, &ch_q) {
                    ch.access = acc.clone();
                    db.run(
                        "UPDATE ws_channels SET access = ?, updated_at = ? WHERE name = ?",
                        vec![text(&ch.access), int(auth::now()), text(&ch_q)],
                    );
                    let writer_uids: Vec<u32> = list_writers(db, &ch_q)
                        .into_iter()
                        .map(|w| w.uid)
                        .collect();
                    (Some((ch, writer_uids)), true)
                } else {
                    (None, false)
                }
            }) {
                enforce_access_on_connected(state, &ch, &writer_uids);
            }
            broadcast_channel(
                state,
                &channel,
                &json!({ "event": "channel_updated", "channel": channel, "access": access }),
                None,
            );
        }
        "grant_writer" | "revoke_writer" => {
            if !peer.is_owner {
                send_json(ws, &json!({ "event": "error", "error": "owner only" }));
                return;
            }
            let grant = op == "grant_writer";
            if let Some(target_peer_id) = msg.get("peer_id").and_then(Value::as_str) {
                for sock in channel_sockets(state, &channel) {
                    if let Some(mut p) = WsChannelPeer::of(&sock)
                        && p.peer_id == target_peer_id
                        && !p.is_owner
                    {
                        if !grant {
                            let _ = sock.close(Some(1008), Some("writer removed"));
                            continue;
                        }
                        p.writable = grant && !p.read_only;
                        p.save(&sock);
                        send_json(
                            &sock,
                            &json!({ "event": "access", "channel": channel, "writable": p.writable }),
                        );
                    }
                }
            } else if let Some(username) = msg.get("username").and_then(Value::as_str) {
                let uname = username.to_string();
                let ch_q = channel.clone();
                let res = transact(state, move |db| {
                    let Some(u) = db.user(&uname) else {
                        return (Err(format!("Unknown user '{uname}'")), false);
                    };
                    if grant {
                        if u.id == GUEST || is_guest_id(u.id) {
                            return (Err("Cannot grant persistent writer to guest".into()), false);
                        }
                        db.run(
                            "INSERT INTO ws_channel_writers(channel, uid, username) VALUES(?, ?, ?) \
                             ON CONFLICT(channel, uid) DO UPDATE SET username = excluded.username",
                            vec![text(&ch_q), int(u.id), text(&uname)],
                        );
                    } else {
                        db.run(
                            "DELETE FROM ws_channel_writers WHERE channel = ? AND uid = ?",
                            vec![text(&ch_q), int(u.id)],
                        );
                    }
                    let writers: Vec<Value> = list_writers(db, &ch_q)
                        .into_iter()
                        .map(|w| json!({ "uid": w.uid, "username": w.username }))
                        .collect();
                    (Ok((u.id, writers)), true)
                });
                match res {
                    Ok(Ok((target_uid, writers))) => {
                        for sock in channel_sockets(state, &channel) {
                            if let Some(mut p) = WsChannelPeer::of(&sock) {
                                if p.uid == target_uid && !p.is_owner {
                                    if !grant {
                                        let _ = sock.close(Some(1008), Some("writer removed"));
                                        continue;
                                    }
                                    p.writable = grant && !p.read_only;
                                    p.save(&sock);
                                    send_json(
                                        &sock,
                                        &json!({ "event": "access", "channel": channel, "writable": p.writable }),
                                    );
                                }
                                if p.is_owner {
                                    send_json(
                                        &sock,
                                        &json!({ "event": "writers_updated", "channel": channel, "writers": writers }),
                                    );
                                }
                            }
                        }
                    }
                    Ok(Err(why)) => send_json(ws, &json!({ "event": "error", "error": why })),
                    Err(_) => {}
                }
            }
        }
        "close" => {
            if !peer.is_owner {
                send_json(ws, &json!({ "event": "error", "error": "owner only" }));
                return;
            }
            let ch_q = channel.clone();
            let _ = transact(state, move |db| {
                db.run("DELETE FROM ws_channel_writers WHERE channel = ?", vec![text(&ch_q)]);
                db.run("DELETE FROM ws_channels WHERE name = ?", vec![text(&ch_q)]);
                ((), true)
            });
            close_all_channel_sockets(state, &channel, "closed");
        }
        _ => {
            send_json(ws, &json!({ "event": "error", "error": format!("unknown op '{op}'") }));
        }
    }
}

/// Handle channel WebSocket disconnect: notify remaining peers.
pub fn on_close(state: &State, ws: &WebSocket) {
    let Some(peer) = WsChannelPeer::of(ws) else {
        return;
    };
    broadcast_channel(
        state,
        &peer.channel,
        &json!({
            "event": "peer_left",
            "channel": peer.channel,
            "peer_id": peer.peer_id,
            "name": peer.name,
        }),
        Some(ws),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_peer(uid: u32, is_owner: bool, writable: bool, guest: bool) -> WsChannelPeer {
        WsChannelPeer {
            ws_channel: true,
            read_only: false,
            auth: ChannelAuth::Public,
            channel: "room-1".into(),
            peer_id: "peer-abc".into(),
            uid,
            name: if guest { "guest".into() } else { format!("u{uid}") },
            is_owner,
            writable,
            guest,
        }
    }

    #[test]
    fn validates_access_kind_channel_name_and_tag() {
        for ok in ["public", "authenticated", "private"] {
            assert!(valid_access(ok), "expected valid access {ok}");
        }
        for bad in ["", "PUBLIC", "public ", " private", "readonly", "org", "all"] {
            assert!(!valid_access(bad), "expected invalid access {bad:?}");
        }

        for ok in [
            "generic",
            "present",
            "a",
            "0-9_a-z",
            &"k".repeat(32),
        ] {
            assert!(valid_kind(ok), "expected valid kind {ok}");
        }
        for bad in [
            "",
            &"k".repeat(33),
            "Generic",
            "has space",
            "a.b",
            "a/b",
            "kind\0",
        ] {
            assert!(!valid_kind(bad), "expected invalid kind {bad:?}");
        }

        assert!(valid_channel_name("room-1"));
        assert!(valid_channel_name("a.b_c-0"));
        assert!(!valid_channel_name(""));
        assert!(!valid_channel_name(".leading-dot"));
        assert!(!valid_channel_name("_leading-underscore"));
        assert!(!valid_channel_name("UpperCase"));
        assert!(!valid_channel_name("a/b"));
        assert_eq!(channel_tag("room-1"), "ch:room-1");
    }

    #[test]
    fn access_matrix_covers_owner_root_writer_auth_guest_and_unknown_modes() {
        let owner_uid = 1001;
        let writer_uid = 1002;
        let other_uid = 1003;
        let writers = [writer_uid];
        let is_writer = |uid: u32| writers.contains(&uid);

        // Owner can read & write regardless of channel access mode.
        for access in ["public", "authenticated", "private", "unknown"] {
            assert!(can_read_with(
                owner_uid, access, owner_uid, false, true, is_writer
            ));
            assert!(can_write_with(owner_uid, owner_uid, is_writer));
        }

        // Phase 2 (#133): Root (uid 0) is an equal peer with NO cross-tenant read bypass on
        // private channels; it reads public/authenticated like any signed-in user unless owner/writer.
        assert!(can_read_with(owner_uid, "public", 0, false, true, |_| false));
        assert!(can_read_with(
            owner_uid,
            "authenticated",
            0,
            false,
            true,
            |_| false
        ));
        assert!(!can_read_with(owner_uid, "private", 0, false, true, |_| false));
        assert!(!can_read_with(owner_uid, "unknown", 0, false, true, |_| false));
        assert!(can_read_with(owner_uid, "private", 0, false, true, |u| u == 0));
        assert!(!can_write_with(owner_uid, 0, |_| false));
        assert!(can_write_with(owner_uid, 0, |u| u == 0));

        // Persistent DB writer can read & write even on private channels.
        for access in ["public", "authenticated", "private", "unknown"] {
            assert!(can_read_with(
                owner_uid, access, writer_uid, false, true, is_writer
            ));
        }
        assert!(can_write_with(owner_uid, writer_uid, is_writer));

        // Regular authenticated non-writer: read on public & authenticated, denied on private/unknown; never write.
        assert!(can_read_with(
            owner_uid, "public", other_uid, false, true, is_writer
        ));
        assert!(can_read_with(
            owner_uid,
            "authenticated",
            other_uid,
            false,
            true,
            is_writer
        ));
        assert!(!can_read_with(
            owner_uid, "private", other_uid, false, true, is_writer
        ));
        assert!(!can_read_with(
            owner_uid, "invalid", other_uid, false, true, is_writer
        ));
        assert!(!can_write_with(owner_uid, other_uid, is_writer));

        // Guest: read only on public; never allowed as DB writer even if callback returned true.
        assert!(can_read_with(
            owner_uid,
            "public",
            GUEST,
            true,
            true,
            |_| true
        ));
        assert!(!can_read_with(
            owner_uid,
            "authenticated",
            GUEST,
            true,
            true,
            |_| true
        ));
        assert!(!can_read_with(
            owner_uid,
            "private",
            GUEST,
            true,
            true,
            |_| true
        ));
        assert!(!can_write_with(owner_uid, GUEST, |_| true));

        // Live WebSocket message write guard: owner, transient writable peer, or non-guest DB writer.
        assert!(peer_can_write_with(true, false, owner_uid, |_| false));
        assert!(peer_can_write_with(false, true, GUEST, |_| false));
        assert!(peer_can_write_with(false, false, writer_uid, is_writer));
        assert!(!peer_can_write_with(false, false, other_uid, is_writer));
        assert!(!peer_can_write_with(false, false, GUEST, |_| true));
    }

    #[test]
    fn revocation_rules_enforce_access_on_connected_peers() {
        let writer_uids = [1002_u32, GUEST];
        let owner = mk_peer(1001, true, true, false);
        let owner_flag_only = mk_peer(1001, true, false, false);
        let transient_writer_guest = mk_peer(GUEST, false, true, true);
        let db_writer = mk_peer(1002, false, false, false);
        let auth_viewer = mk_peer(1003, false, false, false);
        let guest_viewer = mk_peer(GUEST, false, false, true);

        // Public: everyone currently connected stays connected.
        for peer in [
            &owner,
            &owner_flag_only,
            &transient_writer_guest,
            &db_writer,
            &auth_viewer,
            &guest_viewer,
        ] {
            assert!(peer_retains_access(peer, "public", &writer_uids));
        }

        // Authenticated: non-writable guest is revoked even if GUEST uid appears in writer_uids;
        // owner, transient writable peer, DB writer, and authenticated viewers stay.
        assert!(peer_retains_access(&owner, "authenticated", &writer_uids));
        assert!(peer_retains_access(&owner_flag_only, "authenticated", &writer_uids));
        assert!(peer_retains_access(&transient_writer_guest, "authenticated", &writer_uids));
        assert!(peer_retains_access(&db_writer, "authenticated", &writer_uids));
        assert!(peer_retains_access(&auth_viewer, "authenticated", &writer_uids));
        assert!(!peer_retains_access(&guest_viewer, "authenticated", &writer_uids));

        // Private: only owner, writable peers, and non-guest DB writers stay; authenticated and guest viewers are revoked.
        assert!(peer_retains_access(&owner, "private", &writer_uids));
        assert!(peer_retains_access(&owner_flag_only, "private", &writer_uids));
        assert!(peer_retains_access(&transient_writer_guest, "private", &writer_uids));
        assert!(peer_retains_access(&db_writer, "private", &writer_uids));
        assert!(!peer_retains_access(&auth_viewer, "private", &writer_uids));
        assert!(!peer_retains_access(&guest_viewer, "private", &writer_uids));

        // Removing DB writer from writer_uids revokes a non-writable peer when channel is private.
        assert!(!peer_retains_access(&db_writer, "private", &[]));
        // Unknown access mode defaults closed for non-owner/non-writer peers.
        assert!(!peer_retains_access(&auth_viewer, "unknown", &[]));
        assert!(peer_retains_access(&owner, "unknown", &[]));
    }

    #[test]
    fn enforces_64_kib_payload_cap_and_strict_request_schemas() {
        assert_eq!(MAX_WS_PAYLOAD_BYTES, 65_536);
        assert_eq!(MAX_CHANNEL_NAME_JSON_BYTES, 65_536);
        assert!(within_payload_cap(0));
        assert!(within_payload_cap(65_536));
        assert!(!within_payload_cap(65_537));
        assert!(within_channel_json_cap(65_536));
        assert!(!within_channel_json_cap(65_537));

        let create: CreateReq = serde_json::from_value(json!({
            "name": "deck-1",
            "access": "authenticated",
            "kind": "present",
            "meta": { "title": "Demo" },
            "state": { "slide": 0 }
        }))
        .expect("valid CreateReq");
        assert_eq!(create.name, "deck-1");
        assert_eq!(create.access.as_deref(), Some("authenticated"));
        assert_eq!(create.kind.as_deref(), Some("present"));
        assert!(
            serde_json::from_value::<CreateReq>(json!({
                "name": "deck-1",
                "extra": true
            }))
            .is_err(),
            "CreateReq must reject unknown fields"
        );

        let patch: PatchReq = serde_json::from_value(json!({
            "access": "private",
            "add_writer": "alice"
        }))
        .expect("valid PatchReq");
        assert_eq!(patch.access.as_deref(), Some("private"));
        assert_eq!(patch.add_writer.as_deref(), Some("alice"));
        assert!(
            serde_json::from_value::<PatchReq>(json!({
                "access": "private",
                "bogus": 1
            }))
            .is_err(),
            "PatchReq must reject unknown fields"
        );

        let peer = mk_peer(1001, true, true, false);
        let roundtrip: WsChannelPeer =
            serde_json::from_str(&serde_json::to_string(&peer).unwrap()).unwrap();
        assert!(roundtrip.ws_channel);
        assert_eq!(roundtrip.channel, "room-1");
        assert_eq!(roundtrip.uid, 1001);
        assert!(roundtrip.is_owner && roundtrip.writable && !roundtrip.guest);
    }
}

#[cfg(all(test, unix))]
mod credential_tests {
    use super::*;
    use abi::auth_v2::RemoteScope;

    #[test]
    fn global_channels_reject_scoped_service_accounts_and_enrolled_nodes() {
        let mut db = Db::test_authority();
        crate::test_sql::user(&mut db, 0, "root");
        crate::test_sql::enrolled_node(&mut db, 0);
        db.run(
            "INSERT INTO orgs(id,slug,display_name,created_at) VALUES('org:acme','acme','Acme',0)",
            vec![],
        );
        db.run("INSERT INTO service_accounts(id,org_id,slug,display_name,posix_uid,created_by,created_at) VALUES('sa-ci','org:acme','ci','ci',200001,0,0)",vec![]);
        let mut scope = RemoteScope::full();
        scope.org_id = Some("org:acme".into());
        crate::iam::stamp_epoch(&db, &mut scope).unwrap();
        let placement = json!({"kind":"service_account","instance_id":"inst","sa_id":"sa-ci","sa_principal":"serviceAccount:acme:ci",
                              "org_id":"org:acme","cgroup":"/services/sa","scope":scope});
        let now = auth::now();
        db.run("INSERT INTO credentials(token,ns,pid,uid,gid,groups,umask,started,owner,expires,placement,cloud_access) VALUES(?,'sa.acme',0,200001,200001,'[]',18,?,'line',?,?,1)",
               vec![text(&auth::token_hash("sa-token")),int(now),int(now+60),text(&placement.to_string())]);
        for token in ["sa-token", "node-token"] {
            let c = crate::creds::resolve_service_cred(&db, token, false, "").unwrap();
            assert!(!crate::creds::relay_allowed(&db, &c, Some("inst")));
            let req = ReqCreds {
                key: None,
                guest_key: None,
                proc_token: Some(token.into()),
                instance: Some("inst".into()),
            };
            assert!(resolve_caller(&db, &req).is_none());
            assert!(!can_read_with(
                c.uid,
                "authenticated",
                c.uid,
                false,
                false,
                |_| true
            ));
        }
    }

    #[test]
    fn explicit_tokens_never_fall_back_and_connected_credentials_expire() {
        let mut db = Db::test_authority();
        crate::test_sql::user(&mut db, 7, "user");
        let mut scope = RemoteScope {
            relay: true,
            sysroot_ro: true,
            ..Default::default()
        };
        crate::test_sql::browser(&mut db, 7, &scope);
        let req = |token: &str, instance: &str| ReqCreds {
            key: Some("sid".into()),
            guest_key: None,
            proc_token: Some(token.into()),
            instance: Some(instance.into()),
        };
        for bad in [
            req("", "inst"),
            req("unknown", "inst"),
            req("secret", "wrong"),
        ] {
            assert!(resolve_caller(&db, &bad).is_none());
        }
        let caller = resolve_caller(&db, &req("secret", "inst")).unwrap();
        assert!(caller.read_only && caller.auth.live(&db, 7));
        db.run("UPDATE credentials SET expires=0", vec![]);
        assert!(!caller.auth.live(&db, 7));
        scope.relay = false;
        crate::test_sql::browser(&mut db, 7, &scope);
        assert!(resolve_caller(&db, &req("secret", "inst")).is_none());
        scope.relay = true;
        crate::test_sql::browser(&mut db, 7, &scope);
        db.run("DELETE FROM sessions", vec![]);
        assert!(!caller.auth.live(&db, 7));
        assert!(resolve_caller(&db, &req("secret", "inst")).is_none());
    }

    #[test]
    fn present_deck_channel_binding_and_read_isolation() {
        assert_eq!(
            parse_present_deck_path("/srv/present/demo-1"),
            Some(("demo-1", None))
        );
        assert_eq!(
            parse_present_deck_path("/srv/present/demo-1/deck.slides.md"),
            Some(("demo-1", Some("deck.slides.md")))
        );
        assert_eq!(
            parse_present_deck_path("/srv/present/demo-1/deck.pdf"),
            Some(("demo-1", Some("deck.pdf")))
        );
        for bad in [
            "/srv",
            "/srv/present",
            "/srv/present/",
            "/srv/present/demo-1/",
            "/srv/present/demo-1/secret.txt",
            "/srv/present/demo-1/sub/deck.pdf",
            "/srv/present/../etc/passwd",
            "/home/alice/deck.pdf",
        ] {
            assert_eq!(parse_present_deck_path(bad), None, "bad={bad}");
        }

        let mut db = Db::test_authority();
        let now = auth::now();
        crate::test_sql::user(&mut db, 0, "root");
        crate::test_sql::user(&mut db, 1001, "alice");
        crate::test_sql::user(&mut db, 1002, "bob");
        for (uid, key) in [(0u32, "k-root"), (1001, "k-alice"), (1002, "k-bob")] {
            db.run(
                "INSERT INTO sessions(key, uid, expires, sudo_until) VALUES(?, ?, ?, 0)",
                vec![text(key), int(uid), int(now + 3600)],
            );
        }
        let sr_id = "sr:personal-1001:default:live";
        let do_name = os_cloud_iam::tenancy::cloudfs_do_name(sr_id);
        db.run(
            "INSERT OR IGNORE INTO orgs(id,slug,display_name,created_at,is_personal,owner_uid,discoverable) \
             VALUES('org:personal-1001','personal-1001','Alice',?,1,1001,0)",
            vec![int(now)],
        );
        db.run(
            "INSERT OR IGNORE INTO namespaces(id,org_id,slug,display_name,created_at) \
             VALUES('ns:personal-1001:default','org:personal-1001','default','Default',?)",
            vec![int(now)],
        );
        db.run(
            "INSERT OR IGNORE INTO org_members(org_id,uid,role,joined_at) VALUES('org:personal-1001',1001,'owner',?)",
            vec![int(now)],
        );
        db.run(
            "INSERT INTO sysroots(id,org_id,namespace_id,slug,display_name,backing,do_name,labels_json,created_by,created_at,generation,state) \
             VALUES(?,'org:personal-1001','ns:personal-1001:default','live','Live','cloudfs',?,'{}',1001,?,'hexgen-1','ready')",
            vec![text(sr_id), text(&do_name), int(now)],
        );
        crate::cloudfs_claims::allocate_or_recreate_claim(
            &mut db,
            "org:personal-1001",
            "ns:personal-1001:default",
            "live",
            &do_name,
            1001,
        )
        .unwrap();

        let creds_for = |key: Option<&str>| ReqCreds {
            key: key.map(str::to_owned),
            guest_key: key.is_none().then(|| "guest-1".into()),
            proc_token: None,
            instance: None,
        };
        let alice = creds_for(Some("k-alice"));
        let bob = creds_for(Some("k-bob"));
        let root = creds_for(Some("k-root"));
        let guest = creds_for(None);

        // Cross-tenant spoofing (Bob and unmembered root uid==0) rejected 403.
        for attacker in [&bob, &root] {
            let err = sanitize_and_bind_channel_meta(
                &db,
                "present",
                true,
                None,
                false,
                json!({ "deck_sysroot": sr_id, "deck_generation": 99, "deck_do_name": "sysroot:evil" }),
                attacker,
            )
            .unwrap_err();
            assert_eq!(err.status, 403);
        }

        // Read-only sysroot member cannot bind `deck_sysroot` (live write IAM required).
        db.run(
            "INSERT OR IGNORE INTO org_members(org_id,uid,role,joined_at) VALUES('org:personal-1001',1002,'viewer',?)",
            vec![int(now)],
        );
        let ro_err = sanitize_and_bind_channel_meta(
            &db,
            "present",
            true,
            None,
            false,
            json!({ "deck_sysroot": sr_id }),
            &bob,
        )
        .unwrap_err();
        assert_eq!(ro_err.status, 403);
        db.run(
            "DELETE FROM org_members WHERE org_id='org:personal-1001' AND uid=1002",
            vec![],
        );

        // Retired default sysroot rejected 403.
        let def_err = sanitize_and_bind_channel_meta(
            &db,
            "present",
            true,
            None,
            false,
            json!({ "deck_sysroot": abi::sysroot::DEFAULT_SYSROOT_ID }),
            &alice,
        )
        .unwrap_err();
        assert_eq!(def_err.status, 403);

        // Owner binds cleanly; forged `deck_generation` & `deck_do_name` are stripped from
        // `meta_json` and the verified tuple is returned strictly for server-managed columns.
        let (bound_str, bound_cols) = sanitize_and_bind_channel_meta(
            &db,
            "present",
            true,
            None,
            false,
            json!({
                "title": "Demo",
                "deck": "/srv/present/talk/deck.pdf",
                "deck_sysroot": sr_id,
                "deck_generation": 999,
                "deck_do_name": "filesystem",
            }),
            &alice,
        )
        .unwrap();
        let bound_val: Value = serde_json::from_str(&bound_str).unwrap();
        assert_eq!(bound_val["deck_sysroot"], sr_id);
        assert!(bound_val.get("deck_generation").is_none());
        assert!(bound_val.get("deck_do_name").is_none());
        let expected_binding = DeckBinding {
            sysroot: sr_id.into(),
            generation: 1,
            do_name: do_name.clone(),
        };
        assert_eq!(bound_cols.as_ref(), Some(&expected_binding));

        // Non-owner co-writer PATCH cannot repoint, clear, or echo unbound `deck_sysroot`.
        assert_eq!(
            sanitize_and_bind_channel_meta(
                &db,
                "present",
                false,
                Some(&expected_binding),
                true,
                json!({ "deck_sysroot": "sr:personal-1002:default:other" }),
                &bob,
            )
            .unwrap_err()
            .status,
            403
        );
        assert_eq!(
            sanitize_and_bind_channel_meta(
                &db,
                "present",
                false,
                Some(&expected_binding),
                true,
                json!({ "deck_sysroot": Value::Null }),
                &bob,
            )
            .unwrap_err()
            .status,
            403
        );
        assert_eq!(
            sanitize_and_bind_channel_meta(
                &db,
                "present",
                false,
                None,
                true,
                json!({ "deck_sysroot": sr_id }),
                &bob,
            )
            .unwrap_err()
            .status,
            403
        );
        // Non-owner PATCH omitting `deck_sysroot` or sending non-object JSON preserves dedicated
        // server-managed binding columns (and strips client-supplied deck_generation/deck_do_name).
        let (preserved_str, preserved_cols) = sanitize_and_bind_channel_meta(
            &db,
            "present",
            false,
            Some(&expected_binding),
            true,
            json!({ "title": "Updated", "deck_generation": 99, "deck_do_name": "evil" }),
            &bob,
        )
        .unwrap();
        let preserved: Value = serde_json::from_str(&preserved_str).unwrap();
        assert_eq!(preserved["deck_sysroot"], sr_id);
        assert!(preserved.get("deck_generation").is_none());
        assert!(preserved.get("deck_do_name").is_none());
        assert_eq!(preserved_cols.as_ref(), Some(&expected_binding));

        let (_, non_obj_cols) = sanitize_and_bind_channel_meta(
            &db,
            "present",
            false,
            Some(&expected_binding),
            true,
            json!(["non-object"]),
            &bob,
        )
        .unwrap();
        assert_eq!(non_obj_cols.as_ref(), Some(&expected_binding));

        // Non-present channels strip deck binding metadata and yield no binding columns.
        let (chat_meta_str, chat_cols) = sanitize_and_bind_channel_meta(
            &db,
            "chat",
            true,
            None,
            false,
            json!({ "deck_sysroot": sr_id, "deck_generation": 1, "deck_do_name": "x" }),
            &alice,
        )
        .unwrap();
        let chat_meta: Value = serde_json::from_str(&chat_meta_str).unwrap();
        assert!(chat_meta.get("deck_sysroot").is_none());
        assert!(chat_meta.get("deck_generation").is_none());
        assert!(chat_meta.get("deck_do_name").is_none());
        assert!(chat_cols.is_none());

        // B2 upgrade path: simulate pre-upgrade `affdd96` ws_channels row containing poisoned
        // client-supplied `meta_json`, then add the 3 nullable server-managed columns (NULL default).
        db.run(
            "CREATE TABLE IF NOT EXISTS ws_channels (\
             name TEXT PRIMARY KEY, owner_uid INTEGER NOT NULL, owner_name TEXT NOT NULL, \
             access TEXT NOT NULL, kind TEXT NOT NULL, meta_json TEXT NOT NULL, \
             state_json TEXT NOT NULL, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL)",
            vec![],
        );
        let poisoned_meta = json!({
            "deck_sysroot": sr_id,
            "deck_generation": 1,
            "deck_do_name": do_name,
        })
        .to_string();
        db.run(
            "INSERT INTO ws_channels(name,owner_uid,owner_name,access,kind,meta_json,state_json,created_at,updated_at) \
             VALUES('legacy',1002,'bob','public','present',?,'{}',?,?)",
            vec![text(&poisoned_meta), int(now), int(now)],
        );
        db.run("ALTER TABLE ws_channels ADD COLUMN deck_sysroot TEXT", vec![]);
        db.run("ALTER TABLE ws_channels ADD COLUMN deck_generation INTEGER", vec![]);
        db.run("ALTER TABLE ws_channels ADD COLUMN deck_do_name TEXT", vec![]);
        db.run(
            "CREATE TABLE IF NOT EXISTS ws_channel_writers (\
             channel TEXT NOT NULL, uid INTEGER NOT NULL, username TEXT NOT NULL, \
             PRIMARY KEY (channel, uid))",
            vec![],
        );
        // Pre-upgrade row with poisoned `meta_json` and NULL dedicated columns MUST NOT route!
        assert!(
            authorize_present_deck_read(&db, "/srv/present/legacy/deck.pdf", &guest)
                .unwrap()
                .is_none()
        );
        assert!(
            authorize_present_deck_read(&db, "/srv/present/legacy/deck.pdf", &bob)
                .unwrap()
                .is_none()
        );
        // Partial NULL or mismatched `deck_do_name` dedicated columns also never route.
        db.run(
            "UPDATE ws_channels SET deck_sysroot=?, deck_generation=1, deck_do_name=NULL WHERE name='legacy'",
            vec![text(sr_id)],
        );
        assert!(
            authorize_present_deck_read(&db, "/srv/present/legacy/deck.pdf", &guest)
                .unwrap()
                .is_none()
        );
        db.run(
            "UPDATE ws_channels SET deck_do_name='sysroot:wrong' WHERE name='legacy'",
            vec![],
        );
        assert!(
            authorize_present_deck_read(&db, "/srv/present/legacy/deck.pdf", &guest)
                .unwrap()
                .is_none()
        );

        // Insert active `public` present channel with verified server-managed columns.
        db.run(
            "INSERT INTO ws_channels(name,owner_uid,owner_name,access,kind,meta_json,state_json,created_at,updated_at,deck_sysroot,deck_generation,deck_do_name) \
             VALUES('talk',1001,'alice','public','present',?,'{}',?,?,?,1,?)",
            vec![text(&bound_str), int(now), int(now), text(sr_id), text(&do_name)],
        );
        // Guest reads public deck strictly read-only with single-room namespace.
        let (g_auth, g_gen) =
            authorize_present_deck_read(&db, "/srv/present/talk/deck.pdf", &guest)
                .unwrap()
                .unwrap();
        assert!(g_auth.read_only && g_auth.credential.is_none());
        assert_eq!(g_auth.uid, GUEST);
        assert_eq!(g_auth.sysroot_id, sr_id);
        assert_eq!(g_auth.generation, "hexgen-1");
        assert_eq!(g_auth.ns, "present-deck:talk");
        assert_eq!(g_gen, 1);

        // H16: Unmembered `root` (uid==0) is ALWAYS squashed to GUEST when `authorize_sysroot`
        // fails — as ordinary viewer, as DB writer, AND as channel owner (even on private room).
        let (r_auth, _) =
            authorize_present_deck_read(&db, "/srv/present/talk/deck.pdf", &root)
                .unwrap()
                .unwrap();
        assert_eq!(r_auth.uid, GUEST);
        assert_eq!(r_auth.gid, GUEST);
        assert!(!r_auth.groups.contains(&0));
        assert!(r_auth.groups.contains(&CLOUD_USERS_GID));

        db.run(
            "INSERT INTO ws_channel_writers(channel,uid,username) VALUES('talk',0,'root')",
            vec![],
        );
        for access in ["public", "authenticated", "private"] {
            db.run(
                "UPDATE ws_channels SET access=? WHERE name='talk'",
                vec![text(access)],
            );
            let (rw_auth, _) =
                authorize_present_deck_read(&db, "/srv/present/talk/deck.pdf", &root)
                    .unwrap()
                    .unwrap();
            assert_eq!(rw_auth.uid, GUEST, "writer uid 0 must be squashed on {access}");
            assert_eq!(rw_auth.gid, GUEST);
            assert!(!rw_auth.groups.contains(&0));
        }
        db.run(
            "DELETE FROM ws_channel_writers WHERE channel='talk' AND uid=0",
            vec![],
        );
        db.run(
            "UPDATE ws_channels SET owner_uid=0, owner_name='root', access='private' WHERE name='talk'",
            vec![],
        );
        let (ro_owner_auth, _) =
            authorize_present_deck_read(&db, "/srv/present/talk/deck.pdf", &root)
                .unwrap()
                .unwrap();
        assert_eq!(ro_owner_auth.uid, GUEST, "unmembered owner uid 0 must be squashed");
        assert_eq!(ro_owner_auth.gid, GUEST);
        assert!(!ro_owner_auth.groups.contains(&0));
        db.run(
            "UPDATE ws_channels SET owner_uid=1001, owner_name='alice', access='public' WHERE name='talk'",
            vec![],
        );

        // Non-deck sibling path never routes to secondary DO.
        assert!(
            authorize_present_deck_read(&db, "/srv/present/talk/notes.txt", &guest)
                .unwrap()
                .is_none()
        );

        // `authenticated` blocks guest with EACCES, allows signed-in Bob with CLOUD_USERS_GID.
        db.run("UPDATE ws_channels SET access='authenticated' WHERE name='talk'", vec![]);
        assert_eq!(
            authorize_present_deck_read(&db, "/srv/present/talk/deck.slides.md", &guest)
                .unwrap_err(),
            abi::Errno::EACCES
        );
        let (b_auth, _) =
            authorize_present_deck_read(&db, "/srv/present/talk/deck.slides.md", &bob)
                .unwrap()
                .unwrap();
        assert!(b_auth.read_only && b_auth.uid == 1002 && b_auth.groups.contains(&CLOUD_USERS_GID));

        // `private` blocks guest, Bob, and unmembered root with EACCES.
        db.run("UPDATE ws_channels SET access='private' WHERE name='talk'", vec![]);
        for denied in [&guest, &bob, &root] {
            assert_eq!(
                authorize_present_deck_read(&db, "/srv/present/talk/deck.pdf", denied).unwrap_err(),
                abi::Errno::EACCES
            );
        }

        // Retiring and recreating the claim (`gen 1 -> 2`) invalidates old channel binding.
        db.run("UPDATE ws_channels SET access='public' WHERE name='talk'", vec![]);
        crate::cloudfs_claims::retire_claim(&mut db, sr_id, now + 1).unwrap();
        assert!(
            authorize_present_deck_read(&db, "/srv/present/talk/deck.pdf", &guest)
                .unwrap()
                .is_none()
        );
        let c2 = crate::cloudfs_claims::allocate_or_recreate_claim(
            &mut db,
            "org:personal-1001",
            "ns:personal-1001:default",
            "live",
            &do_name,
            1001,
        )
        .unwrap();
        assert_eq!(c2.generation, 2);
        assert!(
            authorize_present_deck_read(&db, "/srv/present/talk/deck.pdf", &guest)
                .unwrap()
                .is_none()
        );

        // Channel delete immediately stops routing.
        db.run("DELETE FROM ws_channels WHERE name='talk'", vec![]);
        assert!(
            authorize_present_deck_read(&db, "/srv/present/talk/deck.pdf", &guest)
                .unwrap()
                .is_none()
        );
    }
}
