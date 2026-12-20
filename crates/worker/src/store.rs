use crate::db::{self, transact};
use crate::{api, auth, dev};
use os_core::permissions::{EXEC, GUEST, GUEST_HOME, Node, READ, Store, User, is_guest_id};
use std::cell::Cell;
use std::collections::BTreeSet;
use worker::*;

/// The R2 object that marks the bucket as managed by an authority, so that a lost authority is
/// noticed instead of silently starting over with an empty filesystem.
const MARKER: &str = "system/os-authority-v2";

/// Standard Linux `users` group GID granted to every authenticated (non-guest) Cloud account.
pub(crate) const USERS_GID: u32 = 100;

/// Age after which orphaned `/srv/present/<room>` directories (whose channel is gone) are reaped.
const SRV_PRESENT_STALE_SECS: u64 = 24 * 60 * 60;

/// Archived outgoing encrypted PQC key backup row retained in `user_pqc_prior_keys` until all
/// required volume rotation handoffs for `kem_kid_hex` settle (B2). Contains strictly
/// server-at-rest-AEAD-sealed client `WrappedKeySlot` JSON blobs — zero plaintext seeds.
#[derive(Clone, Debug, PartialEq, Eq, serde::Deserialize)]
pub(crate) struct UserPqcPriorKey {
    pub uid: u32,
    pub key_version: u32,
    pub ml_kem_1024_pk_b64: String,
    pub ml_dsa_87_pk_b64: String,
    pub pw_wrapped_at_rest: Option<String>,
    pub recovery_wrapped_at_rest: Option<String>,
    pub kem_kid_hex: String,
    pub dsa_kid_hex: String,
    #[serde(deserialize_with = "db::exact_u64")]
    pub rotated_at: u64,
}

const USER_PQC_PRIOR_KEYS_TABLE: &str = "CREATE TABLE IF NOT EXISTS user_pqc_prior_keys(\
    uid INTEGER NOT NULL, \
    key_version INTEGER NOT NULL, \
    ml_kem_1024_pk_b64 TEXT NOT NULL, \
    ml_dsa_87_pk_b64 TEXT NOT NULL, \
    pw_wrapped_at_rest TEXT, \
    recovery_wrapped_at_rest TEXT, \
    kem_kid_hex TEXT NOT NULL, \
    dsa_kid_hex TEXT NOT NULL, \
    rotated_at INTEGER NOT NULL, \
    PRIMARY KEY(uid, key_version))";

const USER_PQC_PRIOR_KEYS_COLS: &str = "uid, key_version, ml_kem_1024_pk_b64, ml_dsa_87_pk_b64, \
    pw_wrapped_at_rest, recovery_wrapped_at_rest, kem_kid_hex, dsa_kid_hex, \
    CAST(rotated_at AS TEXT) rotated_at";

fn has_user_pqc_prior_keys_table(db: &db::Db) -> bool {
    !db.rows::<serde_json::Value>(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='user_pqc_prior_keys' LIMIT 1",
        vec![],
    )
    .is_empty()
}

/// Idempotently ensure `user_pqc_prior_keys` exists in the primary `OsAuthority` SQLite database.
pub(crate) fn ensure_user_pqc_prior_keys_table(db: &mut db::Db) {
    db.run(USER_PQC_PRIOR_KEYS_TABLE, vec![]);
}

/// Archive an outgoing encrypted key backup slot inside the same transaction as identity rotation,
/// BEFORE overwriting `user_pqc_keys.pw_wrapped_at_rest` / `recovery_wrapped_at_rest`.
pub(crate) fn archive_user_pqc_prior_key(db: &mut db::Db, row: &UserPqcPriorKey) {
    ensure_user_pqc_prior_keys_table(db);
    db.run(
        "INSERT OR REPLACE INTO user_pqc_prior_keys(\
            uid, key_version, ml_kem_1024_pk_b64, ml_dsa_87_pk_b64, \
            pw_wrapped_at_rest, recovery_wrapped_at_rest, kem_kid_hex, dsa_kid_hex, rotated_at\
         ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)",
        vec![
            db::int(row.uid),
            db::int(row.key_version),
            db::text(&row.ml_kem_1024_pk_b64),
            db::text(&row.ml_dsa_87_pk_b64),
            row.pw_wrapped_at_rest.as_deref().into(),
            row.recovery_wrapped_at_rest.as_deref().into(),
            db::text(&row.kem_kid_hex),
            db::text(&row.dsa_kid_hex),
            db::int(row.rotated_at),
        ],
    );
}

/// Return all archived prior encrypted key backup slots for `uid`, newest `key_version` first.
pub(crate) fn list_user_pqc_prior_keys(db: &db::Db, uid: u32) -> Vec<UserPqcPriorKey> {
    if !has_user_pqc_prior_keys_table(db) {
        return Vec::new();
    }
    db.rows::<UserPqcPriorKey>(
        &format!(
            "SELECT {USER_PQC_PRIOR_KEYS_COLS} FROM user_pqc_prior_keys \
             WHERE uid = ? ORDER BY key_version DESC"
        ),
        vec![db::int(uid)],
    )
}

/// Look up one archived prior encrypted key backup slot strictly owned by `uid`.
pub(crate) fn get_user_pqc_prior_key(
    db: &db::Db,
    uid: u32,
    key_version: u32,
) -> Option<UserPqcPriorKey> {
    if !has_user_pqc_prior_keys_table(db) {
        return None;
    }
    db.rows::<UserPqcPriorKey>(
        &format!(
            "SELECT {USER_PQC_PRIOR_KEYS_COLS} FROM user_pqc_prior_keys \
             WHERE uid = ? AND key_version = ?"
        ),
        vec![db::int(uid), db::int(key_version)],
    )
    .pop()
}

/// Delete one archived prior encrypted key backup slot for `(uid, key_version)`.
/// Returns `true` when a row existed and was removed.
pub(crate) fn delete_user_pqc_prior_key(db: &mut db::Db, uid: u32, key_version: u32) -> bool {
    if !has_user_pqc_prior_keys_table(db) {
        return false;
    }
    let existed = get_user_pqc_prior_key(db, uid, key_version).is_some();
    if existed {
        db.run(
            "DELETE FROM user_pqc_prior_keys WHERE uid = ? AND key_version = ?",
            vec![db::int(uid), db::int(key_version)],
        );
    }
    existed
}

fn ensure_srv_and_groups(db: &mut db::Db) {
    if db.group("users").is_none() {
        db.set_group("users", USERS_GID);
    }
    if db.node("/srv").is_none() {
        db.set_node("/srv", &Node::directory(0, 0, 0o755));
    }
    if db.node("/srv/present").is_none() {
        db.set_node("/srv/present", &Node::directory(0, 0, 0o1777));
    }
}

fn prune_stale_srv_present(db: &mut db::Db, now: u64) {
    use kernel::Fs;
    // H7: Authoritative `ws_channels` room bindings live strictly on the primary `filesystem`
    // control-plane DO. On secondary `cloudfs` DOs the local `ws_channels` table is empty, so
    // skip pruning there to avoid deleting active >24h presentation decks.
    if db.meta("sysroot_id").is_some() {
        return;
    }
    let Some(root) = db.node("/srv/present") else {
        return;
    };
    if !root.directory {
        return;
    }
    for (dir_path, node) in db.children("/srv/present") {
        let Some(room) = dir_path.strip_prefix("/srv/present/") else {
            continue;
        };
        if room.is_empty() || room.contains('/') {
            continue;
        }
        let mtime = db.times(node.ino).mtime.0;
        if now.saturating_sub(mtime) < SRV_PRESENT_STALE_SECS {
            continue;
        }
        // Keep active rooms untouched; only reap orphaned staged trees whose channel is gone.
        #[derive(serde::Deserialize)]
        struct Row {
            #[serde(rename = "name")]
            _name: String,
        }
        let active = !db
            .rows::<Row>(
                "SELECT name FROM ws_channels WHERE name = ?",
                vec![db::text(room)],
            )
            .is_empty();
        if active {
            continue;
        }
        if node.directory {
            for (child_path, _) in db.children(&dir_path) {
                db.delete_node(&child_path);
            }
        }
        db.delete_node(&dir_path);
    }
}

fn initialize_secondary_tree(db: &mut db::Db) {
    if db.persisted_node("/").is_none() {
        let writers = crate::tenancy::ORG_WRITER_GID;
        for (path, gid, mode) in [
            ("/", writers, 0o775),
            ("/home", writers, 0o775),
            ("/workspace", writers, 0o775),
            ("/tmp", 0, 0o1777),
            ("/etc", 0, 0o755),
            ("/var", 0, 0o755),
        ] {
            db.set_node(path, &Node::directory(0, gid, mode));
        }
    }
    dev::ensure(db);
    ensure_srv_and_groups(db);
}

fn read_max_retired_generation(db: &db::Db) -> u64 {
    if db
        .rows::<serde_json::Value>(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='sysroot_generation_fence' LIMIT 1",
            vec![],
        )
        .is_empty()
    {
        return 0;
    }
    #[derive(serde::Deserialize)]
    struct Row {
        #[serde(deserialize_with = "db::exact_u64")]
        n: u64,
    }
    db.rows::<Row>(
        "SELECT CAST(max_retired_generation AS TEXT) n FROM sysroot_generation_fence WHERE singleton = 1",
        vec![],
    )
    .pop()
    .map(|r| r.n)
    .unwrap_or(0)
}

fn ensure_generation_fence_table(db: &mut db::Db) {
    db.run(
        "CREATE TABLE IF NOT EXISTS sysroot_generation_fence(singleton INTEGER PRIMARY KEY CHECK(singleton = 1), max_retired_generation INTEGER NOT NULL DEFAULT 0)",
        vec![],
    );
}

fn save_max_retired_generation(db: &mut db::Db, retired: u64) {
    ensure_generation_fence_table(db);
    db.run(
        "INSERT INTO sysroot_generation_fence(singleton, max_retired_generation) VALUES(1, ?1) \
         ON CONFLICT(singleton) DO UPDATE SET max_retired_generation = MAX(max_retired_generation, excluded.max_retired_generation)",
        vec![db::int(retired)],
    );
}

/// Active monotonic `cloudfs` claim generation stored inside the secondary DO (`None` if unset).
pub(crate) fn active_claim_generation(db: &db::Db) -> Option<u64> {
    db.meta("sysroot_claim_generation")
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&g| g >= 1)
}

fn ensure_cred_sync_seq_table(db: &mut db::Db) {
    db.run(
        "CREATE TABLE IF NOT EXISTS vfs_cred_sync_seq(\
            claim_generation INTEGER PRIMARY KEY, \
            max_event_seq INTEGER NOT NULL DEFAULT 0\
         )",
        vec![],
    );
}

fn read_max_cred_sync_seq(db: &db::Db, claim_generation: u64) -> u64 {
    if db
        .rows::<serde_json::Value>(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='vfs_cred_sync_seq' LIMIT 1",
            vec![],
        )
        .is_empty()
    {
        return 0;
    }
    #[derive(serde::Deserialize)]
    struct Row {
        #[serde(deserialize_with = "db::exact_u64")]
        n: u64,
    }
    db.rows::<Row>(
        "SELECT CAST(max_event_seq AS TEXT) n FROM vfs_cred_sync_seq WHERE claim_generation = ?",
        vec![db::int(claim_generation)],
    )
    .pop()
    .map(|r| r.n)
    .unwrap_or(0)
}

fn save_max_cred_sync_seq(db: &mut db::Db, claim_generation: u64, event_seq: u64) {
    if event_seq == 0 {
        return;
    }
    ensure_cred_sync_seq_table(db);
    db.run(
        "INSERT INTO vfs_cred_sync_seq(claim_generation, max_event_seq) VALUES(?1, ?2) \
         ON CONFLICT(claim_generation) DO UPDATE \
         SET max_event_seq = MAX(max_event_seq, excluded.max_event_seq)",
        vec![db::int(claim_generation), db::int(event_seq)],
    );
}

/// Apply one primary-to-secondary `inherit-opens` fan-out event guarded by monotonic `event_seq`
/// and durable `vfs_revoked_tokens` tombstones (H6). Stale/duplicate `inherit` events with
/// `event_seq <= max_event_seq` NEVER recreate a grant for `new_hash`, while `revoke_old` remains
/// monotone-safe and is still applied.
#[allow(clippy::too_many_arguments)]
pub(crate) fn apply_secondary_cred_inherit(
    db: &mut db::Db,
    sysroot_id: &str,
    ns: &str,
    old_hash: &str,
    new_hash: &str,
    revoke_old: bool,
    claim_generation: u64,
    event_seq: u64,
) -> bool {
    if db.meta("sysroot_id").as_deref() != Some(sysroot_id) {
        return false;
    }
    if claim_generation == 0
        || active_claim_generation(db) != Some(claim_generation)
        || read_max_retired_generation(db) >= claim_generation
    {
        return false;
    }
    let stale_seq = event_seq > 0 && event_seq <= read_max_cred_sync_seq(db, claim_generation);
    if !stale_seq {
        db.inherit_cloud_opens_secondary_for_gen(ns, old_hash, new_hash, claim_generation);
    }
    if revoke_old {
        db.revoke_cloud_opens_scoped(old_hash, ns, claim_generation);
    }
    if event_seq > 0 && !stale_seq {
        save_max_cred_sync_seq(db, claim_generation, event_seq);
    }
    !stale_seq || revoke_old
}

/// Apply one primary-to-secondary `revoke-token` fan-out event (H6). Revocation is monotone and
/// idempotent: even if delivered out of order (`event_seq <= max_event_seq`), it ALWAYS removes
/// matching grants, records durable tombstones in `vfs_revoked_tokens`, and advances
/// `max_event_seq` via `MAX(...)` so any subsequent delayed `inherit` with lower `event_seq` is
/// ignored.
pub(crate) fn apply_secondary_cred_revoke(
    db: &mut db::Db,
    sysroot_id: &str,
    hashes: &[String],
    ns: &str,
    claim_generation: u64,
    event_seq: u64,
) -> bool {
    if db.meta("sysroot_id").as_deref() != Some(sysroot_id) {
        return false;
    }
    if claim_generation == 0
        || active_claim_generation(db) != Some(claim_generation)
        || read_max_retired_generation(db) >= claim_generation
    {
        return false;
    }
    for hash in hashes {
        db.revoke_cloud_opens_scoped(hash, ns, claim_generation);
    }
    if event_seq > 0 {
        save_max_cred_sync_seq(db, claim_generation, event_seq);
    }
    true
}

fn fence_secondary(
    db: &mut db::Db,
    id: &str,
    generation: &str,
    claim_generation: Option<u64>,
    deleting: bool,
) -> std::result::Result<(), abi::Errno> {
    if id == abi::sysroot::DEFAULT_SYSROOT_ID
        || db.meta("sysroot_id").as_deref() != Some(id)
        || !crate::tenancy::valid_generation(generation)
    {
        return Err(abi::Errno::ESTALE);
    }
    ensure_generation_fence_table(db);
    let max_retired = read_max_retired_generation(db);
    let prev_claim_gen = db
        .meta("sysroot_claim_generation")
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&g| g >= 1);
    let previous = db.meta("sysroot_generation");
    let Some(cg) = claim_generation.filter(|&g| g >= 1) else {
        return Err(abi::Errno::ESTALE);
    };
    if cg <= max_retired {
        return if deleting {
            Ok(())
        } else {
            Err(abi::Errno::ESTALE)
        };
    }
    if !db
        .rows::<serde_json::Value>(
            "SELECT 1 FROM sysroot_tombstones WHERE generation=?",
            vec![db::text(generation)],
        )
        .is_empty()
    {
        return if deleting {
            Ok(())
        } else {
            Err(abi::Errno::ESTALE)
        };
    }
    if previous.is_some() != prev_claim_gen.is_some() {
        return Err(abi::Errno::ESTALE);
    }
    if let (Some(prev_gen), Some(prev_cg)) = (previous.as_deref(), prev_claim_gen) {
        if deleting {
            if prev_gen != generation || prev_cg != cg {
                return Err(abi::Errno::ESTALE);
            }
        } else if prev_gen == generation {
            return if prev_cg == cg {
                Ok(())
            } else {
                // Reusing the same hex generation token with a different numeric claim generation
                // is invalid (would otherwise wipe and self-tombstone `generation`).
                Err(abi::Errno::ESTALE)
            };
        } else if cg <= prev_cg {
            // Different hex token claiming an equal or lower numeric generation cannot replace live state.
            return Err(abi::Errno::ESTALE);
        }
    }
    // A secondary authority has its own SQLite database. Keep only the GC queue,
    // retired generation tombstones, monotonic generation fence, and SQLite's row-id allocator.
    db.run(
        "INSERT OR IGNORE INTO garbage SELECT key FROM vfs_extents",
        vec![],
    );
    db.run(
        "INSERT OR IGNORE INTO garbage SELECT key FROM chunks",
        vec![],
    );
    let tables = crate::storage_do::strings(
        db,
        "SELECT name v FROM sqlite_master WHERE type='table' AND name NOT GLOB 'sqlite_*' AND name NOT GLOB '_cf_*' AND name NOT GLOB '__miniflare_*' AND name NOT IN ('garbage','sysroot_tombstones','sysroot_generation_fence')",
        vec![],
    );
    for table in tables {
        db.run(
            &format!("DELETE FROM \"{}\"", table.replace('"', "\"\"")),
            vec![],
        );
    }
    db.set_meta("schema", db::SCHEMA_VERSION);
    db.set_meta("sysroot_id", id);
    db.set_meta(crate::cloudfs::FS_ID_KEY, &auth::random_token());
    if let Some(retired) = previous.as_deref().or(deleting.then_some(generation)) {
        db.run(
            "INSERT OR IGNORE INTO sysroot_tombstones VALUES(?)",
            vec![db::text(retired)],
        );
        db.discard(&format!("vfs/{id}/{retired}/"));
    }
    if deleting {
        save_max_retired_generation(db, prev_claim_gen.unwrap_or(cg));
    } else {
        let retired_floor = prev_claim_gen
            .unwrap_or(0)
            .max(cg.saturating_sub(1));
        if retired_floor > 0 {
            save_max_retired_generation(db, retired_floor);
        }
        db.set_meta("sysroot_generation", generation);
        db.set_meta("sysroot_claim_generation", &cg.to_string());
        initialize_secondary_tree(db);
    }
    Ok(())
}

fn queue_purge_page(db: &mut db::Db, prefix: &str, keys: &[String]) {
    let live = db
        .meta("sysroot_generation")
        .map(|g| format!("{prefix}{g}/"));
    for key in keys {
        if key != prefix
            && key.starts_with(prefix)
            && !live.as_ref().is_some_and(|p| key.starts_with(p))
        {
            db.discard(key);
        }
    }
}

/// Check again inside the filesystem transaction, after request-body or network awaits,
/// validating the random generation token, monotonic numeric claim generation, retirement fences,
/// and secondary revoked-token tombstones.
pub(crate) fn current_generation_with_claim(
    db: &db::Db,
    grant: Option<&crate::tenancy::AuthorizedSysroot>,
    expected_claim_gen: Option<u64>,
) -> std::result::Result<(), abi::Errno> {
    if let Some(id) = db.meta("sysroot_id") {
        let Some(g) = grant.filter(|g| {
            id != abi::sysroot::DEFAULT_SYSROOT_ID
                && g.sysroot_id == id
                && Some(g.generation.as_str()) == db.meta("sysroot_generation").as_deref()
        }) else {
            return Err(abi::Errno::ESTALE);
        };
        let stored_cg = db
            .meta("sysroot_claim_generation")
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|&g| g >= 1);
        let effective_cg = match (stored_cg, expected_claim_gen) {
            (Some(s), Some(e)) if s == e => e,
            _ => return Err(abi::Errno::ESTALE),
        };
        if read_max_retired_generation(db) >= effective_cg {
            return Err(abi::Errno::ESTALE);
        }
        if !db
            .rows::<serde_json::Value>(
                "SELECT 1 FROM sysroot_tombstones WHERE generation=? LIMIT 1",
                vec![db::text(&g.generation)],
            )
            .is_empty()
        {
            return Err(abi::Errno::ESTALE);
        }
        if let Some(cred) = g.credential.as_ref()
            && db.is_cloud_token_revoked(&cred.token, &cred.ns, effective_cg)
        {
            return Err(abi::Errno::EACCES);
        }
    } else if grant.is_some() {
        return Err(abi::Errno::EACCES);
    }
    Ok(())
}

/// The one authority over accounts, sessions and the filesystem tree. Every decision is a
/// synchronous SQLite transaction, so requests never wait on each other's network I/O; file
/// bytes go to and from R2 in the Worker, never through here.
#[durable_object]
pub struct OsAuthority {
    state: State,
    env: Env,
    ready: Cell<bool>,
}
impl DurableObject for OsAuthority {
    fn new(state: State, env: Env) -> Self {
        Self {
            state,
            env,
            ready: Cell::new(false),
        }
    }
    async fn fetch(&self, mut req: Request) -> Result<Response> {
        if req.method() == Method::Post
            && matches!(
                req.path().as_str(),
                "/internal/fs/inherit-opens" | "/internal/fs/revoke-token"
            )
        {
            return self.handle_secondary_cred_sync(&mut req).await;
        }
        let raw_sysroot = req
            .headers()
            .get(crate::tenancy::HDR_INTERNAL_SYSROOT)?
            .filter(|s| !s.is_empty());
        if raw_sysroot.as_deref() == Some(abi::sysroot::DEFAULT_SYSROOT_ID) {
            return api::errno_reply(&abi::Errno::EACCES.into()).response();
        }
        let secondary_sysroot = raw_sysroot;
        if let Some(id) = &secondary_sysroot
            && self
                .env
                .durable_object("AUTHORITY")?
                .id_from_name(&os_cloud_iam::tenancy::cloudfs_do_name(id))?
                != self.state.id()
        {
            return api::errno_reply(&abi::Errno::EACCES.into()).response();
        }
        self.ready(secondary_sysroot.as_deref()).await?;
        if req.headers().get("X-OS-Release")?.is_some() {
            crate::system::refresh_staged_default(&self.env).await;
        }
        let is_secondary = secondary_sysroot.is_some();
        if let Some(id) = secondary_sysroot {
            let deleting = req.path() == "/internal/sysroot-purge" && req.method() == Method::Post;
            let header_claim_gen = crate::cloudfs_claims::parse_internal_claim_generation(&req)?;
            let (generation, claim_gen) = if deleting {
                let plan: crate::tenancy::CatalogDelete = req.json().await?;
                if plan.id != id {
                    return api::errno_reply(&abi::Errno::EACCES.into()).response();
                }
                (plan.generation, header_claim_gen)
            } else {
                let Some(grant) =
                    crate::cloudfs::parse_external_auth(&req)?.filter(|g| g.sysroot_id == id)
                else {
                    return api::errno_reply(&abi::Errno::EACCES.into()).response();
                };
                let Some(cg) = header_claim_gen else {
                    return api::errno_reply(&abi::Errno::ESTALE.into()).response();
                };
                (grant.generation, Some(cg))
            };
            let prefix = format!("vfs/{id}/");
            let upload_cleanup = matches!(
                req.path().as_str(),
                "/internal/fs/abandon" | "/internal/fs/commit"
            );
            let (result, cleanup) = transact(&self.state, move |db| {
                let result = fence_secondary(db, &id, &generation, claim_gen, deleting);
                // An already authorized R2 PUT can finish after the purge alarm drained its prefix.
                let cleanup = upload_cleanup
                    && result == Err(abi::Errno::ESTALE)
                    && !db
                        .rows::<serde_json::Value>(
                            "SELECT 1 FROM sysroot_tombstones WHERE generation=?",
                            vec![db::text(&generation)],
                        )
                        .is_empty();
                if cleanup {
                    db.discard(&format!("vfs/{id}/{generation}/"));
                }
                let commit = cleanup || result.is_ok();
                ((result, cleanup), commit)
            })?;
            if cleanup {
                self.state.storage().set_alarm(1000).await?;
            }
            if let Err(e) = result {
                return api::errno_reply(&e.into()).response();
            }
            if deleting {
                // Queue legacy flat objects and generation subtrees. An overlapping retry
                // can observe a recreated sysroot, so recheck its live prefix on each page.
                let bucket = self.env.bucket("FILES")?;
                let mut cursor = None;
                loop {
                    let mut list = bucket.list().prefix(&prefix).delimiter("/").limit(512);
                    if let Some(c) = cursor {
                        list = list.cursor(c);
                    }
                    let page = list.execute().await?;
                    let keys: Vec<_> = page
                        .objects()
                        .iter()
                        .map(|obj| obj.key())
                        .chain(page.delimited_prefixes())
                        .collect();
                    if !keys.is_empty() {
                        let prefix = prefix.clone();
                        transact(&self.state, move |db| {
                            queue_purge_page(db, &prefix, &keys);
                            ((), true)
                        })?;
                    }
                    if !page.truncated() {
                        break;
                    }
                    cursor = Some(
                        page.cursor()
                            .ok_or_else(|| Error::RustError("Missing R2 list cursor".into()))?,
                    );
                }
                self.state.storage().set_alarm(1000).await?;
                return Response::ok("");
            }
        }
        if req.path() == "/internal/present/authorize-deck" && req.method() == Method::Post {
            if is_secondary {
                return api::errno_reply(&abi::Errno::EACCES.into()).response();
            }
            return crate::ws_channels::handle_internal_authorize_present_deck(
                &mut req,
                &self.state,
            )
            .await;
        }
        if req.path() == "/internal/cloud/authorize-sysroot" && req.method() == Method::Post {
            return crate::cloudfs_claims::handle_internal_authorize_sysroot(
                &mut req,
                &self.env,
                &self.state,
            )
            .await;
        }
        if req.path() == "/internal/cloud/authorize-sysroot-job" && req.method() == Method::Post {
            if is_secondary {
                return api::errno_reply(&abi::Errno::EACCES.into()).response();
            }
            return crate::cloudfs_claims::handle_internal_authorize_sysroot_job(
                &mut req,
                &self.state,
            )
            .await;
        }
        if req.path() == "/internal/volumes/members-keys-cookie"
            || req.path().starts_with("/internal/volumes/dek-requests")
        {
            return crate::dek_requests::handle_internal(&mut req, &self.env, &self.state).await;
        }
        if req.path() == "/api/events" {
            return self.listen(&req);
        }
        if req.path() == "/api/ws" || req.path().starts_with("/api/ws/") {
            return crate::ws_channels::handle(&mut req, &self.state).await;
        }
        if req.path() == "/api/varlink/authorize" {
            if is_secondary {
                return api::errno_reply(&abi::Errno::EACCES.into()).response();
            }
            return crate::varlink::handle_authorize(&mut req, &self.env, &self.state).await;
        }
        let maybe_fs_mut = req.method() != Method::Get
            && req.method() != Method::Head
            && req.path().starts_with("/api/fs");
        let reply = api::handle(&mut req, &self.env, &self.state).await?;
        if maybe_fs_mut {
            let _ = transact(&self.state, |db| {
                let (_, bumped) = dev::snd::reconcile_acl_fingerprints_with_dirty(db);
                ((), bumped)
            });
        }
        self.schedule().await?;
        self.broadcast();
        reply.response()
    }
    async fn websocket_message(
        &self,
        ws: WebSocket,
        message: WebSocketIncomingMessage,
    ) -> Result<()> {
        if let WebSocketIncomingMessage::String(text) = message {
            self.ready(None).await?;
            if crate::ws_channels::is_channel_socket(&ws) {
                crate::ws_channels::on_message(&self.state, &ws, &text);
            } else {
                self.heard(&ws, &text);
            }
            self.schedule().await?;
            self.broadcast();
        }
        Ok(())
    }
    async fn websocket_close(&self, ws: WebSocket, _: usize, _: String, _: bool) -> Result<()> {
        if crate::ws_channels::is_channel_socket(&ws) {
            self.ready(None).await?;
            crate::ws_channels::on_close(&self.state, &ws);
        }
        let _ = ws.close(Some(1000), Some("closed"));
        Ok(())
    }
    async fn websocket_error(&self, _: WebSocket, _: Error) -> Result<()> {
        Ok(())
    }
    async fn alarm(&self) -> Result<Response> {
        self.ready(None).await?;
        let is_primary = self
            .env
            .durable_object("AUTHORITY")?
            .id_from_name("filesystem")?
            == self.state.id();
        let now = auth::now();
        let has_fanout_work = transact(&self.state, move |db| {
            let mut fanout_due = false;
            for (kind, id) in db.due(now) {
                match (kind.as_str(), db.file(&id), db.job(&id)) {
                    ("upload", Some(file), _) if file.recording() && file.sha256.is_none() => {
                        api::finish_recording(db, &file)
                    }
                    // A file whose writer went is what it wrote, as one a process that died
                    // was writing — never silently finalize staged or digest-verified uploads (H12).
                    ("upload", Some(file), _)
                        if file.growing() && file.sha256.is_none() && file.base.is_none() =>
                    {
                        db.finish_file(&file.id)
                    }
                    ("upload", Some(file), _) => api::cancel(db, &file),
                    ("job", _, Some(job)) if !job.finished() => {
                        let why = if job.state == "question" {
                            "Cancelled: its question went unanswered for an hour"
                        } else {
                            "Cancelled after waiting a week"
                        };
                        db.add_lines(&id, &[(true, why.into())]);
                        crate::executor::finish(db, &id, "cancelled");
                    }
                    ("device_task", _, _) => db.expire_device_task(&id),
                    ("provider_deadline", _, Some(job)) if !job.finished() => {
                        db.add_lines(
                            &id,
                            &[(true, "Cancelled: provider runtime deadline reached".into())],
                        );
                        crate::executor::finish(db, &id, "cancelled");
                    }
                    // A session not heard from for long watches nothing any more, and once it
                    // keeps no descriptor, its numbers start again.
                    ("watches", _, _) => {
                        db.drop_watches(&id);
                        db.forget_fd_numbers(&id);
                    }
                    // A descriptor not kept for long is closed; what it wrote waits, unfinished,
                    // for a writer to go on with it.
                    ("fd", _, _) => {
                        if let Some((sid, fd)) = id.rsplit_once(' ')
                            && let Ok(fd) = fd.parse()
                        {
                            crate::fds::release(db, sid, fd);
                        }
                        db.clear_expiry(&kind, &id);
                    }
                    // A session ends when it expires, and the pages holding it hear so.
                    ("session", _, _) => {
                        db.delete_session(&id);
                        db.clear_expiry(&kind, &id);
                    }
                    // So does a device: a presentation unturned for long, a sound unkept; its
                    // followers hear so.
                    ("device", _, _) => dev::hangup(db, &id, true),
                    ("vfs_session", _, _) => db.end_cloud_session(&id),
                    ("vfs_upload", _, _) => db.expire_cloud_upload(&id),
                    ("vfs_read", _, _) => db.end_cloud_read(&id),
                    ("credential", _, _) => {
                        let _ = db.expire_credential(&id, now);
                        fanout_due = true;
                    }
                    (k, _, _) if k == crate::cloudfs_claims::FANOUT_EXPIRY_KIND => {
                        fanout_due = true;
                        db.clear_expiry(&kind, &id);
                    }
                    _ => db.clear_expiry(&kind, &id),
                }
            }
            if is_primary && db.meta("sysroot_id").is_none() {
                prune_stale_srv_present(db, now);
            }
            let pending = fanout_due || crate::cloudfs_claims::has_pending_fanout(db, None);
            (pending, true)
        })?;
        if has_fanout_work {
            let _ = crate::creds::drain_secondary_cred_fanout(&self.env, &self.state, None).await;
        }
        let bucket = self.env.bucket("FILES")?;
        loop {
            let mut keys = transact(&self.state, |db| (db.garbage(1000), false))?;
            if keys.is_empty() {
                break;
            }
            // A prefix is forgotten once nothing is listed under it.
            let (prefixes, objects): (Vec<String>, Vec<String>) =
                keys.iter().cloned().partition(|key| key.ends_with('/'));
            let mut doomed = objects;
            for prefix in prefixes {
                let listed = bucket.list().prefix(&prefix).limit(1000).execute().await?;
                if listed.truncated() {
                    keys.retain(|key| *key != prefix);
                }
                doomed.extend(listed.objects().iter().map(|o| o.key()));
            }
            doomed.sort_unstable();
            doomed.dedup();
            for batch in doomed.chunks(1000) {
                bucket.delete_multiple(batch.to_vec()).await?;
            }
            transact(&self.state, move |db| {
                db.forget_garbage(&keys);
                ((), true)
            })?;
        }
        crate::ws_channels::expire_peers(&self.state);
        // Uploads it let expire leave their directories.
        self.broadcast();
        db::take_alarm();
        if let Some(due) = transact(&self.state, |db| (db.next_due(), false))? {
            let delay = (due.saturating_sub(auth::now()) * 1000).max(1000);
            self.state
                .storage()
                .set_alarm(delay.min(i64::MAX as u64) as i64)
                .await?;
        }
        Response::ok("")
    }
}
impl OsAuthority {
    /// A page that listens for changes: a WebSocket, which keeps the session that opened it, so
    /// that it hears only of directories its account may list. Hibernation keeps idle ones free.
    fn listen(&self, req: &Request) -> Result<Response> {
        if !req
            .headers()
            .get("Upgrade")?
            .is_some_and(|upgrade| upgrade.eq_ignore_ascii_case("websocket"))
        {
            return Response::error("Expected a WebSocket", 426);
        }
        let pair = WebSocketPair::new()?;
        self.state.accept_web_socket(&pair.server);
        // A cookie whose session is gone is a guest's, which has nothing to end; each browser
        // signed out is a session all the same (auth::sid), which a driver's news may be for.
        let key = auth::token_key(req);
        let guest = auth::guest_key(req);
        let ns = db::Db::namespace(key.as_deref(), guest.as_deref());
        let route = auth::random_token()[..dev::snd::ROUTE_ID_HEX_LEN].to_string();
        let ns_for_tx = ns.clone();
        let (uid, sid, sync_streams) = transact(&self.state, {
            let key = key.clone();
            move |db| {
                let (_, bumped) = dev::snd::reconcile_acl_fingerprints_with_dirty(db);
                let id = auth::identity_of(db, key.as_deref(), guest.as_deref()).id;
                let sid = auth::sid(db, key.as_deref(), guest.as_deref());
                let uid = Some(id).filter(|id| !is_guest_id(*id));
                let streams = dev::snd::sync_streams_for_socket(
                    db,
                    uid,
                    sid.as_deref(),
                    Some(ns_for_tx.as_str()),
                );
                ((uid, sid, streams), bumped)
            }
        })?;
        pair.server.serialize_attachment(Line {
            session: key.filter(|_| uid.is_some()),
            uid,
            sid,
            ns: Some(ns),
            follows: Vec::new(),
            route: Some(route),
        })?;
        // Always deliver authoritative `sframe_sync` on `/api/events` connect/reconnect so a
        // temporarily disconnected publisher immediately catches any missed `required_key_epoch`.
        let _ = pair.server.send_with_str(
            serde_json::json!({
                "type": "sframe_sync",
                "streams": sync_streams,
            })
            .to_string(),
        );
        self.broadcast();
        // Do NOT register a static ("ping", "pong") auto-response here: `/api/events` heartbeats
        // must wake `heard()` so every `pong` reconciles `acl_fingerprint` and carries authoritative
        // `sframe_epochs` for live published streams (`/api/ws/channels` answers `"ping"` inline).
        Response::from_websocket(pair.client)
    }
    /// Tell the listening pages what changed in the directories their sessions watch (inotify),
    /// those their accounts may still list, so that they show what others did as it happens; those whose session ended (signed
    /// out elsewhere, a password changed, the account locked or removed, expired) that it did,
    /// once, as their account is a guest's from then on; those following a device that ended,
    /// or its account's, that it did; and those following a presentation whose account started
    /// a live sound, or let a listener speak, that it did, to hear it.
    fn broadcast(&self) {
        let changed = db::take_changes();
        let ended = db::take_ended();
        let removed = db::take_removed();
        let started = db::take_started();
        let told = db::take_told();
        if changed.is_empty()
            && !ended
            && removed.is_empty()
            && started.is_empty()
            && told.is_empty()
        {
            return;
        }
        let sockets: Vec<WebSocket> = self
            .state
            .get_websockets()
            .into_iter()
            .filter(|ws| !crate::ws_channels::is_channel_socket(ws))
            .collect();
        if sockets.is_empty() {
            return;
        }
        self.tell(&sockets, told);
        let lines: Vec<Line> = sockets.iter().map(Line::of).collect();
        let asked: Vec<(Option<String>, Option<String>)> = lines
            .iter()
            .map(|line| (line.session.clone(), line.sid.clone()))
            .collect();
        let visible = transact(&self.state, move |db| {
            let visible: Vec<(bool, Vec<serde_json::Value>)> = asked
                .iter()
                .map(|(key, sid)| {
                    let who = if key.is_some() {
                        auth::identity_of(db, key.as_deref(), None)
                    } else {
                        auth::identity_of(db, None, sid.as_deref())
                    };
                    let gone = ended && key.is_some() && is_guest_id(who.id);
                    let watches = sid
                        .as_deref()
                        .map(|sid| db.watches_of(sid))
                        .unwrap_or_default();
                    let dirs = watches
                        .into_iter()
                        .filter(|(_, path)| changed.contains(path))
                        .map(|(wd, path)| {
                            let mask = if db.access(&who, &path, READ | EXEC).is_ok() {
                                abi::IN_MODIFY
                            } else {
                                abi::IN_IGNORED
                            };
                            serde_json::json!({ "wd": wd, "mask": mask })
                        })
                        .collect();
                    (gone, dirs)
                })
                .collect();
            (visible, false)
        });
        let Ok(visible) = visible else {
            return;
        };
        for ((ws, mut line), (gone, dirs)) in sockets.iter().zip(lines).zip(visible) {
            if gone {
                line.session = None;
                line.uid = None;
                line.keep(ws);
                let _ = ws.send_with_str(serde_json::json!({ "session": "ended" }).to_string());
            }
            let told: Vec<&db::Removed> = removed
                .iter()
                .filter(|device| {
                    line.follows.contains(&device.name)
                        || (!device.replaced && line.uid == Some(device.owner))
                })
                .collect();
            let following = line.follows.len();
            line.follows.retain(|device| {
                !told
                    .iter()
                    .any(|removed| removed.name == *device && !removed.replaced)
            });
            if line.follows.len() != following {
                line.keep(ws);
            }
            for device in told {
                let mut said =
                    serde_json::json!({ "name": device.name, "version": device.version });
                said[if device.replaced { "replaced" } else { "ended" }] = true.into();
                let _ = ws.send_with_str(serde_json::json!({ "device": said }).to_string());
            }
            if !dirs.is_empty() {
                let _ = ws.send_with_str(serde_json::json!({ "inotify": dirs }).to_string());
            }
        }
    }
    /// Send the drivers' news to the pages it is for: an account's, those still signed in as
    /// it (a presenter's, of an ask to speak), or a session's (a listener's, of its answer).
    fn tell(&self, sockets: &[WebSocket], told: Vec<(db::Told, serde_json::Value)>) {
        if told.is_empty() {
            return;
        }
        let lines: Vec<Line> = sockets.iter().map(Line::of).collect();
        for (whom, message) in told {
            for (ws, line) in sockets.iter().zip(&lines) {
                let theirs = match &whom {
                    db::Told::Namespace(ns) => line.ns.as_deref() == Some(ns.as_str()),
                };
                if theirs && ws.send_with_str(message.to_string()).is_err()
                    && message.get("type").and_then(serde_json::Value::as_str)
                        == Some("sframe_acl_changed")
                {
                    let _ = ws.close(Some(1011), Some("sframe_acl_notify_failed"));
                }
            }
        }
    }
    /// What a page says on its OS events line:
    /// - `"ping"` or `{"type": "ping", "seq"?: u64}` to receive an authoritative `pong` with
    ///   reconciled `sframe_epochs` for every live stream published by this socket.
    /// - `{"follow": ["/dev/snd/NAME", ...]}` to track live audio device lifecycle & SFrame metadata.
    /// - `{"type": "sframe_key_req" | "sframe_key_grant" | "sframe_rekey" | "sframe_revoke" | "sframe_sync_req", ...}`
    ///   for authenticated ML-KEM-1024 / ML-DSA-87 RFC 9605 SFrame `0x0005` key distribution and epoch rotation.
    ///
    /// Application-level rooms/presentations use `/api/ws/channels`.
    fn heard(&self, from: &WebSocket, text: &str) {
        if text == "ping" {
            self.handle_heartbeat_ping(from, None);
            return;
        }
        if text.len() > dev::snd::SFRAME_EVENT_MAX_BYTES {
            return;
        }
        let Ok(val) = serde_json::from_str::<serde_json::Value>(text) else {
            return;
        };
        if let Some(follow_val) = val.get("follow") {
            if text.len() > 8192 {
                return;
            }
            let Ok(names) = serde_json::from_value::<Vec<String>>(follow_val.clone()) else {
                return;
            };
            self.handle_follow(from, names);
            return;
        }
        let seq = val.get("seq").and_then(serde_json::Value::as_u64);
        match val.get("type").and_then(serde_json::Value::as_str) {
            Some("ping") => self.handle_heartbeat_ping(from, seq),
            Some("sframe_key_req") => self.handle_sframe_key_req(from, &val),
            Some("sframe_key_grant") => self.handle_sframe_key_grant(from, &val),
            Some("sframe_rekey") => self.handle_sframe_rekey(from, &val),
            Some("sframe_revoke") => self.handle_sframe_revoke(from, &val),
            Some("sframe_sync_req") => self.handle_sframe_sync_req(from, seq),
            _ => {}
        }
    }
    fn line_identity(db: &mut db::Db, line: &Line) -> os_core::permissions::Identity {
        if line.session.is_some() {
            auth::identity_of(db, line.session.as_deref(), None)
        } else {
            auth::identity_of(db, None, line.sid.as_deref())
        }
    }
    fn line_subject(line: &Line, uid: u32, route: &str) -> dev::snd::SFrameSubject {
        let session = line
            .session
            .as_deref()
            .or(line.sid.as_deref())
            .map(dev::snd::subject_session_tag);
        dev::snd::SFrameSubject {
            uid,
            session,
            route: route.to_string(),
        }
    }
    fn ensure_route(from: &WebSocket, line: &mut Line) -> String {
        match line.route.clone() {
            Some(existing) if existing.len() == dev::snd::ROUTE_ID_HEX_LEN => existing,
            _ => {
                let fresh = auth::random_token()[..dev::snd::ROUTE_ID_HEX_LEN].to_string();
                line.route = Some(fresh.clone());
                line.keep(from);
                fresh
            }
        }
    }
    fn handle_heartbeat_ping(&self, from: &WebSocket, seq: Option<u64>) {
        let line = Line::of(from);
        let sess = line.session.clone();
        let sid = line.sid.clone();
        let ns = line.ns.clone();
        let epochs = transact(&self.state, move |db| {
            let probe = Line {
                session: sess,
                sid: sid.clone(),
                ..Line::default()
            };
            let who = Self::line_identity(db, &probe);
            let uid = Some(who.id).filter(|id| !is_guest_id(*id));
            dev::snd::reconcile_heartbeat_epochs(db, uid, sid.as_deref(), ns.as_deref())
        });
        if let Ok(epochs) = epochs {
            let _ = from.send_with_str(dev::snd::build_heartbeat_pong(epochs, seq).to_string());
        }
    }
    fn handle_sframe_sync_req(&self, from: &WebSocket, seq: Option<u64>) {
        let line = Line::of(from);
        let sess = line.session.clone();
        let sid = line.sid.clone();
        let ns = line.ns.clone();
        let streams = transact(&self.state, move |db| {
            let (_, bumped) = dev::snd::reconcile_acl_fingerprints_with_dirty(db);
            let probe = Line {
                session: sess,
                sid: sid.clone(),
                ..Line::default()
            };
            let who = Self::line_identity(db, &probe);
            let uid = Some(who.id).filter(|id| !is_guest_id(*id));
            let streams =
                dev::snd::sync_streams_for_socket(db, uid, sid.as_deref(), ns.as_deref());
            (streams, bumped)
        });
        if let Ok(streams) = streams {
            let mut reply = serde_json::json!({
                "type": "sframe_sync",
                "streams": streams,
            });
            if let Some(seq) = seq {
                reply["seq"] = serde_json::json!(seq);
            }
            let _ = from.send_with_str(reply.to_string());
        }
    }
    fn event_sockets(&self) -> Vec<WebSocket> {
        self.state
            .get_websockets()
            .into_iter()
            .filter(|ws| !crate::ws_channels::is_channel_socket(ws))
            .collect()
    }
    fn handle_follow(&self, from: &WebSocket, names: Vec<String>) {
        let reply = |ws: &WebSocket, message: serde_json::Value| {
            let _ = ws.send_with_str(message.to_string());
        };
        let mut line = Line::of(from);
        let route_id = Self::ensure_route(from, &mut line);
        let key = line.session.clone();
        let sid = line.sid.clone();
        let asked: Vec<String> = names.into_iter().take(FOLLOWS_MAX).collect();
        let followed = transact(&self.state, move |db| {
            let (_, bumped) = dev::snd::reconcile_acl_fingerprints_with_dirty(db);
            let probe = Line {
                session: key,
                sid,
                ..Line::default()
            };
            let who = Self::line_identity(db, &probe);
            let subject = Self::line_subject(&probe, who.id, &route_id);
            let followed: Vec<_> = asked
                .into_iter()
                .map(|name| {
                    let info = dev::followed(db, &who, &name).and_then(|device| {
                        if dev::snd::is_subject_revoked(&device, &subject, None) {
                            Err(format!("{name}: Listener subject has been revoked"))
                        } else {
                            Ok((dev::version(&device), dev::snd::sframe_meta(&device)))
                        }
                    });
                    (name, info)
                })
                .collect();
            (followed, bumped)
        });
        let Ok(followed) = followed else {
            return;
        };
        line.follows.clear();
        for (name, device) in followed {
            match device {
                Ok((version, sframe)) => {
                    let mut entry = serde_json::json!({ "name": name, "version": version });
                    if let Some(meta) = sframe {
                        entry["sframe"] = serde_json::json!(meta);
                    }
                    reply(from, serde_json::json!({ "followed": entry }));
                    line.follows.push(name);
                }
                Err(error) => reply(
                    from,
                    serde_json::json!({ "device": { "name": name, "error": error } }),
                ),
            }
        }
        line.keep(from);
    }
    fn handle_sframe_key_req(&self, from: &WebSocket, val: &serde_json::Value) {
        let req = match dev::snd::validate_sframe_key_req(val) {
            Ok(req) => req,
            Err(err) => {
                let _ = from.send_with_str(
                    serde_json::json!({
                        "type": "sframe_key_denied",
                        "stream_id": val.get("stream_id").and_then(serde_json::Value::as_str),
                        "listener_id": val.get("listener_id").and_then(serde_json::Value::as_str),
                        "error": err.to_string(),
                    })
                    .to_string(),
                );
                return;
            }
        };
        let mut line = Line::of(from);
        let route_id = Self::ensure_route(from, &mut line);
        let req_for_tx = req.clone();
        let line_session = line.session.clone();
        let line_sid = line.sid.clone();
        let route_for_tx = route_id.clone();
        let authorized = transact(&self.state, move |db| {
            let (_, bumped) = dev::snd::reconcile_acl_fingerprints_with_dirty(db);
            let probe = Line {
                session: line_session,
                sid: line_sid,
                ..Line::default()
            };
            let who = Self::line_identity(db, &probe);
            let subject = Self::line_subject(&probe, who.id, &route_for_tx);
            let res = dev::snd::authorize_key_req_for_subject(db, &who, &req_for_tx, Some(&subject))
                .map(|authz| (authz, subject));
            (res, bumped)
        });
        let (authz, subject) = match authorized {
            Ok(Ok(pair)) => pair,
            Ok(Err(error)) => {
                let _ = from.send_with_str(
                    serde_json::json!({
                        "type": "sframe_key_denied",
                        "stream_id": req.stream_id,
                        "listener_id": req.listener_id,
                        "error": error,
                    })
                    .to_string(),
                );
                return;
            }
            Err(_) => return,
        };
        // Strip/ignore any untrusted client subject claims and stamp authoritative server-verified
        // `subject_uid`, `subject_session`, and `subject_route`.
        let envelope = dev::snd::build_relayed_key_req(&req, &authz, &subject).to_string();
        for ws in self.event_sockets() {
            let peer = Line::of(&ws);
            if dev::snd::is_publisher_socket(
                &authz.device,
                peer.uid,
                peer.sid.as_deref(),
                peer.ns.as_deref(),
            ) {
                let _ = ws.send_with_str(&envelope);
            }
        }
    }
    fn handle_sframe_key_grant(&self, from: &WebSocket, val: &serde_json::Value) {
        enum GrantCheck {
            Ok {
                device: String,
                meta: dev::snd::SFrameMeta,
            },
            StaleEpoch {
                device: String,
                meta: dev::snd::SFrameMeta,
                instance_id: Option<String>,
                error: String,
            },
        }
        let Ok(grant) = dev::snd::validate_sframe_key_grant(val) else {
            return;
        };
        let pub_line = Line::of(from);
        let stream_id = grant.stream_id.clone();
        let req_instance_id = grant.stream_instance_id.clone();
        let grant_epoch = grant.key_epoch;
        let pub_session = pub_line.session.clone();
        let pub_uid = pub_line.uid;
        let pub_sid = pub_line.sid.clone();
        let pub_ns = pub_line.ns.clone();
        let verified = transact(&self.state, move |db| {
            let (_, bumped) = dev::snd::reconcile_acl_fingerprints_with_dirty(db);
            let probe = Line {
                session: pub_session,
                sid: pub_sid.clone(),
                ..Line::default()
            };
            let pub_who = Self::line_identity(db, &probe);
            if is_guest_id(pub_who.id) || Some(pub_who.id) != pub_uid {
                return (None, bumped);
            }
            let out = dev::snd::find_live_by_stream(db, &stream_id).and_then(|device| {
                if !dev::snd::is_publisher_socket(
                    &device,
                    Some(pub_who.id),
                    pub_sid.as_deref(),
                    pub_ns.as_deref(),
                ) {
                    return None;
                }
                let instance_id = dev::snd::media_stream_instance_id(&device);
                if let Some(ref want) = req_instance_id
                    && instance_id.as_deref() != Some(want.as_str())
                {
                    return None;
                }
                let meta = dev::snd::sframe_meta(&device)?;
                match dev::snd::validate_grant_epoch(&meta, grant_epoch) {
                    Ok(()) => Some(GrantCheck::Ok {
                        device: device.name,
                        meta,
                    }),
                    Err(err) => Some(GrantCheck::StaleEpoch {
                        device: device.name,
                        meta,
                        instance_id,
                        error: err.to_string(),
                    }),
                }
            });
            (out, bumped)
        });
        let (dev_name, meta) = match verified {
            Ok(Some(GrantCheck::Ok { device, meta })) => (device, meta),
            Ok(Some(GrantCheck::StaleEpoch {
                device,
                meta,
                instance_id,
                error,
            })) => {
                let _ = from.send_with_str(
                    serde_json::json!({
                        "type": "sframe_acl_changed",
                        "device": device,
                        "stream_id": meta.stream_id,
                        "stream_instance_id": instance_id,
                        "key_epoch": meta.key_epoch,
                        "required_key_epoch": meta.required_key_epoch,
                        "error": error,
                    })
                    .to_string(),
                );
                return;
            }
            _ => return,
        };
        let targets: Vec<(WebSocket, Line)> = self
            .event_sockets()
            .into_iter()
            .filter_map(|ws| {
                let line = Line::of(&ws);
                (line.route.as_deref() == Some(grant.route_id.as_str())).then_some((ws, line))
            })
            .collect();
        if targets.is_empty() {
            return;
        }
        let check_lines: Vec<(Option<String>, Option<String>, String)> = targets
            .iter()
            .map(|(_, l)| {
                (
                    l.session.clone(),
                    l.sid.clone(),
                    l.route.clone().unwrap_or_default(),
                )
            })
            .collect();
        let dev_for_tx = dev_name.clone();
        let grant_lid = grant.listener_id.clone();
        let still_allowed = transact(&self.state, move |db| {
            let results: Vec<(bool, dev::snd::SFrameSubject)> = check_lines
                .iter()
                .map(|(sess, sid, route)| {
                    let probe = Line {
                        session: sess.clone(),
                        sid: sid.clone(),
                        ..Line::default()
                    };
                    let who = Self::line_identity(db, &probe);
                    let subject = Self::line_subject(&probe, who.id, route);
                    let ok = dev::followed(db, &who, &dev_for_tx).is_ok_and(|device| {
                        !dev::snd::is_subject_revoked(&device, &subject, Some(&grant_lid))
                    });
                    (ok, subject)
                })
                .collect();
            (results, false)
        });
        let Ok(still_allowed) = still_allowed else {
            return;
        };
        let payload = serde_json::json!({
            "type": "sframe_key_grant",
            "sframe_suite": dev::snd::SFRAME_SUITE_AES_256_GCM_SHA512_128,
            "stream_id": meta.stream_id,
            "listener_id": grant.listener_id,
            "key_epoch": grant.key_epoch,
            "kid": grant.kid,
            "req_nonce_b64": grant.req_nonce_b64,
            "kem_ct_b64": grant.kem_ct_b64,
            "wrap_iv_b64": grant.wrap_iv_b64,
            "wrapped_key_b64": grant.wrapped_key_b64,
            "sig_b64": grant.sig_b64,
        })
        .to_string();
        for ((ws, mut line), (allowed, subject)) in targets.into_iter().zip(still_allowed) {
            if allowed {
                let _ = ws.send_with_str(&payload);
            } else {
                let before = line.follows.len();
                line.follows.retain(|d| d != &dev_name);
                if line.follows.len() != before {
                    line.keep(&ws);
                }
                let _ = ws.send_with_str(
                    serde_json::json!({
                        "type": "sframe_revoked",
                        "device": dev_name,
                        "stream_id": meta.stream_id,
                        "listener_id": grant.listener_id,
                        "subject_uid": subject.uid,
                        "subject_session": subject.session,
                        "subject_route": subject.route,
                    })
                    .to_string(),
                );
            }
        }
    }
    fn handle_sframe_rekey(&self, from: &WebSocket, val: &serde_json::Value) {
        enum RekeyOutcome {
            Updated {
                device: db::Device,
                meta: dev::snd::SFrameMeta,
                instance_id: Option<String>,
            },
            Rejected {
                device: String,
                meta: dev::snd::SFrameMeta,
                instance_id: Option<String>,
                error: String,
            },
        }
        let Ok(rekey) = dev::snd::validate_sframe_rekey(val) else {
            return;
        };
        let pub_line = Line::of(from);
        let stream_id = rekey.stream_id.clone();
        let req_instance_id = rekey.stream_instance_id.clone();
        let new_epoch = rekey.key_epoch;
        let pub_session = pub_line.session.clone();
        let pub_uid = pub_line.uid;
        let pub_sid = pub_line.sid.clone();
        let pub_ns = pub_line.ns.clone();
        let rotated = transact(&self.state, move |db| {
            let (_, bumped) = dev::snd::reconcile_acl_fingerprints_with_dirty(db);
            let probe = Line {
                session: pub_session,
                sid: pub_sid.clone(),
                ..Line::default()
            };
            let pub_who = Self::line_identity(db, &probe);
            if is_guest_id(pub_who.id) || Some(pub_who.id) != pub_uid {
                return (None, bumped);
            }
            let res = dev::snd::find_live_by_stream(db, &stream_id).and_then(|device| {
                if !dev::snd::is_publisher_socket(
                    &device,
                    Some(pub_who.id),
                    pub_sid.as_deref(),
                    pub_ns.as_deref(),
                ) {
                    return None;
                }
                let current = dev::snd::sframe_meta(&device)?;
                let instance_id = dev::snd::media_stream_instance_id(&device);
                if let Some(ref want) = req_instance_id
                    && instance_id.as_deref() != Some(want.as_str())
                {
                    return Some(RekeyOutcome::Rejected {
                        device: device.name,
                        meta: current,
                        instance_id,
                        error: "stream_instance_id mismatch: stream was replaced".into(),
                    });
                }
                match dev::snd::update_key_epoch(db, &device.name, new_epoch) {
                    Ok(updated) => Some(RekeyOutcome::Updated {
                        device,
                        meta: updated,
                        instance_id,
                    }),
                    Err(err) => Some(RekeyOutcome::Rejected {
                        device: device.name,
                        meta: current,
                        instance_id,
                        error: err.to_string(),
                    }),
                }
            });
            let commit = bumped || matches!(res, Some(RekeyOutcome::Updated { .. }));
            (res, commit)
        });
        let (pub_device, updated, instance_id) = match rotated {
            Ok(Some(RekeyOutcome::Updated {
                device,
                meta,
                instance_id,
            })) => (device, meta, instance_id),
            Ok(Some(RekeyOutcome::Rejected {
                device,
                meta,
                instance_id,
                error,
            })) => {
                let _ = from.send_with_str(
                    serde_json::json!({
                        "type": "sframe_rekey_ack",
                        "ok": false,
                        "device": device,
                        "stream_id": meta.stream_id,
                        "stream_instance_id": instance_id,
                        "key_epoch": meta.key_epoch,
                        "required_key_epoch": meta.required_key_epoch,
                        "error": error,
                    })
                    .to_string(),
                );
                return;
            }
            _ => return,
        };
        let dev_name = pub_device.name.clone();
        let ack_msg = serde_json::json!({
            "type": "sframe_rekey_ack",
            "ok": true,
            "device": dev_name,
            "stream_id": updated.stream_id,
            "stream_instance_id": instance_id,
            "key_epoch": updated.key_epoch,
            "required_key_epoch": updated.required_key_epoch,
        })
        .to_string();
        let all_sockets = self.event_sockets();
        let mut acked_sender = false;
        let mut followers: Vec<(WebSocket, Line)> = Vec::new();
        for ws in all_sockets {
            let line = Line::of(&ws);
            if dev::snd::is_publisher_socket(
                &pub_device,
                line.uid,
                line.sid.as_deref(),
                line.ns.as_deref(),
            ) {
                let _ = ws.send_with_str(&ack_msg);
                if line.route.is_some() && line.route == pub_line.route {
                    acked_sender = true;
                }
            }
            if line.follows.contains(&dev_name) {
                followers.push((ws, line));
            }
        }
        if !acked_sender {
            let _ = from.send_with_str(&ack_msg);
        }
        if followers.is_empty() {
            return;
        }
        let check_lines: Vec<(Option<String>, Option<String>, String)> = followers
            .iter()
            .map(|(_, l)| {
                (
                    l.session.clone(),
                    l.sid.clone(),
                    l.route.clone().unwrap_or_default(),
                )
            })
            .collect();
        let dev_for_tx = dev_name.clone();
        let allowed_flags = transact(&self.state, move |db| {
            let results: Vec<(bool, dev::snd::SFrameSubject)> = check_lines
                .iter()
                .map(|(sess, sid, route)| {
                    let probe = Line {
                        session: sess.clone(),
                        sid: sid.clone(),
                        ..Line::default()
                    };
                    let who = Self::line_identity(db, &probe);
                    let subject = Self::line_subject(&probe, who.id, route);
                    let ok = dev::followed(db, &who, &dev_for_tx).is_ok_and(|device| {
                        !dev::snd::is_subject_revoked(&device, &subject, None)
                    });
                    (ok, subject)
                })
                .collect();
            (results, false)
        });
        let Ok(allowed_flags) = allowed_flags else {
            return;
        };
        let rekey_msg = serde_json::json!({
            "type": "sframe_rekey",
            "device": dev_name,
            "stream_id": updated.stream_id,
            "stream_instance_id": instance_id,
            "key_epoch": updated.key_epoch,
            "required_key_epoch": updated.required_key_epoch,
            "reason": rekey.reason,
        })
        .to_string();
        for ((ws, mut line), (allowed, subject)) in followers.into_iter().zip(allowed_flags) {
            if allowed {
                let _ = ws.send_with_str(&rekey_msg);
            } else {
                line.follows.retain(|d| d != &dev_name);
                line.keep(&ws);
                let _ = ws.send_with_str(
                    serde_json::json!({
                        "type": "sframe_revoked",
                        "device": dev_name,
                        "stream_id": updated.stream_id,
                        "subject_uid": subject.uid,
                        "subject_session": subject.session,
                        "subject_route": subject.route,
                    })
                    .to_string(),
                );
            }
        }
    }
    fn handle_sframe_revoke(&self, from: &WebSocket, val: &serde_json::Value) {
        enum RevokeOutcome {
            Saved {
                device: String,
                meta: dev::snd::SFrameMeta,
                instance_id: Option<String>,
            },
            Rejected {
                device: String,
                meta: dev::snd::SFrameMeta,
                instance_id: Option<String>,
                error: String,
            },
        }
        let req_id = val
            .get("req_id")
            .and_then(serde_json::Value::as_u64)
            .filter(|&id| id > 0 && id < (1u64 << 53));
        let send_ack = |mut payload: serde_json::Value| {
            if let Some(id) = req_id {
                payload["req_id"] = serde_json::json!(id);
            }
            let _ = from.send_with_str(payload.to_string());
        };
        let revoke = match dev::snd::validate_sframe_revoke(val) {
            Ok(revoke) if revoke.subject.has_authoritative_subject() => revoke,
            Ok(_) => {
                send_ack(serde_json::json!({
                    "type": "sframe_revoke_ack",
                    "ok": false,
                    "stream_id": val.get("stream_id").and_then(serde_json::Value::as_str),
                    "error": "sframe_revoke requires an authoritative subject identifier (subject_uid, subject_session, or subject_route)",
                }));
                return;
            }
            Err(err) => {
                send_ack(serde_json::json!({
                    "type": "sframe_revoke_ack",
                    "ok": false,
                    "stream_id": val.get("stream_id").and_then(serde_json::Value::as_str),
                    "error": err.to_string(),
                }));
                return;
            }
        };
        let pub_line = Line::of(from);
        let stream_id = revoke.stream_id.clone();
        let req_instance_id = revoke.stream_instance_id.clone();
        let rule = revoke.subject.clone();
        let pub_session = pub_line.session.clone();
        let pub_uid = pub_line.uid;
        let pub_sid = pub_line.sid.clone();
        let pub_ns = pub_line.ns.clone();
        let saved = transact(&self.state, move |db| {
            let (_, bumped) = dev::snd::reconcile_acl_fingerprints_with_dirty(db);
            let probe = Line {
                session: pub_session,
                sid: pub_sid.clone(),
                ..Line::default()
            };
            let pub_who = Self::line_identity(db, &probe);
            if is_guest_id(pub_who.id) || Some(pub_who.id) != pub_uid {
                return (None, bumped);
            }
            let out = dev::snd::find_live_by_stream(db, &stream_id).and_then(|device| {
                if !dev::snd::is_publisher_socket(
                    &device,
                    Some(pub_who.id),
                    pub_sid.as_deref(),
                    pub_ns.as_deref(),
                ) {
                    return None;
                }
                let current = dev::snd::sframe_meta(&device)?;
                let instance_id = dev::snd::media_stream_instance_id(&device);
                if let Some(ref want) = req_instance_id
                    && instance_id.as_deref() != Some(want.as_str())
                {
                    return Some(RevokeOutcome::Rejected {
                        device: device.name,
                        meta: current,
                        instance_id,
                        error: "stream_instance_id mismatch: stream was replaced".into(),
                    });
                }
                match dev::snd::revoke_subject(db, &device.name, rule.clone()) {
                    Ok(updated) => Some(RevokeOutcome::Saved {
                        device: device.name,
                        meta: updated,
                        instance_id,
                    }),
                    Err(err) => Some(RevokeOutcome::Rejected {
                        device: device.name,
                        meta: current,
                        instance_id,
                        error: err.to_string(),
                    }),
                }
            });
            let commit = bumped || matches!(out, Some(RevokeOutcome::Saved { .. }));
            (out, commit)
        });
        let (dev_name, updated, instance_id) = match saved {
            Ok(Some(RevokeOutcome::Saved {
                device,
                meta,
                instance_id,
            })) => (device, meta, instance_id),
            Ok(Some(RevokeOutcome::Rejected {
                device,
                meta,
                instance_id,
                error,
            })) => {
                send_ack(serde_json::json!({
                    "type": "sframe_revoke_ack",
                    "ok": false,
                    "device": device,
                    "stream_id": meta.stream_id,
                    "stream_instance_id": instance_id,
                    "key_epoch": meta.key_epoch,
                    "required_key_epoch": meta.required_key_epoch,
                    "error": error,
                }));
                return;
            }
            _ => return,
        };
        send_ack(serde_json::json!({
            "type": "sframe_revoke_ack",
            "ok": true,
            "device": dev_name,
            "stream_id": updated.stream_id,
            "stream_instance_id": instance_id,
            "key_epoch": updated.key_epoch,
            "required_key_epoch": updated.required_key_epoch,
        }));
        let sockets: Vec<(WebSocket, Line)> = self
            .event_sockets()
            .into_iter()
            .map(|ws| {
                let line = Line::of(&ws);
                (ws, line)
            })
            .collect();
        let check_lines: Vec<(Option<String>, Option<String>, String)> = sockets
            .iter()
            .map(|(_, l)| {
                (
                    l.session.clone(),
                    l.sid.clone(),
                    l.route.clone().unwrap_or_default(),
                )
            })
            .collect();
        let rule_for_tx = revoke.subject.clone();
        let matched = transact(&self.state, move |db| {
            let results: Vec<(bool, dev::snd::SFrameSubject)> = check_lines
                .iter()
                .map(|(sess, sid, route)| {
                    let probe = Line {
                        session: sess.clone(),
                        sid: sid.clone(),
                        ..Line::default()
                    };
                    let who = Self::line_identity(db, &probe);
                    let subject = Self::line_subject(&probe, who.id, route);
                    let hit = dev::snd::revocation_matches(&rule_for_tx, &subject, None);
                    (hit, subject)
                })
                .collect();
            (results, false)
        });
        let Ok(matched) = matched else {
            return;
        };
        for ((ws, mut line), (hit, subject)) in sockets.into_iter().zip(matched) {
            if !hit {
                continue;
            }
            let was_following = line.follows.contains(&dev_name);
            let same_publisher_socket = line.route.is_some() && line.route == pub_line.route;
            if same_publisher_socket && !was_following {
                continue;
            }
            if was_following {
                line.follows.retain(|d| d != &dev_name);
                line.keep(&ws);
            }
            let _ = ws.send_with_str(
                serde_json::json!({
                    "type": "sframe_revoked",
                    "device": dev_name,
                    "stream_id": updated.stream_id,
                    "listener_id": revoke.subject.listener_id,
                    "subject_uid": subject.uid,
                    "subject_session": subject.session,
                    "subject_route": subject.route,
                })
                .to_string(),
            );
        }
    }
    /// Handle primary-to-secondary `vfs_open_grants` synchronization (`/internal/fs/inherit-opens`
    /// and `/internal/fs/revoke-token`) WITHOUT calling `self.ready(None)` so an uninitialized or
    /// already-purged secondary DO never bootstraps a primary filesystem tree.
    async fn handle_secondary_cred_sync(&self, req: &mut Request) -> Result<Response> {
        let path = req.path();
        let raw = req.text().await?;
        let sql = self.state.storage().sql();
        db::create(&sql)?;
        if path == "/internal/fs/inherit-opens" {
            #[derive(serde::Deserialize)]
            struct InheritReq {
                sysroot_id: String,
                ns: String,
                old_hash: String,
                new_hash: String,
                #[serde(default)]
                revoke_old: bool,
                #[serde(default)]
                claim_generation: u64,
                #[serde(default)]
                event_seq: u64,
            }
            let Ok(asked) = serde_json::from_str::<InheritReq>(&raw) else {
                return api::errno_reply(&abi::Errno::EINVAL.into()).response();
            };
            if asked.sysroot_id == abi::sysroot::DEFAULT_SYSROOT_ID
                || self
                    .env
                    .durable_object("AUTHORITY")?
                    .id_from_name(&os_cloud_iam::tenancy::cloudfs_do_name(&asked.sysroot_id))?
                    != self.state.id()
            {
                return api::errno_reply(&abi::Errno::EACCES.into()).response();
            }
            transact(&self.state, move |db| {
                let changed = apply_secondary_cred_inherit(
                    db,
                    &asked.sysroot_id,
                    &asked.ns,
                    &asked.old_hash,
                    &asked.new_hash,
                    asked.revoke_old,
                    asked.claim_generation,
                    asked.event_seq,
                );
                ((), changed)
            })?;
            self.schedule().await?;
            return Response::ok("");
        }
        #[derive(serde::Deserialize)]
        struct RevokeReq {
            sysroot_id: String,
            hashes: Vec<String>,
            #[serde(default)]
            ns: String,
            #[serde(default)]
            claim_generation: u64,
            #[serde(default)]
            event_seq: u64,
        }
        let Ok(asked) = serde_json::from_str::<RevokeReq>(&raw) else {
            return api::errno_reply(&abi::Errno::EINVAL.into()).response();
        };
        if asked.sysroot_id == abi::sysroot::DEFAULT_SYSROOT_ID
            || self
                .env
                .durable_object("AUTHORITY")?
                .id_from_name(&os_cloud_iam::tenancy::cloudfs_do_name(&asked.sysroot_id))?
                != self.state.id()
        {
            return api::errno_reply(&abi::Errno::EACCES.into()).response();
        }
        transact(&self.state, move |db| {
            let changed = apply_secondary_cred_revoke(
                db,
                &asked.sysroot_id,
                &asked.hashes,
                &asked.ns,
                asked.claim_generation,
                asked.event_seq,
            );
            ((), changed)
        })?;
        self.schedule().await?;
        Response::ok("")
    }
    /// Run the alarm soon if a transaction left garbage or a deadline; it reschedules itself.
    async fn schedule(&self) -> Result<()> {
        if db::take_alarm() {
            self.state.storage().set_alarm(1000).await?;
        }
        Ok(())
    }
    async fn ready(&self, secondary_sysroot: Option<&str>) -> Result<()> {
        if self.ready.get() {
            return Ok(());
        }
        crate::system::configure(&self.env).await?;
        let sql = self.state.storage().sql();
        db::create(&sql)?;
        crate::cloudfs_claims::schema(&sql)?;
        crate::dek_requests::schema(&sql)?;
        let is_secondary = secondary_sysroot.is_some()
            || transact(&self.state, |db| (db.meta("sysroot_id").is_some(), false))?;
        if is_secondary {
            let sr_owned = secondary_sysroot.map(str::to_owned);
            transact(&self.state, move |db| {
                let mut dirty = false;
                if let Some(sr_id) = sr_owned {
                    db.set_meta("schema", db::SCHEMA_VERSION);
                    db.set_meta("sysroot_id", &sr_id);
                    db.run("DELETE FROM meta WHERE k='bootstrap_pending'", vec![]);
                    dirty = true;
                }
                if db.persisted_node("/").is_some() {
                    dev::ensure(db);
                    ensure_srv_and_groups(db);
                    dirty = true;
                }
                ((), dirty)
            })?;
            self.ready.set(true);
            return Ok(());
        }
        if transact(&self.state, |db| {
            (db.meta("bootstrap_pending").is_some(), false)
        })? {
            self.initialize().await?;
        }
        // /dev and /srv/present are there from the start, for storage made before they were too.
        transact(&self.state, |db| {
            dev::ensure(db);
            ensure_srv_and_groups(db);
            ensure_user_pqc_prior_keys_table(db);
            crate::sys::ensure(db);
            ((), true)
        })?;
        // /usr is the build's: its binaries' sizes, as its manifest says.
        let sizes = self.manifest().await;
        let size = |content: &str| {
            crate::usr::asset(content)
                .and_then(|asset| sizes[asset].as_u64())
                .unwrap_or(0)
        };
        crate::usr::mount(
            os_vfs::imagefs::BuildAssetSizes {
                coreutils: size(crate::usr::COREUTILS),
                utilities: size(crate::usr::UTILITIES),
                dash: size(crate::usr::DASH),
                supervise: size(crate::usr::SUPERVISE),
                init: size(crate::usr::INIT),
                mountd: size(crate::usr::MOUNTD),
                exportd: size(crate::usr::EXPORTD),
                kubelet: size(crate::usr::KUBELET),
                netd: size(crate::usr::NETD),
            },
            size(crate::usr::OS),
        );
        self.ready.set(true);
        Ok(())
    }
    /// What the build says of /usr's binaries (scripts/build.mjs, `/usr/manifest.json`): each
    /// one's size, by its asset's path; nothing if it says nothing.
    async fn manifest(&self) -> serde_json::Value {
        let fetched = async {
            let request = Request::new(
                &format!("https://assets{}", crate::usr::MANIFEST),
                Method::Get,
            )?;
            let mut response = self.env.assets("ASSETS")?.fetch_request(request).await?;
            response.json::<serde_json::Value>().await
        };
        fetched.await.unwrap_or_default()
    }
    /// Create root, the system groups and the top directories, the first time only.
    async fn initialize(&self) -> Result<()> {
        let bucket = self.env.bucket("FILES")?;
        if bucket.head(MARKER).await?.is_some() {
            return Err(Error::RustError("Permission catalog is missing for an initialized bucket; restore Durable Object storage instead of starting over".into()));
        }
        // Require ADMIN_PASSWORD secret to be configured for one-time /api/cloud-auth/bootstrap-root.
        let _ = self.env.secret("ADMIN_PASSWORD")?.to_string();
        let now = auth::now();
        transact(&self.state, move |db| {
            if db.meta("bootstrap_pending").is_none() || !db.is_empty() {
                return ((), false);
            }
            crate::tenancy::ensure_bootstrap(db);
            db.set_user(
                "root",
                &User {
                    id: 0,
                    group: 0,
                    groups: BTreeSet::from([0]),
                    home: "/root".into(),
                    locked: false,
                    salt: String::new(),
                    hash: String::new(),
                },
            );
            // Root starts in un-bootstrapped keyless state until client-side
            // POST /api/cloud-auth/bootstrap-root enrolls its ML-DSA-87 / ML-KEM-1024 keys.
            db.init_keyless_pqc_user(0, auth::ROOT_USER_ID, now);
            db.run("DELETE FROM meta WHERE k = 'bootstrap_pending'", vec![]);
            // Who is signed out is guest, a real account that cannot sign in, as nobody is on
            // Linux; the accounts guests make are in its group, with homes in /guest, which
            // is shared, sticky as /tmp is.
            db.set_user(
                "guest",
                &User {
                    id: GUEST,
                    group: GUEST,
                    groups: BTreeSet::new(),
                    home: GUEST_HOME.into(),
                    locked: true,
                    salt: String::new(),
                    hash: String::new(),
                },
            );
            for (name, id) in [("root", 0), ("wheel", 27), ("guest", GUEST)] {
                db.set_group(name, id);
            }
            for (path, group, mode) in [
                ("/", 0, 0o755),
                ("/home", 0, 0o755),
                ("/root", 0, 0o750),
                (GUEST_HOME, GUEST, 0o1777),
            ] {
                db.set_node(path, &Node::directory(0, group, mode));
            }
            db.set_meta("schema", db::SCHEMA_VERSION);
            ((), true)
        })?;
        bucket
            .put(
                MARKER,
                "v2: the filesystem's metadata is managed by AUTHORITY; restore its storage if missing"
                    .to_string(),
            )
            .execute()
            .await?;
        Ok(())
    }
}

/// The most devices a page follows: a presentation, its sound and voices.
const FOLLOWS_MAX: usize = 8;

/// What a page's line keeps: the session it was opened with (none for a guest's, or once that
/// session ended), its account then, its session as descriptors are kept (auth::sid, a guest's
/// browser too), and the devices it follows: a presentation, sounds.
#[derive(Default, serde::Serialize, serde::Deserialize)]
struct Line {
    session: Option<String>,
    /// The account the session was, as the line was opened.
    #[serde(default)]
    uid: Option<u32>,
    #[serde(default)]
    sid: Option<String>,
    /// The browser's process namespace, whose processes its tabs host: a signal to one of them
    /// is told on it.
    #[serde(default)]
    ns: Option<String>,
    #[serde(default)]
    follows: Vec<String>,
    /// Opaque 32-hex per-connection tag used to route `sframe_key_grant` back strictly
    /// to the requesting `/api/events` socket without exposing session hashes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    route: Option<String>,
}
impl Line {
    fn of(ws: &WebSocket) -> Self {
        ws.deserialize_attachment::<Line>()
            .ok()
            .flatten()
            .unwrap_or_default()
    }
    fn keep(&self, ws: &WebSocket) {
        let _ = ws.serialize_attachment(self);
    }
}

#[cfg(all(test, unix))]
mod generation_tests {
    use super::*;
    #[test]
    fn purged_cloudfs_generation_cannot_reopen_or_replace_its_successor() {
        let mut db = db::Db::test_authority();
        let id = "sr:test:ns:root";
        let old = "1".repeat(32);
        let new = "2".repeat(32);
        let unseen = "9".repeat(32);
        db.set_meta("sysroot_id", id);
        // Uninitialized secondary DO has no active claim generation (never synthesizes 1).
        assert_eq!(active_claim_generation(&db), None);
        // Zero / missing numeric generation rejected on both non-delete AND delete requests.
        assert_eq!(
            fence_secondary(&mut db, id, &old, None, false),
            Err(abi::Errno::ESTALE)
        );
        assert_eq!(
            fence_secondary(&mut db, id, &old, Some(0), false),
            Err(abi::Errno::ESTALE)
        );
        assert_eq!(
            fence_secondary(&mut db, id, &old, None, true),
            Err(abi::Errno::ESTALE)
        );
        assert_eq!(
            fence_secondary(&mut db, id, &old, Some(0), true),
            Err(abi::Errno::ESTALE)
        );
        fence_secondary(&mut db, id, &old, Some(1), false).unwrap();
        assert_eq!(active_claim_generation(&db), Some(1));
        // Same numeric generation with a DIFFERENT hex token is rejected.
        assert_eq!(
            fence_secondary(&mut db, id, &unseen, Some(1), false),
            Err(abi::Errno::ESTALE)
        );
        // Same hex token with a DIFFERENT (higher) numeric generation is rejected without self-tombstoning.
        assert_eq!(
            fence_secondary(&mut db, id, &old, Some(2), false),
            Err(abi::Errno::ESTALE)
        );
        assert_eq!(active_claim_generation(&db), Some(1));
        assert_eq!(fence_secondary(&mut db, id, &old, Some(1), false), Ok(()));
        // Inconsistent live metadata (generation set without claim_generation or vice versa) fails closed without wiping.
        let mut corrupt = db::Db::test_authority();
        corrupt.set_meta("sysroot_id", id);
        corrupt.set_meta("sysroot_generation", &old);
        corrupt.set_node("/keep", &Node::directory(7, 7, 0o700));
        assert_eq!(
            fence_secondary(&mut corrupt, id, &new, Some(2), false),
            Err(abi::Errno::ESTALE)
        );
        assert_eq!(
            fence_secondary(&mut corrupt, id, &old, Some(1), true),
            Err(abi::Errno::ESTALE)
        );
        assert!(corrupt.node("/keep").is_some());
        let fs = db.meta(crate::cloudfs::FS_ID_KEY).unwrap();
        db.set_node("/secret", &Node::directory(7, 7, 0o700));
        db.run(
            "INSERT INTO vfs_sessions(id,secret,ns,expires,claim_generation) VALUES('session','secret','ns',1000,1)",
            vec![],
        );
        fence_secondary(&mut db, id, &old, Some(1), true).unwrap();
        assert_eq!(read_max_retired_generation(&db), 1);
        assert_ne!(db.meta(crate::cloudfs::FS_ID_KEY).as_ref(), Some(&fs));
        assert!(db.node("/secret").is_none());
        assert!(
            db.rows::<serde_json::Value>("SELECT id FROM vfs_sessions", vec![])
                .is_empty()
        );
        assert!(db.garbage(10).contains(&format!("vfs/{id}/{old}/")));
        assert_eq!(
            fence_secondary(&mut db, id, &old, Some(1), false),
            Err(abi::Errno::ESTALE)
        );
        // Even a brand-new unseen hex token CANNOT replay retired numeric generation 1!
        assert_eq!(
            fence_secondary(&mut db, id, &unseen, Some(1), false),
            Err(abi::Errno::ESTALE)
        );
        fence_secondary(&mut db, id, &new, Some(2), false).unwrap();
        assert_eq!(active_claim_generation(&db), Some(2));
        db.set_node("/new", &Node::directory(7, 7, 0o700));
        fence_secondary(&mut db, id, &old, Some(1), true).unwrap();
        assert!(db.node("/new").is_some() && db.node("/secret").is_none());
        assert_eq!(
            fence_secondary(&mut db, id, &old, Some(1), false),
            Err(abi::Errno::ESTALE)
        );
        let prefix = format!("vfs/{id}/");
        let keys = [
            format!("{prefix}legacy-upload"),
            format!("{prefix}{old}/"),
            format!("{prefix}{new}/"),
        ];
        queue_purge_page(&mut db, &prefix, &keys);
        let garbage = db.garbage(10);
        assert!(garbage.contains(&keys[0]) && garbage.contains(&keys[1]));
        assert!(!garbage.contains(&keys[2]));
        // Skipping directly to generation 4 retires generations 2 and 3 so rollback to 3 fails!
        let successor = "4".repeat(32);
        let skipped = "3".repeat(32);
        fence_secondary(&mut db, id, &successor, Some(4), false).unwrap();
        assert_eq!(read_max_retired_generation(&db), 3);
        assert_eq!(active_claim_generation(&db), Some(4));
        assert!(db.node("/new").is_none());
        assert_eq!(
            fence_secondary(&mut db, id, &new, Some(2), false),
            Err(abi::Errno::ESTALE)
        );
        assert_eq!(
            fence_secondary(&mut db, id, &skipped, Some(3), false),
            Err(abi::Errno::ESTALE)
        );
    }

    #[test]
    fn events_line_hibernation_attachment_stays_compact_with_route_id() {
        let line = Line {
            session: Some("a".repeat(64)),
            uid: Some(1001),
            sid: Some("b".repeat(64)),
            ns: Some("user:1001".into()),
            follows: vec!["/dev/snd/alice".into(), "/dev/snd/bob".into()],
            route: Some("0123456789abcdef0123456789abcdef".into()),
        };
        let encoded = serde_json::to_vec(&line).unwrap();
        assert!(
            encoded.len() < 512,
            "Line hibernation attachment must stay < 512 B, got {} B",
            encoded.len()
        );
        // Legacy attachments without `route` still deserialize cleanly.
        let legacy: Line = serde_json::from_str(r#"{"session":null,"follows":[]}"#).unwrap();
        assert_eq!(legacy.route, None);
    }

    #[test]
    fn secondary_cloudfs_tree_and_fence_populate_dev_byte_devices() {
        let mut db = db::Db::test_authority();
        let id = "sr:test:ns:bdev";
        let gen1 = "a".repeat(32);
        let gen2 = "b".repeat(32);
        db.set_meta("sysroot_id", id);
        fence_secondary(&mut db, id, &gen1, Some(1), false).unwrap();
        for name in ["null", "zero", "full", "random", "urandom"] {
            let path = format!("/dev/{name}");
            let node = db.persisted_node(&path).unwrap_or_else(|| {
                panic!("expected {path} to exist on secondary cloudfs DO");
            });
            assert_eq!(node.rdev.as_deref(), Some(name));
        }
        // Purge and recreate at generation 2 -> `/dev/*` is populated cleanly again.
        fence_secondary(&mut db, id, &gen1, Some(1), true).unwrap();
        assert!(db.persisted_node("/dev/zero").is_none());
        fence_secondary(&mut db, id, &gen2, Some(2), false).unwrap();
        for name in ["zero", "full", "random", "urandom"] {
            let path = format!("/dev/{name}");
            assert_eq!(
                db.persisted_node(&path).and_then(|n| n.rdev),
                Some(name.to_owned())
            );
        }
        // R2-4: `/srv` (0o755) and `/srv/present` (0o1777) are seeded on secondary DOs too,
        // including after purge + recreation so `present` can stage decks on named claims.
        let srv = db
            .persisted_node("/srv")
            .expect("expected /srv on secondary cloudfs DO");
        assert!(srv.directory);
        assert_eq!(srv.mode & 0o7777, 0o755);
        let present = db
            .persisted_node("/srv/present")
            .expect("expected /srv/present on secondary cloudfs DO");
        assert!(present.directory);
        assert_eq!(present.mode & 0o7777, 0o1777);
    }

    #[test]
    fn h7_secondary_alarm_preserves_stale_srv_present_while_primary_prunes_orphans() {
        use kernel::Fs;
        let now = 2_000_000u64;
        let old_mtime = now - SRV_PRESENT_STALE_SECS - 60;

        // Secondary DO: local `ws_channels` is empty, >24h room deck MUST be preserved.
        let mut sec = db::Db::test_authority();
        let sr = "sr:acme:prod:decks";
        sec.set_meta("sysroot_id", sr);
        fence_secondary(&mut sec, sr, &"c".repeat(32), Some(1), false).unwrap();
        let room_dir = "/srv/present/live-room";
        let deck_path = "/srv/present/live-room/deck.pdf";
        sec.set_node(room_dir, &Node::directory(1001, 1001, 0o755));
        let empty = sec.empty(1001, deck_path);
        let deck_node = Node::file(1001, 1001, 0o644, empty, 0);
        sec.set_node(deck_path, &deck_node);
        let dir_ino = sec.node(room_dir).unwrap().ino;
        sec.set_times(dir_ino, None, Some((old_mtime, 0)));

        prune_stale_srv_present(&mut sec, now);
        assert!(
            sec.node(room_dir).is_some() && sec.node(deck_path).is_some(),
            "secondary DO must never delete >24h /srv/present decks against empty local ws_channels"
        );

        // Primary DO: keeps active room in `ws_channels`, prunes orphaned >24h room.
        let mut pri = db::Db::test_authority();
        ensure_srv_and_groups(&mut pri);
        pri.run(
            "CREATE TABLE IF NOT EXISTS ws_channels(name TEXT PRIMARY KEY)",
            vec![],
        );
        pri.run(
            "INSERT INTO ws_channels(name) VALUES('active-room')",
            vec![],
        );
        for room in ["active-room", "orphan-room"] {
            let dir = format!("/srv/present/{room}");
            let file = format!("{dir}/deck.pdf");
            pri.set_node(&dir, &Node::directory(1001, 1001, 0o755));
            let empty = pri.empty(1001, &file);
            let f = Node::file(1001, 1001, 0o644, empty, 0);
            pri.set_node(&file, &f);
            let ino = pri.node(&dir).unwrap().ino;
            pri.set_times(ino, None, Some((old_mtime, 0)));
        }
        prune_stale_srv_present(&mut pri, now);
        assert!(pri.node("/srv/present/active-room/deck.pdf").is_some());
        assert!(pri.node("/srv/present/orphan-room").is_none());
    }

    #[test]
    fn h1_current_generation_with_claim_rejects_mismatch_retired_tombstone_and_revoked_cred() {
        let mut db = db::Db::test_authority();
        let sr = "sr:acme:prod:h1";
        let gen1 = "d".repeat(32);
        let gen2 = "e".repeat(32);
        let tok_hash = auth::token_hash("tok-h1");
        let cred: crate::creds::Credential = serde_json::from_value(serde_json::json!({
            "token": tok_hash,
            "ns": "session.h1",
            "pid": 0,
            "uid": 1001,
            "gid": 1001,
            "groups": "[1001]",
            "umask": 0o022,
            "started": 100,
            "generation": null,
            "cloud_access": 1,
            "placement": serde_json::json!({
                "kind": "browser",
                "instance_id": "inst-1",
                "cgroup": "/user",
                "scope": abi::auth_v2::RemoteScope::full(),
            })
            .to_string(),
            "owner": "inst:inst-1:root",
        }))
        .unwrap();
        let grant = crate::tenancy::AuthorizedSysroot {
            sysroot_id: sr.into(),
            do_name: os_cloud_iam::tenancy::cloudfs_do_name(sr),
            generation: gen2.clone(),
            read_only: false,
            root_squashed: false,
            credential: Some(cred),
            uid: 1001,
            gid: 1001,
            groups: vec![1001],
            ns: "session.h1".into(),
            cloud_uid: Some(1001),
            sa_principal: None,
        };
        // Primary DO must reject secondary grant.
        assert_eq!(
            current_generation_with_claim(&db, Some(&grant), Some(2)),
            Err(abi::Errno::EACCES)
        );
        // Uninitialized secondary DO missing `sysroot_claim_generation` rejects even gen 1.
        let mut uninit = db::Db::test_authority();
        uninit.set_meta("sysroot_id", sr);
        uninit.set_meta("sysroot_generation", &gen2);
        assert_eq!(
            current_generation_with_claim(&uninit, Some(&grant), Some(1)),
            Err(abi::Errno::ESTALE)
        );
        db.set_meta("sysroot_id", sr);
        fence_secondary(&mut db, sr, &gen1, Some(1), false).unwrap();
        fence_secondary(&mut db, sr, &gen2, Some(2), false).unwrap();

        assert_eq!(current_generation_with_claim(&db, Some(&grant), Some(2)), Ok(()));
        assert_eq!(
            current_generation_with_claim(&db, Some(&grant), Some(1)),
            Err(abi::Errno::ESTALE)
        );
        assert_eq!(
            current_generation_with_claim(&db, Some(&grant), None),
            Err(abi::Errno::ESTALE)
        );
        // Revoked token tombstone blocks in-flight grant with EACCES.
        db.record_revoked_cloud_token(&tok_hash, "session.h1", 2, 100);
        assert_eq!(
            current_generation_with_claim(&db, Some(&grant), Some(2)),
            Err(abi::Errno::EACCES)
        );
    }
}
