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
}

fn fence_secondary(
    db: &mut db::Db,
    id: &str,
    generation: &str,
    deleting: bool,
) -> std::result::Result<(), abi::Errno> {
    if id == abi::sysroot::DEFAULT_SYSROOT_ID
        || db.meta("sysroot_id").as_deref() != Some(id)
        || !crate::tenancy::valid_generation(generation)
    {
        return Err(abi::Errno::ESTALE);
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
    let previous = db.meta("sysroot_generation");
    if previous.as_deref() == Some(generation) && !deleting {
        return Ok(());
    }
    if deleting && previous.as_deref().is_some_and(|p| p != generation) {
        return Err(abi::Errno::ESTALE);
    }
    if deleting || previous.is_some() || !generation.starts_with("legacy-") {
        // A secondary authority has its own SQLite database. Keep only the GC queue,
        // retired generations and SQLite's monotonic row-id allocator.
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
            "SELECT name v FROM sqlite_master WHERE type='table' AND name NOT GLOB 'sqlite_*' AND name NOT GLOB '_cf_*' AND name NOT GLOB '__miniflare_*' AND name NOT IN ('garbage','sysroot_tombstones')",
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
    }
    if let Some(retired) = previous.as_deref().or(deleting.then_some(generation)) {
        db.run(
            "INSERT OR IGNORE INTO sysroot_tombstones VALUES(?)",
            vec![db::text(retired)],
        );
        db.discard(&format!("vfs/{id}/{retired}/"));
    }
    if !deleting {
        db.set_meta("sysroot_generation", generation);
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

/// Check again inside the filesystem transaction, after request-body or network awaits.
pub(crate) fn current_generation(
    db: &db::Db,
    grant: Option<&crate::tenancy::AuthorizedSysroot>,
) -> std::result::Result<(), abi::Errno> {
    if let Some(id) = db.meta("sysroot_id")
        && !grant.is_some_and(|g| {
            g.sysroot_id == id
                && Some(g.generation.as_str()) == db.meta("sysroot_generation").as_deref()
        })
    {
        return Err(abi::Errno::ESTALE);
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
        let secondary_sysroot = req
            .headers()
            .get(crate::tenancy::HDR_INTERNAL_SYSROOT)?
            .filter(|s| !s.is_empty() && s != abi::sysroot::DEFAULT_SYSROOT_ID);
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
        if let Some(id) = secondary_sysroot {
            let deleting = req.path() == "/internal/sysroot-purge" && req.method() == Method::Post;
            let generation = if deleting {
                let plan: crate::tenancy::CatalogDelete = req.json().await?;
                if plan.id != id {
                    return api::errno_reply(&abi::Errno::EACCES.into()).response();
                }
                plan.generation
            } else {
                let Some(grant) =
                    crate::cloudfs::parse_external_auth(&req)?.filter(|g| g.sysroot_id == id)
                else {
                    return api::errno_reply(&abi::Errno::EACCES.into()).response();
                };
                grant.generation
            };
            let prefix = format!("vfs/{id}/");
            let upload_cleanup = matches!(
                req.path().as_str(),
                "/internal/fs/abandon" | "/internal/fs/commit"
            );
            let (result, cleanup) = transact(&self.state, move |db| {
                let result = fence_secondary(db, &id, &generation, deleting);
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
        if req.path() == "/api/events" {
            return self.listen(&req);
        }
        if req.path() == "/api/ws" || req.path().starts_with("/api/ws/") {
            return crate::ws_channels::handle(&mut req, &self.state).await;
        }
        let reply = api::handle(&mut req, &self.env, &self.state).await?;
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
        let now = auth::now();
        transact(&self.state, move |db| {
            for (kind, id) in db.due(now) {
                match (kind.as_str(), db.file(&id), db.job(&id)) {
                    ("upload", Some(file), _) if file.recording() => {
                        api::finish_recording(db, &file)
                    }
                    // A file whose writer went is what it wrote, as one a process that died
                    // was writing.
                    ("upload", Some(file), _) if file.growing() => db.finish_file(&file.id),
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
                    ("credential", _, _) => db.expire_credential(&id, now),
                    _ => db.clear_expiry(&kind, &id),
                }
            }
            prune_stale_srv_present(db, now);
            ((), true)
        })?;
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
        let (uid, sid) = transact(&self.state, {
            let key = key.clone();
            move |db| {
                let id = auth::identity_of(db, key.as_deref(), guest.as_deref()).id;
                let sid = auth::sid(db, key.as_deref(), guest.as_deref());
                ((Some(id).filter(|id| !is_guest_id(*id)), sid), false)
            }
        })?;
        pair.server.serialize_attachment(Line {
            session: key.filter(|_| uid.is_some()),
            uid,
            sid,
            ns: Some(ns),
            follows: Vec::new(),
        })?;
        if self.state.get_websocket_auto_response().is_none()
            && let Ok(ping) = worker::worker_sys::WebSocketRequestResponsePair::new("ping", "pong")
        {
            self.state.set_websocket_auto_response(&ping);
        }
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
                if theirs {
                    let _ = ws.send_with_str(message.to_string());
                }
            }
        }
    }
    /// What a page says on its OS events line: currently only `{"follow": ["/dev/snd/NAME", ...]}`
    /// to track live audio device lifecycle. Application-level rooms/presentations use `/api/ws/channels`.
    fn heard(&self, from: &WebSocket, text: &str) {
        #[derive(serde::Deserialize)]
        #[serde(rename_all = "lowercase")]
        enum Said {
            Follow(Vec<String>),
        }
        let reply = |ws: &WebSocket, message: serde_json::Value| {
            let _ = ws.send_with_str(message.to_string());
        };
        if text.len() > 8192 {
            return;
        }
        let Ok(Said::Follow(names)) = serde_json::from_str::<Said>(text) else {
            return;
        };
        let mut line = Line::of(from);
        let key = line.session.clone();
        let asked: Vec<String> = names.into_iter().take(FOLLOWS_MAX).collect();
        let followed = transact(&self.state, move |db| {
            let who = auth::identity(db, key.as_deref());
            let followed: Vec<_> = asked
                .into_iter()
                .map(|name| {
                    let version = dev::followed(db, &who, &name).map(|device| dev::version(&device));
                    (name, version)
                })
                .collect();
            (followed, false)
        });
        let Ok(followed) = followed else {
            return;
        };
        line.follows.clear();
        for (name, device) in followed {
            match device {
                Ok(version) => {
                    reply(
                        from,
                        serde_json::json!({ "followed": { "name": name, "version": version } }),
                    );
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
        db::create(&self.state.storage().sql())?;
        let is_secondary = secondary_sysroot.is_some()
            || transact(&self.state, |db| (db.meta("sysroot_id").is_some(), false))?;
        if is_secondary {
            if let Some(sr_id) = secondary_sysroot {
                let sr_id = sr_id.to_owned();
                transact(&self.state, move |db| {
                    db.set_meta("schema", db::SCHEMA_VERSION);
                    db.set_meta("sysroot_id", &sr_id);
                    db.run("DELETE FROM meta WHERE k='bootstrap_pending'", vec![]);
                    ((), true)
                })?;
            }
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
        db.set_meta("sysroot_id", id);
        fence_secondary(&mut db, id, &old, false).unwrap();
        let fs = db.meta(crate::cloudfs::FS_ID_KEY).unwrap();
        db.set_node("/secret", &Node::directory(7, 7, 0o700));
        db.run(
            "INSERT INTO vfs_sessions VALUES('session','secret','ns',1000)",
            vec![],
        );
        fence_secondary(&mut db, id, &old, true).unwrap();
        assert_ne!(db.meta(crate::cloudfs::FS_ID_KEY).as_ref(), Some(&fs));
        assert!(db.node("/secret").is_none());
        assert!(
            db.rows::<serde_json::Value>("SELECT id FROM vfs_sessions", vec![])
                .is_empty()
        );
        assert!(db.garbage(10).contains(&format!("vfs/{id}/{old}/")));
        assert_eq!(
            fence_secondary(&mut db, id, &old, false),
            Err(abi::Errno::ESTALE)
        );
        fence_secondary(&mut db, id, &new, false).unwrap();
        db.set_node("/new", &Node::directory(7, 7, 0o700));
        fence_secondary(&mut db, id, &old, true).unwrap();
        assert!(db.node("/new").is_some() && db.node("/secret").is_none());
        assert_eq!(
            fence_secondary(&mut db, id, &old, false),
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
        let successor = "3".repeat(32);
        fence_secondary(&mut db, id, &successor, false).unwrap();
        assert!(db.node("/new").is_none());
        assert_eq!(
            fence_secondary(&mut db, id, &new, false),
            Err(abi::Errno::ESTALE)
        );
    }
}
