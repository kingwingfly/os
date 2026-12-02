//! Immutable byte extents. Writes upload once outside the authority, then splice their
//! extent into the inode's current content atomically (including append). Sparse ranges
//! read as zeros. Existing chunk files become extents without copying their bytes.
use crate::{
    api::{self, Reply},
    auth, cloudfs,
    creds::Credential,
    db::{Db, int, text},
};
use abi::{
    Errno,
    fs::*,
    remote_fs::{self as wire, DataOperation, DataRequest},
};
use os_core::{inode, permissions::Node};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use worker::*;
type FsResult<T> = std::result::Result<T, Errno>;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Extent {
    #[serde(deserialize_with = "crate::db::exact_u64")]
    pub start: u64,
    #[serde(deserialize_with = "crate::db::exact_u64")]
    pub length: u64,
    pub key: String,
    #[serde(deserialize_with = "crate::db::exact_u64")]
    pub offset: u64,
    pub source: Option<String>,
}
#[derive(Deserialize)]
struct Upload {
    session: String,
    open: u64,
    credential: String,
    operation: String,
    expires: u64,
}
#[derive(Deserialize)]
struct Read {
    file: String,
}
impl Db {
    pub(crate) fn extents(&self, file: &str) -> Vec<Extent> {
        self.rows(
            "SELECT CAST(start AS TEXT) AS start,CAST(length AS TEXT) AS length,key,CAST(offset AS TEXT) AS offset,source FROM vfs_extents WHERE file = ? ORDER BY vfs_extents.start",
            vec![text(file)],
        )
    }
    fn content(&self, node: &Node) -> FsResult<Vec<Extent>> {
        let Some(id) = node.file.as_deref() else {
            return Ok(Vec::new());
        };
        if crate::system::asset(id).is_some() {
            return Ok(vec![Extent {
                start: 0,
                length: node.size,
                key: id.into(),
                offset: 0,
                source: Some(id.into()),
            }]);
        }
        let file = self.file(id).ok_or(Errno::EIO)?;
        if !file.complete() {
            return Err(Errno::EBUSY);
        }
        if file.chunk_size == 0 {
            return Ok(self.extents(id));
        }
        Ok(self
            .chunks(id)
            .into_iter()
            .map(|c| Extent {
                start: c.idx * file.chunk_size,
                length: file.chunk_len(c.idx),
                key: c.key,
                offset: 0,
                source: Some(id.into()),
            })
            .collect())
    }
    fn replace_content_at(
        &mut self,
        node: &mut Node,
        size: u64,
        extents: Vec<Extent>,
        cred: &Credential,
        now: (u64, u32),
    ) -> FsResult<()> {
        let file = auth::random_token();
        self.run("INSERT INTO files(id,size,chunk_size,state,uploader,target,touched) VALUES(?,?,0,'complete',?,'',?)",vec![text(&file),int(size),int(cred.uid),int(now.0)]);
        for e in extents {
            if e.length > 0 {
                self.run("INSERT INTO vfs_extents(file,start,length,key,offset,source) VALUES(?,?,?,?,?,?)",vec![text(&file),int(e.start),int(e.length),text(&e.key),int(e.offset),e.source.as_deref().into()]);
            }
        }
        node.file = Some(file);
        node.size = size;
        inode::remove_privs(&cred.identity(), node);
        self.update_inode_at(node, now);
        self.set_times_at(node.ino, None, Some(now), now);
        Ok(())
    }
    pub(crate) fn cloud_truncate(
        &mut self,
        node: &mut Node,
        size: u64,
        cred: &Credential,
    ) -> FsResult<()> {
        self.cloud_truncate_at(node, size, cred, auth::clock())
    }
    pub(crate) fn cloud_truncate_at(
        &mut self,
        node: &mut Node,
        size: u64,
        cred: &Credential,
        now: (u64, u32),
    ) -> FsResult<()> {
        if node.directory {
            return Err(Errno::EISDIR);
        }
        if !node.is_file() {
            return Err(Errno::EINVAL);
        }
        if size > FILE_MAX {
            return Err(Errno::EFBIG);
        }
        let extents = self
            .content(node)?
            .into_iter()
            .filter(|e| e.start < size)
            .map(|mut e| {
                e.length = e.length.min(size - e.start);
                e
            })
            .collect();
        self.replace_content_at(node, size, extents, cred, now)
    }
    pub(crate) fn cloud_clone(
        &mut self,
        source: &Node,
        target: &mut Node,
        cred: &Credential,
    ) -> FsResult<()> {
        let now = auth::clock();
        if let Some(id) = source.file.as_deref() {
            if crate::system::asset(id).is_some() {
                target.file = Some(id.into());
                target.size = source.size;
                inode::remove_privs(&cred.identity(), target);
                self.update_inode_at(target, now);
                self.set_times_at(target.ino, None, Some(now), now);
                return Ok(());
            }
            let src_file = self.file(id).ok_or(Errno::EIO)?;
            if !src_file.complete() {
                return Err(Errno::EBUSY);
            }
            if src_file.chunk_size == 0 {
                let file = auth::random_token();
                self.run(
                    "INSERT INTO files(id,size,chunk_size,state,uploader,target,touched) VALUES(?,?,0,'complete',?,'',?)",
                    vec![text(&file), int(source.size), int(cred.uid), int(now.0)],
                );
                self.run(
                    "INSERT INTO vfs_extents(file,start,length,key,offset,source) SELECT ?,start,length,key,offset,source FROM vfs_extents WHERE file = ?",
                    vec![text(&file), text(id)],
                );
                target.file = Some(file);
                target.size = source.size;
                inode::remove_privs(&cred.identity(), target);
                self.update_inode_at(target, now);
                self.set_times_at(target.ino, None, Some(now), now);
                return Ok(());
            }
        }
        let extents = self.content(source)?;
        self.replace_content_at(target, source.size, extents, cred, now)
    }
    pub(crate) fn drop_extents(&mut self, file: &str) {
        let extents = self.extents(file);
        self.run("DELETE FROM vfs_extents WHERE file = ?", vec![text(file)]);
        let mut sources = std::collections::BTreeSet::new();
        for e in extents {
            if let Some(source) = e.source {
                sources.insert(source);
            } else if self
                .rows::<Value>(
                    "SELECT file FROM vfs_extents WHERE key = ? LIMIT 1",
                    vec![text(&e.key)],
                )
                .is_empty()
            {
                self.discard(&e.key);
            }
        }
        for source in sources {
            self.release(Some(source));
        }
    }
    pub(crate) fn expire_cloud_upload(&mut self, id: &str) {
        let deleted = !self
            .rows::<Value>(
                "DELETE FROM vfs_uploads WHERE id = ? RETURNING id",
                vec![text(id)],
            )
            .is_empty();
        if deleted {
            self.discard(&self.cloud_extent_key(id));
        }
        self.clear_expiry("vfs_upload", id);
    }
    pub(crate) fn end_cloud_read(&mut self, id: &str) {
        let reads = self.rows::<Read>(
            "DELETE FROM vfs_reads WHERE id = ? RETURNING file",
            vec![text(id)],
        );
        for r in reads {
            self.release(Some(r.file));
        }
        self.clear_expiry("vfs_read", id);
    }
}
fn regular(node: &Node, open: &OpenRef, write: bool) -> FsResult<()> {
    if if write {
        !open.access.writes()
    } else {
        !open.access.reads()
    } {
        return Err(Errno::EBADF);
    }
    if node.directory {
        return Err(Errno::EISDIR);
    }
    // A device's I/O is its driver's, as MemFs refuses it.
    if !node.is_file() {
        return Err(Errno::ENXIO);
    }
    Ok(())
}
fn prepare(
    db: &mut Db,
    request: &DataRequest,
    instance_id: Option<&str>,
    ext_auth: Option<&crate::tenancy::AuthorizedSysroot>,
) -> FsResult<Value> {
    if request.version != wire::VERSION {
        return Err(Errno::EPROTONOSUPPORT);
    }
    let c = cloudfs::caller(
        db,
        &request.session,
        &request.credential,
        instance_id,
        ext_auth,
    )?;
    let node = c.opened(db, &request.open)?;
    match request.operation {
        DataOperation::Read { offset, length } => {
            regular(&node, &request.open, false)?;
            if offset > FILE_MAX || length > FILE_MAX - offset {
                return Err(Errno::EINVAL);
            }
            if length > wire::DATA_MAX {
                return Err(Errno::E2BIG);
            }
            if db.meta("sysroot_id").is_none()
                && let Some(generated) = db
                    .names(node.ino)
                    .iter()
                    .find_map(|path| crate::sys::generated(db, path))
            {
                let bytes = generated.into_bytes();
                let start = bytes
                    .len()
                    .min(usize::try_from(offset).unwrap_or(usize::MAX));
                let end = bytes
                    .len()
                    .min(usize::try_from(offset.saturating_add(length)).unwrap_or(usize::MAX));
                let slice = &bytes[start..end];
                db.cloud_accessed(node.ino);
                return Ok(json!({
                    "generated": slice,
                    "io": c.io(&request.credential, request.pid, false, slice.len() as u64)?,
                }));
            }
            let length = length.min(node.size.saturating_sub(offset));
            let extents = db.content(&node)?;
            let id = auth::random_token();
            if let Some(file) = node.file {
                db.run(
                    "INSERT INTO vfs_reads(id,file,session) VALUES(?,?,?)",
                    vec![text(&id), text(&file), text(&request.session.id)],
                );
                db.set_expiry("vfs_read", &id, auth::now() + wire::LEASE_SECONDS);
            }
            db.cloud_accessed(node.ino);
            Ok(
                json!({"id":id,"offset":offset,"length":length,"extents":extents,"io":c.io(&request.credential,request.pid,false,length)?}),
            )
        }
        DataOperation::Write { at, length } => {
            if ext_auth.is_none_or(|e| e.read_only) {
                return Err(Errno::EROFS);
            }
            regular(&node, &request.open, true)?;
            cloudfs::unchanged_names(db, node.ino)?;
            if length > wire::DATA_MAX {
                return Err(Errno::E2BIG);
            }
            let offset = match at {
                WriteAt::Offset(offset) => offset,
                WriteAt::End => node.size,
            };
            // Writing nothing changes nothing, at any offset, as MemFs and Linux have it.
            if length == 0 {
                return Ok(json!({
                    "written": Written { offset, len: 0 },
                    "io": c.io(&request.credential, request.pid, true, 0)?,
                }));
            }
            if offset >= FILE_MAX {
                return Err(Errno::EFBIG);
            }
            let id = auth::random_token();
            let expires = auth::now() + wire::LEASE_SECONDS;
            db.run("INSERT INTO vfs_uploads(id,session,open,credential,operation,expires) VALUES(?,?,?,?,?,?)",vec![text(&id),text(&request.session.id),int(request.open.id),text(&auth::token_hash(&request.credential)),text(&json!(request.operation).to_string()),int(expires)]);
            db.set_expiry("vfs_upload", &id, expires);
            Ok(
                json!({"id":id,"key":db.cloud_extent_key(&id),"io":c.io(&request.credential,request.pid,true,length)?}),
            )
        }
    }
}
fn commit(
    db: &mut Db,
    request: &DataRequest,
    id: &str,
    instance_id: Option<&str>,
    key: Option<&str>,
    guest: Option<&str>,
    ext_auth: Option<&crate::tenancy::AuthorizedSysroot>,
) -> FsResult<Value> {
    if request.version != wire::VERSION {
        return Err(Errno::EPROTONOSUPPORT);
    }
    // The default sysroot shares the Authority database. Check its current policy in
    // the same transaction that publishes the extent.
    let current;
    if ext_auth.is_none_or(|e| e.read_only) {
        return Err(Errno::EROFS);
    }
    let ext_auth = if db.meta("sysroot_id").is_none() {
        current = crate::tenancy::authorize_sysroot(
            db,
            abi::sysroot::DEFAULT_SYSROOT_ID,
            Some(&request.credential),
            instance_id,
            key,
            guest,
        )?;
        Some(&current)
    } else {
        ext_auth
    };
    if ext_auth.is_none_or(|e| e.read_only) {
        return Err(Errno::EROFS);
    }
    let c = cloudfs::caller(
        db,
        &request.session,
        &request.credential,
        instance_id,
        ext_auth,
    )?;
    let mut node = c.opened(db, &request.open)?;
    regular(&node, &request.open, true)?;
    cloudfs::unchanged_names(db, node.ino)?;
    let upload = db
        .rows::<Upload>("SELECT * FROM vfs_uploads WHERE id = ?", vec![text(id)])
        .pop()
        .ok_or(Errno::ESTALE)?;
    let operation = serde_json::to_string(&request.operation).map_err(|_| Errno::EIO)?;
    if upload.session != request.session.id
        || upload.open != request.open.id
        || upload.credential != auth::token_hash(&request.credential)
        || upload.operation != operation
    {
        return Err(Errno::EACCES);
    }
    if upload.expires <= auth::now() {
        return Err(Errno::ESTALE);
    }
    let DataOperation::Write { at, length } = request.operation else {
        return Err(Errno::EINVAL);
    };
    let offset = match at {
        WriteAt::Offset(offset) => offset,
        WriteAt::End => node.size,
    };
    if length == 0 {
        db.run("DELETE FROM vfs_uploads WHERE id = ?", vec![text(id)]);
        db.clear_expiry("vfs_upload", id);
        return Ok(json!(Written { offset, len: 0 }));
    }
    if offset >= FILE_MAX {
        return Err(Errno::EFBIG);
    }
    // A write starting before FILE_MAX and extending past it commits only the prefix up to
    // FILE_MAX, including when concurrent appends advance EOF between prepare and commit.
    let written = length.min(FILE_MAX - offset);
    let end = offset + written;
    let mut extents = Vec::new();
    for e in db.content(&node)? {
        let ee = e.start + e.length;
        if ee <= offset || e.start >= end {
            extents.push(e);
            continue;
        }
        if e.start < offset {
            extents.push(Extent {
                length: offset - e.start,
                ..e.clone()
            });
        }
        if ee > end {
            extents.push(Extent {
                start: end,
                length: ee - end,
                offset: e.offset + end - e.start,
                ..e
            });
        }
    }
    extents.push(Extent {
        start: offset,
        length: written,
        key: db.cloud_extent_key(id),
        offset: 0,
        source: None,
    });
    let size = node.size.max(end);
    db.replace_content_at(&mut node, size, extents, c.actor(), auth::clock())?;
    db.run("DELETE FROM vfs_uploads WHERE id = ?", vec![text(id)]);
    db.clear_expiry("vfs_upload", id);
    Ok(json!(Written {
        offset,
        len: written as usize
    }))
}

pub async fn authority(req: &mut Request, state: &State, env: &Env) -> Result<Reply> {
    // These paths are reachable only through the binding. The outer Worker never forwards
    // public /internal requests. A caller cannot assert that an R2 upload succeeded.
    #[derive(Deserialize)]
    struct Asked {
        request: DataRequest,
        id: Option<String>,
    }
    let body = req.text().await?;
    let Ok(asked) = serde_json::from_str::<Asked>(&body) else {
        return Ok(api::errno_reply(&Errno::EINVAL.into()));
    };
    let path = req.path();
    let key = auth::token_key(req);
    let guest = auth::guest_key(req);
    let instance_id = req
        .headers()
        .get("X-OS-Instance")?
        .filter(|s| !s.is_empty());
    let mut ext_auth = cloudfs::parse_external_auth(req)?;
    crate::db::transact(state, |db| {
        db.sweep_cloud();
        ((), true)
    })?;
    if path == "/internal/fs/commit" {
        let Some(prior) = ext_auth.as_ref() else {
            return Ok(api::errno_reply(&Errno::EACCES.into()));
        };
        if prior.sysroot_id != abi::sysroot::DEFAULT_SYSROOT_ID {
            match crate::authorize_sysroot_edge(
                env,
                req,
                &prior.sysroot_id,
                Some(&asked.request.credential),
            )
            .await?
            {
                Ok((fresh, _))
                    if fresh.sysroot_id == prior.sysroot_id
                        && fresh.do_name == prior.do_name
                        && fresh.generation == prior.generation =>
                {
                    ext_auth = Some(fresh)
                }
                Ok(_) => return Ok(api::errno_reply(&Errno::ESTALE.into())),
                Err(_) => return Ok(api::errno_reply(&Errno::EACCES.into())),
            }
        }
    }
    api::run(state, move |db| {
        if let Err(e) = crate::store::current_generation(db, ext_auth.as_ref()) {
            return api::errno_reply(&e.into());
        }
        cloudfs::reply(match path.as_str() {
            "/internal/fs/data" => {
                prepare(db, &asked.request, instance_id.as_deref(), ext_auth.as_ref())
            }
            "/internal/fs/commit" => commit(
                db,
                &asked.request,
                asked.id.as_deref().unwrap_or(""),
                instance_id.as_deref(),
                key.as_deref(),
                guest.as_deref(),
                ext_auth.as_ref(),
            ),
            "/internal/fs/abandon" => {
                let id = asked.id.as_deref().unwrap_or("");
                if db
                    .rows::<Value>(
                        "SELECT file FROM vfs_extents WHERE key = ? LIMIT 1",
                        vec![text(&db.cloud_extent_key(id))],
                    )
                    .is_empty()
                {
                    db.expire_cloud_upload(id);
                }
                Ok(Value::Null)
            }
            "/internal/fs/read-done" => {
                // The read id is a random service capability delivered only to the gateway.
                db.end_cloud_read(asked.id.as_deref().unwrap_or(""));
                Ok(Value::Null)
            }
            _ => Err(Errno::EINVAL),
        })
    })
}
fn extent_key(sysroot: &str, generation: &str, upload: &str) -> String {
    if sysroot == abi::sysroot::DEFAULT_SYSROOT_ID {
        format!("vfs/{sysroot}/{upload}")
    } else {
        format!("vfs/{sysroot}/{generation}/{upload}")
    }
}

impl Db {
    fn cloud_extent_key(&self, upload: &str) -> String {
        extent_key(
            self.meta("sysroot_id")
                .as_deref()
                .unwrap_or(abi::sysroot::DEFAULT_SYSROOT_ID),
            self.meta("sysroot_generation")
                .as_deref()
                .unwrap_or_default(),
            upload,
        )
    }
}

#[derive(Clone)]
struct SysrootTarget {
    auth: crate::tenancy::AuthorizedSysroot,
    caller_json: String,
}
async fn authorize_target(
    env: &Env,
    req: &Request,
    credential: &str,
) -> Result<std::result::Result<SysrootTarget, Response>> {
    Ok(
        crate::authorize_sysroot_edge(env, req, &crate::requested_sysroot(req)?, Some(credential))
            .await?
            .map(|(auth, caller_json)| SysrootTarget { auth, caller_json }),
    )
}
async fn ask(
    env: &Env,
    target: &SysrootTarget,
    path: &str,
    request: &DataRequest,
    id: Option<&str>,
    instance_id: Option<&str>,
    cookie: Option<&str>,
) -> Result<Response> {
    let headers = Headers::new();
    if let Some(instance) = instance_id {
        headers.set("X-OS-Instance", instance)?;
    }
    if let Some(cookie) = cookie {
        headers.set("Cookie", cookie)?;
    }
    headers.set(
        crate::tenancy::HDR_INTERNAL_SYSROOT,
        &target.auth.sysroot_id,
    )?;
    headers.set(crate::tenancy::HDR_INTERNAL_CALLER, &target.caller_json)?;
    let mut init = RequestInit::new();
    init.with_method(Method::Post)
        .with_headers(headers)
        .with_body(Some(wasm_bindgen::JsValue::from_str(
            &json!({"request":request,"id":id}).to_string(),
        )));
    env.durable_object("AUTHORITY")?
        .id_from_name(&target.auth.do_name)?
        .get_stub()?
        .fetch_with_request(Request::new_with_init(
            &format!("https://authority{path}"),
            &init,
        )?)
        .await
}
pub async fn gateway(req: Request, env: &Env) -> Result<Response> {
    let Some(header) = req.headers().get("X-OS-Filesystem")? else {
        return api::errno_reply(&Errno::EINVAL.into()).response();
    };
    let instance_id = req
        .headers()
        .get("X-OS-Instance")?
        .filter(|s| !s.is_empty());
    let cookie = req.headers().get("Cookie")?;
    let Ok(body) = serde_json::from_str::<Value>(&header) else {
        return api::errno_reply(&Errno::EINVAL.into()).response();
    };
    if body.get("version").and_then(Value::as_u64) != Some(u64::from(wire::VERSION)) {
        return api::errno_reply(&Errno::EPROTONOSUPPORT.into()).response();
    }
    let Ok(request) = serde_json::from_value::<DataRequest>(body) else {
        return api::errno_reply(&Errno::EINVAL.into()).response();
    };
    let target = match authorize_target(env, &req, &request.credential).await? {
        Ok(t) => t,
        Err(resp) => return Ok(resp),
    };
    let mut response = ask(
        env,
        &target,
        "/internal/fs/data",
        &request,
        None,
        instance_id.as_deref(),
        cookie.as_deref(),
    )
    .await?;
    if response.status_code() != 200 {
        return Ok(response);
    }
    let grant: Value = response.json().await?;
    let id = grant["id"].as_str().unwrap_or_default();
    if let Some(value) = grant.get("io").filter(|v| !v.is_null()) {
        let io: crate::resources::IoRequest = serde_json::from_value(value.clone())?;
        if let Err(error) = crate::resources::checked_io(env, io).await {
            if !id.is_empty() {
                let cleanup = match request.operation {
                    DataOperation::Read { .. } => "/internal/fs/read-done",
                    DataOperation::Write { .. } => "/internal/fs/abandon",
                };
                let _ = ask(
                    env,
                    &target,
                    cleanup,
                    &request,
                    Some(id),
                    instance_id.as_deref(),
                    cookie.as_deref(),
                )
                .await;
            }
            return crate::resources::refused(error);
        }
    }
    match request.operation {
        DataOperation::Read { .. } => {
            if let Some(generated) = grant.get("generated") {
                let bytes: Vec<u8> = serde_json::from_value(generated.clone())?;
                return Response::from_bytes(bytes);
            }
            let extents: Vec<Extent> = serde_json::from_value(grant["extents"].clone())?;
            let length = grant["length"].as_u64().unwrap_or(0);
            let offset = grant["offset"].as_u64().unwrap_or(0);
            let body = extent_stream(env, extents, offset, length)?;
            // A read pins the immutable manifest for its bounded lease. The stream owns no
            // authority transaction; alarm cleanup also covers cancelled responses.
            let env = env.clone();
            let target_done = target.clone();
            let request = request.clone();
            let id = id.to_string();
            let instance_done = instance_id.clone();
            let cookie_done = cookie.clone();
            let finished = Closure::<dyn FnMut() -> js_sys::Promise>::new(move || {
                let env = env.clone();
                let target_done = target_done.clone();
                let request = request.clone();
                let id = id.clone();
                let instance_done = instance_done.clone();
                let cookie_done = cookie_done.clone();
                future_to_promise(async move {
                    let _ = ask(
                        &env,
                        &target_done,
                        "/internal/fs/read-done",
                        &request,
                        Some(&id),
                        instance_done.as_deref(),
                        cookie_done.as_deref(),
                    )
                    .await;
                    Ok(JsValue::UNDEFINED)
                })
            });
            Response::from_body(ResponseBody::Stream(finish_read(
                &body,
                &finished.into_js_value().into(),
            )))
        }
        DataOperation::Write { length, .. } => {
            if length == 0 {
                if crate::streams::discard_stream(
                    req.inner().body().map_or(JsValue::NULL, Into::into),
                    0.0,
                )
                .await
                .is_err()
                {
                    return api::errno_reply(&Errno::EIO.into()).response();
                }
                return Response::from_json(&grant["written"]);
            }
            let result = crate::files::store(
                env,
                &req,
                &extent_key(&target.auth.sysroot_id, &target.auth.generation, id),
                length,
                "application/octet-stream",
                None,
            )
            .await;
            if result.is_err() {
                let _ = ask(
                    env,
                    &target,
                    "/internal/fs/abandon",
                    &request,
                    Some(id),
                    instance_id.as_deref(),
                    cookie.as_deref(),
                )
                .await;
                return api::errno_reply(&Errno::EIO.into()).response();
            }
            let result = ask(
                env,
                &target,
                "/internal/fs/commit",
                &request,
                Some(id),
                instance_id.as_deref(),
                cookie.as_deref(),
            )
            .await;
            if result.as_ref().is_err() || result.as_ref().is_ok_and(|r| r.status_code() != 200) {
                let _ = ask(
                    env,
                    &target,
                    "/internal/fs/abandon",
                    &request,
                    Some(id),
                    instance_id.as_deref(),
                    cookie.as_deref(),
                )
                .await;
            }
            result
        }
    }
}

use std::{cell::RefCell, collections::VecDeque, rc::Rc};
use wasm_bindgen::prelude::*;
use worker::wasm_bindgen_futures::future_to_promise;
#[wasm_bindgen(
    inline_js = "export function zeroBytes(length) { return new ReadableStream({pull(c) { const n = length > 65536n ? 65536 : Number(length); if (!n) {c.close();return;} c.enqueue(new Uint8Array(n));length -= BigInt(n); }}); }"
)]
extern "C" {
    #[wasm_bindgen(js_name=zeroBytes)]
    fn zeros(length: u64) -> web_sys::ReadableStream;
}
/// Clip extents to a read, including holes (no object key). Both inline and streamed readers
/// use the same ranges, including offsets into objects shared by multiple manifests.
pub(crate) fn extent_parts(
    extents: Vec<Extent>,
    offset: u64,
    length: u64,
) -> Vec<(Option<String>, u64, u64)> {
    let end = offset + length;
    let mut at = offset;
    let mut parts = Vec::new();
    for e in extents {
        if e.start >= end {
            break;
        }
        let from = e.start.max(offset);
        let to = (e.start + e.length).min(end);
        if from >= to {
            continue;
        }
        if from > at {
            parts.push((None, 0, from - at));
        }
        parts.push((Some(e.key), e.offset + from - e.start, to - from));
        at = to;
    }
    if at < end {
        parts.push((None, 0, end - at));
    }
    parts
}
/// Extents clipped to the requested range, with bounded-memory zero streams for holes.
pub fn extent_stream(
    env: &Env,
    extents: Vec<Extent>,
    offset: u64,
    length: u64,
) -> Result<web_sys::ReadableStream> {
    let parts = Rc::new(RefCell::new(VecDeque::from(extent_parts(
        extents, offset, length,
    ))));
    let bucket = Rc::new(env.bucket("FILES")?);
    let env = env.clone();
    let next = Closure::<dyn FnMut() -> js_sys::Promise>::new(move || {
        let part = parts.borrow_mut().pop_front();
        let bucket = bucket.clone();
        let env = env.clone();
        future_to_promise(async move {
            match part {
                None => Ok(JsValue::NULL),
                Some((None, _, length)) => Ok(zeros(length).into()),
                Some((Some(key), offset, length)) => {
                    if let Some(asset) = crate::system::asset(&key) {
                        return crate::streams::asset_range(&env, &asset, offset, length)
                            .await
                            .map(Into::into);
                    }
                    crate::streams::object_range(&bucket, &key, offset, length)
                        .await
                        .map(Into::into)
                }
            }
        })
    });
    Ok(crate::streams::fixed_length(
        &crate::streams::concatenate(&next.into_js_value().into()),
        length,
    ))
}

#[wasm_bindgen(
    inline_js = "export function finishRead(body, done) { const reader=body.getReader(); let ended=false; const finish=async()=>{ if (!ended) {ended=true; await done().catch(()=>{});} }; return new ReadableStream({async pull(c) { try { const part=await reader.read(); if(part.done){await finish();c.close();}else c.enqueue(part.value); } catch(e){await finish();c.error(e);} }, async cancel(why){try{await reader.cancel(why);}finally{await finish();}}}); }"
)]
extern "C" {
    #[wasm_bindgen(js_name=finishRead)]
    fn finish_read(
        body: &web_sys::ReadableStream,
        done: &js_sys::Function,
    ) -> web_sys::ReadableStream;
}

#[cfg(all(test, unix))]
mod isolation_tests {
    use super::*;
    #[test]
    fn revoked_writer_cannot_commit_an_already_staged_extent() {
        use abi::sysroot::{DEFAULT_ORG_ID, DEFAULT_SYSROOT_ID};
        let mut db = Db::test_authority();
        crate::test_sql::user(&mut db, 0, "root");
        let mut scope = abi::auth_v2::RemoteScope::full();
        scope.org_id = Some(DEFAULT_ORG_ID.into());
        crate::iam::stamp_epoch(&db, &mut scope).unwrap();
        crate::test_sql::browser(&mut db, 0, &scope);
        let grant = crate::tenancy::authorize_sysroot(
            &db,
            DEFAULT_SYSROOT_ID,
            Some("secret"),
            Some("inst"),
            None,
            None,
        )
        .unwrap();
        assert!(!grant.read_only);
        let request = DataRequest {
            version: wire::VERSION,
            credential: "secret".into(),
            pid: Some(1),
            session: wire::Session {
                id: "session".into(),
                secret: "key".into(),
            },
            open: OpenRef {
                fs: FsId("cloud".into()),
                id: 1,
                node: NodeId {
                    ino: 1,
                    generation: 1,
                },
                access: Access::Write,
            },
            operation: DataOperation::Write {
                at: WriteAt::End,
                length: 1,
            },
        };
        assert_eq!(
            commit(
                &mut db,
                &request,
                "upload",
                Some("inst"),
                Some("wrong-sid"),
                None,
                Some(&grant),
            )
            .unwrap_err(),
            Errno::EACCES
        );
        crate::iam::bump_policy_epoch(&mut db, DEFAULT_ORG_ID);
        assert_eq!(
            commit(
                &mut db,
                &request,
                "upload",
                Some("inst"),
                Some("sid"),
                None,
                Some(&grant),
            )
            .unwrap_err(),
            Errno::EACCES
        );
    }
    #[test]
    fn data_and_garbage_collection_use_the_same_sysroot_specific_extent_keys() {
        let mut db = Db::test_authority();
        let default = db.cloud_extent_key("upload");
        db.set_meta("sysroot_id", "sr:acme:ns:other");
        db.set_meta("sysroot_generation", "gen");
        assert_eq!(
            db.cloud_extent_key("upload"),
            "vfs/sr:acme:ns:other/gen/upload"
        );
        assert_ne!(db.cloud_extent_key("upload"), default);
        assert_eq!(
            default,
            extent_key(abi::sysroot::DEFAULT_SYSROOT_ID, "", "upload")
        );
    }
}
