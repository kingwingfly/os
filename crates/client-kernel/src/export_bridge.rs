//! Kernel end of exportd's capability-scoped directory operations. The unit
//! dispatcher supplies the grant and the pinned FileRef from the caller's fd
//! table. Neither a page nor an osfs frame supplies these arguments.
use crate::Kernel;
use abi::export_ctl::*;
use abi::socket::PeerCred;
use abi::{Bytes, Errno};
use js_sys::{Function, Promise, Reflect, Uint8Array};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, VecDeque};
use std::rc::Rc;
use vfs::sharefs_ipc::ScopedDir;
use vfs::{Access, Cred, FileRef, Handle, Identity};
use wasm_bindgen::{JsCast, JsValue, closure::Closure};
use wasm_bindgen_futures::JsFuture;

type Result<T> = std::result::Result<T, Errno>;

/// Constructed by the unit dispatcher from the signed unit's CapabilityGrant.
/// It is deliberately not deserializable or exposed as a wasm-bindgen method.
pub struct ServiceGrant {
    pub peer: PeerCred,
    pub export_impersonate: bool,
}

struct Published {
    daemon: u32,
    manager_uid: Option<u32>,
    dirfd: u32,
    root: FileRef,
    expires_at: u64,
    rule: ExportRule,
    transports: Vec<TransportKind>,
    publisher_account: Option<u32>,
    relay: Option<Function>,
    password_hash: Option<String>,
    password_attempts: RefCell<VecDeque<u64>>,
    // One-use password verdict bound to the connecting kernel socket.
    password_sockets: RefCell<BTreeMap<u32, u32>>, // socket -> authenticated PID
}
struct Session {
    header: TransportSessionHeader,
    admitted: Cell<bool>,
    dir: Rc<ScopedDir>,
    peer_uid: u32,
}
/// Pins the directory and inode of a bound socket across an abrupt daemon exit.
struct ListenerPin {
    dir: FileRef,
    name: String,
    node: vfs::NodeId,
}
impl ListenerPin {
    async fn unlink(self) -> Result<()> {
        let cred = self.dir.cred();
        let remove = self
            .dir
            .fs()
            .unlink_if(cred, self.dir.handle(), &self.name, self.node);
        if let Some(pin) = self.dir.mount_pin() {
            pin.guard_op(cred, true, true, remove).await
        } else {
            remove.await
        }
    }
}
#[derive(Default)]
pub struct ExportBridge {
    exports: RefCell<BTreeMap<String, Rc<Published>>>,
    caps: RefCell<BTreeMap<String, Rc<Session>>>,
    relay_revoked: RefCell<Rc<Cell<bool>>>,
    dependencies: RefCell<Vec<(std::rc::Weak<vfs::ProviderState>, Vec<u32>)>>,
    listeners: RefCell<BTreeMap<(u32, u64, u64), ListenerPin>>,
}

fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0u8; N];
    crate::fill_csprng_bytes(&mut bytes)?;
    Ok(bytes)
}

fn token() -> Result<String> {
    crate::random_hex(32)
}
fn peer_cred(peer: PeerIdentity) -> Cred {
    let mut groups = peer
        .groups
        .into_iter()
        .collect::<std::collections::BTreeSet<_>>();
    groups.insert(peer.gid);
    Cred::new(Identity {
        id: peer.uid,
        group: peer.gid,
        groups,
    })
}
fn authorize(unit: &ServiceGrant) -> Result<()> {
    if unit.export_impersonate && unit.peer.uid != 0 {
        Ok(())
    } else {
        Err(Errno::EPERM)
    }
}

impl ExportBridge {
    pub(crate) fn close_relay(&self) {
        self.relay_revoked.take().set(true);
        #[cfg(target_arch = "wasm32")]
        if let Ok((global, close)) = crate::cloudfs::installed("closeRelayListeners") {
            let _ = close.call0(&global);
        }
    }
    pub(crate) fn relay_revocation(&self) -> Rc<Cell<bool>> {
        self.relay_revoked.borrow().clone()
    }

    pub(crate) fn record_share(&self, id: &str, backing: &vfs::MountBacking) {
        if let Some(export) = self.exports.borrow().get(id) {
            let mut chain = self.servers(&export.root);
            chain.push(export.daemon);
            self.dependencies
                .borrow_mut()
                .push((Rc::downgrade(&backing.provider), chain));
        }
    }

    pub(crate) fn served_by(&self, file: &FileRef, pid: u32) -> bool {
        file.mount_pin()
            .is_some_and(|pin| pin.fstype() == vfs::FsType::ShareFs)
            && self.servers(file).contains(&pid)
    }

    fn servers(&self, file: &FileRef) -> Vec<u32> {
        let mut deps = self.dependencies.borrow_mut();
        deps.retain(|(p, _)| p.strong_count() > 0);
        file.mount_pin()
            .and_then(|pin| {
                deps.iter()
                    .find(|(p, _)| p.as_ptr() == Rc::as_ptr(pin.provider()))
            })
            .map(|(_, chain)| chain.clone())
            .unwrap_or_default()
    }

    async fn track_listener(
        &self,
        unit: &ServiceGrant,
        dir: FileRef,
        name: String,
        dev: u64,
        ino: u64,
    ) -> Result<()> {
        authorize(unit)?;
        component(&name)?;
        if dir.cred().identity.id != unit.peer.uid || !dir.metadata().await?.is_dir() {
            return Err(Errno::EACCES);
        }
        let entry = dir.fs().lookup(dir.cred(), dir.handle(), &name).await?;
        if !entry.metadata.is_socket()
            || entry.metadata.uid != unit.peer.uid
            || entry.handle.fs.dev() != dev
            || entry.handle.node.ino != ino
        {
            return Err(Errno::ESTALE);
        }
        let mut listeners = self.listeners.borrow_mut();
        if listeners
            .range((unit.peer.pid, 0, 0)..=(unit.peer.pid, u64::MAX, u64::MAX))
            .count()
            >= 130
        {
            return Err(Errno::ENOSPC);
        }
        listeners.insert(
            (unit.peer.pid, dev, ino),
            ListenerPin {
                dir,
                name,
                node: entry.handle.node,
            },
        );
        Ok(())
    }
    fn binding(
        &self,
        id: &str,
        unit: &ServiceGrant,
        fd: u32,
        root: &FileRef,
    ) -> Result<Rc<Published>> {
        authorize(unit)?;
        let exports = self.exports.borrow();
        let entry = exports.get(id).ok_or(Errno::ESTALE)?;
        if entry.daemon != unit.peer.pid || entry.dirfd != fd || !entry.root.ptr_eq(root) {
            return Err(Errno::EACCES);
        }
        Ok(entry.clone())
    }
    fn get_cap(&self, cap: &PeerIdentityCap) -> Result<Rc<Session>> {
        self.caps
            .borrow()
            .get(&cap.token)
            .cloned()
            .ok_or(Errno::EACCES)
    }
    fn bound_session(
        &self,
        unit: &ServiceGrant,
        fd: u32,
        root: &FileRef,
        cap: &PeerIdentityCap,
    ) -> Result<Rc<Session>> {
        let s = self.get_cap(cap)?;
        self.binding(&s.header.export_id, unit, fd, root)?;
        if !s.admitted.get() {
            return Err(Errno::EACCES);
        }
        Ok(s)
    }
    fn check_session(
        &self,
        unit: &ServiceGrant,
        fd: u32,
        root: &FileRef,
        cap: &PeerIdentityCap,
    ) -> Result<Rc<Session>> {
        let s = self.bound_session(unit, fd, root, cap)?;
        if crate::now_ms() >= s.header.expires_at {
            return Err(Errno::ESTALE);
        }
        Ok(s)
    }
    /// Check the signed unit grant, exact descriptor description and live
    /// inode ancestry. The credential stays inside ScopedDir.
    pub async fn export_impersonate(
        &self,
        unit: &ServiceGrant,
        fd: u32,
        root: &FileRef,
        cap: &PeerIdentityCap,
        target: &Handle,
    ) -> Result<()> {
        self.check_session(unit, fd, root, cap)?
            .dir
            .resolve_beneath(target)
            .await?;
        Ok(())
    }
    fn mint(
        &self,
        id: &str,
        export: &Rc<Published>,
        peer: VerifiedPeer,
        transport: TransportKind,
    ) -> Result<TransportSessionHeader> {
        let now = crate::now_ms();
        if now >= export.expires_at.min(peer.expires_at)
            || !self
                .exports
                .borrow()
                .get(id)
                .is_some_and(|e| Rc::ptr_eq(e, export))
        {
            return Err(Errno::ESTALE);
        }
        if !export.transports.contains(&transport) {
            return Err(Errno::EACCES);
        }
        if self
            .caps
            .borrow()
            .values()
            .filter(|s| s.header.export_id == id)
            .count()
            >= 16
        {
            return Err(Errno::EBUSY);
        }
        let peer_uid = peer.identity.uid;
        let publisher = export.root.cred();
        let cred = if peer.password_auth
            || (transport == TransportKind::Ipc && peer_uid == publisher.identity.id)
        {
            publisher.clone()
        } else if transport != TransportKind::Ipc {
            let id = peer_uid
                .checked_add(kernel::accounts::RELAY_ID_BASE)
                .ok_or(Errno::EACCES)?;
            peer_cred(PeerIdentity {
                uid: id,
                gid: id,
                groups: vec![],
            })
        } else {
            peer_cred(peer.identity)
        };
        let rule = export.rule.intersect(peer.rule);
        let scope = ScopedDir::new(export.root.clone(), cred, rule)?;
        let cap = PeerIdentityCap { token: token()? };
        let header = TransportSessionHeader {
            version: OSFS_VERSION,
            export_id: id.into(),
            manager_uid: export.manager_uid,
            transport,
            cap,
            expires_at: export.expires_at.min(peer.expires_at),
            rule,
        };
        self.caps.borrow_mut().insert(
            header.cap.token.clone(),
            Rc::new(Session {
                header: header.clone(),
                admitted: Cell::new(false),
                dir: Rc::new(scope),
                peer_uid,
            }),
        );
        Ok(header)
    }
    async fn redeem(
        &self,
        unit: &ServiceGrant,
        fd: u32,
        root: &FileRef,
        header: &TransportSessionHeader,
    ) -> Result<Admission> {
        self.binding(&header.export_id, unit, fd, root)?;
        let s = self.get_cap(&header.cap)?;
        if &s.header != header || header.version != OSFS_VERSION || s.admitted.get() {
            return Err(Errno::EACCES);
        }
        if crate::now_ms() >= header.expires_at {
            return Err(Errno::ESTALE);
        }
        s.admitted.set(true);
        let admission = s
            .dir
            .at(
                &s.dir.root(),
                AtOp::Access {
                    mask: abi::R_OK | abi::X_OK,
                },
            )
            .await;
        if let Err(e) = admission {
            self.remove_cap(&header.cap).await;
            return Err(e);
        }
        Ok(Admission {
            cap: header.cap.clone(),
            peer_uid: s.peer_uid,
            rule: header.rule,
            expires_at: header.expires_at,
        })
    }
    async fn remove_cap(&self, cap: &PeerIdentityCap) {
        let removed = self.caps.borrow_mut().remove(&cap.token);
        if let Some(s) = removed {
            s.dir.close().await;
        }
    }
    async fn remove_export(&self, id: &str) -> Option<Rc<Published>> {
        let removed = self.exports.borrow_mut().remove(id);
        let tokens: Vec<_> = self
            .caps
            .borrow()
            .values()
            .filter(|s| s.header.export_id == id)
            .map(|s| s.header.cap.clone())
            .collect();
        for cap in tokens {
            self.remove_cap(&cap).await;
        }
        removed
    }
    /// Called from process-exit teardown as well as orderly revocation.
    pub async fn release_process(&self, pid: u32) {
        let ids: Vec<_> = self
            .exports
            .borrow()
            .iter()
            .filter(|(_, e)| e.daemon == pid)
            .map(|(k, _)| k.clone())
            .collect();
        for id in ids {
            if let Some(e) = self.remove_export(&id).await
                && let Some(r) = e.relay.clone()
            {
                wasm_bindgen_futures::spawn_local(async move {
                    let _ = js_call(
                        &r,
                        json!({ "op": "revoke", "id": id, "reason": Errno::ENOTCONN }),
                    )
                    .await;
                });
            }
        }
        let keys: Vec<_> = self
            .listeners
            .borrow()
            .range((pid, 0, 0)..=(pid, u64::MAX, u64::MAX))
            .map(|(k, _)| *k)
            .collect();
        for key in keys {
            let pin = self.listeners.borrow_mut().remove(&key);
            if let Some(pin) = pin {
                let _ = pin.unlink().await;
            }
        }
    }
}
struct VerifiedPeer {
    identity: PeerIdentity,
    password_auth: bool,
    expires_at: u64,
    rule: ExportRule,
}

async fn js_call(f: &Function, args: Value) -> Result<Value> {
    let js = crate::vfs_engine::json_to_js(&args).map_err(|_| Errno::EINVAL)?;
    let promise = f.call1(&JsValue::UNDEFINED, &js).map_err(js_errno)?;
    let value = JsFuture::from(Promise::resolve(&promise))
        .await
        .map_err(js_errno)?;
    if value.is_undefined() {
        return Ok(Value::Null);
    }
    let text = js_sys::JSON::stringify(&value).map_err(|_| Errno::EIO)?;
    serde_json::from_str(&String::from(text)).map_err(|_| Errno::EIO)
}
fn js_errno(e: JsValue) -> Errno {
    Reflect::get(&e, &"errno".into())
        .ok()
        .and_then(|e| e.as_string())
        .and_then(|s| serde_json::from_value(json!(s)).ok())
        .unwrap_or(Errno::EIO)
}
fn from_value<T: DeserializeOwned>(v: Value) -> Result<T> {
    serde_json::from_value(v).map_err(|_| Errno::EIO)
}
fn value(v: impl serde::Serialize) -> Result<Value> {
    serde_json::to_value(v).map_err(|_| Errno::EIO)
}
fn valid_id(id: &str) -> bool {
    id.len() == 36
        && id.bytes().enumerate().all(|(i, b)| {
            if [8, 13, 18, 23].contains(&i) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
}

impl Kernel {
    /// Handler for EXPORT_DIR_IOCTL. The guest runtime translates socket_fd
    /// to the calling process's kernel socket id before entering here.
    pub async fn export_dir_ioctl(
        &self,
        bridge: &ExportBridge,
        unit: &ServiceGrant,
        fd: u32,
        call: ExportDirCall,
        relay: Option<&Function>,
    ) -> Result<Value> {
        authorize(unit)?;
        if self.kernel_peer_cred(unit.peer.pid)? != unit.peer {
            return Err(Errno::EACCES);
        }
        let vfs = self.vfs_rt.borrow().vfs.clone();
        let root = vfs.get_file(unit.peer.pid, fd)?;
        if root.open_ref().access != Access::Read {
            return Err(Errno::EBADF);
        }
        if matches!(
            call,
            ExportDirCall::Inspect {} | ExportDirCall::Publish { .. }
        ) && bridge.served_by(&root, unit.peer.pid)
        {
            return Err(Errno::ELOOP);
        }
        match call {
            ExportDirCall::TrackListener { name, dev, ino } => {
                bridge.track_listener(unit, root, name, dev, ino).await?;
                Ok(Value::Null)
            }
            ExportDirCall::UnlinkListener { dev, ino } => {
                let key = (unit.peer.pid, dev, ino);
                let pin = {
                    let mut listeners = bridge.listeners.borrow_mut();
                    if !listeners.get(&key).is_some_and(|pin| pin.dir.ptr_eq(&root)) {
                        return Err(Errno::EACCES);
                    }
                    listeners.remove(&key).ok_or(Errno::ENOENT)?
                };
                pin.unlink().await?;
                Ok(Value::Null)
            }
            ExportDirCall::Inspect {} => {
                let meta = root.metadata().await?;
                let pin = root.mount_pin();
                let handle = Handle {
                    proof: String::new(),
                    ..root.handle().clone()
                };
                let stable_ino =
                    !root.fs().id().0.is_empty() && !handle.fs.0.is_empty() && handle.node.ino != 0;
                value(RootInfo {
                    root: abi::fs::Entry {
                        handle,
                        metadata: meta,
                    },
                    stable_ino,
                    publisher_uid: root.cred().identity.id,
                    ceiling: ExportRule {
                        writable: !pin.is_some_and(|p| p.effective_rdonly()),
                        execute: !pin.is_some_and(|p| p.effective_noexec()),
                    },
                })
            }
            ExportDirCall::Publish {
                id,
                name,
                manager_uid,
                expires_at,
                rule,
                password,
                mut transports,
                publisher_pid,
            } => {
                let now = crate::now_ms();
                if !valid_id(&id)
                    || expires_at <= now
                    || expires_at - now > 3_600_000
                    || root.cred().identity.id == 0
                    || manager_uid
                        .is_some_and(|uid| uid != root.cred().identity.id || uid != unit.peer.uid)
                {
                    return Err(Errno::EACCES);
                }
                if !root.metadata().await?.is_dir() {
                    return Err(Errno::ENOTDIR);
                }
                if root.fs().id().0.is_empty()
                    || root.handle().fs.0.is_empty()
                    || root.handle().node.ino == 0
                {
                    return Err(Errno::EPROTONOSUPPORT);
                }
                if bridge.exports.borrow().contains_key(&id) {
                    return Err(Errno::EEXIST);
                }
                let default_routes = transports.is_empty();
                if default_routes {
                    transports = vec![TransportKind::Ipc, TransportKind::P2p, TransportKind::Relay];
                }
                let password = password.as_deref().unwrap_or_default();
                if password.len() > 256 {
                    return Err(Errno::EINVAL);
                }
                let password_hash = if password.is_empty() {
                    None
                } else {
                    Some(kernel::accounts::hash_password(password, random_bytes()?))
                };
                let mut account = None;
                let mut exporter_key_id = None;
                if transports.iter().any(|t| *t != TransportKind::Ipc) {
                    let registration = json!({
                        "op": "publish", "publisher_pid": publisher_pid, "owner_uid": root.cred().identity.id, "id": id, "name": name, "expires_at": expires_at,
                        "transports": transports, "write": rule.writable, "execute": rule.execute,
                        "password": password,
                    });
                    let registered = match relay {
                        Some(r) => js_call(r, registration).await,
                        None => Err(Errno::ENOTCONN),
                    };
                    match registered {
                        Ok(r) if r["id"] == id => {
                            let kid = r["exporter_key_id"]
                                .as_str()
                                .filter(|k| valid_key_id_hex(k))
                                .ok_or(Errno::EACCES)?
                                .to_owned();
                            account = Some(from_value(r["uid"].clone())?);
                            exporter_key_id = Some(kid);
                        }
                        Err(Errno::EACCES | Errno::ENOTCONN | Errno::ENODEV | Errno::ETIMEDOUT)
                            if default_routes =>
                        {
                            transports = vec![TransportKind::Ipc]
                        }
                        Err(e) => return Err(e),
                        _ => return Err(Errno::EACCES),
                    }
                }
                if self.kernel_peer_cred(unit.peer.pid) != Ok(unit.peer)
                    || !vfs
                        .get_file(unit.peer.pid, fd)
                        .is_ok_and(|open| open.ptr_eq(&root))
                {
                    if account.is_some()
                        && let Some(r) = relay
                    {
                        let _ = js_call(
                            r,
                            json!({ "op": "revoke", "id": id, "reason": Errno::ENOTCONN }),
                        )
                        .await;
                    }
                    return Err(Errno::ESRCH);
                }
                bridge.exports.borrow_mut().insert(
                    id,
                    Rc::new(Published {
                        daemon: unit.peer.pid,
                        manager_uid,
                        dirfd: fd,
                        root,
                        expires_at,
                        rule,
                        transports: transports.clone(),
                        publisher_account: account,
                        relay: account.and_then(|_| relay.cloned()),
                        password_hash,
                        password_attempts: RefCell::default(),
                        password_sockets: RefCell::default(),
                    }),
                );
                value(abi::export_ctl::ExportPublishResult {
                    transports,
                    exporter_key_id,
                })
            }
            ExportDirCall::AdmitLocal { id, socket_fd } => {
                let e = bridge.binding(&id, unit, fd, &root)?;
                let socket = self.vfs_rt.borrow().unix_sock.clone();
                if socket.borrow().getsockname(unit.peer.pid, socket_fd)? != export_ipc_sock(&id) {
                    return Err(Errno::EACCES);
                }
                let peer = socket.borrow().peer_cred(unit.peer.pid, socket_fd)?;
                let endpoint = socket.borrow().peer_socket(unit.peer.pid, socket_fd)?;
                let password_auth =
                    e.password_sockets.borrow_mut().remove(&endpoint) == Some(peer.pid);
                let cred = vfs.process_cred(peer.pid)?;
                if cred.identity.id != peer.uid || cred.identity.group != peer.gid {
                    return Err(Errno::EACCES);
                }
                let identity = PeerIdentity {
                    uid: peer.uid,
                    gid: peer.gid,
                    groups: cred.identity.groups.into_iter().collect(),
                };
                let header = bridge.mint(
                    &id,
                    &e,
                    VerifiedPeer {
                        identity,
                        password_auth,
                        expires_at: e.expires_at,
                        rule: e.rule,
                    },
                    TransportKind::Ipc,
                )?;
                value(bridge.redeem(unit, fd, &root, &header).await?)
            }
            ExportDirCall::AdmitRemote { header } => {
                value(bridge.redeem(unit, fd, &root, &header).await?)
            }
            ExportDirCall::At { cap, base, call } => {
                let s = bridge.check_session(unit, fd, &root, &cap)?;
                let answer = s.dir.at(&base, call).await?;
                bridge.check_session(unit, fd, &root, &cap)?;
                value(answer)
            }
            ExportDirCall::OnOpen { cap, open, call } => {
                if matches!(call, FdOp::Release {}) {
                    let s = bridge.bound_session(unit, fd, &root, &cap)?;
                    return value(s.dir.on_open(&open, call).await?);
                }
                let s = bridge.check_session(unit, fd, &root, &cap)?;
                let answer = s.dir.on_open(&open, call).await?;
                bridge.check_session(unit, fd, &root, &cap)?;
                value(answer)
            }
            ExportDirCall::End { cap } => {
                let s = bridge.get_cap(&cap)?;
                bridge.binding(&s.header.export_id, unit, fd, &root)?;
                bridge.remove_cap(&cap).await;
                Ok(Value::Null)
            }
            ExportDirCall::Revoke { id, reason } => {
                if !matches!(reason, Errno::EACCES | Errno::ESTALE | Errno::ENOTCONN) {
                    return Err(Errno::EINVAL);
                }
                let e = bridge.binding(&id, unit, fd, &root)?;
                bridge.remove_export(&id).await;
                if let Some(r) = &e.relay {
                    js_call(r, json!({ "op": "revoke", "id": id, "reason": reason })).await?;
                }
                Ok(Value::Null)
            }
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RelayClaim {
    export_id: String,
    session: String,
    transport: TransportKind,
    publisher_account: u32,
    peer_identity: PeerIdentity,
    password_auth: bool,
    expires_at: u64,
    rule: ExportRule,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PeerAuthMode {
    Pinned,
    Sas,
}

/// Exact peer principal authenticated during the `pqc-tunnel` handshake (either
/// via out-of-band ML-DSA-87 pin lookup or explicit owner SAS confirmation
/// displaying that principal). Must strictly match `/admit`'s returned claim so
/// an active relay cannot swap one verified mounter into another account's ACLs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthenticatedPeerBinding {
    pub expected_peer_uid: u32,
    pub expected_mounter_id: String,
    pub expected_peer_user: Option<String>,
    pub peer_key_id_hex: String,
    pub auth_mode: PeerAuthMode,
    /// Explicitly bound trusted cloud UID from the owner's pin configuration
    /// (required when `auth_mode == PeerAuthMode::Pinned`; never sourced from an
    /// unverified relay announcement).
    pub pinned_uid: Option<u32>,
    pub sas_fingerprint: Option<String>,
    pub sas_confirmed_uid: Option<u32>,
}

/// An admission ticket comes from the private publisher listener. The worker
/// independently redeems it at the authenticated relay strictly AFTER the
/// `pqc-tunnel` `ClientFinished` handshake verifies, the peer ML-DSA-87
/// identity is pinned or explicitly SAS-confirmed, and (for password-protected
/// exports) the in-tunnel mutual `PSK_PROOF`/`PSK_ACK` exchange completes.
/// Port data cannot supply a peer identity or a password verdict.
pub struct RemotePort {
    pub export_id: String,
    pub session: String,
    pub ticket: String,
    pub transport: TransportKind,
    pub authenticated_peer: AuthenticatedPeerBinding,
    pub port: JsValue,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PortMessagePolicy {
    /// Explicit local same-host IPC MessagePort (never relay or WebRTC).
    ExplicitLocalIpc,
    /// Negotiated remote tunnel port (`pqc-tunnel` over WebRTC or relay).
    NegotiatedRemote,
}

impl PortMessagePolicy {
    fn for_transport(transport: TransportKind) -> Self {
        match transport {
            TransportKind::Ipc => Self::ExplicitLocalIpc,
            TransportKind::P2p | TransportKind::Relay => Self::NegotiatedRemote,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PortMessageAction {
    BinaryFrame,
    JsonMessage,
    Closed,
    Reject(Errno),
    Ignore,
}

fn classify_port_message(policy: PortMessagePolicy, kind: Option<&str>) -> PortMessageAction {
    match kind {
        Some("frame") => PortMessageAction::BinaryFrame,
        Some("message") => match policy {
            PortMessagePolicy::ExplicitLocalIpc => PortMessageAction::JsonMessage,
            PortMessagePolicy::NegotiatedRemote => PortMessageAction::Reject(Errno::EACCES),
        },
        Some("send") => PortMessageAction::Reject(Errno::EACCES),
        Some("closed") => PortMessageAction::Closed,
        _ => PortMessageAction::Ignore,
    }
}

fn valid_key_id_hex(value: &str) -> bool {
    value.len() == 96 && value.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn parse_mounter_endpoint_uid(mounter_id: &str) -> Option<u32> {
    let rest = mounter_id.strip_prefix("mounter:")?;
    let (uid_str, principal_part) = rest.split_once(':')?;
    if principal_part.contains(':') || uid_str.is_empty() {
        return None;
    }
    if uid_str.len() > 1 && uid_str.starts_with('0') {
        return None;
    }
    if !uid_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let uid: u32 = uid_str.parse().ok()?;
    if uid >= kernel::accounts::RELAY_ID_BASE {
        return None;
    }
    Some(uid)
}

fn validate_authenticated_peer_binding(binding: &AuthenticatedPeerBinding) -> Result<()> {
    if binding.expected_peer_uid >= kernel::accounts::RELAY_ID_BASE
        || !valid_key_id_hex(&binding.peer_key_id_hex)
        || parse_mounter_endpoint_uid(&binding.expected_mounter_id)
            != Some(binding.expected_peer_uid)
    {
        return Err(Errno::EACCES);
    }
    if let Some(user) = binding.expected_peer_user.as_deref()
        && (user.is_empty() || user.len() > 128)
    {
        return Err(Errno::EACCES);
    }
    if binding.auth_mode == PeerAuthMode::Pinned
        && binding.pinned_uid != Some(binding.expected_peer_uid)
    {
        return Err(Errno::EACCES);
    }
    if binding.auth_mode == PeerAuthMode::Sas {
        if binding.sas_confirmed_uid != Some(binding.expected_peer_uid) {
            return Err(Errno::EACCES);
        }
        if !binding
            .sas_fingerprint
            .as_deref()
            .is_some_and(|fp| !fp.is_empty())
        {
            return Err(Errno::EACCES);
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn validate_remote_claim(
    claim: &RelayClaim,
    expected_export_id: &str,
    expected_session: &str,
    expected_transport: TransportKind,
    expected_publisher_account: Option<u32>,
    expected_password_auth: bool,
    authenticated_peer: &AuthenticatedPeerBinding,
    revoked: bool,
) -> Result<()> {
    validate_authenticated_peer_binding(authenticated_peer)?;
    if revoked
        || expected_transport == TransportKind::Ipc
        || claim.export_id != expected_export_id
        || claim.session != expected_session
        || claim.transport != expected_transport
        || expected_publisher_account != Some(claim.publisher_account)
        || claim.password_auth != expected_password_auth
        || claim.peer_identity.uid >= kernel::accounts::RELAY_ID_BASE
        || claim.peer_identity.uid != authenticated_peer.expected_peer_uid
    {
        return Err(Errno::EACCES);
    }
    if authenticated_peer.auth_mode == PeerAuthMode::Pinned
        && authenticated_peer.pinned_uid != Some(claim.peer_identity.uid)
    {
        return Err(Errno::EACCES);
    }
    if authenticated_peer.auth_mode == PeerAuthMode::Sas
        && authenticated_peer.sas_confirmed_uid != Some(claim.peer_identity.uid)
    {
        return Err(Errno::EACCES);
    }
    Ok(())
}

impl ExportBridge {
    pub async fn attach_remote_transport_port(
        self: &Rc<Self>,
        proxy: u32,
        remote: RemotePort,
        relay: &Function,
        socket_op: &Function,
    ) -> Result<()> {
        if remote.transport == TransportKind::Ipc {
            return Err(Errno::EACCES);
        }
        validate_authenticated_peer_binding(&remote.authenticated_peer)?;
        let e = self
            .exports
            .borrow()
            .get(&remote.export_id)
            .cloned()
            .ok_or(Errno::ESTALE)?;
        if crate::now_ms() >= e.expires_at {
            return Err(Errno::ESTALE);
        }
        let revoked = self.relay_revocation();
        if revoked.get() {
            return Err(Errno::EACCES);
        }
        let admission = json!({
            "op": "admit", "id": remote.export_id, "session": remote.session, "ticket": remote.ticket,
        });
        let claim: RelayClaim = from_value(js_call(relay, admission).await?)?;
        validate_remote_claim(
            &claim,
            &remote.export_id,
            &remote.session,
            remote.transport,
            e.publisher_account,
            e.password_hash.is_some(),
            &remote.authenticated_peer,
            revoked.get(),
        )?;

        let header = self.mint(
            &remote.export_id,
            &e,
            VerifiedPeer {
                identity: claim.peer_identity,
                password_auth: claim.password_auth,
                expires_at: claim.expires_at,
                rule: claim.rule,
            },
            remote.transport,
        )?;
        let sock = SocketOps {
            op: socket_op.clone(),
            pid: proxy,
        };
        let policy = PortMessagePolicy::for_transport(remote.transport);
        let setup = async {
            let (a, b) = sock.pair().await?;
            let handed = sock.handoff(b, &header).await;
            sock.close(b).await;
            if let Err(e) = handed {
                sock.close(a).await;
                return Err(e);
            }
            let bridge = self.clone();
            let cap = header.cap.clone();
            wasm_bindgen_futures::spawn_local(async move {
                let _ = pump_port(&sock, a, &remote.port, header.expires_at, &revoked, policy).await;
                sock.close(a).await;
                bridge.remove_cap(&cap).await;
            });
            Ok(())
        }
        .await;
        if setup.is_err() {
            self.remove_cap(&header.cap).await;
        }
        setup
    }
}

#[derive(Clone)]
struct SocketOps {
    op: Function,
    pid: u32,
}
impl SocketOps {
    async fn pair(&self) -> Result<(u32, u32)> {
        let v = self
            .call(json!({ "op": "socketpair", "sockType": abi::socket::SOCK_STREAM }))
            .await?;
        Ok((
            from_value(v["sockA"].clone())?,
            from_value(v["sockB"].clone())?,
        ))
    }
    async fn call(&self, args: Value) -> Result<Value> {
        js_call(&self.op, json!({"pid":self.pid,"args":args})).await
    }
    async fn close(&self, id: u32) {
        let _ = self.call(json!({"op":"close","sockId":id})).await;
    }
    async fn write(&self, id: u32, data: &[u8], rights: &[u32], deadline: u64) -> Result<()> {
        let mut offset = 0;
        while offset < data.len() {
            offset += self
                .write_some(
                    id,
                    &data[offset..],
                    if offset == 0 { rights } else { &[] },
                    deadline,
                )
                .await?;
        }
        Ok(())
    }
    async fn write_some(
        &self,
        id: u32,
        data: &[u8],
        rights: &[u32],
        deadline: u64,
    ) -> Result<usize> {
        loop {
            if crate::now_ms() >= deadline {
                return Err(Errno::ETIMEDOUT);
            }
            let chunk = &data[..data.len().min(16 * 1024)];
            let fds: Vec<_> = rights
                .iter()
                .map(|sock| json!({"kind":"unix_sock","sockId":sock}))
                .collect();
            match self
                .call(json!({"op":"sendmsg","sockId":id,"fds":fds,"data":Bytes(chunk.to_vec())}))
                .await
            {
                Err(Errno::EAGAIN) => pause().await?,
                Ok(v) if v["wouldBlock"] == true => pause().await?,
                Ok(v) => {
                    let n: usize = from_value(v["sent"].clone())?;
                    if n == 0 || n > chunk.len() {
                        return Err(Errno::EPIPE);
                    }
                    return Ok(n);
                }
                Err(e) => return Err(e),
            }
        }
    }
    async fn create(&self) -> Result<u32> {
        let v = self
            .call(json!({"op":"create","sockType":abi::socket::SOCK_STREAM}))
            .await?;
        from_value(v["sockId"].clone())
    }
    async fn connect(&self, path: &str) -> Result<(u32, PeerCred)> {
        let id = self.create().await?;
        self.connect_to(id, path).await
    }
    async fn connect_to(&self, id: u32, path: &str) -> Result<(u32, PeerCred)> {
        let connected = async {
            let reply = self
                .call(json!({"op":"connect","sockId":id,"path":path}))
                .await?;
            Ok((id, from_value(reply["peerCred"].clone())?))
        }
        .await;
        if connected.is_err() {
            self.close(id).await;
        }
        connected
    }
    async fn read(&self, id: u32, len: usize) -> Result<Option<Vec<u8>>> {
        let r = self
            .call(json!({"op":"recvmsg","sockId":id,"sabStream":true,"bufLen":len,"maxFds":0}))
            .await?;
        if r["wouldBlock"] == true {
            return Ok(None);
        }
        Ok(Some(from_value::<Bytes>(r["data"].clone())?.0))
    }
    async fn acknowledged(&self, id: u32, deadline: u64) -> Result<()> {
        let mut data = vec![];
        while crate::now_ms() < deadline {
            let Some(bytes) = self.read(id, 4096).await? else {
                pause().await?;
                continue;
            };
            if bytes.is_empty() {
                return Err(Errno::ENOTCONN);
            }
            if data.len() + bytes.len() > CONTROL_MAX {
                return Err(Errno::E2BIG);
            }
            data.extend(bytes);
            if data.contains(&b'\n') {
                return match decode_control::<ExportResponse>(&data)? {
                    ExportResponse::Accepted {} => Ok(()),
                    ExportResponse::Error { errno } => Err(errno),
                    _ => Err(Errno::EIO),
                };
            }
        }
        Err(Errno::ETIMEDOUT)
    }
    async fn handoff(&self, fd: u32, h: &TransportSessionHeader) -> Result<()> {
        let (global, _) = self.connect(EXPORT_TRANSPORT_SOCK).await?;
        let mut forward = None;
        let result = async {
            let mut rights = vec![fd];
            // A non-root system daemon cannot connect to another user's 0600
            // control socket. The authenticated publisher proxy supplies that
            // already-connected endpoint with the data socket in one sendmsg.
            if let Some(uid) = h.manager_uid {
                let (id, peer) = self.connect(&user_export_sock(uid)).await?;
                forward = Some(id);
                if peer.uid != uid {
                    return Err(Errno::EACCES);
                }
                rights.push(id);
            }
            let deadline = h.expires_at.min(crate::now_ms() + 5000);
            self.write(global, &encode_control(h)?, &rights, deadline)
                .await?;
            self.acknowledged(global, deadline).await?;
            if let Some(id) = forward {
                self.acknowledged(id, deadline).await?;
            }
            Ok(())
        }
        .await;
        if let Some(id) = forward {
            self.close(id).await;
        }
        self.close(global).await;
        result
    }
}
async fn pause() -> Result<()> {
    let g = js_sys::global();
    let timer: Function = Reflect::get(&g, &"setTimeout".into())
        .map_err(js_errno)?
        .dyn_into()
        .map_err(js_errno)?;
    JsFuture::from(Promise::new(&mut |resolve, reject| {
        if let Err(e) = timer.call2(&g, &resolve, &4.into()) {
            let _ = reject.call1(&JsValue::NULL, &e);
        }
    }))
    .await
    .map_err(js_errno)?;
    Ok(())
}
fn port_method(port: &JsValue, method: &str) -> Result<Function> {
    Reflect::get(port, &method.into())
        .map_err(js_errno)?
        .dyn_into()
        .map_err(js_errno)
}
async fn pump_port(
    sock: &SocketOps,
    id: u32,
    port: &JsValue,
    expires: u64,
    revoked: &Cell<bool>,
    policy: PortMessagePolicy,
) -> Result<()> {
    const QUEUE_LIMIT: usize = (OSFS_MAX_FRAME_BYTES + 4) * OSFS_MAX_INFLIGHT;
    let queue = Rc::new(RefCell::new(VecDeque::<u8>::new()));
    let terminal = Rc::new(Cell::new(None::<Errno>));
    let onmessage = Closure::wrap(Box::new({
        let queue = queue.clone();
        let terminal = terminal.clone();
        move |event: JsValue| {
            if terminal.get().is_some() {
                return;
            }
            let data = Reflect::get(&event, &"data".into()).unwrap_or_default();
            let kind = Reflect::get(&data, &"type".into())
                .ok()
                .and_then(|v| v.as_string());
            match classify_port_message(policy, kind.as_deref()) {
                PortMessageAction::BinaryFrame => {
                    let bytes = Reflect::get(&data, &"bytes".into()).unwrap_or_default();
                    if !bytes.is_instance_of::<js_sys::ArrayBuffer>()
                        && !bytes.is_instance_of::<Uint8Array>()
                    {
                        terminal.set(Some(Errno::EIO));
                        return;
                    }
                    let a = Uint8Array::new(&bytes);
                    let n = a.length() as usize;
                    if n > OSFS_MAX_FRAME_BYTES + 4 || n > QUEUE_LIMIT - queue.borrow().len() {
                        terminal.set(Some(Errno::E2BIG));
                        return;
                    }
                    queue.borrow_mut().extend(a.to_vec());
                }
                PortMessageAction::JsonMessage => {
                    let msg = Reflect::get(&data, &"message".into()).unwrap_or_default();
                    let parsed = js_sys::JSON::stringify(&msg)
                        .ok()
                        .and_then(|s| serde_json::from_str::<OsfsFrame>(&String::from(s)).ok())
                        .and_then(|f| encode_frame(&f).ok());
                    let qlen = queue.borrow().len();
                    if let Some(bytes) = parsed
                        && bytes.len() <= QUEUE_LIMIT - qlen
                    {
                        queue.borrow_mut().extend(bytes);
                    } else {
                        terminal.set(Some(Errno::EIO));
                    }
                }
                PortMessageAction::Reject(errno) => terminal.set(Some(errno)),
                PortMessageAction::Closed => terminal.set(Some(js_errno(data))),
                PortMessageAction::Ignore => {}
            }
        }
    }) as Box<dyn FnMut(JsValue)>);
    let onclose = Closure::wrap(Box::new({
        let terminal = terminal.clone();
        move |_event: JsValue| {
            if terminal.get().is_none() {
                terminal.set(Some(Errno::ENOTCONN));
            }
        }
    }) as Box<dyn FnMut(JsValue)>);
    Reflect::set(port, &"onmessage".into(), onmessage.as_ref()).map_err(js_errno)?;
    let result = async {
        port_method(port, "addEventListener")?
            .call2(port, &"close".into(), onclose.as_ref())
            .map_err(js_errno)?;
        Reflect::set(port, &"onmessageerror".into(), onclose.as_ref()).map_err(js_errno)?;
        port_method(port, "start")?.call0(port).map_err(js_errno)?;
        let post = port_method(port, "postMessage")?;
        let send = |bytes: &[u8]| -> Result<()> {
            let m = js_sys::Object::new();
            Reflect::set(&m, &"type".into(), &"frame".into()).map_err(js_errno)?;
            Reflect::set(&m, &"bytes".into(), &Uint8Array::from(bytes).buffer())
                .map_err(js_errno)?;
            post.call1(port, &m).map_err(js_errno)?;
            Ok(())
        };
        loop {
            if revoked.get() || crate::now_ms() >= expires {
                let errno = if revoked.get() {
                    Errno::EACCES
                } else {
                    Errno::ESTALE
                };
                let end = encode_frame(&OsfsFrame::Closed { errno })?;
                let _ = sock.write(id, &end, &[], crate::now_ms() + 1000).await;
                send(&end)?;
                break;
            }
            let count = queue.borrow().len().min(32768);
            if count > 0 {
                let bytes: Vec<_> = queue.borrow_mut().drain(..count).collect();
                sock.write(id, &bytes, &[], expires).await?;
            }
            // An ordered close can follow acknowledged writes in the same
            // turn. Deliver all received bytes before reporting transport loss.
            let queue_empty = queue.borrow().is_empty();
            if let Some(errno) = terminal.get()
                && queue_empty
            {
                // EOF preserves a truncated final frame on an interrupted
                // stream so its receiver can classify each outstanding call.
                if !matches!(
                    errno,
                    Errno::ENOTCONN
                        | Errno::ENODEV
                        | Errno::EPIPE
                        | Errno::ECONNRESET
                        | Errno::ETIMEDOUT
                ) {
                    let end = encode_frame(&OsfsFrame::Closed { errno })?;
                    sock.write(id, &end, &[], expires.min(crate::now_ms() + 1000))
                        .await?;
                }
                break;
            }
            let msg = sock
                .call(
                    json!({"op":"recvmsg","sockId":id,"sabStream":true,"bufLen":32768,"maxFds":0}),
                )
                .await?;
            if msg["wouldBlock"] == true {
                if queue.borrow().is_empty() {
                    pause().await?;
                }
                continue;
            }
            let data: Bytes = from_value(msg["data"].clone())?;
            if data.0.is_empty() {
                break;
            }
            send(&data.0)?;
        }
        Ok(())
    }
    .await;
    let _ = Reflect::set(port, &"onmessage".into(), &JsValue::NULL);
    let _ = Reflect::set(port, &"onmessageerror".into(), &JsValue::NULL);
    if let Ok(remove) = port_method(port, "removeEventListener") {
        let _ = remove.call2(port, &"close".into(), onclose.as_ref());
    }
    if let Ok(post) = port_method(port, "postMessage") {
        let _ = post.call1(
            port,
            &crate::vfs_engine::json_to_js(&json!({"type":"close"})).unwrap_or_default(),
        );
    }
    if let Ok(close) = port_method(port, "close") {
        let _ = close.call0(port);
    }
    result
}

/// AF_UNIX adapter used by mountd's same-instance sharefs attach. The
/// callback is the worker's existing sockRequest dispatcher (including SAB
/// ring initialization, SCM_RIGHTS offsets and readiness), owned by proxy.
struct GuestStream {
    socket: SocketOps,
    id: u32,
    reading: RefCell<Option<vfs::BoxFuture<'static, Vec<u8>>>>,
    writing: RefCell<Option<vfs::BoxFuture<'static, usize>>>,
}
impl vfs::sharefs_ipc::ByteStream for GuestStream {
    fn schedule_drain(&self, drain: std::pin::Pin<Box<dyn std::future::Future<Output = ()>>>) {
        wasm_bindgen_futures::spawn_local(drain);
    }
    fn notify_loss(&self, provider: &Rc<vfs::ProviderState>) {
        let provider = provider.clone();
        wasm_bindgen_futures::spawn_local(async move { provider.lose() });
    }
    fn poll_write(
        &self,
        cx: &mut std::task::Context<'_>,
        bytes: &[u8],
    ) -> std::task::Poll<Result<usize>> {
        let mut pending = self.writing.borrow_mut();
        let f = pending.get_or_insert_with(|| {
            let sock = self.socket.clone();
            let id = self.id;
            let part = bytes[..bytes.len().min(16 * 1024)].to_vec();
            Box::pin(async move {
                sock.write_some(id, &part, &[], crate::now_ms() + 15000)
                    .await
            })
        });
        let result = f.as_mut().poll(cx);
        if result.is_ready() {
            *pending = None;
        }
        result
    }
    fn poll_read(
        &self,
        cx: &mut std::task::Context<'_>,
        bytes: &mut [u8],
    ) -> std::task::Poll<Result<usize>> {
        let mut pending = self.reading.borrow_mut();
        let f = pending.get_or_insert_with(|| {
            let sock = self.socket.clone();
            let id = self.id;
            let len = bytes.len();
            Box::pin(async move {
                loop {
                    if let Some(v) = sock.read(id, len).await? {
                        return Ok(v);
                    }
                    pause().await?;
                }
            })
        });
        let result = f.as_mut().poll(cx);
        if result.is_ready() {
            *pending = None;
        }
        result.map(|r| {
            r.and_then(|v| {
                bytes
                    .get_mut(..v.len())
                    .ok_or(Errno::EIO)?
                    .copy_from_slice(&v);
                Ok(v.len())
            })
        })
    }
}
impl Drop for GuestStream {
    fn drop(&mut self) {
        let sock = self.socket.clone();
        let fd = self.id;
        wasm_bindgen_futures::spawn_local(async move {
            sock.close(fd).await;
        });
    }
}

impl ExportBridge {
    pub(crate) fn has_ipc_export(&self, id: &str) -> bool {
        self.exports
            .borrow()
            .get(id)
            .is_some_and(|entry| entry.transports.contains(&TransportKind::Ipc))
    }

    /// Mountd tries this local registry and socket first when selecting a transport.
    pub async fn connect_share_ipc(
        &self,
        proxy: u32,
        id: &str,
        rule: ExportRule,
        password: &str,
        socket_op: Function,
    ) -> Result<(Rc<vfs::MountBacking>, Handle)> {
        if !valid_id(id) {
            return Err(Errno::EINVAL);
        }
        let export = self
            .exports
            .borrow()
            .get(id)
            .cloned()
            .ok_or(Errno::ENOENT)?;
        if crate::now_ms() >= export.expires_at {
            return Err(Errno::ESTALE);
        }
        if !export.transports.contains(&TransportKind::Ipc) {
            return Err(Errno::EPROTONOSUPPORT);
        }
        let socket = SocketOps {
            pid: proxy,
            op: socket_op,
        };
        if !password.is_empty() {
            let now = crate::now_ms();
            let mut attempts = export.password_attempts.borrow_mut();
            attempts.retain(|t| now.saturating_sub(*t) < 60_000);
            if attempts.len() >= 5 {
                return Err(Errno::EAGAIN);
            }
            if !export
                .password_hash
                .as_deref()
                .is_some_and(|h| kernel::accounts::verify_password(password, h))
            {
                attempts.push_back(now);
                return Err(Errno::EACCES);
            }
        }
        let fd = socket.create().await?;
        struct Receipt<'a>(&'a Published, u32);
        impl Drop for Receipt<'_> {
            fn drop(&mut self) {
                self.0.password_sockets.borrow_mut().remove(&self.1);
            }
        }
        let _receipt = Receipt(&export, fd);
        if !password.is_empty() {
            export.password_sockets.borrow_mut().insert(fd, proxy);
        }
        let (_, peer) = socket.connect_to(fd, &export_ipc_sock(id)).await?;
        if peer.uid == 0 || peer.pid != export.daemon {
            socket.close(fd).await;
            return Err(Errno::EACCES);
        }
        mount_stream(socket, fd, rule.intersect(export.rule), export.expires_at).await
    }
}

/// Receiver for a negotiated WebRTC, relay, or explicit cross-tab binary stream.
/// The host transfers the port from `connectExportTransport().takePort()` before
/// any RPC. Plaintext `{ type: "message" }` JSON fallback is strictly rejected
/// (`EACCES`) on negotiated remote tunnel ports; binary `{ type: "frame" }`
/// framing is mandatory.
pub async fn connect_share_port(
    revoked: Rc<Cell<bool>>,
    proxy: u32,
    port: JsValue,
    expires_at: u64,
    rule: ExportRule,
    socket_op: Function,
) -> Result<(Rc<vfs::MountBacking>, Handle)> {
    if expires_at <= crate::now_ms() {
        return Err(Errno::ESTALE);
    }
    let socket = SocketOps {
        pid: proxy,
        op: socket_op,
    };
    let (a, b) = socket.pair().await?;
    let pump = socket.clone();
    wasm_bindgen_futures::spawn_local(async move {
        let _ = pump_port(
            &pump,
            a,
            &port,
            expires_at,
            &revoked,
            PortMessagePolicy::NegotiatedRemote,
        )
        .await;
        pump.close(a).await;
    });
    mount_stream(socket, b, rule, expires_at).await
}

async fn mount_stream(
    socket: SocketOps,
    fd: u32,
    rule: ExportRule,
    expires_at: u64,
) -> Result<(Rc<vfs::MountBacking>, Handle)> {
    let stream = GuestStream {
        socket,
        id: fd,
        reading: RefCell::default(),
        writing: RefCell::default(),
    };
    let (backing, root) = vfs::sharefs_ipc::IpcShareTransport::connect(stream, rule)
        .await?
        .into_backing();
    let provider = Rc::downgrade(&backing.provider);
    wasm_bindgen_futures::spawn_local(async move {
        let delay = expires_at.saturating_sub(crate::now_ms()).min(3_600_000) as u32;
        if crate::helper::sleep_ms(delay).await.is_ok()
            && let Some(provider) = provider.upgrade()
        {
            provider.expire();
        }
    });
    Ok((backing, root))
}

#[cfg(test)]
mod tests {
    use super::*;
    use abi::fs::{FsId, OpenOptions};
    use vfs::{Filesystem, ReleaseQueue, memfs::MemFs, now_or_never};
    fn dir() -> FileRef {
        let cred = peer_cred(PeerIdentity {
            uid: 1001,
            gid: 42,
            groups: vec![],
        });
        let fs: Rc<dyn Filesystem> = Rc::new(MemFs::new(
            FsId("disk".into()),
            7,
            1001,
            42,
            0o775,
            Box::new(|| (1, 0)),
        ));
        let h = fs.root();
        let opt = *OpenOptions::new().read(true);
        let open = now_or_never(fs.open(&cred, &h, &opt)).unwrap().unwrap();
        FileRef::new(fs, open, h, cred, &opt, &ReleaseQueue::new())
    }
    #[test]
    fn process_exit_unlinks_only_the_original_socket_inodes() {
        let dir = dir();
        let fs = dir.fs();
        let cred = dir.cred();
        let h = dir.handle();
        let bridge = ExportBridge::default();
        let unit = ServiceGrant {
            peer: PeerCred {
                pid: 8,
                uid: 1001,
                gid: 42,
            },
            export_impersonate: true,
        };
        for name in ["control.sock", "transport.sock"] {
            let entry = now_or_never(fs.mksock(cred, h, name, 0o666))
                .unwrap()
                .unwrap();
            now_or_never(bridge.track_listener(
                &unit,
                dir.clone(),
                name.to_owned(),
                entry.handle.fs.dev(),
                entry.handle.node.ino,
            ))
            .unwrap()
            .unwrap();
        }
        now_or_never(fs.unlink(cred, h, "control.sock"))
            .unwrap()
            .unwrap();
        let replacement = now_or_never(fs.mkdir(cred, h, "control.sock", 0o700))
            .unwrap()
            .unwrap();
        now_or_never(bridge.release_process(unit.peer.pid)).unwrap();
        assert_eq!(
            now_or_never(fs.lookup(cred, h, "control.sock"))
                .unwrap()
                .unwrap()
                .handle,
            replacement.handle
        );
        assert_eq!(
            now_or_never(fs.lookup(cred, h, "transport.sock")).unwrap(),
            Err(Errno::ENOENT)
        );
    }

    #[test]
    fn scoped_admission_is_single_use_and_bound_to_root_process_rule_and_lease() {
        let root = dir();
        let unit = ServiceGrant {
            peer: PeerCred {
                pid: 14,
                uid: 500,
                gid: 500,
            },
            export_impersonate: true,
        };
        let rule = ExportRule {
            writable: true,
            execute: false,
        };
        let ex = Rc::new(Published {
            daemon: 14,
            manager_uid: None,
            dirfd: 9,
            root: root.clone(),
            expires_at: crate::now_ms() + 60_000,
            rule,
            transports: vec![TransportKind::Ipc, TransportKind::Relay],
            publisher_account: Some(9988),
            relay: None,
            password_hash: None,
            password_attempts: RefCell::default(),
            password_sockets: RefCell::default(),
        });
        let bridge = ExportBridge::default();
        bridge.exports.borrow_mut().insert("one".into(), ex.clone());
        for (transport, peer_uid, password_auth, may_write) in [
            (TransportKind::Ipc, 1001, false, true),
            (TransportKind::Ipc, 2002, false, false),
            (TransportKind::Ipc, 2002, true, true),
            (TransportKind::Relay, 1001, false, false),
            (TransportKind::Relay, 2002, false, false),
            (TransportKind::Relay, 2002, true, true),
        ] {
            let header = bridge
                .mint(
                    "one",
                    &ex,
                    VerifiedPeer {
                        identity: PeerIdentity {
                            uid: peer_uid,
                            gid: 400,
                            groups: if transport == TransportKind::Relay {
                                vec![42]
                            } else {
                                vec![]
                            },
                        },
                        password_auth,
                        expires_at: ex.expires_at,
                        rule,
                    },
                    transport,
                )
                .unwrap();
            let mut altered = header.clone();
            altered.rule.execute = true;
            assert_eq!(
                now_or_never(bridge.redeem(&unit, 9, &root, &altered))
                    .unwrap()
                    .unwrap_err(),
                Errno::EACCES
            );
            assert!(
                now_or_never(bridge.redeem(&unit, 9, &dir(), &header))
                    .unwrap()
                    .is_err()
            );
            now_or_never(bridge.redeem(&unit, 9, &root, &header))
                .unwrap()
                .unwrap();
            assert!(
                now_or_never(bridge.redeem(&unit, 9, &root, &header))
                    .unwrap()
                    .is_err()
            );
            let dir = bridge
                .check_session(&unit, 9, &root, &header.cap)
                .unwrap()
                .dir
                .clone();
            let created = now_or_never(dir.at(
                &dir.root(),
                AtOp::Mkdir {
                    name: format!("dir-{transport:?}-{peer_uid}-{password_auth}"),
                    mode: 0o777,
                    umask: 0o077,
                },
            ))
            .unwrap();
            if !may_write {
                assert_eq!(created.unwrap_err(), Errno::EACCES);
                now_or_never(bridge.remove_cap(&header.cap)).unwrap();
                continue;
            }
            let OsfsResponse::Entry(created) = created.unwrap() else {
                panic!("expected directory")
            };
            assert_eq!((created.metadata.uid, created.metadata.mode), (1001, 0o700));
            assert!(bridge.check_session(&unit, 10, &root, &header.cap).is_err());
            let untrusted = ServiceGrant {
                peer: unit.peer,
                export_impersonate: false,
            };
            assert!(
                bridge
                    .check_session(&untrusted, 9, &root, &header.cap)
                    .is_err()
            );
            now_or_never(bridge.remove_cap(&header.cap)).unwrap();
            assert!(bridge.check_session(&unit, 9, &root, &header.cap).is_err());
        }
        let forged = PeerIdentityCap {
            token: "00".repeat(32),
        };
        assert!(bridge.get_cap(&forged).is_err());
        now_or_never(bridge.release_process(14)).unwrap();
        assert!(bridge.exports.borrow().is_empty());
        assert_eq!(
            authorize(&ServiceGrant {
                peer: PeerCred {
                    pid: 1,
                    uid: 0,
                    gid: 0
                },
                export_impersonate: true
            }),
            Err(Errno::EPERM)
        );
    }

    #[test]
    fn negotiated_remote_ports_reject_plaintext_json_message_fallback() {
        for transport in [TransportKind::Relay, TransportKind::P2p] {
            let policy = PortMessagePolicy::for_transport(transport);
            assert_eq!(policy, PortMessagePolicy::NegotiatedRemote);
            assert_eq!(
                classify_port_message(policy, Some("message")),
                PortMessageAction::Reject(Errno::EACCES)
            );
            assert_eq!(
                classify_port_message(policy, Some("send")),
                PortMessageAction::Reject(Errno::EACCES)
            );
            assert_eq!(
                classify_port_message(policy, Some("frame")),
                PortMessageAction::BinaryFrame
            );
            assert_eq!(
                classify_port_message(policy, Some("closed")),
                PortMessageAction::Closed
            );
            assert_eq!(
                classify_port_message(policy, Some("transport")),
                PortMessageAction::Ignore
            );
            assert_eq!(
                classify_port_message(policy, Some("rekey")),
                PortMessageAction::Ignore
            );
        }

        let ipc_policy = PortMessagePolicy::for_transport(TransportKind::Ipc);
        assert_eq!(ipc_policy, PortMessagePolicy::ExplicitLocalIpc);
        assert_eq!(
            classify_port_message(ipc_policy, Some("message")),
            PortMessageAction::JsonMessage
        );
        assert_eq!(
            classify_port_message(ipc_policy, Some("send")),
            PortMessageAction::Reject(Errno::EACCES)
        );
    }

    #[test]
    fn validate_remote_claim_enforces_transport_account_password_and_principal_binding() {
        let valid_kid = "0123456789abcdef".repeat(6);
        let pinned_peer = AuthenticatedPeerBinding {
            expected_peer_uid: 88,
            expected_mounter_id: format!("mounter:88:{}", "b".repeat(64)),
            expected_peer_user: None,
            peer_key_id_hex: valid_kid.clone(),
            auth_mode: PeerAuthMode::Pinned,
            pinned_uid: Some(88),
            sas_fingerprint: None,
            sas_confirmed_uid: None,
        };
        let base = RelayClaim {
            export_id: "00000000-0000-0000-0000-000000000001".into(),
            session: "00000000-0000-0000-0000-000000000002".into(),
            transport: TransportKind::Relay,
            publisher_account: 77,
            peer_identity: PeerIdentity {
                uid: 88,
                gid: 88,
                groups: vec![],
            },
            password_auth: false,
            expires_at: 999_999,
            rule: ExportRule {
                writable: false,
                execute: false,
            },
        };
        assert_eq!(
            validate_remote_claim(
                &base,
                &base.export_id,
                &base.session,
                TransportKind::Relay,
                Some(77),
                false,
                &pinned_peer,
                false,
            ),
            Ok(())
        );
        // B1: Pinned principal UID mismatch vs `/admit` claim UID MUST fail closed with EACCES.
        let swapped_claim = RelayClaim {
            export_id: base.export_id.clone(),
            session: base.session.clone(),
            peer_identity: PeerIdentity {
                uid: 42,
                gid: 42,
                groups: vec![],
            },
            ..base
        };
        assert_eq!(
            validate_remote_claim(
                &swapped_claim,
                &base.export_id,
                &base.session,
                TransportKind::Relay,
                Some(77),
                false,
                &pinned_peer,
                false,
            ),
            Err(Errno::EACCES)
        );
        // B1: Mismatched mounter_id UID, malformed key ID, or overflow UID fails closed with EACCES.
        let mut bad_mounter = pinned_peer.clone();
        bad_mounter.expected_mounter_id = format!("mounter:42:{}", "b".repeat(64));
        assert_eq!(
            validate_remote_claim(
                &base,
                &base.export_id,
                &base.session,
                TransportKind::Relay,
                Some(77),
                false,
                &bad_mounter,
                false,
            ),
            Err(Errno::EACCES)
        );
        let mut bad_kid = pinned_peer.clone();
        bad_kid.peer_key_id_hex = "ABCD".repeat(24);
        assert_eq!(
            validate_remote_claim(
                &base,
                &base.export_id,
                &base.session,
                TransportKind::Relay,
                Some(77),
                false,
                &bad_kid,
                false,
            ),
            Err(Errno::EACCES)
        );
        // B1: Pinned mode without an explicit trusted `pinned_uid` (or with mismatched `pinned_uid`)
        // MUST fail closed with EACCES so a key-only pin can never adopt a relay-announced UID.
        let mut missing_pinned_uid = pinned_peer.clone();
        missing_pinned_uid.pinned_uid = None;
        assert_eq!(
            validate_remote_claim(
                &base,
                &base.export_id,
                &base.session,
                TransportKind::Relay,
                Some(77),
                false,
                &missing_pinned_uid,
                false,
            ),
            Err(Errno::EACCES)
        );
        let mut wrong_pinned_uid = pinned_peer.clone();
        wrong_pinned_uid.pinned_uid = Some(42);
        assert_eq!(
            validate_remote_claim(
                &base,
                &base.export_id,
                &base.session,
                TransportKind::Relay,
                Some(77),
                false,
                &wrong_pinned_uid,
                false,
            ),
            Err(Errno::EACCES)
        );
        // B1: SAS-confirmed mounts must carry both fingerprint and matching confirmed UID.
        let sas_peer = AuthenticatedPeerBinding {
            expected_peer_uid: 88,
            expected_mounter_id: "mounter:88:".into(),
            expected_peer_user: Some("alice".into()),
            peer_key_id_hex: valid_kid,
            auth_mode: PeerAuthMode::Sas,
            pinned_uid: None,
            sas_fingerprint: Some("ABCD-EF01-2345-6789-ABCD-EF01".into()),
            sas_confirmed_uid: Some(88),
        };
        assert_eq!(
            validate_remote_claim(
                &base,
                &base.export_id,
                &base.session,
                TransportKind::Relay,
                Some(77),
                false,
                &sas_peer,
                false,
            ),
            Ok(())
        );
        let mut sas_missing_uid = sas_peer.clone();
        sas_missing_uid.sas_confirmed_uid = None;
        assert_eq!(
            validate_remote_claim(
                &base,
                &base.export_id,
                &base.session,
                TransportKind::Relay,
                Some(77),
                false,
                &sas_missing_uid,
                false,
            ),
            Err(Errno::EACCES)
        );
        let mut sas_wrong_uid = sas_peer.clone();
        sas_wrong_uid.sas_confirmed_uid = Some(99);
        assert_eq!(
            validate_remote_claim(
                &base,
                &base.export_id,
                &base.session,
                TransportKind::Relay,
                Some(77),
                false,
                &sas_wrong_uid,
                false,
            ),
            Err(Errno::EACCES)
        );
        let mut sas_empty_fp = sas_peer.clone();
        sas_empty_fp.sas_fingerprint = Some(String::new());
        assert_eq!(
            validate_remote_claim(
                &base,
                &base.export_id,
                &base.session,
                TransportKind::Relay,
                Some(77),
                false,
                &sas_empty_fp,
                false,
            ),
            Err(Errno::EACCES)
        );
        // Relay flipping password_auth on an ACL-only export MUST fail closed with EACCES.
        let mut forged_pw = RelayClaim {
            password_auth: true,
            export_id: base.export_id.clone(),
            session: base.session.clone(),
            peer_identity: base.peer_identity.clone(),
            ..base
        };
        assert_eq!(
            validate_remote_claim(
                &forged_pw,
                &base.export_id,
                &base.session,
                TransportKind::Relay,
                Some(77),
                false,
                &pinned_peer,
                false,
            ),
            Err(Errno::EACCES)
        );
        // Matching password-protected export succeeds.
        assert_eq!(
            validate_remote_claim(
                &forged_pw,
                &base.export_id,
                &base.session,
                TransportKind::Relay,
                Some(77),
                true,
                &pinned_peer,
                false,
            ),
            Ok(())
        );
        // Revoked relay credential or IPC transport MUST fail closed with EACCES.
        assert_eq!(
            validate_remote_claim(
                &base,
                &base.export_id,
                &base.session,
                TransportKind::Relay,
                Some(77),
                false,
                &pinned_peer,
                true,
            ),
            Err(Errno::EACCES)
        );
        forged_pw.transport = TransportKind::Ipc;
        assert_eq!(
            validate_remote_claim(
                &forged_pw,
                &base.export_id,
                &base.session,
                TransportKind::Ipc,
                Some(77),
                true,
                &pinned_peer,
                false,
            ),
            Err(Errno::EACCES)
        );
        // Wrong publisher account or mismatched transport fails closed with EACCES.
        assert_eq!(
            validate_remote_claim(
                &base,
                &base.export_id,
                &base.session,
                TransportKind::Relay,
                Some(99),
                false,
                &pinned_peer,
                false,
            ),
            Err(Errno::EACCES)
        );
        assert_eq!(
            validate_remote_claim(
                &base,
                &base.export_id,
                &base.session,
                TransportKind::P2p,
                Some(77),
                false,
                &pinned_peer,
                false,
            ),
            Err(Errno::EACCES)
        );
    }
}
