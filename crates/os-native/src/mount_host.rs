//! Kernel-side `/run/mount/host.sock` server so `/usr/bin/mountd` runs 100% offline on `os-native`.

use crate::export_host::NativeExportBridge;
use crate::host_dir_fs::mount_native_host_directory;
use crate::kernel_rpc::RightsFd;
use abi::Errno;
use abi::mount_ctl::MAX_FRAME_BYTES;
use abi::mount_ctl::{
    MOUNT_HOST_SOCK, MountBackendOp, MountBackendRequest, SourceInfo, SourceKind, SourceState,
    decode_frame, encode_frame,
};
use abi::socket::PeerCred;
use abi::{mount_flags, umount_flags};
use os_kernel::proc_table::LocalProcessTable;
use serde_json::{Value, json};
use std::cell::RefCell;
use std::collections::HashMap;
use std::path::PathBuf;
use std::rc::Rc;
use vfs::hostfs::HostGrant;
use vfs::unix_sock::{InFlightFd, SockId, SockType, SocketInodeKey, UnixSocketTable};
use vfs::{FsType, MountBacking, MountFlags, StartAnchor, Vfs};

const KERNEL_HOST_PID: u32 = 1;
const MAX_REGISTERED_HOST_FOLDERS: usize = 64;

/// A host Linux directory explicitly consented by the user via the native Mounts portal
/// (`MountConsentAction::PickHostFolder`), mountable as `fstype = "hostfs"` via `/usr/bin/mountd`.
#[derive(Clone, Debug)]
pub struct RegisteredHostFolder {
    pub id: String,
    pub host_path: PathBuf,
    pub label: String,
    pub writable: bool,
    pub execute: bool,
    pub owner_uid: u32,
}

pub struct MountHostServer {
    listener_id: Option<SockId>,
    clients: HashMap<SockId, Client>,
    host_folders: HashMap<String, RegisteredHostFolder>,
    next_host_generation: u64,
}

struct Client {
    buffer: Vec<u8>,
    daemon: PeerCred,
    forwarded_peer: Option<PeerCred>,
    invalid_rights: bool,
}

impl Client {
    fn new(daemon: PeerCred) -> Self {
        Self {
            buffer: Vec::new(),
            daemon,
            forwarded_peer: None,
            invalid_rights: false,
        }
    }

    fn receive_right(&mut self, peer: Option<PeerCred>) {
        if self.forwarded_peer.is_some() || peer.is_none() {
            self.invalid_rights = true;
        } else {
            self.forwarded_peer = peer;
        }
    }

    fn receive_bytes(
        &mut self,
        data: &[u8],
    ) -> Result<Option<(PeerCred, MountBackendRequest)>, Errno> {
        if self.invalid_rights {
            return Err(Errno::EACCES);
        }
        if data.len() > MAX_FRAME_BYTES - self.buffer.len() {
            return Err(Errno::E2BIG);
        }
        self.buffer.extend_from_slice(data);
        if !self.buffer.contains(&b'\n') {
            if self.buffer.len() == MAX_FRAME_BYTES {
                return Err(Errno::E2BIG);
            }
            return Ok(None);
        }
        let peer = self.forwarded_peer.ok_or(Errno::EACCES)?;
        Ok(Some((
            peer,
            decode_frame(&self.buffer).map_err(|e| e.errno)?,
        )))
    }
}

fn live_peer(
    procs: &LocalProcessTable,
    vfs: &Vfs,
    peer: PeerCred,
) -> Result<os_kernel::proc_table::ProcSnapshot, Errno> {
    let proc = procs.proc_snapshot(peer.pid).ok_or(Errno::ESRCH)?;
    if proc.state == abi::ProcState::Zombie {
        return Err(Errno::ESRCH);
    }
    let cred = vfs.process_cred(peer.pid)?;
    if (proc.uid, proc.gid) != (peer.uid, peer.gid)
        || (cred.identity.id, cred.identity.group) != (peer.uid, peer.gid)
    {
        return Err(Errno::EACCES);
    }
    Ok(proc)
}

fn authorized_daemon(procs: &LocalProcessTable, vfs: &Vfs, peer: PeerCred) -> bool {
    peer.uid == 0
        && live_peer(procs, vfs, peer)
            .is_ok_and(|p| matches!(p.path.as_str(), "/usr/bin/mountd" | "/usr/bin/mountd.wasm"))
}

fn close_socket(socks: &mut UnixSocketTable, socket: SockId, rights: &mut HashMap<u32, RightsFd>) {
    if let Ok(batch) = socks.close(KERNEL_HOST_PID, socket, 1) {
        release_dropped(batch.dropped_fds, rights);
    }
}

fn release_dropped(fds: Vec<InFlightFd>, rights: &mut HashMap<u32, RightsFd>) {
    for fd in fds {
        if let InFlightFd::Pty { handle, .. } = fd {
            rights.remove(&handle);
        }
    }
}

impl Default for MountHostServer {
    fn default() -> Self {
        Self::new()
    }
}

impl MountHostServer {
    pub fn new() -> Self {
        Self {
            listener_id: None,
            clients: HashMap::new(),
            host_folders: HashMap::new(),
            next_host_generation: 1,
        }
    }

    /// Register a canonicalized host Linux directory as a consented `hostfs` mount source owned by
    /// `owner_uid`. Returns `(source_id, label, writable)`.
    pub fn register_host_folder(
        &mut self,
        host_path: PathBuf,
        writable: bool,
        execute: bool,
        owner_uid: u32,
    ) -> Result<(String, String, bool), Errno> {
        if self.host_folders.len() >= MAX_REGISTERED_HOST_FOLDERS {
            return Err(Errno::ENOSPC);
        }
        let canon = std::fs::canonicalize(&host_path).map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => Errno::ENOENT,
            std::io::ErrorKind::PermissionDenied => Errno::EACCES,
            _ => Errno::EINVAL,
        })?;
        let meta = std::fs::symlink_metadata(&canon).map_err(|_| Errno::ENOENT)?;
        if !meta.file_type().is_dir() {
            return Err(Errno::ENOTDIR);
        }
        let label = canon
            .file_name()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("host")
            .chars()
            .take(64)
            .collect::<String>();
        let id = format!("src:host:{}", crate::dev_backend::new_uuid_v4());
        self.host_folders.insert(
            id.clone(),
            RegisteredHostFolder {
                id: id.clone(),
                host_path: canon,
                label: label.clone(),
                writable,
                execute,
                owner_uid,
            },
        );
        Ok((id, label, writable))
    }

    /// Verify and renew a previously registered host folder source owned by `owner_uid` (or root).
    pub fn renew_host_folder(
        &mut self,
        source_id: &str,
        writable: bool,
        owner_uid: u32,
    ) -> Result<(), Errno> {
        let rec = self.host_folders.get_mut(source_id).ok_or(Errno::ENOENT)?;
        if owner_uid != 0 && rec.owner_uid != owner_uid {
            return Err(Errno::EACCES);
        }
        let meta = std::fs::symlink_metadata(&rec.host_path).map_err(|_| Errno::ENOENT)?;
        if !meta.file_type().is_dir() {
            return Err(Errno::ENOTDIR);
        }
        rec.writable = writable;
        Ok(())
    }

    /// Forget a previously registered host folder source owned by `owner_uid` (or root).
    pub fn forget_host_folder(&mut self, source_id: &str, owner_uid: u32) -> Result<(), Errno> {
        let rec = self.host_folders.get(source_id).ok_or(Errno::ENOENT)?;
        if owner_uid != 0 && rec.owner_uid != owner_uid {
            return Err(Errno::EACCES);
        }
        self.host_folders.remove(source_id);
        Ok(())
    }

    /// Ensure `/run/mount/host.sock` (`0600`, uid 0) is bound and listening on the live `/run` mount.
    pub async fn ensure_bound(&mut self, vfs: &Vfs, socks: &mut UnixSocketTable) {
        if let Some(id) = self.listener_id {
            if socks.describe(KERNEL_HOST_PID, id).is_ok() {
                return;
            }
            self.listener_id = None;
        }
        let _ = vfs
            .mkdirat(KERNEL_HOST_PID, StartAnchor::Root, "/run/mount", 0o755)
            .await;
        let _ = vfs
            .unlinkat(KERNEL_HOST_PID, StartAnchor::Root, MOUNT_HOST_SOCK, false)
            .await;
        let cred = PeerCred {
            pid: 1,
            uid: 0,
            gid: 0,
        };
        let Ok(sock_id) = socks.create(KERNEL_HOST_PID, SockType::Stream, cred) else {
            return;
        };
        let _ = socks.set_nonblock(KERNEL_HOST_PID, sock_id, true);
        if socks
            .begin_bind(KERNEL_HOST_PID, sock_id, MOUNT_HOST_SOCK)
            .is_err()
        {
            let _ = socks.close(KERNEL_HOST_PID, sock_id, 1);
            return;
        }
        match vfs
            .mksockat_with_parent(KERNEL_HOST_PID, StartAnchor::Root, MOUNT_HOST_SOCK, 0o600)
            .await
        {
            Ok((entry, _pin, _parent, _name)) => {
                let key = SocketInodeKey {
                    fs_id: entry.handle.fs.clone(),
                    node: entry.handle.node,
                };
                if socks
                    .finish_bind(KERNEL_HOST_PID, sock_id, key, MOUNT_HOST_SOCK.to_string())
                    .is_ok()
                    && socks.listen(KERNEL_HOST_PID, sock_id, 32, cred).is_ok()
                {
                    let _ = vfs
                        .setattrat(
                            KERNEL_HOST_PID,
                            StartAnchor::Root,
                            MOUNT_HOST_SOCK,
                            &vfs::SetAttr {
                                mode: Some(0o600),
                                uid: Some(0),
                                gid: Some(0),
                                ..vfs::SetAttr::default()
                            },
                            false,
                        )
                        .await;
                    self.listener_id = Some(sock_id);
                } else {
                    socks.abort_bind(sock_id);
                    let _ = socks.close(KERNEL_HOST_PID, sock_id, 1);
                }
            }
            Err(_) => {
                socks.abort_bind(sock_id);
                let _ = socks.close(KERNEL_HOST_PID, sock_id, 1);
            }
        }
    }

    /// Service any pending connections or requests from `mountd`.
    pub async fn tick(
        &mut self,
        vfs: &Vfs,
        socks: &mut UnixSocketTable,
        procs: &Rc<RefCell<LocalProcessTable>>,
        root_volume_uuid: Option<&str>,
        exports: &NativeExportBridge,
        rights: &mut HashMap<u32, RightsFd>,
    ) -> bool {
        let mut did_work = false;
        let Some(listener_id) = self.listener_id else {
            return false;
        };
        let root_cred = PeerCred {
            pid: 1,
            uid: 0,
            gid: 0,
        };
        while let Ok(accepted) = socks.accept(KERNEL_HOST_PID, listener_id, root_cred) {
            did_work = true;
            if !authorized_daemon(&procs.borrow(), vfs, accepted.peer_cred) {
                close_socket(socks, accepted.sock_id, rights);
                continue;
            }
            let _ = socks.set_nonblock(KERNEL_HOST_PID, accepted.sock_id, true);
            self.clients
                .insert(accepted.sock_id, Client::new(accepted.peer_cred));
        }

        let client_ids: Vec<SockId> = self.clients.keys().copied().collect();
        for cid in client_ids {
            match socks.recvmsg(KERNEL_HOST_PID, cid, MAX_FRAME_BYTES, 1, 0, None) {
                Ok(recv) => {
                    did_work = true;
                    let client = self.clients.get_mut(&cid).unwrap();
                    client.invalid_rights |= recv.out_flags & abi::socket::MSG_CTRUNC != 0
                        || !recv.dropped_fds.is_empty();
                    release_dropped(recv.dropped_fds, rights);
                    for fd in recv.fds {
                        let peer = match fd {
                            InFlightFd::UnixSocket(sid) => {
                                let peer = socks.peer_cred(KERNEL_HOST_PID, sid).ok();
                                close_socket(socks, sid, rights);
                                peer
                            }
                            InFlightFd::Pty { handle, .. } => {
                                rights.remove(&handle);
                                None
                            }
                            _ => None,
                        };
                        client.receive_right(peer);
                    }
                    if recv.data.is_empty() {
                        self.clients.remove(&cid);
                        close_socket(socks, cid, rights);
                        continue;
                    }
                    let received = client.receive_bytes(&recv.data);
                    if !matches!(received, Ok(None)) {
                        let reply = match received {
                            Ok(Some((peer, req)))
                                if authorized_daemon(&procs.borrow(), vfs, client.daemon) =>
                            {
                                handle_backend_op(
                                    vfs,
                                    procs,
                                    peer,
                                    req,
                                    root_volume_uuid,
                                    exports,
                                    &mut self.host_folders,
                                    &mut self.next_host_generation,
                                )
                                .await
                            }
                            Err(e) => Err(e),
                            _ => Err(Errno::EACCES),
                        };
                        if let Ok(encoded) = encode_frame(&reply) {
                            let _ = socks.sendmsg(
                                KERNEL_HOST_PID,
                                cid,
                                &encoded,
                                Vec::new(),
                                None,
                                root_cred,
                                None,
                            );
                        }
                        self.clients.remove(&cid);
                        close_socket(socks, cid, rights);
                    }
                }
                Err(Errno::EAGAIN) => {}
                Err(_) => {
                    self.clients.remove(&cid);
                    close_socket(socks, cid, rights);
                }
            }
        }
        did_work
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_backend_op(
    vfs: &Vfs,
    procs: &Rc<RefCell<LocalProcessTable>>,
    peer: PeerCred,
    req: MountBackendRequest,
    root_volume_uuid: Option<&str>,
    exports: &NativeExportBridge,
    host_folders: &mut HashMap<String, RegisteredHostFolder>,
    next_host_generation: &mut u64,
) -> Result<Value, Errno> {
    let target_pid = req.target_pid.unwrap_or(peer.pid);
    live_peer(&procs.borrow(), vfs, peer)?;
    if peer.uid != 0 && target_pid != peer.pid {
        return Err(Errno::EACCES);
    }
    let cred = vfs.process_cred(target_pid)?;
    match req.op {
        MountBackendOp::Peer {} => {
            let tbl = procs.borrow();
            let snap = tbl.proc_snapshot(target_pid).ok_or(Errno::ESRCH)?;
            Ok(json!(snap.uid))
        }
        MountBackendOp::Sources {} => {
            let mut list = Vec::new();
            if let Some(vol) = root_volume_uuid {
                list.push(SourceInfo {
                    id: format!("volume:{vol}"),
                    kind: SourceKind::CowfsVolume,
                    label: "Root volume".into(),
                    location: format!("cowfs:{vol}"),
                    state: SourceState::Granted,
                    writable: true,
                    execute: true,
                    saved: true,
                    owner_uid: None,
                });
            }
            for rec in host_folders.values() {
                if peer.uid == 0 || rec.owner_uid == peer.uid {
                    list.push(SourceInfo {
                        id: rec.id.clone(),
                        kind: SourceKind::Hostfs,
                        label: rec.label.clone(),
                        location: format!("hostfs:{}", rec.label),
                        state: SourceState::Granted,
                        writable: rec.writable,
                        execute: rec.execute,
                        saved: false,
                        owner_uid: Some(rec.owner_uid),
                    });
                }
            }
            serde_json::to_value(list).map_err(|_| Errno::EIO)
        }
        MountBackendOp::Filesystems {} => {
            let ns = vfs.process_namespace(target_pid)?;
            let ns_id = ns.borrow().id();
            let root = vfs.process_fs_context(target_pid)?.borrow().root.clone();
            let fss = vfs.inspect_filesystems_from(ns_id, &cred, &root).await?;
            serde_json::to_value(fss).map_err(|_| Errno::EIO)
        }
        MountBackendOp::Attachments { include_busy } => {
            let ns = vfs.process_namespace(target_pid)?;
            let ns_id = ns.borrow().id();
            let root = vfs.process_fs_context(target_pid)?.borrow().root.clone();
            let atts = vfs
                .inspect_attachments_from(ns_id, &cred, &root, include_busy)
                .await?;
            serde_json::to_value(atts).map_err(|_| Errno::EIO)
        }
        MountBackendOp::Exports {} => Ok(json!(exports.visible_exports(peer.uid))),
        MountBackendOp::Attach {
            source,
            target,
            fstype,
            flags,
            options,
            owner_uid,
        } => {
            if fstype == "hostfs" {
                let rec = host_folders.get(&source).ok_or(Errno::EACCES)?.clone();
                if peer.uid != 0 && rec.owner_uid != peer.uid {
                    return Err(Errno::EACCES);
                }
                // Auto-create conventional `/mnt/local/<name>` mountpoint directories if missing.
                if let Some(leaf) = target.strip_prefix("/mnt/local/")
                    && !leaf.contains('/')
                    && abi::fs::check_component(leaf).is_ok()
                {
                    let _ = vfs
                        .mkdirat(KERNEL_HOST_PID, StartAnchor::Root, "/mnt", 0o755)
                        .await;
                    let _ = vfs
                        .mkdirat(KERNEL_HOST_PID, StartAnchor::Root, "/mnt/local", 0o755)
                        .await;
                    let dir_mode = if owner_uid.is_some() { 0o700 } else { 0o755 };
                    if vfs
                        .mkdirat(KERNEL_HOST_PID, StartAnchor::Root, &target, dir_mode)
                        .await
                        .is_ok()
                        && let Some(uid) = owner_uid
                    {
                        let _ = vfs
                            .setattrat(
                                KERNEL_HOST_PID,
                                StartAnchor::Root,
                                &target,
                                &vfs::SetAttr {
                                    mode: Some(0o700),
                                    uid: Some(uid),
                                    gid: Some(cred.identity.group),
                                    ..vfs::SetAttr::default()
                                },
                                false,
                            )
                            .await;
                    }
                }
                let st = vfs
                    .statat(target_pid, StartAnchor::Root, &target, false)
                    .await?;
                if (st.mode & abi::S_IFMT) != abi::S_IFDIR {
                    return Err(Errno::ENOTDIR);
                }
                let generation = *next_host_generation;
                *next_host_generation = next_host_generation.saturating_add(1).max(1);
                let grant = HostGrant {
                    owner: cred.identity.clone(),
                    read_only: !rec.writable,
                    execute: rec.execute,
                };
                let clock = Box::new(|| (crate::kernel_actor::now_secs(), 0));
                let fs =
                    mount_native_host_directory(&rec.host_path, grant, generation, clock).await?;
                let backing = Rc::new(
                    MountBacking::new(fs, FsType::HostFs)
                        .with_ceilings(!rec.writable, !rec.execute),
                );
                let mut mflags = MountFlags::from_accepted(flags);
                mflags.nosuid = true;
                mflags.nodev = true;
                if !rec.writable {
                    mflags.rdonly = true;
                }
                if !rec.execute {
                    mflags.noexec = true;
                }
                let locked = if owner_uid.is_some() {
                    mount_flags::MS_NOSUID | mount_flags::MS_NODEV
                } else {
                    0
                };
                let ns = vfs.process_namespace(target_pid)?;
                let mount_cred = if owner_uid.is_none() || peer.uid == 0 {
                    vfs::Cred::root()
                } else {
                    cred.clone()
                };
                let effective_owner = if options
                    .as_deref()
                    .is_some_and(|o| o.split(',').any(|tok| tok.trim() == "allow_other"))
                    && peer.uid == 0
                {
                    None
                } else {
                    owner_uid
                };
                vfs.mount_on_namespace(
                    &ns,
                    &mount_cred,
                    backing,
                    None,
                    &format!("hostfs:{}", rec.label),
                    &target,
                    mflags,
                    locked,
                    effective_owner,
                )
                .await?;
                return Ok(Value::Null);
            }
            vfs.mount(
                target_pid,
                &source,
                &target,
                Some(fstype.as_str()),
                flags,
                options.as_deref(),
            )
            .await?;
            Ok(Value::Null)
        }
        MountBackendOp::Detach {
            target,
            lazy,
            force,
            ..
        } => {
            let mut flags = 0u32;
            if lazy {
                flags |= umount_flags::MNT_DETACH;
            }
            if force {
                flags |= umount_flags::MNT_FORCE;
            }
            vfs.umount2(target_pid, &target, flags).await?;
            Ok(Value::Null)
        }
        MountBackendOp::Remount {
            target,
            flags,
            options,
            ..
        } => {
            vfs.mount(
                target_pid,
                "",
                &target,
                None,
                flags | mount_flags::MS_REMOUNT,
                options.as_deref(),
            )
            .await?;
            Ok(Value::Null)
        }
        MountBackendOp::Forget { source_id } => {
            let rec = host_folders.get(&source_id).ok_or(Errno::ENOENT)?;
            if peer.uid != 0 && rec.owner_uid != peer.uid {
                return Err(Errno::EACCES);
            }
            host_folders.remove(&source_id);
            Ok(Value::Null)
        }
        MountBackendOp::Activate { .. } => Err(Errno::EOPNOTSUPP),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use abi::mount_ctl::ExportSummary;
    use os_core::permissions::Identity;
    use os_kernel::proc_table::{LocalCred, SpawnSpec};
    use vfs::memfs::MemFs;
    use vfs::{Cred, DefaultFilesystemFactory, FsType, MountBacking};

    struct Fixture {
        vfs: Vfs,
        procs: Rc<RefCell<LocalProcessTable>>,
        daemon: PeerCred,
        caller: PeerCred,
        other: PeerCred,
        socks: UnixSocketTable,
        server: MountHostServer,
        exports: NativeExportBridge,
        key: SocketInodeKey,
        rights: HashMap<u32, RightsFd>,
    }

    impl Fixture {
        async fn new() -> Self {
            let root = Rc::new(MemFs::new(
                abi::fs::FsId("root".into()),
                1,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let vfs = Vfs::boot(
                "mounts",
                Rc::new(MountBacking::new(root, FsType::TmpFs)),
                "tmpfs",
                Rc::new(DefaultFilesystemFactory::new(Rc::new(|| (1, 0)))),
            )
            .await
            .unwrap();
            let mut procs = LocalProcessTable::new(
                abi::contract::InstanceIdentity {
                    instance: "test".into(),
                    host: "native".into(),
                },
                1,
            );
            procs.boot_init("native", 1).unwrap();
            let mut spawn = |path: &str, uid| {
                let id = Identity {
                    id: uid,
                    group: uid,
                    groups: [uid].into(),
                };
                let pid = procs
                    .spawn(
                        SpawnSpec::new(path, LocalCred::local_only(id.clone(), 0o022), "native"),
                        1,
                    )
                    .unwrap()
                    .pid;
                vfs.spawn_process(pid, 1, Cred::new(id), None, None, None)
                    .unwrap();
                PeerCred { pid, uid, gid: uid }
            };
            let daemon = spawn("/usr/bin/mountd", 0);
            let caller = spawn("/bin/sh", 1000);
            let other = spawn("/bin/sh", 1001);
            let mut socks = UnixSocketTable::new();
            let root_cred = PeerCred {
                pid: 1,
                uid: 0,
                gid: 0,
            };
            let listener = socks.create(1, SockType::Stream, root_cred).unwrap();
            let key = SocketInodeKey {
                fs_id: abi::fs::FsId("root".into()),
                node: abi::fs::NodeId {
                    ino: 5,
                    generation: 1,
                },
            };
            socks.begin_bind(1, listener, MOUNT_HOST_SOCK).unwrap();
            socks
                .finish_bind(1, listener, key.clone(), MOUNT_HOST_SOCK.into())
                .unwrap();
            socks.listen(1, listener, 8, root_cred).unwrap();
            let mut server = MountHostServer::new();
            server.listener_id = Some(listener);
            Self {
                vfs,
                procs: Rc::new(RefCell::new(procs)),
                daemon,
                caller,
                other,
                socks,
                server,
                exports: NativeExportBridge::default(),
                key,
                rights: HashMap::new(),
            }
        }

        fn connect(&mut self, peer: PeerCred) -> SockId {
            let sid = self.socks.create(peer.pid, SockType::Stream, peer).unwrap();
            self.socks
                .connect(peer.pid, sid, &self.key, MOUNT_HOST_SOCK.into(), peer)
                .unwrap();
            sid
        }

        async fn tick(&mut self) {
            self.server
                .tick(
                    &self.vfs,
                    &mut self.socks,
                    &self.procs,
                    None,
                    &self.exports,
                    &mut self.rights,
                )
                .await;
        }

        fn send(&mut self, sid: SockId, data: &[u8], fds: Vec<InFlightFd>) {
            self.socks
                .sendmsg(self.daemon.pid, sid, data, fds, None, self.daemon, None)
                .unwrap();
        }

        fn reply(&mut self, sid: SockId) -> Result<Value, Errno> {
            let recv = self
                .socks
                .recvmsg(self.daemon.pid, sid, MAX_FRAME_BYTES, 0, 0, None)
                .unwrap();
            decode_frame(&recv.data).unwrap()
        }
    }

    #[tokio::test]
    async fn fragmented_request_keeps_forwarded_nonroot_peer() {
        let mut f = Fixture::new().await;
        let sid = f.connect(f.daemon);
        let pair = f
            .socks
            .socketpair(f.caller.pid, SockType::Stream, f.caller)
            .unwrap();
        f.socks.hold(f.daemon.pid, pair.sock_a, 1).unwrap();
        let frame = encode_frame(&MountBackendRequest {
            target_pid: None,
            op: MountBackendOp::Peer {},
        })
        .unwrap();
        f.send(sid, &frame[..3], vec![InFlightFd::UnixSocket(pair.sock_a)]);
        f.tick().await;
        assert_eq!(f.server.clients.len(), 1);
        f.send(sid, &frame[3..], vec![]);
        f.tick().await;
        assert_eq!(f.reply(sid), Ok(json!(1000)));
    }

    #[tokio::test]
    async fn missing_rights_and_unauthorized_root_daemon_fail_closed() {
        let mut f = Fixture::new().await;
        let other = PeerCred {
            pid: 1,
            uid: 0,
            gid: 0,
        };
        let bad = f.connect(other);
        f.tick().await;
        assert!(f.server.clients.is_empty());
        assert!(
            f.socks
                .recvmsg(other.pid, bad, 1, 0, 0, None)
                .unwrap()
                .data
                .is_empty()
        );
        let sid = f.connect(f.daemon);
        let frame = encode_frame(&MountBackendRequest {
            target_pid: None,
            op: MountBackendOp::Peer {},
        })
        .unwrap();
        f.send(sid, &frame, Vec::new());
        f.tick().await;
        assert_eq!(f.reply(sid), Err(Errno::EACCES));
        let req = MountBackendRequest {
            target_pid: Some(1),
            op: MountBackendOp::Peer {},
        };
        assert_eq!(
            handle_backend_op(
                &f.vfs,
                &f.procs,
                f.caller,
                req,
                None,
                &f.exports,
                &mut f.server.host_folders,
                &mut f.server.next_host_generation,
            )
            .await,
            Err(Errno::EACCES)
        );
    }

    #[tokio::test]
    async fn mount_exports_returns_published_records_only_to_owner_and_root() {
        use crate::export_host::NativeExportGrant;
        use abi::export_ctl::{ExportDirCall, ExportRule, TransportKind};
        let mut f = Fixture::new().await;
        let id = crate::dev_backend::new_uuid_v4();
        let fd = f
            .vfs
            .openat(
                f.caller.pid,
                StartAnchor::Root,
                "/",
                abi::O_RDONLY | abi::O_DIRECTORY,
                0,
            )
            .await
            .unwrap();
        let unit = NativeExportGrant {
            peer: f.caller,
            export_impersonate: true,
        };
        let expiry = (crate::kernel_actor::now_secs() + 90) * 1000;
        f.exports
            .dispatch(
                &f.vfs,
                &f.socks,
                &unit,
                fd,
                ExportDirCall::Publish {
                    id: id.clone(),
                    name: "Project".into(),
                    publisher_pid: f.caller.pid,
                    manager_uid: Some(f.caller.uid),
                    expires_at: expiry,
                    rule: ExportRule {
                        writable: false,
                        execute: true,
                    },
                    password: Some("private".into()),
                    transports: vec![TransportKind::Ipc],
                },
            )
            .await
            .unwrap();
        for peer in [f.caller, f.daemon] {
            let req = MountBackendRequest {
                target_pid: None,
                op: MountBackendOp::Exports {},
            };
            let value = handle_backend_op(
                &f.vfs,
                &f.procs,
                peer,
                req,
                None,
                &f.exports,
                &mut f.server.host_folders,
                &mut f.server.next_host_generation,
            )
            .await
            .unwrap();
            let rows: Vec<ExportSummary> = serde_json::from_value(value).unwrap();
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].id, id);
            assert_eq!(rows[0].name, "Project");
            assert_eq!(rows[0].owner_uid, f.caller.uid);
            assert!(rows[0].password_protected && rows[0].execute);
            assert_eq!(rows[0].transports, ["ipc"]);
        }
        let req = MountBackendRequest {
            target_pid: None,
            op: MountBackendOp::Exports {},
        };
        let hidden = handle_backend_op(
            &f.vfs,
            &f.procs,
            f.other,
            req,
            None,
            &f.exports,
            &mut f.server.host_folders,
            &mut f.server.next_host_generation,
        )
        .await
        .unwrap();
        assert_eq!(hidden, serde_json::json!([]));
    }

    #[tokio::test]
    async fn registered_host_folder_attaches_reads_and_enforces_owner_isolation() {
        let mut f = Fixture::new().await;
        let dir = std::env::temp_dir().join(format!(
            "os-native-mount-host-test-{}-{}",
            std::process::id(),
            crate::dev_backend::new_uuid_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("greeting.txt"), b"hello-hostfs").unwrap();

        let (source_id, label, writable) = f
            .server
            .register_host_folder(dir.clone(), true, false, f.caller.uid)
            .unwrap();
        assert!(source_id.starts_with("src:host:"));
        assert!(!label.is_empty());
        assert!(writable);

        // Visible to owner, hidden from other non-root UID.
        let src_req = MountBackendRequest {
            target_pid: None,
            op: MountBackendOp::Sources {},
        };
        let owner_sources: Vec<SourceInfo> = serde_json::from_value(
            handle_backend_op(
                &f.vfs,
                &f.procs,
                f.caller,
                src_req.clone(),
                None,
                &f.exports,
                &mut f.server.host_folders,
                &mut f.server.next_host_generation,
            )
            .await
            .unwrap(),
        )
        .unwrap();
        assert!(owner_sources.iter().any(|s| s.id == source_id && s.kind == SourceKind::Hostfs));

        let other_sources: Vec<SourceInfo> = serde_json::from_value(
            handle_backend_op(
                &f.vfs,
                &f.procs,
                f.other,
                src_req,
                None,
                &f.exports,
                &mut f.server.host_folders,
                &mut f.server.next_host_generation,
            )
            .await
            .unwrap(),
        )
        .unwrap();
        assert!(other_sources.is_empty());

        // Cross-UID attach must fail closed with EACCES.
        let attach_req = MountBackendRequest {
            target_pid: None,
            op: MountBackendOp::Attach {
                source: source_id.clone(),
                target: "/mnt/local/myhost".into(),
                fstype: "hostfs".into(),
                flags: mount_flags::MS_NOSUID | mount_flags::MS_NODEV,
                options: None,
                owner_uid: Some(f.other.uid),
            },
        };
        assert_eq!(
            handle_backend_op(
                &f.vfs,
                &f.procs,
                f.other,
                attach_req,
                None,
                &f.exports,
                &mut f.server.host_folders,
                &mut f.server.next_host_generation,
            )
            .await,
            Err(Errno::EACCES)
        );

        // Owner attach succeeds and exposes Linux host directory contents inside VFS.
        let owner_attach = MountBackendRequest {
            target_pid: None,
            op: MountBackendOp::Attach {
                source: source_id.clone(),
                target: "/mnt/local/myhost".into(),
                fstype: "hostfs".into(),
                flags: mount_flags::MS_NOSUID | mount_flags::MS_NODEV,
                options: None,
                owner_uid: Some(f.caller.uid),
            },
        };
        handle_backend_op(
            &f.vfs,
            &f.procs,
            f.caller,
            owner_attach,
            None,
            &f.exports,
            &mut f.server.host_folders,
            &mut f.server.next_host_generation,
        )
        .await
        .unwrap();

        let fd = f
            .vfs
            .openat(
                f.caller.pid,
                StartAnchor::Root,
                "/mnt/local/myhost/greeting.txt",
                abi::O_RDONLY,
                0,
            )
            .await
            .unwrap();
        let file = f.vfs.get_file(f.caller.pid, fd).unwrap();
        let mut buf = [0u8; 32];
        let n = file.read_at(&mut buf, 0).await.unwrap();
        assert_eq!(&buf[..n], b"hello-hostfs");
        f.vfs.close(f.caller.pid, fd).await.unwrap();

        // Forget rejects other UID and succeeds for owner.
        assert_eq!(
            handle_backend_op(
                &f.vfs,
                &f.procs,
                f.other,
                MountBackendRequest {
                    target_pid: None,
                    op: MountBackendOp::Forget {
                        source_id: source_id.clone(),
                    },
                },
                None,
                &f.exports,
                &mut f.server.host_folders,
                &mut f.server.next_host_generation,
            )
            .await,
            Err(Errno::EACCES)
        );
        handle_backend_op(
            &f.vfs,
            &f.procs,
            f.caller,
            MountBackendRequest {
                target_pid: None,
                op: MountBackendOp::Forget { source_id },
            },
            None,
            &f.exports,
            &mut f.server.host_folders,
            &mut f.server.next_host_generation,
        )
        .await
        .unwrap();

        let _ = std::fs::remove_dir_all(&dir);
    }
}
