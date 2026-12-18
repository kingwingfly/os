//! Kernel-side `/run/ws.sock` (`0666`, uid 0) local Unix socket bridge for same-origin
//! WebSocket & channel communication (`#122`).
//!
//! Lazily bound on first guest `connect("/run/ws.sock")` (ZERO network requests or background
//! polling at boot). Validates calling process `SO_PEERCRED` and `cloud_access` so sandboxed
//! `--no-cloud` processes fail closed with `EACCES`.

use crate::Kernel;
use crate::vfs_engine::{map_errno, vfs_js_err};
use abi::Errno;
use abi::ws_ctl::WS_SOCK;
use serde_json::json;
use vfs::unix_sock::{SockId, SockType};
use vfs::{SetAttr, StartAnchor};
use wasm_bindgen::prelude::*;

#[wasm_bindgen]
impl Kernel {
    /// Bind `/run/ws.sock` (`0666`, uid 0) inside PID 1's shared `/run` mount namespace so any
    /// authorized local process can connect via standard `AF_UNIX` `SOCK_STREAM`.
    pub async fn bind_ws_host_socket(&self) -> Result<u32, JsValue> {
        let pid = crate::INIT;
        let vfs = self.vfs_rt.borrow().vfs.clone();
        let root = StartAnchor::Root;
        let _ = vfs.unlinkat(pid, root.clone(), WS_SOCK, false).await;

        let cred = self.kernel_peer_cred(pid).map_err(map_errno)?;
        let sock = self
            .vfs_rt
            .borrow()
            .unix_sock
            .borrow_mut()
            .create(pid, SockType::Stream, cred)
            .map_err(map_errno)?;

        let bind: Result<u32, JsValue> = async {
            self.sock_bind(pid, sock, WS_SOCK.into()).await?;
            vfs.setattrat(
                pid,
                root,
                WS_SOCK,
                &SetAttr {
                    mode: Some(0o666),
                    uid: Some(0),
                    gid: Some(0),
                    ..SetAttr::default()
                },
                false,
            )
            .await
            .map_err(map_errno)?;
            self.sock_listen(pid, sock, 64)?;
            let _ = self.sock_set_nonblock(pid, sock, true);
            Ok(sock)
        }
        .await;

        if bind.is_err() {
            let _ = self.sock_close(pid, sock, 1).await;
            let _ = vfs.unlinkat(pid, StartAnchor::Root, WS_SOCK, false).await;
        }
        bind
    }

    /// Close a previously bound `/run/ws.sock` listener.
    pub async fn close_ws_host_socket(&self, listener_id: u32) {
        let _ = self.sock_close(crate::INIT, listener_id as SockId, 1).await;
    }

    /// Verify that the connecting `/run/ws.sock` peer is a live process permitted to access
    /// remote same-origin WebSocket endpoints (`cloud_access` not denied).
    pub fn authorize_ws_peer(&self, host_sock_id: u32) -> Result<String, JsValue> {
        let peer = self
            .authorize_ws_peer_inner(host_sock_id)
            .map_err(|(errno, detail)| {
                if detail.is_empty() {
                    map_errno(errno)
                } else {
                    vfs_js_err(errno, detail)
                }
            })?;
        Ok(json!({ "pid": peer.pid, "uid": peer.uid }).to_string())
    }
}

impl Kernel {
    pub(crate) fn authorize_ws_peer_inner(
        &self,
        host_sock_id: u32,
    ) -> Result<abi::socket::PeerCred, (Errno, &'static str)> {
        let rt = self.vfs_rt.borrow();
        let state = self.state.borrow();
        authorize_ws_peer_with(
            &rt.unix_sock.borrow(),
            &state.table,
            &rt.proc_meta,
            &rt.cloud_mount,
            host_sock_id,
        )
    }
}

fn authorize_ws_peer_with(
    unix_sock: &vfs::unix_sock::UnixSocketTable,
    table: &crate::LocalProcessTable,
    proc_meta: &std::collections::HashMap<u32, crate::vfs_engine::ProcessVfsMeta>,
    cloud_mount: &crate::cloudfs::CloudMountDriver,
    host_sock_id: u32,
) -> Result<abi::socket::PeerCred, (Errno, &'static str)> {
    let peer = unix_sock
        .peer_cred(crate::INIT, host_sock_id as SockId)
        .map_err(|e| (e, ""))?;
    let proc_ok = table
        .proc(peer.pid)
        .is_some_and(|p| p.state != abi::ProcState::Zombie && p.cred.cloud_access);
    if !proc_ok {
        return Err((Errno::EACCES, "WebSocket access denied for process"));
    }
    let meta_cloud = proc_meta.get(&peer.pid).is_none_or(|m| m.cloud_access);
    let denied_pid = cloud_mount.is_pid_cloud_denied(peer.pid);
    if !meta_cloud || denied_pid {
        return Err((
            Errno::EACCES,
            "WebSocket access denied for cloud-restricted process",
        ));
    }
    Ok(peer)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cloudfs::{CloudMountDriver, Connector};
    use crate::vfs_engine::ProcessVfsMeta;
    use crate::{
        Init, InstanceIdentity, LocalAccount, LocalCred, LocalProcessTable, LoginSession,
        SpawnSpec, State,
    };
    use abi::fs::{FsId, NodeId};
    use abi::socket::PeerCred;
    use std::cell::{Cell, RefCell};
    use std::collections::{BTreeMap, BTreeSet, HashMap};
    use std::rc::Rc;
    use vfs::Identity;
    use vfs::unix_sock::{SocketInodeKey, UnixSocketTable};

    fn make_ws_test_harness() -> (
        Rc<RefCell<State>>,
        CloudMountDriver,
        UnixSocketTable,
        HashMap<u32, ProcessVfsMeta>,
    ) {
        let now = 1_700_000_000;
        let id = "inst-ws-test";
        let mut table = LocalProcessTable::new(
            InstanceIdentity {
                instance: id.into(),
                host: "browser".into(),
            },
            now,
        );
        let _ = table.boot_init("boot", now);
        let account = LocalAccount::default();
        let state = Rc::new(RefCell::new(State {
            instance_id: id.into(),
            host_proof: "proof".into(),
            boot: "boot-1".into(),
            namespace: id.into(),
            table,
            account: account.clone(),
            account_epoch: 1,
            proc_account_epoch: HashMap::new(),
            cloud_session: None,
            cloud_session_gen: 0,
            attachment_lock: Default::default(),
            cloud_root_active: false,
            sudo_timestamps: BTreeMap::new(),
            remote_attached: false,
            host_epoch: 0,
            pending_revocations: Vec::new(),
            pending_cgroup_effects: Default::default(),
            volume_tokens: Default::default(),
            stripped_control_tokens: Default::default(),
            explicit_proc_scope_ceilings: BTreeMap::new(),
            next_proc_cred_gen: 1,
            proc_cred_gen: BTreeMap::new(),
            pending_detach: false,
            attached_devices: BTreeMap::new(),
            init_state: Init::new("boot-1".into(), now),
            login_session: LoginSession::new(format!("{id}:s1"), account.uid, now + 86_400, now),
            login_profiles: BTreeMap::new(),
            seat_policies: BTreeMap::new(),
            boot_seq: 1,
            session_seq: 1,
        }));
        let cloud_mount = CloudMountDriver::new(
            Rc::clone(&state),
            Rc::default(),
            Connector::default(),
            Rc::new(Cell::new(None)),
            Rc::new(Cell::new(false)),
        );
        (state, cloud_mount, UnixSocketTable::new(), HashMap::new())
    }

    fn connect_peer_to_init(us: &mut UnixSocketTable, peer: PeerCred) -> SockId {
        let init_cred = PeerCred {
            pid: crate::INIT,
            uid: 0,
            gid: 0,
        };
        let key = SocketInodeKey {
            fs_id: FsId("memfs:test-ws".into()),
            node: NodeId {
                ino: 1000 + u64::from(peer.pid),
                generation: 1,
            },
        };
        let listener = us
            .create(crate::INIT, SockType::Stream, init_cred)
            .expect("create listener");
        us.bind(crate::INIT, listener, key.clone(), WS_SOCK.into())
            .expect("bind");
        us.listen(crate::INIT, listener, 8, init_cred)
            .expect("listen");

        let client = us
            .create(peer.pid, SockType::Stream, peer)
            .expect("create client");
        us.connect(peer.pid, client, &key, WS_SOCK.into(), peer)
            .expect("connect");
        us.accept(crate::INIT, listener, init_cred)
            .expect("accept")
            .sock_id
    }

    fn spawn_proc(state: &Rc<RefCell<State>>, uid: u32, cloud_access: bool) -> u32 {
        let id = Identity {
            id: uid,
            group: uid,
            groups: BTreeSet::from([uid]),
        };
        let mut cred = LocalCred::local_only(id, 0o022);
        cred.cloud_access = cloud_access;
        let spec = SpawnSpec::new("/usr/bin/present", cred, "browser");
        state
            .borrow_mut()
            .table
            .spawn(spec, 1_700_000_000)
            .expect("spawn proc")
            .pid
    }

    #[test]
    fn authorize_ws_peer_allows_live_cloud_process_and_denies_zombie_or_restricted() {
        let (state, cloud_mount, mut us, mut proc_meta) = make_ws_test_harness();

        // 1. Live process with `cloud_access = true` is allowed.
        let ok_pid = spawn_proc(&state, 1000, true);
        let ok_sock = connect_peer_to_init(
            &mut us,
            PeerCred {
                pid: ok_pid,
                uid: 1000,
                gid: 1000,
            },
        );
        let peer = authorize_ws_peer_with(&us, &state.borrow().table, &proc_meta, &cloud_mount, ok_sock)
            .expect("authorized live cloud peer");
        assert_eq!(peer.pid, ok_pid);
        assert_eq!(peer.uid, 1000);

        // 2. Process with `cred.cloud_access = false` (`--no-cloud`) is denied `EACCES`.
        let nocloud_pid = spawn_proc(&state, 1000, false);
        let nocloud_sock = connect_peer_to_init(
            &mut us,
            PeerCred {
                pid: nocloud_pid,
                uid: 1000,
                gid: 1000,
            },
        );
        assert_eq!(
            authorize_ws_peer_with(&us, &state.borrow().table, &proc_meta, &cloud_mount, nocloud_sock)
                .unwrap_err()
                .0,
            Errno::EACCES
        );

        // 3. Zombie process is denied `EACCES`.
        let zombie_pid = spawn_proc(&state, 1000, true);
        let zombie_sock = connect_peer_to_init(
            &mut us,
            PeerCred {
                pid: zombie_pid,
                uid: 1000,
                gid: 1000,
            },
        );
        state
            .borrow_mut()
            .table
            .exit("browser", zombie_pid, 0, None, 1_700_000_010)
            .expect("mark zombie");
        assert_eq!(
            authorize_ws_peer_with(&us, &state.borrow().table, &proc_meta, &cloud_mount, zombie_sock)
                .unwrap_err()
                .0,
            Errno::EACCES
        );

        // 4. Live process whose `proc_meta.cloud_access = false` is denied `EACCES`.
        let meta_denied_pid = spawn_proc(&state, 1000, true);
        let meta_denied_sock = connect_peer_to_init(
            &mut us,
            PeerCred {
                pid: meta_denied_pid,
                uid: 1000,
                gid: 1000,
            },
        );
        proc_meta.insert(meta_denied_pid, ProcessVfsMeta::new(None, false));
        assert_eq!(
            authorize_ws_peer_with(
                &us,
                &state.borrow().table,
                &proc_meta,
                &cloud_mount,
                meta_denied_sock
            )
            .unwrap_err()
            .0,
            Errno::EACCES
        );

        // 5. Live process blocked by `cloud_mount.is_pid_cloud_denied` is denied `EACCES`.
        let mount_denied_pid = spawn_proc(&state, 1000, true);
        let mount_denied_sock = connect_peer_to_init(
            &mut us,
            PeerCred {
                pid: mount_denied_pid,
                uid: 1000,
                gid: 1000,
            },
        );
        cloud_mount.set_cloud_access(mount_denied_pid, false);
        assert_eq!(
            authorize_ws_peer_with(
                &us,
                &state.borrow().table,
                &proc_meta,
                &cloud_mount,
                mount_denied_sock
            )
            .unwrap_err()
            .0,
            Errno::EACCES
        );

        // 6. Unknown/unregistered peer PID is denied `EACCES`.
        let ghost_sock = connect_peer_to_init(
            &mut us,
            PeerCred {
                pid: 99_999,
                uid: 1000,
                gid: 1000,
            },
        );
        assert_eq!(
            authorize_ws_peer_with(&us, &state.borrow().table, &proc_meta, &cloud_mount, ghost_sock)
                .unwrap_err()
                .0,
            Errno::EACCES
        );

        // 7. Invalid `host_sock_id` returns `EBADF`.
        assert_eq!(
            authorize_ws_peer_with(&us, &state.borrow().table, &proc_meta, &cloud_mount, 88_888)
                .unwrap_err()
                .0,
            Errno::EBADF
        );
    }
}
