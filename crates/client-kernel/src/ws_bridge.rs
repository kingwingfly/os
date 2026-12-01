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
            .vfs_rt
            .borrow()
            .unix_sock
            .borrow()
            .peer_cred(crate::INIT, host_sock_id as SockId)
            .map_err(map_errno)?;
        let proc_ok = self
            .state
            .borrow()
            .table
            .proc(peer.pid)
            .is_some_and(|p| p.state != abi::ProcState::Zombie && p.cred.cloud_access);
        if !proc_ok {
            return Err(vfs_js_err(
                Errno::EACCES,
                "WebSocket access denied for process",
            ));
        }
        let (meta_cloud, denied_pid) = {
            let rt = self.vfs_rt.borrow();
            (
                rt.proc_meta
                    .get(&peer.pid)
                    .is_none_or(|m| m.cloud_access),
                rt.cloud_mount.is_pid_cloud_denied(peer.pid),
            )
        };
        if !meta_cloud || denied_pid {
            return Err(vfs_js_err(
                Errno::EACCES,
                "WebSocket access denied for cloud-restricted process",
            ));
        }
        Ok(json!({ "pid": peer.pid, "uid": peer.uid }).to_string())
    }
}
