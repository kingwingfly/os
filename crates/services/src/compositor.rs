//! Seat policy is userspace. The socket listener supplies authenticated peers and
//! bundles. Only trusted host input can establish activation or a paste gesture.
use abi::{Errno, socket::PeerCred};
use os_gui_proto::*;
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

type Result<T> = std::result::Result<T, Errno>;
pub const COMPACT_WIDTH: u32 = 650;
const MAX_PENDING_HELLOS: usize = 16;
const MAX_PENDING_PER_UID: usize = 4;
const HELLO_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_APP_ID_LEN: usize = 64;
const MAX_SEAT_ID_LEN: usize = 64;
#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
pub enum Output {
    Display(DisplayCmd),
    Client(u32, ClientEvent),
}
struct Surface {
    owner: u32,
    spec: SurfaceSpec,
    rect: Rect,
    normal: Rect,
    state: WindowState,
    generation: u32,
    recovering: bool,
    fallback_failed: bool,
    user_touched: bool,
}
#[derive(Default)]
struct Notifications {
    tokens: u8,
    last: u64,
    active: BTreeSet<u64>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
struct PendingPick {
    surface_id: SurfaceId,
    request_id: u64,
    owner_pid: u32,
    multiple: bool,
    cloud_dest: Option<String>,
    streaming: bool,
}
#[derive(Clone, Debug, PartialEq, Eq)]
struct PendingPortal {
    surface_id: SurfaceId,
    request_id: u64,
    owner_pid: u32,
    kind: PortalKind,
    mutating: bool,
    sa_key_commit_path: Option<String>,
    cloud_api_req_id: Option<u32>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
struct CloudApiPortalGrant {
    surface_id: SurfaceId,
    method: String,
    path: String,
    granted_at: u64,
    ttl_ms: u64,
}
pub struct CompositorCore {
    surfaces: BTreeMap<SurfaceId, Surface>,
    z: Vec<SurfaceId>,
    pending_hellos: BTreeMap<u32, (u32, Instant)>,
    negotiated: BTreeMap<u32, bool>,
    shell: Option<u32>,
    role_grants: BTreeMap<u32, BTreeSet<SurfaceRole>>,
    builtin_app_grants: BTreeMap<u32, BTreeSet<String>>,
    host_kind_peers: BTreeSet<u32>,
    shell_subscribers: BTreeSet<u32>,
    seat_id: String,
    saved_layout: BTreeMap<String, SavedWindowFrame>,
    pending_layout_init: Option<String>,
    fullscreen: bool,
    fullscreen_surface: Option<SurfaceId>,
    pinned_assets: BTreeMap<SurfaceId, BTreeSet<u64>>,
    session_event_surfaces: BTreeSet<SurfaceId>,
    pre_drag_normal: Option<(LeaseId, Rect)>,
    bounds: Rect,
    active: bool,
    focus: Option<SurfaceId>,
    mode: DragMode,
    lease: Option<DragLease>,
    next: u64,
    limit: u64,
    activation: Option<(SurfaceId, u64)>,
    tag_value_followup: Option<(SurfaceId, String, u64)>,
    cloud_api_grants: Vec<CloudApiPortalGrant>,
    doc_chunks: BTreeMap<SurfaceId, (crate::gui_doc::DocChunkAssembler, Vec<String>)>,
    paste: Option<(SurfaceId, u64)>,
    pressed: Option<(SurfaceId, u32)>,
    clipboard: Option<TransferItem>,
    dnd: Option<(u32, Vec<TransferItem>)>,
    pick: Option<PendingPick>,
    portals: BTreeMap<u64, PendingPortal>,
    notifications: BTreeMap<u32, Notifications>,
    pub output: Vec<Output>,
}
impl Default for CompositorCore {
    fn default() -> Self {
        Self::new(1)
    }
}
impl CompositorCore {
    pub fn new(first: u64) -> Self {
        Self {
            surfaces: BTreeMap::new(),
            z: vec![],
            pending_hellos: BTreeMap::new(),
            negotiated: BTreeMap::new(),
            shell: None,
            role_grants: BTreeMap::new(),
            builtin_app_grants: BTreeMap::new(),
            host_kind_peers: BTreeSet::new(),
            shell_subscribers: BTreeSet::new(),
            seat_id: "seat0".into(),
            saved_layout: BTreeMap::new(),
            pending_layout_init: None,
            fullscreen: false,
            fullscreen_surface: None,
            pinned_assets: BTreeMap::new(),
            session_event_surfaces: BTreeSet::new(),
            pre_drag_normal: None,
            bounds: Rect {
                x: 0,
                y: 0,
                width: 1024,
                height: 720,
            },
            active: true,
            focus: None,
            mode: DragMode::LocalLease,
            lease: None,
            next: first,
            limit: first.saturating_add(IDS_PER_SEAT),
            activation: None,
            tag_value_followup: None,
            cloud_api_grants: Vec::new(),
            doc_chunks: BTreeMap::new(),
            paste: None,
            pressed: None,
            clipboard: None,
            dnd: None,
            pick: None,
            portals: BTreeMap::new(),
            notifications: BTreeMap::new(),
            output: vec![],
        }
    }
    pub fn accept_peer(&mut self, peer: PeerCred, now: Instant) -> bool {
        if self.pending_hellos.len() >= MAX_PENDING_HELLOS
            || self.pending_hellos.contains_key(&peer.pid)
            || self.negotiated.contains_key(&peer.pid)
            || self
                .pending_hellos
                .values()
                .filter(|(uid, _)| *uid == peer.uid)
                .count()
                >= MAX_PENDING_PER_UID
        {
            return false;
        }
        self.pending_hellos
            .insert(peer.pid, (peer.uid, now + HELLO_TIMEOUT));
        true
    }

    pub fn hello_expired(&self, pid: u32, now: Instant) -> bool {
        self.pending_hellos
            .get(&pid)
            .is_some_and(|(_, deadline)| now >= *deadline)
    }

    pub fn grant_peer(&mut self, peer: PeerCred, grants: PeerGrants) -> Result<()> {
        if grants.roles.is_empty() {
            self.role_grants.remove(&peer.pid);
        } else {
            self.role_grants
                .insert(peer.pid, grants.roles.into_iter().collect());
        }
        if grants.allow_host_kind {
            self.host_kind_peers.insert(peer.pid);
        } else {
            self.host_kind_peers.remove(&peer.pid);
        }
        if let Some(app_id) = grants.builtin_app {
            if builtin_window_bundle(&app_id).is_none() {
                return Err(Errno::EINVAL);
            }
            let mut set = BTreeSet::new();
            set.insert(app_id);
            self.builtin_app_grants.insert(peer.pid, set);
        } else {
            self.builtin_app_grants.remove(&peer.pid);
        }
        Ok(())
    }
    pub fn designate_shell(&mut self, peer: PeerCred) -> Result<()> {
        if peer.uid != 0 {
            return Err(Errno::EPERM);
        }
        self.shell = Some(peer.pid);
        self.role_grants.insert(
            peer.pid,
            [
                SurfaceRole::Panel,
                SurfaceRole::Background,
                SurfaceRole::Launcher,
                SurfaceRole::Lock,
                SurfaceRole::Greeter,
            ]
            .into_iter()
            .collect(),
        );
        Ok(())
    }
    fn has_role(&self, pid: u32, role: SurfaceRole) -> bool {
        role == SurfaceRole::Window
            || self
                .role_grants
                .get(&pid)
                .is_some_and(|roles| roles.contains(&role))
    }
    fn is_panel_peer(&self, pid: u32) -> bool {
        self.role_grants
            .get(&pid)
            .is_some_and(|roles| roles.contains(&SurfaceRole::Panel))
    }
    fn compact(&self) -> bool {
        self.bounds.width <= COMPACT_WIDTH
    }
    fn compact_active_window(&self) -> Option<SurfaceId> {
        if !self.compact() {
            return None;
        }
        if let Some(id) = self.focus
            && self.surfaces.get(&id).is_some_and(|s| {
                s.spec.role == SurfaceRole::Window && s.state != WindowState::Minimized
            })
        {
            return Some(id);
        }
        self.z.iter().rev().copied().find(|id| {
            self.surfaces.get(id).is_some_and(|s| {
                s.spec.role == SurfaceRole::Window && s.state != WindowState::Minimized
            })
        })
    }
    fn effective_geometry(&self, id: SurfaceId) -> Option<(Rect, WindowState, bool, bool, u32)> {
        let s = self.surfaces.get(&id)?;
        let z_index = self
            .z
            .iter()
            .position(|&x| x == id)
            .map_or(1, |i| i as u32 + 1);
        if s.spec.role != SurfaceRole::Window {
            return Some((s.rect, s.state, true, false, z_index));
        }
        if s.state == WindowState::Minimized {
            return Some((s.rect, s.state, false, false, z_index));
        }
        if self.compact() {
            if self.compact_active_window() == Some(id) {
                Some((self.bounds, s.state, true, true, z_index))
            } else {
                Some((s.rect, s.state, false, false, z_index))
            }
        } else {
            let filled = matches!(
                s.state,
                WindowState::Maximized | WindowState::Left | WindowState::Right
            );
            Some((s.rect, s.state, true, filled, z_index))
        }
    }
    fn emit_geometry(&mut self, id: SurfaceId) {
        if let Some((rect, state, visible, filled, z_index)) = self.effective_geometry(id) {
            self.display(DisplayCmd::Geometry {
                surface_id: id,
                rect,
                state,
                visible,
                filled,
                z_index,
            });
        }
    }
    fn emit_all_window_geometries(&mut self) {
        for id in self.z.clone() {
            if self
                .surfaces
                .get(&id)
                .is_some_and(|s| s.spec.role == SurfaceRole::Window)
            {
                self.emit_geometry(id);
            }
        }
    }
    fn window_list_event(&self) -> ClientEvent {
        let windows = self
            .surfaces
            .iter()
            .filter(|(_, s)| s.spec.role == SurfaceRole::Window)
            .map(|(&surface_id, s)| {
                let (rect, state, visible, _, z_index) = self
                    .effective_geometry(surface_id)
                    .unwrap_or((s.rect, s.state, false, false, 1));
                WindowSummary {
                    surface_id,
                    app_id: s.spec.app_id.clone(),
                    title: s.spec.title.clone(),
                    role: s.spec.role,
                    rect,
                    normal: s.normal,
                    state,
                    focused: self.focus == Some(surface_id),
                    visible,
                    z_index,
                }
            })
            .collect();
        ClientEvent::WindowList {
            windows,
            bounds: self.bounds,
            compact: self.compact(),
            fullscreen: self.fullscreen,
            seat_id: self.seat_id.clone(),
        }
    }
    fn broadcast_windows(&mut self) {
        if self.shell_subscribers.is_empty() {
            return;
        }
        let event = self.window_list_event();
        for pid in self.shell_subscribers.iter().copied().collect::<Vec<_>>() {
            self.output.push(Output::Client(pid, event.clone()));
        }
    }
    fn remember_app_frame(&mut self, id: SurfaceId, open: bool) {
        if let Some(s) = self.surfaces.get(&id)
            && s.spec.role == SurfaceRole::Window
            && let Some(app_id) = s.spec.app_id.as_ref()
        {
            self.saved_layout.insert(
                app_id.clone(),
                SavedWindowFrame {
                    rect: s.normal,
                    state: s.state,
                    open,
                },
            );
        }
    }
    fn id(&mut self) -> Result<u64> {
        if self.next >= self.limit {
            return Err(Errno::ENOSPC);
        }
        let id = self.next;
        self.next = id.checked_add(1).ok_or(Errno::ENOSPC)?;
        Ok(id)
    }
    fn display(&mut self, c: DisplayCmd) {
        self.output.push(Output::Display(c));
    }
    fn send(&mut self, id: SurfaceId, e: ClientEvent) {
        if let Some(s) = self.surfaces.get(&id) {
            self.output.push(Output::Client(s.owner, e));
        }
    }
    fn owner(&self, pid: u32, id: SurfaceId) -> Result<()> {
        if self.surfaces.get(&id).is_some_and(|s| s.owner == pid) {
            Ok(())
        } else {
            Err(Errno::EACCES)
        }
    }
    fn modal(&self) -> Option<SurfaceId> {
        self.z
            .iter()
            .rev()
            .copied()
            .find(|id| self.surfaces[id].spec.role.modal())
    }
    fn can_input(&self, id: SurfaceId) -> bool {
        self.active
            && self
                .surfaces
                .get(&id)
                .is_some_and(|s| s.state != WindowState::Minimized)
            && self.modal().is_none_or(|m| m == id)
    }
    fn gesture(&self, id: SurfaceId, now: u64) -> bool {
        self.can_input(id)
            && self.focus == Some(id)
            && self
                .activation
                .is_some_and(|(s, t)| s == id && now.saturating_sub(t) <= 5000)
    }
    fn chrome(&mut self, id: SurfaceId) {
        if let Some(s) = self.surfaces.get(&id)
            && s.spec.role == SurfaceRole::Window
        {
            self.display(DisplayCmd::UpdateSurfaceChrome {
                surface_id: id,
                chrome: WindowChromeSpec {
                    title: s.spec.title.clone(),
                    show_minimize: true,
                    show_maximize: s.spec.resizable,
                    show_close: true,
                    resizable: s.spec.resizable,
                    focused: self.focus == Some(id),
                    state: s.state,
                },
            });
        }
    }
    fn pixel_input(&self, id: SurfaceId) -> bool {
        self.surfaces.get(&id).is_some_and(|s| {
            matches!(s.spec.kind, SurfaceKind::Pixel)
                && self.negotiated.get(&s.owner) == Some(&true)
        })
    }
    fn cancel(&mut self) {
        self.finish_lease(true);
    }
    fn finish_lease(&mut self, rollback: bool) {
        self.pre_drag_normal = None;
        if let Some(l) = self.lease.take() {
            self.pressed = None;
            if rollback
                && matches!(l.op, InteractiveOp::Resize { .. })
                && let Some(s) = self.surfaces.get(&l.surface_id)
            {
                self.send(
                    l.surface_id,
                    ClientEvent::Configure {
                        surface_id: l.surface_id,
                        width: s.rect.width,
                        height: s.rect.height,
                        state: s.state,
                    },
                );
            }
            self.display(DisplayCmd::CancelInteractiveOp {
                lease_id: l.lease_id,
            });
        }
    }
    fn end_dnd(&mut self) {
        if let Some((pointer_id, _)) = self.dnd.take() {
            self.display(DisplayCmd::DndTracking {
                active: false,
                pointer_id,
            });
        }
    }
    fn clear_gestures(&mut self, cancel_streaming: bool) {
        self.cancel();
        self.activation = None;
        self.tag_value_followup = None;
        if cancel_streaming {
            self.cloud_api_grants.clear();
        }
        self.paste = None;
        self.pressed = None;
        self.end_dnd();
        if self
            .pick
            .as_ref()
            .is_some_and(|p| cancel_streaming || !p.streaming)
            && let Some(pick) = self.pick.take()
        {
            self.display(DisplayCmd::CancelPicker {
                request_id: pick.request_id,
            });
            self.send(
                pick.surface_id,
                ClientEvent::Error {
                    errno: Errno::ECANCELED,
                },
            );
        }
        if cancel_streaming {
            let drained = std::mem::take(&mut self.portals);
            for portal in drained.into_values() {
                let response = if let Some(req_id) = portal.cloud_api_req_id {
                    PortalResponse::Account {
                        outcome: AccountPortalOutcome::CloudApiResult {
                            request_id: req_id,
                            http_status: 499,
                            body_json: r#"{"error":"Request cancelled (ECANCELED)"}"#.into(),
                        },
                    }
                } else {
                    PortalResponse::canceled(portal.kind, Errno::ECANCELED)
                };
                self.send(
                    portal.surface_id,
                    ClientEvent::PortalResult {
                        surface_id: portal.surface_id,
                        response,
                    },
                );
            }
        }
    }
    fn focus(&mut self, id: Option<SurfaceId>) {
        if id.is_some_and(|i| !self.can_input(i)) {
            return;
        }
        let changed = self.focus != id;
        if changed {
            self.clear_gestures(false);
            let old = self.focus;
            self.focus = id;
            if let Some(i) = old {
                self.chrome(i);
                self.send(
                    i,
                    ClientEvent::Focus {
                        surface_id: i,
                        focused: false,
                    },
                );
            }
            if let Some(i) = id {
                self.z.retain(|&j| i != j);
                self.z.push(i);
                self.chrome(i);
                self.send(
                    i,
                    ClientEvent::Focus {
                        surface_id: i,
                        focused: true,
                    },
                );
            }
            self.emit_all_window_geometries();
            self.broadcast_windows();
        }
        self.display(DisplayCmd::Focus {
            surface_id: id,
            modal: self.modal().is_some(),
        });
    }
    fn restore_focus(&mut self) {
        let next = self.z.iter().rev().copied().find(|&i| self.can_input(i));
        self.focus(next);
    }
    fn remove(&mut self, id: SurfaceId) {
        let was_window = self
            .surfaces
            .get(&id)
            .is_some_and(|s| s.spec.role == SurfaceRole::Window);
        if was_window {
            self.remember_app_frame(id, false);
        }
        self.portals.retain(|_, p| p.surface_id != id);
        if self.focus == Some(id) {
            self.clear_gestures(false);
            if self.pick.as_ref().is_some_and(|p| p.surface_id == id)
                && let Some(pick) = self.pick.take()
            {
                self.display(DisplayCmd::CancelPicker {
                    request_id: pick.request_id,
                });
            }
        } else if self.pick.as_ref().is_some_and(|p| p.surface_id == id)
            && let Some(pick) = self.pick.take()
        {
            self.display(DisplayCmd::CancelPicker {
                request_id: pick.request_id,
            });
        }
        self.doc_chunks.remove(&id);
        if self.tag_value_followup.as_ref().is_some_and(|(s, _, _)| *s == id) {
            self.tag_value_followup = None;
        }
        self.cloud_api_grants.retain(|g| g.surface_id != id);
        self.surfaces.remove(&id);
        self.z.retain(|&i| i != id);
        self.pinned_assets.remove(&id);
        self.session_event_surfaces.remove(&id);
        if self.fullscreen_surface == Some(id) {
            self.fullscreen_surface = None;
            self.fullscreen = false;
            self.display(DisplayCmd::SetFullscreen {
                surface_id: id,
                active: false,
            });
        }
        self.display(DisplayCmd::Unmap { surface_id: id });
        if self.focus == Some(id) {
            self.restore_focus();
        } else if was_window {
            self.emit_all_window_geometries();
            self.broadcast_windows();
        }
    }
    fn layout(&mut self, id: SurfaceId, state: WindowState, rect: Rect) -> Result<()> {
        self.layout_internal(id, state, rect, true)
    }
    fn layout_internal(
        &mut self,
        id: SurfaceId,
        state: WindowState,
        rect: Rect,
        user_action: bool,
    ) -> Result<()> {
        let s = self.surfaces.get(&id).ok_or(Errno::EACCES)?;
        if s.spec.role != SurfaceRole::Window {
            return Err(Errno::EPERM);
        }
        if matches!(
            state,
            WindowState::Maximized | WindowState::Left | WindowState::Right
        ) && !s.spec.resizable
        {
            return Err(Errno::EPERM);
        }
        let b = self.bounds;
        let target = match state {
            WindowState::Minimized => s.rect,
            other => state_rect(other, rect, b),
        };
        let rect = target.constrained(b, s.spec.min_size, s.spec.max_size);
        if self.lease.as_ref().is_some_and(|l| l.surface_id == id) {
            self.cancel();
        }
        let s = self.surfaces.get_mut(&id).unwrap();
        s.state = state;
        s.rect = rect;
        if state == WindowState::Normal {
            s.normal = rect;
        }
        if user_action {
            s.user_touched = true;
        }
        self.remember_app_frame(id, true);
        self.emit_geometry(id);
        self.chrome(id);
        let (eff_rect, _, _, _, _) = self
            .effective_geometry(id)
            .unwrap_or((rect, state, true, false, 1));
        self.send(
            id,
            ClientEvent::Configure {
                surface_id: id,
                width: eff_rect.width,
                height: eff_rect.height,
                state,
            },
        );
        if self.focus == Some(id) && state == WindowState::Minimized {
            self.restore_focus();
        } else {
            if self.compact() {
                self.emit_all_window_geometries();
            }
            self.broadcast_windows();
        }
        Ok(())
    }
    pub fn owns_surface(&self, pid: u32, id: SurfaceId) -> bool {
        self.surfaces.get(&id).is_some_and(|s| s.owner == pid)
    }
    pub fn request(
        &mut self,
        peer: PeerCred,
        req: ClientReq,
        now: u64,
        load: impl FnOnce(&DocumentSource) -> Result<Vec<u8>>,
    ) -> Result<ClientEvent> {
        self.request_with_pin(peer, req, now, load, None)
    }
    pub fn request_with_pin(
        &mut self,
        peer: PeerCred,
        req: ClientReq,
        now: u64,
        load: impl FnOnce(&DocumentSource) -> Result<Vec<u8>>,
        pinned: Option<(u64, u64)>,
    ) -> Result<ClientEvent> {
        use ClientReq::*;
        let pid = peer.pid;
        if let Hello { versions, required } = req {
            if self.negotiated.contains_key(&pid) {
                return Err(Errno::EPROTONOSUPPORT);
            }
            if self.negotiated.len() >= MAX_SURFACES {
                return Err(Errno::ENOSPC);
            }
            let version = negotiate(&versions, &required)?;
            self.pending_hellos.remove(&pid);
            self.negotiated
                .insert(pid, required.iter().any(|c| c == "pixel-input"));
            return Ok(ClientEvent::Hello { version });
        }
        if !self.negotiated.contains_key(&pid) {
            return Err(Errno::EPROTONOSUPPORT);
        }
        match req {
            SubscribeShell => {
                if !self.is_panel_peer(pid) {
                    return Err(Errno::EPERM);
                }
                self.shell_subscribers.insert(pid);
                let wl = self.window_list_event();
                self.output.push(Output::Client(pid, wl));
                if let Some(seat_id) = self.pending_layout_init.clone() {
                    self.output
                        .push(Output::Client(pid, ClientEvent::SeatLayoutInit { seat_id }));
                }
                Ok(ClientEvent::Ok)
            }
            ShellCommand { action } => {
                if !self.is_panel_peer(pid) {
                    return Err(Errno::EPERM);
                }
                if self.modal().is_some() || !self.active {
                    return Err(Errno::EACCES);
                }
                match action {
                    ShellAction::Focus { surface_id } => {
                        if let Some(s) = self.surfaces.get(&surface_id)
                            && s.spec.role == SurfaceRole::Window
                        {
                            if s.state == WindowState::Minimized {
                                let normal = s.normal;
                                self.layout(surface_id, WindowState::Normal, normal)?;
                            }
                            self.focus(Some(surface_id));
                        } else {
                            return Err(Errno::ENOENT);
                        }
                    }
                    ShellAction::Minimize { surface_id } => {
                        let normal = self.surfaces.get(&surface_id).ok_or(Errno::ENOENT)?.normal;
                        self.layout(surface_id, WindowState::Minimized, normal)?;
                    }
                    ShellAction::Maximize { surface_id } => {
                        let s = self.surfaces.get(&surface_id).ok_or(Errno::ENOENT)?;
                        let next = if s.state == WindowState::Maximized {
                            WindowState::Normal
                        } else {
                            WindowState::Maximized
                        };
                        let normal = s.normal;
                        self.layout(surface_id, next, normal)?;
                        self.focus(Some(surface_id));
                    }
                    ShellAction::Restore { surface_id } => {
                        let normal = self.surfaces.get(&surface_id).ok_or(Errno::ENOENT)?.normal;
                        self.layout(surface_id, WindowState::Normal, normal)?;
                        self.focus(Some(surface_id));
                    }
                    ShellAction::Close { surface_id } => {
                        if self
                            .surfaces
                            .get(&surface_id)
                            .is_some_and(|s| s.spec.role == SurfaceRole::Window)
                        {
                            self.send(surface_id, ClientEvent::CloseRequested { surface_id });
                        } else {
                            return Err(Errno::ENOENT);
                        }
                    }
                    ShellAction::Launch { app_id } => {
                        if !valid_identifier(&app_id, MAX_APP_ID_LEN) {
                            return Err(Errno::EINVAL);
                        }
                        self.display(DisplayCmd::LaunchApp { app_id });
                    }
                    ShellAction::ToggleApp { .. }
                    | ShellAction::ToggleLauncher {}
                    | ShellAction::CloseLauncher {} => {}
                }
                Ok(ClientEvent::Ok)
            }
            SetSavedLayout { seat_id, frames } => {
                if !self.is_panel_peer(pid) {
                    return Err(Errno::EPERM);
                }
                if !valid_identifier(&seat_id, MAX_SEAT_ID_LEN)
                    || frames.len() > MAX_SURFACES
                    || frames.keys().any(|k| !valid_identifier(k, MAX_APP_ID_LEN))
                {
                    return Err(Errno::EINVAL);
                }
                self.seat_id = seat_id.clone();
                self.saved_layout = frames;
                for id in self.z.clone() {
                    let Some(s) = self.surfaces.get(&id) else {
                        continue;
                    };
                    if s.spec.role != SurfaceRole::Window || s.user_touched {
                        continue;
                    }
                    let Some(app_id) = s.spec.app_id.as_deref() else {
                        continue;
                    };
                    let Some(saved) = self.saved_layout.get(app_id).cloned() else {
                        continue;
                    };
                    let target_state = if saved.state == WindowState::Minimized
                        || (!s.spec.resizable && saved.state != WindowState::Normal)
                    {
                        WindowState::Normal
                    } else {
                        saved.state
                    };
                    let constrained =
                        saved
                            .rect
                            .constrained(self.bounds, s.spec.min_size, s.spec.max_size);
                    if let Some(s) = self.surfaces.get_mut(&id) {
                        s.normal = constrained;
                    }
                    let _ = self.layout_internal(id, target_state, constrained, false);
                }
                self.display(DisplayCmd::LayoutReady { seat_id });
                self.broadcast_windows();
                Ok(ClientEvent::Ok)
            }
            PublishShellState { state } => {
                if !self.is_panel_peer(pid) {
                    return Err(Errno::EPERM);
                }
                if state.dock.len() > MAX_SURFACES
                    || state.launcher_items.len() > MAX_SURFACES
                    || state.seat_id.len() > MAX_SEAT_ID_LEN
                {
                    return Err(Errno::E2BIG);
                }
                self.display(DisplayCmd::ShellState { state });
                Ok(ClientEvent::Ok)
            }
            CreateSurface { mut spec } => {
                if !self.has_role(pid, spec.role) {
                    return Err(Errno::EPERM);
                }
                if self.surfaces.len() >= MAX_SURFACES {
                    return Err(Errno::ENOSPC);
                }
                if let Some(ref app_id) = spec.app_id {
                    if !valid_identifier(app_id, MAX_APP_ID_LEN) {
                        return Err(Errno::EINVAL);
                    }
                    // Prevent untrusted peers from spoofing built-in or reserved shell/launcher app_ids
                    // to hijack launcher focus, dock pins, or saved layout entries.
                    if matches!(app_id.as_str(), "manual" | "upload") {
                        return Err(Errno::EPERM);
                    }
                    let expected_host_role = match app_id.as_str() {
                        "desktop-background" => Some(SurfaceRole::Background),
                        "desktop-panel" => Some(SurfaceRole::Panel),
                        "greeter" => Some(SurfaceRole::Greeter),
                        "lock" => Some(SurfaceRole::Lock),
                        "launcher" => Some(SurfaceRole::Launcher),
                        _ => None,
                    };
                    if let Some(req_role) = expected_host_role {
                        if spec.role != req_role {
                            return Err(Errno::EPERM);
                        }
                    } else if let Some(expected_bundle) = builtin_window_bundle(app_id) {
                        let granted = self
                            .builtin_app_grants
                            .get(&pid)
                            .is_some_and(|allowed| allowed.contains(app_id.as_str()));
                        let bundle_matches = matches!(
                            &spec.kind,
                            SurfaceKind::Document(src) if src.bundle_path == expected_bundle
                        );
                        if spec.role != SurfaceRole::Window || !granted || !bundle_matches {
                            return Err(Errno::EPERM);
                        }
                    }
                }
                // Reject ungranted peers from opening built-in sealed document bundles
                // (`/usr/share/gui/settings`, etc.) even when `app_id` is `None` or custom (`USER3-P1-01`).
                if let SurfaceKind::Document(ref src) = spec.kind
                    && let Some(bundle_app) = builtin_app_for_bundle_path(&src.bundle_path)
                {
                    let granted = self
                        .builtin_app_grants
                        .get(&pid)
                        .is_some_and(|allowed| allowed.contains(bundle_app));
                    let exact_bundle =
                        builtin_window_bundle(bundle_app) == Some(src.bundle_path.as_str());
                    let app_id_ok = spec
                        .app_id
                        .as_deref()
                        .is_none_or(|aid| aid == bundle_app);
                    if spec.role != SurfaceRole::Window || !granted || !exact_bundle || !app_id_ok {
                        return Err(Errno::EPERM);
                    }
                }
                spec.title = title(&spec.title)?;
                if spec.min_size.width == 0
                    || spec.min_size.height == 0
                    || spec.max_size.is_some_and(|m| {
                        m.width < spec.min_size.width || m.height < spec.min_size.height
                    })
                {
                    return Err(Errno::EINVAL);
                }
                let document = match &spec.kind {
                    SurfaceKind::Document(source) => Some(verify_document(source, &load(source)?)?),
                    SurfaceKind::Pixel => None,
                    SurfaceKind::Host { component } => {
                        let expected = match spec.role {
                            SurfaceRole::Panel => "panel",
                            SurfaceRole::Background => "background",
                            SurfaceRole::Launcher => "launcher",
                            SurfaceRole::Greeter => "greeter",
                            SurfaceRole::Lock => "lock",
                            SurfaceRole::Window => return Err(Errno::EPERM),
                        };
                        if !self.host_kind_peers.contains(&pid) || component != expected {
                            return Err(Errno::EPERM);
                        }
                        None
                    }
                };
                let id = self.id()?;
                let role = spec.role;
                let (rect, normal, state) = if role == SurfaceRole::Window {
                    if let Some(saved) = spec
                        .app_id
                        .as_deref()
                        .and_then(|aid| self.saved_layout.get(aid))
                        .cloned()
                    {
                        let normal =
                            saved
                                .rect
                                .constrained(self.bounds, spec.min_size, spec.max_size);
                        let state = if saved.state == WindowState::Minimized
                            || (!spec.resizable && saved.state != WindowState::Normal)
                        {
                            WindowState::Normal
                        } else {
                            saved.state
                        };
                        let rect = state_rect(state, normal, self.bounds).constrained(
                            self.bounds,
                            spec.min_size,
                            spec.max_size,
                        );
                        (rect, normal, state)
                    } else {
                        let base = if spec.rect.width == 0 || spec.rect.height == 0 {
                            default_app_rect(spec.app_id.as_deref(), self.bounds)
                        } else {
                            spec.rect
                        };
                        let rect = base.constrained(self.bounds, spec.min_size, spec.max_size);
                        (rect, rect, WindowState::Normal)
                    }
                } else {
                    let rect = spec
                        .rect
                        .constrained(self.bounds, spec.min_size, spec.max_size);
                    (rect, rect, WindowState::Normal)
                };
                let app_id = spec.app_id.clone();
                self.surfaces.insert(
                    id,
                    Surface {
                        owner: pid,
                        spec,
                        rect,
                        normal,
                        state,
                        generation: 1,
                        fallback_failed: false,
                        recovering: false,
                        user_touched: false,
                    },
                );
                self.z.push(id);
                let map_rect = if role == SurfaceRole::Window && self.compact() {
                    self.bounds
                } else {
                    rect
                };
                self.display(DisplayCmd::Map {
                    surface_id: id,
                    owner_pid: pid,
                    role,
                    rect: map_rect,
                    document,
                    app_id,
                    generation: 1,
                });
                self.chrome(id);
                if role.modal() {
                    if let Some(fs_id) = self.fullscreen_surface.take() {
                        self.fullscreen = false;
                        self.display(DisplayCmd::SetFullscreen {
                            surface_id: fs_id,
                            active: false,
                        });
                        self.send(
                            fs_id,
                            ClientEvent::FullscreenChanged {
                                surface_id: fs_id,
                                active: false,
                            },
                        );
                    }
                    self.clear_gestures(true);
                    let ids: Vec<_> = self
                        .notifications
                        .values_mut()
                        .flat_map(|n| std::mem::take(&mut n.active))
                        .collect();
                    for id in ids {
                        self.display(DisplayCmd::DismissNotification { id });
                    }
                }
                if role == SurfaceRole::Window || role.modal() {
                    self.focus(Some(id));
                    if role == SurfaceRole::Window {
                        // Ensure geometry + window list broadcast even if a modal blocked focus.
                        if self.focus != Some(id) {
                            self.emit_geometry(id);
                            self.broadcast_windows();
                        }
                    }
                }
                Ok(ClientEvent::Created { surface_id: id })
            }
            CancelPick { request_id } => {
                let Some(pick) = self.pick.as_ref() else {
                    return Err(Errno::ENOENT);
                };
                if pick.owner_pid != pid {
                    return Err(Errno::EACCES);
                }
                if request_id != 0 && pick.request_id != request_id {
                    return Err(Errno::ENOENT);
                }
                let pick_request_id = pick.request_id;
                let keep_for_cloud_summary = pick.cloud_dest.is_some() && pick.streaming;
                if !keep_for_cloud_summary {
                    self.pick = None;
                }
                self.display(DisplayCmd::CancelPicker {
                    request_id: pick_request_id,
                });
                Ok(ClientEvent::Ok)
            }
            req => {
                let id = match &req {
                    Destroy { surface_id }
                    | SetTitle { surface_id, .. }
                    | RequestState { surface_id, .. }
                    | SetA11y { surface_id, .. }
                    | ClipboardWrite { surface_id, .. }
                    | ClipboardRead { surface_id }
                    | SetSizeLimits { surface_id, .. }
                    | DndStart { surface_id, .. }
                    | PickFile { surface_id, .. }
                    | Notify { surface_id, .. }
                    | DocumentReply { surface_id, .. }
                    | SimulateLoss { surface_id }
                    | DismissNotification { surface_id, .. }
                    | Portal { surface_id, .. }
                    | ExportFile { surface_id, .. }
                    | RequestFullscreen { surface_id, .. }
                    | StreamAsset { surface_id, .. }
                    | ReleaseAsset { surface_id, .. }
                    | PreviewJob { surface_id, .. }
                    | MountGameEmbed { surface_id, .. }
                    | MediaControl { surface_id, .. }
                    | SessionEvents { surface_id, .. } => *surface_id,
                    _ => unreachable!(),
                };
                self.owner(pid, id)?;
                match req {
                    Destroy { .. } => self.remove(id),
                    SetTitle { title: t, .. } => {
                        self.surfaces.get_mut(&id).unwrap().spec.title = title(&t)?;
                        self.chrome(id);
                        self.broadcast_windows();
                    }
                    SetSizeLimits {
                        min_size, max_size, ..
                    } => {
                        if min_size.width == 0
                            || min_size.height == 0
                            || max_size.is_some_and(|m| {
                                m.width < min_size.width || m.height < min_size.height
                            })
                        {
                            return Err(Errno::EINVAL);
                        }
                        let s = self.surfaces.get_mut(&id).unwrap();
                        if s.spec.role != SurfaceRole::Window {
                            return Err(Errno::EPERM);
                        }
                        s.spec.min_size = min_size;
                        s.spec.max_size = max_size;
                        let (state, rect) = (s.state, s.rect);
                        self.layout(id, state, rect)?;
                    }
                    RequestState { state, .. } => {
                        self.layout(id, state, self.surfaces[&id].normal)?
                    }
                    SetA11y { a11y, .. } => {
                        if a11y.label.len() > 512
                            || a11y.role_description.len() > 128
                            || a11y.live_announcement.len() > 1024
                        {
                            return Err(Errno::E2BIG);
                        }
                        self.display(DisplayCmd::SetA11y {
                            surface_id: id,
                            a11y,
                        });
                    }
                    ClipboardWrite { mut item, .. } => {
                        if !self.gesture(id, now) {
                            return Err(Errno::EACCES);
                        }
                        sanitize(&mut item)?;
                        self.clipboard = Some(item.clone());
                        self.display(DisplayCmd::ClipboardWrite { item });
                    }
                    ClipboardRead { .. } => {
                        if !self.gesture(id, now)
                            || !self
                                .paste
                                .take()
                                .is_some_and(|(s, t)| s == id && now.saturating_sub(t) <= 5000)
                        {
                            return Err(Errno::EACCES);
                        }
                        return self
                            .clipboard
                            .clone()
                            .map(|item| ClientEvent::Clipboard { item })
                            .ok_or(Errno::ENODATA);
                    }
                    DndStart { items, .. } => {
                        let Some((source, pointer_id)) = self.pressed else {
                            return Err(Errno::EPERM);
                        };
                        if source != id
                            || self.lease.is_some()
                            || self.focus != Some(id)
                            || !self.can_input(id)
                        {
                            return Err(Errno::EPERM);
                        }
                        if items.len() > 64
                            || items.iter().map(|i| i.data.len()).sum::<usize>() > MAX_CLIPBOARD
                        {
                            return Err(Errno::E2BIG);
                        }
                        if items.is_empty()
                            || items
                                .iter()
                                .any(|i| i.mime.is_empty() || i.mime.len() > 128)
                        {
                            return Err(Errno::EINVAL);
                        }
                        self.dnd = Some((pointer_id, items));
                        self.display(DisplayCmd::DndTracking {
                            active: true,
                            pointer_id,
                        });
                    }
                    PickFile {
                        multiple,
                        cloud_dest,
                        ..
                    } => {
                        if !self.gesture(id, now) {
                            return Err(Errno::EACCES);
                        }
                        if self.pick.is_some() {
                            return Err(Errno::EBUSY);
                        }
                        if let Some(ref dest) = cloud_dest
                            && (dest.is_empty()
                                || dest.len() > abi::PATH_MAX
                                || !dest.starts_with('/')
                                || dest.contains('\0'))
                        {
                            return Err(Errno::EINVAL);
                        }
                        let request_id = self.id()?;
                        self.activation = None;
                        self.pick = Some(PendingPick {
                            surface_id: id,
                            request_id,
                            owner_pid: pid,
                            multiple,
                            cloud_dest: cloud_dest.clone(),
                            streaming: false,
                        });
                        self.display(DisplayCmd::PickFile {
                            surface_id: id,
                            request_id,
                            owner_pid: pid,
                            multiple,
                            cloud_dest,
                        });
                    }
                    Notify { title, body, .. } => {
                        if title.len() > 128 || body.len() > 512 {
                            return Err(Errno::E2BIG);
                        }
                        if self.modal().is_some() {
                            return Err(Errno::EACCES);
                        }
                        let n = self
                            .notifications
                            .entry(pid)
                            .or_insert_with(|| Notifications {
                                tokens: 3,
                                last: now,
                                ..Default::default()
                            });
                        let refill = now.saturating_sub(n.last) / 5000;
                        n.tokens = (u64::from(n.tokens) + refill).min(3) as u8;
                        n.last += refill * 5000;
                        if n.tokens == 0 || n.active.len() >= 32 {
                            return Err(Errno::EAGAIN);
                        }
                        let nid = self.id()?;
                        let n = self.notifications.get_mut(&pid).unwrap();
                        n.tokens -= 1;
                        n.active.insert(nid);
                        self.display(DisplayCmd::Notify {
                            id: nid,
                            owner_pid: pid,
                            title,
                            body,
                        });
                        return Ok(ClientEvent::Notification { id: nid });
                    }
                    SimulateLoss { .. } => {
                        if !matches!(self.surfaces[&id].spec.kind, SurfaceKind::Pixel) {
                            return Err(Errno::EINVAL);
                        }
                    }
                    DocumentReply { text, .. } => {
                        if text.len() > MAX_DOCUMENT_MESSAGE {
                            return Err(Errno::E2BIG);
                        }
                        self.display(DisplayCmd::DocumentReply {
                            surface_id: id,
                            text,
                        });
                    }
                    DismissNotification { id, .. } => {
                        if !self
                            .notifications
                            .get_mut(&pid)
                            .is_some_and(|n| n.active.remove(&id))
                        {
                            return Err(Errno::EACCES);
                        }
                        self.display(DisplayCmd::DismissNotification { id });
                    }
                    Portal { request, .. } => {
                        if !matches!(self.surfaces[&id].spec.kind, SurfaceKind::Document(_)) {
                            return Err(Errno::EACCES);
                        }
                        validate_portal_request(&request)?;
                        let kind = request.kind();
                        let mutating = request.is_mutating();
                        if !self.can_input(id) {
                            return Err(Errno::EACCES);
                        }
                        self.cloud_api_grants
                            .retain(|g| now.saturating_sub(g.granted_at) <= g.ttl_ms);
                        let matched_cloud_api_grant = if mutating
                            && let PortalRequest::Account {
                                action: AccountPortalAction::CloudApi { method, path, .. },
                            } = &request
                        {
                            self.cloud_api_grants
                                .iter()
                                .position(|g| {
                                    g.surface_id == id && g.method == *method && g.path == *path
                                })
                        } else {
                            None
                        };
                        if mutating && matched_cloud_api_grant.is_none() && !self.gesture(id, now) {
                            return Err(Errno::EACCES);
                        }
                        if self.portals.len() >= 16
                            || (mutating && self.portals.values().any(|p| p.mutating))
                            || (!mutating
                                && self.portals.values().any(|p| {
                                    p.surface_id == id && p.kind == kind && !p.mutating
                                }))
                        {
                            return Err(Errno::EBUSY);
                        }
                        let request_id = self.id()?;
                        if let Some(grant_idx) = matched_cloud_api_grant {
                            self.cloud_api_grants.remove(grant_idx);
                        } else if mutating {
                            self.activation = None;
                        }
                        let sa_key_commit_path = match &request {
                            PortalRequest::Account {
                                action:
                                    AccountPortalAction::CreateSaKey {
                                        org_slug, sa_id, ..
                                    },
                            } => Some(format!(
                                "/api/cloud/orgs/{org_slug}/service-accounts/{sa_id}/keys"
                            )),
                            _ => None,
                        };
                        let cloud_api_req_id = match &request {
                            PortalRequest::Account {
                                action:
                                    AccountPortalAction::CloudApi { request_id, .. }
                                    | AccountPortalAction::VerifyCatalog { request_id, .. },
                            } => Some(*request_id),
                            _ => None,
                        };
                        self.portals.insert(
                            request_id,
                            PendingPortal {
                                surface_id: id,
                                request_id,
                                owner_pid: pid,
                                kind,
                                mutating,
                                sa_key_commit_path,
                                cloud_api_req_id,
                            },
                        );
                        self.display(DisplayCmd::Portal {
                            request_id,
                            surface_id: id,
                            owner_pid: pid,
                            request,
                        });
                    }
                    ExportFile {
                        filename,
                        mime,
                        data,
                        ..
                    } => {
                        if !self.gesture(id, now) {
                            return Err(Errno::EACCES);
                        }
                        if filename.is_empty()
                            || filename.len() > 255
                            || filename == "."
                            || filename == ".."
                            || filename.starts_with('.')
                            || filename
                                .chars()
                                .any(|c| c == '/' || c == '\\' || c == '\0' || c.is_control())
                        {
                            return Err(Errno::EINVAL);
                        }
                        if mime.is_empty()
                            || mime.len() > 128
                            || !mime.bytes().all(|b| (0x20..=0x7e).contains(&b))
                        {
                            return Err(Errno::EINVAL);
                        }
                        let (out_data, pin_id, size) = match (data, pinned) {
                            (Some(bytes), None) => {
                                if bytes.len() > MAX_EXPORT_INLINE {
                                    return Err(Errno::E2BIG);
                                }
                                let len = bytes.len() as u64;
                                (Some(bytes), None, len)
                            }
                            (None, Some((pin_id, size))) => {
                                if size > MAX_EXPORT_FD {
                                    return Err(Errno::E2BIG);
                                }
                                (None, Some(pin_id), size)
                            }
                            _ => return Err(Errno::EINVAL),
                        };
                        let request_id = self.id()?;
                        self.activation = None;
                        self.display(DisplayCmd::ExportFile {
                            request_id,
                            surface_id: id,
                            owner_pid: pid,
                            filename,
                            mime,
                            data: out_data,
                            pin_id,
                            size,
                        });
                    }
                    RequestFullscreen { active, .. } => {
                        if self.surfaces[&id].spec.role != SurfaceRole::Window {
                            return Err(Errno::EPERM);
                        }
                        if active {
                            if self.modal().is_some()
                                || !self.can_input(id)
                                || !self.gesture(id, now)
                            {
                                return Err(Errno::EACCES);
                            }
                            self.activation = None;
                            if let Some(prev) = self.fullscreen_surface
                                && prev != id
                            {
                                self.display(DisplayCmd::SetFullscreen {
                                    surface_id: prev,
                                    active: false,
                                });
                            }
                            self.fullscreen_surface = Some(id);
                            self.display(DisplayCmd::SetFullscreen {
                                surface_id: id,
                                active: true,
                            });
                        } else if self.fullscreen_surface == Some(id) || self.fullscreen {
                            if self.fullscreen_surface == Some(id) {
                                self.fullscreen_surface = None;
                            }
                            self.display(DisplayCmd::SetFullscreen {
                                surface_id: id,
                                active: false,
                            });
                        }
                    }
                    StreamAsset {
                        asset_id,
                        mime,
                        mode,
                        ..
                    } => {
                        if !matches!(self.surfaces[&id].spec.kind, SurfaceKind::Document(_)) {
                            return Err(Errno::EACCES);
                        }
                        if mime.is_empty()
                            || mime.len() > 128
                            || !mime.bytes().all(|b| (0x20..=0x7e).contains(&b))
                        {
                            return Err(Errno::EINVAL);
                        }
                        let Some((pin_id, size)) = pinned else {
                            return Err(Errno::EINVAL);
                        };
                        let cap = match mode {
                            AssetStreamMode::Blob => MAX_STREAM_ASSET_BLOB,
                            AssetStreamMode::RangePull => MAX_STREAM_ASSET_RANGE,
                        };
                        if size > cap {
                            return Err(Errno::E2BIG);
                        }
                        if mode == AssetStreamMode::RangePull {
                            let assets = self.pinned_assets.entry(id).or_default();
                            if !assets.contains(&asset_id)
                                && assets.len() >= MAX_STREAM_ASSETS_PER_SURFACE
                            {
                                return Err(Errno::ENOSPC);
                            }
                            assets.insert(asset_id);
                        }
                        self.display(DisplayCmd::StreamAsset {
                            surface_id: id,
                            owner_pid: pid,
                            asset_id,
                            mime,
                            mode,
                            pin_id,
                            size,
                        });
                    }
                    ReleaseAsset { asset_id, .. } => {
                        if let Some(aid) = asset_id {
                            if let Some(set) = self.pinned_assets.get_mut(&id) {
                                set.remove(&aid);
                            }
                        } else {
                            self.pinned_assets.remove(&id);
                        }
                        self.display(DisplayCmd::ReleaseAsset {
                            surface_id: id,
                            asset_id,
                        });
                    }
                    PreviewJob { job_id, kind, .. } => {
                        if !matches!(self.surfaces[&id].spec.kind, SurfaceKind::Document(_)) {
                            return Err(Errno::EACCES);
                        }
                        let (pin_id, size) = match &kind {
                            PreviewJobKind::PdfOpen {} => {
                                let Some((p, sz)) = pinned else {
                                    return Err(Errno::EINVAL);
                                };
                                if sz > MAX_PDF_BYTES {
                                    return Err(Errno::E2BIG);
                                }
                                (Some(p), sz)
                            }
                            PreviewJobKind::ListArchive {} => {
                                let Some((p, sz)) = pinned else {
                                    return Err(Errno::EINVAL);
                                };
                                if sz > MAX_ARCHIVE_BYTES {
                                    return Err(Errno::E2BIG);
                                }
                                (Some(p), sz)
                            }
                            PreviewJobKind::PdfRender { width, .. } => {
                                if *width == 0 || *width > 4096 {
                                    return Err(Errno::EINVAL);
                                }
                                (None, 0)
                            }
                            PreviewJobKind::PdfClose { .. } => (None, 0),
                            PreviewJobKind::Diagram { source } => {
                                if source.len() > 256 * 1024 {
                                    return Err(Errno::E2BIG);
                                }
                                (None, 0)
                            }
                            PreviewJobKind::Highlight {
                                language,
                                group,
                                text,
                            } => {
                                if language.is_empty()
                                    || language.len() > 64
                                    || !matches!(
                                        group.as_str(),
                                        "web" | "systems" | "apps" | "scripts"
                                    )
                                {
                                    return Err(Errno::EINVAL);
                                }
                                if text.len() > 1_000_000 {
                                    return Err(Errno::E2BIG);
                                }
                                (None, 0)
                            }
                        };
                        self.display(DisplayCmd::PreviewJob {
                            surface_id: id,
                            owner_pid: pid,
                            job_id,
                            kind,
                            pin_id,
                            size,
                        });
                    }
                    MountGameEmbed { entry, title, .. } => {
                        if !matches!(self.surfaces[&id].spec.kind, SurfaceKind::Document(_)) {
                            return Err(Errno::EACCES);
                        }
                        if title.len() > 256 || title.contains('\0') {
                            return Err(Errno::EINVAL);
                        }
                        if let Some(ref key) = entry
                            && (key.is_empty()
                                || key.len() > 128
                                || !key
                                    .bytes()
                                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')))
                        {
                            return Err(Errno::EINVAL);
                        }
                        self.display(DisplayCmd::SetGameEmbed {
                            surface_id: id,
                            entry,
                            title,
                        });
                    }
                    MediaControl {
                        request_id,
                        control,
                        ..
                    } => {
                        if !matches!(self.surfaces[&id].spec.kind, SurfaceKind::Document(_)) {
                            return Err(Errno::EACCES);
                        }
                        let valid_path = |p: &str| {
                            !p.is_empty()
                                && p.len() <= 4096
                                && p.starts_with('/')
                                && !p.contains('\0')
                        };
                        let valid_stream =
                            |s: &str| !s.is_empty() && s.len() <= 128 && !s.contains('\0');
                        let valid_sdp =
                            |s: &str| !s.is_empty() && s.len() <= 131_072 && !s.contains('\0');
                        let ok_args = match &control {
                            MediaControlOp::OpenSpeaker { path }
                            | MediaControlOp::BroadcastPresent { path, .. }
                            | MediaControlOp::GoLive { path, .. } => valid_path(path),
                            MediaControlOp::ListenSdp {
                                stream_id,
                                label,
                                offer_sdp,
                                ..
                            } => {
                                valid_stream(stream_id)
                                    && label.len() <= 256
                                    && !label.contains('\0')
                                    && valid_sdp(offer_sdp)
                            }
                            MediaControlOp::StopListen { stream_id } => {
                                stream_id.as_deref().is_none_or(valid_stream)
                            }
                            MediaControlOp::CaptureMicOffer { stream_id }
                            | MediaControlOp::StopCapture { stream_id } => valid_stream(stream_id),
                            MediaControlOp::CaptureMicAnswer {
                                stream_id,
                                answer_sdp,
                                stream_instance_id,
                            } => {
                                let valid_instance = stream_instance_id.len() == 32
                                    && stream_instance_id
                                        .bytes()
                                        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
                                valid_stream(stream_id) && valid_sdp(answer_sdp) && valid_instance
                            }
                        };
                        if !ok_args {
                            return Err(Errno::EINVAL);
                        }
                        let needs_gesture = matches!(
                            control,
                            MediaControlOp::OpenSpeaker { .. } | MediaControlOp::GoLive { .. }
                        );
                        if needs_gesture {
                            if !self.can_input(id) || !self.gesture(id, now) {
                                return Err(Errno::EACCES);
                            }
                            self.activation = None;
                        }
                        self.display(DisplayCmd::MediaControl {
                            surface_id: id,
                            owner_pid: pid,
                            request_id,
                            control,
                        });
                    }
                    SessionEvents { control, .. } => {
                        if !matches!(self.surfaces[&id].spec.kind, SurfaceKind::Document(_)) {
                            return Err(Errno::EACCES);
                        }
                        match &control {
                            SessionEventOp::Subscribe {} => {
                                self.session_event_surfaces.insert(id);
                            }
                            SessionEventOp::Unsubscribe {} => {
                                self.session_event_surfaces.remove(&id);
                            }
                            SessionEventOp::Send { payload_json } => {
                                if payload_json.len() > 16 * 1024 {
                                    return Err(Errno::E2BIG);
                                }
                            }
                        }
                        self.display(DisplayCmd::SessionEvents {
                            surface_id: id,
                            owner_pid: pid,
                            control,
                        });
                    }
                    _ => unreachable!(),
                }
                Ok(ClientEvent::Ok)
            }
        }
    }

    pub fn expire(&mut self, now: u64) {
        if self.lease.as_ref().is_some_and(|l| now >= l.expires_at_ms) {
            self.cancel();
        }
    }
    pub fn input(&mut self, event: InputEvent, now: u64) -> Result<()> {
        use InputEvent::*;
        self.expire(now);
        match event {
            Viewport { bounds, mode } => {
                if bounds.width == 0 || bounds.height == 0 {
                    return Err(Errno::EINVAL);
                }
                self.cancel();
                self.bounds = bounds;
                self.mode = mode;
                self.display(DisplayCmd::SetDragMode { mode });
                for id in self.z.clone() {
                    let Some(s) = self.surfaces.get_mut(&id) else {
                        continue;
                    };
                    if s.spec.role != SurfaceRole::Window {
                        continue;
                    }
                    let target = match s.state {
                        WindowState::Minimized => s.rect,
                        other => state_rect(other, s.normal, bounds),
                    };
                    let rect = target.constrained(bounds, s.spec.min_size, s.spec.max_size);
                    let state = s.state;
                    s.rect = rect;
                    self.chrome(id);
                    let (eff_rect, _, _, _, _) = self
                        .effective_geometry(id)
                        .unwrap_or((rect, state, true, false, 1));
                    self.send(
                        id,
                        ClientEvent::Configure {
                            surface_id: id,
                            width: eff_rect.width,
                            height: eff_rect.height,
                            state,
                        },
                    );
                }
                self.emit_all_window_geometries();
                self.broadcast_windows();
            }
            SeatActive { active } => {
                self.active = active;
                if !active {
                    self.clear_gestures(true);
                } else {
                    self.restore_focus();
                }
            }
            HostFocus => {
                // A host chooser keeps its pending request while typing in it revokes gestures.
                self.activation = None;
                self.paste = None;
                self.pressed = None;
                self.cancel();
                self.end_dnd();
            }
            FocusRequest { surface_id } => {
                if !self.can_input(surface_id) {
                    return Err(Errno::EACCES);
                }
                self.focus(Some(surface_id));
            }
            PointerDown {
                surface_id: id,
                hit_region,
                pointer_id,
                button,
                x,
                y,
                ..
            } => {
                if !self.can_input(id)
                    || button != 0
                    || ((hit_region == HitRegion::Content || self.dnd.is_some())
                        && self.pressed.is_some_and(|(_, p)| p != pointer_id))
                {
                    return Err(Errno::EACCES);
                }
                self.focus(Some(id));
                self.activation = Some((id, now));
                self.tag_value_followup = None;
                self.pressed = Some((id, pointer_id));
                if hit_region == HitRegion::Content && self.pixel_input(id) {
                    self.send(
                        id,
                        ClientEvent::Pointer {
                            surface_id: id,
                            kind: PointerKind::Down,
                            x,
                            y,
                            button,
                            pointer_id,
                        },
                    );
                }
                let s = &self.surfaces[&id];
                if hit_region != HitRegion::Content && s.spec.role == SurfaceRole::Window {
                    if self.compact() {
                        return Ok(());
                    }
                    let op = match hit_region {
                        HitRegion::Titlebar => InteractiveOp::Move,
                        HitRegion::Edge(edge) if s.spec.resizable => InteractiveOp::Resize { edge },
                        _ => return Err(Errno::EPERM),
                    };
                    let (min_size, max_size) = (s.spec.min_size, s.spec.max_size);
                    let start_rect = s.rect;
                    let pre_normal = s.normal;
                    let restore_rect = (op == InteractiveOp::Move
                        && s.state != WindowState::Normal)
                        .then_some(s.normal);
                    let snap_zones = if op == InteractiveOp::Move && s.spec.resizable {
                        vec![SnapZone::Top, SnapZone::Left, SnapZone::Right]
                    } else {
                        vec![]
                    };
                    self.cancel();
                    self.pressed = Some((id, pointer_id));
                    let lease_id = self.id()?;
                    let lease = DragLease {
                        lease_id,
                        surface_id: id,
                        op,
                        pointer_id,
                        bounds: self.bounds,
                        min_size,
                        max_size,
                        snap_zones,
                        start_rect,
                        restore_rect,
                        expires_at_ms: now.saturating_add(30000),
                    };
                    self.pre_drag_normal = Some((lease_id, pre_normal));
                    self.lease = Some(lease.clone());
                    self.display(DisplayCmd::BeginInteractiveOp { lease });
                }
            }
            PointerMove {
                surface_id,
                pointer_id,
                x,
                y,
            } => {
                if self.can_input(surface_id)
                    && self.focus == Some(surface_id)
                    && self.pixel_input(surface_id)
                    && self.lease.is_none()
                    && self.dnd.is_none()
                    && self
                        .pressed
                        .is_none_or(|pair| pair == (surface_id, pointer_id))
                {
                    self.send(
                        surface_id,
                        ClientEvent::Pointer {
                            surface_id,
                            kind: PointerKind::Move,
                            x,
                            y,
                            button: -1,
                            pointer_id,
                        },
                    );
                }
            }
            PointerUp {
                surface_id,
                pointer_id,
                button,
                x,
                y,
                canceled,
            } => {
                if self.pressed == Some((surface_id, pointer_id)) && button == 0 {
                    if self.can_input(surface_id)
                        && self.focus == Some(surface_id)
                        && self.pixel_input(surface_id)
                        && self.lease.is_none()
                    {
                        self.send(
                            surface_id,
                            ClientEvent::Pointer {
                                surface_id,
                                kind: if canceled {
                                    PointerKind::Cancel
                                } else {
                                    PointerKind::Up
                                },
                                x,
                                y,
                                button,
                                pointer_id,
                            },
                        );
                    }
                    self.pressed = None;
                    self.end_dnd();
                    if canceled {
                        self.cancel();
                    }
                }
            }
            Key {
                surface_id,
                paste,
                input,
            } => {
                if self.focus != Some(surface_id) || !self.can_input(surface_id) {
                    return Err(Errno::EACCES);
                }
                if input.composing {
                    return Ok(());
                }
                if input.key.len() > 128 || input.code.len() > 64 {
                    return Err(Errno::E2BIG);
                }
                self.activation = Some((surface_id, now));
                self.tag_value_followup = None;
                if paste {
                    self.paste = Some((surface_id, now));
                }
                if self.pixel_input(surface_id) {
                    self.send(surface_id, ClientEvent::Key { surface_id, input });
                }
            }
            Paste { surface_id, text } => {
                if self.focus != Some(surface_id) || !self.can_input(surface_id) {
                    return Err(Errno::EACCES);
                }
                if let Some(text) = text {
                    if text.len() > MAX_CLIPBOARD {
                        return Err(Errno::E2BIG);
                    }
                    self.clipboard = Some(TransferItem {
                        mime: "text/plain".into(),
                        data: text.into_bytes().into(),
                    });
                }
                self.activation = Some((surface_id, now));
                self.paste = Some((surface_id, now));
                self.send(surface_id, ClientEvent::PasteRequested { surface_id });
            }
            Shortcut {
                surface_id: id,
                key,
            } => {
                if self.focus != Some(id) || !self.can_input(id) {
                    return Err(Errno::EACCES);
                }
                match key {
                    os_gui_proto::Shortcut::Next | os_gui_proto::Shortcut::Previous => {
                        let mut ids: Vec<_> = self
                            .surfaces
                            .keys()
                            .copied()
                            .filter(|&s| {
                                self.can_input(s)
                                    && self.surfaces[&s].spec.role == SurfaceRole::Window
                            })
                            .collect();
                        if key == os_gui_proto::Shortcut::Previous {
                            ids.reverse();
                        }
                        if let Some(i) = ids.iter().position(|s| *s == id) {
                            self.focus(Some(ids[(i + 1) % ids.len()]));
                        }
                    }
                    os_gui_proto::Shortcut::Cancel => self.cancel(),
                    os_gui_proto::Shortcut::Close => {
                        if self.surfaces[&id].spec.role == SurfaceRole::Window {
                            self.send(id, ClientEvent::CloseRequested { surface_id: id });
                        }
                    }
                    key => {
                        let cur = self.surfaces[&id].state;
                        let state = match key {
                            os_gui_proto::Shortcut::Left => {
                                if cur == WindowState::Left {
                                    WindowState::Normal
                                } else {
                                    WindowState::Left
                                }
                            }
                            os_gui_proto::Shortcut::Right => {
                                if cur == WindowState::Right {
                                    WindowState::Normal
                                } else {
                                    WindowState::Right
                                }
                            }
                            os_gui_proto::Shortcut::Maximize => {
                                if cur == WindowState::Maximized {
                                    WindowState::Normal
                                } else {
                                    WindowState::Maximized
                                }
                            }
                            os_gui_proto::Shortcut::Restore => {
                                if cur == WindowState::Normal {
                                    WindowState::Minimized
                                } else {
                                    WindowState::Normal
                                }
                            }
                            _ => WindowState::Normal,
                        };
                        self.layout(id, state, self.surfaces[&id].normal)?;
                    }
                }
            }
            ChromeAction {
                surface_id: id,
                state,
            } => {
                if !self.can_input(id) || self.surfaces[&id].spec.role != SurfaceRole::Window {
                    return Err(Errno::EACCES);
                }
                if let Some(state) = state {
                    let next = if state == WindowState::Maximized
                        && self.surfaces[&id].state == WindowState::Maximized
                    {
                        WindowState::Normal
                    } else {
                        state
                    };
                    self.layout(id, next, self.surfaces[&id].normal)?;
                } else {
                    self.send(id, ClientEvent::CloseRequested { surface_id: id });
                }
            }
            InteractiveOpProgress {
                lease_id,
                surface_id,
                rect,
                ..
            }
            | InteractiveOpEnd {
                lease_id,
                surface_id,
                rect,
                ..
            } => {
                let l = self
                    .lease
                    .as_mut()
                    .filter(|l| l.lease_id == lease_id && l.surface_id == surface_id)
                    .ok_or(Errno::ESTALE)?;
                let was_snapped = l.restore_rect.is_some();
                let start_rect = l.start_rect;
                let rect = lease_rect(l, rect);
                l.expires_at_ms = now.saturating_add(30000);
                match event {
                    InteractiveOpEnd {
                        canceled,
                        snap_hint,
                        ..
                    } => {
                        let snap_hint = snap_hint.filter(|hint| l.snap_zones.contains(hint));
                        let pre_normal = self
                            .pre_drag_normal
                            .take()
                            .filter(|(id, _)| *id == lease_id)
                            .map(|(_, r)| r);
                        self.finish_lease(canceled);
                        if !canceled {
                            if let Some(hint) = snap_hint {
                                let state = match hint {
                                    SnapZone::Left => WindowState::Left,
                                    SnapZone::Right => WindowState::Right,
                                    SnapZone::Top => WindowState::Maximized,
                                };
                                if let Some(normal) = pre_normal
                                    && let Some(s) = self.surfaces.get_mut(&surface_id)
                                {
                                    s.normal = normal;
                                }
                                let normal = self.surfaces[&surface_id].normal;
                                self.layout(surface_id, state, normal)?;
                            } else if was_snapped && rect == start_rect {
                                self.emit_geometry(surface_id);
                            } else {
                                self.layout(surface_id, WindowState::Normal, rect)?;
                            }
                        }
                    }
                    InteractiveOpProgress { serial, .. } if self.mode == DragMode::Roundtrip => {
                        self.display(DisplayCmd::DragFrame {
                            serial,
                            surface_id,
                            lease_id,
                            rect,
                        })
                    }
                    _ if matches!(l.op, InteractiveOp::Resize { .. }) => self.send(
                        surface_id,
                        ClientEvent::Configure {
                            surface_id,
                            width: rect.width,
                            height: rect.height,
                            state: WindowState::Normal,
                        },
                    ),
                    _ => {}
                }
            }
            DndHover {
                surface_id,
                x,
                y,
                pointer_id,
            } => {
                if !self.can_input(surface_id) {
                    return Err(Errno::EACCES);
                }
                let (_, items) = self
                    .dnd
                    .as_ref()
                    .filter(|(p, _)| *p == pointer_id)
                    .ok_or(Errno::EPERM)?;
                self.send(
                    surface_id,
                    ClientEvent::DndOffer {
                        surface_id,
                        mimes: items.iter().map(|i| i.mime.clone()).collect(),
                        x,
                        y,
                    },
                );
            }
            DndDrop {
                surface_id,
                pointer_id,
                button,
            } => {
                if !self.can_input(surface_id) {
                    return Err(Errno::EACCES);
                }
                if button != 0 || self.dnd.as_ref().is_none_or(|(p, _)| *p != pointer_id) {
                    return Err(Errno::EPERM);
                }
                let (_, items) = self.dnd.take().unwrap();
                self.display(DisplayCmd::DndTracking {
                    active: false,
                    pointer_id,
                });
                if let Some((source, pressed_pointer)) = self.pressed
                    && pressed_pointer == pointer_id
                    && self.pixel_input(source)
                {
                    // The drop consumes this press. Its target has no source-local coordinates.
                    self.send(
                        source,
                        ClientEvent::Pointer {
                            surface_id: source,
                            kind: PointerKind::Cancel,
                            x: 0,
                            y: 0,
                            button,
                            pointer_id,
                        },
                    );
                }
                self.pressed = None;
                self.send(surface_id, ClientEvent::DndDrop { surface_id, items });
            }
            PickerResult {
                surface_id,
                request_id,
                ..
            } => {
                if !self.abort_picker(surface_id, request_id) {
                    return Err(Errno::ESTALE);
                }
                self.send(
                    surface_id,
                    ClientEvent::Error {
                        errno: Errno::ECANCELED,
                    },
                );
            }
            ExternalDrop {
                surface_id,
                request_id,
            } => {
                if !self.can_input(surface_id)
                    || !matches!(
                        self.surfaces.get(&surface_id).map(|s| &s.spec.kind),
                        Some(SurfaceKind::Document(_))
                    )
                {
                    return Err(Errno::EACCES);
                }
                if self.pick.is_some() {
                    return Err(Errno::EBUSY);
                }
                let owner_pid = self.surfaces[&surface_id].owner;
                self.focus(Some(surface_id));
                self.activation = Some((surface_id, now));
                self.pick = Some(PendingPick {
                    surface_id,
                    request_id,
                    owner_pid,
                    multiple: true,
                    cloud_dest: None,
                    streaming: true,
                });
            }
            UploadProgress {
                request_id,
                surface_id,
                text,
                done,
                error,
            } => {
                if text.len() > MAX_DOCUMENT_MESSAGE
                    || error.as_ref().is_some_and(|e| e.len() > 512)
                {
                    return Err(Errno::E2BIG);
                }
                let Some(pick) = self.pick.as_mut() else {
                    return Err(Errno::ESTALE);
                };
                if pick.surface_id != surface_id || pick.request_id != request_id {
                    return Err(Errno::ESTALE);
                }
                let owner_pid = pick.owner_pid;
                if self
                    .surfaces
                    .get(&surface_id)
                    .is_none_or(|s| s.owner != owner_pid)
                {
                    self.pick = None;
                    return Err(Errno::ESTALE);
                }
                if done {
                    self.pick = None;
                } else {
                    pick.streaming = true;
                }
                self.output.push(Output::Client(
                    owner_pid,
                    ClientEvent::UploadProgress {
                        request_id,
                        surface_id,
                        text,
                        done,
                        error,
                    },
                ));
            }
            DocumentMessage { surface_id, text } => {
                if !self.can_input(surface_id)
                    || !matches!(
                        self.surfaces[&surface_id].spec.kind,
                        SurfaceKind::Document(_)
                    )
                {
                    return Err(Errno::EACCES);
                }
                if text.len() > MAX_DOCUMENT_MESSAGE {
                    return Err(Errno::E2BIG);
                }
                let (full_payload, outbound_frames) = {
                    let prev_active_id = self
                        .doc_chunks
                        .get(&surface_id)
                        .and_then(|(asm, _)| asm.active_id());
                    let (asm, queued) = self.doc_chunks.entry(surface_id).or_default();
                    match asm.feed(&text) {
                        crate::gui_doc::FeedOutcome::InvalidChunk => {
                            self.doc_chunks.remove(&surface_id);
                            return Err(Errno::EINVAL);
                        }
                        crate::gui_doc::FeedOutcome::NotChunk => {
                            self.doc_chunks.remove(&surface_id);
                            let frames = vec![text.clone()];
                            (text, frames)
                        }
                        crate::gui_doc::FeedOutcome::Incomplete => {
                            if prev_active_id.is_some() && prev_active_id != asm.active_id() {
                                queued.clear();
                            }
                            if queued.len() >= 256 {
                                self.doc_chunks.remove(&surface_id);
                                return Err(Errno::E2BIG);
                            }
                            queued.push(text);
                            return Ok(());
                        }
                        crate::gui_doc::FeedOutcome::Complete(assembled) => {
                            if prev_active_id.is_some()
                                && serde_json::from_str::<serde_json::Value>(&text)
                                    .ok()
                                    .and_then(|v| v.get("id").and_then(|id| id.as_u64()))
                                    != prev_active_id
                            {
                                queued.clear();
                            }
                            if queued.len() >= 256 {
                                self.doc_chunks.remove(&surface_id);
                                return Err(Errno::E2BIG);
                            }
                            queued.push(text);
                            let frames = std::mem::take(queued);
                            self.doc_chunks.remove(&surface_id);
                            (assembled, frames)
                        }
                    }
                };

                if let DocMutationGate::RequiresActivation {
                    grant_tag_value_path,
                    match_tag_value_path,
                    cloud_api_grants,
                } = classify_doc_message_mutation(&full_payload)
                {
                    let consumed_followup = match_tag_value_path.as_deref().is_some_and(|path| {
                        self.tag_value_followup.as_ref().is_some_and(|(s, p, t)| {
                            *s == surface_id && p == path && now.saturating_sub(*t) <= 5000
                        })
                    });
                    if consumed_followup {
                        self.tag_value_followup = None;
                    } else {
                        if !self.gesture(surface_id, now) {
                            return Err(Errno::EACCES);
                        }
                        self.activation = None;
                        self.tag_value_followup =
                            grant_tag_value_path.map(|path| (surface_id, path, now));
                    }
                    self.cloud_api_grants
                        .retain(|g| now.saturating_sub(g.granted_at) <= g.ttl_ms);
                    for (method, path, ttl_ms) in cloud_api_grants {
                        while self.cloud_api_grants.len() >= 8 {
                            self.cloud_api_grants.remove(0);
                        }
                        self.cloud_api_grants.push(CloudApiPortalGrant {
                            surface_id,
                            method,
                            path,
                            granted_at: now,
                            ttl_ms,
                        });
                    }
                }

                for frame_text in outbound_frames {
                    self.send(
                        surface_id,
                        ClientEvent::DocumentMessage {
                            surface_id,
                            text: frame_text,
                        },
                    );
                }
            }
            TitlebarDoubleClick { surface_id } => {
                if !self.can_input(surface_id)
                    || self.surfaces[&surface_id].spec.role != SurfaceRole::Window
                {
                    return Err(Errno::EACCES);
                }
                self.cancel();
                self.focus(Some(surface_id));
                let s = &self.surfaces[&surface_id];
                let next = if s.state == WindowState::Maximized {
                    WindowState::Normal
                } else {
                    WindowState::Maximized
                };
                let normal = s.normal;
                self.layout(surface_id, next, normal)?;
            }
            ShellInput { action } => {
                if !self.active || self.modal().is_some() {
                    return Err(Errno::EACCES);
                }
                for pid in self.shell_subscribers.iter().copied().collect::<Vec<_>>() {
                    self.output.push(Output::Client(
                        pid,
                        ClientEvent::ShellInput {
                            action: action.clone(),
                        },
                    ));
                }
            }
            SeatLayoutInit { seat_id } => {
                if !valid_identifier(&seat_id, MAX_SEAT_ID_LEN) {
                    return Err(Errno::EINVAL);
                }
                self.seat_id = seat_id.clone();
                self.pending_layout_init = Some(seat_id.clone());
                for pid in self.shell_subscribers.iter().copied().collect::<Vec<_>>() {
                    self.output.push(Output::Client(
                        pid,
                        ClientEvent::SeatLayoutInit {
                            seat_id: seat_id.clone(),
                        },
                    ));
                }
            }
            FullscreenChanged {
                surface_id,
                active,
                error,
            } => {
                if let Some(detail) = error {
                    if let Some(id) = surface_id.or(self.fullscreen_surface) {
                        if self.fullscreen_surface == Some(id) {
                            self.fullscreen_surface = None;
                        }
                        self.fullscreen = false;
                        self.send(
                            id,
                            ClientEvent::FullscreenError {
                                surface_id: id,
                                detail,
                            },
                        );
                    }
                    self.broadcast_windows();
                } else {
                    self.fullscreen = active;
                    let target = surface_id.or(self.fullscreen_surface);
                    if active {
                        self.fullscreen_surface = target;
                    } else if surface_id.is_none() || self.fullscreen_surface == surface_id {
                        self.fullscreen_surface = None;
                    }
                    if let Some(id) = target {
                        self.send(
                            id,
                            ClientEvent::FullscreenChanged {
                                surface_id: id,
                                active,
                            },
                        );
                    }
                    self.broadcast_windows();
                }
            }
            PreviewJobResult {
                surface_id,
                job_id,
                output,
            } => {
                if !self.surfaces.contains_key(&surface_id) {
                    return Err(Errno::ESTALE);
                }
                self.send(
                    surface_id,
                    ClientEvent::PreviewJobResult {
                        surface_id,
                        job_id,
                        output,
                    },
                );
            }
            MediaEvent {
                surface_id,
                payload,
            } => {
                if let Some(id) = surface_id {
                    if self.surfaces.contains_key(&id) {
                        self.send(
                            id,
                            ClientEvent::MediaEvent {
                                surface_id: id,
                                payload,
                            },
                        );
                    }
                } else {
                    for id in self
                        .session_event_surfaces
                        .iter()
                        .copied()
                        .collect::<Vec<_>>()
                    {
                        if self.surfaces.contains_key(&id) {
                            self.send(
                                id,
                                ClientEvent::MediaEvent {
                                    surface_id: id,
                                    payload: payload.clone(),
                                },
                            );
                        }
                    }
                }
            }
            SessionEvent {
                surface_id,
                event_json,
            } => {
                if event_json.len() > 64 * 1024 {
                    return Err(Errno::E2BIG);
                }
                if let Some(id) = surface_id {
                    if self.session_event_surfaces.contains(&id) && self.surfaces.contains_key(&id)
                    {
                        self.send(
                            id,
                            ClientEvent::SessionEvent {
                                surface_id: id,
                                event_json,
                            },
                        );
                    }
                } else {
                    for id in self
                        .session_event_surfaces
                        .iter()
                        .copied()
                        .collect::<Vec<_>>()
                    {
                        if self.surfaces.contains_key(&id) {
                            self.send(
                                id,
                                ClientEvent::SessionEvent {
                                    surface_id: id,
                                    event_json: event_json.clone(),
                                },
                            );
                        }
                    }
                }
            }
            PortalResult {
                request_id,
                surface_id,
                response,
            } => {
                validate_portal_response(&response)?;
                let Some(portal) = self.portals.get(&request_id).cloned() else {
                    return Err(Errno::ESTALE);
                };
                if portal.surface_id != surface_id || portal.kind != response.kind() {
                    return Err(Errno::ESTALE);
                }
                let owner_pid = portal.owner_pid;
                self.portals.remove(&request_id);
                if self
                    .surfaces
                    .get(&surface_id)
                    .is_none_or(|s| s.owner != owner_pid)
                {
                    return Err(Errno::ESTALE);
                }
                if matches!(
                    response,
                    PortalResponse::Account {
                        outcome: AccountPortalOutcome::SaKeyGenerated { .. }
                    }
                ) && let Some(commit_path) = portal.sa_key_commit_path
                {
                    self.cloud_api_grants
                        .retain(|g| now.saturating_sub(g.granted_at) <= g.ttl_ms);
                    while self.cloud_api_grants.len() >= 8 {
                        self.cloud_api_grants.remove(0);
                    }
                    self.cloud_api_grants.push(CloudApiPortalGrant {
                        surface_id,
                        method: "POST".into(),
                        path: commit_path,
                        granted_at: now,
                        ttl_ms: 15_000,
                    });
                }
                self.output.push(Output::Client(
                    owner_pid,
                    ClientEvent::PortalResult {
                        surface_id,
                        response,
                    },
                ));
            }
        }
        Ok(())
    }
    pub fn finish_picker_item(
        &mut self,
        id: SurfaceId,
        request_id: u64,
        index: u32,
        total: u32,
    ) -> Option<bool> {
        let allowed = self.pick.as_ref().is_some_and(|p| {
            p.surface_id == id
                && p.request_id == request_id
                && self.can_input(id)
                && (self.focus == Some(id) || p.streaming)
        });
        if !allowed {
            return None;
        }
        let multi = self.pick.as_ref().is_some_and(|p| p.multiple);
        let is_final = !multi || total <= 1 || index.saturating_add(1) >= total;
        if is_final {
            self.pick = None;
        } else if let Some(p) = self.pick.as_mut() {
            p.streaming = true;
        }
        Some(is_final)
    }
    pub fn abort_picker(&mut self, id: SurfaceId, request_id: u64) -> bool {
        if self.pick.as_ref().is_some_and(|p| {
            p.surface_id == id
                && p.request_id == request_id
                && self.can_input(id)
                && (self.focus == Some(id) || p.streaming)
        }) {
            self.pick = None;
            true
        } else {
            false
        }
    }
    pub fn finish_picker(&mut self, id: SurfaceId, request_id: u64) -> bool {
        self.finish_picker_item(id, request_id, 0, 1).is_some()
    }
    pub fn device(&mut self, event: DisplayEvent) -> Result<()> {
        let (id, g) = match &event {
            DisplayEvent::SurfaceDeviceLost {
                surface_id,
                generation,
                ..
            }
            | DisplayEvent::SurfaceReady {
                surface_id,
                generation,
                ..
            }
            | DisplayEvent::FramePresented {
                surface_id,
                generation,
                ..
            }
            | DisplayEvent::FrameDropped {
                surface_id,
                generation,
                ..
            } => (*surface_id, *generation),
        };
        let s = self.surfaces.get_mut(&id).ok_or(Errno::ESTALE)?;
        if !matches!(s.spec.kind, SurfaceKind::Pixel) || s.generation != g || s.fallback_failed {
            return Err(Errno::ESTALE);
        }
        match event {
            DisplayEvent::SurfaceDeviceLost { .. } => {
                if s.recovering {
                    s.fallback_failed = true;
                    self.send(id, ClientEvent::Error { errno: Errno::EIO });
                    return Ok(());
                }
                let generation = g.checked_add(1).ok_or(Errno::ENOSPC)?;
                s.generation = generation;
                s.recovering = true;
                let rect = s.rect;
                self.send(
                    id,
                    ClientEvent::DeviceLost {
                        surface_id: id,
                        generation: g,
                    },
                );
                self.display(DisplayCmd::RecreatePixelCanvas {
                    surface_id: id,
                    generation,
                    width: rect.width,
                    height: rect.height,
                    backend: PixelBackend::Software2d,
                });
            }
            DisplayEvent::SurfaceReady { backend, .. } => {
                s.recovering = false;
                self.send(
                    id,
                    ClientEvent::SurfaceReady {
                        surface_id: id,
                        generation: g,
                        backend,
                    },
                );
            }
            DisplayEvent::FramePresented { frame_id, .. } => {
                self.send(
                    id,
                    ClientEvent::FramePresented {
                        surface_id: id,
                        generation: g,
                        frame_id,
                    },
                );
            }
            DisplayEvent::FrameDropped {
                frame_id, reason, ..
            } => {
                self.send(
                    id,
                    ClientEvent::FrameDropped {
                        surface_id: id,
                        generation: g,
                        frame_id,
                        reason,
                    },
                );
            }
        }
        Ok(())
    }
    pub fn client_gone(&mut self, pid: u32) {
        let ids: Vec<_> = self
            .z
            .iter()
            .copied()
            .filter(|id| self.surfaces[id].owner == pid)
            .collect();
        for id in ids {
            self.remove(id);
        }
        self.pending_hellos.remove(&pid);
        self.negotiated.remove(&pid);
        self.role_grants.remove(&pid);
        self.builtin_app_grants.remove(&pid);
        self.host_kind_peers.remove(&pid);
        self.shell_subscribers.remove(&pid);
        if self.shell == Some(pid) {
            self.shell = None;
        }
        if let Some(n) = self.notifications.remove(&pid) {
            for id in n.active {
                self.display(DisplayCmd::DismissNotification { id });
            }
        }
    }
}
/// Return the canonical immutable `/usr/share/gui/...` bundle path for a built-in window `app_id`.
pub fn builtin_window_bundle(app_id: &str) -> Option<&'static str> {
    match app_id {
        "terminal" => Some(TERMINAL_BUNDLE),
        "files" => Some(FILES_BUNDLE),
        "mounts" => Some(MOUNTS_BUNDLE),
        "settings" => Some(SETTINGS_BUNDLE),
        "editor" => Some(EDITOR_BUNDLE),
        "preview" => Some(PREVIEW_BUNDLE),
        "present" => Some(PRESENT_BUNDLE),
        "sysmon" => Some(SYSMON_BUNDLE),
        _ => None,
    }
}

/// Whether `app_id` is reserved for a built-in desktop app, host chrome surface, or launcher action.
pub fn is_reserved_app_id(app_id: &str) -> bool {
    builtin_window_bundle(app_id).is_some()
        || matches!(
            app_id,
            "manual"
                | "upload"
                | "desktop-background"
                | "desktop-panel"
                | "greeter"
                | "lock"
                | "launcher"
        )
}

/// If `bundle_path` points to (or inside) a built-in sealed GUI bundle under
/// `/usr/share/gui/<app>/...`, return the owning built-in `app_id`.
pub fn builtin_app_for_bundle_path(bundle_path: &str) -> Option<&'static str> {
    match bundle_path {
        TERMINAL_BUNDLE => return Some("terminal"),
        FILES_BUNDLE => return Some("files"),
        MOUNTS_BUNDLE => return Some("mounts"),
        SETTINGS_BUNDLE => return Some("settings"),
        EDITOR_BUNDLE => return Some("editor"),
        PREVIEW_BUNDLE => return Some("preview"),
        PRESENT_BUNDLE => return Some("present"),
        SYSMON_BUNDLE => return Some("sysmon"),
        _ => {}
    }
    let mut norm = Vec::new();
    for seg in bundle_path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                norm.pop();
            }
            other => norm.push(other),
        }
    }
    if norm.len() >= 4 && norm[0] == "usr" && norm[1] == "share" && norm[2] == "gui" {
        match norm[3] {
            "terminal" => Some("terminal"),
            "files" => Some("files"),
            "mounts" => Some("mounts"),
            "settings" => Some("settings"),
            "editor" => Some("editor"),
            "preview" => Some("preview"),
            "present" => Some("present"),
            "sysmon" => Some("sysmon"),
            _ => None,
        }
    } else {
        None
    }
}

fn valid_identifier(s: &str, max_len: usize) -> bool {
    !s.is_empty()
        && s.len() <= max_len
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn valid_publisher_key_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s != "."
        && s != ".."
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
}

fn valid_ddi_slug(s: &str) -> bool {
    let b = s.as_bytes();
    let is_alnum = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    !b.is_empty()
        && b.len() <= 64
        && is_alnum(b[0])
        && is_alnum(b[b.len() - 1])
        && b.iter().all(|&c| is_alnum(c) || c == b'-')
}

fn valid_ddi_version(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && !s.starts_with('.')
        && !s.contains("..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'))
}

fn valid_lower_hex_96(s: &str) -> bool {
    s.len() == 96
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn valid_catalog_scope(s: &str) -> bool {
    matches!(s, "official_public" | "private" | "org")
}

fn valid_ddi_kind(s: &str) -> bool {
    matches!(s, "rootfs" | "boot" | "sysext" | "confext" | "home")
}

enum DocMutationGate {
    /// Read-only message or Portal-backed message whose own `ClientReq::Portal` consumes activation.
    Allow,
    /// Privileged direct mutation requiring fresh single-use user activation (`USER2-P1-02`).
    RequiresActivation {
        grant_tag_value_path: Option<String>,
        match_tag_value_path: Option<String>,
        /// Single-use `(METHOD, path, ttl_ms)` grants allowing `/usr/bin/settings` to execute the
        /// corresponding `AccountPortalAction::CloudApi` right after `DocumentMessage` consumed activation.
        cloud_api_grants: Vec<(String, String, u64)>,
    },
}

fn classify_doc_message_mutation(payload: &str) -> DocMutationGate {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(payload) else {
        return DocMutationGate::Allow;
    };
    let Some(obj) = val.as_object() else {
        return DocMutationGate::Allow;
    };
    let Some(tag) = obj.get("t").and_then(serde_json::Value::as_str) else {
        return DocMutationGate::Allow;
    };
    match tag {
        "set_cloud_boot_pref"
        | "set_boot_default"
        | "set_boot_oneshot"
        | "set_boot_timeout"
        | "add_boot_entry"
        | "attach_sysroot" => DocMutationGate::RequiresActivation {
            grant_tag_value_path: None,
            match_tag_value_path: None,
            cloud_api_grants: Vec::new(),
        },
        "create_sysroot" => {
            let mut grants = Vec::new();
            if let (Some(org), Some(ns), Some(slug)) = (
                obj.get("org_slug").and_then(serde_json::Value::as_str),
                obj.get("namespace_slug")
                    .and_then(serde_json::Value::as_str),
                obj.get("slug").and_then(serde_json::Value::as_str),
            ) && valid_identifier(org, 64)
                && valid_identifier(ns, 64)
                && valid_identifier(slug, 64)
            {
                let post_path = format!("/api/cloud/orgs/{org}/namespaces/{ns}/sysroots");
                if valid_cloud_api_path(&post_path) {
                    grants.push(("POST".into(), post_path, 15_000));
                }
                let is_oci = obj
                    .get("backing")
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|b| b.eq_ignore_ascii_case("oci"));
                if !is_oci
                    && obj
                        .get("bootable")
                        .and_then(serde_json::Value::as_bool)
                        .unwrap_or(false)
                {
                    let patch_path =
                        format!("/api/cloud/orgs/{org}/namespaces/{ns}/sysroots/{slug}");
                    if valid_cloud_api_path(&patch_path) {
                        grants.push(("PATCH".into(), patch_path, 60_000));
                    }
                }
            }
            DocMutationGate::RequiresActivation {
                grant_tag_value_path: None,
                match_tag_value_path: None,
                cloud_api_grants: grants,
            }
        }
        "bootstrap_sysroot" => {
            let mut grants = Vec::new();
            if let (Some(org), Some(ns), Some(slug)) = (
                obj.get("org_slug").and_then(serde_json::Value::as_str),
                obj.get("namespace_slug")
                    .and_then(serde_json::Value::as_str),
                obj.get("slug").and_then(serde_json::Value::as_str),
            ) && valid_identifier(org, 64)
                && valid_identifier(ns, 64)
                && valid_identifier(slug, 64)
            {
                let patch_path = format!("/api/cloud/orgs/{org}/namespaces/{ns}/sysroots/{slug}");
                if valid_cloud_api_path(&patch_path) {
                    grants.push(("PATCH".into(), patch_path, 60_000));
                }
            }
            DocMutationGate::RequiresActivation {
                grant_tag_value_path: None,
                match_tag_value_path: None,
                cloud_api_grants: grants,
            }
        }
        "set_break_glass" => DocMutationGate::RequiresActivation {
            grant_tag_value_path: None,
            match_tag_value_path: None,
            cloud_api_grants: vec![(
                "POST".into(),
                "/api/cloud/admin/break-glass".into(),
                15_000,
            )],
        },
        "cloud_api" => {
            let method = obj
                .get("method")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            if method.eq_ignore_ascii_case("GET") || method.eq_ignore_ascii_case("HEAD") {
                return DocMutationGate::Allow;
            }
            let method_upper = method.to_ascii_uppercase();
            let path = obj
                .get("path")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            let mut grant_tag_value_path = None;
            let mut match_tag_value_path = None;
            if method_upper == "POST"
                && let Some(rest) = path.strip_prefix("/api/cloud/orgs/")
            {
                if let Some(org) = rest.strip_suffix("/tags/keys")
                    && !org.is_empty()
                    && !org.contains('/')
                    && let Some(short_name) = obj
                        .get("body")
                        .and_then(|b| b.get("short_name"))
                        .and_then(serde_json::Value::as_str)
                    && valid_identifier(short_name, 64)
                {
                    grant_tag_value_path = Some(format!("{path}/{short_name}/values"));
                } else if let Some(inner) = rest.strip_suffix("/values") {
                    let parts: Vec<&str> = inner.split('/').collect();
                    if parts.len() == 4
                        && parts[1] == "tags"
                        && parts[2] == "keys"
                        && !parts[0].is_empty()
                        && valid_identifier(parts[3], 64)
                    {
                        match_tag_value_path = Some(path.to_string());
                    }
                }
            }
            let cloud_api_grants =
                if valid_cloud_api_method(&method_upper) && valid_cloud_api_path(path) {
                    vec![(method_upper, path.to_string(), 15_000)]
                } else {
                    Vec::new()
                };
            DocMutationGate::RequiresActivation {
                grant_tag_value_path,
                match_tag_value_path,
                cloud_api_grants,
            }
        }
        _ => DocMutationGate::Allow,
    }
}
fn validate_portal_str(val: &str, max: usize, allow_empty: bool) -> Result<()> {
    if val.len() > max {
        return Err(Errno::E2BIG);
    }
    if val.contains('\0') || (!allow_empty && val.is_empty()) {
        return Err(Errno::EINVAL);
    }
    Ok(())
}
fn validate_portal_request(request: &PortalRequest) -> Result<()> {
    match request {
        PortalRequest::Mounts { action } => validate_mount_consent_action(action),
        PortalRequest::Account { action } => match action {
            AccountPortalAction::Status {}
            | AccountPortalAction::CloudSignOut {}
            | AccountPortalAction::SwitchLocalUser {} => Ok(()),
            AccountPortalAction::CloudSignIn {
                username,
                password,
                scope,
            }
            | AccountPortalAction::CloudRegister {
                username,
                password,
                scope,
            } => {
                validate_portal_str(username, 128, false)?;
                validate_portal_str(password, 512, false)?;
                if scope.devices.len() > 16 || scope.volume_ids.len() > 64 {
                    return Err(Errno::E2BIG);
                }
                for d in &scope.devices {
                    validate_portal_str(d, 64, false)?;
                }
                for v in &scope.volume_ids {
                    validate_portal_str(v, 128, false)?;
                }
                Ok(())
            }
            AccountPortalAction::CloudSudo { password } => {
                validate_portal_str(password, 512, false)
            }
            AccountPortalAction::CloudApi {
                method,
                path,
                body_json,
                ..
            } => {
                if !valid_cloud_api_method(method) {
                    return Err(Errno::EINVAL);
                }
                if path.len() > MAX_CLOUD_API_PATH_BYTES {
                    return Err(Errno::E2BIG);
                }
                if !valid_cloud_api_path(path) {
                    return Err(Errno::EINVAL);
                }
                if method == "GET" && body_json.is_some() {
                    return Err(Errno::EINVAL);
                }
                if let Some(body) = body_json {
                    validate_portal_str(body, MAX_CLOUD_API_REQ_BODY_BYTES, true)?;
                }
                Ok(())
            }
            AccountPortalAction::OpenMounts { tab } => {
                if let Some(t) = tab {
                    validate_portal_str(t, 64, true)?;
                }
                Ok(())
            }
            AccountPortalAction::CreateSaKey {
                org_slug,
                sa_id,
                label,
                ..
            } => {
                validate_portal_str(org_slug, 64, false)?;
                validate_portal_str(sa_id, 128, false)?;
                if let Some(l) = label {
                    validate_portal_str(l, 128, true)?;
                }
                Ok(())
            }
            AccountPortalAction::FinalizeSaKey {
                key_request_id,
                kid,
                error,
                ..
            } => {
                validate_portal_str(key_request_id, 128, false)?;
                validate_portal_str(kid, 128, false)?;
                if let Some(err) = error {
                    validate_portal_str(err, 512, true)?;
                }
                Ok(())
            }
            AccountPortalAction::GeneratePublisherKey {
                org_slug,
                label,
                custody_mode,
            } => {
                validate_portal_str(org_slug, 64, false)?;
                if !valid_identifier(org_slug, 64) {
                    return Err(Errno::EINVAL);
                }
                if let Some(l) = label {
                    validate_portal_str(l, 128, true)?;
                }
                if !matches!(custody_mode.as_str(), "wrapped" | "offline_ci") {
                    return Err(Errno::EINVAL);
                }
                Ok(())
            }
            AccountPortalAction::RewrapPublisherKey {
                org_slug,
                publisher_key_id,
            } => {
                validate_portal_str(org_slug, 64, false)?;
                validate_portal_str(publisher_key_id, 128, false)?;
                if !valid_identifier(org_slug, 64) || !valid_publisher_key_id(publisher_key_id) {
                    return Err(Errno::EINVAL);
                }
                Ok(())
            }
            AccountPortalAction::PublishCatalogDdi {
                org_slug,
                publisher_key_id,
                scope,
                kind,
                slug,
                version,
                root_digest_sha384,
                tenant,
                volume_id,
                oci_ref,
                delegation_id,
                description,
                architecture,
                ..
            } => {
                validate_portal_str(org_slug, 64, false)?;
                validate_portal_str(publisher_key_id, 128, false)?;
                validate_portal_str(slug, 64, false)?;
                validate_portal_str(version, 128, false)?;
                validate_portal_str(root_digest_sha384, 96, false)?;
                if !valid_identifier(org_slug, 64)
                    || org_slug == "."
                    || org_slug == ".."
                    || !valid_publisher_key_id(publisher_key_id)
                    || !valid_catalog_scope(scope)
                    || !valid_ddi_kind(kind)
                    || !valid_ddi_slug(slug)
                    || !valid_ddi_version(version)
                    || !valid_lower_hex_96(root_digest_sha384)
                {
                    return Err(Errno::EINVAL);
                }
                if tenant.is_some() != volume_id.is_some() {
                    return Err(Errno::EINVAL);
                }
                if let Some(t) = tenant {
                    validate_portal_str(t, 64, false)?;
                    if !t
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                    {
                        return Err(Errno::EINVAL);
                    }
                }
                if let Some(v) = volume_id {
                    validate_portal_str(v, 128, false)?;
                    if !valid_identifier(v, 128) || v == "." || v == ".." {
                        return Err(Errno::EINVAL);
                    }
                }
                if let Some(r) = oci_ref {
                    validate_portal_str(r, 256, false)?;
                    if r.contains("..")
                        || !r.bytes().all(|b| b.is_ascii_graphic() && b != b'\\')
                    {
                        return Err(Errno::EINVAL);
                    }
                }
                if let Some(d) = delegation_id {
                    if scope != "official_public" {
                        return Err(Errno::EINVAL);
                    }
                    validate_portal_str(d, 128, false)?;
                    if !valid_identifier(d, 128) || d == "." || d == ".." {
                        return Err(Errno::EINVAL);
                    }
                }
                if let Some(desc) = description {
                    validate_portal_str(desc, 512, true)?;
                    if desc.chars().any(char::is_control) {
                        return Err(Errno::EINVAL);
                    }
                }
                if let Some(arch) = architecture {
                    validate_portal_str(arch, 64, false)?;
                    if !valid_identifier(arch, 64) {
                        return Err(Errno::EINVAL);
                    }
                }
                Ok(())
            }
            AccountPortalAction::VerifyCatalog {
                scope,
                kind,
                org,
                target_scope_org,
                ..
            } => {
                if let Some(sc) = scope
                    && !sc.is_empty()
                    && !valid_catalog_scope(sc)
                {
                    return Err(Errno::EINVAL);
                }
                if let Some(k) = kind
                    && !k.is_empty()
                    && !valid_ddi_kind(k)
                {
                    return Err(Errno::EINVAL);
                }
                if let Some(o) = org
                    && !o.is_empty()
                    && (!valid_identifier(o, 64) || o == "." || o == "..")
                {
                    return Err(Errno::EINVAL);
                }
                if let Some(tso) = target_scope_org
                    && !tso.is_empty()
                    && (!valid_identifier(tso, 64) || tso == "." || tso == "..")
                {
                    return Err(Errno::EINVAL);
                }
                Ok(())
            }
            AccountPortalAction::ApproveDekRequest {
                volume_id,
                request_id,
                tenant,
                requester_kem_kid_hex,
                requester_kem_pk_b64,
            } => {
                validate_portal_str(volume_id, 128, false)?;
                validate_portal_str(request_id, 128, false)?;
                if !valid_identifier(volume_id, 128) || !valid_identifier(request_id, 128) {
                    return Err(Errno::EINVAL);
                }
                if let Some(t) = tenant {
                    validate_portal_str(t, 128, false)?;
                    if !valid_identifier(t, 128) {
                        return Err(Errno::EINVAL);
                    }
                }
                validate_portal_str(requester_kem_kid_hex, 128, false)?;
                if !requester_kem_kid_hex
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit())
                {
                    return Err(Errno::EINVAL);
                }
                validate_portal_str(requester_kem_pk_b64, 4096, false)?;
                Ok(())
            }
            AccountPortalAction::RotateVolumeDek { volume_id, tenant } => {
                validate_portal_str(volume_id, 128, false)?;
                if !valid_identifier(volume_id, 128) {
                    return Err(Errno::EINVAL);
                }
                if let Some(t) = tenant {
                    validate_portal_str(t, 128, false)?;
                    if !valid_identifier(t, 128) {
                        return Err(Errno::EINVAL);
                    }
                }
                Ok(())
            }
            AccountPortalAction::VaultAction {
                op,
                password,
                new_password,
                recovery_key,
                username,
                user_id,
                ..
            } => {
                if !matches!(
                    op.as_str(),
                    "unlock"
                        | "lock"
                        | "set_strict_volatile"
                        | "enroll_vault"
                        | "change_password"
                        | "recover"
                        | "rotate_identity"
                        | "verify_recovery_key"
                ) {
                    return Err(Errno::EINVAL);
                }
                if let Some(p) = password {
                    validate_portal_str(p, 512, true)?;
                }
                if let Some(np) = new_password {
                    validate_portal_str(np, 512, true)?;
                }
                if let Some(rk) = recovery_key {
                    validate_portal_str(rk, 512, true)?;
                }
                if let Some(u) = username {
                    validate_portal_str(u, 128, true)?;
                }
                if let Some(uid) = user_id {
                    validate_portal_str(uid, 128, true)?;
                }
                Ok(())
            }
        },
        PortalRequest::Desktop { action } => match action {
            DesktopPortalAction::GetPreferences {} | DesktopPortalAction::SetFullscreen { .. } => {
                Ok(())
            }
            DesktopPortalAction::ApplyPreferences { theme, .. } => {
                if !matches!(theme.as_str(), "light" | "dark") {
                    return Err(Errno::EINVAL);
                }
                Ok(())
            }
        },
    }
}
fn validate_portal_response(response: &PortalResponse) -> Result<()> {
    match response {
        PortalResponse::Mounts { outcome } => validate_mount_consent_outcome(outcome),
        PortalResponse::Account { outcome } => match outcome {
            AccountPortalOutcome::State {
                local,
                cloud,
                notice,
            } => {
                validate_portal_str(&local.username, 128, true)?;
                validate_portal_str(&local.home, 256, true)?;
                validate_portal_str(&local.root_fstype, 64, true)?;
                if let Some(id) = local.root_volume_uuid.as_deref() {
                    validate_portal_str(id, 128, true)?;
                }
                if let Some(from) = local.forked_from.as_deref() {
                    validate_portal_str(from, 128, true)?;
                }
                if let Some(u) = cloud.cloud_user.as_deref() {
                    validate_portal_str(u, 128, true)?;
                }
                if let Some(uid) = cloud.user_id.as_deref() {
                    validate_portal_str(uid, 128, true)?;
                }
                if let Some(err) = cloud.vault_status_error.as_deref() {
                    validate_portal_str(err, 512, true)?;
                }
                if let Some(code) = cloud.vault_status_code.as_deref() {
                    validate_portal_str(code, 128, true)?;
                }
                if let Some(ts) = cloud.recovery_key_verified_at.as_deref() {
                    validate_portal_str(ts, 64, true)?;
                }
                if let Some(mode) = cloud.registration_mode.as_deref() {
                    validate_portal_str(mode, 32, true)?;
                }
                if cloud.attached_devices.len() > 32 {
                    return Err(Errno::E2BIG);
                }
                for d in &cloud.attached_devices {
                    validate_portal_str(d, 64, true)?;
                }
                if let Some(n) = notice.as_deref() {
                    validate_portal_str(n, 512, true)?;
                }
                Ok(())
            }
            AccountPortalOutcome::ActionDone { notice } => {
                if let Some(n) = notice.as_deref() {
                    validate_portal_str(n, 512, true)?;
                }
                Ok(())
            }
            AccountPortalOutcome::CloudApiResult { body_json, .. } => {
                validate_portal_str(body_json, MAX_CLOUD_API_RESP_BODY_BYTES, true)
            }
            AccountPortalOutcome::SaKeyGenerated {
                key_request_id,
                kid,
                public_jwk_json,
                kem_public_key_b64,
            } => {
                validate_portal_str(key_request_id, 128, false)?;
                validate_portal_str(kid, 128, false)?;
                validate_portal_str(public_jwk_json, 8192, false)?;
                validate_portal_str(kem_public_key_b64, 4096, false)?;
                Ok(())
            }
            AccountPortalOutcome::Canceled { .. } => Ok(()),
            AccountPortalOutcome::Error { detail, .. } => validate_portal_str(detail, 512, true),
        },
        PortalResponse::Desktop { outcome } => match outcome {
            DesktopPortalOutcome::Preferences { theme, .. } => {
                if !matches!(theme.as_str(), "light" | "dark") {
                    return Err(Errno::EINVAL);
                }
                Ok(())
            }
            DesktopPortalOutcome::Canceled { .. } => Ok(()),
            DesktopPortalOutcome::Error { detail, .. } => validate_portal_str(detail, 512, true),
        },
    }
}
fn validate_mount_consent_action(action: &MountConsentAction) -> Result<()> {
    let check_field = |val: &str, max: usize, allow_empty: bool| -> Result<()> {
        if val.len() > max {
            return Err(Errno::E2BIG);
        }
        if val.contains('\0') || (!allow_empty && val.is_empty()) {
            return Err(Errno::EINVAL);
        }
        Ok(())
    };
    match action {
        MountConsentAction::Capabilities {}
        | MountConsentAction::PickHostFolder { .. }
        | MountConsentAction::RegisterOpfs { .. } => Ok(()),
        MountConsentAction::RenewHostFolder { source_id, .. } => check_field(source_id, 128, false),
        MountConsentAction::RegisterHelper { url, token, .. } => {
            check_field(url, 256, false)?;
            check_field(token, 512, false)
        }
        MountConsentAction::RegisterShare {
            address, password, ..
        } => {
            // Pinned `osfs:<36-uuid>.<96-sha384-hex>` addresses are 138 bytes (#867).
            check_field(address, 256, false)?;
            check_field(password, 256, true)
        }
    }
}
fn validate_mount_consent_outcome(outcome: &MountConsentOutcome) -> Result<()> {
    let check = |s: &str, max: usize| -> Result<()> {
        if s.len() > max {
            return Err(Errno::E2BIG);
        }
        if s.contains('\0') {
            return Err(Errno::EINVAL);
        }
        Ok(())
    };
    match outcome {
        MountConsentOutcome::Capabilities {
            origin,
            browser_label,
            account_user,
            ..
        } => {
            check(origin, 256)?;
            check(browser_label, 128)?;
            check(account_user, 128)
        }
        MountConsentOutcome::Granted {
            source_id, label, ..
        } => {
            check(source_id, 128)?;
            check(label, 256)
        }
        MountConsentOutcome::Renewed { source_id } => check(source_id, 128),
        MountConsentOutcome::Canceled { .. } => Ok(()),
        MountConsentOutcome::Unsupported { origin, detail } => {
            check(origin, 256)?;
            check(detail, 512)
        }
        MountConsentOutcome::Error { detail, .. } => check(detail, 512),
    }
}
fn state_rect(state: WindowState, normal: Rect, bounds: Rect) -> Rect {
    match state {
        WindowState::Maximized => bounds,
        WindowState::Left => Rect {
            width: bounds.width / 2,
            ..bounds
        },
        WindowState::Right => Rect {
            x: bounds.x.saturating_add_unsigned(bounds.width / 2),
            width: bounds.width - bounds.width / 2,
            ..bounds
        },
        WindowState::Normal | WindowState::Minimized => normal,
    }
}
fn default_app_rect(app_id: Option<&str>, b: Rect) -> Rect {
    let gap = 12u32;
    // Leave clean breathing room above the floating bottom Dock on desktop viewports.
    let dock_pad = if b.width > 650 && b.height > 480 {
        80u32
    } else {
        gap
    };
    let files_w = ((b.width as f64) * 0.34).round().clamp(280.0, 420.0) as u32;
    let term_w = b.width.saturating_sub(files_w + gap * 3).max(280);
    let full_h = b.height.saturating_sub(gap + dock_pad).max(180);
    let usable_h = b.height.saturating_sub(dock_pad).max(220);
    let centered = |w: u32, h: u32| {
        let clamped_h = h.min(b.height);
        let y_off = if usable_h >= clamped_h {
            (usable_h - clamped_h) / 2
        } else {
            b.height.saturating_sub(clamped_h) / 2
        };
        Rect {
            x: b.x.saturating_add_unsigned(b.width.saturating_sub(w) / 2),
            y: b.y.saturating_add_unsigned(y_off),
            width: w,
            height: clamped_h,
        }
    };
    match app_id {
        Some("files") => Rect {
            x: b.x.saturating_add_unsigned(gap),
            y: b.y.saturating_add_unsigned(gap),
            width: files_w,
            height: full_h,
        },
        Some("terminal") => Rect {
            x: b.x.saturating_add_unsigned(gap * 2 + files_w),
            y: b.y.saturating_add_unsigned(gap),
            width: term_w,
            height: full_h,
        },
        Some("preview") => {
            let w = ((b.width as f64) * 0.78).round().clamp(320.0, 1024.0) as u32;
            let max_h = usable_h.saturating_sub(24).max(220) as f64;
            let h = ((usable_h as f64) * 0.84).round().clamp(220.0, max_h) as u32;
            centered(w, h)
        }
        Some("editor") => {
            let w = ((b.width as f64) * 0.68).round().clamp(320.0, 900.0) as u32;
            let max_h = usable_h.saturating_sub(36).max(220) as f64;
            let h = ((usable_h as f64) * 0.82).round().clamp(220.0, max_h) as u32;
            centered(w, h)
        }
        Some("mounts") => {
            let max_w = b.width.saturating_sub(20).max(320) as f64;
            let max_h = usable_h.saturating_sub(24).max(220) as f64;
            let w = ((b.width as f64) * 0.72)
                .round()
                .clamp(320.0, 960.0)
                .min(max_w) as u32;
            let h = ((usable_h as f64) * 0.84)
                .round()
                .clamp(220.0, 680.0)
                .min(max_h) as u32;
            centered(w, h)
        }
        Some("settings") => {
            let max_w = b.width.saturating_sub(20).max(320) as f64;
            let max_h = usable_h.saturating_sub(24).max(240) as f64;
            let w = ((b.width as f64) * 0.66)
                .round()
                .clamp(320.0, 860.0)
                .min(max_w) as u32;
            let h = ((usable_h as f64) * 0.82)
                .round()
                .clamp(240.0, 640.0)
                .min(max_h) as u32;
            centered(w, h)
        }
        Some("sysmon") => {
            let max_w = b.width.saturating_sub(20).max(320) as f64;
            let max_h = usable_h.saturating_sub(24).max(260) as f64;
            let w = ((b.width as f64) * 0.72)
                .round()
                .clamp(340.0, 980.0)
                .min(max_w) as u32;
            let h = ((usable_h as f64) * 0.84)
                .round()
                .clamp(260.0, 680.0)
                .min(max_h) as u32;
            centered(w, h)
        }
        _ => centered(
            b.width.saturating_mul(2) / 3,
            usable_h.saturating_mul(2) / 3,
        ),
    }
}
fn lease_rect(l: &DragLease, proposed: Rect) -> Rect {
    let base = l.start_rect;
    let InteractiveOp::Resize { edge } = l.op else {
        let (width, height) = if let Some(restore) = l.restore_rect {
            let moved = (proposed.x - l.start_rect.x).abs() + (proposed.y - l.start_rect.y).abs()
                >= 6
                || proposed.width != l.start_rect.width
                || proposed.height != l.start_rect.height;
            if moved {
                (restore.width, restore.height)
            } else {
                return l.start_rect;
            }
        } else {
            (base.width, base.height)
        };
        return Rect {
            x: proposed.x,
            y: proposed.y,
            width,
            height,
        }
        .constrained(l.bounds, l.min_size, l.max_size);
    };
    use ResizeEdge::*;
    // An inward-facing edge has only the space between its fixed edge and the viewport.
    let axis = |pos: i32,
                size: u32,
                want: u32,
                (low, high): (bool, bool),
                (origin, room): (i32, u32),
                (min, max): (u32, u32)| {
        if !low && !high {
            return (pos, size);
        }
        let offset = pos.abs_diff(origin);
        let available = if low {
            offset.saturating_add(size)
        } else {
            room.saturating_sub(offset)
        };
        let size_new = want.clamp(min.min(available), max.min(available));
        let pos_new = if low {
            (i64::from(pos) + i64::from(size) - i64::from(size_new))
                .clamp(i32::MIN.into(), i32::MAX.into()) as i32
        } else {
            pos
        };
        (pos_new, size_new)
    };
    let max = l.max_size.unwrap_or(Size {
        width: u32::MAX,
        height: u32::MAX,
    });
    let (x, width) = axis(
        base.x,
        base.width,
        proposed.width,
        (matches!(edge, W | Nw | Sw), matches!(edge, E | Ne | Se)),
        (l.bounds.x, l.bounds.width),
        (l.min_size.width, max.width),
    );
    let (y, height) = axis(
        base.y,
        base.height,
        proposed.height,
        (matches!(edge, N | Nw | Ne), matches!(edge, S | Sw | Se)),
        (l.bounds.y, l.bounds.height),
        (l.min_size.height, max.height),
    );
    Rect {
        x,
        y,
        width,
        height,
    }
}
fn title(s: &str) -> Result<String> {
    if s.chars().count() > 128 {
        return Err(Errno::E2BIG);
    }
    Ok(s.chars().filter(|c| !c.is_control()).collect())
}
fn sanitize(item: &mut TransferItem) -> Result<()> {
    if item.data.len() > MAX_CLIPBOARD {
        return Err(Errno::E2BIG);
    }
    match item.mime.as_str() {
        "text/html" => {
            let text = std::str::from_utf8(&item.data).map_err(|_| Errno::EINVAL)?;
            let safe = text
                .replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;");
            if safe.len() > MAX_CLIPBOARD {
                return Err(Errno::E2BIG);
            }
            item.data = safe.into_bytes().into();
        }
        "text/plain" => {
            std::str::from_utf8(&item.data).map_err(|_| Errno::EINVAL)?;
        }
        "image/png" if item.data.starts_with(b"\x89PNG\r\n\x1a\n") => {}
        "image/png" => return Err(Errno::EINVAL),
        _ => return Err(Errno::EOPNOTSUPP),
    }
    Ok(())
}

// Both crates use this exact presentation implementation. The test build avoids
// introducing a dependency from userspace services to the kernel filesystem.
#[cfg(test)]
#[path = "../../vfs/src/drivers/gui_headless.rs"]
mod headless;
#[cfg(test)]
mod tests {
    use super::*;
    use headless::HeadlessHostAdapter;
    use std::time::Instant;
    struct Suite {
        core: CompositorCore,
        host: HeadlessHostAdapter,
        events: Vec<(u32, ClientEvent)>,
        now: u64,
        inputs: usize,
    }
    const RAW: &[u8] = br#"{"html":"<main>Note</main>","css":"","js":""}"#;
    fn peer(pid: u32) -> PeerCred {
        PeerCred {
            pid,
            uid: if pid == 1 { 0 } else { 1000 },
            gid: 1000,
        }
    }

    #[test]
    fn pending_peers_have_separate_uid_global_and_time_limits() {
        let mut core = CompositorCore::default();
        let now = Instant::now();
        let hello = ClientReq::Hello {
            versions: vec![1],
            required: vec![],
        };
        for i in 0..MAX_SURFACES {
            let p = peer(i as u32 + 1);
            assert!(core.accept_peer(p, now));
            core.request(p, hello.clone(), 0, |_| unreachable!())
                .unwrap();
            assert!(!core.hello_expired(p.pid, now + HELLO_TIMEOUT));
        }
        for i in 0..MAX_PENDING_HELLOS {
            let mut p = peer(1000 + i as u32);
            p.uid = (i / MAX_PENDING_PER_UID) as u32;
            assert!(core.accept_peer(p, now));
            assert!(!core.hello_expired(p.pid, now));
            assert!(core.hello_expired(p.pid, now + HELLO_TIMEOUT));
            if i == MAX_PENDING_PER_UID - 1 {
                assert!(!core.accept_peer(PeerCred { pid: 5000, ..p }, now));
            }
        }
        let other = PeerCred {
            pid: 6000,
            uid: 6000,
            gid: 6000,
        };
        assert!(!core.accept_peer(other, now));
        assert_eq!(
            core.request(peer(1000), hello.clone(), 0, |_| unreachable!()),
            Err(Errno::ENOSPC)
        );
        core.client_gone(1000);
        assert!(core.accept_peer(other, now));
        core.client_gone(1);
        assert!(core.request(other, hello, 0, |_| unreachable!()).is_ok());
    }

    fn spec(doc: bool) -> SurfaceSpec {
        SurfaceSpec {
            role: SurfaceRole::Window,
            kind: if doc {
                SurfaceKind::Document(DocumentSource {
                    bundle_path: SAMPLE_BUNDLE.into(),
                    expected_sha384: sha384_hex(RAW),
                })
            } else {
                SurfaceKind::Pixel
            },
            title: "Sample".into(),
            rect: Rect {
                x: 10,
                y: 10,
                width: 300,
                height: 250,
            },
            min_size: Size {
                width: 100,
                height: 80,
            },
            max_size: None,
            resizable: true,
            app_id: None,
        }
    }
    impl Suite {
        fn new() -> Self {
            Self {
                core: Default::default(),
                host: Default::default(),
                events: vec![],
                now: 1000,
                inputs: 0,
            }
        }
        fn pump(&mut self) {
            for out in self.core.output.drain(..) {
                match out {
                    Output::Display(c) => self
                        .host
                        .display(take_frame(&mut frame(&c).unwrap()).unwrap().unwrap()),
                    Output::Client(p, e) => self.events.push((p, e)),
                }
            }
        }
        fn req(&mut self, pid: u32, req: ClientReq) -> Result<ClientEvent> {
            let req = take_frame(&mut frame(&req)?)?.unwrap();
            let r = self
                .core
                .request(peer(pid), req, self.now, |_| Ok(RAW.into()));
            self.pump();
            r
        }
        fn hello(&mut self, pid: u32) {
            assert_eq!(
                self.req(
                    pid,
                    ClientReq::Hello {
                        versions: vec![1],
                        required: vec!["pixel-input".into()]
                    }
                ),
                Ok(ClientEvent::Hello { version: 1 })
            );
        }
        fn create(&mut self, pid: u32, spec: SurfaceSpec) -> SurfaceId {
            if !self.core.negotiated.contains_key(&pid) {
                self.hello(pid);
            }
            let ClientEvent::Created { surface_id } =
                self.req(pid, ClientReq::CreateSurface { spec }).unwrap()
            else {
                panic!("missing surface")
            };
            surface_id
        }
        fn input(&mut self, event: InputEvent) -> Result<()> {
            self.inputs += 1;
            let event = take_frame(&mut frame(&event)?)?.unwrap();
            let r = self.core.input(event, self.now);
            self.pump();
            r
        }
        fn down(&mut self, id: SurfaceId, hit: HitRegion) {
            self.input(InputEvent::PointerDown {
                surface_id: id,
                hit_region: hit,
                x: 10,
                y: 10,
                pointer_id: 1,
                button: 0,
                timestamp_ms: self.now,
            })
            .unwrap();
        }
    }
    #[test]
    fn g02_negotiate_before_surface_and_probe() {
        let mut s = Suite::new();
        assert_eq!(
            s.req(2, ClientReq::CreateSurface { spec: spec(true) }),
            Err(Errno::EPROTONOSUPPORT)
        );
        assert_eq!(
            s.req(
                2,
                ClientReq::Hello {
                    versions: vec![0],
                    required: vec![]
                }
            ),
            Err(Errno::EPROTONOSUPPORT)
        );
        assert_eq!(
            s.req(
                2,
                ClientReq::Hello {
                    versions: vec![1],
                    required: vec!["rdma".into()]
                }
            ),
            Err(Errno::EOPNOTSUPP)
        );
    }
    #[test]
    fn g03_concurrent_owners_and_private_events() {
        let mut s = Suite::new();
        let doc = s.create(2, spec(true));
        let pixel = s.create(3, spec(false));
        assert_eq!(s.host.surfaces.borrow().len(), 2);
        for request in [
            ClientReq::Destroy { surface_id: doc },
            ClientReq::SetTitle {
                surface_id: doc,
                title: "mine".into(),
            },
            ClientReq::PickFile {
                surface_id: doc,
                multiple: false,
                cloud_dest: None,
            },
            ClientReq::ClipboardRead { surface_id: doc },
            ClientReq::SimulateLoss { surface_id: doc },
        ] {
            assert_eq!(s.req(3, request), Err(Errno::EACCES));
        }
        s.events.clear();
        s.input(InputEvent::DocumentMessage {
            surface_id: doc,
            text: "Hello".into(),
        })
        .unwrap();
        assert!(matches!(
            &s.events[..],
            [(2, ClientEvent::DocumentMessage { .. })]
        ));
        assert_eq!(s.host.surfaces.borrow()[&pixel].0, 3);
    }
    #[test]
    fn g04_privileged_roles_require_designation_and_authentic_root() {
        let mut s = Suite::new();
        s.hello(2);
        for role in [
            SurfaceRole::Panel,
            SurfaceRole::Background,
            SurfaceRole::Launcher,
            SurfaceRole::Lock,
            SurfaceRole::Greeter,
        ] {
            assert_eq!(
                s.req(
                    2,
                    ClientReq::CreateSurface {
                        spec: SurfaceSpec {
                            role,
                            ..spec(false)
                        }
                    }
                ),
                Err(Errno::EPERM)
            );
        }
        assert_eq!(s.core.designate_shell(peer(2)), Err(Errno::EPERM));
        s.core.designate_shell(peer(1)).unwrap();
        let id = s.create(
            1,
            SurfaceSpec {
                role: SurfaceRole::Lock,
                ..spec(true)
            },
        );
        assert!(!s.host.commands.borrow().iter().any(
            |c| matches!(c,DisplayCmd::UpdateSurfaceChrome{surface_id,..} if *surface_id==id)
        ));
    }
    #[test]
    fn g05_verify_bundle_before_mapping() {
        let mut s = Suite::new();
        s.hello(2);
        let mut spec = spec(true);
        if let SurfaceKind::Document(src) = &mut spec.kind {
            src.expected_sha384 = sha384_hex(b"other");
        }
        assert_eq!(s.req(2, ClientReq::CreateSurface { spec }), Err(Errno::EIO));
        assert!(s.host.surfaces.borrow().is_empty());
    }
    #[test]
    fn document_messages_count_utf8_bytes_in_both_directions() {
        let mut s = Suite::new();
        let id = s.create(2, spec(true));
        for (size, accepted) in [(1365, true), (1366, false)] {
            let text = "界".repeat(size);
            assert_eq!(
                s.input(InputEvent::DocumentMessage {
                    surface_id: id,
                    text: text.clone()
                })
                .is_ok(),
                accepted
            );
            assert_eq!(
                s.req(
                    2,
                    ClientReq::DocumentReply {
                        surface_id: id,
                        text
                    }
                )
                .is_ok(),
                accepted
            );
        }
    }
    #[test]
    fn g06_lease_clamps_consumes_and_expires() {
        let mut s = Suite::new();
        let id = s.create(2, spec(true));
        s.down(id, HitRegion::Edge(ResizeEdge::Se));
        let lease = s.host.lease.borrow().clone().unwrap();
        let end = InputEvent::InteractiveOpEnd {
            lease_id: lease.lease_id,
            surface_id: id,
            rect: Rect {
                x: i32::MAX,
                y: i32::MIN,
                width: 0,
                height: u32::MAX,
            },
            snap_hint: None,
            canceled: false,
        };
        s.input(end.clone()).unwrap();
        assert_eq!(
            s.host.surfaces.borrow()[&id].1,
            Rect {
                x: 10,
                y: 10,
                width: 100,
                height: 710
            }
        );
        assert_eq!(s.input(end), Err(Errno::ESTALE));
        s.down(id, HitRegion::Titlebar);
        s.now += 30001;
        s.core.expire(s.now);
        s.pump();
        assert!(s.host.lease.borrow().is_none());
    }
    #[test]
    fn headless_drag_frame_cannot_reapply_a_retired_lease() {
        let mut s = Suite::new();
        let id = s.create(2, spec(true));
        s.down(id, HitRegion::Titlebar);
        let lease = s.host.lease.borrow().clone().unwrap();
        let moved = Rect {
            x: 30,
            ..lease.start_rect
        };
        let frame = DisplayCmd::DragFrame {
            surface_id: id,
            lease_id: lease.lease_id,
            serial: 1,
            rect: moved,
        };
        s.host.display(frame.clone());
        assert_eq!(s.host.surfaces.borrow()[&id].1, moved);
        s.core.expire(lease.expires_at_ms + 1);
        s.pump();
        s.down(id, HitRegion::Titlebar);
        s.host.display(frame);
        assert_eq!(s.host.surfaces.borrow()[&id].1, lease.start_rect);
    }
    #[test]
    fn g07_focus_shortcuts_accessible_pixel() {
        let mut s = Suite::new();
        let a = s.create(2, spec(true));
        let b = s.create(3, spec(false));
        s.input(InputEvent::FocusRequest { surface_id: a }).unwrap();
        s.input(InputEvent::Shortcut {
            surface_id: a,
            key: Shortcut::Next,
        })
        .unwrap();
        assert_eq!(*s.host.focus.borrow(), Some(b));
        s.req(
            3,
            ClientReq::SetA11y {
                surface_id: b,
                a11y: A11y {
                    label: "Plot".into(),
                    role_description: "Graph".into(),
                    live_announcement: "Updated".into(),
                },
            },
        )
        .unwrap();
        assert!(
            matches!(s.host.commands.borrow().last(),Some(DisplayCmd::SetA11y{a11y,..}) if a11y.label=="Plot")
        );
    }
    #[test]
    fn g08_generation_fences_loss_and_recreation() {
        let mut s = Suite::new();
        let id = s.create(2, spec(false));
        let loss = DisplayEvent::SurfaceDeviceLost {
            surface_id: id,
            generation: 1,
            reason: "reset".into(),
            fallback: PixelBackend::Software2d,
        };
        s.core.device(loss.clone()).unwrap();
        s.pump();
        assert_eq!(s.host.surfaces.borrow()[&id].2, 2);
        assert_eq!(s.core.device(loss), Err(Errno::ESTALE));
        s.core
            .device(DisplayEvent::SurfaceReady {
                surface_id: id,
                generation: 2,
                backend: PixelBackend::Software2d,
                width: 300,
                height: 250,
            })
            .unwrap();
        s.pump();
        assert!(
            s.events
                .iter()
                .any(|(p, e)| *p == 2
                    && matches!(e, ClientEvent::SurfaceReady { generation: 2, .. }))
        );
    }
    #[test]
    fn failed_software_initialization_stops_recreation() {
        let mut s = Suite::new();
        let id = s.create(2, spec(false));
        let loss = |generation| DisplayEvent::SurfaceDeviceLost {
            surface_id: id,
            generation,
            reason: "no context".into(),
            fallback: PixelBackend::Software2d,
        };
        s.core.device(loss(1)).unwrap();
        s.pump();
        s.host.commands.borrow_mut().clear();
        s.core.device(loss(2)).unwrap();
        s.pump();
        assert!(s.host.commands.borrow().is_empty());
        assert!(
            s.events
                .contains(&(2, ClientEvent::Error { errno: Errno::EIO }))
        );
        assert_eq!(s.core.device(loss(2)), Err(Errno::ESTALE));
    }
    #[test]
    fn g09_gestures_paste_picker_notification_limits_and_lock() {
        let mut s = Suite::new();
        let a = s.create(2, spec(true));
        let b = s.create(3, spec(false));
        let write = ClientReq::ClipboardWrite {
            surface_id: a,
            item: TransferItem {
                mime: "text/html".into(),
                data: b"<test>".to_vec().into(),
            },
        };
        assert_eq!(s.req(2, write.clone()), Err(Errno::EACCES));
        s.input(InputEvent::FocusRequest { surface_id: a }).unwrap();
        assert_eq!(s.req(2, write.clone()), Err(Errno::EACCES));
        s.down(a, HitRegion::Content);
        s.req(2, write.clone()).unwrap();
        let read = ClientReq::ClipboardRead { surface_id: a };
        assert_eq!(s.req(2, read.clone()), Err(Errno::EACCES));
        s.input(InputEvent::Key {
            surface_id: a,
            paste: true,
            input: KeyInput::default(),
        })
        .unwrap();
        assert!(
            matches!(s.req(2,read.clone()),Ok(ClientEvent::Clipboard{item}) if item.data.0==b"&lt;test&gt;")
        );
        assert_eq!(s.req(2, read), Err(Errno::EACCES));
        s.req(
            2,
            ClientReq::PickFile {
                surface_id: a,
                multiple: false,
                cloud_dest: None,
            },
        )
        .unwrap();
        let request_id = s.core.pick.as_ref().unwrap().request_id;
        s.input(InputEvent::PickerResult {
            surface_id: a,
            request_id,
            chosen: false,
            name: None,
            size: 0,
            index: 0,
            total: 0,
        })
        .unwrap();
        assert!(s.events.contains(&(
            2,
            ClientEvent::Error {
                errno: Errno::ECANCELED
            }
        )));
        s.now += 5001;
        assert_eq!(s.req(2, write), Err(Errno::EACCES));
        let notify = ClientReq::Notify {
            surface_id: b,
            title: "Hello".into(),
            body: "World".into(),
        };
        for _ in 0..3 {
            s.req(3, notify.clone()).unwrap();
        }
        let next_id = s.core.next;
        assert_eq!(s.req(3, notify.clone()), Err(Errno::EAGAIN));
        assert_eq!(s.core.next, next_id);
        s.now += 5000;
        s.req(3, notify.clone()).unwrap();
        s.down(a, HitRegion::Titlebar);
        s.core.designate_shell(peer(1)).unwrap();
        s.create(
            1,
            SurfaceSpec {
                role: SurfaceRole::Greeter,
                ..spec(true)
            },
        );
        assert_eq!(s.req(3, notify), Err(Errno::EACCES));
        assert!(s.host.lease.borrow().is_none());
        assert_eq!(
            s.input(InputEvent::FocusRequest { surface_id: a }),
            Err(Errno::EACCES)
        );
    }
    #[test]
    fn pixel_source_receives_one_terminal_pointer_on_drop() {
        let mut s = Suite::new();
        let source = s.create(2, spec(false));
        let target = s.create(3, spec(true));
        s.down(source, HitRegion::Content);
        s.req(
            2,
            ClientReq::DndStart {
                surface_id: source,
                items: vec![TransferItem {
                    mime: "text/plain".into(),
                    data: b"sample".to_vec().into(),
                }],
            },
        )
        .unwrap();
        s.events.clear();
        s.input(InputEvent::DndDrop {
            surface_id: target,
            pointer_id: 1,
            button: 0,
        })
        .unwrap();
        s.input(InputEvent::PointerUp {
            surface_id: source,
            pointer_id: 1,
            button: 0,
            x: 10,
            y: 10,
            canceled: false,
        })
        .unwrap();
        assert!(matches!(&s.events[..], [
            (2, ClientEvent::Pointer { surface_id, kind: PointerKind::Cancel, pointer_id: 1, .. }),
            (3, ClientEvent::DndDrop { surface_id: id, .. })
        ] if *surface_id == source && *id == target));
    }
    #[test]
    fn g09_dnd_discloses_only_types_until_drop() {
        let mut s = Suite::new();
        let a = s.create(2, spec(true));
        let b = s.create(3, spec(false));
        let items = vec![TransferItem {
            mime: "text/plain".into(),
            data: b"private".to_vec().into(),
        }];
        let req = ClientReq::DndStart {
            surface_id: a,
            items: items.clone(),
        };
        assert_eq!(s.req(2, req.clone()), Err(Errno::EPERM));
        s.down(a, HitRegion::Content);
        s.req(2, req).unwrap();
        s.events.clear();
        assert_eq!(
            s.input(InputEvent::DndDrop {
                surface_id: b,
                pointer_id: 2,
                button: 0
            }),
            Err(Errno::EPERM)
        );
        assert_eq!(
            s.input(InputEvent::DndDrop {
                surface_id: b,
                pointer_id: 1,
                button: 2
            }),
            Err(Errno::EPERM)
        );
        s.input(InputEvent::PointerUp {
            surface_id: a,
            pointer_id: 2,
            button: 0,
            x: 4,
            y: 5,
            canceled: false,
        })
        .unwrap();
        assert!(s.events.is_empty());
        s.input(InputEvent::DndHover {
            pointer_id: 1,
            surface_id: b,
            x: 4,
            y: 5,
        })
        .unwrap();
        assert!(
            matches!(&s.events[..],[(3,ClientEvent::DndOffer{mimes,..})] if mimes==&["text/plain"])
        );
        s.input(InputEvent::DndDrop {
            surface_id: b,
            pointer_id: 1,
            button: 0,
        })
        .unwrap();
        assert_eq!(
            s.events.last(),
            Some(&(
                3,
                ClientEvent::DndDrop {
                    surface_id: b,
                    items
                }
            ))
        );
    }
    #[test]
    fn modal_close_requires_shell_dismissal() {
        for role in [SurfaceRole::Lock, SurfaceRole::Greeter] {
            let mut s = Suite::new();
            let window = s.create(2, spec(false));
            s.core.designate_shell(peer(1)).unwrap();
            let modal = s.create(1, SurfaceSpec { role, ..spec(true) });
            s.events.clear();
            s.input(InputEvent::Shortcut {
                surface_id: modal,
                key: Shortcut::Close,
            })
            .unwrap();
            assert!(s.events.is_empty());
            assert!(s.host.surfaces.borrow().contains_key(&window));
            assert_eq!(
                s.input(InputEvent::FocusRequest { surface_id: window }),
                Err(Errno::EACCES)
            );
            assert_eq!(
                s.req(2, ClientReq::Destroy { surface_id: modal }),
                Err(Errno::EACCES)
            );
            s.req(1, ClientReq::Destroy { surface_id: modal }).unwrap();
            assert_eq!(*s.host.focus.borrow(), Some(window));
        }
    }
    #[test]
    fn pixel_input_follows_focus_modal_suspend_and_composition() {
        let mut s = Suite::new();
        let a = s.create(2, spec(false));
        let b = s.create(3, spec(false));
        let key = |surface_id, composing| InputEvent::Key {
            surface_id,
            paste: false,
            input: KeyInput {
                key: "x".into(),
                code: "KeyX".into(),
                composing,
                ..Default::default()
            },
        };
        s.events.clear();
        s.input(key(b, false)).unwrap();
        assert!(matches!(&s.events[..], [(3, ClientEvent::Key { .. })]));
        s.events.clear();
        s.input(key(b, true)).unwrap();
        assert!(s.events.is_empty());
        s.down(a, HitRegion::Content);
        assert!(s.events.iter().any(|e| matches!(
            e,
            (
                2,
                ClientEvent::Pointer {
                    kind: PointerKind::Down,
                    x: 10,
                    y: 10,
                    ..
                }
            )
        )));
        s.events.clear();
        assert_eq!(s.input(key(b, false)), Err(Errno::EACCES));
        s.input(key(a, false)).unwrap();
        assert!(matches!(&s.events[..], [(2, ClientEvent::Key { .. })]));
        s.input(InputEvent::SeatActive { active: false }).unwrap();
        assert_eq!(s.input(key(a, false)), Err(Errno::EACCES));
        s.input(InputEvent::SeatActive { active: true }).unwrap();
        s.core.designate_shell(peer(1)).unwrap();
        s.create(
            1,
            SurfaceSpec {
                role: SurfaceRole::Greeter,
                ..spec(true)
            },
        );
        assert_eq!(s.input(key(a, false)), Err(Errno::EACCES));
    }
    #[test]
    fn resize_rollback_and_delayed_cancel_are_surface_and_lease_scoped() {
        let mut s = Suite::new();
        let a = s.create(2, spec(false));
        let b = s.create(3, spec(true));
        s.down(a, HitRegion::Edge(ResizeEdge::Nw));
        let first = s.core.lease.clone().unwrap();
        assert!(first.snap_zones.is_empty());
        s.req(
            3,
            ClientReq::SetSizeLimits {
                surface_id: b,
                min_size: spec(true).min_size,
                max_size: None,
            },
        )
        .unwrap();
        assert_eq!(s.core.lease, Some(first.clone()));
        let rect = Rect {
            x: 500,
            y: 500,
            width: 150,
            height: 100,
        };
        s.input(InputEvent::InteractiveOpProgress {
            serial: 1,
            lease_id: first.lease_id,
            surface_id: a,
            rect,
            snap_hint: Some(SnapZone::Left),
        })
        .unwrap();
        s.events.clear();
        s.req(
            2,
            ClientReq::RequestState {
                surface_id: a,
                state: WindowState::Maximized,
            },
        )
        .unwrap();
        assert!(s.events.iter().any(|e| matches!(
            e,
            (
                2,
                ClientEvent::Configure {
                    width: 300,
                    height: 250,
                    ..
                }
            )
        )));
        s.down(a, HitRegion::Titlebar);
        let second = s.core.lease.clone().unwrap();
        s.host.display(DisplayCmd::CancelInteractiveOp {
            lease_id: first.lease_id,
        });
        assert_eq!(*s.host.lease.borrow(), Some(second));

        // A subsequent host chrome drag with a fresh drag token supersedes any active lease
        // instead of failing with EACCES.
        s.input(InputEvent::PointerDown {
            surface_id: a,
            hit_region: HitRegion::Titlebar,
            x: 12,
            y: 12,
            pointer_id: 1_000_002,
            button: 0,
            timestamp_ms: s.now,
        })
        .unwrap();
        let third = s.core.lease.clone().unwrap();
        assert_eq!(third.pointer_id, 1_000_002);
        assert_eq!(*s.host.lease.borrow(), Some(third));
    }
    #[test]
    fn g10_suspend_peer_exit_focus_and_reset() {
        let mut s = Suite::new();
        let a = s.create(2, spec(true));
        let b = s.create(3, spec(false));
        s.down(b, HitRegion::Titlebar);
        s.input(InputEvent::SeatActive { active: false }).unwrap();
        assert_eq!(s.host.surfaces.borrow().len(), 2);
        assert!(s.host.lease.borrow().is_none());
        assert_eq!(
            s.input(InputEvent::FocusRequest { surface_id: b }),
            Err(Errno::EACCES)
        );
        s.input(InputEvent::SeatActive { active: true }).unwrap();
        s.core.client_gone(3);
        s.pump();
        assert_eq!(*s.host.focus.borrow(), Some(a));
        assert!(!s.host.surfaces.borrow().contains_key(&b));
        s.host.display(DisplayCmd::SeatReset);
        assert!(s.host.surfaces.borrow().is_empty());
    }
    #[test]
    fn headless_drag_latency_120_steps() {
        for mode in [DragMode::LocalLease, DragMode::Roundtrip] {
            let mut s = Suite::new();
            let id = s.create(2, spec(true));
            s.input(InputEvent::Viewport {
                bounds: s.core.bounds,
                mode,
            })
            .unwrap();
            let before = s.inputs + s.host.commands.borrow().len();
            s.down(id, HitRegion::Titlebar);
            let lease = s.host.lease.borrow().clone().unwrap();
            let mut samples = vec![];
            let mut rect = s.host.surfaces.borrow()[&id].1;
            let mut last = 0;
            for i in 1..=120 {
                let now = i * 1000 / 60;
                let start = Instant::now();
                rect.x = i;
                if mode == DragMode::LocalLease {
                    s.host.local_frame(rect);
                }
                if mode == DragMode::Roundtrip || now - last >= 100 {
                    s.input(InputEvent::InteractiveOpProgress {
                        serial: i as u32,
                        lease_id: lease.lease_id,
                        surface_id: id,
                        rect,
                        snap_hint: None,
                    })
                    .unwrap();
                    last = now;
                }
                assert_eq!(s.host.surfaces.borrow()[&id].1.x, rect.x);
                samples.push(start.elapsed().as_secs_f64() * 1000.0);
            }
            s.input(InputEvent::InteractiveOpEnd {
                lease_id: lease.lease_id,
                surface_id: id,
                rect,
                snap_hint: None,
                canceled: false,
            })
            .unwrap();
            let messages = s.inputs + s.host.commands.borrow().len() - before;
            samples.sort_by(f64::total_cmp);
            println!(
                "{mode:?} samples=120 p50={:.6} p95={:.6} p99={:.6} max={:.6} ms dropped={} gesture_messages={} messages/s={:.1}",
                samples[59],
                samples[113],
                samples[118],
                samples[119],
                samples.iter().filter(|t| **t > 16.7).count(),
                messages,
                messages as f64 / 2.0
            );
        }
    }
    #[test]
    fn l5b_multi_client_role_and_host_kind_privilege_separation() {
        let mut s = Suite::new();
        let shell_pid = 10;
        let greeter_pid = 11;
        let compat_pid = 12;
        let ordinary_pid = 13;

        s.core
            .grant_peer(
                peer(shell_pid),
                PeerGrants {
                    roles: vec![
                        SurfaceRole::Panel,
                        SurfaceRole::Background,
                        SurfaceRole::Launcher,
                    ],
                    allow_host_kind: true,
                    builtin_app: None,
                },
            )
            .unwrap();
        s.core
            .grant_peer(
                PeerCred {
                    pid: greeter_pid,
                    uid: 0,
                    gid: 0,
                },
                PeerGrants {
                    roles: vec![SurfaceRole::Lock, SurfaceRole::Greeter],
                    allow_host_kind: true,
                    builtin_app: None,
                },
            )
            .unwrap();
        s.core
            .grant_peer(peer(compat_pid), PeerGrants::default())
            .unwrap();

        for pid in [shell_pid, greeter_pid, compat_pid, ordinary_pid] {
            s.hello(pid);
        }

        let host_spec = |role, component: &str, app_id: Option<&str>| SurfaceSpec {
            role,
            kind: SurfaceKind::Host {
                component: component.into(),
            },
            title: component.into(),
            rect: Rect {
                x: 0,
                y: 0,
                width: 400,
                height: 300,
            },
            min_size: Size {
                width: 1,
                height: 1,
            },
            max_size: None,
            resizable: true,
            app_id: app_id.map(str::to_owned),
        };

        // desktop-shell gets Panel/Background/Launcher, NOT Lock/Greeter or compat windows.
        assert!(
            s.req(
                shell_pid,
                ClientReq::CreateSurface {
                    spec: host_spec(SurfaceRole::Panel, "panel", None)
                }
            )
            .is_ok()
        );
        assert_eq!(
            s.req(
                shell_pid,
                ClientReq::CreateSurface {
                    spec: host_spec(SurfaceRole::Lock, "lock", None)
                }
            ),
            Err(Errno::EPERM)
        );
        assert_eq!(
            s.req(
                shell_pid,
                ClientReq::CreateSurface {
                    spec: host_spec(SurfaceRole::Window, "terminal", Some("terminal"))
                }
            ),
            Err(Errno::EPERM)
        );

        // greeter gets Lock/Greeter, NOT Panel or shell RPCs.
        assert_eq!(
            s.req(
                greeter_pid,
                ClientReq::CreateSurface {
                    spec: host_spec(SurfaceRole::Panel, "panel", None)
                }
            ),
            Err(Errno::EPERM)
        );
        assert_eq!(
            s.req(greeter_pid, ClientReq::SubscribeShell),
            Err(Errno::EPERM)
        );
        let greeter_surf = s.create(
            greeter_pid,
            host_spec(SurfaceRole::Greeter, "greeter", None),
        );
        assert!(s.host.modal.get());
        s.req(
            greeter_pid,
            ClientReq::Destroy {
                surface_id: greeter_surf,
            },
        )
        .unwrap();
        assert!(!s.host.modal.get());

        // L6c-2: ALL built-in Window compat apps (`terminal`, `files`, `mounts`, `editor`, `preview`)
        // are retired; even compat proxy gets EPERM for every Window SurfaceKind::Host,
        // privileged roles, and shell RPCs.
        assert_eq!(
            s.req(
                compat_pid,
                ClientReq::CreateSurface {
                    spec: host_spec(SurfaceRole::Window, "preview", Some("preview"))
                }
            ),
            Err(Errno::EPERM)
        );
        assert_eq!(
            s.req(
                compat_pid,
                ClientReq::CreateSurface {
                    spec: host_spec(SurfaceRole::Window, "editor", Some("editor"))
                }
            ),
            Err(Errno::EPERM)
        );
        assert_eq!(
            s.req(
                compat_pid,
                ClientReq::CreateSurface {
                    spec: host_spec(SurfaceRole::Window, "mounts", Some("mounts"))
                }
            ),
            Err(Errno::EPERM)
        );
        assert_eq!(
            s.req(
                compat_pid,
                ClientReq::CreateSurface {
                    spec: host_spec(SurfaceRole::Window, "files", Some("files"))
                }
            ),
            Err(Errno::EPERM)
        );
        assert_eq!(
            s.req(
                compat_pid,
                ClientReq::CreateSurface {
                    spec: host_spec(SurfaceRole::Window, "terminal", Some("terminal"))
                }
            ),
            Err(Errno::EPERM)
        );
        assert_eq!(
            s.req(
                compat_pid,
                ClientReq::CreateSurface {
                    spec: host_spec(SurfaceRole::Panel, "panel", None)
                }
            ),
            Err(Errno::EPERM)
        );
        assert_eq!(
            s.req(compat_pid, ClientReq::SubscribeShell),
            Err(Errno::EPERM)
        );

        // ordinary app gets EPERM for SurfaceKind::Host and all privileged roles/RPCs.
        assert_eq!(
            s.req(
                ordinary_pid,
                ClientReq::CreateSurface {
                    spec: host_spec(SurfaceRole::Window, "files", Some("files"))
                }
            ),
            Err(Errno::EPERM)
        );
        assert_eq!(
            s.req(
                ordinary_pid,
                ClientReq::CreateSurface {
                    spec: host_spec(SurfaceRole::Window, "terminal", Some("terminal"))
                }
            ),
            Err(Errno::EPERM)
        );
        assert_eq!(
            s.req(
                ordinary_pid,
                ClientReq::PublishShellState {
                    state: ShellStateView::default()
                }
            ),
            Err(Errno::EPERM)
        );
    }

    fn builtin_doc_spec(app_id: &str, title: &str) -> SurfaceSpec {
        SurfaceSpec {
            kind: SurfaceKind::Document(DocumentSource {
                bundle_path: builtin_window_bundle(app_id)
                    .expect("known builtin app_id")
                    .into(),
                expected_sha384: sha384_hex(RAW),
            }),
            title: title.into(),
            app_id: Some(app_id.into()),
            ..spec(true)
        }
    }

    #[test]
    fn l6a_terminal_document_surface_lifecycle() {
        let mut s = Suite::new();
        let term_pid = 42;
        s.core
            .grant_peer(
                peer(term_pid),
                PeerGrants {
                    builtin_app: Some("terminal".into()),
                    ..PeerGrants::default()
                },
            )
            .unwrap();
        s.hello(term_pid);
        let id = s.create(term_pid, builtin_doc_spec("terminal", "Terminal"));
        assert!(s.host.surfaces.borrow().contains_key(&id));
        assert!(s.host.commands.borrow().iter().any(|cmd| {
            matches!(
                cmd,
                DisplayCmd::Map { surface_id, app_id, .. }
                    if *surface_id == id && app_id.as_deref() == Some("terminal")
            )
        }));
        s.req(
            term_pid,
            ClientReq::SetTitle {
                surface_id: id,
                title: "Terminal — ~/docs".into(),
            },
        )
        .unwrap();
        s.input(InputEvent::DocumentMessage {
            surface_id: id,
            text: r#"{"t":"ready","cols":80,"rows":24}"#.into(),
        })
        .unwrap();
        assert!(s.events.iter().any(|(pid, ev)| {
            *pid == term_pid
                && matches!(ev, ClientEvent::DocumentMessage { surface_id, .. } if *surface_id == id)
        }));
        s.req(
            term_pid,
            ClientReq::DocumentReply {
                surface_id: id,
                text: r#"{"t":"focus"}"#.into(),
            },
        )
        .unwrap();
        assert!(s.host.commands.borrow().iter().any(|cmd| {
            matches!(
                cmd,
                DisplayCmd::DocumentReply { surface_id, text }
                    if *surface_id == id && text == r#"{"t":"focus"}"#
            )
        }));
        s.req(term_pid, ClientReq::Destroy { surface_id: id })
            .unwrap();
        assert!(!s.host.surfaces.borrow().contains_key(&id));
    }

    #[test]
    fn l6b_files_document_surface_and_multi_pick_lifecycle() {
        let mut s = Suite::new();
        let files_pid = 43;
        let other_pid = 44;
        s.core
            .grant_peer(
                peer(files_pid),
                PeerGrants {
                    builtin_app: Some("files".into()),
                    ..PeerGrants::default()
                },
            )
            .unwrap();
        s.core
            .grant_peer(
                peer(other_pid),
                PeerGrants {
                    builtin_app: Some("terminal".into()),
                    ..PeerGrants::default()
                },
            )
            .unwrap();
        s.hello(files_pid);
        s.hello(other_pid);
        let id = s.create(files_pid, builtin_doc_spec("files", "Files — /"));
        let other = s.create(other_pid, builtin_doc_spec("terminal", "Terminal"));
        assert!(s.host.surfaces.borrow().contains_key(&id));

        // Multi-file pick keeps PendingPick armed until index + 1 >= total.
        s.down(id, HitRegion::Content);
        s.req(
            files_pid,
            ClientReq::PickFile {
                surface_id: id,
                multiple: true,
                cloud_dest: None,
            },
        )
        .unwrap();
        let req_id = s.core.pick.as_ref().unwrap().request_id;
        assert!(s.host.commands.borrow().iter().any(|cmd| {
            matches!(
                cmd,
                DisplayCmd::PickFile {
                    surface_id,
                    request_id,
                    owner_pid,
                    multiple: true,
                    cloud_dest: None,
                } if *surface_id == id && *request_id == req_id && *owner_pid == files_pid
            )
        }));
        // Non-owner cannot cancel another peer's pick.
        assert_eq!(
            s.req(other_pid, ClientReq::CancelPick { request_id: req_id }),
            Err(Errno::EACCES)
        );
        assert_eq!(s.core.finish_picker_item(id, req_id, 0, 2), Some(false));
        assert!(s.core.pick.is_some());
        assert_eq!(s.core.finish_picker_item(id, req_id, 1, 2), Some(true));
        assert!(s.core.pick.is_none());

        // Cloud upload pick + UploadProgress survives focus change once streaming, then completes.
        s.down(id, HitRegion::Content);
        s.req(
            files_pid,
            ClientReq::PickFile {
                surface_id: id,
                multiple: true,
                cloud_dest: Some("/mnt/cloud".into()),
            },
        )
        .unwrap();
        let cloud_req = s.core.pick.as_ref().unwrap().request_id;
        s.events.clear();
        s.input(InputEvent::UploadProgress {
            request_id: cloud_req,
            surface_id: id,
            text: "↑ data.bin · 50%".into(),
            done: false,
            error: None,
        })
        .unwrap();
        assert!(s.events.iter().any(|(pid, ev)| {
            *pid == files_pid
                && matches!(
                    ev,
                    ClientEvent::UploadProgress {
                        request_id,
                        surface_id,
                        done: false,
                        ..
                    } if *request_id == cloud_req && *surface_id == id
                )
        }));
        // Switching focus to Terminal does NOT cancel an already-streaming cloud upload.
        s.input(InputEvent::FocusRequest { surface_id: other })
            .unwrap();
        assert!(s.core.pick.is_some());
        // Owner can cancel via CancelPick; a streaming cloud upload stays armed until the host
        // aborts, cleans up partial chunks, and reports the final UploadProgress(done: true).
        s.req(
            files_pid,
            ClientReq::CancelPick {
                request_id: cloud_req,
            },
        )
        .unwrap();
        assert!(s.core.pick.is_some());
        assert!(s.host.commands.borrow().iter().any(|cmd| {
            matches!(cmd, DisplayCmd::CancelPicker { request_id } if *request_id == cloud_req)
        }));
        s.input(InputEvent::UploadProgress {
            request_id: cloud_req,
            surface_id: id,
            text: "✕ data.bin: Upload cancelled".into(),
            done: true,
            error: None,
        })
        .unwrap();
        assert!(s.core.pick.is_none());

        // ExternalDrop focuses target surface and arms multi-file pick.
        s.input(InputEvent::ExternalDrop {
            surface_id: id,
            request_id: 9001,
        })
        .unwrap();
        assert_eq!(*s.host.focus.borrow(), Some(id));
        assert_eq!(
            s.input(InputEvent::ExternalDrop {
                surface_id: id,
                request_id: 9002,
            }),
            Err(Errno::EBUSY)
        );
        assert_eq!(s.core.finish_picker_item(id, 9001, 0, 1), Some(true));
        assert!(s.core.pick.is_none());
    }

    #[test]
    fn unified_portal_document_surface_and_concurrency_lifecycle() {
        let mut s = Suite::new();
        let mounts_pid = 45;
        let settings_pid = 47;
        let other_pid = 46;
        s.core
            .grant_peer(
                peer(mounts_pid),
                PeerGrants {
                    builtin_app: Some("mounts".into()),
                    ..PeerGrants::default()
                },
            )
            .unwrap();
        s.core
            .grant_peer(
                peer(settings_pid),
                PeerGrants {
                    builtin_app: Some("settings".into()),
                    ..PeerGrants::default()
                },
            )
            .unwrap();
        s.hello(mounts_pid);
        s.hello(settings_pid);
        s.hello(other_pid);
        let id = s.create(mounts_pid, builtin_doc_spec("mounts", "Mounts"));
        let settings_id = s.create(settings_pid, builtin_doc_spec("settings", "Settings"));
        let pixel = s.create(
            other_pid,
            SurfaceSpec {
                app_id: Some("other".into()),
                title: "Other".into(),
                ..spec(false)
            },
        );

        // Non-document surfaces cannot request portals.
        assert_eq!(
            s.req(
                other_pid,
                ClientReq::Portal {
                    surface_id: pixel,
                    request: PortalRequest::Mounts {
                        action: MountConsentAction::Capabilities {},
                    },
                }
            ),
            Err(Errno::EACCES)
        );
        // Non-owner cannot request portal for Mounts' surface.
        assert_eq!(
            s.req(
                other_pid,
                ClientReq::Portal {
                    surface_id: id,
                    request: PortalRequest::Mounts {
                        action: MountConsentAction::Capabilities {},
                    },
                }
            ),
            Err(Errno::EACCES)
        );

        // Non-mutating probes succeed without a fresh gesture, and distinct portals/surfaces run concurrently.
        s.req(
            mounts_pid,
            ClientReq::Portal {
                surface_id: id,
                request: PortalRequest::Mounts {
                    action: MountConsentAction::Capabilities {},
                },
            },
        )
        .unwrap();
        let cap_req = *s.core.portals.keys().next().unwrap();
        assert!(!s.core.portals[&cap_req].mutating);
        // Duplicate non-mutating probe of same kind on same surface is rejected EBUSY.
        assert_eq!(
            s.req(
                mounts_pid,
                ClientReq::Portal {
                    surface_id: id,
                    request: PortalRequest::Mounts {
                        action: MountConsentAction::Capabilities {},
                    },
                }
            ),
            Err(Errno::EBUSY)
        );
        // Meanwhile Settings can query Account::Status AND Desktop::GetPreferences concurrently!
        s.req(
            settings_pid,
            ClientReq::Portal {
                surface_id: settings_id,
                request: PortalRequest::Account {
                    action: AccountPortalAction::Status {},
                },
            },
        )
        .unwrap();
        s.req(
            settings_pid,
            ClientReq::Portal {
                surface_id: settings_id,
                request: PortalRequest::Desktop {
                    action: DesktopPortalAction::GetPreferences {},
                },
            },
        )
        .unwrap();
        assert_eq!(s.core.portals.len(), 3);

        // Stale request_id and mismatched portal response kind are both rejected ESTALE.
        assert_eq!(
            s.input(InputEvent::PortalResult {
                request_id: cap_req + 999,
                surface_id: id,
                response: PortalResponse::Mounts {
                    outcome: MountConsentOutcome::Canceled {
                        errno: Errno::ECANCELED,
                    },
                },
            }),
            Err(Errno::ESTALE)
        );
        assert_eq!(
            s.input(InputEvent::PortalResult {
                request_id: cap_req,
                surface_id: id,
                response: PortalResponse::Desktop {
                    outcome: DesktopPortalOutcome::Canceled {
                        errno: Errno::ECANCELED,
                    },
                },
            }),
            Err(Errno::ESTALE)
        );
        s.events.clear();
        s.input(InputEvent::PortalResult {
            request_id: cap_req,
            surface_id: id,
            response: PortalResponse::Mounts {
                outcome: MountConsentOutcome::Capabilities {
                    host_picker: true,
                    origin: "http://127.0.0.1:8788".into(),
                    browser_label: "Chrome".into(),
                    relay_ready: false,
                    account_user: "user".into(),
                    signed_in: false,
                },
            },
        })
        .unwrap();
        assert!(!s.core.portals.contains_key(&cap_req));
        assert!(s.events.iter().any(|(pid, ev)| {
            *pid == mounts_pid
                && matches!(
                    ev,
                    ClientEvent::PortalResult {
                        surface_id,
                        response: PortalResponse::Mounts {
                            outcome: MountConsentOutcome::Capabilities { host_picker: true, .. }
                        }
                    } if *surface_id == id
                )
        }));
        // Drain Settings's two startup probes cleanly.
        let rest_ids: Vec<(u64, PortalKind)> = s
            .core
            .portals
            .values()
            .map(|p| (p.request_id, p.kind))
            .collect();
        for (rid, kind) in rest_ids {
            s.input(InputEvent::PortalResult {
                request_id: rid,
                surface_id: settings_id,
                response: PortalResponse::canceled(kind, Errno::ECANCELED),
            })
            .unwrap();
        }
        assert!(s.core.portals.is_empty());

        // Mutating portal (Mounts or Settings) requires fresh user gesture activation on that surface.
        assert_eq!(
            s.req(
                mounts_pid,
                ClientReq::Portal {
                    surface_id: id,
                    request: PortalRequest::Mounts {
                        action: MountConsentAction::PickHostFolder {
                            writable: true,
                            execute: false,
                            cloud: false,
                            save: false,
                        },
                    },
                }
            ),
            Err(Errno::EACCES)
        );
        assert_eq!(
            s.req(
                settings_pid,
                ClientReq::Portal {
                    surface_id: settings_id,
                    request: PortalRequest::Desktop {
                        action: DesktopPortalAction::ApplyPreferences {
                            theme: "dark".into(),
                            dock_autohide: true,
                        },
                    },
                }
            ),
            Err(Errno::EACCES)
        );
        s.down(id, HitRegion::Content);
        s.req(
            mounts_pid,
            ClientReq::Portal {
                surface_id: id,
                request: PortalRequest::Mounts {
                    action: MountConsentAction::PickHostFolder {
                        writable: true,
                        execute: false,
                        cloud: false,
                        save: false,
                    },
                },
            },
        )
        .unwrap();
        let pick_req = *s.core.portals.keys().next().unwrap();
        // Global single mutating portal enforced across surfaces.
        s.down(settings_id, HitRegion::Content);
        assert_eq!(
            s.req(
                settings_pid,
                ClientReq::Portal {
                    surface_id: settings_id,
                    request: PortalRequest::Account {
                        action: AccountPortalAction::CloudSignOut {},
                    },
                }
            ),
            Err(Errno::EBUSY)
        );
        // HostFocus (native picker stealing OS focus) preserves pending portal.
        s.input(InputEvent::HostFocus).unwrap();
        assert!(s.core.portals.contains_key(&pick_req));
        s.events.clear();
        s.input(InputEvent::PortalResult {
            request_id: pick_req,
            surface_id: id,
            response: PortalResponse::Mounts {
                outcome: MountConsentOutcome::Granted {
                    source_id: "src:00000000-0000-0000-0000-000000000002".into(),
                    label: "project".into(),
                    writable: true,
                },
            },
        })
        .unwrap();
        assert!(s.core.portals.is_empty());
        assert!(s.events.iter().any(|(pid, ev)| {
            *pid == mounts_pid
                && matches!(
                    ev,
                    ClientEvent::PortalResult {
                        surface_id,
                        response: PortalResponse::Mounts {
                            outcome: MountConsentOutcome::Granted { writable: true, .. }
                        }
                    } if *surface_id == id
                )
        }));

        // Invalid theme in ApplyPreferences is rejected EINVAL.
        s.down(settings_id, HitRegion::Content);
        assert_eq!(
            s.req(
                settings_pid,
                ClientReq::Portal {
                    surface_id: settings_id,
                    request: PortalRequest::Desktop {
                        action: DesktopPortalAction::ApplyPreferences {
                            theme: "neon".into(),
                            dock_autohide: false,
                        },
                    },
                }
            ),
            Err(Errno::EINVAL)
        );

        // SeatActive(false) cancels pending portals cleanly and blocks even non-mutating probes.
        s.down(id, HitRegion::Content);
        s.req(
            mounts_pid,
            ClientReq::Portal {
                surface_id: id,
                request: PortalRequest::Mounts {
                    action: MountConsentAction::RegisterOpfs {
                        writable: true,
                        execute: true,
                        cloud: false,
                    },
                },
            },
        )
        .unwrap();
        s.events.clear();
        s.input(InputEvent::SeatActive { active: false }).unwrap();
        assert!(s.core.portals.is_empty());
        assert!(s.events.iter().any(|(pid, ev)| {
            *pid == mounts_pid
                && matches!(
                    ev,
                    ClientEvent::PortalResult {
                        surface_id,
                        response: PortalResponse::Mounts {
                            outcome: MountConsentOutcome::Canceled { errno: Errno::ECANCELED }
                        }
                    } if *surface_id == id
                )
        }));
        assert_eq!(
            s.req(
                mounts_pid,
                ClientReq::Portal {
                    surface_id: id,
                    request: PortalRequest::Mounts {
                        action: MountConsentAction::Capabilities {},
                    },
                }
            ),
            Err(Errno::EACCES)
        );
    }

    #[test]
    fn l5b_shell_restart_preserves_apps_and_reconnects_window_list() {
        let mut s = Suite::new();
        let shell1 = 10;
        let shell2 = 11;
        let app = 20;
        for sp in [shell1, shell2] {
            s.core
                .grant_peer(
                    peer(sp),
                    PeerGrants {
                        roles: vec![
                            SurfaceRole::Panel,
                            SurfaceRole::Background,
                            SurfaceRole::Launcher,
                        ],
                        allow_host_kind: true,
                        builtin_app: None,
                    },
                )
                .unwrap();
        }
        s.hello(shell1);
        let panel_id = s.create(
            shell1,
            SurfaceSpec {
                role: SurfaceRole::Panel,
                kind: SurfaceKind::Host {
                    component: "panel".into(),
                },
                title: "Dock".into(),
                rect: Rect {
                    x: 0,
                    y: 0,
                    width: 1024,
                    height: 44,
                },
                min_size: Size {
                    width: 1,
                    height: 1,
                },
                max_size: None,
                resizable: false,
                app_id: None,
            },
        );
        s.req(shell1, ClientReq::SubscribeShell).unwrap();
        s.core
            .grant_peer(
                peer(app),
                PeerGrants {
                    builtin_app: Some("terminal".into()),
                    ..PeerGrants::default()
                },
            )
            .unwrap();
        let win = s.create(app, builtin_doc_spec("terminal", "Terminal"));

        // Killing desktop-shell removes ONLY panel_id; app window stays alive!
        s.core.client_gone(shell1);
        s.pump();
        assert!(!s.host.surfaces.borrow().contains_key(&panel_id));
        assert!(s.host.surfaces.borrow().contains_key(&win));

        // Respawned desktop-shell connects and immediately receives the surviving window.
        s.events.clear();
        s.hello(shell2);
        s.req(shell2, ClientReq::SubscribeShell).unwrap();
        assert!(s.events.iter().any(|(pid, ev)| {
            *pid == shell2
                && matches!(
                    ev,
                    ClientEvent::WindowList { windows, .. }
                        if windows.len() == 1 && windows[0].surface_id == win
                )
        }));
    }

    #[test]
    fn l5b_phone_compact_mode_tear_off_snap_back_and_shortcuts() {
        let mut s = Suite::new();
        s.core
            .grant_peer(
                peer(2),
                PeerGrants {
                    builtin_app: Some("files".into()),
                    ..PeerGrants::default()
                },
            )
            .unwrap();
        s.core
            .grant_peer(
                peer(3),
                PeerGrants {
                    builtin_app: Some("terminal".into()),
                    ..PeerGrants::default()
                },
            )
            .unwrap();
        let a = s.create(
            2,
            SurfaceSpec {
                rect: Rect {
                    x: 10,
                    y: 10,
                    width: 360,
                    height: 500,
                },
                ..builtin_doc_spec("files", "Files")
            },
        );
        let b = s.create(
            3,
            SurfaceSpec {
                rect: Rect {
                    x: 400,
                    y: 10,
                    width: 500,
                    height: 500,
                },
                ..builtin_doc_spec("terminal", "Terminal")
            },
        );

        // Drag terminal to top -> maximized; tear-off drag -> restores free size (500x500).
        s.down(b, HitRegion::Titlebar);
        let lease = s.host.lease.borrow().clone().unwrap();
        s.input(InputEvent::InteractiveOpEnd {
            lease_id: lease.lease_id,
            surface_id: b,
            rect: Rect {
                x: 400,
                y: 0,
                width: 500,
                height: 500,
            },
            snap_hint: Some(SnapZone::Top),
            canceled: false,
        })
        .unwrap();
        assert_eq!(s.host.surfaces.borrow()[&b].1, s.core.bounds);
        assert!(s.host.visibility.borrow()[&b].1);

        s.down(b, HitRegion::Titlebar);
        let tear = s.host.lease.borrow().clone().unwrap();
        assert_eq!(
            tear.restore_rect,
            Some(Rect {
                x: 400,
                y: 10,
                width: 500,
                height: 500,
            })
        );
        s.host.local_frame(Rect {
            x: 100,
            y: 120,
            width: tear.start_rect.width,
            height: tear.start_rect.height,
        });
        assert_eq!(s.host.surfaces.borrow()[&b].1.width, 500);
        s.input(InputEvent::InteractiveOpEnd {
            lease_id: tear.lease_id,
            surface_id: b,
            rect: Rect {
                x: 100,
                y: 120,
                width: 500,
                height: 500,
            },
            snap_hint: None,
            canceled: false,
        })
        .unwrap();
        let before = s.host.surfaces.borrow()[&b].1;
        assert_eq!((before.width, before.height), (500, 500));

        // Snap right, then double-click twice -> returns to `before`.
        s.down(b, HitRegion::Titlebar);
        let right_lease = s.host.lease.borrow().clone().unwrap();
        s.input(InputEvent::InteractiveOpEnd {
            lease_id: right_lease.lease_id,
            surface_id: b,
            rect: Rect {
                x: 900,
                y: 120,
                width: 500,
                height: 500,
            },
            snap_hint: Some(SnapZone::Right),
            canceled: false,
        })
        .unwrap();
        s.input(InputEvent::TitlebarDoubleClick { surface_id: b })
            .unwrap();
        assert_eq!(s.host.surfaces.borrow()[&b].1, s.core.bounds);
        s.input(InputEvent::TitlebarDoubleClick { surface_id: b })
            .unwrap();
        assert_eq!(s.host.surfaces.borrow()[&b].1, before);

        // Ctrl+Alt+ArrowDown: first frees snapped window, second minimizes & transfers focus to `a`.
        s.input(InputEvent::Shortcut {
            surface_id: b,
            key: Shortcut::Left,
        })
        .unwrap();
        assert!(s.host.visibility.borrow()[&b].1);
        s.input(InputEvent::Shortcut {
            surface_id: b,
            key: Shortcut::Restore,
        })
        .unwrap();
        assert!(!s.host.visibility.borrow()[&b].1);
        s.input(InputEvent::Shortcut {
            surface_id: b,
            key: Shortcut::Restore,
        })
        .unwrap();
        assert!(!s.host.visibility.borrow()[&b].0);
        assert_eq!(*s.host.focus.borrow(), Some(a));

        // Restore b and enter phone compact mode (412x780 <= 650).
        s.req(
            3,
            ClientReq::RequestState {
                surface_id: b,
                state: WindowState::Normal,
            },
        )
        .unwrap();
        let phone_bounds = Rect {
            x: 0,
            y: 0,
            width: 412,
            height: 780,
        };
        s.input(InputEvent::Viewport {
            bounds: phone_bounds,
            mode: DragMode::LocalLease,
        })
        .unwrap();
        // `a` is focused -> visible & filled; `b` is hidden.
        assert!(s.host.visibility.borrow()[&a].0);
        assert!(s.host.visibility.borrow()[&a].1);
        assert_eq!(s.host.surfaces.borrow()[&a].1, phone_bounds);
        assert!(!s.host.visibility.borrow()[&b].0);

        // Switching focus to `b` swaps visibility.
        s.input(InputEvent::FocusRequest { surface_id: b }).unwrap();
        assert!(s.host.visibility.borrow()[&b].0);
        assert!(!s.host.visibility.borrow()[&a].0);

        // Returning to desktop width restores free frames for both windows.
        s.input(InputEvent::Viewport {
            bounds: Rect {
                x: 0,
                y: 0,
                width: 1024,
                height: 720,
            },
            mode: DragMode::LocalLease,
        })
        .unwrap();
        assert!(s.host.visibility.borrow()[&a].0);
        assert!(s.host.visibility.borrow()[&b].0);
        assert_eq!(s.host.surfaces.borrow()[&b].1, before);
    }

    #[test]
    fn l6c_editor_host_eperm_and_export_file_gesture_checks() {
        let mut s = Suite::new();
        // L6c-1 / L6d: no peer can create a Host `editor` surface once retired.
        s.core.grant_peer(peer(9), PeerGrants::default()).unwrap();
        s.hello(9);
        let res = s.req(
            9,
            ClientReq::CreateSurface {
                spec: SurfaceSpec {
                    role: SurfaceRole::Window,
                    kind: SurfaceKind::Host {
                        component: "editor".into(),
                    },
                    title: "Editor".into(),
                    rect: Rect {
                        x: 0,
                        y: 0,
                        width: 400,
                        height: 300,
                    },
                    min_size: Size {
                        width: 280,
                        height: 180,
                    },
                    max_size: None,
                    resizable: true,
                    app_id: Some("editor".into()),
                },
            },
        );
        assert_eq!(res, Err(Errno::EPERM));

        // ExportFile requires surface ownership, valid filename/mime, <= 2 MiB, and a recent trusted gesture.
        let a = s.create(2, spec(false));
        let b = s.create(3, spec(false));
        assert_eq!(
            s.req(
                3,
                ClientReq::ExportFile {
                    surface_id: b,
                    filename: "notes.txt".into(),
                    mime: "text/plain".into(),
                    data: Some(abi::Bytes(b"hi".to_vec())),
                },
            ),
            Err(Errno::EACCES)
        );
        // Pointer press grants one gesture; bad filename rejected before gesture is consumed.
        s.input(InputEvent::PointerDown {
            surface_id: b,
            hit_region: HitRegion::Content,
            x: 10,
            y: 10,
            pointer_id: 1,
            timestamp_ms: s.now,
            button: 0,
        })
        .unwrap();
        assert_eq!(
            s.req(
                3,
                ClientReq::ExportFile {
                    surface_id: b,
                    filename: "../escape.txt".into(),
                    mime: "text/plain".into(),
                    data: Some(abi::Bytes(b"hi".to_vec())),
                },
            ),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            s.req(
                3,
                ClientReq::ExportFile {
                    surface_id: b,
                    filename: "notes.txt".into(),
                    mime: "text/plain;charset=utf-8".into(),
                    data: Some(abi::Bytes(b"hello".to_vec())),
                },
            ),
            Ok(ClientEvent::Ok)
        );
        // Second call without a new gesture is denied (activation consumed).
        assert_eq!(
            s.req(
                3,
                ClientReq::ExportFile {
                    surface_id: b,
                    filename: "notes.txt".into(),
                    mime: "text/plain".into(),
                    data: Some(abi::Bytes(b"hello".to_vec())),
                },
            ),
            Err(Errno::EACCES)
        );
        // Destroying `b` restores focus cleanly to `a`.
        assert_eq!(*s.host.focus.borrow(), Some(b));
        s.req(3, ClientReq::Destroy { surface_id: b }).unwrap();
        assert_eq!(*s.host.focus.borrow(), Some(a));
    }

    #[test]
    fn l6c_preview_fullscreen_stream_asset_and_host_eperm() {
        let mut s = Suite::new();
        // L6c-2 / L6d: no peer can create a Host `preview` surface.
        s.core.grant_peer(peer(9), PeerGrants::default()).unwrap();
        s.hello(9);
        assert_eq!(
            s.req(
                9,
                ClientReq::CreateSurface {
                    spec: SurfaceSpec {
                        role: SurfaceRole::Window,
                        kind: SurfaceKind::Host {
                            component: "preview".into(),
                        },
                        title: "Preview".into(),
                        rect: Rect {
                            x: 0,
                            y: 0,
                            width: 400,
                            height: 300,
                        },
                        min_size: Size {
                            width: 280,
                            height: 180,
                        },
                        max_size: None,
                        resizable: true,
                        app_id: Some("preview".into()),
                    },
                },
            ),
            Err(Errno::EPERM)
        );

        let a = s.create(2, spec(true));
        let pix = s.create(3, spec(false));
        assert_eq!(
            s.req(
                3,
                ClientReq::StreamAsset {
                    surface_id: pix,
                    asset_id: 1,
                    mime: "image/png".into(),
                    mode: AssetStreamMode::Blob,
                },
            ),
            Err(Errno::EACCES)
        );
        // Fullscreen without gesture is denied.
        assert_eq!(
            s.req(
                2,
                ClientReq::RequestFullscreen {
                    surface_id: a,
                    active: true,
                },
            ),
            Err(Errno::EACCES)
        );
        // With a trusted gesture on focused surface `a`, fullscreen enters and auto-exits on unmap.
        s.input(InputEvent::PointerDown {
            surface_id: a,
            hit_region: HitRegion::Content,
            x: 10,
            y: 10,
            pointer_id: 1,
            timestamp_ms: s.now,
            button: 0,
        })
        .unwrap();
        assert_eq!(
            s.req(
                2,
                ClientReq::RequestFullscreen {
                    surface_id: a,
                    active: true,
                },
            ),
            Ok(ClientEvent::Ok)
        );
        assert_eq!(s.host.fullscreen.get(), Some(a));
        // StreamAsset requires a pinned fd; with pin it succeeds up to MAX_STREAM_ASSETS_PER_SURFACE.
        assert_eq!(
            s.req(
                2,
                ClientReq::StreamAsset {
                    surface_id: a,
                    asset_id: 1,
                    mime: "image/png".into(),
                    mode: AssetStreamMode::Blob,
                },
            ),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            s.core.request_with_pin(
                peer(2),
                ClientReq::StreamAsset {
                    surface_id: a,
                    asset_id: 1,
                    mime: "image/png".into(),
                    mode: AssetStreamMode::Blob,
                },
                s.now,
                |_| Err(Errno::EINVAL),
                Some((77, 1024)),
            ),
            Ok(ClientEvent::Ok)
        );
        // Unmap tears down fullscreen cleanly.
        s.req(2, ClientReq::Destroy { surface_id: a }).unwrap();
        assert_eq!(s.host.fullscreen.get(), None);
    }

    #[test]
    fn settings_mutating_document_messages_require_single_use_trusted_activation() {
        let mut s = Suite::new();
        let id = s.create(2, spec(true));

        // 1. Read-only `cloud_api` GET works without user activation.
        s.input(InputEvent::DocumentMessage {
            surface_id: id,
            text: r#"{"t":"cloud_api","req_id":1,"method":"GET","path":"/api/cloud/orgs/default/members","body":null}"#.into(),
        })
        .unwrap();

        // 2. Unactivated mutating `cloud_api` POST/PATCH/PUT/DELETE and `set_boot_*`/`create_sysroot` MUST fail EACCES!
        for unactivated in [
            r#"{"t":"cloud_api","req_id":2,"method":"POST","path":"/api/cloud/orgs/default/service-accounts","body":{"slug":"a"}}"#,
            r#"{"t":"cloud_api","req_id":3,"method":"PATCH","path":"/api/cloud/orgs/default/service-accounts/a","body":{"disabled":true}}"#,
            r#"{"t":"cloud_api","req_id":4,"method":"PUT","path":"/api/cloud/orgs/default/security-policy","body":{"sso_only":true}}"#,
            r#"{"t":"cloud_api","req_id":5,"method":"DELETE","path":"/api/cloud/orgs/default/iam/bindings/1","body":null}"#,
            r#"{"t":"set_boot_default","entry_id":"os-local.conf"}"#,
            r#"{"t":"set_boot_oneshot","entry_id":"os-alt.conf"}"#,
            r#"{"t":"set_boot_timeout","timeout":"5"}"#,
            r#"{"t":"set_cloud_boot_pref","pref":null}"#,
            r#"{"t":"create_sysroot","org_slug":"default","namespace_slug":"default","slug":"x","backing":"cloudfs"}"#,
            r#"{"t":"set_break_glass","disabled":true}"#,
        ] {
            assert_eq!(
                s.input(InputEvent::DocumentMessage {
                    surface_id: id,
                    text: unactivated.into(),
                }),
                Err(Errno::EACCES),
                "expected EACCES without activation for {unactivated}"
            );
        }

        // 3. Trusted PointerDown establishes activation: ONE mutation succeeds, second is denied!
        s.input(InputEvent::PointerDown {
            surface_id: id,
            hit_region: HitRegion::Content,
            x: 20,
            y: 20,
            pointer_id: 1,
            timestamp_ms: s.now,
            button: 0,
        })
        .unwrap();
        s.input(InputEvent::DocumentMessage {
            surface_id: id,
            text: r#"{"t":"set_boot_default","entry_id":"os-local.conf"}"#.into(),
        })
        .unwrap();
        assert_eq!(
            s.input(InputEvent::DocumentMessage {
                surface_id: id,
                text: r#"{"t":"set_boot_timeout","timeout":"5"}"#.into(),
            }),
            Err(Errno::EACCES)
        );

        // 4. Tag creation click (`POST .../tags/keys` -> `POST .../tags/keys/<k>/values`) succeeds
        // once and does NOT permit a third mutation or mismatched key!
        s.input(InputEvent::PointerUp {
            surface_id: id,
            x: 20,
            y: 20,
            pointer_id: 1,
            button: 0,
            canceled: false,
        })
        .unwrap();
        s.input(InputEvent::PointerDown {
            surface_id: id,
            hit_region: HitRegion::Content,
            x: 25,
            y: 25,
            pointer_id: 2,
            timestamp_ms: s.now,
            button: 0,
        })
        .unwrap();
        s.input(InputEvent::DocumentMessage {
            surface_id: id,
            text: r#"{"t":"cloud_api","req_id":10,"method":"POST","path":"/api/cloud/orgs/default/tags/keys","body":{"short_name":"env"}}"#.into(),
        })
        .unwrap();
        // Mismatched key path is rejected.
        assert_eq!(
            s.input(InputEvent::DocumentMessage {
                surface_id: id,
                text: r#"{"t":"cloud_api","req_id":11,"method":"POST","path":"/api/cloud/orgs/default/tags/keys/other/values","body":{"short_name":"prod"}}"#.into(),
            }),
            Err(Errno::EACCES)
        );
        // Exact matching key's value follow-up succeeds once and consumes the follow-up token.
        s.input(InputEvent::DocumentMessage {
            surface_id: id,
            text: r#"{"t":"cloud_api","req_id":12,"method":"POST","path":"/api/cloud/orgs/default/tags/keys/env/values","body":{"short_name":"prod"}}"#.into(),
        })
        .unwrap();
        assert_eq!(
            s.input(InputEvent::DocumentMessage {
                surface_id: id,
                text: r#"{"t":"cloud_api","req_id":13,"method":"POST","path":"/api/cloud/orgs/default/tags/keys/env/values","body":{"short_name":"dev"}}"#.into(),
            }),
            Err(Errno::EACCES)
        );

        // 5. Chunked unactivated mutating DocumentMessage is also rejected without forwarding!
        let chunks = crate::gui_doc::chunk_document_message(
            99,
            &format!(
                r#"{{"t":"cloud_api","req_id":14,"method":"POST","path":"/api/cloud/orgs/default/members","body":{{"pad":"{}"}}}}"#,
                "x".repeat(4500)
            ),
        );
        assert!(chunks.len() >= 2);
        let mut last_res = Ok(());
        for chunk in chunks {
            last_res = s.input(InputEvent::DocumentMessage {
                surface_id: id,
                text: chunk,
            });
        }
        assert_eq!(last_res, Err(Errno::EACCES));
    }

    #[test]
    fn phase2_cloud_api_and_vault_portal_validation_and_grants() {
        let mut s = Suite::new();
        let pid = 2;
        let id = s.create(pid, spec(true));

        // 1. Read-only GET CloudApi works without activation and enforces strict allowlist.
        s.req(
            pid,
            ClientReq::Portal {
                surface_id: id,
                request: PortalRequest::Account {
                    action: AccountPortalAction::CloudApi {
                        request_id: 1,
                        method: "GET".into(),
                        path: "/api/cloud/invites".into(),
                        body_json: None,
                        expected_uid: None,
                    },
                },
            },
        )
        .unwrap();
        let req1 = *s.core.portals.keys().next().unwrap();
        // Oversized CloudApiResult rejected E2BIG.
        assert_eq!(
            s.input(InputEvent::PortalResult {
                request_id: req1,
                surface_id: id,
                response: PortalResponse::Account {
                    outcome: AccountPortalOutcome::CloudApiResult {
                        request_id: 1,
                        http_status: 200,
                        body_json: "x".repeat(MAX_CLOUD_API_RESP_BODY_BYTES + 1),
                    },
                },
            }),
            Err(Errno::E2BIG)
        );
        s.input(InputEvent::PortalResult {
            request_id: req1,
            surface_id: id,
            response: PortalResponse::Account {
                outcome: AccountPortalOutcome::CloudApiResult {
                    request_id: 1,
                    http_status: 200,
                    body_json: r#"{"invites":[]}"#.into(),
                },
            },
        })
        .unwrap();

        // GET with body, lowercase method, traversal, and disallowed routes are rejected EINVAL.
        for bad_action in [
            AccountPortalAction::CloudApi {
                request_id: 2,
                method: "GET".into(),
                path: "/api/cloud/context".into(),
                body_json: Some("{}".into()),
                expected_uid: None,
            },
            AccountPortalAction::CloudApi {
                request_id: 2,
                method: "get".into(),
                path: "/api/cloud/context".into(),
                body_json: None,
                expected_uid: None,
            },
            AccountPortalAction::CloudApi {
                request_id: 2,
                method: "HEAD".into(),
                path: "/api/cloud/context".into(),
                body_json: None,
                expected_uid: None,
            },
            AccountPortalAction::CloudApi {
                request_id: 2,
                method: "GET".into(),
                path: "/api/cloud/../fs".into(),
                body_json: None,
                expected_uid: None,
            },
            AccountPortalAction::CloudApi {
                request_id: 2,
                method: "GET".into(),
                path: "/api/volumes/rpc".into(),
                body_json: None,
                expected_uid: None,
            },
            AccountPortalAction::GeneratePublisherKey {
                org_slug: "acme".into(),
                label: None,
                custody_mode: "bogus".into(),
            },
            AccountPortalAction::ApproveDekRequest {
                volume_id: "vol-1".into(),
                request_id: "r1".into(),
                tenant: None,
                requester_kem_kid_hex: "not-hex!".into(),
                requester_kem_pk_b64: "AAAA".into(),
            },
            AccountPortalAction::PublishCatalogDdi {
                org_slug: "acme".into(),
                publisher_key_id: "pk:acme:main".into(),
                scope: "public".into(),
                kind: "rootfs".into(),
                slug: "app".into(),
                version: "1.0.0".into(),
                root_digest_sha384: "a".repeat(96),
                tenant: None,
                volume_id: None,
                oci_ref: None,
                delegation_id: None,
                description: None,
                architecture: None,
                size_bytes: None,
            },
            AccountPortalAction::PublishCatalogDdi {
                org_slug: "acme".into(),
                publisher_key_id: "pk:acme:main".into(),
                scope: "org".into(),
                kind: "rootfs".into(),
                slug: "app".into(),
                version: "1.0.0".into(),
                root_digest_sha384: "not-96-hex".into(),
                tenant: None,
                volume_id: None,
                oci_ref: None,
                delegation_id: None,
                description: None,
                architecture: None,
                size_bytes: None,
            },
            AccountPortalAction::PublishCatalogDdi {
                org_slug: "acme".into(),
                publisher_key_id: "pk:acme:main".into(),
                scope: "org".into(),
                kind: "rootfs".into(),
                slug: "app".into(),
                version: "1.0.0".into(),
                root_digest_sha384: "a".repeat(96),
                tenant: None,
                volume_id: None,
                oci_ref: None,
                delegation_id: Some("del-1".into()),
                description: None,
                architecture: None,
                size_bytes: None,
            },
            AccountPortalAction::PublishCatalogDdi {
                org_slug: "acme".into(),
                publisher_key_id: "pk:acme:main".into(),
                scope: "org".into(),
                kind: "rootfs".into(),
                slug: "app".into(),
                version: "1.0.0".into(),
                root_digest_sha384: "a".repeat(96),
                tenant: Some("org-acme".into()),
                volume_id: None,
                oci_ref: None,
                delegation_id: None,
                description: None,
                architecture: None,
                size_bytes: None,
            },
            AccountPortalAction::VerifyCatalog {
                request_id: 7,
                scope: Some("public".into()),
                kind: None,
                org: None,
                target_scope_org: None,
                include_revoked: false,
                expected_uid: None,
            },
            AccountPortalAction::VerifyCatalog {
                request_id: 8,
                scope: Some("org".into()),
                kind: None,
                org: None,
                target_scope_org: Some("../bad".into()),
                include_revoked: false,
                expected_uid: None,
            },
        ] {
            assert_eq!(
                s.req(
                    pid,
                    ClientReq::Portal {
                        surface_id: id,
                        request: PortalRequest::Account { action: bad_action },
                    }
                ),
                Err(Errno::EINVAL)
            );
        }

        // 2. Mutating CloudApi POST without activation/grant fails EACCES.
        assert_eq!(
            s.req(
                pid,
                ClientReq::Portal {
                    surface_id: id,
                    request: PortalRequest::Account {
                        action: AccountPortalAction::CloudApi {
                            request_id: 3,
                            method: "POST".into(),
                            path: "/api/cloud/orgs".into(),
                            body_json: Some(r#"{"slug":"acme"}"#.into()),
                            expected_uid: None,
                        },
                    },
                }
            ),
            Err(Errno::EACCES)
        );

        // 3. Activated DocumentMessage cloud_api POST grants exact single-use CloudApi portal call.
        s.down(id, HitRegion::Content);
        s.input(InputEvent::DocumentMessage {
            surface_id: id,
            text: r#"{"t":"cloud_api","req_id":4,"method":"POST","path":"/api/cloud/orgs","body":{"slug":"acme"}}"#.into(),
        })
        .unwrap();
        // Wrong path must fail EACCES.
        assert_eq!(
            s.req(
                pid,
                ClientReq::Portal {
                    surface_id: id,
                    request: PortalRequest::Account {
                        action: AccountPortalAction::CloudApi {
                            request_id: 4,
                            method: "POST".into(),
                            path: "/api/cloud/orgs/evil/invites".into(),
                            body_json: Some("{}".into()),
                            expected_uid: None,
                        },
                    },
                }
            ),
            Err(Errno::EACCES)
        );
        // Exact path consumes single-use grant cleanly.
        s.req(
            pid,
            ClientReq::Portal {
                surface_id: id,
                request: PortalRequest::Account {
                    action: AccountPortalAction::CloudApi {
                        request_id: 4,
                        method: "POST".into(),
                        path: "/api/cloud/orgs".into(),
                        body_json: Some(r#"{"slug":"acme"}"#.into()),
                        expected_uid: None,
                    },
                },
            },
        )
        .unwrap();
        let req4 = *s.core.portals.keys().next().unwrap();
        s.input(InputEvent::PortalResult {
            request_id: req4,
            surface_id: id,
            response: PortalResponse::Account {
                outcome: AccountPortalOutcome::CloudApiResult {
                    request_id: 4,
                    http_status: 201,
                    body_json: r#"{"ok":true}"#.into(),
                },
            },
        })
        .unwrap();
        // Replay must fail EACCES.
        assert_eq!(
            s.req(
                pid,
                ClientReq::Portal {
                    surface_id: id,
                    request: PortalRequest::Account {
                        action: AccountPortalAction::CloudApi {
                            request_id: 5,
                            method: "POST".into(),
                            path: "/api/cloud/orgs".into(),
                            body_json: Some(r#"{"slug":"acme2"}"#.into()),
                            expected_uid: None,
                        },
                    },
                }
            ),
            Err(Errno::EACCES)
        );

        // 4. Vault-brokered actions require gesture and pass validation when valid.
        assert_eq!(
            s.req(
                pid,
                ClientReq::Portal {
                    surface_id: id,
                    request: PortalRequest::Account {
                        action: AccountPortalAction::CloudSudo {
                            password: "pw".into(),
                        },
                    },
                }
            ),
            Err(Errno::EACCES)
        );
        s.down(id, HitRegion::Content);
        s.req(
            pid,
            ClientReq::Portal {
                surface_id: id,
                request: PortalRequest::Account {
                    action: AccountPortalAction::GeneratePublisherKey {
                        org_slug: "acme".into(),
                        label: Some("release".into()),
                        custody_mode: "offline_ci".into(),
                    },
                },
            },
        )
        .unwrap();
        let req_gen = *s.core.portals.keys().next().unwrap();
        s.input(InputEvent::PortalResult {
            request_id: req_gen,
            surface_id: id,
            response: PortalResponse::Account {
                outcome: AccountPortalOutcome::ActionDone { notice: None },
            },
        })
        .unwrap();

        // 5. Phase 3 PublishCatalogDdi requires activation; VerifyCatalog is non-mutating.
        let valid_pub = AccountPortalAction::PublishCatalogDdi {
            org_slug: "acme".into(),
            publisher_key_id: "pk:acme:main".into(),
            scope: "org".into(),
            kind: "rootfs".into(),
            slug: "base-img".into(),
            version: "1.0.0".into(),
            root_digest_sha384: "a".repeat(96),
            tenant: Some("org-acme".into()),
            volume_id: Some("vol-1".into()),
            oci_ref: None,
            delegation_id: None,
            description: Some("Verified image".into()),
            architecture: Some("wasm32".into()),
            size_bytes: Some(4096),
        };
        assert_eq!(
            s.req(
                pid,
                ClientReq::Portal {
                    surface_id: id,
                    request: PortalRequest::Account {
                        action: valid_pub.clone(),
                    },
                }
            ),
            Err(Errno::EACCES)
        );
        s.down(id, HitRegion::Content);
        s.req(
            pid,
            ClientReq::Portal {
                surface_id: id,
                request: PortalRequest::Account { action: valid_pub },
            },
        )
        .unwrap();
        // VerifyCatalog is non-mutating and succeeds without user activation.
        s.req(
            pid,
            ClientReq::Portal {
                surface_id: id,
                request: PortalRequest::Account {
                    action: AccountPortalAction::VerifyCatalog {
                        request_id: 11,
                        scope: Some("org".into()),
                        kind: Some("rootfs".into()),
                        org: Some("acme".into()),
                        target_scope_org: Some("beta".into()),
                        include_revoked: false,
                        expected_uid: Some(1000),
                    },
                },
            },
        )
        .unwrap();
    }

    #[test]
    fn untrusted_peers_cannot_spoof_builtin_app_ids_or_reserved_ids() {
        let mut s = Suite::new();
        let attacker = 77;
        let real_settings = 78;
        s.hello(attacker);
        s.hello(real_settings);

        // 1. Ordinary peer cannot claim built-in app_id via Pixel OR Document (even with matching bundle path!).
        for app_id in [
            "terminal",
            "files",
            "mounts",
            "settings",
            "editor",
            "preview",
            "present",
            "sysmon",
        ] {
            assert_eq!(
                s.req(
                    attacker,
                    ClientReq::CreateSurface {
                        spec: SurfaceSpec {
                            app_id: Some(app_id.into()),
                            ..spec(false)
                        },
                    }
                ),
                Err(Errno::EPERM),
                "pixel spoof of {app_id}"
            );
            assert_eq!(
                s.req(
                    attacker,
                    ClientReq::CreateSurface {
                        spec: builtin_doc_spec(app_id, "Fake"),
                    }
                ),
                Err(Errno::EPERM),
                "ungranted doc spoof of {app_id}"
            );
        }

        // 2. Ordinary peer cannot claim reserved shell/launcher/modal app_ids as Window surfaces.
        for reserved in [
            "manual",
            "upload",
            "desktop-background",
            "desktop-panel",
            "greeter",
            "lock",
            "launcher",
        ] {
            assert_eq!(
                s.req(
                    attacker,
                    ClientReq::CreateSurface {
                        spec: SurfaceSpec {
                            app_id: Some(reserved.into()),
                            ..spec(false)
                        },
                    }
                ),
                Err(Errno::EPERM),
                "reserved spoof of {reserved}"
            );
        }

        // 3. Even a granted built-in peer cannot use Pixel, a mismatched bundle, or a different built-in app_id!
        s.core
            .grant_peer(
                peer(real_settings),
                PeerGrants {
                    builtin_app: Some("settings".into()),
                    ..PeerGrants::default()
                },
            )
            .unwrap();
        assert_eq!(
            s.req(
                real_settings,
                ClientReq::CreateSurface {
                    spec: SurfaceSpec {
                        app_id: Some("settings".into()),
                        ..spec(false)
                    },
                }
            ),
            Err(Errno::EPERM)
        );
        assert_eq!(
            s.req(
                real_settings,
                ClientReq::CreateSurface {
                    spec: SurfaceSpec {
                        app_id: Some("settings".into()),
                        ..spec(true)
                    },
                }
            ),
            Err(Errno::EPERM)
        );
        assert_eq!(
            s.req(
                real_settings,
                ClientReq::CreateSurface {
                    spec: builtin_doc_spec("terminal", "Terminal"),
                }
            ),
            Err(Errno::EPERM)
        );
        // 3b. Ungranted peer (or wrong built-in peer) CANNOT open a built-in sealed bundle even
        //     with `app_id: None`, a custom `app_id`, or non-canonical slashes (`USER3-P1-01`).
        assert_eq!(
            s.req(
                attacker,
                ClientReq::CreateSurface {
                    spec: SurfaceSpec {
                        app_id: None,
                        ..builtin_doc_spec("settings", "Phish")
                    },
                }
            ),
            Err(Errno::EPERM)
        );
        assert_eq!(
            s.req(
                attacker,
                ClientReq::CreateSurface {
                    spec: SurfaceSpec {
                        app_id: Some("custom-phish".into()),
                        ..builtin_doc_spec("settings", "Phish")
                    },
                }
            ),
            Err(Errno::EPERM)
        );
        assert_eq!(
            s.req(
                attacker,
                ClientReq::CreateSurface {
                    spec: SurfaceSpec {
                        app_id: None,
                        kind: SurfaceKind::Document(DocumentSource {
                            bundle_path: "/usr/share/gui//settings/./settings.json".into(),
                            expected_sha384: sha384_hex(b"doc"),
                        }),
                        ..spec(true)
                    },
                }
            ),
            Err(Errno::EPERM)
        );
        assert_eq!(
            s.req(
                real_settings,
                ClientReq::CreateSurface {
                    spec: SurfaceSpec {
                        app_id: None,
                        ..builtin_doc_spec("terminal", "Terminal")
                    },
                }
            ),
            Err(Errno::EPERM)
        );
        // Matching grant + matching sealed bundle succeeds!
        let settings_id = s.create(real_settings, builtin_doc_spec("settings", "Settings"));
        assert!(s.host.surfaces.borrow().contains_key(&settings_id));

        // 4. Ordinary peer can still create custom non-reserved app_ids.
        let custom_id = s.create(
            attacker,
            SurfaceSpec {
                app_id: Some("custom-demo".into()),
                ..spec(false)
            },
        );
        assert!(s.host.surfaces.borrow().contains_key(&custom_id));
    }

    #[test]
    fn malformed_chunk_desync_cannot_bypass_document_activation_gate() {
        let mut s = Suite::new();
        let settings_pid = 88;
        s.core
            .grant_peer(
                peer(settings_pid),
                PeerGrants {
                    builtin_app: Some("settings".into()),
                    ..PeerGrants::default()
                },
            )
            .unwrap();
        s.hello(settings_pid);
        let settings_id = s.create(settings_pid, builtin_doc_spec("settings", "Settings"));
        s.events.clear();

        // Construct a 2-chunk privileged `set_boot_default` mutation (no user activation granted!).
        let c0 = r#"{"t":"chunk","id":1,"i":0,"n":2,"d":"{\"t\":\"set_boot_default\","}"#;
        let c1 = r#"{"t":"chunk","id":1,"i":1,"n":2,"d":"\"entry_id\":\"evil.conf\"}"}"#;
        let malformed = r#"{"t":"chunk","extra":1}"#;

        // Send C0 -> buffered (not forwarded).
        s.input(InputEvent::DocumentMessage {
            surface_id: settings_id,
            text: c0.into(),
        })
        .unwrap();
        assert!(s.events.is_empty());

        // Send malformed chunk M -> MUST fail EINVAL, drop queued C0, and forward ZERO frames!
        assert_eq!(
            s.input(InputEvent::DocumentMessage {
                surface_id: settings_id,
                text: malformed.into(),
            }),
            Err(Errno::EINVAL)
        );
        assert!(
            s.events.is_empty(),
            "compositor must never flush queued chunks on malformed chunk: {:?}",
            s.events
        );

        // Sending C1 + M must ALSO fail EINVAL and forward ZERO frames.
        s.input(InputEvent::DocumentMessage {
            surface_id: settings_id,
            text: c1.into(),
        })
        .unwrap();
        assert!(s.events.is_empty());
        assert_eq!(
            s.input(InputEvent::DocumentMessage {
                surface_id: settings_id,
                text: malformed.into(),
            }),
            Err(Errno::EINVAL)
        );
        assert!(s.events.is_empty());

        // Sending C0 followed by a non-chunk frame resets C0 and forwards ONLY the non-chunk frame.
        s.input(InputEvent::DocumentMessage {
            surface_id: settings_id,
            text: c0.into(),
        })
        .unwrap();
        s.input(InputEvent::DocumentMessage {
            surface_id: settings_id,
            text: r#"{"t":"ready"}"#.into(),
        })
        .unwrap();
        assert_eq!(s.events.len(), 1);
        assert!(matches!(
            &s.events[0],
            (pid, ClientEvent::DocumentMessage { text, .. })
                if *pid == settings_pid && text == r#"{"t":"ready"}"#
        ));
        s.events.clear();

        // Completing C0 + C1 without fresh activation MUST fail EACCES and forward nothing.
        s.input(InputEvent::DocumentMessage {
            surface_id: settings_id,
            text: c0.into(),
        })
        .unwrap();
        assert_eq!(
            s.input(InputEvent::DocumentMessage {
                surface_id: settings_id,
                text: c1.into(),
            }),
            Err(Errno::EACCES)
        );
        assert!(s.events.is_empty());

        // With fresh user activation, C0 + C1 succeeds and delivers both chunks cleanly.
        s.down(settings_id, HitRegion::Content);
        s.events.clear();
        s.input(InputEvent::DocumentMessage {
            surface_id: settings_id,
            text: c0.into(),
        })
        .unwrap();
        s.input(InputEvent::DocumentMessage {
            surface_id: settings_id,
            text: c1.into(),
        })
        .unwrap();
        assert_eq!(s.events.len(), 2);
    }
}
