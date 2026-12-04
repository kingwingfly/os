# GUI, Desktop Apps, Greeter, & Live Present

## 1. Wayland-Style Compositor Architecture (`Boundary::Gui` v1)

GUI applications are unprivileged WASI processes that never access the browser DOM directly:

```text
App WASM Process (Web Worker)
  ── AF_UNIX (abi::gui::SOCKET) ──▶ /usr/bin/compositor (WASM)
                                      ── /dev/gui ioctls ──▶ Client Kernel (gui_bridge.rs)
                                                               ── Worker RPC ──▶ HostPresentationAdapter (DOM)
```

- **Protocol**: `crates/gui-proto` (`SurfaceId`, `SurfaceSpec`, `SurfaceKind`, `Portal`, sealed bundle verification).
- **Authority**: `/usr/bin/compositor` (`crates/services/src/compositor.rs`) verifies peer identity via `SO_PEERCRED` and owns window geometry, z-order, focus, modal grab, minimize/maximize/snap state, and drag leases.
- **Window chrome & 60 FPS drag**: `HostPresentationAdapter` (`web/gui/host-adapter.js`) renders `.surface` frames and titlebars positioned via `translate3d(...)`. Drag/resize uses bounded **`LocalLease`** geometry computed directly at display refresh rate and committed back to the compositor on release.

### Surface Kinds
- **`SurfaceKind::Document`** (all 7 built-in apps): Hash-pinned HTML/CSS/JS bundle loaded in `<iframe sandbox="allow-scripts">` (`web/gui/document-frame.js`, opaque origin `null`, zero cookies/storage/DOM access). Talks to its owning Rust app process via dual `MessagePort`s (`window.gui.send` / `onmessage`, `<= 4096 B` JSON chunks via `crates/services/src/gui_doc.rs`) plus bounded kernel-pinned range reads (`window.gui.requestAssetRange`) for large PDFs, media, and images.
- **`SurfaceKind::Pixel`**: Calls `canvas.transferControlToOffscreen()` and transfers the `OffscreenCanvas` directly to the owning app Worker (`web/gui/pixel-surface.js`), rendering via WebGPU with automatic Software 2D fallback on `device.lost`.
- **`SurfaceKind::Host`**: Retired for all normal windows (`EPERM` for ordinary apps); restricted to privileged shell/greeter roles.

### Unified Portal IPC & Security
- Privileged browser actions (host directory picker, file upload/export, mount mutations, account/cloud sign-in, desktop preferences) go through typed **Portal** messages (`crates/gui-proto/src/portal.rs`) authorized by `SurfaceId`, capability flags, and trusted user activation (`e.isTrusted`).
- Reserved compositor shortcuts (`Alt+F4`, `Alt+` `` ` ``, `Ctrl+Alt+Arrows`, `Ctrl+Alt+L`) and live Light/Dark theme propagation travel on the dedicated `controlPort`.

---

## 2. Built-in Applications (7 Native WASI Apps)

Supervised by `/usr/bin/compositor` and `/usr/bin/desktop-shell` with a Liquid Glass GNOME-style topbar, Quick Settings, and Dock:

| App | Binary | Highlights |
| --- | --- | --- |
| **Terminal** | `/usr/bin/terminal` + `/usr/bin/osh` | Multi-tab UNIX 98 PTY (`/dev/ptmx` → `/dev/pts/N`), starts in `$HOME` (`/home/user`), new tabs inherit active tab `cwd`, full POSIX job control (`Ctrl+C`/`Ctrl+Z`/`fg`/`bg`), console sharing. |
| **Files** | `/usr/bin/files` | Local & CloudFS browser, sidebar mounts, parent (`Up`) & `Home` toolbar buttons, uploads, live CloudFS inotify refresh via `/api/events`. |
| **Mounts** | `/usr/bin/mounts` | 3-tab Liquid Glass UI (**Mounts**, **Add / Connect**, **Sharing**), OPFS / Host Folder / `os-local-helper` / WebRTC Shared Folder flows, inline RO/RW remount, floating toasts. |
| **Editor** | `/usr/bin/editor` | CodeMirror 6 syntax-highlighted editor, draft recovery, conflict detection, read-only guards. |
| **Preview** | `/usr/bin/preview` | Images, audio, video, Markdown, `*.slides.md` decks, PDFs (range-pull streaming), debounced scroll-position persistence across titlebar Close & reopen. |
| **Settings** | `/usr/bin/settings` | 4 tabs: **Accounts & Cloud** (local identity, Cloud Sign-In, Sysroot switcher), **Cloud IAM** (GCP-style IAM console), **Local User & System** (`/boot` BLS loader/entries/timeout/cmdline, `/etc/fstab`, `/etc/crypttab`), **Appearance & Dock** (Light/Dark theme, Dock auto-hide, fullscreen; persisted to `~/.config/os/settings.json` `0600` & live-synced with Quick Settings). |
| **Present** | `/usr/bin/present-app` (+ `present` CLI) | Standalone collaborative slide/PDF presentation app backed by pure WebSocket control channels and CloudFS staging. |

---

## 3. Liquid Glass `/login.html` Greeter

Implemented in `crates/frontend/src/greeter.rs` and `web/style.css`:
- Clean Liquid Glass header with OS emblem, Light/Dark theme toggle (persisted in `localStorage['os-theme']` and carried into Desktop/Shell), and a `Desktop | Shell` segmented control targeting `/` vs `/shell.html`.
- Clear separation between **Local / Offline** entry (zero network) and explicit **Cloud Sign-In** (`ServiceAuth v2` with selectable scopes), plus responsive mobile scrolling.

---

## 4. Pure WebSocket Control Channels & Live Present

`/dev/present` and R2 WebSocket blob caching are permanently retired. Presentations cleanly separate **control synchronization** from **asset delivery**:

1. **Pure WebSocket Control Channels (`/run/ws.sock` → `/api/ws/channels`)**:
   - Defined in `crates/abi/src/ws_ctl.rs`, `crates/posix/src/ws.rs`, `crates/client-kernel/src/ws_bridge.rs`, `web/kernel/ws-host.js`, and `crates/worker/src/ws_channels.rs`.
   - Carries only small control frames (`<= 64 KiB`: slide index, follow/free-browse state, request/grant/revoke presenter control, room end). Enforces channel access matrices (`public`, `authenticated`, `private`, explicit writers) and connected-peer revocation.
2. **CloudFS Asset Staging (`/srv/present` → `/mnt/public`)**:
   - When presenting a deck (`.slides.md`, Markdown, or multi-megabyte `.pdf`), `/usr/bin/present-app` stages the file once on CloudFS under `/srv/present/<room>/` with room-matched ACLs (`public` world-readable, `authenticated` `gid 100` `users`, `private` owner + co-hosts).
   - Viewers fetch slide/PDF bytes on demand from CloudFS (`/mnt/cloud/srv/present/...`) or read-only `/mnt/public/present/...` (`PublicSrvFs`) via HTTP range reads — joining viewers never force the presenter to re-upload the deck.
3. **Present App UX (`web/gui/present/`)**:
   - Unified single toggle button for **Request Control / Cancel Request**, independent **Free Browse** vs **Follow Presenter** sync mode, **Speaker Notes** drawer, 2D vertical/horizontal slide navigation, Light/Dark theme propagation with readable button hover contrast, and live lobby room discovery.
