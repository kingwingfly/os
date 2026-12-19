# GUI, Desktop Apps, Greeter, & Live Present

## 1. Wayland-Style Compositor (`Boundary::Gui`)

GUI applications are unprivileged WASI processes that never access the browser DOM directly:

```text
App WASM Process (Web Worker)
  ── AF_UNIX (abi::gui::SOCKET) ──▶ /usr/bin/compositor (WASM)
                                      ── /dev/gui ioctls ──▶ Client Kernel (gui_bridge.rs)
                                                               ── Worker RPC ──▶ HostPresentationAdapter (DOM)
```

- **Protocol & authority**: `crates/gui-proto` (`SurfaceId`, `SurfaceSpec`, `SurfaceKind`, `Portal`, bundle hashing) and `/usr/bin/compositor` (`crates/services/src/compositor.rs`, verifying `SO_PEERCRED` and owning geometry, z-order, focus, modal grab, and drag leases). `HostPresentationAdapter` (`web/gui/host-adapter.js`) renders `.surface` chrome using `translate3d` and bounded 60 FPS **`LocalLease`** drag/resize geometry committed back on release.
- **Surface kinds**:
  - **`SurfaceKind::Document`** (all **8** built-in apps): Hash-pinned HTML/CSS/JS bundle inside `<iframe sandbox="allow-scripts">` (`web/gui/document-frame.js`, opaque origin `null`, zero cookies/storage/DOM access), communicating via dual `MessagePort`s (`<= 4096 B` JSON chunks) plus kernel-pinned range reads (`window.gui.requestAssetRange`).
  - **`SurfaceKind::Pixel`**: Transferred `OffscreenCanvas` (`web/gui/pixel-surface.js`) and native `wgpu`/`Software2d` surfaces supporting both legacy solid-color clears (`os.gui_paint`) and negotiated `pixel-scene-v1` bounded 3D/2D render-command frames (`os.gui_submit`, max `256 KiB`/frame, max 2 frames in flight, generation-pinned `os.gui_resize`, host-owned WGSL pipelines with zero untrusted shader injection, and automatic `Software2d` fallback on `device.lost`).
  - **`SurfaceKind::Host`**: Forbidden (`EPERM`) for ordinary apps; shell/greeter only.
- **Unified Portal IPC (`crates/gui-proto/src/portal.rs`, `web/gui/compat-bridge.js`, `web/app.js`)**:
  - Privileged browser actions require typed Portal messages checked against `SurfaceId`, capability flags, and trusted user activation (`e.isTrusted`).
  - `AccountPortalAction` allowlists same-origin control-plane paths (`/api/cloud/*`, `/api/volumes/members-keys`, `/api/volumes/<vol>/dek-requests*`) and executes sensitive PQC operations inside the kernel Worker so plaintext vault seeds never enter untrusted Settings iframes.
  - Reserved shortcuts (`Alt+F4`, `Alt+` `` ` ``, `Ctrl+Alt+Arrows`, `Ctrl+Alt+L`) and Light/Dark theme updates travel on `controlPort`.

## 2. Session Switching, Power Actions, & Soft-Reboot GUI Restart

- **Clean local bootstrap & `systemd-homed` switching**: Fresh local roots start root-only (`root` passwordless for local bootstrap; no `user:1000`). The Lock / Switch User greeter (`crates/frontend/src/greeter.rs`) reads `/etc/passwd` plus active `homed` accounts (`60001..=60513`); switching spawns `user-session@<uid>.service`, rotates the login session, clears one-time secret modals, and emits `gui-session-rebind` to relaunch apps under the unprivileged UID.
- **Ordered power actions**: Topbar system menu exposes **Reboot…**, **Reboot to Boot Menu** (`reboot --boot-menu`), and **Power Off** (`poweroff`), serialized through `system_power_action` for ordered PID 1 unmount/flush of `/` and `/boot` ESP plus vault zeroization. Clean `poweroff` displays `.system-poweroff-overlay` with **Power On** and **Boot Menu** buttons.
- **Stage 2 soft-reboot GUI restart**: On in-place `systemd-soft-reboot`, the kernel emits `system-soft-reboot` without reloading the tab; `compat-bridge.js` dispatches `os:soft-reboot` and runs `restartGraphicalAfterSoftReboot()` with exponential backoff (`50..500 ms`, `12 s` deadline) to reattach `/usr/bin/desktop-shell` and surfaces on the new root.

## 3. Built-in Applications (8 Native WASI Apps)

Supervised by `/usr/bin/compositor` and `/usr/bin/desktop-shell` with a Liquid Glass topbar, Quick Settings, and Dock:

| App | Binary | Highlights |
| --- | --- | --- |
| **Terminal** | `/usr/bin/terminal` + `/usr/bin/osh` | Multi-tab UNIX 98 PTY (`/dev/ptmx` → `/dev/pts/N`), starts in `$HOME`, new tabs inherit `cwd`, full POSIX job control (`Ctrl+C`/`Ctrl+Z`/`fg`/`bg`), console sharing. |
| **Files** | `/usr/bin/files` | Local & CloudFS browser, sidebar mounts, `Up`/`Home` toolbar, uploads, live `/api/events` inotify refresh. |
| **Mounts** | `/usr/bin/mounts` | 3-tab UI (**Mounts**, **Add / Connect**, **Sharing**): OPFS, Host Folder (with browser blocked-path guidance), opt-in **Local helper** toggle with copyable `os-local-helper` command, WebRTC Shared Folders, inline RO/RW remount, floating toasts. |
| **Editor** | `/usr/bin/editor` | CodeMirror 6 syntax highlighting, draft recovery, conflict detection, read-only guards. |
| **Preview** | `/usr/bin/preview` | Images, audio, video, Markdown, `*.slides.md`, range-pull PDFs, scroll persistence across close/reopen. |
| **Settings** | `/usr/bin/settings` | 6 tabs (`web/gui/settings/`): **Accounts & Cloud** (Sign in / Create Account, Cloud Storage Claims & Sysroots), **Security** (Recovery Key, rotation + spot-check, `pqcSudo`), **Cloud IAM** ([cloud-iam.md](cloud-iam.md)), **Image Catalog** (dual-signed DDI browser/import/publish), **Local User & System** (`/boot`, `/etc/fstab`, `/etc/crypttab`), and **Appearance & Dock** (`~/.config/os/settings.json` `0600`). |
| **Present** | `/usr/bin/present-app` (+ `present` CLI) | Collaborative slide/PDF presentation app over pure WebSocket control channels and `cloudfs` deck staging. |
| **System Monitor** | `/usr/bin/sysmon` | 5-tab live Varlink & cgroup v2 control-plane UI (**Overview**, **Services**, **Extensions & Updates**, **Storage & Homes**, **API / Varlink**) talking to all 8 `/run/systemd/io.systemd.*` sockets with `SO_PEERCRED` separation, live hierarchical CPU/memory/I/O stats, single-instance `/run/user/<uid>/sysmon.sock`, and `.varlink` / OpenAPI 3.1.0 inspection. |

## 4. Greeter, Stage 0 Menu, & Recovery Key Spot-Check

- **Stage 0 Boot Menu (`web/stage0-menu.js`)**: Theme-synced (`os-theme`), pausable countdown, Cloud `/boot` ESP toggle, boot-attempt/rollback badges, Factory Reset modal, and Stage 1 `crypttab` passphrase prompt (details in [boot-and-roadmap.md](boot-and-roadmap.md)).
- **`/login.html` Greeter (`crates/frontend/src/greeter.rs`, `web/greeter.js`)**: Liquid Glass header with theme toggle, `Desktop | Shell` switcher (`/` vs `/shell.html`), and clear separation between zero-network **Local / Offline** boot and opt-in **Cloud Sign-In** / **Create Account** (gated by `REGISTRATION_MODE`).
- **Recovery Key 2-Group Spot-Check (`web/pqc-bootstrap-modal.js`)**: Pure-PQC registration and key rotation display the 256-bit recovery key strictly client-side with a self-contained printable HTML Emergency Kit (`default-src 'none'` CSP) and require passing a **2-group spot-check** before continuing. `dismissOneTimeSecretDialogs()` immediately scrubs secret modals and revokes blob URLs on switch, lock, logout, or poweroff.

## 5. Pure WebSocket Channels & Live Present

`/dev/present` and R2 WebSocket blob caching are permanently retired. Control sync and asset bytes are strictly separated:
1. **Control Channels (`/run/ws.sock` → `/api/ws/channels`)**: Defined in `crates/abi/src/ws_ctl.rs`, `crates/client-kernel/src/ws_bridge.rs`, `web/kernel/ws-host.js`, and `crates/worker/src/ws_channels.rs`. Carries small control frames (`<= 64 KiB`: slide index, follow/free-browse, control requests, room end) enforcing `public`/`authenticated`/`private`/writer ACLs and peer revocation.
2. **CloudFS Deck Staging (`/srv/present` → `/mnt/public`)**: `/usr/bin/present-app` stages `.slides.md`, Markdown, or `.pdf` decks once into an attached writable `cloudfs` claim (`/mnt/sysroots/<org>/<ns>/<slug>/srv/present/<room>/` or `/mnt/cloud/srv/present/<room>/`) with room-matched ACLs. Viewers range-read from their mounted `cloudfs` claim or read-only `/mnt/public/present/...` (`PublicSrvFs`) without forcing re-uploads.
3. **Present UX (`web/gui/present/`)**: Single **Request Control / Cancel Request** toggle, **Free Browse** vs **Follow Presenter**, **Speaker Notes** drawer, 2D slide navigation, theme propagation, and live lobby discovery.

## 6. Native Linux Windowing (`crates/os-native-gui`)

`os-native-gui` renders the exact same `/usr/bin/compositor`, `/usr/bin/desktop-shell`, and 8 WASI apps natively on Linux Wayland/X11 without browser dependencies, while headless `crates/os-native` remains strictly zero-GUI-deps (`compile_error!` on `wasm32`, enforced by `scripts/conformance/check-browser.mjs`):

- **Kernel parity (`crates/os-native/src/gui_host.rs`, `kernel_actor.rs`)**: Full 14-ioctl `/dev/display` & `/dev/input` support, Wasmtime `os.gui_{dispatch,paint,resize,submit}` imports (generation-pinned resize + bounded `pixel-scene-v1` submission), and a pluggable `NativeGuiEvent` channel.
- **Shared scene renderer & standalone `winit` demo (`crates/os-native-gui/src/renderer/`, `bin/shader_demo.rs`)**: Window-agnostic `raw-window-handle` `wgpu 31` 3D WGSL + 2D HUD renderer with offscreen readback and deterministic CPU `Software2d` Z-buffer fallback, shared between production `tao`+`wry` `os-native-gui` and the optional native-only `os-shader-demo` binary (`--features winit-demo`, supporting interactive orbit/mode/backend toggles and `--headless-frames` PPM/RGBA verification).
- **Dual windowing modes (`--mode desktop` | `--mode rootless`)**:
  - **`desktop` (default)**: Single native `tao` window hosting the Liquid Glass shell (`os-shell://desktop-<nonce>/`), SHA-384-pinned opaque-origin `srcdoc` iframes for Document apps, `LocalLease` 60 FPS drag/resize & snap zones, reserved shortcuts (`Ctrl+Alt+L`), modal `greeter.service` + ML-DSA-87 `systemd-homed` (`60001..=60513`) user switching, ordered power actions, and bounded Stage 2 `systemd-soft-reboot` graphical restart.
  - **`rootless`**: Each OS `SurfaceRole::Window` opens as an independent native Wayland/X11 window — per-surface incognito `os-surface://` WebKitGTK (`wry`) views for `Document` apps (strict CSP + navigation firewall) and `wgpu` + `softbuffer` `Software2d` fallback for `Pixel` surfaces.
- **Native Linux Portals & Preview Engine (`portal.rs`, `preview_host.rs`, `os-native/src/host_dir_fs.rs`)**:
  - **Host folders (`MountConsentAction::PickHostFolder`)**: Native directory chooser registers canonicalized `NativeHostTree` sources on `MountHostServer` (`/run/mount/host.sock`), mounted by `mountd` as `HostFs` with `O_NOFOLLOW` symlink-escape containment and zero browser folder-picker restrictions.
  - **File picker & export**: `PickFile` stages chosen files (`0600`) under `/run/gui/pick-*` for compositor `ARM_PICK` + `SCM_RIGHTS` delivery; `ExportFile` (inline or kernel-pinned `<= 128 MiB`) sanitizes filenames and writes atomically (`0600`).
  - **Clipboard, notifications, fullscreen, & preferences**: Wayland (`wl-copy`/`wl-paste`) and X11 (`xclip`/`xsel`) clipboard with in-process fallback, `notify-send` + shell toasts, borderless native fullscreen (`SetFullscreen`), and atomic `~/.config/os/settings.json` (`0600`).
  - **Offline `AccountPortal` & `os-preview` compute**: Enforces `valid_cloud_api_method` / `valid_cloud_api_path`, reports honest local CowFS/POSIX identity offline without leaking vault secrets, and runs `hayro` PDF rendering (`pdf-frame` RGBA delivery), `flate2`/`tar`/`zip` archive listing, `merman` Mermaid SVG diagrams, and `arborium` (`os-preview-language` / `os-preview`) syntax highlighting locally.
