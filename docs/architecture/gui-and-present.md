# GUI, Desktop Apps, Stage 0 Menu, Greeter, & Live Present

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

### Unified Portal IPC (`AccountPortal`, `Mounts`, `Desktop`) & Security
- Privileged browser actions go through typed **Portal** messages (`crates/gui-proto/src/portal.rs`, bridged in `web/gui/compat-bridge.js` and `web/app.js`) authorized by `SurfaceId`, capability flags, and trusted user activation (`e.isTrusted`).
- **`AccountPortalAction`** strictly allowlists same-origin control-plane paths (`/api/cloud/*`, `/api/volumes/members-keys`, `/api/volumes/<vol>/dek-requests*` via `valid_cloud_api_path`) and executes sensitive PQC operations inside the kernel Worker (`CloudSignIn`, `CloudRegister`, `CloudSignOut`, `CloudSudo`, `CreateSaKey`/`FinalizeSaKey`, `GeneratePublisherKey`, `RewrapPublisherKey`, `PublishCatalogDdi`, `VerifyCatalog`, `ApproveDekRequest`, `RotateVolumeDek`, `VaultAction`) so plaintext secrets never enter untrusted Settings iframes.
- Reserved compositor shortcuts (`Alt+F4`, `Alt+` `` ` ``, `Ctrl+Alt+Arrows`, `Ctrl+Alt+L`) and live Light/Dark theme propagation travel on the dedicated `controlPort`.

---

## 2. Clean Fresh Local OS, Power Actions, & Stage 2 Soft-Reboot GUI Restart

- **Clean Fresh Local OS & Unprivileged Desktop under `systemd-homed`**:
  - Fresh local `os-cowfs` roots seed a clean root-only `/etc/{passwd,group,shadow,sudoers}` with **no pre-seeded `user:1000`** (`crates/kernel/src/accounts.rs`); `root` starts passwordless (`root::0:0:99999:7:::`) strictly for trusted local TTY/seat bootstrap.
  - Unprivileged human desktop accounts (`60001..=60513`) are created and activated via `systemd-homed` (`homectl`) and projected read-only into `/run/systemd/userdb/{passwd,group}`.
  - The in-session Lock / Switch User greeter (`crates/frontend/src/greeter.rs`, `crates/client-kernel/src/gui_bridge.rs`) reads both `/etc/passwd` and active `homed` accounts (`local_lock_status_with_homed`). Switching to an active `homed` account via `gui_greeter_switch_user` spawns `user-session@<uid>.service`, rotates the kernel login session, dismisses any displayed one-time secret modals, and emits `gui-session-rebind` (`web/gui/compat-bridge.js`) to relaunch desktop apps under the unprivileged `homed` UID.
- **Ordered Power Actions (`poweroff`, `reboot`, `reboot-boot-menu`)**:
  - Topbar system menu (`crates/frontend/src/lib.rs`, `crates/frontend/src/desktop.rs`) exposes **Reboot…** (`reboot`), **Reboot to Boot Menu** (`reboot-boot-menu`, equivalent to `reboot --boot-menu`), and **Power Off** (`poweroff`), serialized through `system_power_action` (`web/gui/compat-bridge.js`, `web/kernel/client.js`).
  - Each action drives ordered PID 1 shutdown, clean unmount, and durable flush/close of both `/` and `/boot` ESP, while immediately dismissing secret dialogs and zeroizing volatile Worker vault custody on `poweroff`.
  - Clean `poweroff` emits `system-poweroff` and presents the `.system-poweroff-overlay` modal (`crates/frontend/src/lib.rs`) with explicit **Power On** and **Boot Menu** recovery buttons.
- **Stage 2 Soft-Reboot GUI Session Restart (`web/gui/compat-bridge.js`)**:
  - When PID 1 executes an in-place Stage 2 `systemd-soft-reboot` (`systemctl soft-reboot` / `updatectl update --soft-reboot`), the kernel emits `system-soft-reboot` without reloading the browser tab.
  - `compat-bridge.js` dispatches `window` event `os:soft-reboot` and runs `restartGraphicalAfterSoftReboot()` with bounded exponential-backoff retries (`50..500 ms` up to a `12 s` deadline) across transient socket-cutover errors (`ECONNRESET`/`ENOENT`/`ECONNREFUSED`/`EAGAIN`/`EPIPE`), reattaching `/usr/bin/desktop-shell` and desktop surfaces seamlessly on the new immutable root.

---

## 3. Built-in Applications (7 Native WASI Apps)

Supervised by `/usr/bin/compositor` and `/usr/bin/desktop-shell` with a Liquid Glass GNOME-style topbar, Quick Settings, and Dock:

| App | Binary | Highlights |
| --- | --- | --- |
| **Terminal** | `/usr/bin/terminal` + `/usr/bin/osh` | Multi-tab UNIX 98 PTY (`/dev/ptmx` → `/dev/pts/N`), starts in the active user's `$HOME` (`/root` on initial local bootstrap, `/home/<user>` under `systemd-homed`), new tabs inherit active tab `cwd`, full POSIX job control (`Ctrl+C`/`Ctrl+Z`/`fg`/`bg`), console sharing. |
| **Files** | `/usr/bin/files` | Local & CloudFS browser, sidebar mounts, parent (`Up`) & `Home` toolbar buttons, uploads, live CloudFS inotify refresh via `/api/events`. |
| **Mounts** | `/usr/bin/mounts` | 3-tab Liquid Glass UI (**Mounts**, **Add / Connect**, **Sharing**), OPFS / Host Folder / `os-local-helper` / WebRTC Shared Folder flows, inline RO/RW remount, floating toasts. |
| **Editor** | `/usr/bin/editor` | CodeMirror 6 syntax-highlighted editor, draft recovery, conflict detection, read-only guards. |
| **Preview** | `/usr/bin/preview` | Images, audio, video, Markdown, `*.slides.md` decks, PDFs (range-pull streaming), debounced scroll-position persistence across titlebar Close & reopen. |
| **Settings** | `/usr/bin/settings` | 6 tabs (`web/gui/settings/`): **Accounts & Cloud** (Sign in / Create Account, Cloud Storage Claims & Sysroots, Local OS Identity), **Security** (Recovery Key backup status, verification, key rotation + 2-group spot-check, `pqcSudo`), **Cloud IAM** (orgs & personal workspace lifecycle, invite inbox, direct invites, revocable invite links, discoverable orgs & join requests, dual Publisher Keys, Pinned Publisher Keys, Volume DEK requests & approved-only rotation, Policy Troubleshooter, Allow/Deny/Tags/SAs/OIDC/Audit), **Image Catalog** (Catalog Browser UI: `.tar`/`.tar.gz` import & dual-sign v4 publish, scope/kind filter, independent trust verification, claim, revoke), **Local User & System** (`/boot` BLS loader/entries/timeout/cmdline, `/etc/fstab`, `/etc/crypttab`), and **Appearance & Dock** (Light/Dark theme, Dock auto-hide, fullscreen; persisted to `~/.config/os/settings.json` `0600` & live-synced with Quick Settings). |
| **Present** | `/usr/bin/present-app` (+ `present` CLI) | Standalone collaborative slide/PDF presentation app backed by pure WebSocket control channels and CloudFS staging. |

---

## 4. Stage 0 Boot Menu Polish, `/login.html` Greeter, & Pure-PQC Create Account / Recovery Key Spot-Check

- **Stage 0 Boot Menu (`web/stage0-menu.js`, `/` & `/console.html`)**:
  - **Theme & countdown polish**: Light/Dark theme toggle persisted in `localStorage['os-theme']` and propagated to Desktop/Shell (`os:theme`), plus an accessible pausable auto-boot countdown bar (`Pause` button or any key/click).
  - **Cloud `/boot` ESP toggle**: signed-in users can attach a Cloud `/boot` ESP (`cloudEspTenant`, `cloudEspVolumeId`, optional SHA-384 `cloudEspExpectedPublicRoot`), displaying source-qualified `local:` and `cloud:` entries side by side without cross-source collisions.
  - **Boot-attempt & rollback badges (`formatBootAttemptBadge`)**: renders per-entry `Good`, `Bad`, `Tries: N/3`, and `Blocked (< min_release_seq)` status pills from per-install `boot_state` and out-of-`/var` `security_state`.
  - **Factory Reset confirmation modal**: requires exact confirmation string `FACTORY-RESET` (`STAGE0_FACTORY_RESET_CONFIRM`), supporting local `/var` or local + Cloud `/var` reset while preserving out-of-`/var` anti-rollback security floors.
  - **Interactive Stage 1 `crypttab` passphrase prompt**: renders the `stage1-crypttab-prompt` dialog (`web/console-window.js`) strictly after `LockedBootPolicy` is finalized.
- **Liquid Glass `/login.html` Greeter (`crates/frontend/src/greeter.rs`, `web/greeter.js`, `web/style.css`)**:
  - Clean Liquid Glass header with OS emblem, Light/Dark theme toggle, and `Desktop | Shell` target switcher (`/` vs `/shell.html`).
  - Clear separation between **Local / Offline** entry (zero network) and explicit **Cloud Sign-In** / **Create Account** (`ServiceAuth v2`, gated by server `REGISTRATION_MODE`).
- **Pure-PQC Create Account & Mandatory 2-Group Recovery Key Spot-Check (`web/pqc-bootstrap-modal.js`, `web/pqc-auth-client.js`)**:
  - On Pure-PQC Cloud registration or identity/recovery key rotation, displays the one-time 256-bit recovery key strictly client-side (never transmitted to the server), provides copy and a 100% self-contained zero-network printable HTML **Emergency Kit** (`buildEmergencyKitHtml` with strict `default-src 'none'` CSP), and enforces a mandatory **2-group spot-check** (`pickSpotCheckIndices` / `verifyRecoveryKeySpotCheck`) before allowing the user to dismiss and continue.
  - `dismissOneTimeSecretDialogs()` immediately clears DOM text/inputs, revokes blob URLs, and closes any displayed recovery or SA private key modal on account switch, lock, logout, or poweroff.

---

## 5. Pure WebSocket Control Channels & Live Present

`/dev/present` and R2 WebSocket blob caching are permanently retired. Presentations cleanly separate **control synchronization** from **asset delivery**:

1. **Pure WebSocket Control Channels (`/run/ws.sock` → `/api/ws/channels`)**:
   - Defined in `crates/abi/src/ws_ctl.rs`, `crates/posix/src/ws.rs`, `crates/client-kernel/src/ws_bridge.rs`, `web/kernel/ws-host.js`, and `crates/worker/src/ws_channels.rs`.
   - Carries only small control frames (`<= 64 KiB`: slide index, follow/free-browse state, request/grant/revoke presenter control, room end). Enforces channel access matrices (`public`, `authenticated`, `private`, explicit writers) and connected-peer revocation.
2. **CloudFS Asset Staging (`/srv/present` → `/mnt/public`)**:
   - When presenting a deck (`.slides.md`, Markdown, or multi-megabyte `.pdf`), `/usr/bin/present-app` stages the file once on CloudFS under `/srv/present/<room>/` with room-matched ACLs (`public` world-readable, `authenticated` `gid 100` `users`, `private` owner + co-hosts).
   - Viewers fetch slide/PDF bytes on demand from CloudFS (`/mnt/cloud/srv/present/...`) or read-only `/mnt/public/present/...` (`PublicSrvFs`) via HTTP range reads — joining viewers never force the presenter to re-upload the deck.
3. **Present App UX (`web/gui/present/`)**:
   - Unified single toggle button for **Request Control / Cancel Request**, independent **Free Browse** vs **Follow Presenter** sync mode, **Speaker Notes** drawer, 2D vertical/horizontal slide navigation, Light/Dark theme propagation with readable button hover contrast, and live lobby room discovery.
