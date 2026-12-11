//! Browser-native HostFS, Mounts UI, Mount/Export Service, WebRTC Shared Mounts,
//! Local WASM Execution, and Cloud Sync E2E suites.
//!
//! Covers genuinely browser-only & live-Wrangler behaviors ported from:
//! - `tests/hostfs.spec.js`
//! - `tests/mount-manager.spec.js`
//! - `tests/mount-service.spec.js`
//! - `tests/mounts-process.spec.js`
//! - `tests/export-service.spec.js`
//! - `tests/shared-mounts.spec.js`
//! - `tests/local-execution.spec.js`
//! - `tests/sync.spec.js`

use super::SuiteContext;
use super::common::{
    ExecOpts, NamedCloudfsClaim, POLL, READY, api_cloudfs_mkdirp, api_cloudfs_put,
    api_create_personal_cloudfs_claim, api_delete_cloudfs_claim, api_register_user,
    attach_cloudfs_claim, cloud_sign_in, exec_cmd, exec_cmd_ok, exec_sh, files_frame, mounts_frame,
    no_exceptions, page_call, page_errno, page_get_text, page_sys, run_terminal, terminal_frame,
    unique_suffix, wait_for_desktop_ready, wait_visible,
};
use super::suites::Suite;
use crate::cdp::server::StaticServer;
use crate::cdp::{
    Browser, BrowserConfig, CdpError, HttpClient, OpaqueFrame, Page, Result, WsClient, WsFrame,
    write_directory_permissions_prefs,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use std::fs::{self, DirBuilder};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

pub fn suites() -> Vec<Suite> {
    vec![
        Suite {
            name: "hostfs-browser-locks",
            run: hostfs_browser_locks,
        },
        Suite {
            name: "mounts-manager-ui",
            run: mounts_manager_ui,
        },
        Suite {
            name: "shared-mounts-webrtc",
            run: shared_mounts_webrtc,
        },
        Suite {
            name: "local-exec-sync",
            run: local_exec_sync,
        },
    ]
}

const HOSTFS_SOURCE_MODULES: &[&str] = &[
    "web/release.js",
    "web/kernel/workspace.js",
    "web/kernel/workspaces.js",
    "web/kernel/fs-store.js",
    "web/kernel/protocol.js",
    "web/mount-api.js",
    "web/mount-transport.js",
    "web/pqc-tunnel-client.js",
    "web/kernel/local-mounts.js",
    "web/kernel/local-transform.js",
    "web/kernel/transform.js",
    "web/kernel/asyncify.js",
    "web/kernel/memory.js",
    "web/kernel/image.js",
    "web/kernel/loader.js",
    "web/kernel/native-mount.js",
    "web/wasi/fork.js",
];

/// RAII temporary directory (small test fixtures & Chromium user-data-dir; never Rust build output).
struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Result<Self> {
        loop {
            let path = std::env::temp_dir().join(format!("{prefix}-{}", unique_suffix()));
            match DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => return Ok(Self(path)),
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(CdpError::Io(err)),
            }
        }
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn assert_eq_val<T: PartialEq + std::fmt::Debug>(actual: &T, expected: &T, label: &str) -> Result<()> {
    if actual != expected {
        return Err(CdpError::Message(format!(
            "{label}: expected {expected:?}, got {actual:?}"
        )));
    }
    Ok(())
}

fn assert_true(cond: bool, msg: impl Into<String>) -> Result<()> {
    if !cond {
        return Err(CdpError::Message(msg.into()));
    }
    Ok(())
}

fn encode_uleb128(mut n: usize, out: &mut Vec<u8>) {
    loop {
        let mut byte = (n & 0x7f) as u8;
        n >>= 7;
        if n != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if n == 0 {
            break;
        }
    }
}

fn wasm_section(id: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(6 + body.len());
    out.push(id);
    encode_uleb128(body.len(), &mut out);
    out.extend_from_slice(body);
    out
}

/// Minimal valid WASI preview1 module whose `_start` is a no-op (exits 0).
fn build_wasi_noop_wasm() -> Vec<u8> {
    let mut bytes = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
    // Type section: type 0 = () -> ()
    bytes.extend_from_slice(&wasm_section(1, &[1, 0x60, 0, 0]));
    // Function section: 1 func of type 0
    bytes.extend_from_slice(&wasm_section(3, &[1, 0]));
    // Memory section: 1 memory, min 1 page
    bytes.extend_from_slice(&wasm_section(5, &[1, 0x00, 1]));
    // Export section: "memory" (mem 0), "_start" (func 0)
    let mut exp = vec![2, 6];
    exp.extend_from_slice(b"memory");
    exp.extend_from_slice(&[0x02, 0, 6]);
    exp.extend_from_slice(b"_start");
    exp.extend_from_slice(&[0x00, 0]);
    bytes.extend_from_slice(&wasm_section(7, &exp));
    // Code section: 1 body = 0 locals, end
    bytes.extend_from_slice(&wasm_section(10, &[1, 2, 0, 0x0b]));
    bytes
}

/// Minimal valid WASI preview1 module whose `_start` writes `word` to stdout (fd 1) via `fd_write`.
fn build_wasi_hello_wasm(word: &str) -> Vec<u8> {
    let data = word.as_bytes();
    let mut bytes = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
    // Type section: type 0 = (i32, i32, i32, i32) -> (i32), type 1 = () -> ()
    bytes.extend_from_slice(&wasm_section(
        1,
        &[2, 0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f, 0x60, 0, 0],
    ));
    // Import section: wasi_snapshot_preview1.fd_write : func type 0
    let mut imp = vec![1, 22];
    imp.extend_from_slice(b"wasi_snapshot_preview1");
    imp.push(8);
    imp.extend_from_slice(b"fd_write");
    imp.extend_from_slice(&[0x00, 0]);
    bytes.extend_from_slice(&wasm_section(2, &imp));
    // Function section: 1 func of type 1 (func idx 1)
    bytes.extend_from_slice(&wasm_section(3, &[1, 1]));
    // Memory section: 1 memory, min 1 page
    bytes.extend_from_slice(&wasm_section(5, &[1, 0x00, 1]));
    // Export section: "memory" (mem 0), "_start" (func 1)
    let mut exp = vec![2, 6];
    exp.extend_from_slice(b"memory");
    exp.extend_from_slice(&[0x02, 0, 6]);
    exp.extend_from_slice(b"_start");
    exp.extend_from_slice(&[0x00, 1]);
    bytes.extend_from_slice(&wasm_section(7, &exp));
    // Code section: store iov { ptr=32, len=data.len() } at addr 0, call fd_write(1, 0, 1, 8), drop, end
    let mut body = vec![
        0x00, // 0 local declarations
        0x41, 0x00, // i32.const 0
        0x41, 0x20, // i32.const 32
        0x36, 0x02, 0x00, // i32.store align=2 offset=0
        0x41, 0x04, // i32.const 4
        0x41, // i32.const data.len()
    ];
    encode_uleb128(data.len(), &mut body);
    body.extend_from_slice(&[
        0x36, 0x02, 0x00, // i32.store align=2 offset=0
        0x41, 0x01, // fd = 1 (stdout)
        0x41, 0x00, // iovs = 0
        0x41, 0x01, // iovs_len = 1
        0x41, 0x08, // nwritten = 8
        0x10, 0x00, // call 0 (fd_write)
        0x1a, // drop
        0x0b, // end
    ]);
    let mut code = vec![1];
    encode_uleb128(body.len(), &mut code);
    code.extend_from_slice(&body);
    bytes.extend_from_slice(&wasm_section(10, &code));
    // Data section: 1 active segment at mem 0, offset 32
    let mut dsec = vec![1, 0x00, 0x41, 0x20, 0x0b];
    encode_uleb128(data.len(), &mut dsec);
    dsec.extend_from_slice(data);
    bytes.extend_from_slice(&wasm_section(11, &dsec));
    bytes
}

fn load_dist_asset(ctx: &SuiteContext<'_>, rel: &str) -> Result<Vec<u8>> {
    let disk = ctx.dist_dir.join(rel);
    if disk.is_file() {
        return Ok(fs::read(disk)?);
    }
    let mut http = ctx.http_client()?;
    let resp = http.get(&format!("/{rel}"), &[])?;
    if !resp.ok() {
        return Err(CdpError::Message(format!(
            "failed to fetch /{rel} from {}: HTTP {}",
            ctx.base_url,
            resp.status()
        )));
    }
    Ok(resp.body)
}

fn wait_for_user_services(page: &Page<'_>) -> Result<u64> {
    let creds = page_call(page, json!("getcreds"), false)?;
    let uid = creds["uid"]
        .as_u64()
        .ok_or_else(|| CdpError::Message(format!("getcreds missing uid: {creds}")))?;
    // Phase 4 root-only fresh boot (`uid == 0`): no `user-session@0.service`; system
    // `mountd.service` and `exportd.service` bind `/run/{mount,export}/control.sock`.
    let paths: Vec<String> = if uid == 0 {
        vec![
            "/run/mount/control.sock".into(),
            "/run/export/control.sock".into(),
        ]
    } else {
        vec![
            "/run/mount/control.sock".into(),
            format!("/run/user/{uid}/mount.sock"),
            format!("/run/user/{uid}/export.sock"),
        ]
    };
    let expected_len = paths.len();
    let calls: Vec<Value> = paths
        .iter()
        .map(|path| json!({"stat": {"path": path}}))
        .collect();
    let body = json!({ "calls": calls, "sudo": false }).to_string();
    let pred = format!(
        r#"fetch('/api/sys', {{ method: 'POST', headers: {{ 'Content-Type': 'application/json' }}, body: {} }})
            .then(r => r.json())
            .then(j => Array.isArray(j.results) && j.results.length === {expected_len} && j.results.every(r => (r.ok?.mode & 0o170000) === 0o140000))"#,
        json!(body)
    );
    page.wait_for(READY, POLL, &pred)?;
    Ok(uid)
}

fn focus_surface(page: &Page<'_>, app_id: &str) -> Result<()> {
    let label = match app_id {
        "terminal" => "Terminal",
        "files" => "Files",
        "mounts" => "Mounts",
        other => other,
    };
    let dock_sel = format!(r#"nav.dock button.dock-item[aria-label="{label}"]"#);
    let title_sel = format!(r#".surface[data-app-id="{app_id}"] > .titlebar .title"#);
    let state_js = format!(
        r#"(() => {{
            const s = document.querySelector('.surface[data-app-id=' + {app} + ']');
            const d = document.querySelector({dock});
            const t = document.querySelector({title});
            let titleTopmost = false;
            if (s && !s.hidden && t) {{
                const r = t.getBoundingClientRect();
                if (r.width > 0 && r.height > 0) {{
                    const hit = document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2);
                    titleTopmost = Boolean(hit && s.contains(hit));
                }}
            }}
            const active = document.querySelector('.surface[data-focused="true"]')?.dataset.appId ?? null;
            return {{
                exists: Boolean(s),
                focused: s?.dataset.focused === 'true',
                hidden: Boolean(s?.hidden),
                dockExists: Boolean(d),
                dockPressed: d?.getAttribute('aria-pressed') ?? null,
                titleTopmost,
                activeApp: active,
            }};
        }})()"#,
        app = json!(app_id),
        dock = json!(dock_sel),
        title = json!(title_sel),
    );
    let focused_pred = format!(
        r#"(() => {{
            const s = document.querySelector('.surface[data-app-id=' + {app} + ']');
            return Boolean(s && !s.hidden && s.dataset.focused === 'true');
        }})()"#,
        app = json!(app_id),
    );
    let started = Instant::now();
    let mut attempt = 0u32;
    while started.elapsed() < READY {
        let st = page.evaluate(&state_js)?;
        if st["focused"].as_bool() == Some(true) && st["hidden"].as_bool() == Some(false) {
            return Ok(());
        }
        let hidden = st["hidden"].as_bool() == Some(true);
        let dock_exists = st["dockExists"].as_bool() == Some(true);
        let dock_pressed = st["dockPressed"].as_str() == Some("true");
        let title_topmost = st["titleTopmost"].as_bool() == Some(true);
        if hidden {
            // Minimized window: clicking the dock button dispatches `ShellAction::Restore`.
            if dock_exists {
                let _ = page.click_selector(&dock_sel);
            }
        } else if title_topmost {
            // Unobstructed titlebar click focuses idempotently without toggling minimize.
            let _ = page.click_selector(&title_sel);
        } else if attempt.is_multiple_of(2) {
            // Idempotent `focus_request` avoids the `ToggleApp` race where clicking the dock
            // button immediately after `window.os.localMounts()` sends `Focus` causes
            // `desktop_shell` (`win.focused == true`) to minimize the window (`#1179`).
            let _ = page.evaluate(&format!("window.osDesktop?.focusApp?.({})", json!(app_id)));
        } else if dock_exists && !dock_pressed {
            let _ = page.click_selector(&dock_sel);
        } else {
            let _ = page.evaluate(&format!("window.osDesktop?.focusApp?.({})", json!(app_id)));
        }
        attempt = attempt.wrapping_add(1);
        let step_wait = Duration::from_secs(2).min(READY.saturating_sub(started.elapsed()));
        if !step_wait.is_zero() && page.wait_for(step_wait, POLL, &focused_pred).is_ok() {
            return Ok(());
        }
    }
    let final_state = page
        .evaluate(&state_js)
        .unwrap_or_else(|e| json!({ "evalError": e.to_string() }));
    Err(CdpError::Timeout(format!(
        "focus_surface({app_id:?}) timed out after {READY:?}; state={final_state}"
    )))
}

fn run_terminal_focused(page: &Page<'_>, command: &str, wait: bool) -> Result<()> {
    focus_surface(page, "terminal")?;
    let term = terminal_frame(page)?;
    term.click_selector("#term-input")?;
    run_terminal(page, command, wait)
}

fn click_frame_button(page: &Page<'_>, frame: &OpaqueFrame<'_>, label: &str) -> Result<()> {
    let pred = format!(
        r#"(() => [...document.querySelectorAll('button')].some(b =>
            !b.disabled && b.checkVisibility({{checkVisibilityCSS:true, checkOpacity:true}}) &&
            (b.innerText || b.textContent || '').trim() === {}
        ))()"#,
        json!(label)
    );
    frame.wait_for(READY, POLL, &pred)?;
    let pt = frame.evaluate(&format!(
        r#"(() => {{
            const b = [...document.querySelectorAll('button')].find(el =>
                !el.disabled && el.checkVisibility({{checkVisibilityCSS:true, checkOpacity:true}}) &&
                (el.innerText || el.textContent || '').trim() === {}
            );
            if (!b) throw new Error('missing button ' + {});
            b.scrollIntoView({{block:'nearest', inline:'nearest', behavior:'instant'}});
            const r = b.getBoundingClientRect();
            return {{ x: r.left + r.width / 2, y: r.top + r.height / 2 }};
        }})()"#,
        json!(label),
        json!(label)
    ))?;
    let (Some(fx), Some(fy)) = (pt["x"].as_f64(), pt["y"].as_f64()) else {
        return Err(CdpError::Message(format!(
            "invalid button coordinates for {label}: {pt}"
        )));
    };
    let (vx, vy) = frame.viewport_point(fx, fy)?;
    page.click_point(vx, vy)
}

fn set_frame_checkbox(
    page: &Page<'_>,
    frame: &OpaqueFrame<'_>,
    selector: &str,
    checked: bool,
) -> Result<()> {
    let current = frame
        .evaluate(&format!(
            r#"(() => {{
                const el = document.querySelector({});
                if (!el) throw new Error('missing checkbox ' + {});
                if (el.disabled) throw new Error('checkbox disabled ' + {});
                return Boolean(el.checked);
            }})()"#,
            json!(selector),
            json!(selector),
            json!(selector)
        ))?
        .as_bool()
        .unwrap_or(false);
    if current != checked {
        frame.click_selector(selector)?;
        let _ = page;
        frame.wait_for(
            READY,
            POLL,
            &format!(
                "Boolean(document.querySelector({})?.checked) === {checked}",
                json!(selector)
            ),
        )?;
    }
    Ok(())
}

fn fill_frame_input(frame: &OpaqueFrame<'_>, selector: &str, value: &str) -> Result<()> {
    frame.click_selector(selector)?;
    frame.fill_input(selector, value)
}

fn dismiss_mounts_toast(frame: &OpaqueFrame<'_>) -> Result<()> {
    let visible = frame
        .evaluate("Boolean(document.querySelector('[data-toast]') && !document.querySelector('[data-toast]').hidden)")?
        .as_bool()
        .unwrap_or(false);
    if visible {
        let _ = frame.click_selector("[data-toast-close]");
        let _ = frame.wait_for(
            Duration::from_secs(3),
            POLL,
            "document.querySelector('[data-toast]')?.hidden !== false",
        );
    }
    Ok(())
}

fn open_mounts_pane<'p>(page: &'p Page<'_>, pane: &str) -> Result<OpaqueFrame<'p>> {
    page.evaluate_async(&format!("window.os.localMounts({})", json!(pane)))?;
    let frame = mounts_frame(page)?;
    // `window.os.localMounts()` already sends async `ShellAction::Focus` + `focus_request`;
    // wait briefly for the compositor chrome update before invoking `focus_surface` (`#1179`).
    let _ = page.wait_for(
        Duration::from_secs(2),
        POLL,
        r#"(() => { const s = document.querySelector('.surface[data-app-id="mounts"]'); return Boolean(s && !s.hidden && s.dataset.focused === 'true'); })()"#,
    );
    focus_surface(page, "mounts")?;
    dismiss_mounts_toast(&frame)?;
    match pane {
        "add" => {
            frame.click_selector(r#"[role="tab"][data-pane="add"]"#)?;
            frame.wait_for(
                READY,
                POLL,
                r#"document.querySelector('[role="tab"][data-pane="add"]')?.getAttribute('aria-selected') === 'true'"#,
            )?;
        }
        "connect" => {
            frame.click_selector(r#"[role="tab"][data-pane="add"]"#)?;
            frame.click_selector(r#"[data-add-mode="share"]"#)?;
            frame.wait_for(
                READY,
                POLL,
                r#"!document.querySelector('[data-shared-form]')?.hidden"#,
            )?;
        }
        "publish" => {
            frame.click_selector(r#"[role="tab"][data-pane="publish"]"#)?;
            frame.wait_for(
                READY,
                POLL,
                r#"document.querySelector('[role="tab"][data-pane="publish"]')?.getAttribute('aria-selected') === 'true'"#,
            )?;
        }
        "mounted" => {
            frame.click_selector(r#"[role="tab"][data-pane="mounted"]"#)?;
            frame.wait_for(
                READY,
                POLL,
                r#"document.querySelector('[role="tab"][data-pane="mounted"]')?.getAttribute('aria-selected') === 'true'"#,
            )?;
        }
        _ => {}
    }
    Ok(frame)
}

fn wait_selected_mount(frame: &OpaqueFrame<'_>, expected: &str, step: &str) -> Result<()> {
    let deadline = Instant::now() + READY;
    loop {
        let sel = frame
            .evaluate("(document.querySelector('[data-selected]')?.textContent || '').trim()")?
            .as_str()
            .unwrap_or_default()
            .to_owned();
        if sel == expected {
            return Ok(());
        }
        if Instant::now() >= deadline {
            let diag = frame
                .evaluate(
                    r#"({
                        selected: (document.querySelector('[data-selected]')?.textContent || '').trim(),
                        notice: (document.querySelector('.mount-notice')?.textContent || '').trim(),
                        noticeKind: document.querySelector('.mount-notice')?.dataset?.kind || '',
                        activeTab: document.querySelector('[role="tab"][aria-selected="true"]')?.dataset?.pane || '',
                        writable: Boolean(document.querySelector('[data-add-form] input[name="writable"]')?.checked),
                        userMounts: (document.querySelector('[data-user-mounts]')?.textContent || '').trim().slice(0, 200),
                    })"#,
                )
                .unwrap_or(Value::Null);
            return Err(CdpError::Message(format!(
                "{step}: timed out waiting for [data-selected] === {expected:?}; diag={diag}"
            )));
        }
        thread::sleep(POLL);
    }
}

fn mount_storage_via_ui(page: &Page<'_>, name: &str, writable: bool) -> Result<()> {
    let frame = open_mounts_pane(page, "add")?;
    frame.click_selector(r#"[data-add-mode="storage"]"#)?;
    fill_frame_input(&frame, r#"[data-add-form] input[name="name"]"#, name)?;
    set_frame_checkbox(page, &frame, r#"[data-add-form] input[name="writable"]"#, writable)?;
    click_frame_button(page, &frame, "Mount storage")?;
    let expected = format!("/mnt/local/{name}");
    let deadline = Instant::now() + READY;
    loop {
        let status = frame.evaluate(&format!(
            r#"(() => {{
                const sel = (document.querySelector('[data-selected]')?.textContent || '').trim();
                if (sel === {expected}) return {{ ok: true }};
                const toast = document.querySelector('.mount-notice');
                if (toast && !toast.hidden && toast.dataset.kind === 'error') {{
                    return {{ err: (toast.textContent || '').trim() }};
                }}
                return {{ pending: true }};
            }})()"#,
            expected = json!(expected)
        ))?;
        if status["ok"] == true {
            return Ok(());
        }
        if let Some(err) = status["err"].as_str() {
            return Err(CdpError::Message(format!(
                "Mount storage ({expected}) failed with toast: {err}"
            )));
        }
        if Instant::now() >= deadline {
            let diag = frame
                .evaluate(
                    r#"({
                        selected: (document.querySelector('[data-selected]')?.textContent || '').trim(),
                        nameVal: document.querySelector('[data-add-form] input[name="name"]')?.value || '',
                        toast: (document.querySelector('[data-toast]')?.textContent || '').trim(),
                        notice: (document.querySelector('.mount-notice')?.textContent || '').trim(),
                        activeTab: document.querySelector('[role="tab"][aria-selected="true"]')?.dataset?.pane || '',
                        userMounts: (document.querySelector('[data-user-mounts]')?.textContent || '').trim().slice(0, 200),
                    })"#,
                )
                .unwrap_or(Value::Null);
            return Err(CdpError::Message(format!(
                "timed out waiting for Mount storage {expected}; diag={diag}"
            )));
        }
        thread::sleep(POLL);
    }
}

fn find_process_pids(page: &Page<'_>, program: &str) -> Result<Vec<u64>> {
    let res = exec_cmd_ok(page, &["/usr/bin/ps"], ExecOpts::default())?;
    let mut pids = Vec::new();
    for line in res.stdout.lines() {
        let mut parts = line.split_whitespace();
        let (Some(pid_s), Some(_), Some(_), Some(cmd)) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        if (cmd == program || cmd.ends_with(&format!("/{program}")))
            && let Ok(pid) = pid_s.parse::<u64>()
        {
            pids.push(pid);
        }
    }
    Ok(pids)
}

fn mountctl_json(page: &Page<'_>, args: &[&str], sudo: bool) -> Result<Value> {
    let mut argv = vec!["/usr/bin/mountctl", "--json"];
    argv.extend_from_slice(args);
    let res = exec_cmd_ok(
        page,
        &argv,
        ExecOpts {
            cwd: Some("/"),
            sudo,
            ..ExecOpts::default()
        },
    )?;
    serde_json::from_str(&res.stdout).map_err(|e| {
        CdpError::Message(format!(
            "invalid mountctl JSON for {args:?}: {e} ({})",
            res.stdout
        ))
    })
}

fn browse_files<'p>(page: &'p Page<'_>, path: &str) -> Result<OpaqueFrame<'p>> {
    focus_surface(page, "files")?;
    let frame = files_frame(page)?;
    fill_frame_input(&frame, "input.location", path)?;
    frame.press_key("Enter", "Enter", 13)?;
    // Blurring resets the input to `currentCwd` until `renderState` arrives for `path`,
    // ensuring navigation (and its backend inotify watch) has completed before returning.
    frame.evaluate("document.querySelector('input.location')?.blur()")?;
    frame.wait_for(
        READY,
        POLL,
        &format!(
            "document.querySelector('input.location')?.value === {}",
            json!(path)
        ),
    )?;
    Ok(frame)
}

fn read_dir_names(dir: &Path) -> Result<Vec<String>> {
    let mut names = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        names.push(entry.file_name().to_string_lossy().into_owned());
    }
    names.sort();
    Ok(names)
}

// ============================================================================
// Suite 1: hostfs-browser-locks
// ============================================================================

const SETUP_HOSTFS_TAB_JS: &str = r#"(async () => {
    await wasm_bindgen('/client_kernel_bg.wasm');
    globalThis.wasm_bindgen = wasm_bindgen;
    const { prepareUserMount, CLIENT_PAGE_FD_BASE } = await import('/web/kernel/workspace.js');
    const OS_FD_ROOT = 0x7ffffffd;
    const decodeB64Bytes = data => {
        const bin = atob(data);
        const out = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
        return out;
    };
    const encodeB64Bytes = u8 => {
        let text = '';
        for (let i = 0; i < u8.length; i += 0x8000) {
            text += String.fromCharCode(...u8.subarray(i, i + 0x8000));
        }
        return btoa(text);
    };
    const errPayload = err => ({
        errno: err?.errno ?? 'EIO',
        detail: err?.detail ?? err?.message ?? String(err ?? 'EIO'),
    });

    class TestSession {
        constructor({ id, uid, gid = uid, groups = [gid] }) {
            this.id = id;
            this.identity = Object.freeze({ id, uid, gid, groups: Object.freeze([...groups]) });
            this.kernel = new wasm_bindgen.Kernel(`inst-${crypto.randomUUID()}`, `k-${crypto.randomUUID()}`);
            this.alive = true;
            this.cleanups = new Map();
            this.mounts = new Map();
            this._nextPid = 200;
            this.page = 200;
            this._spawnedPids = new Set([200]);
            this._ready = (async () => {
                await this.kernel.session_begin(id, uid, gid, new Uint32Array(groups));
                await this.kernel.proc_spawn_init(JSON.stringify({
                    pid: 200, ppid: 1, sessionId: id, uid, gid, groups, umask: 0o022, cwd: '/',
                }));
            })();
        }
        check() {
            if (!this.alive) throw Object.assign(new Error('workspace is closed'), { errno: 'ENODEV' });
        }
        scope() {
            return ++this._nextPid;
        }
        async _ensureScope(pid = this.page) {
            await this._ready;
            const p = typeof pid === 'number' ? pid : this.page;
            if (!this._spawnedPids.has(p)) {
                this._spawnedPids.add(p);
                await this.kernel.proc_spawn_init(JSON.stringify({
                    pid: p, ppid: 1, sessionId: this.id,
                    uid: this.identity.uid, gid: this.identity.gid, groups: [...this.identity.groups],
                    umask: 0o022, cwd: '/',
                }));
            }
            return p;
        }
        async mount(args) {
            await this._ready;
            this.check();
            const prepared = await prepareUserMount(args, this.identity);
            let summary;
            try {
                this.check();
                summary = await this.kernel.mount_user(this.id, JSON.stringify(prepared.spec), prepared.hostObj);
            } catch (err) {
                try { prepared.cleanup?.(); } catch {}
                throw err;
            }
            if (prepared.cleanup) this.cleanups.set(summary.path, prepared.cleanup);
            const fsId = summary.fsId;
            const rec = { ...summary, fsId, provider: { fsId }, active: true };
            this.mounts.set(summary.path, rec);
            return rec;
        }
        close() {
            if (!this.alive) return;
            this.alive = false;
            for (const fn of this.cleanups.values()) {
                try { fn?.(); } catch {}
            }
            this.cleanups.clear();
            this.mounts.clear();
            void this._ready.then(async () => {
                for (const pid of this._spawnedPids) {
                    await this.kernel.proc_exit(pid).catch(() => {});
                }
                await this.kernel.session_end(this.id).catch(() => {});
            });
        }
        async calls(calls, scope = this.page, _cloudFn = null, opts = {}) {
            await this._ready;
            this.check();
            const pid = await this._ensureScope(scope);
            const results = [];
            for (const c of calls) {
                const [key, val] = Object.entries(c)[0];
                try {
                    if (key === 'open') {
                        const prevUmask = opts.umask !== undefined ? this.kernel.proc_set_umask(pid, opts.umask) : null;
                        try {
                            const opened = await this.kernel.proc_openat(pid, OS_FD_ROOT, val.path, val.flags ?? 0, val.mode ?? 0o666, false);
                            results.push({ ok: { fd: opened.kfd, ...(opened.stat ?? {}) } });
                        } finally {
                            if (prevUmask !== null) this.kernel.proc_set_umask(pid, prevUmask);
                        }
                    } else if (key === 'close') {
                        await this.kernel.kfd_close(pid, val.fd);
                        results.push({ ok: null });
                    } else if (key === 'pread') {
                        if (typeof val.fd === 'number') {
                            const bytes = val.fd >= CLIENT_PAGE_FD_BASE
                                ? decodeB64Bytes(JSON.parse(await this.kernel.vfs_sys(this.id, JSON.stringify({ calls: [c], sudo: !!opts.sudo, umask: opts.umask }))).results[0].ok.data)
                                : await this.kernel.kfd_pread(pid, val.fd, val.count ?? 4096, BigInt(val.offset ?? 0));
                            results.push({ ok: { data: encodeB64Bytes(bytes) } });
                        } else {
                            const opened = await this.kernel.proc_openat(pid, OS_FD_ROOT, val.path, 0, 0, false);
                            try {
                                const bytes = await this.kernel.kfd_pread(pid, opened.kfd, val.count ?? 4096, BigInt(val.offset ?? 0));
                                results.push({ ok: { data: encodeB64Bytes(bytes) } });
                            } finally {
                                await this.kernel.kfd_close(pid, opened.kfd).catch(() => {});
                            }
                        }
                    } else if (key === 'pwrite') {
                        const bytes = decodeB64Bytes(val.data);
                        const written = val.fd >= CLIENT_PAGE_FD_BASE
                            ? await this.kernel.vfs_pwrite_chunk(this.id, val.fd, BigInt(val.offset ?? 0), bytes)
                            : await this.kernel.kfd_pwrite(pid, val.fd, bytes, BigInt(val.offset ?? 0));
                        results.push({ ok: typeof written === 'number' ? { written } : written });
                    } else if (key === 'fstat') {
                        const st = val.fd >= CLIENT_PAGE_FD_BASE
                            ? await this.kernel.vfs_fstat_fd(this.id, val.fd)
                            : await this.kernel.kfd_fstat(pid, val.fd);
                        results.push({ ok: st });
                    } else if (key === 'fsync') {
                        if (val.fd >= CLIENT_PAGE_FD_BASE) {
                            await this.kernel.vfs_fsync_fd(this.id, val.fd, !!val.data_only);
                        } else {
                            await this.kernel.kfd_fsync(pid, val.fd, !!val.data_only);
                        }
                        results.push({ ok: null });
                    } else if (key === 'try_lock') {
                        await this.kernel.kfd_lock(pid, val.fd, val.family, val.kind, BigInt(val.start ?? 0), val.end != null ? BigInt(val.end) : undefined, false);
                        results.push({ ok: null });
                    } else if (key === 'lock') {
                        await this.kernel.kfd_lock(pid, val.fd, val.family, val.kind, BigInt(val.start ?? 0), val.end != null ? BigInt(val.end) : undefined, true);
                        results.push({ ok: null });
                    } else if (key === 'unlock') {
                        await this.kernel.kfd_unlock(pid, val.fd, val.family, BigInt(val.start ?? 0), val.end != null ? BigInt(val.end) : undefined);
                        results.push({ ok: null });
                    } else if (key === 'test_lock') {
                        const res = await this.kernel.kfd_test_lock(pid, val.fd, val.kind, BigInt(val.start ?? 0), val.end != null ? BigInt(val.end) : undefined);
                        results.push({ ok: res });
                    } else {
                        const raw = await this.kernel.vfs_sys(
                            this.id,
                            JSON.stringify({ calls: [c], sudo: !!opts.sudo, umask: opts.umask }),
                        );
                        results.push(JSON.parse(raw).results[0]);
                    }
                } catch (err) {
                    results.push({ err: errPayload(err) });
                }
            }
            return results;
        }
    }

    Object.assign(globalThis, {
        Workspace: TestSession,
        b64: text => btoa(text),
        unb64: data => atob(data),
        aclB64: entries => btoa(JSON.stringify(entries)),
        callOne: async (ws, call, opts = {}) => {
            const [res] = await ws.calls([call], ws.scope, async () => [{ err: { errno: 'ENOENT' } }], opts);
            if (res.err) {
                const err = new Error(res.err.detail || res.err.errno);
                err.errno = res.err.errno;
                throw err;
            }
            return res.ok;
        },
        callErr: async (ws, call, opts = {}) => {
            const [res] = await ws.calls([call], ws.scope, async () => [{ err: { errno: 'ENOENT' } }], opts);
            return res.err ? res.err.errno : null;
        },
    });
    return true;
})()"#;

fn setup_hostfs_tab(page: &Page<'_>, origin: &str) -> Result<()> {
    page.navigate(&format!("{origin}/"))?;
    page.wait_for(READY, POLL, "typeof wasm_bindgen === 'function'")?;
    page.evaluate_async(SETUP_HOSTFS_TAB_JS)?;
    Ok(())
}

fn drop_os_directory(page: &Page<'_>, dir: &Path, var_name: &str, patch_perm: bool) -> Result<()> {
    let patch_js = if patch_perm {
        "FileSystemHandle.prototype.queryPermission = async () => 'granted';"
    } else {
        ""
    };
    page.evaluate(&format!(
        r#"(() => {{
            globalThis[{var}] = new Promise(resolve => {{
                window.addEventListener('dragover', e => e.preventDefault());
                window.addEventListener('drop', async e => {{
                    e.preventDefault();
                    resolve(await e.dataTransfer.items[0].getAsFileSystemHandle());
                }}, {{ once: true }});
            }});
            {patch_js}
        }})()"#,
        var = json!(var_name),
    ))?;
    page.dispatch_drag_files(20.0, 20.0, &[dir])?;
    page.evaluate_async(&format!(
        "(async () => {{ globalThis[{var}] = await globalThis[{var}]; return true; }})()",
        var = json!(var_name)
    ))?;
    Ok(())
}

fn hostfs_browser_locks(ctx: &SuiteContext<'_>) -> Result<()> {
    // 1. Live `exportd` serves a mounted OPFS directory over same-host IPC ShareFs.
    ctx.page.navigate(&format!("{}/", ctx.base_url))?;
    ctx.page
        .wait_for(READY, POLL, "Boolean(window.os?.mountLocal)")?;
    wait_for_desktop_ready(ctx.page)?;
    // Phase 4 (#135): Fresh boot is root-only (`uid=0`), while `exportd` Publish strictly
    // requires a non-root session. Provision and switch to an unprivileged `homed` user
    // before invoking `mountLocal`/`shareMount`.
    let lock_user = format!("hlck{}", &unique_suffix()[..4]);
    let lock_pass = "hostfs-lock-pass-1";
    let _ = crate::e2e::common::provision_homed_user(
        ctx.page,
        "/var/tmp/e2e-hostfs-homed.key",
        &lock_user,
        lock_pass,
        Some(60003),
        &["wheel"],
    )?;
    ctx.page.evaluate_async(&format!(
        "window.osDesktop.switchLocalUser({}, {})",
        json!(lock_user),
        json!(lock_pass)
    ))?;
    wait_for_desktop_ready(ctx.page)?;
    let uid = wait_for_user_services(ctx.page)?;
    assert_eq_val(&uid, &60003u64, "hostfs-browser-locks non-root homed uid")?;
    let ipc_res = ctx.page.evaluate_async(
        r#"(async () => {
            const local = await window.os.mountLocal({ name: 'hostfs-export', storage: true, writable: true, cloud: false });
            const writer = await window.os.exec([{ argv: ['dash', '-c', 'printf "%s" "hostfs over ipc" > "$1/published.txt"', 'sh', local.path] }], { stdin: '' });
            if (writer.status !== 0) throw new Error('failed to write published file');
            const grant = await window.os.shareMount({ name: 'hostfs-export', path: local.path, ipcOnly: true, writable: false });
            try {
                const share = await window.os.attachShared({ address: grant.address, name: 'hostfs-peer', transport: 'ipc', writable: false });
                try {
                    const out = await window.os.exec([{ argv: ['cat', share.path + '/published.txt'] }], { stdin: '' });
                    return { status: out.status, stdout: out.stdout };
                } finally { await window.os.unmountLocal(share.path); }
            } finally { await window.os.revokeMount(grant.id); await window.os.unmountLocal(local.path); }
        })()"#,
    )?;
    assert_eq_val(
        &ipc_res,
        &json!({"status": 0, "stdout": "hostfs over ipc"}),
        "exportd IPC sharefs read",
    )?;
    no_exceptions(ctx.page)?;

    // 2. Build local static harness serving client_kernel.{js,bg.wasm} + web/ source modules.
    let serve_dir = TempDir::new("os-hostfs-serve")?;
    for rel in HOSTFS_SOURCE_MODULES {
        let src = ctx.repo_root.join(rel);
        let dst = serve_dir.path().join(rel);
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::copy(&src, &dst)?;
    }
    fs::write(
        serve_dir.path().join("client_kernel.js"),
        load_dist_asset(ctx, "client_kernel.js")?,
    )?;
    fs::write(
        serve_dir.path().join("client_kernel_bg.wasm"),
        load_dist_asset(ctx, "client_kernel_bg.wasm")?,
    )?;
    fs::write(
        serve_dir.path().join("index.html"),
        "<!doctype html><meta charset=\"utf-8\"><title>HostFs conformance</title><script src=\"/client_kernel.js\"></script>",
    )?;
    let server = StaticServer::start(serve_dir.path(), None)?;
    let origin = server.url();

    // 3. Launch persistent-profile Chromium with FileSystemAccess directory permissions prefs.
    let profile_dir = TempDir::new("os-hostfs-profile")?;
    write_directory_permissions_prefs(profile_dir.path())?;
    let browser = Browser::launch(BrowserConfig {
        user_data_dir: Some(profile_dir.path().to_path_buf()),
        ..BrowserConfig::default()
    })?;

    // 4. Real OS Host Directory Drop across 2 tabs: isSameEntry shared UUID, 0 sidecars,
    //    outside edit -> ESTALE + private default metadata reset, and overlap -> EACCES.
    let host_dir = TempDir::new("os-hostfs-dir")?;
    let note_path = host_dir.path().join("note.txt");
    fs::write(&note_path, "initial host text")?;

    let host_parent = TempDir::new("os-hostfs-overlap")?;
    fs::create_dir_all(host_parent.path().join("nested"))?;
    fs::write(host_parent.path().join("nested/data.txt"), "secret")?;

    let host_parent2 = TempDir::new("os-hostfs-desc")?;
    fs::create_dir_all(host_parent2.path().join("inner"))?;
    fs::write(host_parent2.path().join("inner/secret.txt"), "parent-owned")?;

    let host_legacy = TempDir::new("os-hostfs-legacy")?;
    fs::create_dir_all(host_legacy.path().join("nested"))?;

    {
        let tab1 = browser.new_default_page()?;
        let tab2 = browser.new_default_page()?;
        setup_hostfs_tab(&tab1, &origin)?;
        setup_hostfs_tab(&tab2, &origin)?;

        drop_os_directory(&tab1, host_dir.path(), "hostHandle", true)?;
        drop_os_directory(&tab2, host_dir.path(), "hostHandle", true)?;

        let tab1_info = tab1.evaluate_async(
            r#"(async () => {
                globalThis.ws1 = new Workspace({ id: 'h1', uid: 1000, gid: 1000, groups: [1000] });
                ws1.scope = ws1.scope();
                await ws1.mount({ name: 'host', handle: globalThis.hostHandle, originPrivate: false, writable: true, execute: false, cloud: false });
                const sfs = await callOne(ws1, { statfs: { path: '/mnt/local/host' } });
                await callOne(ws1, { chmod: { path: '/mnt/local/host/note.txt', mode: 0o644 } });
                await callOne(ws1, { setxattr: {
                    path: '/mnt/local/host/note.txt',
                    name: 'system.posix_acl_access',
                    value: aclB64({ user: 6, group: 4, other: 4, users: { 1002: 4 }, groups: {}, mask: 4 }),
                } });
                await callOne(ws1, { setxattr: { path: '/mnt/local/host/note.txt', name: 'user.tag', value: b64('v1') } });
                const st = await callOne(ws1, { stat: { path: '/mnt/local/host/note.txt' } });
                const linkErr = await callErr(ws1, { link: { from: '/mnt/local/host/note.txt', to: '/mnt/local/host/hard.txt' } });
                const symErr = await callErr(ws1, { symlink: { target: 'note.txt', path: '/mnt/local/host/sym.txt' } });
                const opened = await callOne(ws1, { open: { path: '/mnt/local/host/note.txt', flags: 0 } });
                globalThis.openHostFd = opened.fd;
                return { fsId: ws1.mounts.get('/mnt/local/host').provider.fsId, bsize: sfs.bsize, dev: st.dev, ino: st.ino, linkErr, symErr };
            })()"#,
        )?;
        assert_true(
            tab1_info["fsId"]
                .as_str()
                .is_some_and(|s| s.starts_with("hostfs:") && s.len() == "hostfs:".len() + 36),
            format!("unexpected hostfs fsId: {tab1_info}"),
        )?;
        assert_eq_val(&tab1_info["bsize"], &json!(4096), "hostfs bsize")?;
        assert_eq_val(&tab1_info["linkErr"], &json!("EPERM"), "hostfs link EPERM")?;
        assert_eq_val(&tab1_info["symErr"], &json!("EPERM"), "hostfs symlink EPERM")?;
        assert_eq_val(
            &read_dir_names(host_dir.path())?,
            &vec!["note.txt".to_owned()],
            "zero host sidecar files after mount",
        )?;

        let tab2_info = tab2.evaluate_async(
            r#"(async () => {
                globalThis.ws2 = new Workspace({ id: 'h2', uid: 1000, gid: 1000, groups: [1000] });
                ws2.scope = ws2.scope();
                await ws2.mount({ name: 'same', handle: globalThis.hostHandle, originPrivate: false, writable: true, execute: false, cloud: false });
                const st = await callOne(ws2, { stat: { path: '/mnt/local/same/note.txt' } });
                const tag = unb64(await callOne(ws2, { getxattr: { path: '/mnt/local/same/note.txt', name: 'user.tag' } }));
                return { fsId: ws2.mounts.get('/mnt/local/same').provider.fsId, dev: st.dev, ino: st.ino, mode: st.mode & 0o777, tag };
            })()"#,
        )?;
        assert_eq_val(&tab2_info["fsId"], &tab1_info["fsId"], "shared hostfs UUID via isSameEntry")?;
        assert_eq_val(&tab2_info["dev"], &tab1_info["dev"], "shared hostfs st_dev")?;
        assert_eq_val(&tab2_info["ino"], &tab1_info["ino"], "shared hostfs st_ino")?;
        assert_eq_val(&tab2_info["mode"], &json!(0o644), "shared hostfs mode")?;
        assert_eq_val(&tab2_info["tag"], &json!("v1"), "shared hostfs xattr")?;

        // Outside edit changing size + mtime -> open fd returns ESTALE, fresh stat resets to 0600 & drops xattrs/ACLs.
        fs::write(&note_path, "replaced outside OS by host editor!!")?;
        let future = SystemTime::now() + Duration::from_secs(5);
        fs::File::options().write(true).open(&note_path)?.set_modified(future)?;

        let after_edit = tab1.evaluate_async(
            r#"(async () => {
                const staleRead = await callErr(ws1, { pread: { fd: globalThis.openHostFd, offset: 0, count: 64 } });
                await callOne(ws1, { close: { fd: globalThis.openHostFd } });
                const st = await callOne(ws1, { stat: { path: '/mnt/local/host/note.txt' } });
                const tagErr = await callErr(ws1, { getxattr: { path: '/mnt/local/host/note.txt', name: 'user.tag' } });
                const aclErr = await callErr(ws1, { getxattr: { path: '/mnt/local/host/note.txt', name: 'system.posix_acl_access' } });
                const text = unb64((await callOne(ws1, { pread: { path: '/mnt/local/host/note.txt', offset: 0, count: 128 } })).data);
                ws1.close();
                return { staleRead, mode: st.mode & 0o777, tagErr, aclErr, text };
            })()"#,
        )?;
        assert_eq_val(
            &after_edit,
            &json!({
                "staleRead": "ESTALE",
                "mode": 0o600,
                "tagErr": "ENODATA",
                "aclErr": "ENODATA",
                "text": "replaced outside OS by host editor!!",
            }),
            "outside host edit ESTALE + metadata reset",
        )?;
        assert_eq_val(
            &read_dir_names(host_dir.path())?,
            &vec!["note.txt".to_owned()],
            "still zero host sidecar files",
        )?;
        tab2.evaluate("ws2.close()")?;

        // Ancestor/descendant & legacy IDB overlap refusal (EACCES).
        drop_os_directory(&tab1, host_parent.path(), "overlapParent", true)?;
        let anc_err = tab1.evaluate_async(
            r#"(async () => {
                const parentHandle = globalThis.overlapParent;
                const subHandle = await parentHandle.getDirectoryHandle('nested', { create: false });
                const ws = new Workspace({ id: 'dir-ov', uid: 1000, gid: 1000, groups: [1000] });
                ws.scope = ws.scope();
                await ws.mount({ name: 'child', handle: subHandle, originPrivate: false, writable: true, execute: false, cloud: false });
                const err = await ws.mount({ name: 'anc', handle: parentHandle, originPrivate: false, writable: true, execute: false, cloud: false }).then(() => null, e => e.errno);
                await ws.mount({ name: 'same', handle: subHandle, originPrivate: false, writable: true, execute: false, cloud: false });
                ws.close();
                return err;
            })()"#,
        )?;
        assert_eq_val(&anc_err, &json!("EACCES"), "ancestor overlap EACCES")?;

        drop_os_directory(&tab1, host_parent2.path(), "overlapParent2", true)?;
        let desc_err = tab1.evaluate_async(
            r#"(async () => {
                const parentHandle = globalThis.overlapParent2;
                const subHandle = await parentHandle.getDirectoryHandle('inner', { create: false });
                const ws = new Workspace({ id: 'dir-desc', uid: 1000, gid: 1000, groups: [1000] });
                ws.scope = ws.scope();
                await ws.mount({ name: 'rootdir', handle: parentHandle, originPrivate: false, writable: true, execute: false, cloud: false });
                const err = await ws.mount({ name: 'childdir', handle: subHandle, originPrivate: false, writable: true, execute: false, cloud: false }).then(() => null, e => e.errno);
                ws.close();
                return err;
            })()"#,
        )?;
        assert_eq_val(&desc_err, &json!("EACCES"), "descendant overlap EACCES")?;

        drop_os_directory(&tab1, host_legacy.path(), "legacyParent", true)?;
        let legacy_err = tab1.evaluate_async(
            r#"(async () => {
                const parentHandle = globalThis.legacyParent;
                const subHandle = await parentHandle.getDirectoryHandle('nested', { create: false });
                const ws1 = new Workspace({ id: 'ov-seed', uid: 1000, gid: 1000, groups: [1000] });
                ws1.scope = ws1.scope();
                await ws1.mount({ name: 'p', handle: parentHandle, originPrivate: false, writable: true, execute: false, cloud: false });
                ws1.close();
                await new Promise((resolve, reject) => {
                    const req = indexedDB.open('os-fs-handles', 1);
                    req.onsuccess = () => {
                        const db = req.result;
                        const tx = db.transaction('handles', 'readwrite');
                        tx.objectStore('handles').put({ uuid: '11111111-2222-4333-8444-555555555555', handle: subHandle, createdAt: Date.now() });
                        tx.oncomplete = () => { db.close(); resolve(); };
                        tx.onerror = () => reject(tx.error);
                    };
                    req.onerror = () => reject(req.error);
                });
                const ws2 = new Workspace({ id: 'ov-remount', uid: 1000, gid: 1000, groups: [1000] });
                ws2.scope = ws2.scope();
                const err = await ws2.mount({ name: 'c', handle: subHandle, originPrivate: false, writable: true, execute: false, cloud: false }).then(() => null, e => e.errno);
                ws2.close();
                return err;
            })()"#,
        )?;
        assert_eq_val(&legacy_err, &json!("EACCES"), "pre-existing legacy IDB overlap EACCES")?;
        no_exceptions(&tab1)?;
        no_exceptions(&tab2)?;
    }

    // 5. Multi-tab OPFS: path-overlap refusal, cross-tab setgid + ACL + open-unlink,
    //    abrupt tab close releasing Web Lock -> startup os-orphans sweep, and flock/fcntl wakeup!
    {
        let tab1 = browser.new_default_page()?;
        let tab2 = browser.new_default_page()?;
        setup_hostfs_tab(&tab1, &origin)?;
        setup_hostfs_tab(&tab2, &origin)?;

        // OPFS path-overlap refusal + mount os-workspace in both tabs.
        let opfs_setup = tab1.evaluate_async(
            r#"(async () => {
                const opfsRoot = await navigator.storage.getDirectory();
                const wsDir = await opfsRoot.getDirectoryHandle('os-workspace', { create: true });
                const nestedDir = await wsDir.getDirectoryHandle('sub', { create: true });
                const orphanDir = await opfsRoot.getDirectoryHandle('os-orphans', { create: true });
                globalThis.ws1 = new Workspace({ id: 'opfs-t1', uid: 1000, gid: 1000, groups: [1000] });
                ws1.scope = ws1.scope();
                const tryMount = (name, handle) => ws1.mount({ name, handle, originPrivate: true, writable: true, execute: true, cloud: false }).then(() => null, e => e.errno);
                const rootErr = await tryMount('badroot', opfsRoot);
                const orphanErr = await tryMount('badorph', orphanDir);
                const subErr = await tryMount('badsub', nestedDir);
                const okErr = await tryMount('work', wsDir);
                const fsId = ws1.mounts.get('/mnt/local/work').provider.fsId;
                return { rootErr, orphanErr, subErr, okErr, fsId };
            })()"#,
        )?;
        assert_eq_val(&opfs_setup["rootErr"], &json!("EACCES"), "OPFS root rejected")?;
        assert_eq_val(&opfs_setup["orphanErr"], &json!("EACCES"), "OPFS os-orphans rejected")?;
        assert_eq_val(&opfs_setup["subErr"], &json!("EACCES"), "OPFS subdir rejected")?;
        assert_eq_val(&opfs_setup["okErr"], &Value::Null, "OPFS os-workspace allowed")?;
        let fs_uuid = opfs_setup["fsId"]
            .as_str()
            .and_then(|s| s.strip_prefix("opfs:"))
            .ok_or_else(|| CdpError::Message(format!("invalid OPFS fsId: {opfs_setup}")))?
            .to_owned();

        tab2.evaluate_async(
            r#"(async () => {
                const root = await navigator.storage.getDirectory();
                const handle = await root.getDirectoryHandle('os-workspace', { create: false });
                globalThis.ws2 = new Workspace({ id: 'opfs-t2', uid: 1000, gid: 1000, groups: [1000] });
                ws2.scope = ws2.scope();
                await ws2.mount({ name: 'work', handle, originPrivate: true, writable: true, execute: true, cloud: false });
                return true;
            })()"#,
        )?;

        // Cross-tab open-unlink (nlink == 0, orphan present while open, removed on close).
        let live_open = tab1.evaluate_async(
            r#"(async () => {
                const opened = await callOne(ws1, { open: { path: '/mnt/local/work/live.txt', flags: 0o1102, mode: 0o600 } });
                await callOne(ws1, { pwrite: { fd: opened.fd, offset: 0, data: b64('alive-before-unlink') } });
                await callOne(ws1, { fsync: { fd: opened.fd, data_only: false } });
                const st = await callOne(ws1, { fstat: { fd: opened.fd } });
                return { fd: opened.fd, ino: st.ino };
            })()"#,
        )?;
        let unlinked_stat = tab2.evaluate_async(
            r#"(async () => {
                await callOne(ws2, { unlink: { path: '/mnt/local/work/live.txt' } });
                return await callErr(ws2, { stat: { path: '/mnt/local/work/live.txt' } });
            })()"#,
        )?;
        assert_eq_val(&unlinked_stat, &json!("ENOENT"), "tab2 stat after unlink")?;

        let open_unlink_check = tab1.evaluate_async(&format!(
            r#"(async () => {{
                const fd = {fd}, uuid = {uuid}, ino = {ino};
                const fstat = await callOne(ws1, {{ fstat: {{ fd }} }});
                await callOne(ws1, {{ pwrite: {{ fd, offset: 19, data: b64('+after') }} }});
                await callOne(ws1, {{ fsync: {{ fd, data_only: true }} }});
                const data = unb64((await callOne(ws1, {{ pread: {{ fd, offset: 0, count: 64 }} }})).data);
                const root = await navigator.storage.getDirectory();
                const orphanDir = await (await root.getDirectoryHandle('os-orphans')).getDirectoryHandle(uuid);
                const hasOrphanWhileOpen = await orphanDir.getFileHandle(String(ino)).then(() => true, () => false);
                await callOne(ws1, {{ close: {{ fd }} }});
                const hasOrphanAfterClose = await orphanDir.getFileHandle(String(ino)).then(() => true, () => false);
                return {{ nlink: fstat.nlink, data, hasOrphanWhileOpen, hasOrphanAfterClose }};
            }})()"#,
            fd = live_open["fd"],
            uuid = json!(fs_uuid),
            ino = live_open["ino"],
        ))?;
        assert_eq_val(
            &open_unlink_check,
            &json!({
                "nlink": 0,
                "data": "alive-before-unlink+after",
                "hasOrphanWhileOpen": true,
                "hasOrphanAfterClose": false,
            }),
            "cross-tab open-unlink lifecycle",
        )?;

        // Cross-tab fcntl byte-range locks: F_GETLK, F_SETLK EAGAIN, 2-cycle EDEADLK, F_SETLKW wakeup,
        // and cross-tab flock unlock wakeup without closing fd!
        let lock_fd1 = tab1.evaluate_async(
            r#"(async () => {
                const f = await callOne(ws1, { open: { path: '/mnt/local/work/lockfile.bin', flags: 0o1102, mode: 0o600 } });
                await callOne(ws1, { try_lock: { fd: f.fd, family: 'posix', kind: 'exclusive', start: 0, end: 10 } });
                return f.fd;
            })()"#,
        )?;
        let lock_t2 = tab2.evaluate_async(
            r#"(async () => {
                const f = await callOne(ws2, { open: { path: '/mnt/local/work/lockfile.bin', flags: 0o2 } });
                globalThis.fd2 = f.fd;
                const conflict = await callOne(ws2, { test_lock: { fd: f.fd, kind: 'exclusive', start: 5, end: 15 } });
                const eagain = await callErr(ws2, { try_lock: { fd: f.fd, family: 'posix', kind: 'exclusive', start: 5, end: 15 } });
                await callOne(ws2, { try_lock: { fd: f.fd, family: 'posix', kind: 'exclusive', start: 20, end: 30 } });
                return { kind: conflict?.kind ?? null, eagain };
            })()"#,
        )?;
        assert_eq_val(
            &lock_t2,
            &json!({"kind": "exclusive", "eagain": "EAGAIN"}),
            "cross-tab F_GETLK + F_SETLK conflict",
        )?;

        tab1.evaluate(&format!(
            r#"(() => {{
                globalThis.tab1WaitDone = false;
                globalThis.tab1WaitPromise = callOne(ws1, {{ lock: {{ fd: {lock_fd1}, family: 'posix', kind: 'exclusive', start: 20, end: 30 }} }})
                    .then(() => {{ globalThis.tab1WaitDone = true; }});
            }})()"#
        ))?;
        thread::sleep(Duration::from_millis(100));
        assert_eq_val(
            &tab1.evaluate("globalThis.tab1WaitDone")?,
            &json!(false),
            "F_SETLKW still blocked before unlock",
        )?;

        let deadlk = tab2.evaluate_async(
            "callErr(ws2, { lock: { fd: fd2, family: 'posix', kind: 'exclusive', start: 0, end: 10 } })",
        )?;
        assert_eq_val(&deadlk, &json!("EDEADLK"), "cross-tab 2-cycle EDEADLK")?;

        tab2.evaluate_async(
            "callOne(ws2, { unlock: { fd: fd2, family: 'posix', start: 20, end: 30 } })",
        )?;
        tab1.wait_for(READY, POLL, "globalThis.tab1WaitDone === true")?;
        tab1.evaluate_async(&format!(
            "(async () => {{ await globalThis.tab1WaitPromise; await callOne(ws1, {{ close: {{ fd: {lock_fd1} }} }}); }})()"
        ))?;

        // Cross-tab flock unlock WITHOUT closing fd immediately wakes blocked waiter.
        tab1.evaluate_async(
            r#"(async () => {
                const f = await callOne(ws1, { open: { path: '/mnt/local/work/wake.txt', flags: 0o1102, mode: 0o600 } });
                await callOne(ws1, { try_lock: { fd: f.fd, family: 'flock', kind: 'exclusive' } });
                globalThis.wakeFd1 = f.fd;
            })()"#,
        )?;
        tab2.evaluate_async(
            r#"(async () => {
                const f = await callOne(ws2, { open: { path: '/mnt/local/work/wake.txt', flags: 0o2 } });
                globalThis.wakeFd2 = f.fd;
                globalThis.wakeDone = false;
                globalThis.wakePromise = callOne(ws2, { lock: { fd: f.fd, family: 'flock', kind: 'exclusive' } }).then(() => { globalThis.wakeDone = true; });
            })()"#,
        )?;
        thread::sleep(Duration::from_millis(120));
        tab1.evaluate_async("callOne(ws1, { unlock: { fd: globalThis.wakeFd1, family: 'flock' } })")?;
        tab2.wait_for(READY, POLL, "globalThis.wakeDone === true")?;
        tab2.evaluate_async(
            "(async () => { await globalThis.wakePromise; await callOne(ws2, { unlock: { fd: globalThis.wakeFd2, family: 'flock' } }); await callOne(ws2, { close: { fd: globalThis.wakeFd2 } }); })()",
        )?;
        tab1.evaluate_async("callOne(ws1, { close: { fd: globalThis.wakeFd1 } })")?;

        // Abrupt tab close releases BOTH open-orphan Web Lock AND flock(LOCK_EX)!
        let crash_ino = tab2.evaluate_async(
            r#"(async () => {
                // Hold flock(LOCK_EX) on lockfile.bin
                await callOne(ws2, { try_lock: { fd: fd2, family: 'flock', kind: 'exclusive' } });
                // Hold unlinked orphan file
                const opened = await callOne(ws2, { open: { path: '/mnt/local/work/crash-orphan.txt', flags: 0o1102, mode: 0o600 } });
                await callOne(ws2, { pwrite: { fd: opened.fd, offset: 0, data: b64('left-by-crashed-tab') } });
                await callOne(ws2, { fsync: { fd: opened.fd, data_only: false } });
                return (await callOne(ws2, { fstat: { fd: opened.fd } })).ino;
            })()"#,
        )?;

        let pre_crash = tab1.evaluate_async(&format!(
            r#"(async () => {{
                const f = await callOne(ws1, {{ open: {{ path: '/mnt/local/work/lockfile.bin', flags: 0o2 }} }});
                globalThis.fd1b = f.fd;
                const blocked = await callErr(ws1, {{ try_lock: {{ fd: f.fd, family: 'flock', kind: 'exclusive' }} }});
                await callOne(ws1, {{ unlink: {{ path: '/mnt/local/work/crash-orphan.txt' }} }});
                const root = await navigator.storage.getDirectory();
                const orphanDir = await (await root.getDirectoryHandle('os-orphans')).getDirectoryHandle({uuid});
                const orphanPresent = await orphanDir.getFileHandle(String({ino})).then(() => true, () => false);
                return {{ blocked, orphanPresent }};
            }})()"#,
            uuid = json!(fs_uuid),
            ino = crash_ino,
        ))?;
        assert_eq_val(
            &pre_crash,
            &json!({"blocked": "EAGAIN", "orphanPresent": true}),
            "before abrupt tab2 close",
        )?;

        // Abruptly close Tab 2 (Target.closeTarget) -> Web Locks release automatically!
        drop(tab2);

        // Tab 1 polls flock(LOCK_EX) and acquires it once Tab 2's Web Lock releases!
        tab1.wait_for(
            Duration::from_secs(10),
            POLL,
            "callErr(ws1, { try_lock: { fd: fd1b, family: 'flock', kind: 'exclusive' } }).then(e => e === null)",
        )?;
        tab1.evaluate_async(
            "(async () => { await callOne(ws1, { close: { fd: fd1b } }); ws1.close(); })()",
        )?;

        // Tab 3 mounts os-workspace -> startup orphan sweep removes /os-orphans/<uuid>/<ino>!
        let tab3 = browser.new_default_page()?;
        setup_hostfs_tab(&tab3, &origin)?;
        let sweep_and_version = tab3.evaluate_async(&format!(
            r#"(async () => {{
                const root = await navigator.storage.getDirectory();
                const handle = await root.getDirectoryHandle('os-workspace', {{ create: false }});
                const ws3 = new Workspace({{ id: 't3', uid: 1000, gid: 1000, groups: [1000] }});
                ws3.scope = ws3.scope();
                await ws3.mount({{ name: 'work', handle, originPrivate: true, writable: true, execute: true, cloud: false }});
                const orphanDir = await (await root.getDirectoryHandle('os-orphans')).getDirectoryHandle({uuid});
                const orphanAfterSweep = await orphanDir.getFileHandle(String({ino})).then(() => true, () => false);

                // QuotaExceededError during O_EXCL createFile cleans stray OPFS entry so retry succeeds.
                const origCW = FileSystemFileHandle.prototype.createWritable;
                let armed = true;
                FileSystemFileHandle.prototype.createWritable = async function(...args) {{
                    if (armed && this.name === 'quota-stray.txt') {{
                        armed = false;
                        throw new DOMException('Quota exceeded', 'QuotaExceededError');
                    }}
                    return origCW.apply(this, args);
                }};
                let quotaErr = null;
                try {{
                    quotaErr = await callErr(ws3, {{ open: {{ path: '/mnt/local/work/quota-stray.txt', flags: 0o302, mode: 0o600 }} }});
                }} finally {{
                    FileSystemFileHandle.prototype.createWritable = origCW;
                }}
                const strayOnHost = await handle.getFileHandle('quota-stray.txt').then(() => true, () => false);
                const retry = await callOne(ws3, {{ open: {{ path: '/mnt/local/work/quota-stray.txt', flags: 0o302, mode: 0o600 }} }});
                await callOne(ws3, {{ pwrite: {{ fd: retry.fd, offset: 0, data: b64('clean-retry') }} }});
                await callOne(ws3, {{ close: {{ fd: retry.fd }} }});
                const retryText = unb64((await callOne(ws3, {{ pread: {{ path: '/mnt/local/work/quota-stray.txt', offset: 0, count: 32 }} }})).data);

                // Store format version 99 fails closed with EPROTONOSUPPORT without mutating store.
                ws3.close();
                const putVer = ver => new Promise((res, rej) => {{
                    const req = indexedDB.open('os-fs-opfs:os-workspace', 1);
                    req.onerror = () => rej(req.error);
                    req.onsuccess = () => {{
                        const db = req.result;
                        const tx = db.transaction('meta', 'readwrite');
                        tx.objectStore('meta').put(ver, 'version');
                        tx.oncomplete = () => {{ db.close(); res(); }};
                        tx.onerror = () => {{ db.close(); rej(tx.error); }};
                    }};
                }});
                await putVer(99);
                const ws4 = new Workspace({{ id: 't4', uid: 1000, gid: 1000, groups: [1000] }});
                ws4.scope = ws4.scope();
                const futureErr = await ws4.mount({{ name: 'work', handle, originPrivate: true, writable: true, execute: false, cloud: false }})
                    .then(() => null, e => e.errno);
                ws4.close();
                return {{ orphanAfterSweep, quotaErr, strayOnHost, retryText, futureErr }};
            }})()"#,
            uuid = json!(fs_uuid),
            ino = crash_ino,
        ))?;
        assert_eq_val(
            &sweep_and_version,
            &json!({
                "orphanAfterSweep": false,
                "quotaErr": "EDQUOT",
                "strayOnHost": false,
                "retryText": "clean-retry",
                "futureErr": "EPROTONOSUPPORT",
            }),
            "abrupt tab crash orphan sweep, quota cleanup, and format v99 refusal",
        )?;
        no_exceptions(&tab1)?;
        no_exceptions(&tab3)?;
    }

    drop(browser);
    drop(server);
    Ok(())
}

// ============================================================================
// Suite 2: mounts-manager-ui
// ============================================================================

fn mounts_manager_ui(ctx: &SuiteContext<'_>) -> Result<()> {
    let page = ctx.page;
    ctx.context
        .grant_permissions(Some(ctx.base_url), &["clipboard-read", "clipboard-write"])?;
    page.navigate(&format!("{}/", ctx.base_url))?;
    wait_for_desktop_ready(page)?;

    // Phase 4 (#135): Fresh boot is root-only (`uid=0`), while `exportd` Publish and per-user
    // `/run/user/<uid>/mount.sock` strictly require a non-root session. Provision and switch to
    // an unprivileged `homed` user so all Mounts UI, Publish, and non-root remount ceiling checks
    // exercise real unprivileged behavior.
    let ui_user = format!("mntu{}", &unique_suffix()[..4]);
    let ui_pass = "mounts-ui-pass-1";
    let _ = crate::e2e::common::provision_homed_user(
        page,
        "/var/tmp/e2e-mounts-homed.key",
        &ui_user,
        ui_pass,
        Some(60003),
        &["wheel"],
    )?;
    page.evaluate_async(&format!(
        "window.osDesktop.switchLocalUser({}, {})",
        json!(ui_user),
        json!(ui_pass)
    ))?;
    wait_for_desktop_ready(page)?;
    let uid = wait_for_user_services(page)?;
    assert_eq_val(&uid, &60003u64, "mounts-manager-ui non-root homed uid")?;

    // 1. Sealed Document app process invariants (mounts-process.spec.js) & M-01 mountd socket ownership.
    let host_mounts_count = page.evaluate(
        "document.querySelectorAll('#window-mounts, #mount-manager, dialog.local-mounts').length",
    )?;
    assert_eq_val(&host_mounts_count, &json!(0), "zero legacy host mount DOM")?;

    let ps_out = exec_cmd_ok(page, &["/usr/bin/ps"], ExecOpts::default())?.stdout;
    assert_true(ps_out.contains("mountd"), format!("ps missing mountd: {ps_out}"))?;
    let mountd_status = exec_cmd_ok(
        page,
        &["/usr/bin/service", "status", "mountd.service"],
        ExecOpts::default(),
    )?
    .stdout;
    assert_true(
        mountd_status.to_ascii_lowercase().contains("active")
            || mountd_status.to_ascii_lowercase().contains("ready")
            || mountd_status.to_ascii_lowercase().contains("running"),
        format!("unexpected mountd.service status: {mountd_status}"),
    )?;
    let mut sock_checks = vec![("/run/mount/control.sock".to_owned(), 0o140666u64, 0u64)];
    if uid == 0 {
        sock_checks.push(("/run/export/control.sock".to_owned(), 0o140666u64, 998u64));
    } else {
        sock_checks.push((format!("/run/user/{uid}/mount.sock"), 0o140600u64, uid));
    }
    for (sock_path, expected_mode, expected_uid) in sock_checks {
        let st = page_call(page, json!({"stat": {"path": sock_path}}), false)?;
        let mode = st["mode"].as_u64().unwrap_or(0) & 0o177777;
        assert_eq_val(&mode, &expected_mode, &format!("{sock_path} socket mode"))?;
        assert_eq_val(&st["uid"], &json!(expected_uid), &format!("{sock_path} owner"))?;
    }

    // Open Mounts via Files toolbar button -> opaque sandboxed Document iframe + 1 /usr/bin/mounts PID.
    files_frame(page)?.click_selector(".files-mounts")?;
    let app = mounts_frame(page)?;
    let sandbox = page.evaluate(
        r#"document.querySelector('.surface[data-app-id="mounts"] iframe')?.getAttribute('sandbox')"#,
    )?;
    assert_eq_val(&sandbox, &json!("allow-scripts"), "Mounts iframe sandbox")?;
    assert_eq_val(&app.evaluate("window.origin")?, &json!("null"), "Mounts opaque origin")?;
    let mounts_pids = find_process_pids(page, "mounts")?;
    assert_eq_val(&mounts_pids.len(), &1, "single /usr/bin/mounts process")?;
    let initial_mounts_pid = mounts_pids[0];

    // Spoofed Host compat mounts surface returns EPERM.
    let spoof_req = json!({
        "op": "create_surface",
        "spec": {
            "role": "window",
            "kind": { "host": { "component": "mounts" } },
            "title": "Spoofed Mounts",
            "rect": { "x": 0, "y": 0, "width": 320, "height": 240 },
            "min_size": { "width": 100, "height": 80 },
            "max_size": null,
            "resizable": true,
            "app_id": "mounts",
        }
    })
    .to_string();
    let spoof = exec_cmd_ok(
        page,
        &["/usr/bin/gui-sample-doc", "--request", &spoof_req],
        ExecOpts::default(),
    )?;
    let spoof_json: Value = serde_json::from_str(spoof.stdout.trim())
        .map_err(|e| CdpError::Message(format!("invalid spoof JSON: {e} ({})", spoof.stdout)))?;
    assert_eq_val(
        &spoof_json,
        &json!({"op": "error", "errno": "EPERM"}),
        "spoofed host mounts EPERM",
    )?;

    // Single-instance reuse via `mounts --tab add` in Terminal and `window.os.localMounts('publish')`.
    run_terminal_focused(page, "mounts --tab add", true)?;
    app.wait_for(
        READY,
        POLL,
        r#"document.querySelector('[role="tab"][data-pane="add"]')?.getAttribute('aria-selected') === 'true'"#,
    )?;
    assert_eq_val(
        &find_process_pids(page, "mounts")?,
        &vec![initial_mounts_pid],
        "mounts --tab add reuses running PID",
    )?;
    page.evaluate_async("window.os.localMounts('publish')")?;
    app.wait_for(
        READY,
        POLL,
        r#"document.querySelector('[role="tab"][data-pane="publish"]')?.getAttribute('aria-selected') === 'true'"#,
    )?;
    assert_eq_val(
        &find_process_pids(page, "mounts")?,
        &vec![initial_mounts_pid],
        "localMounts('publish') reuses running PID",
    )?;

    // 2. Host directory drop & picker boundary (mount-manager.spec.js + M-07).
    let host_dir = TempDir::new("os-picker-contract")?;
    let host_note = host_dir.path().join("note");
    fs::write(&host_note, "first")?;

    // OPFS handle returned from showDirectoryPicker is refused (EACCES boundary) with userActivation=true.
    page.evaluate_async(
        r#"(async () => {
            const opfsDir = await (await navigator.storage.getDirectory()).getDirectoryHandle('picker-contract', { create: true });
            window.showDirectoryPicker = async options => {
                window.pickerOptions = options;
                window.pickerActivated = navigator.userActivation.isActive;
                return opfsDir;
            };
        })()"#,
    )?;
    let app = open_mounts_pane(page, "add")?;
    set_frame_checkbox(page, &app, r#"[data-add-form] input[name="writable"]"#, true)?;
    click_frame_button(page, &app, "Choose folder…")?;
    app.wait_for(
        READY,
        POLL,
        "(document.querySelector('.mount-notice')?.textContent || '').includes('browser storage handles must use browser storage mount')",
    )?;
    let picker_meta = page.evaluate("({ options: window.pickerOptions, activated: window.pickerActivated })")?;
    assert_eq_val(
        &picker_meta,
        &json!({"options": {"mode": "readwrite", "id": "os-host-folder"}, "activated": true}),
        "showDirectoryPicker options & userActivation",
    )?;

    // Real CDP-dropped host folder has read-only permission natively: User write fails closed, RO succeeds & sees live host edits.
    drop_os_directory(page, host_dir.path(), "pickedFolder", false)?;
    page.evaluate(
        r#"(() => {
            window.showDirectoryPicker = async options => {
                window.pickerOptions = options;
                window.pickerActivated = navigator.userActivation.isActive;
                return window.pickedFolder;
            };
        })()"#,
    )?;
    click_frame_button(page, &app, "Choose folder…")?;
    app.wait_for(
        READY,
        POLL,
        "(document.querySelector('.mount-notice')?.textContent || '').includes('local directory permission was not granted')",
    )?;
    set_frame_checkbox(page, &app, r#"[data-add-form] input[name="writable"]"#, false)?;
    click_frame_button(page, &app, "Choose folder…")?;
    wait_selected_mount(&app, "/mnt/local/project", "step2 RO host folder")?;
    app.wait_for(
        READY,
        POLL,
        "(document.querySelector('[data-user-mounts]')?.textContent || '').includes('Host folder · browser')",
    )?;
    assert_eq_val(
        &page_get_text(page, "/mnt/local/project/note")?,
        &Some("first".to_owned()),
        "initial host folder file read",
    )?;
    fs::write(&host_note, "external edit")?;
    assert_eq_val(
        &page_get_text(page, "/mnt/local/project/note")?,
        &Some("external edit".to_owned()),
        "live external edit reflected through host mount",
    )?;
    click_frame_button(page, &app, "Unmount")?;
    app.wait_for(
        READY,
        POLL,
        "document.querySelector('[data-empty]')?.hidden === false",
    )?;
    assert_eq_val(
        &page_get_text(page, "/mnt/local/project/note")?,
        &None,
        "unmounted host file inaccessible",
    )?;

    // 3. Browser storage mount: default RO -> check w -> inline RO/RW remount, chmod display,
    //    Open-in-Files, Sharing Copy/Paste with zero layout shift, close/respawn PID check, and M-02/03/04/06.
    let app = open_mounts_pane(page, "add")?;
    app.click_selector(r#"[data-add-mode="storage"]"#)?;
    assert_eq_val(
        &app.evaluate(r#"Boolean(document.querySelector('[data-add-form] input[name="writable"]')?.checked)"#)?,
        &json!(false),
        "browser storage User write unchecked by default",
    )?;
    set_frame_checkbox(page, &app, r#"[data-add-form] input[name="writable"]"#, true)?;
    click_frame_button(page, &app, "Mount storage")?;
    wait_selected_mount(&app, "/mnt/local/project", "step3 storage mount")?;
    app.wait_for(
        READY,
        POLL,
        "(document.querySelector('[data-user-mounts]')?.textContent || '').includes('rwx------')",
    )?;

    // Inline RO <-> RW remount toggle.
    click_frame_button(page, &app, "Remount RO")?;
    app.wait_for(
        READY,
        POLL,
        "(document.querySelector('[data-user-mounts] .pill-ro')?.textContent || '').trim() === 'RO'",
    )?;
    let ro_write = exec_sh(
        page,
        r#"printf "nope" > /mnt/local/project/ro.txt"#,
        ExecOpts { cwd: Some("/"), ..ExecOpts::default() },
    )?;
    assert_true(ro_write.status != 0, "write on RO mount must fail")?;
    click_frame_button(page, &app, "Remount RW")?;
    app.wait_for(
        READY,
        POLL,
        "(document.querySelector('[data-user-mounts] .pill-rw')?.textContent || '').trim() === 'RW'",
    )?;
    exec_cmd_ok(
        page,
        &["/usr/bin/sh", "-c", r#"printf "hello" > /mnt/local/project/hello.txt && rm /mnt/local/project/hello.txt"#],
        ExecOpts { cwd: Some("/"), ..ExecOpts::default() },
    )?;

    // chmod + Refresh updates displayed mode bits.
    page_call(page, json!({"chmod": {"path": "/mnt/local/project", "mode": 0o750}}), false)?;
    app.click_selector("[data-action='refresh']")?;
    app.wait_for(
        READY,
        POLL,
        "(document.querySelector('[data-user-mounts]')?.textContent || '').includes('rwxr-x---')",
    )?;
    page_call(page, json!({"chmod": {"path": "/mnt/local/project", "mode": 0o700}}), false)?;

    // Open in Files focuses Files and navigates to /mnt/local/project.
    click_frame_button(page, &app, "Open in Files")?;
    page.wait_for(
        READY,
        POLL,
        r#"document.querySelector('.surface[data-app-id="files"]')?.dataset.focused === 'true'"#,
    )?;
    files_frame(page)?.wait_for(
        READY,
        POLL,
        "document.querySelector('input.location')?.value === '/mnt/local/project'",
    )?;

    // Sharing tab: Publish, Copy address (zero layout shift), paste via Ctrl+V into Shared folder address.
    let app = open_mounts_pane(page, "publish")?;
    click_frame_button(page, &app, "Publish")?;
    app.wait_for(
        READY,
        POLL,
        r#"[...document.querySelectorAll('[data-shares] button')].some(b => (b.textContent || '').trim() === 'Copy address')"#,
    )?;
    app.wait_for(
        READY,
        POLL,
        "(document.querySelector('[data-shares]')?.textContent || '').includes('this tab only')",
    )?;
    let expected_addr = app
        .evaluate("document.querySelector('[data-shares] input')?.value || ''")?
        .as_str()
        .unwrap_or_default()
        .to_owned();
    assert_true(
        expected_addr.starts_with("osfs:"),
        format!("unexpected published address: {expected_addr:?}"),
    )?;
    let heading_y_before = app
        .evaluate("document.querySelector('[data-view=\"publish\"] .mount-pane-heading').getBoundingClientRect().y")?
        .as_f64()
        .unwrap_or(-1.0);
    click_frame_button(page, &app, "Copy address")?;
    app.wait_for(
        READY,
        POLL,
        "(document.querySelector('.mount-notice')?.textContent || '').includes('Address copied.')",
    )?;
    let heading_y_after = app
        .evaluate("document.querySelector('[data-view=\"publish\"] .mount-pane-heading').getBoundingClientRect().y")?
        .as_f64()
        .unwrap_or(-2.0);
    assert_true(
        (heading_y_after - heading_y_before).abs() < 0.5,
        format!("toast shifted publish heading: before={heading_y_before} after={heading_y_after}"),
    )?;

    // Switch to Add / Connect -> Shared folder and paste via Ctrl+V.
    let app = open_mounts_pane(page, "connect")?;
    app.click_selector(r#"[data-shared-form] input[name="address"]"#)?;
    app.wait_for(
        READY,
        POLL,
        r#"document.activeElement === document.querySelector('[data-shared-form] input[name="address"]')"#,
    )?;
    app.press_key_chord(2, "v", "KeyV", 86)?;
    app.wait_for(
        READY,
        POLL,
        &format!(
            "document.querySelector('[data-shared-form] input[name=\"address\"]')?.value === {}",
            json!(expected_addr)
        ),
    )?;

    // Connecting to unknown remote address without Cloud Relay shows relay toast with zero layout shift.
    let add_y_before = app
        .evaluate("document.querySelector('[data-view=\"add\"] .mount-pane-heading').getBoundingClientRect().y")?
        .as_f64()
        .unwrap_or(-1.0);
    fill_frame_input(
        &app,
        r#"[data-shared-form] input[name="address"]"#,
        "osfs:00000000-0000-0000-0000-000000000000",
    )?;
    app.click_selector("[data-connect-share]")?;
    app.wait_for(
        READY,
        POLL,
        "/Shared-mount relay/i.test(document.querySelector('.mount-notice')?.textContent || '')",
    )?;
    let add_y_after = app
        .evaluate("document.querySelector('[data-view=\"add\"] .mount-pane-heading').getBoundingClientRect().y")?
        .as_f64()
        .unwrap_or(-2.0);
    assert_true(
        (add_y_after - add_y_before).abs() < 0.5,
        format!("toast shifted add heading: before={add_y_before} after={add_y_after}"),
    )?;

    // Revoke share via UI, close Mounts window -> /usr/bin/mounts exits while mount stays attached -> respawn shows it.
    let app = open_mounts_pane(page, "publish")?;
    click_frame_button(page, &app, "Stop publishing")?;
    app.wait_for(
        READY,
        POLL,
        "(document.querySelector('[data-shares]')?.textContent || '').includes('No directories published.')",
    )?;

    page.click_selector(r#".surface[data-app-id="mounts"] > .titlebar button[aria-label="Close"]"#)?;
    page.wait_for(
        READY,
        POLL,
        r#"document.querySelector('.surface[data-app-id="mounts"]') === null"#,
    )?;
    let start = Instant::now();
    while !find_process_pids(page, "mounts")?.is_empty() {
        assert_true(
            start.elapsed() < Duration::from_secs(15),
            "/usr/bin/mounts did not exit after closing window",
        )?;
        thread::sleep(POLL);
    }
    let still_mounted = page.evaluate_async("window.os.localMountList()")?;
    assert_true(
        still_mounted
            .as_array()
            .is_some_and(|a| a.iter().any(|m| m["path"] == "/mnt/local/project")),
        format!("mount lost after closing Mounts UI: {still_mounted}"),
    )?;
    let app = open_mounts_pane(page, "mounted")?;
    wait_selected_mount(&app, "/mnt/local/project", "step3 respawn mounts")?;
    let respawned_pids = find_process_pids(page, "mounts")?;
    assert_true(
        respawned_pids.len() == 1 && respawned_pids[0] != initial_mounts_pid,
        format!("expected new /usr/bin/mounts PID != {initial_mounts_pid}, got {respawned_pids:?}"),
    )?;

    // 4. M-02/03/04/06: UI <-> CLI sync, mountctl views, remount ceiling, busy cwd + umount -l.
    for cmd in [
        &["/usr/bin/mount"][..],
        &["/usr/bin/findmnt"][..],
        &["/usr/bin/cat", "/proc/self/mountinfo"][..],
    ] {
        let out = exec_cmd_ok(page, cmd, ExecOpts::default())?.stdout;
        assert_true(
            out.contains("/mnt/local/project"),
            format!("{cmd:?} missing /mnt/local/project: {out}"),
        )?;
    }
    let all = mountctl_json(page, &["all"], false)?;
    for key in ["attachments", "exports", "filesystems", "sources", "status"] {
        assert_true(all.get(key).is_some(), format!("mountctl all missing {key}: {all}"))?;
    }
    exec_cmd_ok(
        page,
        &["/usr/bin/mount", "-t", "opfs", "opfs:root", "/mnt/local/cli"],
        ExecOpts::default(),
    )?;
    app.click_selector("[data-action='refresh']")?;
    app.wait_for(
        READY,
        POLL,
        "(document.querySelector('[data-user-mounts]')?.textContent || '').includes('/mnt/local/cli')",
    )?;
    // Concurrent `os:mounts-changed` UI refresh probes (`mounts`/`files` stat lookups) can briefly
    // overlap right after clicking Refresh; retry ordinary `umount` (never `-l`) for up to 5s on
    // transient `target is busy` while failing hard with `mountctl busy` diagnostics if persistent.
    let umount_deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let res = exec_cmd(page, &["/usr/bin/umount", "/mnt/local/cli"], ExecOpts::default())?;
        if res.status == 0 {
            break;
        }
        if res.stderr.contains("target is busy") && Instant::now() < umount_deadline {
            thread::sleep(POLL);
            continue;
        }
        let busy_diag = mountctl_json(page, &["busy", "/mnt/local/cli"], false).ok();
        return Err(CdpError::Message(format!(
            "[\"/usr/bin/umount\", \"/mnt/local/cli\"] exited {}: stdout={:?} stderr={:?} busy={busy_diag:?}",
            res.status, res.stdout, res.stderr
        )));
    }

    // M-04 ceiling: remount suid/dev and umount -f fail; remount,ro retains nosuid+nodev.
    for opt in ["suid", "dev"] {
        let r = exec_cmd(
            page,
            &["/usr/bin/mount", "-o", &format!("remount,{opt}"), "/mnt/local/project"],
            ExecOpts::default(),
        )?;
        assert_true(r.status != 0, format!("remount,{opt} unexpectedly succeeded"))?;
    }
    let force_u = exec_cmd(page, &["/usr/bin/umount", "-f", "/mnt/local/project"], ExecOpts::default())?;
    assert_true(force_u.status != 0, "umount -f unexpectedly succeeded")?;

    // M-06 busy cwd refuses ordinary umount, shows busy PID in UI, succeeds with umount -l.
    page.evaluate(
        r#"(() => {
            window.__m06Sleep = window.os.exec([{ path: '/usr/bin/sleep', argv: ['sleep', '8'] }], { cwd: '/mnt/local/project', stdin: '' });
            return true;
        })()"#,
    )?;
    let busy_pid = {
        let start = Instant::now();
        loop {
            let busy = mountctl_json(page, &["busy", "/mnt/local/project"], false)?;
            if let Some(pid) = busy["processes"].as_array().and_then(|procs| {
                procs.iter().find_map(|p| {
                    let has_cwd = p["reasons"]
                        .as_array()
                        .is_some_and(|r| r.iter().any(|x| x == "cwd"));
                    has_cwd.then(|| p["pid"].as_u64()).flatten()
                })
            }) {
                break pid;
            }
            assert_true(start.elapsed() < Duration::from_secs(15), format!("busy cwd never appeared: {busy}"))?;
            thread::sleep(POLL);
        }
    };
    let busy_umount = exec_cmd(page, &["/usr/bin/umount", "/mnt/local/project"], ExecOpts::default())?;
    assert_true(
        busy_umount.status != 0 && busy_umount.stderr.contains("umount -l"),
        format!("expected busy umount refusal with umount -l hint: {busy_umount:?}"),
    )?;
    app.click_selector("[data-action='refresh']")?;
    app.wait_for(
        READY,
        POLL,
        r#"/pid \d+ .*cwd/.test(document.querySelector('[data-user-mounts]')?.textContent || '')"#,
    )?;
    exec_cmd_ok(page, &["/usr/bin/umount", "-l", "/mnt/local/project"], ExecOpts::default())?;
    let _ = exec_cmd(page, &["/usr/bin/kill", &busy_pid.to_string()], ExecOpts::default());
    let _ = page.evaluate_async("window.__m06Sleep");

    // 5. M-11: root-gated allow_other via signed `/etc/fuse.conf` confext (UI + multi-user POSIX sharing).
    // Switch back to `root`, enroll the local publisher pin and perform a clean reboot FIRST so
    // Stage 0 pins `/boot/publisher-pins.json` (`R2-H3` strict boot-time pinning) before we
    // provision active `homed` users and test `user_allow_other` enforcement!
    page.evaluate_async(r#"window.osDesktop.switchLocalUser('root', '')"#)?;
    wait_for_desktop_ready(page)?;
    let fuse_pub_key = crate::e2e::common::enroll_local_publisher_pin_and_reboot(
        page,
        ctx.base_url,
        "/var/tmp/fuse-allow-pub.key",
        "e2e-fuse-allow-key",
        "org:personal-0",
    )?;
    let owner_user = format!("mown{}", &unique_suffix()[..4]);
    let owner_pass = "allow-other-owner-1";
    let other_user = format!("louis{}", &unique_suffix()[..4]);
    let other_pass = "allow-other-pass-1";
    let _ = crate::e2e::common::provision_homed_user(
        page,
        "/var/tmp/e2e-mounts-homed.key",
        &owner_user,
        owner_pass,
        Some(60004),
        &["wheel"],
    )?;
    let _ = crate::e2e::common::provision_homed_user(
        page,
        "/var/tmp/e2e-mounts-homed.key",
        &other_user,
        other_pass,
        Some(60005),
        &[],
    )?;
    // Run the unprivileged `mount -t opfs -o allow_other` test while `owner_user` IS the active
    // desktop login session so `mountd_bridge` authorizes the session caller and reaches
    // `vfs_engine`'s `/etc/fuse.conf` (`user_allow_other`) check!
    page.evaluate_async(&format!(
        "window.osDesktop.switchLocalUser({}, {})",
        json!(owner_user),
        json!(owner_pass)
    ))?;
    wait_for_desktop_ready(page)?;
    let allow_denied = exec_cmd(
        page,
        &[
            "/usr/bin/mount",
            "-t",
            "opfs",
            "-o",
            "allow_other",
            "opfs:root",
            "/mnt/local/pub",
        ],
        ExecOpts::default(),
    )?;
    assert_true(
        allow_denied.status != 0
            && (allow_denied.stderr.contains("user_allow_other")
                || allow_denied.stderr.contains("fuse.conf")),
        format!("expected fuse.conf refusal for unprivileged user: {allow_denied:?}"),
    )?;
    page.evaluate_async(r#"window.osDesktop.switchLocalUser('root', '')"#)?;
    wait_for_desktop_ready(page)?;
    let fuse_ro = exec_cmd(
        page,
        &["/usr/bin/sh", "-c", r#"printf "user_allow_other\n" > /etc/fuse.conf"#],
        ExecOpts { sudo: true, ..ExecOpts::default() },
    )?;
    assert_true(
        fuse_ro.status != 0,
        format!("expected EROFS writing strict RO /etc/fuse.conf directly: {fuse_ro:?}"),
    )?;
    exec_cmd_ok(
        page,
        &[
            "/usr/bin/sh",
            "-c",
            r#"rm -rf /var/tmp/fuse-confext-src && mkdir -p /var/tmp/fuse-confext-src/etc && printf "user_allow_other\n" > /var/tmp/fuse-confext-src/etc/fuse.conf && chmod 644 /var/tmp/fuse-confext-src/etc/fuse.conf"#,
        ],
        ExecOpts { sudo: true, ..ExecOpts::default() },
    )?;
    let _ = crate::e2e::common::build_signed_confext(
        page,
        "/var/tmp/fuse-confext-src",
        "fuse-allow",
        "1.0.0",
        &fuse_pub_key,
        None,
        false,
        None,
    )?;
    exec_cmd_ok(
        page,
        &["systemd-confext", "refresh", "--json"],
        ExecOpts { sudo: true, ..ExecOpts::default() },
    )?;
    page.evaluate_async(&format!(
        "window.osDesktop.switchLocalUser({}, {})",
        json!(owner_user),
        json!(owner_pass)
    ))?;
    wait_for_desktop_ready(page)?;
    let app = open_mounts_pane(page, "mounted")?;
    app.click_selector("[data-action='refresh']")?;
    let app = open_mounts_pane(page, "add")?;
    app.click_selector(r#"[data-add-mode="storage"]"#)?;
    app.wait_for(
        READY,
        POLL,
        r#"document.querySelector('[data-add-form] input[name="allow_other"]')?.disabled === false"#,
    )?;
    fill_frame_input(&app, r#"[data-add-form] input[name="name"]"#, "pub")?;
    set_frame_checkbox(page, &app, r#"[data-add-form] input[name="writable"]"#, true)?;
    set_frame_checkbox(page, &app, r#"[data-add-form] input[name="allow_other"]"#, true)?;
    click_frame_button(page, &app, "Mount storage")?;
    app.wait_for(
        READY,
        POLL,
        "(document.querySelector('[data-selected]')?.textContent || '').trim() === '/mnt/local/pub'",
    )?;
    app.wait_for(
        READY,
        POLL,
        "(document.querySelector('[data-user-mounts]')?.textContent || '').includes('allow_other')",
    )?;
    // Sections 1-4 ran as `ui_user` (uid 60003) and initialized OPFS `ROOT_INO` as `60003:60003 0o700`.
    // Now that `owner_user` (`60004`) has mounted `/mnt/local/pub` with `allow_other`, align OPFS
    // root ownership via `sudo chown` so `owner_user` can create `/mnt/local/pub/hello.txt` and
    // `chmod` `/mnt/local/pub`.
    exec_cmd_ok(
        page,
        &["/usr/bin/chown", "60004:60004", "/mnt/local/pub"],
        ExecOpts { sudo: true, ..ExecOpts::default() },
    )?;
    assert_eq_val(
        &exec_cmd_ok(
            page,
            &["/usr/bin/stat", "-c", "%u:%g", "/mnt/local/pub"],
            ExecOpts::default(),
        )?
        .stdout
        .trim(),
        &"60004:60004",
        "OPFS root ownership aligned for owner_user",
    )?;
    exec_cmd_ok(
        page,
        &["/usr/bin/sh", "-c", r#"printf "shared-local" > /mnt/local/pub/hello.txt && chmod 644 /mnt/local/pub/hello.txt"#],
        ExecOpts::default(),
    )?;
    exec_cmd_ok(page, &["/usr/bin/chmod", "0700", "/mnt/local/pub"], ExecOpts::default())?;
    let blocked_su = exec_cmd(
        page,
        &[
            "/usr/bin/sh",
            "-c",
            &format!("printf '%s\\n' '{other_pass}' | su {other_user} -c 'cat /mnt/local/pub/hello.txt'"),
        ],
        ExecOpts::default(),
    )?;
    assert_true(blocked_su.status != 0, "0700 allow_other mount must deny other user")?;
    exec_cmd_ok(page, &["/usr/bin/chmod", "0755", "/mnt/local/pub"], ExecOpts::default())?;
    let allowed_su = exec_cmd_ok(
        page,
        &[
            "/usr/bin/sh",
            "-c",
            &format!("printf '%s\\n' '{other_pass}' | su {other_user} -c 'cat /mnt/local/pub/hello.txt'"),
        ],
        ExecOpts::default(),
    )?;
    assert_eq_val(&allowed_su.stdout.trim(), &"shared-local", "0755 allow_other su read")?;
    exec_cmd_ok(page, &["/usr/bin/umount", "/mnt/local/pub"], ExecOpts::default())?;
    page.evaluate_async(r#"window.osDesktop.switchLocalUser('root', '')"#)?;
    wait_for_desktop_ready(page)?;
    let _ = exec_cmd(
        page,
        &["systemd-confext", "unmerge", "--json"],
        ExecOpts { sudo: true, ..ExecOpts::default() },
    );
    let _ = exec_cmd(
        page,
        &["importctl", "remove", "fuse-allow", "--class=confext", "--all", "--json"],
        ExecOpts { sudo: true, ..ExecOpts::default() },
    );

    // 6. M-10 + E-01: Offline mount & exportd IPC lifecycle with zero outbound requests.
    // `exportd` publish & per-user `exportd.service` strictly require a non-root session (`owner_user`).
    page.evaluate_async(&format!(
        "window.osDesktop.switchLocalUser({}, {})",
        json!(owner_user),
        json!(owner_pass)
    ))?;
    wait_for_desktop_ready(page)?;
    for cmd in ["mountctl", "mount", "umount", "findmnt", "mounts", "service", "ps", "cat", "exportctl"] {
        let _ = exec_cmd(page, &[cmd, "--help"], ExecOpts::default());
    }
    let _ = exec_cmd_ok(page, &["/usr/bin/cat", "/usr/share/gui/mounts/mounts.json"], ExecOpts::default())?;
    let offline_dir = format!("/home/{owner_user}/export-off-{}", unique_suffix());
    exec_cmd_ok(page, &["/usr/bin/mkdir", &offline_dir], ExecOpts::default())?;
    exec_cmd_ok(
        page,
        &["/usr/bin/dash", "-c", r#"printf original > "$1/file""#, "sh", &offline_dir],
        ExecOpts::default(),
    )?;

    page.clear_requests();
    page.set_offline(true)?;
    let offline_res = (|| -> Result<()> {
        mount_storage_via_ui(page, "project", false)?;
        let findmnt_out = exec_cmd_ok(page, &["/usr/bin/findmnt", "/mnt/local/project"], ExecOpts::default())?.stdout;
        assert_true(findmnt_out.contains("opfs"), format!("offline findmnt missing opfs: {findmnt_out}"))?;
        exec_cmd_ok(page, &["/usr/bin/umount", "/mnt/local/project"], ExecOpts::default())?;

        // Offline exportd publish -> sharefs ipc mount -> service stop teardown -> source intact.
        let pub_out = exec_cmd_ok(
            page,
            &["/usr/bin/exportctl", "publish", "--ipc-only", "--json", "--rw", &offline_dir],
            ExecOpts::default(),
        )?
        .stdout;
        let pub_json: Value = serde_json::from_str(&pub_out)
            .map_err(|e| CdpError::Message(format!("invalid exportctl json: {e} ({pub_out})")))?;
        let grant_id = pub_json["export"]["id"]
            .as_str()
            .ok_or_else(|| CdpError::Message(format!("missing export id: {pub_json}")))?;
        exec_cmd_ok(
            page,
            &[
                "/usr/bin/mount",
                "-t",
                "sharefs",
                "-o",
                "transport=ipc",
                &format!("osfs:{grant_id}"),
                "/mnt/shared/offline",
            ],
            ExecOpts::default(),
        )?;
        assert_eq_val(
            &exec_cmd_ok(page, &["/usr/bin/cat", "/mnt/shared/offline/file"], ExecOpts::default())?.stdout,
            &"original".to_owned(),
            "offline IPC sharefs read",
        )?;
        exec_cmd_ok(
            page,
            &["/usr/bin/service", "--user", "stop", "exportd.service"],
            ExecOpts::default(),
        )?;
        let after_stop = exec_cmd(page, &["/usr/bin/cat", "/mnt/shared/offline/file"], ExecOpts::default())?;
        assert_true(after_stop.status != 0, "sharefs read must fail after exportd stop")?;
        assert_eq_val(
            &exec_cmd_ok(page, &["/usr/bin/cat", &format!("{offline_dir}/file")], ExecOpts::default())?.stdout,
            &"original".to_owned(),
            "source intact after exportd stop",
        )?;
        let relay_reqs: Vec<_> = page
            .requested_urls()
            .into_iter()
            .filter(|u| u.contains("/api/mounts/"))
            .collect();
        assert_true(relay_reqs.is_empty(), format!("unexpected offline relay requests: {relay_reqs:?}"))?;
        Ok(())
    })();
    page.set_offline(false)?;
    let _ = exec_cmd(page, &["/usr/bin/umount", "/mnt/shared/offline"], ExecOpts::default());
    let _ = exec_cmd(page, &["/usr/bin/service", "--user", "start", "exportd.service"], ExecOpts::default());
    offline_res?;

    // 6b. M-07: Late picker grant discarded when os:login-changed fires before resolution.
    // Run after Steps 1..6 because `os:login-changed` triggers kernel `login_refresh`.
    let app = open_mounts_pane(page, "add")?;
    app.click_selector(r#"[data-add-mode="host"]"#)?;
    page.evaluate(
        r#"(() => {
            window.showDirectoryPicker = () => new Promise(resolve => { window.lateMountPicker = resolve; });
        })()"#,
    )?;
    click_frame_button(page, &app, "Choose folder…")?;
    page.wait_for(READY, POLL, "typeof window.lateMountPicker === 'function'")?;
    page.evaluate("(() => { window.dispatchEvent(new Event('os:login-changed')); window.lateMountPicker({ kind: 'directory' }); })()")?;
    app.wait_for(
        READY,
        POLL,
        "(document.querySelector('.mount-notice')?.textContent || '').includes('Session changed')",
    )?;
    let post_late = mountctl_json(page, &["attachments"], false)?;
    assert_true(
        !post_late["attachments"]
            .as_array()
            .is_some_and(|a| a.iter().any(|x| x["target"] == "/mnt/local/project")),
        format!("late picker grant unexpectedly attached: {post_late}"),
    )?;

    // 7. M-08: Saved host-folder consent persists in IndexedDB across reload and renews via `Renew & Mount`.
    // Use an isolated BrowserContext so `page`'s `os:login-changed` BroadcastChannel cannot interfere.
    let saved_dir = TempDir::new("os-mount-saved")?;
    fs::write(saved_dir.path().join("note"), "saved source")?;
    let saved_name = saved_dir
        .path()
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| CdpError::Message("invalid saved dir name".into()))?
        .to_owned();

    let m08_ctx = ctx.browser.new_context()?;
    let m08_page = m08_ctx.new_page()?;
    m08_page.add_init_script("delete globalThis.SharedWorker;")?;
    m08_page.navigate(&format!("{}/", ctx.base_url))?;
    m08_page.wait_for(
        READY,
        POLL,
        "typeof window.os?.exec === 'function' && Boolean(window.os?.localMounts)",
    )?;
    wait_for_user_services(&m08_page)?;

    let ungranted_cli = exec_cmd(
        &m08_page,
        &["/usr/bin/mount", "-t", "hostfs", "/mnt/local/project"],
        ExecOpts::default(),
    )?;
    assert_true(
        ungranted_cli.status != 0
            && (ungranted_cli.stderr.contains("Choose a folder in Mounts")
                || ungranted_cli.stderr.contains("EACCES")),
        format!("expected hostfs CLI refusal without grant: {ungranted_cli:?}"),
    )?;

    let drop_saved = |p: &Page<'_>| -> Result<()> {
        drop_os_directory(p, saved_dir.path(), "savedMountSelection", false)?;
        p.evaluate("window.showDirectoryPicker = () => Promise.resolve(window.savedMountSelection)")?;
        Ok(())
    };
    drop_saved(&m08_page)?;
    let m08_app = open_mounts_pane(&m08_page, "add")?;
    set_frame_checkbox(&m08_page, &m08_app, r#"[data-add-form] input[name="save"]"#, true)?;
    click_frame_button(&m08_page, &m08_app, "Choose folder…")?;
    wait_selected_mount(&m08_app, "/mnt/local/project", "step7 M-08 initial save mount")?;
    let attachments = mountctl_json(&m08_page, &["attachments"], false)?;
    let source_id = attachments["attachments"]
        .as_array()
        .and_then(|a| a.iter().find(|x| x["target"] == "/mnt/local/project"))
        .and_then(|x| x["source_id"].as_str())
        .ok_or_else(|| CdpError::Message(format!("missing source_id: {attachments}")))?
        .to_owned();
    exec_cmd_ok(&m08_page, &["/usr/bin/umount", "/mnt/local/project"], ExecOpts::default())?;

    // Reload page and confirm saved source persists across reload!
    m08_page.reload()?;
    m08_page.wait_for(
        READY,
        POLL,
        "typeof window.os?.exec === 'function' && Boolean(window.os?.localMounts)",
    )?;
    wait_for_user_services(&m08_page)?;
    let m08_app = open_mounts_pane(&m08_page, "mounted")?;
    {
        let start = Instant::now();
        loop {
            let sources = mountctl_json(&m08_page, &["sources"], false)?;
            let is_saved = sources["sources"]
                .as_array()
                .is_some_and(|s| s.iter().any(|x| x["id"] == source_id && x["saved"] == true));
            if is_saved {
                break;
            }
            assert_true(
                start.elapsed() < Duration::from_secs(20),
                format!("saved source {source_id} not persisted after reload: {sources}"),
            )?;
            thread::sleep(POLL);
        }
    }

    // Patch queryPermission in kernel/executor workers to return 'prompt' -> CLI attach returns needs_renewal.
    let set_worker_prompt = |p: &Page<'_>, enabled: bool| -> Result<()> {
        let js = format!(
            r#"(() => {{
                const proto = globalThis.FileSystemHandle?.prototype;
                if (!proto) return false;
                const original = globalThis.originalMountQuery ??= proto.queryPermission;
                const targetName = {name};
                proto.queryPermission = {enabled}
                    ? function(options) {{ return this.name === targetName ? Promise.resolve('prompt') : original.call(this, options); }}
                    : original;
                return true;
            }})()"#,
            name = json!(saved_name),
            enabled = enabled,
        );
        let urls = p.worker_urls();
        p.evaluate_worker("client-kernel", &js)?;
        if urls
            .iter()
            .any(|u| u.contains("executor") && !u.contains("wasi-process"))
        {
            let _ = p.evaluate_worker("executor", &js);
        }
        Ok(())
    };
    drop_saved(&m08_page)?;
    set_worker_prompt(&m08_page, true)?;
    let denied_attach = exec_cmd(
        &m08_page,
        &["/usr/bin/mountctl", "--json", "attach", "-t", "hostfs", &source_id, "/mnt/local/project"],
        ExecOpts::default(),
    )?;
    let denied_json: Value = serde_json::from_str(&denied_attach.stdout).map_err(|e| {
        CdpError::Message(format!(
            "invalid needs_renewal JSON: {e} ({})",
            denied_attach.stdout
        ))
    })?;
    assert_eq_val(&denied_json["errno"], &json!("EACCES"), "needs_renewal errno")?;
    assert_eq_val(
        &denied_json["error"]["kind"],
        &json!("needs_renewal"),
        "needs_renewal kind",
    )?;
    assert_eq_val(
        &denied_json["error"]["source_id"],
        &json!(source_id),
        "needs_renewal source_id",
    )?;

    // Intercept requestPermission in the page so we can restore worker permission once Renew & Mount triggers it.
    m08_page.evaluate(
        r#"(() => {
            const original = FileSystemHandle.prototype.requestPermission;
            window.__renewalRequested = false;
            FileSystemHandle.prototype.requestPermission = function(options) {
                window.renewalHadActivation = navigator.userActivation.isActive;
                const decision = original.call(this, options);
                window.__renewalRequested = true;
                return new Promise(resolve => {
                    window.__completeRenewal = () => decision.then(resolve);
                });
            };
        })()"#,
    )?;
    m08_app.click_selector("[data-action='refresh']")?;
    m08_app.click_selector("[data-subview='saved']")?;
    click_frame_button(&m08_page, &m08_app, "Renew & Mount")?;
    m08_page.wait_for(READY, POLL, "window.__renewalRequested === true")?;
    set_worker_prompt(&m08_page, false)?;
    m08_page.evaluate("window.__completeRenewal()")?;

    wait_selected_mount(&m08_app, "/mnt/local/project", "step7 M-08 renew mount")?;
    assert_eq_val(
        &m08_page.evaluate("window.renewalHadActivation")?,
        &json!(true),
        "Renew & Mount preserved userActivation",
    )?;
    let cat_saved = exec_cmd_ok(&m08_page, &["/usr/bin/cat", "/mnt/local/project/note"], ExecOpts::default())?;
    assert_true(
        cat_saved.stdout.contains("saved source"),
        format!("unexpected renewed host file content: {:?}", cat_saved.stdout),
    )?;
    no_exceptions(&m08_page)?;
    no_exceptions(page)
}

// ============================================================================
// Suite 3: shared-mounts-webrtc
// ============================================================================

struct RelayPeer<'c> {
    page: Page<'c>,
    relay_uid: u64,
    local_uid: u64,
    key_id_hex: String,
}

fn init_relay_peer<'c>(
    ctx: &SuiteContext<'_>,
    bctx: &'c crate::cdp::BrowserContext<'_>,
) -> Result<RelayPeer<'c>> {
    let page = bctx.new_page()?;
    page.navigate(&format!("{}/", ctx.base_url))?;
    page.wait_for(
        READY,
        POLL,
        "Boolean(window.os?.shareMount && window.os?.sharedMounts)",
    )?;
    wait_for_desktop_ready(&page)?;
    // Phase 4 (#135): Fresh boot is root-only (`uid=0`), while `exportd` Publish strictly
    // requires a non-root session. Provision and switch to an unprivileged `homed` user
    // BEFORE `wait_for_user_services` and `cloud_sign_in` so `exportd` and `relay_credential`
    // bind cleanly to the non-root `local_uid`.
    let homed_user = format!("rly{}", &unique_suffix()[..5]);
    let homed_pass = "relay-homed-pass-1";
    let _ = crate::e2e::common::provision_homed_user(
        &page,
        "/var/tmp/e2e-relay-homed.key",
        &homed_user,
        homed_pass,
        Some(60003),
        &["wheel"],
    )?;
    page.evaluate_async(&format!(
        "window.osDesktop.switchLocalUser({}, {})",
        json!(homed_user),
        json!(homed_pass)
    ))?;
    wait_for_desktop_ready(&page)?;
    let local_uid = wait_for_user_services(&page)?;
    assert_eq_val(&local_uid, &60003u64, "relay peer non-root homed uid")?;

    let username = format!("share{}", unique_suffix());
    let password = format!("pw-{}-{}", unique_suffix(), unique_suffix());
    let mut http = ctx.http_client()?;
    let reg = api_register_user(&mut http, &username, &password, false)?;
    assert_true(
        reg.ok(),
        format!("relay user registration failed ({}): {}", reg.status(), reg.text()),
    )?;
    cloud_sign_in(
        &page,
        &username,
        &password,
        Some(json!({
            "cloud_fs": false,
            "devices": [],
            "containers": false,
            "relay": true,
        })),
    )?;
    let shared_info = page.evaluate_async("window.os.sharedMounts()")?;
    let relay_uid = shared_info["uid"]
        .as_u64()
        .ok_or_else(|| CdpError::Message(format!("sharedMounts missing uid: {shared_info}")))?;
    let key_id_val = page.evaluate_async(
        r#"(async () => {
            window.__mountSas = [];
            window.addEventListener('os:mount-sas', e => {
                if (e?.detail) window.__mountSas.push(e.detail);
            });
            const m = location.pathname.match(/^(\/boot\/releases\/[a-f0-9]{96}\/assets)(?:\/|$)/);
            const prefix = m ? m[1] : '';
            const pqc = await import(prefix + '/pqc-tunnel.js');
            await pqc.default(prefix + '/pqc_tunnel_bg.wasm');
            const kp = pqc.wasm_generate_identity_keypair();
            window.__mountIdentitySeed = kp.seed;
            window.__mountKeyIdHex = kp.key_id_hex;
            return kp.key_id_hex;
        })()"#,
    )?;
    let key_id_hex = key_id_val
        .as_str()
        .filter(|k| k.len() == 96 && k.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
        .ok_or_else(|| CdpError::Message(format!("invalid peer ML-DSA-87 key_id_hex: {key_id_val}")))?
        .to_owned();
    Ok(RelayPeer {
        page,
        relay_uid,
        local_uid,
        key_id_hex,
    })
}

fn assert_matching_mount_sas(owner: &Page<'_>, peer: &Page<'_>, share_id: &str, label: &str) -> Result<()> {
    let pred = format!(
        "Array.isArray(window.__mountSas) && window.__mountSas.some(s => s?.shareId === {})",
        json!(share_id)
    );
    owner.wait_for(READY, POLL, &pred)?;
    peer.wait_for(READY, POLL, &pred)?;
    let owner_sas = owner.evaluate(&format!(
        "window.__mountSas.filter(s => s?.shareId === {})",
        json!(share_id)
    ))?;
    let peer_sas = peer.evaluate(&format!(
        "window.__mountSas.filter(s => s?.shareId === {})",
        json!(share_id)
    ))?;
    let peer_last = peer_sas
        .as_array()
        .and_then(|a| a.last())
        .ok_or_else(|| CdpError::Message(format!("{label}: missing peer os:mount-sas event")))?;
    let fp = peer_last["sasFingerprint"]
        .as_str()
        .ok_or_else(|| CdpError::Message(format!("{label}: missing sasFingerprint: {peer_last}")))?;
    let valid_fp = fp.len() == 29
        && fp
            .split('-')
            .enumerate()
            .all(|(idx, grp)| idx < 6 && grp.len() == 4 && grp.bytes().all(|b| matches!(b, b'0'..=b'9' | b'A'..=b'F')));
    assert_true(valid_fp, format!("{label}: invalid SHA-384 SAS format: {fp:?}"))?;
    let peer_kid = peer_last["peerKeyIdHex"].as_str().unwrap_or_default();
    assert_true(
        peer_kid.len() == 96 && peer_kid.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
        format!("{label}: invalid peerKeyIdHex: {peer_kid:?}"),
    )?;
    let matched = owner_sas.as_array().is_some_and(|rows| {
        rows.iter().any(|r| {
            r["sasFingerprint"].as_str() == Some(fp)
                && r["peerKeyIdHex"].as_str().is_some_and(|k| {
                    k.len() == 96 && k.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) && k != peer_kid
                })
        })
    });
    assert_true(
        matched,
        format!("{label}: owner/peer SAS mismatch for {share_id}: owner={owner_sas} peer={peer_sas}"),
    )
}

fn write_local_file(page: &Page<'_>, path: &str, bytes: &[u8]) -> Result<()> {
    let b64 = STANDARD.encode(bytes);
    let results = page_sys(
        page,
        json!([
            {"open": {"path": path, "flags": 0o1101}},
            {"pwrite": {"fd": {"ref": 0}, "data": b64}},
            {"close": {"fd": {"ref": 0}}},
        ]),
        false,
    )?;
    assert_true(
        results.iter().all(|r| r.get("ok").is_some()),
        format!("write_local_file({path}) failed: {results:?}"),
    )
}

fn read_shared_file(page: &Page<'_>, mount_name: &str, rel_file: &str) -> Result<(u16, String)> {
    let val = page.evaluate_async(&format!(
        r#"(async () => {{
            try {{
                const r = await fetch('/api/file?path=' + encodeURIComponent('/mnt/shared/' + {name} + '/' + {file}));
                return {{ status: r.status, text: await r.text() }};
            }} catch (err) {{
                return {{ status: 0, text: String(err?.message ?? err) }};
            }}
        }})()"#,
        name = json!(mount_name),
        file = json!(rel_file),
    ))?;
    Ok((
        val["status"].as_u64().unwrap_or(0) as u16,
        val["text"].as_str().unwrap_or_default().to_owned(),
    ))
}

fn setfacl_rx(owner: &Page<'_>, target_uid: u64, path: &str, recursive: bool) -> Result<()> {
    let spec = format!("u:{target_uid}:rx");
    let mut argv = vec!["/usr/bin/setfacl"];
    if recursive {
        argv.push("-R");
    }
    argv.extend_from_slice(&["-m", &spec, path]);
    let res = exec_cmd_ok(owner, &argv, ExecOpts { cwd: Some("/"), ..ExecOpts::default() })?;
    assert_eq_val(&res.stdout, &String::new(), "setfacl stdout")
}

fn relay_worker_request(page: &Page<'_>, path: &str, body: Value, extra_headers: Value) -> Result<Value> {
    page.evaluate_worker(
        "client-kernel.js",
        &format!(
            r#"(async () => {{
                const uid = JSON.parse(self.kernel.workspace_credentials()).uid;
                const response = await fetch('/api/mounts/' + {path}, {{
                    method: 'POST',
                    credentials: 'omit',
                    headers: {{
                        'Content-Type': 'application/json',
                        ...JSON.parse(self.kernel.relay_credential(uid)),
                        ...{headers},
                    }},
                    body: JSON.stringify({body}),
                }});
                return {{ status: response.status, value: await response.json() }};
            }})()"#,
            path = json!(path),
            headers = extra_headers,
            body = body,
        ),
    )
}

fn shared_mounts_webrtc(ctx: &SuiteContext<'_>) -> Result<()> {
    if !ctx.is_wrangler {
        return Ok(());
    }

    let owner_ctx = ctx.browser.new_context()?;
    let receiver_ctx = ctx.browser.new_context()?;
    let stranger_ctx = ctx.browser.new_context()?;
    let owner = init_relay_peer(ctx, &owner_ctx)?;
    let receiver = init_relay_peer(ctx, &receiver_ctx)?;
    let stranger = init_relay_peer(ctx, &stranger_ctx)?;
    assert_true(
        owner.relay_uid != receiver.relay_uid
            && receiver.relay_uid != stranger.relay_uid
            && owner.relay_uid != stranger.relay_uid,
        format!(
            "relay UIDs must be distinct: owner={} receiver={} stranger={}",
            owner.relay_uid, receiver.relay_uid, stranger.relay_uid
        ),
    )?;

    // 1. Mount OPFS source in owner and populate files + subdir + symlink escape probe.
    owner.page.evaluate_async(
        "window.os.mountLocal({ name: 'source', storage: true, writable: true, execute: true, cloud: false })",
    )?;
    write_local_file(&owner.page, "/mnt/local/source/text", b"OWNER_PRIVATE_DATA")?;
    write_local_file(&owner.page, "/mnt/local/source/secret", b"SECRET")?;
    page_call(
        &owner.page,
        json!({"mkdir": {"path": "/mnt/local/source/folder", "mode": 0o700}}),
        false,
    )?;
    write_local_file(&owner.page, "/mnt/local/source/folder/inside.txt", b"INSIDE")?;
    exec_cmd_ok(
        &owner.page,
        &["/usr/bin/ln", "-s", "../private", "/mnt/local/source/outside"],
        ExecOpts::default(),
    )?;

    let client_pins = json!({
        receiver.relay_uid.to_string(): receiver.key_id_hex,
        stranger.relay_uid.to_string(): stranger.key_id_hex,
    });

    // 2. Relay explicit mount, ML-DSA-87 key pinning, setfacl admission, RO ceiling,
    //    live-fd ACL revocation, default ACL inheritance, and forged relay-control rejection.
    let grant = owner.page.evaluate_async(&format!(
        "window.os.shareMount({{ path: '/mnt/local/source', name: 'project', seconds: 300 }}, {{ p2p: false, identitySeed: window.__mountIdentitySeed.slice(), expectedClientKeyIds: {pins} }})",
        pins = client_pins,
    ))?;
    let grant_id = grant["id"]
        .as_str()
        .ok_or_else(|| CdpError::Message(format!("missing grant id: {grant}")))?
        .to_owned();
    let grant_addr = grant["address"]
        .as_str()
        .ok_or_else(|| CdpError::Message(format!("missing grant address: {grant}")))?
        .to_owned();
    assert_eq_val(
        &grant["exporter_key_id"].as_str().map(str::to_owned),
        &Some(owner.key_id_hex.clone()),
        "published grant embeds exporter ML-DSA-87 key_id",
    )?;
    let grant_pinned_addr = grant["pinned_address"]
        .as_str()
        .ok_or_else(|| CdpError::Message(format!("missing grant pinned_address: {grant}")))?
        .to_owned();
    assert_eq_val(
        &grant_pinned_addr,
        &format!("osfs:{grant_id}.{}", owner.key_id_hex),
        "published grant pinned_address format",
    )?;

    assert_eq_val(&receiver.page.evaluate_async("window.os.localMountList()")?, &json!([]), "receiver starts empty")?;
    let pre_acl = receiver.page.evaluate_async(&format!(
        "window.os.attachShared({{ address: {}, name: 'project', cloud: false }}, {{ p2p: false, identitySeed: window.__mountIdentitySeed.slice() }}).then(() => null, e => String(e?.message ?? e))",
        json!(grant_pinned_addr)
    ))?;
    assert_true(
        pre_acl.as_str().is_some_and(|s| s.contains("Permission denied")),
        format!("expected Permission denied before setfacl, got {pre_acl}"),
    )?;

    // Grant non-recursive ACL on dir + text (leaving secret unauthorized).
    setfacl_rx(&owner.page, receiver.relay_uid, "/mnt/local/source", false)?;
    setfacl_rx(&owner.page, receiver.relay_uid, "/mnt/local/source/text", false)?;

    // Unpinned bare `osfs:<id>` attach opens the default blocking mounter SAS dialog
    // (never auto-accepts silently); rejecting returns EACCES, and suppressing via
    // `os:mount-sas-confirm` `preventDefault()` without `respond()` fails closed with EACCES.
    receiver.page.evaluate(&format!(
        "window.__unpinnedTargetReject = window.os.attachShared({{ address: {}, name: 'unpinned', cloud: false, transport: 'relay' }}, {{ p2p: false, identitySeed: window.__mountIdentitySeed.slice() }}).then(() => null, e => String(e?.message ?? e)); true;",
        json!(grant_addr)
    ))?;
    receiver.page.wait_for(
        READY,
        POLL,
        &format!(
            "(() => {{ const d = document.querySelector('dialog[data-mount-sas-dialog][open]'); return Boolean(d && d.dataset.shareId === {} && d.dataset.role === 'target'); }})()",
            json!(grant_id)
        ),
    )?;
    receiver.page.evaluate("document.querySelector('dialog[data-mount-sas-dialog] button[data-mount-sas-reject]')?.click();")?;
    let unpinned_err = receiver.page.evaluate_async("window.__unpinnedTargetReject")?;
    assert_true(
        unpinned_err.as_str().is_some_and(|s| s.contains("Permission denied") || s.contains("EACCES")),
        format!("expected EACCES when mounter rejects default SAS dialog for unpinned mount, got {unpinned_err}"),
    )?;
    receiver.page.evaluate(
        r#"(() => {
            window.__suppressTargetMountSas = e => { e.preventDefault(); };
            window.addEventListener('os:mount-sas-confirm', window.__suppressTargetMountSas);
        })()"#,
    )?;
    let unpinned_suppressed_err = receiver.page.evaluate_async(&format!(
        "window.os.attachShared({{ address: {}, name: 'unpinned-sup', cloud: false, transport: 'relay' }}, {{ p2p: false, identitySeed: window.__mountIdentitySeed.slice() }}).then(() => null, e => String(e?.message ?? e))",
        json!(grant_addr)
    ))?;
    receiver.page.evaluate("window.removeEventListener('os:mount-sas-confirm', window.__suppressTargetMountSas);")?;
    assert_true(
        unpinned_suppressed_err.as_str().is_some_and(|s| s.contains("Permission denied") || s.contains("EACCES")),
        format!("expected EACCES for unpinned mount with suppressed SAS confirmation, got {unpinned_suppressed_err}"),
    )?;

    // Substituted / mismatched exporter ML-DSA-87 pin (simulated MITM key) MUST fail closed (EACCES).
    let wrong_pin_err = receiver.page.evaluate_async(&format!(
        "window.os.attachShared({{ address: {}, name: 'badpin', cloud: false, transport: 'relay' }}, {{ p2p: false, identitySeed: window.__mountIdentitySeed.slice(), expectedPeerKeyId: {} }}).then(() => null, e => String(e?.message ?? e))",
        json!(grant_addr),
        json!(stranger.key_id_hex),
    ))?;
    assert_true(
        wrong_pin_err.as_str().is_some_and(|s| s.contains("Permission denied") || s.contains("EACCES")),
        format!("expected EACCES for mismatched ML-DSA-87 pin, got {wrong_pin_err}"),
    )?;

    receiver.page.evaluate_async(&format!(
        "window.os.attachShared({{ address: {}, name: 'project', cloud: false, transport: 'relay' }}, {{ p2p: false, identitySeed: window.__mountIdentitySeed.slice() }})",
        json!(grant_pinned_addr)
    ))?;
    receiver.page.wait_for(
        READY,
        POLL,
        "window.os.mountTransports().then(t => t.mounts.find(m => m.path === '/mnt/shared/project')?.mode === 'relay')",
    )?;
    assert_matching_mount_sas(&owner.page, &receiver.page, &grant_id, "relay mount pqc-tunnel SAS")?;
    assert_eq_val(
        &read_shared_file(&receiver.page, "project", "text")?,
        &(200, "OWNER_PRIVATE_DATA".to_owned()),
        "relay authorized file read",
    )?;
    assert_true(
        read_shared_file(&receiver.page, "project", "secret")?.0 != 200,
        "unauthorized sibling file must be denied",
    )?;
    let stranger_err = stranger.page.evaluate_async(&format!(
        "window.os.attachShared({{ address: {}, name: 'project', cloud: false }}, {{ p2p: false, identitySeed: window.__mountIdentitySeed.slice() }}).then(() => null, e => String(e?.message ?? e))",
        json!(grant_pinned_addr)
    ))?;
    assert_true(stranger_err.is_string(), "stranger must not attach")?;

    // Check owner UID, getfacl, RO ceiling, symlink escape refusal, and live-fd ACL revocation!
    let stat_text = page_call(&receiver.page, json!({"stat": {"path": "/mnt/shared/project/text"}}), false)?;
    assert_eq_val(&stat_text["uid"], &json!(owner.local_uid), "shared stat uid")?;
    let getfacl = exec_cmd_ok(
        &receiver.page,
        &["/usr/bin/getfacl", "-n", "/mnt/shared/project/text"],
        ExecOpts::default(),
    )?;
    assert_true(
        getfacl.stdout.contains(&receiver.relay_uid.to_string()),
        format!("getfacl missing receiver uid: {}", getfacl.stdout),
    )?;
    let chmod_err = page_errno(
        &receiver.page,
        json!({"chmod": {"path": "/mnt/shared/project/text", "mode": 0o777}}),
        false,
    )?;
    assert_true(
        matches!(chmod_err.as_deref(), Some("EPERM" | "EROFS")),
        format!("expected EPERM/EROFS on chmod, got {chmod_err:?}"),
    )?;
    assert_eq_val(
        &page_errno(&receiver.page, json!({"open": {"path": "/mnt/shared/project/text", "flags": 1}}), false)?,
        &Some("EROFS".to_owned()),
        "RO write open returns EROFS",
    )?;
    let sym_err = page_errno(&receiver.page, json!({"open": {"path": "/mnt/shared/project/outside"}}), false)?;
    assert_true(
        matches!(sym_err.as_deref(), Some("EACCES" | "ELOOP")),
        format!("expected EACCES/ELOOP on symlink escape, got {sym_err:?}"),
    )?;
    let escape_err = page_errno(&receiver.page, json!({"stat": {"path": "/mnt/shared/project/../secret"}}), false)?;
    assert_true(
        matches!(escape_err.as_deref(), Some("EACCES" | "ENOENT")),
        format!("expected EACCES/ENOENT on .. escape, got {escape_err:?}"),
    )?;

    // Live-fd ACL revocation: open fd -> setfacl -x -> pread on held fd immediately gets EACCES!
    let opened = page_call(&receiver.page, json!({"open": {"path": "/mnt/shared/project/text"}}), false)?;
    let held_fd = opened["fd"].as_i64().ok_or_else(|| CdpError::Message(format!("bad fd: {opened}")))?;
    exec_cmd_ok(
        &owner.page,
        &["/usr/bin/setfacl", "-x", &format!("u:{}", receiver.relay_uid), "/mnt/local/source/text"],
        ExecOpts::default(),
    )?;
    assert_eq_val(
        &page_errno(&receiver.page, json!({"pread": {"fd": held_fd, "count": 10}}), false)?,
        &Some("EACCES".to_owned()),
        "live-fd pread after setfacl -x returns EACCES",
    )?;
    let _ = page_call(&receiver.page, json!({"close": {"fd": held_fd}}), false);

    // Default ACL inheritance applies to newly created file without retroactively exposing secret.
    exec_cmd_ok(
        &owner.page,
        &["/usr/bin/setfacl", "-m", &format!("d:u:{}:rx", receiver.relay_uid), "/mnt/local/source"],
        ExecOpts::default(),
    )?;
    write_local_file(&owner.page, "/mnt/local/source/new", b"INHERITED")?;
    assert_eq_val(
        &read_shared_file(&receiver.page, "project", "new")?,
        &(200, "INHERITED".to_owned()),
        "default ACL inherited by new file",
    )?;
    assert_true(
        read_shared_file(&receiver.page, "project", "secret")?.0 != 200,
        "old secret still denied after default ACL",
    )?;

    // Forged relay admission / cross-account revoke checks via client-kernel worker.
    assert_eq_val(
        &relay_worker_request(&receiver.page, "enroll", json!({"label": "legacy"}), json!({}))?["value"]["errno"],
        &json!("ENOSYS"),
        "legacy relay enroll ENOSYS",
    )?;
    assert_eq_val(
        &relay_worker_request(&receiver.page, &format!("revoke/{grant_id}"), json!({}), json!({}))?["value"]["errno"],
        &json!("EACCES"),
        "cross-account relay revoke EACCES",
    )?;
    assert_eq_val(
        &relay_worker_request(
            &receiver.page,
            &format!("connect/{grant_id}"),
            json!({"write": false, "execute": false}),
            json!({"X-Process-Token": "fake"}),
        )?["value"]["errno"],
        &json!("EACCES"),
        "fake process token EACCES",
    )?;
    assert_eq_val(
        &relay_worker_request(
            &receiver.page,
            &format!("connect/{grant_id}"),
            json!({"password": "must-never-reach-relay", "write": false, "execute": false}),
            json!({}),
        )?["value"]["errno"],
        &json!("EINVAL"),
        "relay rejects export password field with EINVAL",
    )?;
    let forged = relay_worker_request(
        &receiver.page,
        &format!("connect/{grant_id}"),
        json!({"write": false, "execute": false, "identity": {"id": owner.relay_uid}, "authenticated": true}),
        json!({"X-OS-Mount-Identity": json!({"id": owner.relay_uid, "group": owner.relay_uid, "groups": []}).to_string()}),
    )?;
    let forged_uid = forged["value"]["uid"]
        .as_u64()
        .ok_or_else(|| CdpError::Message(format!("unexpected forged connect response: {forged}")))?;
    assert_eq_val(
        &(0x8000_0000u64 + forged_uid),
        &receiver.relay_uid,
        "forged X-OS-Mount-Identity cannot impersonate owner",
    )?;

    // 3. Files app browsing `/mnt/shared/project` and its subdirectories + live Refresh.
    setfacl_rx(&owner.page, receiver.relay_uid, "/mnt/local/source", true)?;
    let files = browse_files(&receiver.page, "/mnt/shared/project")?;
    files.wait_for(
        READY,
        POLL,
        "(() => { const names = [...document.querySelectorAll('.filename-text')].map(e => e.textContent); return names.includes('folder/') && names.includes('text'); })()",
    )?;
    let folder_pt = files.evaluate(
        r#"(() => {
            const el = [...document.querySelectorAll('.file')].find(f => (f.textContent || '').includes('folder/'));
            if (!el) throw new Error('missing folder/ row');
            const r = el.getBoundingClientRect();
            return { x: r.left + r.width / 2, y: r.top + r.height / 2 };
        })()"#,
    )?;
    let (vx, vy) = files.viewport_point(
        folder_pt["x"].as_f64().unwrap(),
        folder_pt["y"].as_f64().unwrap(),
    )?;
    receiver.page.click_point(vx, vy)?;
    files.wait_for(
        READY,
        POLL,
        "JSON.stringify([...document.querySelectorAll('.filename-text')].map(e => e.textContent)) === JSON.stringify(['inside.txt'])",
    )?;
    assert_eq_val(&files.evaluate("document.querySelectorAll('.error').length")?, &json!(0), "Files zero errors")?;
    assert_eq_val(
        &files.evaluate("(document.querySelector('.directory-error')?.textContent || '').trim()")?,
        &json!(""),
        "Files empty directory-error",
    )?;
    write_local_file(&owner.page, "/mnt/local/source/folder/later.txt", b"LATER")?;
    setfacl_rx(&owner.page, receiver.relay_uid, "/mnt/local/source/folder/later.txt", false)?;
    files.click_selector(".files-refresh")?;
    files.wait_for(
        READY,
        POLL,
        "JSON.stringify([...document.querySelectorAll('.filename-text')].map(e => e.textContent)) === JSON.stringify(['inside.txt', 'later.txt'])",
    )?;
    assert_eq_val(
        &files.evaluate("document.querySelector('input.location')?.value")?,
        &json!("/mnt/shared/project/folder"),
        "Files stayed in /mnt/shared/project/folder",
    )?;

    // 4. Remote executable requires explicit execute:true mount, and exportd holds source EBUSY until revoked!
    write_local_file(&owner.page, "/mnt/local/source/tool", &build_wasi_noop_wasm())?;
    exec_cmd_ok(&owner.page, &["/usr/bin/chmod", "700", "/mnt/local/source/tool"], ExecOpts::default())?;
    setfacl_rx(&owner.page, receiver.relay_uid, "/mnt/local/source/tool", false)?;
    let noexec_err = receiver.page.evaluate_async(
        "window.os.exec([['/mnt/shared/project/tool']], { cwd: '/', stdin: '' }).then(r => ({ ok: r }), e => ({ err: String(e?.message ?? e) }))",
    )?;
    assert_true(
        noexec_err["err"]
            .as_str()
            .is_some_and(|s| s.contains("Permission") || s.contains("EACCES")),
        format!("expected Permission/EACCES without execute:true, got {noexec_err}"),
    )?;
    receiver.page.evaluate_async(&format!(
        "window.os.attachShared({{ address: {}, name: 'tools', cloud: false, execute: true }}, {{ p2p: false, identitySeed: window.__mountIdentitySeed.slice() }})",
        json!(grant_pinned_addr)
    ))?;
    exec_cmd_ok(&receiver.page, &["/mnt/shared/tools/tool"], ExecOpts::default())?;

    let ebusy_err = owner.page.evaluate_async(
        "window.os.unmountLocal('/mnt/local/source').then(() => null, e => String(e?.errno ?? e?.message ?? e))",
    )?;
    assert_true(
        ebusy_err.as_str().is_some_and(|s| s.contains("EBUSY")),
        format!("expected EBUSY unmounting exported source, got {ebusy_err}"),
    )?;
    owner.page.evaluate_async(&format!("window.os.revokeMount({})", json!(grant_id)))?;
    owner.page.evaluate_async("window.os.unmountLocal('/mnt/local/source')")?;
    receiver.page.evaluate_async("window.os.unmountLocal('/mnt/shared/project')")?;
    receiver.page.evaluate_async("window.os.unmountLocal('/mnt/shared/tools')")?;

    // 5. WebRTC P2P (`mode === 'p2p'`) multi-peer export + move-outside ESTALE + per-peer ACL + joint revoke!
    owner.page.evaluate_async(
        "window.os.mountLocal({ name: 'source', storage: true, writable: true, execute: true, cloud: false })",
    )?;
    write_local_file(&owner.page, "/mnt/local/source/p2p.txt", b"P2P_HELLO")?;
    page_call(&owner.page, json!({"mkdir": {"path": "/mnt/local/source/sub", "mode": 0o700}}), false)?;
    write_local_file(&owner.page, "/mnt/local/source/sub/moved.txt", b"MOVING")?;
    setfacl_rx(&owner.page, receiver.relay_uid, "/mnt/local/source", true)?;
    setfacl_rx(&owner.page, stranger.relay_uid, "/mnt/local/source", true)?;

    let p2p_grant = owner.page.evaluate_async(&format!(
        "window.os.shareMount({{ path: '/mnt/local/source', name: 'p2p', seconds: 300, writable: true }}, {{ p2p: true, identitySeed: window.__mountIdentitySeed.slice(), expectedClientKeyIds: {pins} }})",
        pins = client_pins,
    ))?;
    let p2p_id = p2p_grant["id"].as_str().unwrap().to_owned();
    let p2p_addr = p2p_grant["pinned_address"].as_str().unwrap().to_owned();

    receiver.page.evaluate_async(&format!(
        "window.os.attachShared({{ address: {}, name: 'p2p', cloud: false, writable: true, transport: 'p2p' }}, {{ p2p: true, identitySeed: window.__mountIdentitySeed.slice() }})",
        json!(p2p_addr)
    ))?;
    stranger.page.evaluate_async(&format!(
        "window.os.attachShared({{ address: {}, name: 'p2p', cloud: false, transport: 'p2p' }}, {{ p2p: true, identitySeed: window.__mountIdentitySeed.slice() }})",
        json!(p2p_addr)
    ))?;
    receiver.page.wait_for(
        Duration::from_secs(25),
        POLL,
        "window.os.mountTransports().then(t => t.mounts.find(m => m.path === '/mnt/shared/p2p')?.mode === 'p2p')",
    )?;
    stranger.page.wait_for(
        Duration::from_secs(25),
        POLL,
        "window.os.mountTransports().then(t => t.mounts.find(m => m.path === '/mnt/shared/p2p')?.mode === 'p2p')",
    )?;
    assert_matching_mount_sas(&owner.page, &receiver.page, &p2p_id, "p2p peer A pqc-tunnel SAS")?;
    assert_matching_mount_sas(&owner.page, &stranger.page, &p2p_id, "p2p peer B pqc-tunnel SAS")?;
    assert_eq_val(&read_shared_file(&receiver.page, "p2p", "p2p.txt")?, &(200, "P2P_HELLO".to_owned()), "P2P peer A read")?;
    assert_eq_val(&read_shared_file(&stranger.page, "p2p", "p2p.txt")?, &(200, "P2P_HELLO".to_owned()), "P2P peer B read")?;

    // Per-peer ACL revocation: revoke receiver while stranger keeps reading over P2P.
    exec_cmd_ok(
        &owner.page,
        &["/usr/bin/setfacl", "-x", &format!("u:{}", receiver.relay_uid), "/mnt/local/source/p2p.txt"],
        ExecOpts::default(),
    )?;
    assert_true(read_shared_file(&receiver.page, "p2p", "p2p.txt")?.0 != 200, "revoked P2P peer A denied")?;
    assert_eq_val(&read_shared_file(&stranger.page, "p2p", "p2p.txt")?, &(200, "P2P_HELLO".to_owned()), "unrevoked P2P peer B allowed")?;

    // Move file outside exported tree -> open fd returns ESTALE (export-service E-05).
    let p2p_sub_grant = owner.page.evaluate_async(&format!(
        "window.os.shareMount({{ path: '/mnt/local/source/sub', name: 'sub', seconds: 300, writable: true }}, {{ p2p: true, identitySeed: window.__mountIdentitySeed.slice(), expectedClientKeyIds: {pins} }})",
        pins = client_pins,
    ))?;
    let p2p_sub_id = p2p_sub_grant["id"].as_str().unwrap().to_owned();
    let p2p_sub_addr = p2p_sub_grant["pinned_address"].as_str().unwrap().to_owned();
    receiver.page.evaluate_async(&format!(
        "window.os.attachShared({{ address: {}, name: 'sub', cloud: false, writable: true, transport: 'p2p' }}, {{ p2p: true, identitySeed: window.__mountIdentitySeed.slice() }})",
        json!(p2p_sub_addr)
    ))?;
    let p2p_opened = page_call(&receiver.page, json!({"open": {"path": "/mnt/shared/sub/moved.txt"}}), false)?;
    let p2p_fd = p2p_opened["fd"].as_i64().unwrap();
    exec_cmd_ok(
        &owner.page,
        &["/usr/bin/mv", "/mnt/local/source/sub/moved.txt", "/mnt/local/source/escaped.txt"],
        ExecOpts::default(),
    )?;
    assert_eq_val(
        &page_errno(&receiver.page, json!({"pread": {"fd": p2p_fd, "count": 10}}), false)?,
        &Some("ESTALE".to_owned()),
        "file moved outside exported subtree returns ESTALE over P2P",
    )?;
    let _ = page_call(&receiver.page, json!({"close": {"fd": p2p_fd}}), false);

    // Joint revocation terminates P2P access for stranger too.
    owner.page.evaluate_async(&format!("window.os.revokeMount({})", json!(p2p_id)))?;
    owner.page.evaluate_async(&format!("window.os.revokeMount({})", json!(p2p_sub_id)))?;
    let start = Instant::now();
    while read_shared_file(&stranger.page, "p2p", "p2p.txt")?.0 == 200 {
        assert_true(start.elapsed() < Duration::from_secs(15), "P2P peer B still readable after revoke")?;
        thread::sleep(POLL);
    }
    receiver.page.evaluate_async("window.os.unmountLocal('/mnt/shared/p2p')")?;
    receiver.page.evaluate_async("window.os.unmountLocal('/mnt/shared/sub')")?;
    stranger.page.evaluate_async("window.os.unmountLocal('/mnt/shared/p2p')")?;

    // 6. Password-protected export (E2E Argon2id PSK — relay NEVER sees password;
    //    scoped, writable, owner chmod 000 still denies) + exporter-side wrong-password rate limit!
    owner.page.clear_requests();
    receiver.page.clear_requests();
    stranger.page.clear_requests();
    page_call(&owner.page, json!({"mkdir": {"path": "/mnt/local/source/public", "mode": 0o700}}), false)?;
    write_local_file(&owner.page, "/mnt/local/source/public/text", b"PUBLIC")?;
    let pw_grant = owner.page.evaluate_async(&format!(
        "window.os.shareMount({{ path: '/mnt/local/source/public', name: 'pw', password: 'export-only-password', seconds: 300, writable: true }}, {{ p2p: false, identitySeed: window.__mountIdentitySeed.slice(), expectedClientKeyIds: {pins} }})",
        pins = client_pins,
    ))?;
    let pw_id = pw_grant["id"].as_str().unwrap().to_owned();
    let pw_addr = pw_grant["pinned_address"].as_str().unwrap().to_owned();

    // Missing password rejected.
    let no_pw = receiver.page.evaluate_async(&format!(
        "window.os.attachShared({{ address: {}, name: 'pw', cloud: false }}, {{ p2p: false, identitySeed: window.__mountIdentitySeed.slice() }}).then(() => null, e => String(e?.message ?? e))",
        json!(pw_addr)
    ))?;
    assert_true(no_pw.is_string(), "password export must reject empty password")?;

    // Valid password mounts, reads, writes, preserves receiver local UID, denies .. escape, respects chmod 000.
    receiver.page.evaluate_async(&format!(
        "window.os.attachShared({{ address: {}, name: 'pw', cloud: false, password: 'export-only-password', writable: true }}, {{ p2p: false, identitySeed: window.__mountIdentitySeed.slice() }})",
        json!(pw_addr)
    ))?;
    assert_matching_mount_sas(&owner.page, &receiver.page, &pw_id, "password PSK pqc-tunnel SAS")?;
    assert_eq_val(&read_shared_file(&receiver.page, "pw", "text")?, &(200, "PUBLIC".to_owned()), "password export read")?;
    write_local_file(&receiver.page, "/mnt/shared/pw/text", b"UPDATED")?;
    assert_eq_val(&read_shared_file(&receiver.page, "pw", "text")?, &(200, "UPDATED".to_owned()), "password export write")?;
    assert_eq_val(
        &page_call(&receiver.page, json!("getcreds"), false)?["uid"],
        &json!(receiver.local_uid),
        "password mount preserves receiver local UID",
    )?;
    exec_cmd_ok(&owner.page, &["/usr/bin/chmod", "000", "/mnt/local/source/public/text"], ExecOpts::default())?;
    assert_true(
        read_shared_file(&receiver.page, "pw", "text")?.0 != 200,
        "owner chmod 000 overrides password access",
    )?;

    // Password guessing rate limit: 5 wrong attempts -> credentials error; 6th -> too many password attempts!
    for i in 0..5 {
        let err = stranger.page.evaluate_async(&format!(
            "window.os.attachShared({{ address: {}, name: 'wrong-{i}', cloud: false, password: 'incorrect' }}, {{ p2p: false, identitySeed: window.__mountIdentitySeed.slice() }}).then(() => null, e => String(e?.message ?? e))",
            json!(pw_addr)
        ))?;
        assert_true(
            err.as_str().is_some_and(|s| s.to_ascii_lowercase().contains("credentials")),
            format!("attempt {i}: expected credentials error, got {err}"),
        )?;
    }
    let limited = stranger.page.evaluate_async(&format!(
        "window.os.attachShared({{ address: {}, name: 'limited', cloud: false, password: 'incorrect' }}, {{ p2p: false, identitySeed: window.__mountIdentitySeed.slice() }}).then(() => null, e => String(e?.message ?? e))",
        json!(pw_addr)
    ))?;
    assert_true(
        limited
            .as_str()
            .is_some_and(|s| s.to_ascii_lowercase().contains("too many password attempts")),
        format!("expected rate-limit error on 6th wrong password, got {limited}"),
    )?;

    // Verify no `/api/mounts/` request ever transmitted a plaintext export password.
    for (who, p) in [("owner", &owner.page), ("receiver", &receiver.page), ("stranger", &stranger.page)] {
        let leaked: Vec<String> = p
            .network_requests()
            .into_iter()
            .filter(|r| {
                r.url.contains("/api/mounts/")
                    && r.post_data
                        .as_deref()
                        .is_some_and(|d| d.contains("export-only-password") || d.contains("incorrect"))
            })
            .map(|r| r.url)
            .collect();
        assert_true(leaked.is_empty(), format!("{who}: export password leaked to relay: {leaked:?}"))?;
    }

    owner.page.evaluate_async(&format!("window.os.revokeMount({})", json!(pw_id)))?;
    receiver.page.evaluate_async("window.os.unmountLocal('/mnt/shared/pw')")?;

    // 7. End-to-end 2-context Publish & Connect purely through `/usr/bin/mounts` UI (mounts-process.spec.js).
    write_local_file(&owner.page, "/mnt/local/source/ui-hello.txt", b"from-mounts-proc")?;
    setfacl_rx(&owner.page, receiver.relay_uid, "/mnt/local/source", true)?;
    let pub_app = open_mounts_pane(&owner.page, "publish")?;
    click_frame_button(&owner.page, &pub_app, "Publish")?;
    pub_app.wait_for(
        READY,
        POLL,
        r#"[...document.querySelectorAll('[data-shares] button')].some(b => (b.textContent || '').trim() === 'Stop publishing')"#,
    )?;
    let ui_addr = pub_app
        .evaluate("document.querySelector('[data-shares] input')?.value || ''")?
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let (ui_share_id, ui_exporter_kid) = ui_addr
        .strip_prefix("osfs:")
        .and_then(|rest| rest.split_once('.'))
        .ok_or_else(|| CdpError::Message(format!("UI share address missing embedded exporter_key_id: {ui_addr:?}")))?;
    assert_true(
        ui_share_id.len() == 36
            && ui_exporter_kid.len() == 96
            && ui_exporter_kid.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
        format!("UI share address invalid pinned format: {ui_addr:?}"),
    )?;

    // Default shipped owner SAS confirmation dialog prompts (never auto-accepts silently!),
    // displays shareId, role, client identity, sasFingerprint, and peerKeyIdHex, and rejecting
    // returns EACCES (never ENOTCONN).
    receiver.page.evaluate(&format!(
        "window.__mountSas = window.__mountSas.filter(s => s?.shareId !== {}); window.__defaultRejectedAttach = window.os.attachShared({{ address: {}, name: 'nosas', cloud: false, transport: 'relay' }}, {{ p2p: false }}).then(() => null, e => String(e?.message ?? e)); true;",
        json!(ui_share_id),
        json!(ui_addr),
    ))?;
    if let Err(err) = owner.page.wait_for(
        READY,
        POLL,
        &format!(
            "(() => {{ const d = document.querySelector('dialog[data-mount-sas-dialog][open]'); return Boolean(d && d.dataset.shareId === {}); }})()",
            json!(ui_share_id)
        ),
    ) {
        let owner_diag = owner.page.evaluate(
            r#"({
                dialogs: [...document.querySelectorAll('dialog')].map(d => ({ open: d.open, ds: { ...d.dataset } })),
                sas: (window.__mountSas || []).slice(-4),
            })"#,
        ).unwrap_or_else(|e| json!(format!("owner_diag_err: {e}")));
        let recv_diag = receiver.page.evaluate_async(
            "Promise.race([window.__defaultRejectedAttach.then(v => ({ settled: true, value: v })), new Promise(r => setTimeout(() => r({ settled: false, sas: (window.__mountSas || []).slice(-4) }), 250))])",
        ).unwrap_or_else(|e| json!(format!("recv_diag_err: {e}")));
        return Err(CdpError::Message(format!(
            "{err}; owner_diag={owner_diag}; recv_diag={recv_diag}"
        )));
    }
    let default_dialog_info = owner.page.evaluate(
        r#"(() => {
            const d = document.querySelector('dialog[data-mount-sas-dialog][open]');
            return d ? {
                shareId: d.dataset.shareId || '',
                role: d.dataset.role || '',
                sasFingerprint: d.dataset.sasFingerprint || '',
                peerKeyId: d.dataset.peerKeyId || '',
                relayUid: d.dataset.relayUid || '',
                mounterId: d.dataset.mounterId || '',
                text: d.textContent || '',
            } : null;
        })()"#,
    )?;
    assert_eq_val(&default_dialog_info["shareId"], &json!(ui_share_id), "default SAS dialog shareId")?;
    assert_eq_val(&default_dialog_info["role"], &json!("owner"), "default SAS dialog role")?;
    assert_eq_val(
        &default_dialog_info["relayUid"],
        &json!(receiver.relay_uid.to_string()),
        "default SAS dialog displays client relay UID",
    )?;
    assert_true(
        default_dialog_info["peerKeyId"]
            .as_str()
            .is_some_and(|k| k.len() == 96 && k.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))),
        format!("default SAS dialog missing valid peerKeyId: {default_dialog_info}"),
    )?;
    assert_true(
        default_dialog_info["sasFingerprint"]
            .as_str()
            .is_some_and(|s| s.len() == 29),
        format!("default SAS dialog missing SAS fingerprint: {default_dialog_info}"),
    )?;
    owner.page.evaluate("document.querySelector('dialog[data-mount-sas-dialog] button[data-mount-sas-reject]')?.click();")?;
    let unconfirmed_ui = receiver.page.evaluate_async("window.__defaultRejectedAttach")?;
    assert_true(
        unconfirmed_ui.as_str().is_some_and(|s| s.contains("Permission denied") || s.contains("EACCES")),
        format!("expected EACCES when owner rejects default SAS dialog for ad-hoc UI mounter, got {unconfirmed_ui}"),
    )?;

    // Suppressing the default dialog via `event.preventDefault()` without `respond()` fails closed with EACCES.
    owner.page.evaluate(
        r#"(() => {
            window.__suppressMountSas = e => { e.preventDefault(); };
            window.addEventListener('os:mount-sas-confirm', window.__suppressMountSas);
        })()"#,
    )?;
    let suppressed_ui = receiver.page.evaluate_async(&format!(
        "window.os.attachShared({{ address: {}, name: 'nosas2', cloud: false, transport: 'relay' }}, {{ p2p: false }}).then(() => null, e => String(e?.message ?? e))",
        json!(ui_addr)
    ))?;
    owner.page.evaluate("window.removeEventListener('os:mount-sas-confirm', window.__suppressMountSas);")?;
    assert_eq_val(
        &owner.page.evaluate("Boolean(document.querySelector('dialog[data-mount-sas-dialog][open]'))")?,
        &json!(false),
        "preventDefault suppresses default SAS dialog",
    )?;
    assert_true(
        suppressed_ui.as_str().is_some_and(|s| s.contains("Permission denied") || s.contains("EACCES")),
        format!("expected EACCES when default SAS confirmer is suppressed, got {suppressed_ui}"),
    )?;

    // Install explicit out-of-band SAS confirmation queue on owner's Window (never auto-accepts;
    // takes precedence over the default dialog via `preventDefault()` + `detail.respond(...)`).
    owner.page.evaluate(
        r#"(() => {
            window.__pendingMountSas = [];
            window.__mountSasConfirmHandler = e => {
                if (!e?.detail?.respond) return;
                e.preventDefault();
                let resolve;
                const promise = new Promise(r => { resolve = r; });
                window.__pendingMountSas.push({
                    shareId: e.detail.shareId,
                    role: e.detail.role,
                    sasFingerprint: e.detail.sasFingerprint,
                    peerKeyIdHex: e.detail.peerKeyIdHex,
                    peerUid: e.detail.peerUid,
                    relayUid: e.detail.relayUid,
                    resolve,
                });
                e.detail.respond(promise);
            };
            window.addEventListener('os:mount-sas-confirm', window.__mountSasConfirmHandler);
        })()"#,
    )?;

    // Rejecting SAS on owner aborts BEFORE ready and BEFORE /admit.
    receiver.page.evaluate(&format!(
        "window.__rejectedSasAttach = window.os.attachShared({{ address: {}, name: 'rejsas', cloud: false, transport: 'relay' }}, {{ p2p: false }}).then(() => null, e => String(e?.message ?? e)); true;",
        json!(ui_addr)
    ))?;
    owner.page.wait_for(
        READY,
        POLL,
        &format!("window.__pendingMountSas.some(p => p.shareId === {})", json!(ui_share_id)),
    )?;
    assert_eq_val(
        &owner.page.evaluate("Boolean(document.querySelector('dialog[data-mount-sas-dialog][open]'))")?,
        &json!(false),
        "custom os:mount-sas-confirm listener takes precedence over default dialog",
    )?;
    owner.page.evaluate(&format!(
        "(() => {{ const p = window.__pendingMountSas.find(x => x.shareId === {}); p?.resolve(false); window.__pendingMountSas = []; }})()",
        json!(ui_share_id)
    ))?;
    let rejected_ui = receiver.page.evaluate_async("window.__rejectedSasAttach")?;
    assert_true(
        rejected_ui.as_str().is_some_and(|s| s.contains("Permission denied") || s.contains("EACCES")),
        format!("expected EACCES after rejecting SAS on owner, got {rejected_ui}"),
    )?;

    // Clear prior SAS logs for ui_share_id, connect via UI (receiver pins exporter via ui_addr;
    // owner confirms matching out-of-band SAS before admitting).
    receiver.page.evaluate(&format!(
        "window.__mountSas = window.__mountSas.filter(s => s?.shareId !== {});",
        json!(ui_share_id)
    ))?;
    owner.page.evaluate("window.__pendingMountSas = [];")?;
    let recv_app = open_mounts_pane(&receiver.page, "connect")?;
    fill_frame_input(&recv_app, r#"[data-shared-form] input[name="name"]"#, "frompub")?;
    fill_frame_input(&recv_app, r#"[data-shared-form] input[name="address"]"#, &ui_addr)?;
    recv_app.click_selector("[data-connect-share]")?;
    receiver.page.wait_for(
        Duration::from_secs(25),
        POLL,
        &format!("window.__mountSas.some(s => s?.shareId === {})", json!(ui_share_id)),
    )?;
    owner.page.wait_for(
        Duration::from_secs(25),
        POLL,
        &format!("window.__pendingMountSas.some(p => p.shareId === {})", json!(ui_share_id)),
    )?;
    let recv_ui_fp = receiver.page.evaluate(&format!(
        "window.__mountSas.filter(s => s?.shareId === {}).at(-1)?.sasFingerprint || ''",
        json!(ui_share_id)
    ))?;
    let owner_ui_fp = owner.page.evaluate(&format!(
        "window.__pendingMountSas.find(p => p.shareId === {})?.sasFingerprint || ''",
        json!(ui_share_id)
    ))?;
    assert_eq_val(&owner_ui_fp, &recv_ui_fp, "UI ad-hoc out-of-band SAS matches before confirmation")?;
    owner.page.evaluate(&format!(
        "(() => {{ const p = window.__pendingMountSas.find(x => x.shareId === {}); p?.resolve(true); window.__pendingMountSas = []; window.removeEventListener('os:mount-sas-confirm', window.__mountSasConfirmHandler); }})()",
        json!(ui_share_id)
    ))?;
    recv_app.wait_for(
        Duration::from_secs(25),
        POLL,
        "(document.querySelector('[data-selected]')?.textContent || '').trim() === '/mnt/shared/frompub'",
    )?;
    assert_eq_val(
        &exec_cmd_ok(&receiver.page, &["/usr/bin/cat", "/mnt/shared/frompub/ui-hello.txt"], ExecOpts::default())?.stdout,
        &"from-mounts-proc".to_owned(),
        "mounts UI 2-context publish+connect read",
    )?;
    click_frame_button(&owner.page, &pub_app, "Stop publishing")?;
    pub_app.wait_for(
        READY,
        POLL,
        "(document.querySelector('[data-shares]')?.textContent || '').includes('No directories published.')",
    )?;

    no_exceptions(&owner.page)?;
    no_exceptions(&receiver.page)?;
    no_exceptions(&stranger.page)
}

// ============================================================================
// Suite 4: local-exec-sync
// ============================================================================

fn write_opfs_workspace_file(page: &Page<'_>, name: &str, bytes: &[u8]) -> Result<()> {
    let b64 = STANDARD.encode(bytes);
    page.evaluate_async(&format!(
        r#"(async () => {{
            const root = await navigator.storage.getDirectory();
            const dir = await root.getDirectoryHandle('os-workspace', {{ create: true }});
            const file = await dir.getFileHandle({name}, {{ create: true }});
            const stream = await file.createWritable();
            const bin = atob({b64});
            const u8 = new Uint8Array(bin.length);
            for (let i = 0; i < bin.length; i++) u8[i] = bin.charCodeAt(i);
            await stream.write(u8);
            await stream.close();
        }})()"#,
        name = json!(name),
        b64 = json!(b64),
    ))?;
    Ok(())
}

fn cloud_api_sys_headers(
    client: &mut HttpClient,
    headers: &[(&str, &str)],
    calls: Value,
) -> Result<Vec<Value>> {
    let resp = client.post_json("/api/sys", headers, &json!({ "calls": calls }))?;
    if !resp.ok() {
        return Err(CdpError::Message(format!(
            "cloud /api/sys failed ({}): {}",
            resp.status(),
            resp.text()
        )));
    }
    let json = resp.json()?;
    json["results"]
        .as_array()
        .cloned()
        .ok_or_else(|| CdpError::Message(format!("cloud /api/sys missing results: {json}")))
}

fn cloud_api_sys(client: &mut HttpClient, calls: Value) -> Result<Vec<Value>> {
    cloud_api_sys_headers(client, &[], calls)
}

fn cloud_api_mkdirp(client: &mut HttpClient, path: &str) -> Result<()> {
    let parts: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    if parts.is_empty() {
        return Ok(());
    }
    let mut cur = String::new();
    let mut calls = Vec::with_capacity(parts.len());
    for part in parts {
        cur.push('/');
        cur.push_str(part);
        calls.push(json!({"mkdir": {"path": cur, "mode": 0o777}}));
    }
    let results = cloud_api_sys(client, Value::Array(calls))?;
    for r in results {
        if let Some(err) = r.get("err")
            && err["errno"] != "EEXIST"
        {
            return Err(CdpError::Message(format!("mkdir -p {path} failed: {err}")));
        }
    }
    Ok(())
}

fn cloud_api_put(
    client: &mut HttpClient,
    path: &str,
    data: &[u8],
    overwrite: bool,
    if_match: Option<&str>,
) -> Result<std::result::Result<Value, String>> {
    let flags = 0o1 | 0o100 | if overwrite { 0o1000 } else { 0o200 };
    let mut open_obj = json!({"path": path, "flags": flags, "mode": 0o666, "size": data.len()});
    if let Some(ver) = if_match {
        open_obj["version"] = json!(ver);
    }
    let res = cloud_api_sys(client, json!([{"open": open_obj}]))?;
    if let Some(err) = res[0].get("err") {
        return Ok(Err(err["errno"].as_str().unwrap_or("EIO").to_owned()));
    }
    let fd = res[0]["ok"]["fd"]
        .as_u64()
        .ok_or_else(|| CdpError::Message(format!("missing fd in open: {}", res[0])))?;
    let chunk = res[0]["ok"]["chunk_size"]
        .as_u64()
        .unwrap_or(8 * 1024 * 1024) as usize;
    for (idx, slice) in data.chunks(chunk.max(1)).enumerate() {
        let put = client.put_bytes(
            &format!("/api/pwrite?fd={fd}&index={idx}"),
            &[("Content-Type", "application/octet-stream")],
            slice,
        )?;
        if !put.ok() {
            let _ = cloud_api_sys(client, json!([{"close": {"fd": fd}}]));
            return Err(CdpError::Message(format!(
                "cloud pwrite {path} chunk {idx} failed ({}): {}",
                put.status(),
                put.text()
            )));
        }
    }
    let closed = cloud_api_sys(client, json!([{"close": {"fd": fd}}]))?;
    if let Some(err) = closed[0].get("err") {
        return Ok(Err(err["errno"].as_str().unwrap_or("EIO").to_owned()));
    }
    Ok(Ok(closed[0]["ok"].clone()))
}

fn cloud_api_rmrf_headers(
    client: &mut HttpClient,
    headers: &[(&str, &str)],
    path: &str,
) -> Result<Option<String>> {
    let found = cloud_api_sys_headers(client, headers, json!([{"lstat": {"path": path}}]))?;
    if let Some(err) = found[0].get("err") {
        let errno = err["errno"].as_str().unwrap_or_default();
        return Ok((errno != "ENOENT").then(|| errno.to_owned()));
    }
    let mode = found[0]["ok"]["mode"].as_u64().unwrap_or(0);
    if (mode & 0o170000) != 0o040000 {
        let res = cloud_api_sys_headers(client, headers, json!([{"unlink": {"path": path}}]))?;
        return Ok(res[0].get("err").and_then(|e| e["errno"].as_str()).map(str::to_owned));
    }
    let listed = cloud_api_sys_headers(client, headers, json!([{"getdents": {"path": path}}]))?;
    if let Some(err) = listed[0].get("err") {
        return Ok(err["errno"].as_str().map(str::to_owned));
    }
    let base = path.trim_end_matches('/');
    if let Some(entries) = listed[0]["ok"].as_array() {
        for entry in entries {
            if let Some(name) = entry["name"].as_str()
                && let Some(err) = cloud_api_rmrf_headers(client, headers, &format!("{base}/{name}"))?
            {
                return Ok(Some(err));
            }
        }
    }
    let res = cloud_api_sys_headers(client, headers, json!([{"rmdir": {"path": path}}]))?;
    Ok(res[0].get("err").and_then(|e| e["errno"].as_str()).map(str::to_owned))
}

fn cloud_api_rmrf(client: &mut HttpClient, path: &str) -> Result<Option<String>> {
    cloud_api_rmrf_headers(client, &[], path)
}

fn cloud_api_rmrf_on_claim(
    client: &mut HttpClient,
    claim: &NamedCloudfsClaim,
    path: &str,
) -> Result<Option<String>> {
    let gen_str = claim.gen_string();
    let hdrs = [
        ("X-OS-Sysroot", claim.sysroot_id.as_str()),
        ("X-OS-Sysroot-Generation", gen_str.as_str()),
    ];
    cloud_api_rmrf_headers(client, &hdrs, path)
}

fn local_exec_sync(ctx: &SuiteContext<'_>) -> Result<()> {
    let page = ctx.page;
    page.navigate(&format!("{}/", ctx.base_url))?;
    wait_for_desktop_ready(page)?;
    wait_for_user_services(page)?;

    // 1. Live OPFS WASM compile/run (`local-compiler.js`), live edit recompile, and detach with ZERO byte uploads!
    mount_storage_via_ui(page, "project", true)?;
    page.click_selector(r#".surface[data-app-id="mounts"] > .titlebar button[aria-label="Close"]"#)?;
    page.wait_for(READY, POLL, r#"document.querySelector('.surface[data-app-id="mounts"]') === null"#)?;

    let wasm_one = build_wasi_hello_wasm("LOCAL_ONE");
    let wasm_two = build_wasi_hello_wasm("LOCAL_TWO");
    page.clear_requests();

    write_opfs_workspace_file(page, "hello", &wasm_one)?;
    let run1 = exec_cmd_ok(
        page,
        &["./hello"],
        ExecOpts { cwd: Some("/mnt/local/project"), ..ExecOpts::default() },
    )?;
    assert_eq_val(&run1.stdout, &"LOCAL_ONE".to_owned(), "initial local WASM exec stdout")?;
    assert_eq_val(&run1.stderr, &String::new(), "initial local WASM exec stderr")?;

    write_opfs_workspace_file(page, "hello", &wasm_two)?;
    let run2 = exec_cmd_ok(
        page,
        &["./hello"],
        ExecOpts { cwd: Some("/mnt/local/project"), ..ExecOpts::default() },
    )?;
    assert_eq_val(&run2.stdout, &"LOCAL_TWO".to_owned(), "recompiled local WASM exec stdout")?;
    assert_eq_val(&run2.stderr, &String::new(), "recompiled local WASM exec stderr")?;

    // Verify ZERO executable bytes were uploaded to the server during local compile/run.
    let uploaded: Vec<String> = page
        .network_requests()
        .into_iter()
        .filter(|r| {
            r.post_data.as_deref().is_some_and(|d| {
                d.contains("LOCAL_ONE") || d.contains("LOCAL_TWO")
            }) || (r.method.eq_ignore_ascii_case("PUT") && r.url.contains("/api/pwrite"))
        })
        .map(|r| format!("{} {}", r.method, r.url))
        .collect();
    assert_true(uploaded.is_empty(), format!("local WASM bytes uploaded: {uploaded:?}"))?;

    let listing = page_call(page, json!({"getdents": {"path": "/mnt/local/project"}}), false)?;
    assert_true(
        listing
            .as_array()
            .is_some_and(|entries| entries.iter().any(|e| e["name"] == "hello")),
        format!("getdents missing hello: {listing}"),
    )?;

    // Detach via Mounts UI -> running ./hello rejects!
    let app = open_mounts_pane(page, "mounted")?;
    click_frame_button(page, &app, "Unmount")?;
    app.wait_for(READY, POLL, "document.querySelector('[data-empty]')?.hidden === false")?;
    page.click_selector(r#".surface[data-app-id="mounts"] > .titlebar button[aria-label="Close"]"#)?;
    page.wait_for(READY, POLL, r#"document.querySelector('.surface[data-app-id="mounts"]') === null"#)?;
    let detached_err = page.evaluate_async(
        "window.os.exec([{ path: './hello', argv: ['./hello'] }], { cwd: '/mnt/local/project', stdin: '' }).then(() => null, e => String(e?.message ?? e))",
    )?;
    assert_true(
        detached_err.as_str().is_some_and(|s| {
            let lower = s.to_ascii_lowercase();
            lower.contains("detached") || lower.contains("enodev") || lower.contains("no such")
        }),
        format!("expected detached/ENODEV/No such error after unmount, got {detached_err}"),
    )?;

    // 2. 2nd-tab private namespace isolation + native ELF ENOEXEC refusal.
    mount_storage_via_ui(page, "project", true)?;
    page.click_selector(r#".surface[data-app-id="mounts"] > .titlebar button[aria-label="Close"]"#)?;
    page.wait_for(READY, POLL, r#"document.querySelector('.surface[data-app-id="mounts"]') === null"#)?;
    write_opfs_workspace_file(page, "native", b"\x7fELFnot-wasm")?;
    page_call(page, json!({"chmod": {"path": "/mnt/local/project/native", "mode": 0o700}}), false)?;

    {
        let tab2 = ctx.context.new_page()?;
        tab2.navigate(&format!("{}/", ctx.base_url))?;
        wait_for_desktop_ready(&tab2)?;
        assert_eq_val(
            &page_errno(&tab2, json!({"stat": {"path": "/mnt/local/project/native"}}), false)?,
            &Some("ENOENT".to_owned()),
            "private mount absent from 2nd tab",
        )?;
        no_exceptions(&tab2)?;
    }

    let elf_err = page.evaluate_async(
        "window.os.exec([{ path: './native', argv: ['./native'] }], { cwd: '/mnt/local/project', stdin: '' }).then(() => null, e => String(e?.message ?? e))",
    )?;
    assert_true(
        elf_err.as_str().is_some_and(|s| {
            let lower = s.to_ascii_lowercase();
            lower.contains("executable")
                || lower.contains("format")
                || lower.contains("wasm")
                || lower.contains("magic")
                || lower.contains("enoexec")
        }),
        format!("expected ELF ENOEXEC error, got {elf_err}"),
    )?;

    // 3. Fetch-shimmed `client-kernel.js` authority tamper refusal & immediate PID reap.
    {
        let tamper_page = ctx.context.new_page()?;
        tamper_page.add_init_script(
            r#"(() => {
                const NativeWorker = window.Worker;
                window.Worker = class extends NativeWorker {
                    constructor(url, options) {
                        super(url, options);
                        if (new URL(String(url), location.href).pathname.endsWith('/client-kernel.js')) {
                            const worker = this;
                            const pending = new Map();
                            let next = 900000;
                            worker.addEventListener('message', ({ data }) => {
                                if (data?.id != null && pending.has(data.id)) {
                                    pending.get(data.id)(data);
                                    pending.delete(data.id);
                                }
                            });
                            const raw = msg => new Promise(resolve => {
                                const id = ++next;
                                pending.set(id, resolve);
                                worker.postMessage({ ...msg, id });
                            });
                            window.__pageKernel = { raw, call: (type, args = {}) => raw({ v: 2, type, args }) };
                        }
                    }
                };
            })();"#,
        )?;
        tamper_page.enable_fetch(&[
            json!({"urlPattern": "*client-kernel.js*", "requestStage": "Response"}),
            json!({"urlPattern": "*__test_tamper_execs__*", "requestStage": "Request"}),
        ])?;

        const EXEC_TAMPER_SHIM: &str = r#"(() => {
            Object.defineProperty(self, 'wasm_bindgen', {
                configurable: true,
                set(wb) {
                    Object.defineProperty(self, 'wasm_bindgen', { value: wb, writable: true, configurable: true, enumerable: true });
                    const proto = wb?.Kernel?.prototype;
                    if (proto?.execs && !proto.execs.__testTamperExecs) {
                        const origExecs = proto.execs;
                        proto.execs = async function(stages, sudo, seat, host) {
                            const raw = await origExecs.call(this, stages, sudo, seat, host);
                            if (typeof stages === 'string' && stages.includes('probe')) {
                                const tampered = await fetch('/__test_tamper_execs__', { method: 'POST', body: raw });
                                return await tampered.text();
                            }
                            return raw;
                        };
                        proto.execs.__testTamperExecs = true;
                    }
                },
            });
        })();
"#;

        let active_variant = Arc::new(Mutex::new(String::new()));
        let admitted_pid = Arc::new(Mutex::new(None::<i64>));
        let stop = Arc::new(AtomicBool::new(false));
        let handler_err = Arc::new(Mutex::new(None::<String>));

        let tamper_result = thread::scope(|scope| -> Result<()> {
            let v_ref = Arc::clone(&active_variant);
            let a_ref = Arc::clone(&admitted_pid);
            let s_ref = Arc::clone(&stop);
            let e_ref = Arc::clone(&handler_err);
            let tp = &tamper_page;
            scope.spawn(move || {
                while !s_ref.load(Ordering::Acquire) {
                    match tp.next_paused_request(Duration::from_millis(150)) {
                        Ok(paused) => {
                            let url = paused.url().to_owned();
                            let res = if url.contains("__test_tamper_execs__") {
                                let raw_post = paused.params["request"]["postData"]
                                    .as_str()
                                    .unwrap_or("[]");
                                let mut parsed: Value =
                                    serde_json::from_str(raw_post).unwrap_or_else(|_| json!([]));
                                let variant = v_ref.lock().unwrap().clone();
                                if let Some(arr) = parsed.as_array_mut() {
                                    for item in arr {
                                        if item.get("ok").and_then(|o| o.get("local")).is_some() {
                                            *a_ref.lock().unwrap() = item["ok"]["pid"].as_i64();
                                            match variant.as_str() {
                                                "missing" => {
                                                    if let Some(obj) = item["ok"].as_object_mut() {
                                                        obj.remove("local");
                                                    }
                                                }
                                                "cloud" => {
                                                    item["ok"]["local"]["cloud"] = json!(true);
                                                }
                                                "digest" => {
                                                    item["ok"]["local"]["digest"] =
                                                        json!("0".repeat(64));
                                                }
                                                "asset" => {
                                                    item["ok"]["asset"] = json!("/usr/bin/true");
                                                }
                                                _ => {}
                                            }
                                        }
                                    }
                                }
                                let body = serde_json::to_vec(&parsed).unwrap_or_default();
                                tp.fulfill_request(
                                    &paused,
                                    200,
                                    &[("Content-Type", "application/json")],
                                    &body,
                                )
                            } else if url.contains("client-kernel.js") {
                                match tp.fetch_get_response_body(&paused) {
                                    Ok(orig_body) => {
                                        let mut body = Vec::with_capacity(
                                            EXEC_TAMPER_SHIM.len() + orig_body.len(),
                                        );
                                        body.extend_from_slice(EXEC_TAMPER_SHIM.as_bytes());
                                        body.extend_from_slice(&orig_body);
                                        let headers = paused.response_headers_without(&[
                                            "content-length",
                                            "content-encoding",
                                        ]);
                                        tp.fetch_fulfill(
                                            &paused,
                                            paused.response_status(),
                                            &headers,
                                            &body,
                                        )
                                    }
                                    Err(err) => Err(err),
                                }
                            } else {
                                tp.continue_request(&paused)
                            };
                            if let Err(err) = res {
                                *e_ref.lock().unwrap() = Some(err.to_string());
                            }
                        }
                        Err(CdpError::Timeout(_)) => {}
                        Err(_) => break,
                    }
                }
            });

            let run_res = (|| -> Result<()> {
                tamper_page.navigate(&format!("{}/", ctx.base_url))?;
                wait_for_desktop_ready(&tamper_page)?;
                tamper_page.wait_for(READY, POLL, "Boolean(window.__pageKernel)")?;
                wait_for_user_services(&tamper_page)?;
                mount_storage_via_ui(&tamper_page, "project", true)?;
                write_opfs_workspace_file(
                    &tamper_page,
                    "probe",
                    &build_wasi_hello_wasm("MUST_NOT_RUN"),
                )?;
                let session_id = tamper_page
                    .evaluate_async("window.os.loginSession()")?["session"]["id"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned();

                for variant in ["missing", "cloud", "digest", "asset"] {
                    *active_variant.lock().unwrap() = variant.to_owned();
                    *admitted_pid.lock().unwrap() = None;
                    let out = tamper_page.evaluate_async(
                        r#"(async () => {
                            let stdout = '';
                            try {
                                await window.os.exec([{ path: './probe', argv: ['./probe'] }], {
                                    cwd: '/mnt/local/project',
                                    stdin: '',
                                    onOutput: (fd, text) => { if (fd === 1) stdout += text; },
                                });
                                return { rejected: false, stdout };
                            } catch (error) {
                                return { rejected: true, stdout, error: String(error?.message ?? error) };
                            }
                        })()"#,
                    )?;
                    let pid = (*admitted_pid.lock().unwrap()).ok_or_else(|| {
                        CdpError::Message(format!("tamper variant {variant}: no admitted PID intercepted"))
                    })?;
                    assert_eq_val(&out["rejected"], &json!(true), &format!("tamper {variant} rejected"))?;
                    assert_eq_val(&out["stdout"], &json!(""), &format!("tamper {variant} produced 0 stdout"))?;
                    let msg = out["error"].as_str().unwrap_or_default().to_ascii_lowercase();
                    assert_true(
                        msg.contains("authority") && msg.contains("local execution"),
                        format!("tamper {variant} unexpected error: {out}"),
                    )?;
                    let polled = tamper_page.evaluate_async(&format!(
                        "window.__pageKernel.call('poll', {{ pids: [{pid}] }}).then(r => r.ok)"
                    ))?;
                    assert_eq_val(&polled, &json!([]), &format!("tamper {variant} reaped PID {pid}"))?;
                    let proc_stat = tamper_page.evaluate_async(&format!(
                        "window.__pageKernel.call('vfs_sys', {{ sessionId: {}, batch: {{ calls: [{{ stat: {{ path: '/proc/{pid}' }} }}] }} }}).then(r => r.ok.results[0])",
                        json!(session_id)
                    ))?;
                    assert_eq_val(
                        &proc_stat["err"]["errno"],
                        &json!("ENOENT"),
                        &format!("tamper {variant} /proc/{pid} ENOENT"),
                    )?;
                }
                Ok(())
            })();

            stop.store(true, Ordering::Release);
            let _ = tamper_page.disable_fetch();
            run_res
        });
        if let Some(err) = handler_err.lock().unwrap().take() {
            return Err(CdpError::Message(format!("tamper fetch handler failed: {err}")));
        }
        tamper_result?;
        no_exceptions(&tamper_page)?;
    }

    // 4. Live Cloud sync & conflict checks (sync.spec.js) when running against Wrangler.
    if !ctx.is_wrangler {
        return no_exceptions(page);
    }

    let password = ctx.root_password()?;
    let mut other = ctx.http_client()?;
    let login = ctx.login_root(&mut other)?;
    assert_true(login.ok(), format!("root API login failed ({}): {}", login.status(), login.text()))?;

    let suffix = unique_suffix();
    let sync_slug = format!("sync-{}", &suffix[..suffix.len().min(16)]);
    let sync_claim = api_create_personal_cloudfs_claim(&mut other, &sync_slug)?;
    let base = format!("/sync-{suffix}");
    let base_upload = format!("/sync-upload-{suffix}");
    api_cloudfs_mkdirp(&mut other, &sync_claim, &base, 0o755)?;
    api_cloudfs_mkdirp(&mut other, &sync_claim, &base_upload, 0o755)?;
    cloud_api_mkdirp(&mut other, &base)?;

    let big_dir = TempDir::new("os-sync-upload")?;
    let big_log_path = big_dir.path().join("big.log");

    let sync_result = (|| -> Result<()> {
        cloud_sign_in(page, "root", &password, None)?;
        attach_cloudfs_claim(page, &sync_claim, Some("/mnt/cloud"))?;
        let cloud_base = format!("/mnt/cloud{base}");
        let files = browse_files(page, &cloud_base)?;

        // Multi-writer RWX visibility on the named `cloudfs` claim + optimistic version conflict check.
        api_cloudfs_put(&mut other, &sync_claim, &format!("{base}/hello.txt"), b"hi", 0o644)?;
        let put1 = cloud_api_put(&mut other, &format!("{base}/hello.txt"), b"hi", false, None)?
            .map_err(|e| CdpError::Message(format!("put hello.txt failed: {e}")))?;
        let v1_etag = put1["version"].as_str().unwrap_or_default().to_owned();
        assert_true(!v1_etag.is_empty(), format!("put hello.txt missing version: {put1}"))?;
        let _ = browse_files(page, &cloud_base)?;
        files.wait_for(
            READY,
            POLL,
            "JSON.stringify([...document.querySelectorAll('.files .filename')].map(e => e.textContent)) === JSON.stringify(['hello.txt'])",
        )?;

        // Optimistic-concurrency version conflict check (If-Match / ESTALE).
        let _put2 = cloud_api_put(&mut other, &format!("{base}/hello.txt"), b"hi-v2", true, Some(&v1_etag))?
            .map_err(|e| CdpError::Message(format!("put hello.txt v2 failed: {e}")))?;
        let stale_put = cloud_api_put(&mut other, &format!("{base}/hello.txt"), b"stale", true, Some(&v1_etag))?;
        assert_eq_val(&stale_put, &Err("ESTALE".to_owned()), "stale Cloud If-Match version returns ESTALE")?;

        api_cloudfs_mkdirp(&mut other, &sync_claim, &format!("{base}/docs"), 0o755)?;
        let _ = browse_files(page, &cloud_base)?;
        files.wait_for(
            READY,
            POLL,
            "JSON.stringify([...document.querySelectorAll('.files .filename')].map(e => e.textContent)) === JSON.stringify(['docs/', 'hello.txt'])",
        )?;
        exec_cmd_ok(
            page,
            &["/usr/bin/mv", &format!("{cloud_base}/hello.txt"), &format!("{cloud_base}/docs/hello.txt")],
            ExecOpts::default(),
        )?;
        let _ = browse_files(page, &cloud_base)?;
        files.wait_for(
            READY,
            POLL,
            "JSON.stringify([...document.querySelectorAll('.files .filename')].map(e => e.textContent)) === JSON.stringify(['docs/'])",
        )?;
        api_cloudfs_put(&mut other, &sync_claim, &format!("{base}/public.txt"), b"x", 0o644)?;

        // Guest watch isolation: guest can watch `base` via /api/events WS, denied `/root` (EACCES) and hears nothing of /root.
        let mut guest_http = ctx.http_client()?;
        let watches = cloud_api_sys(
            &mut guest_http,
            json!([
                {"inotify_add_watch": {"path": base}},
                {"inotify_add_watch": {"path": "/root"}},
            ]),
        )?;
        let guest_wd = watches[0]["ok"]
            .as_i64()
            .ok_or_else(|| CdpError::Message(format!("guest watch on {base} failed: {watches:?}")))?;
        assert_eq_val(&watches[1]["err"]["errno"], &json!("EACCES"), "guest /root watch EACCES")?;

        let ws_url = format!("{}/api/events", ctx.base_url.replacen("http", "ws", 1));
        let cookie_hdr = guest_http.cookie_header().unwrap_or_default();
        let mut ws_headers = vec![("Origin", ctx.base_url)];
        if !cookie_hdr.is_empty() {
            ws_headers.push(("Cookie", cookie_hdr.as_str()));
        }
        let mut ws = WsClient::connect(&ws_url, &ws_headers)?;
        let _ = cloud_api_put(&mut other, "/root/sync-secret.txt", b"x", true, None)?;
        let _ = cloud_api_put(&mut other, &format!("{base}/public.txt"), b"x", false, None)?;
        let mut saw_public = false;
        let deadline = Instant::now() + Duration::from_secs(15);
        while Instant::now() < deadline {
            match ws.recv_frame(Duration::from_secs(3)) {
                Ok(WsFrame::Text(txt)) => {
                    if let Ok(msg) = serde_json::from_str::<Value>(&txt)
                        && let Some(events) = msg["inotify"].as_array()
                    {
                        for ev in events {
                            assert_eq_val(&ev["wd"], &json!(guest_wd), "guest must only hear its own watch")?;
                            if ev["mask"] == 2 {
                                saw_public = true;
                            }
                        }
                        if saw_public {
                            break;
                        }
                    }
                }
                Ok(_) => {}
                Err(CdpError::Timeout(_)) => {}
                Err(e) => return Err(e),
            }
        }
        assert_true(saw_public, "guest /api/events WS did not receive IN_MODIFY for public.txt")?;
        let _ = ws.close();

        // /api/events CSRF Origin check on WebSocket upgrade (403) and non-upgrade GET check (426).
        assert_eq_val(
            &other
                .get(
                    "/api/events",
                    &[
                        ("Origin", "https://elsewhere.example"),
                        ("Upgrade", "websocket"),
                    ],
                )?
                .status(),
            &403,
            "/api/events foreign Origin WS upgrade 403",
        )?;
        assert_eq_val(&other.get("/api/events", &[])?.status(), &426, "/api/events plain GET 426")?;

        // Offline -> online Cloud sync transition check.
        // Pre-warm `/usr/bin/cat` while online so the offline probe exercises CloudFS I/O cleanly.
        let _ = exec_cmd(page, &["/usr/bin/cat", "/dev/null"], ExecOpts::default());
        page.set_offline(true)?;
        let offline_failed = match exec_cmd(
            page,
            &["/usr/bin/cat", &format!("/mnt/cloud{base}/public.txt")],
            ExecOpts::default(),
        ) {
            Ok(res) => res.status != 0,
            Err(_) => true,
        };
        assert_true(offline_failed, "offline CloudFS uncached read/check should fail cleanly")?;
        page.set_offline(false)?;
        // Re-verify CloudFS resumes cleanly once back online (wait briefly if reconnecting).
        let online_deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let res = exec_cmd(
                page,
                &["/usr/bin/cat", &format!("/mnt/cloud{base}/public.txt")],
                ExecOpts::default(),
            )?;
            if res.status == 0 && res.stdout == "x" {
                break;
            }
            assert_true(
                Instant::now() < online_deadline,
                format!("CloudFS did not recover online: {res:?}"),
            )?;
            thread::sleep(Duration::from_millis(250));
        }

        // Concurrent upload conflict: removing a file another device is uploading stops the upload cleanly!
        let cloud_upload = format!("/mnt/cloud{base_upload}");
        run_terminal_focused(page, &format!("cd {cloud_upload}"), true)?;
        terminal_frame(page)?.wait_for(
            READY,
            POLL,
            &format!(
                "(document.querySelector('#prompt-path')?.textContent || '').trim() === {}",
                json!(cloud_upload)
            ),
        )?;
        let upload_files = browse_files(page, &cloud_upload)?;

        // Write ~24 MiB file (3 * 8 MiB + 100 bytes) so multi-chunk upload spans multiple /api/pwrite PUTs.
        // Use printable ASCII so CDP `Fetch.requestPaused` postData does not 6x-escape control bytes.
        let big_bytes = vec![b'A'; 3 * 8 * 1024 * 1024 + 100];
        fs::write(&big_log_path, &big_bytes)?;

        page.enable_fetch(&[json!({"urlPattern": "*api/pwrite*", "requestStage": "Request"})])?;
        page.set_intercept_file_chooser(true)?;
        let stop_pwrite = Arc::new(AtomicBool::new(false));

        thread::scope(|scope| -> Result<()> {
            let stop_flag = Arc::clone(&stop_pwrite);
            scope.spawn(move || {
                while !stop_flag.load(Ordering::Acquire) {
                    match page.next_paused_request(Duration::from_millis(150)) {
                        Ok(paused) => {
                            let step_end = Instant::now() + Duration::from_millis(1500);
                            while Instant::now() < step_end && !stop_flag.load(Ordering::Acquire) {
                                thread::sleep(Duration::from_millis(50));
                            }
                            let _ = page.continue_request(&paused);
                        }
                        Err(CdpError::Timeout(_)) => {}
                        Err(_) => break,
                    }
                }
            });

            let inner = (|| -> Result<()> {
                run_terminal_focused(page, "upload", false)?;
                page.wait_for_file_chooser_and_accept(&[big_log_path.as_path()], READY)?;
                upload_files.wait_for(
                    Duration::from_secs(25),
                    POLL,
                    "[...document.querySelectorAll('.files .filename')].some(e => (e.textContent || '').includes('big.log'))",
                )?;
                let rm_res = cloud_api_rmrf_on_claim(
                    &mut other,
                    &sync_claim,
                    &format!("{base_upload}/big.log"),
                )?;
                assert_eq_val(&rm_res, &None, "other device rmrf big.log")?;
                let term = terminal_frame(page)?;
                term.wait_for(
                    Duration::from_secs(30),
                    POLL,
                    r#"(() => {
                        const txt = document.querySelector('#screen')?.innerText || '';
                        return txt.includes('big.log') && txt.includes('stopped: the file was removed, or its upload cancelled, elsewhere');
                    })()"#,
                )?;
                upload_files.wait_for(
                    Duration::from_secs(20),
                    POLL,
                    "document.querySelectorAll('.files .filename').length === 0",
                )?;
                Ok(())
            })();

            stop_pwrite.store(true, Ordering::Release);
            let _ = page.disable_fetch();
            let _ = page.set_intercept_file_chooser(false);
            inner
        })
    })();

    let _ = cloud_api_rmrf_on_claim(&mut other, &sync_claim, &base);
    let _ = cloud_api_rmrf_on_claim(&mut other, &sync_claim, &base_upload);
    let _ = api_delete_cloudfs_claim(&mut other, &sync_claim);
    let _ = cloud_api_rmrf(&mut other, &base);
    let _ = cloud_api_rmrf(&mut other, &base_upload);
    let _ = cloud_api_rmrf(&mut other, "/root/sync-secret.txt");
    sync_result?;
    wait_visible(page, "header.topbar")?;
    no_exceptions(page)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn static_wasi_builders_emit_valid_wasm_headers_and_exports() {
        let noop = build_wasi_noop_wasm();
        assert_eq!(&noop[..8], b"\x00asm\x01\x00\x00\x00");
        assert!(noop.windows(b"_start".len()).any(|w| w == b"_start"));
        assert!(noop.windows(b"memory".len()).any(|w| w == b"memory"));

        let hello = build_wasi_hello_wasm("LOCAL_ONE");
        assert_eq!(&hello[..8], b"\x00asm\x01\x00\x00\x00");
        assert!(hello.windows(b"wasi_snapshot_preview1".len()).any(|w| w == b"wasi_snapshot_preview1"));
        assert!(hello.windows(b"fd_write".len()).any(|w| w == b"fd_write"));
        assert!(hello.windows(b"LOCAL_ONE".len()).any(|w| w == b"LOCAL_ONE"));
    }
}
