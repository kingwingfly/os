//! Pure-Rust Chromium CDP E2E suites for GUI Apps, Previews, Security,
//! Settings/Session Targets, Mobile/Touch UX, Seat Invariants, Terminal Jobs,
//! and Live Present (`/api/ws/channels`).
//!
//! Exports [`suites()`] returning the 4 consolidated, non-duplicated suites:
//! 1. `gui-files-editor`
//! 2. `gui-previews-security`
//! 3. `gui-settings-targets`
//! 4. `gui-mobile-ux-seat`

use super::common::{
    EDITOR_IFRAME, ExecOpts, FILES_IFRAME, POLL, PRESENT_IFRAME, PREVIEW_IFRAME,
    READY, SuiteContext, TERMINAL_IDLE, api_cloudfs_put, api_create_personal_cloudfs_claim,
    api_delete_cloudfs_claim, api_register_user, attach_cloudfs_claim, cloud_sign_in,
    cloud_sign_out, editor_frame, exec_cmd_ok, exec_sh, files_frame, mounts_frame, no_exceptions,
    open_app, page_call, page_errno, page_get_text, page_put, page_rmrf, page_sys, present_frame,
    preview_frame, settings_frame, terminal_frame, unique_suffix,
    wait_for_desktop_ready, wait_visible,
};
use super::suites::Suite;
use crate::cdp::server::{RouteOverride, StaticServer};
use crate::cdp::{CdpError, HttpClient, OpaqueFrame, Page, Result};
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

const MOD_ALT: u32 = 1;
const MOD_CTRL: u32 = 2;
const MOD_SHIFT: u32 = 8;

pub fn suites() -> Vec<Suite> {
    vec![
        Suite {
            name: "gui-files-editor",
            run: gui_files_editor,
        },
        Suite {
            name: "gui-previews-security",
            run: gui_previews_security,
        },
        Suite {
            name: "gui-settings-targets",
            run: gui_settings_targets,
        },
        Suite {
            name: "gui-mobile-ux-seat",
            run: gui_mobile_ux_seat,
        },
    ]
}

// ---------------------------------------------------------------------------
// Shared DOM, input, process, and HTTP helpers
// ---------------------------------------------------------------------------

fn fail(msg: impl Into<String>) -> CdpError {
    CdpError::Message(msg.into())
}

fn ensure(cond: bool, msg: impl Into<String>) -> Result<()> {
    if cond { Ok(()) } else { Err(fail(msg)) }
}

fn wait_hidden(page: &Page<'_>, selector: &str) -> Result<()> {
    let pred = format!(
        r#"(() => {{
            const e = document.querySelector({sel});
            if (!e) return true;
            if (!e.checkVisibility({{checkVisibilityCSS:true, checkOpacity:true}})) return true;
            const r = e.getBoundingClientRect();
            return r.width === 0 || r.height === 0;
        }})()"#,
        sel = json!(selector)
    );
    page.wait_for(READY, POLL, &pred)
}

fn wait_frame_visible(frame: &OpaqueFrame<'_>, selector: &str) -> Result<()> {
    let pred = format!(
        r#"(() => {{
            const e = document.querySelector({sel});
            if (!e?.checkVisibility({{checkVisibilityCSS:true, checkOpacity:true}})) return false;
            const r = e.getBoundingClientRect();
            return r.width > 0 && r.height > 0;
        }})()"#,
        sel = json!(selector)
    );
    frame.wait_for(READY, POLL, &pred)
}

fn wait_frame_hidden(frame: &OpaqueFrame<'_>, selector: &str) -> Result<()> {
    let pred = format!(
        r#"(() => {{
            const e = document.querySelector({sel});
            if (!e) return true;
            if (!e.checkVisibility({{checkVisibilityCSS:true, checkOpacity:true}})) return true;
            const r = e.getBoundingClientRect();
            return r.width === 0 || r.height === 0;
        }})()"#,
        sel = json!(selector)
    );
    frame.wait_for(READY, POLL, &pred)
}

fn wait_frame_text(frame: &OpaqueFrame<'_>, selector: &str, needle: &str) -> Result<()> {
    let pred = format!(
        r#"(() => {{
            const e = document.querySelector({sel});
            if (!e) return false;
            return (e.innerText || e.textContent || '').includes({needle});
        }})()"#,
        sel = json!(selector),
        needle = json!(needle),
    );
    frame.wait_for(READY, POLL, &pred).map_err(|err| {
        let actual = frame
            .evaluate(&format!(
                "(() => {{ const e = document.querySelector({sel}); return e ? (e.innerText || e.textContent || '') : null; }})()",
                sel = json!(selector)
            ))
            .unwrap_or(Value::Null);
        fail(format!("{err}\n  selector={selector} expected_substring={needle:?} actual={actual}"))
    })
}

fn wait_page_text(page: &Page<'_>, selector: &str, needle: &str) -> Result<()> {
    let pred = format!(
        r#"(() => {{
            const e = document.querySelector({sel});
            if (!e) return false;
            return (e.innerText || e.textContent || '').includes({needle});
        }})()"#,
        sel = json!(selector),
        needle = json!(needle),
    );
    page.wait_for(READY, POLL, &pred)
}

fn page_mkdirp(page: &Page<'_>, path: &str, mode: u32, sudo: bool) -> Result<()> {
    let parts: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    if parts.is_empty() {
        return Ok(());
    }
    let prefixes: Vec<String> = (0..parts.len())
        .map(|i| format!("/{}", parts[..=i].join("/")))
        .collect();
    let stat_calls: Vec<Value> = prefixes
        .iter()
        .map(|dir| json!({"stat": {"path": dir}}))
        .collect();
    let stat_results = page_sys(page, Value::Array(stat_calls), sudo)?;
    let mut mkdir_calls = Vec::new();
    for (dir, st) in prefixes.iter().zip(stat_results.iter()) {
        let is_existing_dir = st
            .get("ok")
            .and_then(|ok| ok["mode"].as_u64())
            .is_some_and(|m| (m & 0o170000) == 0o040000);
        if !is_existing_dir {
            mkdir_calls.push(json!({"mkdir": {"path": dir, "mode": mode}}));
        }
    }
    if mkdir_calls.is_empty() {
        return Ok(());
    }
    let results = page_sys(page, Value::Array(mkdir_calls), sudo)?;
    for res in results {
        if let Some(err) = res.get("err")
            && err["errno"] != "EEXIST"
        {
            return Err(fail(format!("mkdir -p {path} failed: {err}")));
        }
    }
    Ok(())
}

fn frame_point_by_text(
    frame: &OpaqueFrame<'_>,
    selector: &str,
    text: &str,
    exact: bool,
) -> Result<(f64, f64)> {
    let deadline = Instant::now() + READY;
    let script = format!(
        r#"(async () => {{
            const els = [...document.querySelectorAll({sel})];
            const el = els.find(e => {{
                const t = (e.innerText || e.textContent || '').trim();
                return ({exact} ? t === {text} : t.includes({text}))
                    && e.checkVisibility({{checkVisibilityCSS:true, checkOpacity:true}});
            }});
            if (!el) return null;
            el.scrollIntoView({{block:'nearest', inline:'nearest', behavior:'instant'}});
            await new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)));
            const r = el.getBoundingClientRect();
            if (!r.width || !r.height) return null;
            return {{ x: r.left + r.width / 2, y: r.top + r.height / 2 }};
        }})()"#,
        sel = json!(selector),
        text = json!(text),
        exact = exact,
    );
    loop {
        if let Ok(pt) = frame.evaluate_async(&script)
            && let (Some(fx), Some(fy)) = (pt["x"].as_f64(), pt["y"].as_f64())
        {
            return frame.viewport_point(fx, fy);
        }
        if Instant::now() >= deadline {
            return Err(fail(format!(
                "timed out finding element {selector} matching {text:?} (exact={exact})"
            )));
        }
        thread::sleep(POLL);
    }
}

fn click_in_frame_text(
    page: &Page<'_>,
    frame: &OpaqueFrame<'_>,
    selector: &str,
    text: &str,
    exact: bool,
) -> Result<()> {
    let (x, y) = frame_point_by_text(frame, selector, text, exact)?;
    let _ = page.evaluate_async("new Promise(r => requestAnimationFrame(() => r(true)))");
    page.click_point(x, y)
}

fn tap_in_frame_text(
    page: &Page<'_>,
    frame: &OpaqueFrame<'_>,
    selector: &str,
    text: &str,
    exact: bool,
) -> Result<()> {
    let (x, y) = frame_point_by_text(frame, selector, text, exact)?;
    page.tap_point(x, y)
}

fn tap_in_frame_selector(
    page: &Page<'_>,
    frame: &OpaqueFrame<'_>,
    selector: &str,
) -> Result<()> {
    let pt = frame.evaluate(&format!(
        r#"(() => {{
            const e = document.querySelector({sel});
            if (!e) throw new Error('missing element ' + {sel});
            e.scrollIntoView({{block:'nearest', inline:'nearest', behavior:'instant'}});
            const r = e.getBoundingClientRect();
            if (!r.width || !r.height) throw new Error('empty bounds for ' + {sel});
            return {{ x: r.left + r.width / 2, y: r.top + r.height / 2 }};
        }})()"#,
        sel = json!(selector)
    ))?;
    let (Some(fx), Some(fy)) = (pt["x"].as_f64(), pt["y"].as_f64()) else {
        return Err(fail(format!("invalid frame point for {selector}: {pt}")));
    };
    let (x, y) = frame.viewport_point(fx, fy)?;
    page.tap_point(x, y)
}

fn page_point_by_text(page: &Page<'_>, selector: &str, text: &str, exact: bool) -> Result<(f64, f64)> {
    let deadline = Instant::now() + READY;
    let script = format!(
        r#"(() => {{
            const els = [...document.querySelectorAll({sel})];
            const el = els.find(e => {{
                const t = (e.innerText || e.textContent || '').trim();
                return {exact} ? t === {text} : t.includes({text});
            }});
            if (!el) return null;
            el.scrollIntoView({{block:'nearest', inline:'nearest', behavior:'instant'}});
            const r = el.getBoundingClientRect();
            if (!r.width || !r.height) return null;
            return {{ x: r.left + r.width / 2, y: r.top + r.height / 2 }};
        }})()"#,
        sel = json!(selector),
        text = json!(text),
        exact = exact,
    );
    loop {
        if let Ok(pt) = page.evaluate(&script)
            && let (Some(x), Some(y)) = (pt["x"].as_f64(), pt["y"].as_f64())
        {
            return Ok((x, y));
        }
        if Instant::now() >= deadline {
            return Err(fail(format!(
                "timed out finding page element {selector} matching {text:?} (exact={exact})"
            )));
        }
        thread::sleep(POLL);
    }
}

fn click_page_text(page: &Page<'_>, selector: &str, text: &str, exact: bool) -> Result<()> {
    let (x, y) = page_point_by_text(page, selector, text, exact)?;
    page.click_point(x, y)
}

fn tap_page_selector(page: &Page<'_>, selector: &str) -> Result<()> {
    let pt = page.evaluate(&format!(
        r#"(() => {{
            const e = document.querySelector({sel});
            if (!e) throw new Error('missing page element ' + {sel});
            e.scrollIntoView({{block:'nearest', inline:'nearest', behavior:'instant'}});
            const r = e.getBoundingClientRect();
            if (!r.width || !r.height) throw new Error('empty bounds for ' + {sel});
            return {{ x: r.left + r.width / 2, y: r.top + r.height / 2 }};
        }})()"#,
        sel = json!(selector)
    ))?;
    let (Some(x), Some(y)) = (pt["x"].as_f64(), pt["y"].as_f64()) else {
        return Err(fail(format!("invalid page point for {selector}: {pt}")));
    };
    page.tap_point(x, y)
}

fn focus_terminal_input(page: &Page<'_>, term: &OpaqueFrame<'_>) -> Result<()> {
    page.wait_for(READY, POLL, "!document.querySelector('.chrome-drag')")?;
    let deadline = Instant::now() + READY;
    loop {
        let is_active = term
            .evaluate("document.hasFocus() && document.activeElement === document.querySelector('#term-input')")?
            .as_bool()
            .unwrap_or(false);
        let obscured = page
            .evaluate(
                r#"document.querySelector('.surface[data-app-id="terminal"]')?.dataset.obscured === 'true'"#,
            )?
            .as_bool()
            .unwrap_or(false);
        if is_active && !obscured {
            return Ok(());
        }
        let _ = term.evaluate("window.getSelection()?.removeAllRanges()");
        let pt = term.evaluate(
            r#"(() => {
                const vp = document.querySelector('#viewport');
                if (!vp) throw new Error('missing #viewport');
                const r = vp.getBoundingClientRect();
                return { x: r.left + Math.min(40, r.width / 2), y: r.top + Math.min(40, r.height / 2) };
            })()"#,
        )?;
        if let (Some(fx), Some(fy)) = (pt["x"].as_f64(), pt["y"].as_f64()) {
            let (vx, vy) = term.viewport_point(fx, fy)?;
            page.click_point(vx, vy)?;
        }
        if Instant::now() >= deadline {
            let diag = page
                .evaluate(
                    r#"(() => {
                        const s = document.querySelector('.surface[data-app-id="terminal"]');
                        const f = s?.querySelector('iframe');
                        const r = f?.getBoundingClientRect();
                        const hit = r ? document.elementFromPoint(r.left + 40, r.top + 40) : null;
                        return {
                            innerWidth,
                            innerHeight,
                            dataset: s ? { ...s.dataset } : null,
                            frameRect: r ? { x: r.x, y: r.y, w: r.width, h: r.height } : null,
                            hitTag: hit?.tagName || null,
                            hitClass: hit?.className || null,
                            activeTag: document.activeElement?.tagName || null,
                        };
                    })()"#,
                )
                .unwrap_or(Value::Null);
            let fdiag = term
                .evaluate(
                    r#"({
                        activeId: document.activeElement?.id || null,
                        activeTag: document.activeElement?.tagName || null,
                        hasFocus: document.hasFocus(),
                        sel: window.getSelection()?.toString() || '',
                        vpRect: document.querySelector('#viewport')?.getBoundingClientRect()?.toJSON?.() || null,
                    })"#,
                )
                .unwrap_or(Value::Null);
            return Err(fail(format!(
                "timed out focusing Terminal #term-input: page={diag} frame={fdiag}"
            )));
        }
        thread::sleep(Duration::from_millis(80));
    }
}

fn run_terminal(page: &Page<'_>, command: &str, wait: bool) -> Result<()> {
    let term = terminal_frame(page)?;
    let before = prompt_seq(&term)?;
    focus_terminal_input(page, &term)?;
    term.evaluate("document.querySelector('#term-input').value = ''")?;
    if !command.is_empty() {
        page.insert_text(command)?;
    }
    page.press_key("Enter", "Enter", 13)?;
    if wait {
        wait_terminal_idle_after(&term, before)?;
    }
    Ok(())
}

fn frame_fill_input(
    page: &Page<'_>,
    frame: &OpaqueFrame<'_>,
    selector: &str,
    text: &str,
) -> Result<()> {
    if selector == "#term-input" {
        focus_terminal_input(page, frame)?;
        frame.evaluate("document.querySelector('#term-input').value = ''")?;
        if !text.is_empty() {
            page.insert_text(text)?;
        }
        return Ok(());
    }
    let deadline = Instant::now() + READY;
    loop {
        frame.click_selector(selector)?;
        let focused = frame
            .evaluate(&format!(
                "document.hasFocus() && document.activeElement === document.querySelector({sel})",
                sel = json!(selector)
            ))?
            .as_bool()
            .unwrap_or(false);
        if focused {
            frame.evaluate(&format!(
                "(() => {{ const e = document.querySelector({sel}); if (e?.select) e.select(); }})()",
                sel = json!(selector)
            ))?;
            page.press_key("Backspace", "Backspace", 8)?;
            if !text.is_empty() {
                page.insert_text(text)?;
            }
            let current = frame
                .evaluate(&format!(
                    "document.querySelector({sel})?.value ?? null",
                    sel = json!(selector)
                ))?;
            if current.as_str() == Some(text) {
                return Ok(());
            }
        }
        if Instant::now() >= deadline {
            let current = frame
                .evaluate(&format!(
                    "({{ val: document.querySelector({sel})?.value ?? null, active: document.activeElement?.className || document.activeElement?.tagName || null, hasFocus: document.hasFocus() }})",
                    sel = json!(selector)
                ))
                .unwrap_or(Value::Null);
            return Err(fail(format!(
                "timed out filling input {selector} with {text:?}: {current}"
            )));
        }
        thread::sleep(Duration::from_millis(80));
    }
}

fn page_fill_input(page: &Page<'_>, selector: &str, text: &str) -> Result<()> {
    page.click_selector(selector)?;
    page.evaluate(&format!(
        "(() => {{ const e = document.querySelector({sel}); if (e?.select) e.select(); }})()",
        sel = json!(selector)
    ))?;
    page.press_key("Backspace", "Backspace", 8)?;
    if !text.is_empty() {
        page.insert_text(text)?;
    }
    Ok(())
}

fn ensure_surface_unobscured(page: &Page<'_>, app_id: &str) -> Result<()> {
    let obscured = page
        .evaluate(&format!(
            r#"document.querySelector('.surface[data-app-id="{app_id}"]')?.dataset.obscured === 'true'"#
        ))?
        .as_bool()
        .unwrap_or(false);
    if obscured {
        let dock_label = match app_id {
            "files" => Some("Files"),
            "terminal" => Some("Terminal"),
            "settings" => Some("Settings"),
            "mounts" => Some("Mounts"),
            _ => None,
        };
        if let Some(label) = dock_label {
            let _ = page.click_selector(&format!(
                r#"nav[aria-label="Dock"] button[aria-label="{label}"]"#
            ));
        } else {
            let shield_sel = format!(r#".surface[data-app-id="{app_id}"] > .content > .focus-shield"#);
            let _ = page.click_selector(&shield_sel);
        }
        page.wait_for(
            READY,
            POLL,
            &format!(
                r#"document.querySelector('.surface[data-app-id="{app_id}"]')?.dataset.obscured !== 'true'"#
            ),
        )?;
    }
    Ok(())
}

fn browse_files(page: &Page<'_>, path: &str) -> Result<()> {
    let deadline = Instant::now() + READY;
    loop {
        ensure_surface_unobscured(page, "files")?;
        let ff = files_frame(page)?;
        frame_fill_input(page, &ff, "input.location", path)?;
        page.press_key("Enter", "Enter", 13)?;
        let attempt_end = Instant::now() + Duration::from_secs(6);
        while Instant::now() < attempt_end {
            let state = ff.evaluate(
                r#"({ val: document.querySelector('input.location')?.value ?? null, editing: document.activeElement === document.querySelector('input.location'), notice: (document.querySelector('.file-notice')?.textContent || '').trim() })"#,
            )?;
            if state["val"].as_str() == Some(path) && state["editing"] != true {
                return Ok(());
            }
            if state["val"].as_str() == Some(path) {
                // If Enter navigated while keeping focus on input.location, wait briefly to confirm it does not revert.
                thread::sleep(Duration::from_millis(250));
                let after = ff.evaluate("document.querySelector('input.location')?.value ?? null")?;
                if after.as_str() == Some(path) {
                    return Ok(());
                }
            }
            if state["val"].as_str() != Some(path) && state["editing"] != true {
                break;
            }
            thread::sleep(POLL);
        }
        if Instant::now() >= deadline {
            let state = ff
                .evaluate("({ val: document.querySelector('input.location')?.value ?? null, notice: (document.querySelector('.file-notice')?.textContent || '').trim() })")
                .unwrap_or(Value::Null);
            return Err(fail(format!(
                "timed out browsing Files to {path:?}: state={state}"
            )));
        }
        thread::sleep(Duration::from_millis(150));
    }
}

fn close_surface(page: &Page<'_>, app_id: &str) -> Result<()> {
    let close_btn = format!(r#".surface[data-app-id="{app_id}"] > .titlebar button[aria-label="Close"]"#);
    let surface = format!(r#".surface[data-app-id="{app_id}"]"#);
    let is_hidden_js = format!(
        r#"(() => {{
            const e = document.querySelector({sel});
            if (!e) return true;
            if (!e.checkVisibility({{checkVisibilityCSS:true, checkOpacity:true}})) return true;
            const r = e.getBoundingClientRect();
            return r.width === 0 || r.height === 0;
        }})()"#,
        sel = json!(surface)
    );
    let inspect_js = format!(
        r#"(() => {{
            const surf = document.querySelector({surf});
            if (!surf) return {{ gone: true }};
            const sr = surf.getBoundingClientRect();
            const isFs = Boolean(
                document.fullscreenElement
                && (document.fullscreenElement === surf || surf.contains(document.fullscreenElement))
            );
            const activeInSurf = Boolean(document.activeElement && surf.contains(document.activeElement));
            const cx = sr.width > 0 ? sr.left + sr.width / 2 : null;
            const cy = sr.height > 0 ? sr.top + sr.height / 2 : null;
            const btn = document.querySelector({btn});
            const visible = Boolean(btn?.checkVisibility({{checkVisibilityCSS:true, checkOpacity:true}}));
            if (visible && btn) {{
                const r = btn.getBoundingClientRect();
                if (r.width > 0 && r.height > 0) {{
                    const x = r.left + r.width / 2;
                    const y = r.top + r.height / 2;
                    const hit = document.elementFromPoint(x, y);
                    const unobscured = Boolean(hit && (hit === btn || btn.contains(hit)));
                    let raisePoint = null;
                    if (!unobscured) {{
                        const tb = surf.querySelector(':scope > .titlebar');
                        if (tb) {{
                            const tr = tb.getBoundingClientRect();
                            for (const frac of [0.2, 0.5, 0.8]) {{
                                const rx = tr.left + tr.width * frac;
                                const ry = tr.top + tr.height / 2;
                                const rh = document.elementFromPoint(rx, ry);
                                if (rh && surf.contains(rh)) {{
                                    raisePoint = {{ x: rx, y: ry }};
                                    break;
                                }}
                            }}
                        }}
                    }}
                    return {{ gone: false, visible: true, unobscured, x, y, raisePoint, isFs, activeInSurf, cx, cy }};
                }}
            }}
            return {{
                gone: false,
                visible: false,
                unobscured: false,
                isFs,
                activeInSurf,
                cx,
                cy,
            }};
        }})()"#,
        surf = json!(surface),
        btn = json!(close_btn),
    );

    let deadline = Instant::now() + READY;
    let mut attempt: u32 = 0;
    let mut last_err: Option<String> = None;
    loop {
        if page.evaluate(&is_hidden_js)?.as_bool().unwrap_or(false) {
            return Ok(());
        }
        let info = page.evaluate(&inspect_js)?;
        if info["gone"].as_bool().unwrap_or(false) {
            return Ok(());
        }
        let visible = info["visible"].as_bool().unwrap_or(false);
        let unobscured = info["unobscured"].as_bool().unwrap_or(false);
        let raise_point = match (
            info["raisePoint"]["x"].as_f64(),
            info["raisePoint"]["y"].as_f64(),
        ) {
            (Some(rx), Some(ry)) => Some((rx, ry)),
            _ => None,
        };
        if visible && unobscured && let (Some(x), Some(y)) = (info["x"].as_f64(), info["y"].as_f64()) {
            if let Err(err) = page.click_point(x, y) {
                last_err = Some(format!("click_point({x:.1}, {y:.1}): {err}"));
            }
        } else if visible && let Some((rx, ry)) = raise_point {
            if let Err(err) = page.click_point(rx, ry) {
                last_err = Some(format!("raise click_point({rx:.1}, {ry:.1}): {err}"));
            } else {
                thread::sleep(Duration::from_millis(80));
                let click_res = if let (Some(x), Some(y)) = (info["x"].as_f64(), info["y"].as_f64()) {
                    page.click_point(x, y)
                } else {
                    page.click_selector(&close_btn)
                };
                if let Err(err) = click_res {
                    last_err = Some(format!("post-raise close click: {err}"));
                }
            }
        } else {
            // Fullscreen, hidden titlebar, or close button obscured with no unobstructed raisePoint:
            // avoid blindly clicking through an obscuring window; focus the surface and send Alt+F4.
            if (visible || attempt > 0) && !info["activeInSurf"].as_bool().unwrap_or(false) {
                if let Err(err) = page.evaluate(&format!(
                    r#"(() => {{
                        const surf = document.querySelector({surf});
                        const target = surf?.querySelector('iframe, canvas') || surf;
                        target?.focus?.();
                    }})()"#,
                    surf = json!(surface),
                )) {
                    last_err = Some(format!("focus surface: {err}"));
                }
                if !visible
                    && !info["isFs"].as_bool().unwrap_or(false)
                    && let (Some(cx), Some(cy)) = (info["cx"].as_f64(), info["cy"].as_f64())
                    && let Err(err) = page.click_point(cx, cy)
                {
                    last_err = Some(format!("focus click_point({cx:.1}, {cy:.1}): {err}"));
                }
            }
            if let Err(err) = page.press_key_chord("F4", "F4", 115, MOD_ALT) {
                last_err = Some(format!("Alt+F4: {err}"));
            }
        }

        let slice_end = (Instant::now() + Duration::from_millis(1500)).min(deadline);
        while Instant::now() < slice_end {
            if page.evaluate(&is_hidden_js)?.as_bool().unwrap_or(false) {
                return Ok(());
            }
            thread::sleep(POLL);
        }
        attempt = attempt.saturating_add(1);
        if Instant::now() >= deadline {
            return wait_hidden(page, &surface).map_err(|err| match last_err {
                Some(ref detail) => fail(format!("{err} (last close_surface action error: {detail})")),
                None => err,
            });
        }
    }
}

fn close_preview(page: &Page<'_>) -> Result<()> {
    close_surface(page, "preview")
}

fn prompt_seq(terminal: &OpaqueFrame<'_>) -> Result<u64> {
    Ok(terminal
        .evaluate("Number(document.querySelector('#viewport')?.dataset.promptSeq || '0')")?
        .as_u64()
        .unwrap_or(0))
}

fn wait_terminal_idle_after(terminal: &OpaqueFrame<'_>, before: u64) -> Result<()> {
    terminal
        .wait_for(
            READY,
            POLL,
            &format!(
                "{TERMINAL_IDLE} && Number(document.querySelector('#viewport')?.dataset.promptSeq || '0') > {before}"
            ),
        )
        .map_err(|err| {
            let diag = terminal
                .evaluate(
                    r#"({
                        state: document.querySelector('#viewport')?.dataset.state ?? null,
                        promptSeq: document.querySelector('#viewport')?.dataset.promptSeq ?? null,
                        hasFocus: document.hasFocus(),
                        activeId: document.activeElement?.id ?? null,
                        screenTail: (document.querySelector('#screen')?.innerText || '').slice(-400),
                    })"#,
                )
                .unwrap_or(Value::Null);
            fail(format!("{err}; terminal_diag={diag}"))
        })
}

fn find_process_pids(page: &Page<'_>, program: &str) -> Result<Vec<u64>> {
    let res = exec_cmd_ok(page, &["/usr/bin/ps"], ExecOpts::default())?;
    let mut pids = Vec::new();
    let slash_prog = format!("/{program}");
    for line in res.stdout.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 4
            && let Ok(pid) = parts[0].parse::<u64>()
        {
            let cmd = parts[3];
            if cmd == program || cmd.ends_with(&slash_prog) {
                pids.push(pid);
            }
        }
    }
    Ok(pids)
}

fn editor_fill_cm(page: &Page<'_>, ef: &OpaqueFrame<'_>, text: &str) -> Result<()> {
    ensure_surface_unobscured(page, "editor")?;
    let sel = r#"[role="textbox"][aria-label="File contents"]"#;
    wait_frame_visible(ef, sel)?;
    ef.click_selector(sel)?;
    ef.evaluate(&format!(
        r#"(() => {{
            const e = document.querySelector({sel});
            if (!e) throw new Error('missing cm textbox');
            const range = document.createRange();
            range.selectNodeContents(e);
            const s = window.getSelection();
            s.removeAllRanges();
            s.addRange(range);
        }})()"#,
        sel = json!(sel)
    ))?;
    page.press_key("Backspace", "Backspace", 8)?;
    if !text.is_empty() {
        page.insert_text(text)?;
    }
    Ok(())
}

fn focus_preview(page: &Page<'_>, pf: &OpaqueFrame<'_>) -> Result<()> {
    let deadline = Instant::now() + READY;
    loop {
        let pt = pf.evaluate(
            r#"(() => {
                const c = document.querySelector('#viewer-content');
                if (!c) return null;
                const r = c.getBoundingClientRect();
                return { x: r.left + Math.min(20, r.width / 2), y: r.top + Math.min(20, r.height / 2) };
            })()"#,
        )?;
        if let (Some(fx), Some(fy)) = (pt["x"].as_f64(), pt["y"].as_f64()) {
            let (vx, vy) = pf.viewport_point(fx, fy)?;
            page.click_point(vx, vy)?;
        }
        let ok = page
            .evaluate(
                r#"document.querySelector('.surface[data-app-id="preview"]')?.dataset.focused === 'true'"#,
            )?
            .as_bool()
            .unwrap_or(false)
            && pf.evaluate("document.hasFocus()")?.as_bool().unwrap_or(false);
        if ok {
            return Ok(());
        }
        if Instant::now() >= deadline {
            let host_diag = page
                .evaluate(
                    r#"(() => {
                        const s = document.querySelector('.surface[data-app-id="preview"]');
                        const f = s?.querySelector('iframe');
                        const fr = f?.getBoundingClientRect();
                        return {
                            focused: s?.dataset.focused ?? null,
                            hidden: s?.hidden ?? null,
                            shieldVisible: Boolean(s?.querySelector('.focus-shield')?.checkVisibility?.()),
                            activeTag: document.activeElement?.tagName ?? null,
                            activeCls: document.activeElement?.className ?? null,
                            frameRect: fr ? { x: fr.x, y: fr.y, w: fr.width, h: fr.height } : null,
                            title: s?.querySelector('.title')?.textContent ?? null,
                        };
                    })()"#,
                )
                .unwrap_or(Value::Null);
            let frame_diag = pf
                .evaluate(
                    r#"(() => ({
                        hasFocus: document.hasFocus(),
                        activeTag: document.activeElement?.tagName ?? null,
                        title: document.querySelector('#viewer-title')?.textContent ?? null,
                        viewerRect: document.querySelector('#viewer-content')?.getBoundingClientRect()?.toJSON?.() ?? null,
                    }))()"#,
                )
                .unwrap_or(Value::Null);
            return Err(fail(format!(
                "timed out focusing Preview iframe: host={host_diag} frame={frame_diag}"
            )));
        }
        thread::sleep(Duration::from_millis(80));
    }
}

fn temp_host_dir(prefix: &str) -> Result<PathBuf> {
    let dir = std::env::temp_dir().join(format!("{prefix}-{}", unique_suffix()));
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn encode_uri_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn http_sys(client: &mut HttpClient, calls: Value) -> Result<Vec<Value>> {
    let res = client.post_json("/api/sys", &[], &json!({ "calls": calls }))?;
    if !res.ok() {
        return Err(fail(format!(
            "POST /api/sys failed {}: {}",
            res.status,
            res.text()
        )));
    }
    let body = res.json()?;
    body["results"]
        .as_array()
        .cloned()
        .ok_or_else(|| fail(format!("missing results in /api/sys response: {body}")))
}

fn http_rmrf(client: &mut HttpClient, path: &str) -> Result<()> {
    let rows = http_sys(client, json!([{"lstat": {"path": path}}]))?;
    let Some(first) = rows.first() else {
        return Ok(());
    };
    if first.get("err").is_some() {
        return Ok(());
    }
    let mode = first["ok"]["mode"].as_u64().unwrap_or(0);
    if (mode & 0o170000) != 0o040000 {
        let _ = http_sys(client, json!([{"unlink": {"path": path}}]));
        return Ok(());
    }
    let listed = http_sys(client, json!([{"getdents": {"path": path}}]))?;
    let base = path.trim_end_matches('/');
    if let Some(entries) = listed.first().and_then(|v| v["ok"].as_array()) {
        for entry in entries {
            if let Some(name) = entry["name"].as_str() {
                http_rmrf(client, &format!("{base}/{name}"))?;
            }
        }
    }
    let _ = http_sys(client, json!([{"rmdir": {"path": path}}]));
    Ok(())
}

#[allow(dead_code)]
fn http_chown(client: &mut HttpClient, user: &str, path: &str) -> Result<()> {
    let res = http_sys(
        client,
        json!([{"chown": {"path": path, "user": user}}]),
    );
    if let Ok(rows) = res
        && rows.first().and_then(|r| r.get("ok")).is_some()
    {
        return Ok(());
    }
    // Look up uid via /etc/passwd or cloud user status and retry numeric chown if needed.
    let status = client.get("/api/cloud-auth/status", &[])?;
    let _ = status;
    // Fallback: exec `chown` via /api/sys isn't available directly, so look up /etc/passwd via /api/file.
    let pw = client.get("/api/file?path=%2Fetc%2Fpasswd", &[])?;
    let text = pw.text();
    for line in text.lines() {
        let cols: Vec<&str> = line.split(':').collect();
        if cols.len() >= 4
            && cols[0] == user
            && let (Ok(uid), Ok(gid)) = (cols[2].parse::<u32>(), cols[3].parse::<u32>())
        {
            let rows = http_sys(client, json!([{"chown": {"path": path, "uid": uid, "gid": gid}}]))?;
            if rows.first().and_then(|r| r.get("ok")).is_some() {
                return Ok(());
            }
            return Err(fail(format!("chown {uid}:{gid} {path} failed: {rows:?}")));
        }
    }
    Err(fail(format!("could not resolve uid for {user} to chown {path}")))
}

// ---------------------------------------------------------------------------
// Pure-Rust fixture builders (ZIP, TAR, GZIP, PDF, WAV, PNG, WASI WASM)
// ---------------------------------------------------------------------------

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn zip_of(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut parts = Vec::new();
    let mut central = Vec::new();
    for &(name, data) in entries {
        let offset = parts.len() as u32;
        let path = name.as_bytes();
        let crc = crc32_ieee(data);
        let len = data.len() as u32;
        let plen = path.len() as u16;

        // Local file header (30 bytes)
        let mut local = [0u8; 30];
        local[0..4].copy_from_slice(&0x0403_4b50u32.to_le_bytes());
        local[4..6].copy_from_slice(&20u16.to_le_bytes());
        local[14..18].copy_from_slice(&crc.to_le_bytes());
        local[18..22].copy_from_slice(&len.to_le_bytes());
        local[22..26].copy_from_slice(&len.to_le_bytes());
        local[26..28].copy_from_slice(&plen.to_le_bytes());
        parts.extend_from_slice(&local);
        parts.extend_from_slice(path);
        parts.extend_from_slice(data);

        // Central directory header (46 bytes)
        let mut cd = [0u8; 46];
        cd[0..4].copy_from_slice(&0x0201_4b50u32.to_le_bytes());
        cd[4..6].copy_from_slice(&20u16.to_le_bytes());
        cd[6..8].copy_from_slice(&20u16.to_le_bytes());
        cd[16..20].copy_from_slice(&crc.to_le_bytes());
        cd[20..24].copy_from_slice(&len.to_le_bytes());
        cd[24..28].copy_from_slice(&len.to_le_bytes());
        cd[28..30].copy_from_slice(&plen.to_le_bytes());
        cd[42..46].copy_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(&cd);
        central.extend_from_slice(path);
    }
    let cd_offset = parts.len() as u32;
    let cd_len = central.len() as u32;
    let count = entries.len() as u16;
    parts.extend_from_slice(&central);

    let mut eocd = [0u8; 22];
    eocd[0..4].copy_from_slice(&0x0605_4b50u32.to_le_bytes());
    eocd[8..10].copy_from_slice(&count.to_le_bytes());
    eocd[10..12].copy_from_slice(&count.to_le_bytes());
    eocd[12..16].copy_from_slice(&cd_len.to_le_bytes());
    eocd[16..20].copy_from_slice(&cd_offset.to_le_bytes());
    parts.extend_from_slice(&eocd);
    parts
}

fn tar_of(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for &(name, data) in entries {
        let mut header = [0u8; 512];
        let nb = name.as_bytes();
        header[..nb.len().min(100)].copy_from_slice(&nb[..nb.len().min(100)]);
        header[100..108].copy_from_slice(b"0000644\0");
        header[108..116].copy_from_slice(b"0000000\0");
        header[116..124].copy_from_slice(b"0000000\0");
        let size_oct = format!("{:011o}\0", data.len());
        header[124..136].copy_from_slice(size_oct.as_bytes());
        header[136..148].copy_from_slice(b"00000000000\0");
        header[148..156].copy_from_slice(b"        ");
        header[156] = b'0';
        header[257..263].copy_from_slice(b"ustar\0");
        header[263..265].copy_from_slice(b"00");
        let sum: u32 = header.iter().map(|&b| u32::from(b)).sum();
        let sum_oct = format!("{sum:06o}\0 ");
        header[148..156].copy_from_slice(sum_oct.as_bytes());
        out.extend_from_slice(&header);
        out.extend_from_slice(data);
        let pad = (512 - (data.len() % 512)) % 512;
        out.resize(out.len() + pad, 0);
    }
    out.resize(out.len() + 1024, 0);
    out
}

fn gzip_store(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + 32);
    out.extend_from_slice(&[0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0, 0xff]);
    if data.is_empty() {
        out.extend_from_slice(&[0x01, 0x00, 0x00, 0xff, 0xff]);
    } else {
        let mut offset = 0;
        while offset < data.len() {
            let chunk_len = (data.len() - offset).min(65535);
            let is_last = offset + chunk_len == data.len();
            let len = chunk_len as u16;
            out.push(if is_last { 0x01 } else { 0x00 });
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(&(!len).to_le_bytes());
            out.extend_from_slice(&data[offset..offset + chunk_len]);
            offset += chunk_len;
        }
    }
    out.extend_from_slice(&crc32_ieee(data).to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out
}

fn minimal_pdf(pages: usize, pad_bytes: usize) -> Vec<u8> {
    let pages = pages.max(1);
    let mut objects = Vec::new();
    let kids: Vec<String> = (0..pages).map(|i| format!("{} 0 R", 3 + i * 2)).collect();
    objects.push("<< /Type /Catalog /Pages 2 0 R >>".to_owned());
    objects.push(format!(
        "<< /Type /Pages /Kids [{}] /Count {pages} >>",
        kids.join(" ")
    ));
    for i in 0..pages {
        let content_obj = 4 + i * 2;
        objects.push(format!(
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 400 300] /Contents {content_obj} 0 R >>"
        ));
        let stream = if i % 2 == 0 {
            "0.2 0.6 0.3 rg 20 20 200 100 re f"
        } else {
            "0.2 0.3 0.8 rg 40 40 240 120 re f"
        };
        objects.push(format!(
            "<< /Length {} >>\nstream\n{stream}\nendstream",
            stream.len()
        ));
    }
    let mut text = String::from("%PDF-1.4\n");
    if pad_bytes > 0 {
        text.push_str("% ");
        for _ in 0..pad_bytes {
            text.push('A');
        }
        text.push('\n');
    }
    let mut offsets = Vec::with_capacity(objects.len());
    for (i, obj) in objects.iter().enumerate() {
        offsets.push(text.len());
        text.push_str(&format!("{} 0 obj\n{obj}\nendobj\n", i + 1));
    }
    let xref = text.len();
    text.push_str(&format!(
        "xref\n0 {}\n0000000000 65535 f \n",
        objects.len() + 1
    ));
    for off in offsets {
        text.push_str(&format!("{off:010} 00000 n \n"));
    }
    text.push_str(&format!(
        "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n",
        objects.len() + 1
    ));
    text.into_bytes()
}

fn minimal_wav() -> Vec<u8> {
    let samples = 4000u32;
    let mut buf = vec![0x80u8; 44 + samples as usize];
    buf[0..4].copy_from_slice(b"RIFF");
    buf[4..8].copy_from_slice(&(36 + samples).to_le_bytes());
    buf[8..16].copy_from_slice(b"WAVEfmt ");
    buf[16..20].copy_from_slice(&16u32.to_le_bytes());
    buf[20..22].copy_from_slice(&1u16.to_le_bytes());
    buf[22..24].copy_from_slice(&1u16.to_le_bytes());
    buf[24..28].copy_from_slice(&8000u32.to_le_bytes());
    buf[28..32].copy_from_slice(&8000u32.to_le_bytes());
    buf[32..34].copy_from_slice(&1u16.to_le_bytes());
    buf[34..36].copy_from_slice(&8u16.to_le_bytes());
    buf[36..40].copy_from_slice(b"data");
    buf[40..44].copy_from_slice(&samples.to_le_bytes());
    buf
}

fn pixel_png() -> Vec<u8> {
    vec![
        0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44,
        0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x04, 0x00, 0x00, 0x00, 0xb5,
        0x1c, 0x0c, 0x02, 0x00, 0x00, 0x00, 0x0b, 0x49, 0x44, 0x41, 0x54, 0x78, 0xda, 0x63, 0xfc,
        0xff, 0x1f, 0x00, 0x03, 0x03, 0x02, 0x00, 0xef, 0xa3, 0x45, 0x99, 0x00, 0x00, 0x00, 0x00,
        0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82,
    ]
}

fn wasm_section(id: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(3 + body.len());
    out.push(id);
    // Unsigned LEB128 for section size (all fixture sections are < 128 bytes)
    let mut n = body.len();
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
    out.extend_from_slice(body);
    out
}

/// Minimal WASI preview1 module whose `_start` writes `"CLICKED_WASM\n"` to stdout (fd 1).
fn build_wasi_write_wasm() -> Vec<u8> {
    let msg = b"CLICKED_WASM\n";
    let mut bytes = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
    // Type 0: (i32, i32, i32, i32) -> (i32), Type 1: () -> ()
    bytes.extend_from_slice(&wasm_section(
        1,
        &[2, 0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f, 0x60, 0, 0],
    ));
    // Import: wasi_snapshot_preview1.fd_write -> func 0 (type 0)
    let mut imp = vec![1, 22];
    imp.extend_from_slice(b"wasi_snapshot_preview1");
    imp.push(8);
    imp.extend_from_slice(b"fd_write");
    imp.extend_from_slice(&[0x00, 0]);
    bytes.extend_from_slice(&wasm_section(2, &imp));
    // Function section: func 1 has type 1
    bytes.extend_from_slice(&wasm_section(3, &[1, 1]));
    // Memory section: 1 page min
    bytes.extend_from_slice(&wasm_section(5, &[1, 0x00, 1]));
    // Export section: memory (mem 0), _start (func 1)
    let mut exp = vec![2, 6];
    exp.extend_from_slice(b"memory");
    exp.extend_from_slice(&[0x02, 0, 6]);
    exp.extend_from_slice(b"_start");
    exp.extend_from_slice(&[0x00, 1]);
    bytes.extend_from_slice(&wasm_section(7, &exp));
    // Code section: iov={ptr:32, len:13} at addr 0, call fd_write(1, 0, 1, 8)
    let body = [
        0x00, // 0 locals
        0x41, 0x00, 0x41, 0x20, 0x36, 0x02, 0x00, // i32.store(0, 32)
        0x41, 0x04, 0x41, msg.len() as u8, 0x36, 0x02, 0x00, // i32.store(4, 13)
        0x41, 0x01, 0x41, 0x00, 0x41, 0x01, 0x41, 0x08, 0x10, 0x00, 0x1a, // drop(call 0)
        0x0b, // end
    ];
    let mut code = vec![1, body.len() as u8];
    code.extend_from_slice(&body);
    bytes.extend_from_slice(&wasm_section(10, &code));
    // Data section: active segment at memory 0 offset 32
    let mut data = vec![1, 0x00, 0x41, 0x20, 0x0b, msg.len() as u8];
    data.extend_from_slice(msg);
    bytes.extend_from_slice(&wasm_section(11, &data));
    bytes
}

/// Minimal interactive WASI preview1 module that reads up to 48 bytes from fd 0 and echoes them to fd 1.
fn build_wasi_echo_wasm() -> Vec<u8> {
    let mut bytes = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
    bytes.extend_from_slice(&wasm_section(
        1,
        &[2, 0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f, 0x60, 0, 0],
    ));
    let mut imp = vec![2, 22];
    imp.extend_from_slice(b"wasi_snapshot_preview1");
    imp.push(7);
    imp.extend_from_slice(b"fd_read");
    imp.extend_from_slice(&[0x00, 0, 22]);
    imp.extend_from_slice(b"wasi_snapshot_preview1");
    imp.push(8);
    imp.extend_from_slice(b"fd_write");
    imp.extend_from_slice(&[0x00, 0]);
    bytes.extend_from_slice(&wasm_section(2, &imp));
    bytes.extend_from_slice(&wasm_section(3, &[1, 1]));
    bytes.extend_from_slice(&wasm_section(5, &[1, 0x00, 1]));
    let mut exp = vec![2, 6];
    exp.extend_from_slice(b"memory");
    exp.extend_from_slice(&[0x02, 0, 6]);
    exp.extend_from_slice(b"_start");
    exp.extend_from_slice(&[0x00, 2]);
    bytes.extend_from_slice(&wasm_section(7, &exp));
    let body = [
        0x00, // 0 locals
        0x41, 0x00, 0x41, 0x20, 0x36, 0x02, 0x00, // i32.store(0, 32)
        0x41, 0x04, 0x41, 0x30, 0x36, 0x02, 0x00, // i32.store(4, 48)
        0x41, 0x00, 0x41, 0x00, 0x41, 0x01, 0x41, 0x08, 0x10, 0x00, 0x1a, // fd_read
        0x41, 0x04, 0x41, 0x08, 0x28, 0x02, 0x00, 0x36, 0x02, 0x00, // iov.len = nread
        0x41, 0x01, 0x41, 0x00, 0x41, 0x01, 0x41, 0x08, 0x10, 0x01, 0x1a, // fd_write
        0x0b, // end
    ];
    let mut code = vec![1, body.len() as u8];
    code.extend_from_slice(&body);
    bytes.extend_from_slice(&wasm_section(10, &code));
    bytes
}

// ===========================================================================
// Suite 1: gui-files-editor
// ===========================================================================

fn gui_files_editor(ctx: &SuiteContext<'_>) -> Result<()> {
    let (page, url) = (ctx.page, ctx.base_url);
    let suffix = unique_suffix();
    let files_user = format!("fedit{}", &suffix[..suffix.len().min(4)]);
    let files_pass = "files-editor-pass-1";
    let user_home = format!("/home/{files_user}");
    let base = format!("{user_home}/files-e2e-{suffix}");
    let tmp_dir = temp_host_dir("os-e2e-files")?;
    let dl_dir = tmp_dir.join("downloads");
    fs::create_dir_all(&dl_dir)?;
    ctx.context.set_download_behavior(&dl_dir)?;

    let outcome = (|| -> Result<()> {
        page.navigate(&format!("{url}/"))?;
        wait_for_desktop_ready(page)?;

        // Phase 4 (#135): Fresh boot is root-only (`uid=0`), which bypasses POSIX DAC checks.
        // Provision and switch to an unprivileged `wheel` `homed` user so Files permission dimming
        // (`0700`/`0600 root:root`), non-executable `0644` launch denial, and Editor read-only
        // enforcement against `0644 root:root` files all exercise genuine non-root POSIX DAC.
        let _ = crate::e2e::common::provision_homed_user(
            page,
            "/var/tmp/e2e-files-homed.key",
            &files_user,
            files_pass,
            Some(60007),
            &["wheel"],
        )?;
        page.evaluate_async(&format!(
            "window.osDesktop.switchLocalUser({}, {})",
            json!(files_user),
            json!(files_pass)
        ))?;
        wait_for_desktop_ready(page)?;

        // 1. Sealed /usr/bin/files process & Host compat EPERM check.
        let legacy_files = page.evaluate("document.querySelectorAll('#window-files').length")?;
        ensure(legacy_files == 0, format!("legacy #window-files present: {legacy_files}"))?;
        let files_sandbox = page.evaluate(&format!(
            "document.querySelector({}).getAttribute('sandbox')",
            json!(FILES_IFRAME)
        ))?;
        ensure(
            files_sandbox == "allow-scripts",
            format!("Files iframe sandbox mismatch: {files_sandbox}"),
        )?;
        let initial_files_pids = find_process_pids(page, "files")?;
        ensure(
            initial_files_pids.len() == 1,
            format!("expected 1 files PID, got {initial_files_pids:?}"),
        )?;
        let spoof_files = exec_cmd_ok(
            page,
            &[
                "/usr/bin/gui-sample-doc",
                "--request",
                &json!({
                    "op": "create_surface",
                    "spec": {
                        "role": "window",
                        "kind": {"host": {"component": "files"}},
                        "title": "Spoofed Files",
                        "rect": {"x": 0, "y": 0, "width": 320, "height": 240},
                        "min_size": {"width": 100, "height": 80},
                        "max_size": Value::Null,
                        "resizable": true,
                        "app_id": "files"
                    }
                })
                .to_string(),
            ],
            ExecOpts::default(),
        )?;
        let spoof_reply: Value = serde_json::from_str(spoof_files.stdout.trim())
            .map_err(|e| fail(format!("invalid spoof files reply: {e}")))?;
        ensure(
            spoof_reply == json!({"op": "error", "errno": "EPERM"}),
            format!("expected EPERM for Host compat files, got {spoof_reply}"),
        )?;

        // 2. Files navigation, independent cwd from Terminal, and permission dimming.
        page_mkdirp(page, &format!("{base}/docs"), 0o755, false)?;
        page_put(page, &format!("{base}/notes.md"), b"# Notes\n", 0o644, true, false)?;
        page_mkdirp(page, &format!("{base}/locked"), 0o700, true)?;
        page_call(page, json!({"chmod": {"path": format!("{base}/locked"), "mode": 0o700}}), true)?;
        page_put(page, &format!("{base}/secret.txt"), b"no", 0o600, true, true)?;
        page_call(page, json!({"chmod": {"path": format!("{base}/secret.txt"), "mode": 0o600}}), true)?;
        page_call(
            page,
            json!({"symlink": {"target": format!("{base}/nowhere"), "path": format!("{base}/dangling")}}),
            true,
        )?;

        let term = terminal_frame(page)?;
        let before_screen = term
            .evaluate("document.querySelector('#screen')?.innerText || ''")?
            .as_str()
            .unwrap_or_default()
            .to_owned();
        let initial_cwd = term
            .evaluate("document.querySelector('#prompt-path')?.innerText || ''")?
            .as_str()
            .unwrap_or_default()
            .to_owned();

        browse_files(page, &base)?;
        let ff = files_frame(page)?;
        ff.wait_for(
            READY,
            POLL,
            r#"[...document.querySelectorAll('.files .filename')].some(e => (e.innerText || '').includes('notes.md'))"#,
        )?;

        // Dimming check: locked/ and secret.txt carry .denied; docs/ and notes.md do not.
        let denied_check = ff.evaluate(
            r#"(() => {
                const hasDenied = name => {
                    const row = [...document.querySelectorAll('.files .file')].find(e => (e.innerText || '').includes(name));
                    return row ? row.classList.contains('denied') : null;
                };
                return {
                    locked: hasDenied('locked/'),
                    secret: hasDenied('secret.txt'),
                    docs: hasDenied('docs/'),
                    notes: hasDenied('notes.md'),
                };
            })()"#,
        )?;
        ensure(
            denied_check == json!({"locked": true, "secret": true, "docs": false, "notes": false}),
            format!("unexpected permission dimming: {denied_check}"),
        )?;

        // Clicking denied file explains why without opening Preview.
        click_in_frame_text(page, &ff, ".files .file", "secret.txt", false)?;
        wait_frame_text(
            &ff,
            ".file-notice",
            "Permission denied: secret.txt is -rw------- root:root",
        )?;
        wait_hidden(page, r#".surface[data-app-id="preview"]"#)?;

        // Navigate into docs/, back via ../, and open notes.md in Preview (which clears the toast).
        click_in_frame_text(page, &ff, ".files .file", "docs/", false)?;
        ff.wait_for(
            READY,
            POLL,
            &format!(
                "document.querySelector('input.location')?.value === {}",
                json!(format!("{base}/docs"))
            ),
        )?;
        click_in_frame_text(page, &ff, ".files .file", "../", false)?;
        ff.wait_for(
            READY,
            POLL,
            &format!("document.querySelector('input.location')?.value === {}", json!(base)),
        )?;
        click_in_frame_text(page, &ff, ".files .file", "notes.md", false)?;
        let pf = preview_frame(page)?;
        wait_frame_text(&pf, ".markdown h1", "Notes")?;
        close_preview(page)?;

        // Clicking dangling symlink reports ENOENT now that the toast is dismissed.
        let dangling_deadline = Instant::now() + READY;
        loop {
            ensure_surface_unobscured(page, "files")?;
            click_in_frame_text(page, &ff, ".files .file", "dangling", false)?;
            if ff
                .wait_for(
                    Duration::from_secs(3),
                    POLL,
                    r#"(document.querySelector('.file-notice')?.innerText || '').includes('No such file or directory')"#,
                )
                .is_ok()
            {
                break;
            }
            if Instant::now() >= dangling_deadline {
                let fdiag = ff
                    .evaluate(
                        r#"({
                            notice: document.querySelector('.file-notice')?.innerText || '',
                            toastHidden: document.querySelector('[data-toast]')?.hidden ?? null,
                            loc: document.querySelector('input.location')?.value || '',
                            files: [...document.querySelectorAll('.files .file')].map(e => (e.innerText || '').trim()),
                        })"#,
                    )
                    .unwrap_or(Value::Null);
                let pdiag = page
                    .evaluate(
                        r#"({
                            filesDataset: document.querySelector('.surface[data-app-id="files"]')?.dataset ? { ...document.querySelector('.surface[data-app-id="files"]').dataset } : null,
                            previewCount: document.querySelectorAll('.surface[data-app-id="preview"]').length,
                        })"#,
                    )
                    .unwrap_or(Value::Null);
                return Err(fail(format!(
                    "dangling symlink did not report ENOENT: frame={fdiag} page={pdiag}"
                )));
            }
        }
        ff.click_selector("[data-toast-close]")?;

        // Terminal remained completely untouched by Files actions.
        let after_screen = term
            .evaluate("document.querySelector('#screen')?.innerText || ''")?
            .as_str()
            .unwrap_or_default()
            .to_owned();
        let after_cwd = term
            .evaluate("document.querySelector('#prompt-path')?.innerText || ''")?
            .as_str()
            .unwrap_or_default()
            .to_owned();
        ensure(after_screen == before_screen, "Files mutated Terminal screen")?;
        ensure(after_cwd == initial_cwd, "Files mutated Terminal cwd")?;

        // Terminal cd leaves Files untouched; invalid path reports error; ~ and toolbar Up/Home work.
        run_terminal(page, "cd /etc", true)?;
        wait_frame_text(&term, "#prompt-path", "/etc")?;
        ensure(
            ff.evaluate("document.querySelector('input.location')?.value")? == json!(base),
            "Terminal cd changed Files directory",
        )?;
        let missing_deadline = Instant::now() + READY;
        loop {
            ensure_surface_unobscured(page, "files")?;
            frame_fill_input(page, &ff, "input.location", &format!("{base}/missing"))?;
            page.press_key("Enter", "Enter", 13)?;
            if ff
                .wait_for(
                    Duration::from_secs(3),
                    POLL,
                    r#"(document.querySelector('.file-notice')?.innerText || '').includes('No such file or directory')"#,
                )
                .is_ok()
            {
                break;
            }
            if Instant::now() >= missing_deadline {
                let diag = ff
                    .evaluate(
                        r#"({ notice: document.querySelector('.file-notice')?.innerText || '', loc: document.querySelector('input.location')?.value || '', hasFocus: document.hasFocus() })"#,
                    )
                    .unwrap_or(Value::Null);
                return Err(fail(format!("missing path ENOENT check failed: {diag}")));
            }
        }
        ensure(
            ff.evaluate("document.querySelector('input.location')?.value")? == json!(base),
            "Missing location changed Files directory",
        )?;
        frame_fill_input(page, &ff, "input.location", "~")?;
        page.press_key("Enter", "Enter", 13)?;
        ff.wait_for(
            READY,
            POLL,
            &format!("document.querySelector('input.location')?.value === {}", json!(user_home)),
        )?;
        ff.click_selector(".files-up")?;
        ff.wait_for(READY, POLL, "document.querySelector('input.location')?.value === '/home'")?;
        ff.click_selector(".files-up")?;
        ff.wait_for(READY, POLL, "document.querySelector('input.location')?.value === '/' && document.querySelector('.files-up')?.disabled === true")?;
        ff.click_selector(".files-home")?;
        ff.wait_for(
            READY,
            POLL,
            &format!("document.querySelector('input.location')?.value === {}", json!(user_home)),
        )?;

        // 3. Multi-file upload via file chooser, duplicate conflict refusal, and drop isolation.
        browse_files(page, &format!("{base}/docs"))?;
        let upload_one = tmp_dir.join("one.txt");
        let upload_two = tmp_dir.join("two.txt");
        fs::write(&upload_one, b"first-payload")?;
        fs::write(&upload_two, b"second-payload")?;
        page.set_intercept_file_chooser(true)?;
        ff.click_selector(r#"button[aria-label="Upload"]"#)?;
        page.wait_for_file_chooser_and_accept(&[&upload_one, &upload_two], READY)?;
        wait_frame_text(&ff, r#"[role="status"][aria-label="Upload progress"]"#, "✓ one.txt")?;
        wait_frame_text(&ff, r#"[role="status"][aria-label="Upload progress"]"#, "✓ two.txt")?;
        ensure(
            page_get_text(page, &format!("{base}/docs/one.txt"))?.as_deref() == Some("first-payload"),
            "uploaded one.txt content mismatch",
        )?;
        ensure(
            page_get_text(page, &format!("{base}/docs/two.txt"))?.as_deref() == Some("second-payload"),
            "uploaded two.txt content mismatch",
        )?;

        // Duplicate upload refuses to overwrite.
        let dup_dir = tmp_dir.join("dup");
        fs::create_dir_all(&dup_dir)?;
        let dup_one = dup_dir.join("one.txt");
        fs::write(&dup_one, b"overwrite-attempt")?;
        ff.click_selector(r#"button[aria-label="Upload"]"#)?;
        page.wait_for_file_chooser_and_accept(&[&dup_one], READY)?;
        wait_frame_text(
            &ff,
            r#"[role="status"][aria-label="Upload progress"]"#,
            "File already exists; rename it before uploading",
        )?;
        page.set_intercept_file_chooser(false)?;
        ensure(
            page_get_text(page, &format!("{base}/docs/one.txt"))?.as_deref() == Some("first-payload"),
            "duplicate upload overwrote existing file",
        )?;

        // Drop onto Terminal is ignored; drop onto Files uploads into Files' cwd.
        page.evaluate(
            r#"(() => {
                const dt = new DataTransfer();
                dt.items.add(new File(['nope'], 'ignored.txt', { type: 'text/plain' }));
                document.querySelector('.surface[data-app-id="terminal"]').dispatchEvent(new DragEvent('drop', { bubbles: true, cancelable: true, dataTransfer: dt }));
            })()"#,
        )?;
        thread::sleep(Duration::from_millis(250));
        ensure(
            page_get_text(page, &format!("{base}/docs/ignored.txt"))?.is_none(),
            "drop onto Terminal unexpectedly uploaded ignored.txt",
        )?;
        page.evaluate(
            r#"(() => {
                const dt = new DataTransfer();
                dt.items.add(new File(['accepted-bytes'], 'accepted.txt', { type: 'text/plain' }));
                document.querySelector('.surface[data-app-id="files"]').dispatchEvent(new DragEvent('drop', { bubbles: true, cancelable: true, dataTransfer: dt }));
            })()"#,
        )?;
        wait_frame_text(&ff, r#"[role="status"][aria-label="Upload progress"]"#, "✓ accepted.txt")?;
        ensure(
            page_get_text(page, &format!("{base}/docs/accepted.txt"))?.as_deref() == Some("accepted-bytes"),
            "drop onto Files content mismatch",
        )?;
        ff.click_selector(".progress-action")?;
        wait_frame_hidden(&ff, ".file-progress")?;

        // 4. Scroll preservation & Refresh/F5 bypass + narrow toolbar compactness.
        let scroll_dir = format!("{base}/scroll");
        page_mkdirp(page, &scroll_dir, 0o755, false)?;
        let mkdir_calls: Vec<Value> = (0..50)
            .map(|i| json!({"mkdir": {"path": format!("{scroll_dir}/folder-{i:03}"), "mode": 0o755}}))
            .collect();
        page_sys(page, Value::Array(mkdir_calls), false)?;
        browse_files(page, &scroll_dir)?;
        ff.wait_for(READY, POLL, "document.querySelectorAll('.files .filename').length >= 50")?;
        ff.evaluate("document.querySelector('.files').scrollTop = 600")?;
        let saved_scroll = ff
            .evaluate("document.querySelector('.files').scrollTop")?
            .as_f64()
            .unwrap_or(0.0);
        ensure(saved_scroll > 200.0, format!("expected scrollTop > 200, got {saved_scroll}"))?;
        page_mkdirp(page, &format!("{scroll_dir}/zz-refresh"), 0o755, false)?;
        ff.click_selector(r#"button[aria-label="Refresh"]"#)?;
        ff.wait_for(
            READY,
            POLL,
            r#"[...document.querySelectorAll('.files .filename')].some(e => (e.innerText || '').includes('zz-refresh/'))"#,
        )?;
        let after_refresh_scroll = ff
            .evaluate("document.querySelector('.files').scrollTop")?
            .as_f64()
            .unwrap_or(0.0);
        ensure(
            (after_refresh_scroll - saved_scroll).abs() < 2.0,
            format!("Refresh lost scroll position: before={saved_scroll} after={after_refresh_scroll}"),
        )?;

        // Compact narrow toolbar at 270px width.
        let saved_style = page.evaluate(
            r#"(() => {
                const w = document.querySelector('.surface[data-app-id="files"]');
                const prev = { minWidth: w.style.minWidth, width: w.style.width };
                w.style.minWidth = '0';
                w.style.width = '270px';
                return prev;
            })()"#,
        )?;
        let compact_ok = ff.evaluate(
            r#"(() => {
                const p = document.querySelector('input.location').getBoundingClientRect();
                const r = document.querySelector('.files-refresh').getBoundingClientRect();
                const u = document.querySelector('.files-upload').getBoundingClientRect();
                const m = document.querySelector('.files-mounts').getBoundingClientRect();
                return p.width > 50 && Math.abs(r.y - u.y) < 2 && Math.abs(u.y - m.y) < 2 && r.width <= 34 && u.width <= 34;
            })()"#,
        )?;
        page.evaluate(&format!(
            r#"(() => {{
                const w = document.querySelector('.surface[data-app-id="files"]');
                w.style.minWidth = {mw};
                w.style.width = {wd};
            }})()"#,
            mw = json!(saved_style["minWidth"].as_str().unwrap_or("")),
            wd = json!(saved_style["width"].as_str().unwrap_or("")),
        ))?;
        ensure(compact_ok == true, format!("Files compact narrow toolbar failed: {compact_ok}"))?;

        // 5. Close Files -> terminates process -> Dock respawns restoring ~/.config/os/files.json;
        //    `files /tmp` reuses running PID without duplicating windows.
        let old_pid = find_process_pids(page, "files")?[0];
        close_surface(page, "files")?;
        page.wait_for(
            READY,
            POLL,
            r#"(async () => {
                const r = await window.os.exec([['/usr/bin/ps']], { stdin: '' });
                return !r.stdout.split('\n').some(l => /\s(\S*\/)?files(\s|$)/.test(l));
            })()"#,
        )?;
        open_app(page, "files")?;
        let ff = files_frame(page)?;
        ff.wait_for(
            READY,
            POLL,
            &format!(
                "document.querySelector('input.location')?.value === {}",
                json!(scroll_dir)
            ),
        )?;
        let respawn_pids = find_process_pids(page, "files")?;
        ensure(
            respawn_pids.len() == 1 && respawn_pids[0] != old_pid,
            format!("expected fresh files PID != {old_pid}, got {respawn_pids:?}"),
        )?;
        run_terminal(page, "files /tmp", true)?;
        ff.wait_for(READY, POLL, "document.querySelector('input.location')?.value === '/tmp'")?;
        ensure(
            page.evaluate(r#"document.querySelectorAll('.surface[data-app-id="files"]').length"#)? == 1,
            "files /tmp created a duplicate window",
        )?;
        ensure(
            find_process_pids(page, "files")? == respawn_pids,
            "files /tmp spawned a second files process",
        )?;

        // 6. Executable WASM launch from Files (quoted paths, permissions, interactive focus) + Terminal Tab completion.
        let launch_dir = format!("{base}/launch");
        page_mkdirp(page, &launch_dir, 0o755, false)?;
        let write_wasm = build_wasi_write_wasm();
        let echo_wasm = build_wasi_echo_wasm();
        for (name, mode, data) in [
            ("demo-a.wasm", 0o755u32, write_wasm.as_slice()),
            (r#"run "me".wasm"#, 0o755, write_wasm.as_slice()),
            ("locked.wasm", 0o644, write_wasm.as_slice()),
            ("execute-only.wasm", 0o111, write_wasm.as_slice()),
            ("input.wasm", 0o755, echo_wasm.as_slice()),
        ] {
            let p = format!("{launch_dir}/{name}");
            page_put(page, &p, data, 0o644, true, false)?;
            page_call(page, json!({"chmod": {"path": p, "mode": mode}}), false)?;
        }
        run_terminal(page, &format!("cd {launch_dir}"), true)?;
        let term = terminal_frame(page)?;
        let before_tab = prompt_seq(&term)?;
        frame_fill_input(page, &term, "#term-input", "demo")?;
        page.press_key("Tab", "Tab", 9)?;
        wait_frame_text(&term, "#screen", "demo-a.wasm")?;
        page.press_key("Enter", "Enter", 13)?;
        wait_frame_text(&term, "#screen", "CLICKED_WASM")?;
        wait_terminal_idle_after(&term, before_tab)?;
        wait_hidden(page, r#".surface[data-app-id="preview"]"#)?;

        browse_files(page, &launch_dir)?;
        let ff = files_frame(page)?;
        click_in_frame_text(page, &ff, ".files .file", r#"run "me".wasm"#, false)?;
        term.wait_for(READY, POLL, "document.querySelectorAll('.term-tab').length >= 2")?;
        wait_frame_text(&term, "#screen", "CLICKED_WASM")?;
        wait_hidden(page, r#".surface[data-app-id="preview"]"#)?;

        ensure_surface_unobscured(page, "files")?;
        click_in_frame_text(page, &ff, ".files .file", "locked.wasm", false)?;
        term.wait_for(
            READY,
            POLL,
            r#"/Permission denied|Failed/i.test(document.querySelector('#screen')?.innerText || '')"#,
        )?;
        let locked_stat = page_call(page, json!({"stat": {"path": format!("{launch_dir}/locked.wasm")}}), false)?;
        ensure(
            (locked_stat["mode"].as_u64().unwrap_or(0) & 0o777) == 0o644,
            format!("locked.wasm mode changed: {locked_stat}"),
        )?;

        ensure_surface_unobscured(page, "files")?;
        click_in_frame_text(page, &ff, ".files .file", "execute-only.wasm", false)?;
        wait_frame_text(&term, "#screen", "CLICKED_WASM")?;

        ensure_surface_unobscured(page, "files")?;
        let tabs_before = term
            .evaluate("document.querySelectorAll('.term-tab').length")?
            .as_u64()
            .unwrap_or(0);
        click_in_frame_text(page, &ff, ".files .file", "input.wasm", false)?;
        term.wait_for(
            READY,
            POLL,
            &format!(
                "document.querySelectorAll('.term-tab').length > {tabs_before} && !(document.querySelector('#screen')?.innerText || '').includes('CLICKED_WASM')"
            ),
        )?;
        page.wait_for(
            READY,
            POLL,
            r#"document.querySelector('.surface[data-app-id="terminal"]')?.dataset.focused === 'true'"#,
        )?;
        term.wait_for(
            READY,
            POLL,
            "document.hasFocus() && document.activeElement === document.querySelector('#term-input')",
        )?;
        page.insert_text("hello")?;
        page.press_key("Enter", "Enter", 13)?;
        wait_frame_text(&term, "#screen", "hello\nhello")?;

        // Return Terminal to its initial shell tab (launch tabs exit instead of returning to idle).
        ensure_surface_unobscured(page, "terminal")?;
        term.click_selector(".term-tab:first-child")?;
        term.wait_for(READY, POLL, TERMINAL_IDLE)?;

        // 7. CodeMirror Editor: sealed Document iframe, syntax highlight, Ctrl+S, deleted-file refusal,
        //    ESTALE conflict + Save as copy + crash draft recovery + Download + O_CREAT|O_EXCL + Read-only + IME + focus restoration.
        ensure(
            page.evaluate("document.querySelectorAll('dialog#editor').length")? == 0,
            "legacy dialog#editor present",
        )?;
        let main_rs = format!("{base}/main.rs");
        let seq = prompt_seq(&term)?;
        run_terminal(page, &format!("vim {main_rs}"), false)?;
        let ef = editor_frame(page)?;
        wait_frame_visible(&ef, r#"[role="textbox"][aria-label="File contents"]"#)?;
        ensure(
            ef.evaluate("document.querySelectorAll('#editor-close').length")? == 0,
            "duplicate #editor-close inside Editor iframe",
        )?;
        let ed_attrs = page.evaluate(&format!(
            r#"(() => {{
                const el = document.querySelector({sel});
                return {{ sandbox: el?.getAttribute('sandbox'), hasSrcdoc: Boolean(el?.hasAttribute('srcdoc')) }};
            }})()"#,
            sel = json!(EDITOR_IFRAME)
        ))?;
        ensure(
            ed_attrs == json!({"sandbox": "allow-scripts", "hasSrcdoc": true}),
            format!("Editor iframe attrs mismatch: {ed_attrs}"),
        )?;
        let ed_pid = page
            .evaluate(r#"Number(document.querySelector('.surface[data-app-id="editor"]')?.dataset.pid || '0')"#)?
            .as_u64()
            .unwrap_or(0);
        ensure(ed_pid > 1, format!("invalid Editor data-pid: {ed_pid}"))?;
        ensure(
            find_process_pids(page, "editor")?.contains(&ed_pid),
            format!("Editor PID {ed_pid} missing from ps"),
        )?;

        // Host compat `editor` rejected with EPERM.
        let spoof_ed = exec_cmd_ok(
            page,
            &[
                "/usr/bin/gui-sample-doc",
                "--request",
                &json!({
                    "op": "create_surface",
                    "spec": {
                        "role": "window",
                        "kind": {"host": {"component": "editor"}},
                        "title": "Forged Editor",
                        "rect": {"x": 0, "y": 0, "width": 320, "height": 240},
                        "min_size": {"width": 160, "height": 100},
                        "max_size": Value::Null,
                        "resizable": true,
                        "app_id": "editor"
                    }
                })
                .to_string(),
            ],
            ExecOpts::default(),
        )?;
        ensure(
            serde_json::from_str::<Value>(spoof_ed.stdout.trim()).unwrap_or_default()
                == json!({"op": "error", "errno": "EPERM"}),
            format!("expected EPERM for Host compat editor, got {}", spoof_ed.stdout),
        )?;

        // Edit Rust, verify highlight & Ctrl+S save.
        editor_fill_cm(page, &ef, "fn main() {\n    let answer = 42;\n}\n")?;
        wait_frame_text(&ef, "#editor-dirty", "Unsaved")?;
        wait_frame_visible(&ef, ".cm-line span")?;
        page.press_key_chord("s", "KeyS", 83, MOD_CTRL)?;
        wait_frame_text(&ef, "#editor-status", "Saved")?;
        ensure(
            page_get_text(page, &main_rs)?
                .is_some_and(|s| s.contains("let answer = 42;")),
            "Ctrl+S did not write main.rs",
        )?;

        // Deleted file externally -> refuse Save -> Discard restores native Terminal typing focus.
        page_rmrf(page, &main_rs, false)?;
        editor_fill_cm(page, &ef, "fn unsaved_deleted() {}")?;
        ef.click_selector("#editor-save")?;
        wait_frame_text(&ef, "#editor-status", "deleted or moved")?;
        page.click_selector(r#".surface[data-app-id="editor"] > .titlebar button[aria-label="Close"]"#)?;
        wait_frame_visible(&ef, "#editor-discard")?;
        ef.click_selector("#editor-discard")?;
        wait_hidden(page, r#".surface[data-app-id="editor"]"#)?;
        wait_terminal_idle_after(&term, seq)?;
        term.wait_for(
            READY,
            POLL,
            "document.activeElement === document.querySelector('#term-input')",
        )?;
        page.insert_text("echo FOCUS_discard")?;
        page.press_key("Enter", "Enter", 13)?;
        wait_frame_text(&term, "#screen", "FOCUS_discard")?;
        term.wait_for(READY, POLL, TERMINAL_IDLE)?;

        // Concurrent ESTALE conflict + Save as copy + crash draft recovery + Download + Escape focus restoration.
        let notes_path = format!("{base}/notes-conflict.txt");
        page_put(page, &notes_path, b"version one", 0o644, true, false)?;
        run_terminal(page, &format!("vim {notes_path}"), false)?;
        let ef = editor_frame(page)?;
        wait_frame_text(&ef, r#"[role="textbox"][aria-label="File contents"]"#, "version one")?;
        page_put(page, &notes_path, b"version two external", 0o644, true, false)?;
        editor_fill_cm(page, &ef, "version two local")?;
        ef.click_selector("#editor-save")?;
        wait_frame_text(&ef, "#editor-status", "changed in another session")?;
        ensure(
            page_get_text(page, &notes_path)?.as_deref() == Some("version two external"),
            "ESTALE save overwrote disk",
        )?;
        wait_frame_visible(&ef, "#editor-conflict-bar")?;
        ef.click_selector("#editor-save-copy")?;
        wait_frame_text(&ef, "#editor-status", "Saved copy to")?;
        ensure(
            page_get_text(page, &format!("{base}/notes-conflict.copy.txt"))?.as_deref()
                == Some("version two local"),
            "Save as copy did not write copy",
        )?;

        // Crash draft recovery: wait for debounced draft, kill -9 editor, reopen & restore.
        let crash_pid = page
            .evaluate(r#"Number(document.querySelector('.surface[data-app-id="editor"]')?.dataset.pid || '0')"#)?
            .as_u64()
            .unwrap_or(0);
        thread::sleep(Duration::from_millis(800));
        exec_cmd_ok(page, &["/usr/bin/kill", "-9", &crash_pid.to_string()], ExecOpts::default())?;
        wait_hidden(page, r#".surface[data-app-id="editor"]"#)
            .map_err(|e| fail(format!("editor did not hide after kill -9 {crash_pid}: {e}")))?;
        term.wait_for(READY, POLL, TERMINAL_IDLE)?;

        let seq = prompt_seq(&term)?;
        run_terminal(page, &format!("vim {notes_path}"), false)?;
        let ef = editor_frame(page)?;
        wait_frame_visible(&ef, "#editor-draft-banner")?;
        ef.click_selector("#editor-restore-draft")?;
        wait_frame_text(&ef, r#"[role="textbox"][aria-label="File contents"]"#, "version two local")?;
        ef.click_selector("#editor-save")?;
        wait_frame_text(&ef, "#editor-status", "Saved")?;
        ensure(
            page_get_text(page, &notes_path)?.as_deref() == Some("version two local"),
            "restored draft did not save cleanly",
        )?;

        // ExportFile download from Editor.
        page.clear_downloads();
        ef.click_selector("#editor-download")?;
        let dl = page.wait_for_download(READY)?;
        ensure(
            dl.suggested_filename == "notes-conflict.txt" && dl.state == "completed",
            format!("unexpected editor download: {dl:?}"),
        )?;

        // Bare Escape must keep Editor open (never discard/close unexpectedly); Alt+F4 closes
        // the clean editor and restores native Terminal typing focus.
        ensure_surface_unobscured(page, "editor")?;
        ef.click_selector(r#"[role="textbox"][aria-label="File contents"]"#)?;
        page.press_key("Escape", "Escape", 27)?;
        thread::sleep(Duration::from_millis(250));
        ensure(
            page.evaluate(r#"Boolean(document.querySelector('.surface[data-app-id="editor"]')?.checkVisibility({checkVisibilityCSS:true, checkOpacity:true}))"#)? == true,
            "bare Escape unexpectedly closed Editor",
        )?;
        page.press_key_chord("F4", "F4", 115, MOD_ALT)?;
        wait_hidden(page, r#".surface[data-app-id="editor"]"#)
            .map_err(|e| fail(format!("editor did not close on Alt+F4: {e}")))?;
        wait_terminal_idle_after(&term, seq)?;
        term.wait_for(
            READY,
            POLL,
            "document.activeElement === document.querySelector('#term-input')",
        )?;
        page.insert_text("echo FOCUS_close")?;
        page.press_key("Enter", "Enter", 13)?;
        wait_frame_text(&term, "#screen", "FOCUS_close")?;
        term.wait_for(READY, POLL, TERMINAL_IDLE)?;

        // O_CREAT|O_EXCL new-file conflict + Read-only permissions.
        let conflict_rs = format!("{base}/conflict.rs");
        let seq = prompt_seq(&term)?;
        run_terminal(page, &format!("vim {conflict_rs}"), false)?;
        let ef = editor_frame(page)?;
        wait_frame_visible(&ef, r#"[role="textbox"][aria-label="File contents"]"#)?;
        page_put(page, &conflict_rs, b"fn changed_elsewhere() {}", 0o644, true, false)?;
        editor_fill_cm(page, &ef, "fn unsaved_local() {}")?;
        ef.click_selector("#editor-save")?;
        wait_frame_text(&ef, "#editor-status", "created by another session")?;
        ensure(
            page_get_text(page, &conflict_rs)?.as_deref() == Some("fn changed_elsewhere() {}"),
            "O_CREAT|O_EXCL conflict overwrote file",
        )?;
        page.click_selector(r#".surface[data-app-id="editor"] > .titlebar button[aria-label="Close"]"#)?;
        wait_frame_visible(&ef, "#editor-discard")?;
        ef.click_selector("#editor-discard")?;
        wait_hidden(page, r#".surface[data-app-id="editor"]"#)?;
        wait_terminal_idle_after(&term, seq)?;

        // Read-only (root-owned 0644).
        page_call(page, json!({"chown": {"path": conflict_rs, "uid": 0, "gid": 0}}), true)?;
        page_call(page, json!({"chmod": {"path": conflict_rs, "mode": 0o644}}), true)?;
        let seq = prompt_seq(&term)?;
        run_terminal(page, &format!("vim {conflict_rs}"), false)?;
        let ef = editor_frame(page)?;
        wait_frame_text(&ef, "#editor-status", "Read-only")?;
        let ro_state = ef.evaluate(
            r#"({ saveDisabled: Boolean(document.querySelector('#editor-save')?.disabled), editable: document.querySelector('.cm-content')?.getAttribute('contenteditable') })"#,
        )?;
        ensure(
            ro_state == json!({"saveDisabled": true, "editable": "false"}),
            format!("read-only editor state mismatch: {ro_state}"),
        )?;
        close_surface(page, "editor")?;
        wait_terminal_idle_after(&term, seq)?;

        // IME composition inside Editor.
        let ime_txt = format!("{base}/ime.txt");
        page_put(page, &ime_txt, b"", 0o644, true, false)?;
        let seq = prompt_seq(&term)?;
        run_terminal(page, &format!("vim {ime_txt}"), false)?;
        let ef = editor_frame(page)?;
        wait_frame_visible(&ef, r#"[role="textbox"][aria-label="File contents"]"#)?;
        ef.click_selector(r#"[role="textbox"][aria-label="File contents"]"#)?;
        page.ime_set_composition("にほん")?;
        page.insert_text("日本語テスト")?;
        wait_frame_text(&ef, r#"[role="textbox"][aria-label="File contents"]"#, "日本語テスト")?;
        page.press_key_chord("s", "KeyS", 83, MOD_CTRL)?;
        wait_frame_text(&ef, "#editor-status", "Saved")?;
        ensure(
            page_get_text(page, &ime_txt)?.as_deref() == Some("日本語テスト"),
            "IME text did not save cleanly in Editor",
        )?;
        close_surface(page, "editor")?;
        wait_terminal_idle_after(&term, seq)?;

        // 8. Live Worker named `cloudfs` claim metadata cache reuse & RWX visibility.
        if ctx.is_worker {
            let pw = ctx.root_password()?;
            let mut api = ctx.http_client()?;
            let login = ctx.login_root(&mut api)?;
            ensure(login.ok(), format!("root login failed: {}", login.status))?;
            let claim_slug = format!("cache-{}", &suffix[..suffix.len().min(16)]);
            let claim = api_create_personal_cloudfs_claim(&mut api, &claim_slug)?;
            let cloud_dir = format!("/cache-e2e-{suffix}");
            let mnt_dir = format!("/mnt/cloud{cloud_dir}");
            api_cloudfs_put(&mut api, &claim, &format!("{cloud_dir}/one.txt"), b"1", 0o644)?;

            let cloud_res = (|| -> Result<()> {
                cloud_sign_in(page, "root", &pw, None)?;
                attach_cloudfs_claim(page, &claim, Some("/mnt/cloud"))?;
                browse_files(page, &mnt_dir)?;
                let ff = files_frame(page)?;
                ff.wait_for(
                    READY,
                    POLL,
                    r#"(() => {
                        const names = [...document.querySelectorAll('.files .filename')].map(e => (e.innerText || '').trim());
                        return names.length === 1 && names[0] === 'one.txt' && document.querySelector('button[aria-label="Upload"]')?.disabled === false;
                    })()"#,
                )?;
                page.clear_requests();
                browse_files(page, &mnt_dir)?;
                ff.wait_for(
                    READY,
                    POLL,
                    r#"document.querySelector('button[aria-label="Upload"]')?.disabled === false"#,
                )?;
                let meta_posts: Vec<_> = page
                    .requested_posts()
                    .into_iter()
                    .filter(|r| {
                        let is_api = r.url.contains("/api/sys") || r.url.contains("/api/fs");
                        let body = r.post_data.as_deref().unwrap_or("");
                        is_api
                            && (body.contains("getdents")
                                || body.contains("\"stat\"")
                                || body.contains("\"readdir\"")
                                || body.contains("\"getattr\""))
                    })
                    .collect();
                ensure(
                    meta_posts.is_empty(),
                    format!("re-browsing watched /mnt/cloud dir made uncached metadata RPCs: {meta_posts:?}"),
                )?;

                // External device adds two.txt to the same named `cloudfs` RWX claim.
                api_cloudfs_put(&mut api, &claim, &format!("{cloud_dir}/two.txt"), b"2", 0o644)?;
                let ls1 = exec_cmd_ok(
                    page,
                    &["/usr/bin/ls"],
                    ExecOpts {
                        cwd: Some(&mnt_dir),
                        ..Default::default()
                    },
                )?;
                ensure(ls1.stdout.contains("two.txt"), format!("ls missing two.txt: {}", ls1.stdout))?;

                // Local rm on named `cloudfs` mount removes one.txt cleanly.
                exec_cmd_ok(
                    page,
                    &["/usr/bin/rm", "one.txt"],
                    ExecOpts {
                        cwd: Some(&mnt_dir),
                        ..Default::default()
                    },
                )?;
                browse_files(page, &mnt_dir)?;
                ff.wait_for(
                    READY,
                    POLL,
                    r#"JSON.stringify([...document.querySelectorAll('.files .filename')].map(e => (e.innerText || '').trim())) === '["two.txt"]'"#,
                )?;
                Ok(())
            })();
            let _ = cloud_sign_out(page);
            let _ = api_delete_cloudfs_claim(&mut api, &claim);
            cloud_res?;
        }

        no_exceptions(page)
    })();

    let _ = page_rmrf(page, &base, true);
    let _ = fs::remove_dir_all(&tmp_dir);
    outcome
}

// ===========================================================================
// Suite 2: gui-previews-security
// ===========================================================================

fn gui_previews_security(ctx: &SuiteContext<'_>) -> Result<()> {
    let (page, url) = (ctx.page, ctx.base_url);
    let suffix = unique_suffix();
    let base = format!("/root/previews-e2e-{suffix}");
    let server_svg_dir = format!("/previews-svg-{suffix}");
    let server_svg_created = false;

    let outcome = (|| -> Result<()> {
        page.clear_requests();
        page.navigate(&format!("{url}/"))?;
        wait_for_desktop_ready(page)?;

        // Verify legacy globals/dialogs are completely retired.
        let legacy = page.evaluate(
            r#"({
                viewerDialog: Boolean(document.getElementById('viewer')),
                editorDialog: Boolean(document.getElementById('editor')),
                osPreview: typeof window.osPreview,
            })"#,
        )?;
        ensure(
            legacy == json!({"viewerDialog": false, "editorDialog": false, "osPreview": "undefined"}),
            format!("retired preview globals/dialogs present: {legacy}"),
        )?;

        // Prepare fixture tree.
        page_mkdirp(page, &format!("{base}/img"), 0o755, false)?;
        let svg_source = r##"<svg xmlns="http://www.w3.org/2000/svg" width="40" height="20"><script>window.svgRan=true</script><rect width="40" height="20" fill="#9ae6b5"/></svg>"##;
        let doc_md = "# Previews\n\n[Other notes](other.md) and [the web](https://example.com).\n\n![pixel](img/pixel.png) ![logo](logo.svg)\n\n```rust\nfn main() {\n    println!(\"hi\");\n}\n```\n\n```mermaid\nflowchart LR\n  A[Alice] --> B[Bob]\n```\n\nInline $a^2 + b^2 = c^2$.\n\n- [x] done\n";
        let main_rs = "// héllo κόσμε € 😀\nfn main() {\n    let spéctrum = \"γάμμα\";\n    helper(spéctrum);\n}\n\nfn helper(x: &str) {}\nfn Other() {}\n";
        let deck_md = "# One\n\n[notes](other.md)\n\n```yaml\n---\nkey: value\n```\n\n---\n\n# Two\n\n--\n\n# Two, below\n\nNote: not shown\n";
        let fit_slides = "![Wide slide](wide.svg)\n\nNote:\nSpeaker notes.\n\n---\n\n![Portrait slide](portrait.svg)\n\n---\n\nA caption ![Inline image](wide.svg)\n\n---\n\n# A heading\n\n![Illustration](wide.svg)\n";
        let wide_svg = r##"<svg xmlns="http://www.w3.org/2000/svg" width="1600" height="900"><rect width="100%" height="100%" fill="#091012"/><text x="60" y="120" fill="#76c2aa" font-size="64">Wide</text></svg>"##;
        let portrait_svg = r##"<svg xmlns="http://www.w3.org/2000/svg" width="900" height="1600"><rect width="100%" height="100%" fill="#091012"/><text x="60" y="120" fill="#76c2aa" font-size="64">Portrait</text></svg>"##;

        for (name, bytes) in [
            ("doc.md", doc_md.as_bytes()),
            ("other.md", b"# Other\n\nReached by a relative link.\n".as_slice()),
            ("main.rs", main_rs.as_bytes()),
            ("notes.txt", b"a.b axb A.B\nsecond line\n".as_slice()),
            ("data.csv", b"name,role\n\"Doe, Jane\",admin\nBob,user\n".as_slice()),
            ("contact.vcf", b"BEGIN:VCARD\r\nVERSION:4.0\r\nFN:Jane Doe\r\nEMAIL:jane@example.com\r\nEND:VCARD\r\n".as_slice()),
            ("event.ics", b"BEGIN:VCALENDAR\nBEGIN:VEVENT\nSUMMARY:Lab meeting\nDTSTART:20261028T140000Z\nLOCATION:Room 2\nEND:VEVENT\nEND:VCALENDAR\n".as_slice()),
            ("change.diff", b"diff --git a/x b/x\n--- a/x\n+++ b/x\n@@ -1,2 +1,2 @@\n-old line\n+new line\n same\n".as_slice()),
            ("logo.svg", svg_source.as_bytes()),
            ("deck.slides.md", deck_md.as_bytes()),
            ("fit.slides.md", fit_slides.as_bytes()),
            ("wide.svg", wide_svg.as_bytes()),
            ("portrait.svg", portrait_svg.as_bytes()),
        ] {
            page_put(page, &format!("{base}/{name}"), bytes, 0o644, true, false)?;
        }
        page_put(page, &format!("{base}/img/pixel.png"), &pixel_png(), 0o644, true, false)?;
        page_put(
            page,
            &format!("{base}/bundle.zip"),
            &zip_of(&[("src/main.rs", b"fn main() {}"), ("notes.txt", b"hello")]),
            0o644,
            true,
            false,
        )?;
        page_put(
            page,
            &format!("{base}/bundle.tar.gz"),
            &gzip_store(&tar_of(&[("docs/a.txt", b"alpha")])),
            0o644,
            true,
            false,
        )?;
        page_put(page, &format!("{base}/two.pdf"), &minimal_pdf(2, 0), 0o644, true, false)?;
        page_put(page, &format!("{base}/signal.wav"), &minimal_wav(), 0o644, true, false)?;
        page_put(
            page,
            &format!("{base}/long.txt"),
            "line\n".repeat(400).as_bytes(),
            0o644,
            true,
            false,
        )?;

        // Check server-side /api/file SVG sandbox headers on an explicit named `cloudfs` claim.
        if ctx.is_worker {
            let mut api = ctx.http_client()?;
            ensure(ctx.login_root(&mut api)?.ok(), "root login for SVG check failed")?;
            let svg_slug = format!("svg-{}", &suffix[..suffix.len().min(16)]);
            let claim = api_create_personal_cloudfs_claim(&mut api, &svg_slug)?;
            let gen_str = claim.gen_string();
            let svg_path = format!("{server_svg_dir}/logo.svg");
            let svg_check = (|| -> Result<()> {
                api_cloudfs_put(&mut api, &claim, &svg_path, svg_source.as_bytes(), 0o644)?;
                let svg_url = format!("/api/file?path={}", encode_uri_component(&svg_path));
                // Missing explicit `X-OS-Sysroot` must fail closed (403).
                let denied_no_sr = api.get(&svg_url, &[])?;
                ensure(
                    denied_no_sr.status() == 403,
                    format!("expected 403 for /api/file without X-OS-Sysroot, got {}", denied_no_sr.status()),
                )?;
                let svg_res = api.get(
                    &svg_url,
                    &[
                        ("X-OS-Sysroot", &claim.sysroot_id),
                        ("X-OS-Sysroot-Generation", &gen_str),
                    ],
                )?;
                ensure(
                    svg_res.status() == 200
                        && svg_res.header("content-type") == Some("image/svg+xml")
                        && svg_res.header("content-security-policy") == Some("default-src 'none'; sandbox")
                        && svg_res.header("content-disposition") == Some("attachment"),
                    format!("unexpected /api/file SVG headers ({}): {:?}", svg_res.status(), svg_res.headers),
                )
            })();
            let _ = api_delete_cloudfs_claim(&mut api, &claim);
            let _ = server_svg_created;
            svg_check?;
        }

        // 1. Lazy WASM preview workers: Markdown (code + mermaid + math + relative link + images + inert SVG).
        page.clear_requests();
        run_terminal(page, &format!("open {base}/doc.md"), true)?;
        let pf = preview_frame(page)?;
        wait_frame_text(&pf, ".markdown h1", "Previews")?;
        wait_frame_text(&pf, ".markdown code .hl-keyword", "fn")?;
        pf.wait_for(
            READY,
            POLL,
            r#"(() => {
                const diag = document.querySelector('.markdown img.diagram')?.getAttribute('src') || '';
                const math = document.querySelectorAll('.markdown math').length;
                const px = document.querySelector('.markdown img[alt="pixel"]')?.naturalWidth || 0;
                const lg = document.querySelector('.markdown img[alt="logo"]')?.naturalWidth || 0;
                return diag.startsWith('data:image/svg+xml') && math === 1 && px === 1 && lg === 40;
            })()"#,
        )?;
        ensure(
            page.evaluate("window.svgRan === undefined")? == true
                && pf.evaluate("window.svgRan === undefined")? == true,
            "SVG script executed inside Markdown preview",
        )?;
        ensure(
            pf.evaluate(
                r#"[...document.querySelectorAll('.markdown a')].find(a => a.textContent.includes('the web'))?.getAttribute('target')"#,
            )? == "blank"
                || pf.evaluate(
                    r#"[...document.querySelectorAll('.markdown a')].find(a => a.textContent.includes('the web'))?.getAttribute('target')"#,
                )? == "_blank",
            "external Markdown link missing target=_blank",
        )?;
        wait_frame_text(&pf, ".markdown", "☑ done")?;

        // Verify lazy worker loading: only preview_code_systems & preview_diagram loaded so far (no archive/pdf yet).
        let loaded_after_md: Vec<String> = page
            .requested_urls()
            .into_iter()
            .filter_map(|u| {
                let tail = u.rsplit('/').next()?;
                tail.strip_suffix("_loader.js")
                    .filter(|s| s.starts_with("preview_"))
                    .map(str::to_owned)
            })
            .collect();
        ensure(
            loaded_after_md.iter().any(|s| s == "preview_code_systems")
                && loaded_after_md.iter().any(|s| s == "preview_diagram")
                && !loaded_after_md.iter().any(|s| s == "preview_archive" || s == "preview_pdf"),
            format!("unexpected lazy workers after doc.md: {loaded_after_md:?}"),
        )?;

        // Relative link navigation & Back button.
        click_in_frame_text(page, &pf, ".markdown a", "Other notes", false)?;
        wait_frame_text(&pf, "#viewer-title", &format!("{base}/other.md"))?;
        wait_frame_text(&pf, ".markdown h1", "Other")?;
        pf.click_selector("#viewer-back")?;
        wait_frame_text(&pf, "#viewer-title", &format!("{base}/doc.md"))?;
        close_preview(page)?;

        // 2. Preview Ctrl+F CSS.highlights regex/literal search over highlighted Rust code without mutating DOM.
        run_terminal(page, &format!("open {base}/main.rs"), true)?;
        let pf = preview_frame(page)?;
        wait_frame_visible(&pf, ".text-preview code span")?;
        wait_frame_visible(&pf, "#viewer-search")?;
        let before_markup = pf
            .evaluate("document.querySelector('.text-preview code')?.innerHTML || ''")?
            .as_str()
            .unwrap_or_default()
            .to_owned();
        focus_preview(page, &pf)?;
        page.press_raw_key_chord("f", "KeyF", 70, MOD_CTRL)?;
        wait_frame_visible(&pf, r#".preview-search input[type="search"]"#)?;
        pf.wait_for(
            READY,
            POLL,
            "document.activeElement === document.querySelector('.preview-search input[type=\"search\"]')",
        )?;
        page.insert_text(r"fn \w+")?;
        wait_frame_text(&pf, ".search-status", "1 of 3")?;
        let hl_counts = pf.evaluate(
            r#"({ all: CSS.highlights.get('preview-search')?.size ?? 0, cur: CSS.highlights.get('preview-search-current')?.size ?? 0 })"#,
        )?;
        ensure(
            hl_counts == json!({"all": 3, "cur": 1}),
            format!("CSS.highlights count mismatch: {hl_counts}"),
        )?;
        page.press_key("Enter", "Enter", 13)?;
        wait_frame_text(&pf, ".search-status", "2 of 3")?;
        page.press_key_chord("Enter", "Enter", 13, MOD_SHIFT)?;
        wait_frame_text(&pf, ".search-status", "1 of 3")?;
        page.press_key_chord("Enter", "Enter", 13, MOD_SHIFT)?;
        wait_frame_text(&pf, ".search-status", "3 of 3")?;
        page.press_key("F3", "F3", 114)?;
        wait_frame_text(&pf, ".search-status", "1 of 3")?;
        let after_markup = pf
            .evaluate("document.querySelector('.text-preview code')?.innerHTML || ''")?
            .as_str()
            .unwrap_or_default()
            .to_owned();
        ensure(after_markup == before_markup, "Ctrl+F search mutated syntax-highlighted code DOM")?;

        // Match case, Unicode, line anchor, no matches, invalid regex, Escape closes search only.
        pf.click_selector(r#"button[aria-label="Match case"]"#)?;
        frame_fill_input(page, &pf, r#".preview-search input[type="search"]"#, r"fn [A-Z]\w*")?;
        wait_frame_text(&pf, ".search-status", "1 of 1")?;
        pf.click_selector(r#"button[aria-label="Match case"]"#)?;
        frame_fill_input(page, &pf, r#".preview-search input[type="search"]"#, r"SPÉC\w+")?;
        wait_frame_text(&pf, ".search-status", "1 of 2")?;
        frame_fill_input(page, &pf, r#".preview-search input[type="search"]"#, "^fn")?;
        wait_frame_text(&pf, ".search-status", "1 of 3")?;
        frame_fill_input(page, &pf, r#".preview-search input[type="search"]"#, "(fn")?;
        wait_frame_text(&pf, ".search-status", "unclosed")?;
        ensure(
            pf.evaluate(r#"document.querySelector('.preview-search input[type="search"]')?.getAttribute('aria-invalid')"#)?
                == "true",
            "invalid regex missing aria-invalid=true",
        )?;
        frame_fill_input(page, &pf, r#".preview-search input[type="search"]"#, "helper")?;
        wait_frame_text(&pf, ".search-status", "1 of 2")?;
        page.press_key("Escape", "Escape", 27)?;
        wait_frame_hidden(&pf, ".preview-search")?;
        wait_visible(page, r#".surface[data-app-id="preview"]"#)?;
        ensure(
            pf.evaluate("CSS.highlights.get('preview-search')?.size ?? 0")? == 0,
            "Escape did not clear CSS.highlights",
        )?;
        pf.click_selector("#viewer-search")?;
        wait_frame_text(&pf, ".search-status", "1 of 2")?;
        close_preview(page)?;

        // Literal mode toggle in notes.txt + search hidden in audio.
        run_terminal(page, &format!("open {base}/notes.txt"), true)?;
        let pf = preview_frame(page)?;
        wait_frame_visible(&pf, "#viewer-search")?;
        focus_preview(page, &pf)?;
        page.press_raw_key_chord("f", "KeyF", 70, MOD_CTRL)?;
        wait_frame_visible(&pf, r#".preview-search input[type="search"]"#)?;
        pf.wait_for(
            READY,
            POLL,
            r#"document.activeElement === document.querySelector('.preview-search input[type="search"]')"#,
        )?;
        page.insert_text("a.b")?;
        wait_frame_text(&pf, ".search-status", "1 of 3")?;
        pf.click_selector(r#"button[aria-label="Regular expression"]"#)?;
        wait_frame_text(&pf, ".search-status", "1 of 2")?;
        ensure(
            pf.evaluate(r#"document.querySelector('.preview-search input[type="search"]')?.getAttribute('placeholder')"#)?
                == "Text",
            "literal toggle did not switch placeholder to Text",
        )?;
        close_preview(page)?;

        run_terminal(page, &format!("open {base}/signal.wav"), true)?;
        let pf = preview_frame(page)?;
        wait_frame_visible(&pf, "audio")?;
        wait_frame_hidden(&pf, "#viewer-search")?;
        focus_preview(page, &pf)?;
        page.press_key_chord("f", "KeyF", 70, MOD_CTRL)?;
        ensure(
            pf.evaluate("document.querySelectorAll('.preview-search').length")? == 0,
            "Ctrl+F opened search box on audio preview",
        )?;
        close_preview(page)?;

        // 3. CSV, ZIP, TAR.GZ, VCF, ICS, DIFF, Slides (2D + theme + state restore), PDF (worker 404 recovery + pagination + restore), long.txt scroll restore.
        run_terminal(page, &format!("open {base}/data.csv"), true)?;
        let pf = preview_frame(page)?;
        pf.wait_for(
            READY,
            POLL,
            r#"JSON.stringify([...document.querySelectorAll('.table-preview td')].map(e => (e.innerText || '').trim())) === '["Doe, Jane","admin","Bob","user"]'"#,
        )?;
        close_preview(page)?;

        run_terminal(page, &format!("open {base}/bundle.zip"), true)?;
        let pf = preview_frame(page)?;
        wait_frame_text(&pf, ".archive", "src/main.rs")?;
        close_preview(page)?;

        run_terminal(page, &format!("open {base}/bundle.tar.gz"), true)?;
        let pf = preview_frame(page)?;
        wait_frame_text(&pf, ".archive", "docs/a.txt")?;
        close_preview(page)?;
        ensure(
            page.requested_urls()
                .iter()
                .any(|u| u.ends_with("/preview_archive_loader.js")),
            "preview_archive_loader.js was not lazily loaded",
        )?;

        run_terminal(page, &format!("open {base}/contact.vcf"), true)?;
        let pf = preview_frame(page)?;
        wait_frame_text(&pf, ".card h3", "Jane Doe")?;
        close_preview(page)?;

        run_terminal(page, &format!("open {base}/event.ics"), true)?;
        let pf = preview_frame(page)?;
        wait_frame_text(&pf, ".card", "2026-10-28 14:00 UTC")?;
        close_preview(page)?;

        run_terminal(page, &format!("open {base}/change.diff"), true)?;
        let pf = preview_frame(page)?;
        wait_frame_text(&pf, ".diff-added", "+new line")?;
        close_preview(page)?;

        let wait_preview_place = |page: &Page<'_>,
                                  file_path: &str,
                                  label: &str,
                                  pred: &dyn Fn(&Value, &Value) -> bool|
         -> Result<()> {
            let places_path = "/root/.local/state/os/preview/places.json";
            let deadline = Instant::now() + READY;
            let mut last_raw = None;
            loop {
                if let Some(raw) = page_get_text(page, places_path)? {
                    if let Ok(parsed) = serde_json::from_str::<Value>(&raw) {
                        let entry = parsed["entries"]
                            .as_array()
                            .and_then(|arr| {
                                arr.iter().find_map(|item| {
                                    (item.get(0).and_then(Value::as_str) == Some(file_path))
                                        .then(|| item.get(1))
                                        .flatten()
                                })
                            })
                            .cloned()
                            .unwrap_or(Value::Null);
                        if pred(&parsed, &entry) {
                            return Ok(());
                        }
                    }
                    last_raw = Some(raw);
                }
                if Instant::now() >= deadline {
                    return Err(fail(format!(
                        "timed out waiting for preview places.json persistence ({label}) for {file_path}; last={last_raw:?}"
                    )));
                }
                thread::sleep(POLL);
            }
        };

        // Slides 2D navigation, YAML separator preservation, slide theme persistence & scroll restore.
        run_terminal(page, &format!("open {base}/deck.slides.md"), true)?;
        let pf = preview_frame(page)?;
        pf.wait_for(
            READY,
            POLL,
            r#"(() => {
                const s = [...document.querySelectorAll('.slides-current .slide')].find(e => e.checkVisibility());
                return Boolean(s && (s.querySelector('h1')?.innerText || '').trim() === 'One' && (s.querySelector('pre')?.innerText || '').includes('key: value'));
            })()"#,
        )?;
        ensure(
            pf.evaluate("document.querySelector('.slides')?.getAttribute('data-theme')")? == "light",
            "slides default theme is not light",
        )?;
        ensure_surface_unobscured(page, "preview")?;
        wait_frame_visible(&pf, r#"[role="combobox"][aria-label="Slide theme"]"#)?;
        let sepia_deadline = Instant::now() + READY;
        loop {
            pf.click_selector(r#"[role="combobox"][aria-label="Slide theme"]"#)?;
            if pf
                .evaluate(r#"document.querySelectorAll('[role="option"]').length > 0"#)?
                .as_bool()
                .unwrap_or(false)
            {
                break;
            }
            if Instant::now() >= sepia_deadline {
                return Err(fail("timed out opening Slide theme combobox menu"));
            }
            thread::sleep(Duration::from_millis(80));
        }
        click_in_frame_text(page, &pf, r#"[role="option"]"#, "Sepia", true)?;
        ensure(
            pf.evaluate("document.querySelector('.slides')?.getAttribute('data-theme')")? == "sepia",
            "slide theme did not switch to sepia",
        )?;
        focus_preview(page, &pf)?;
        page.press_key("ArrowRight", "ArrowRight", 39)?;
        pf.wait_for(
            READY,
            POLL,
            r#"[...document.querySelectorAll('.slides-current .slide')].some(e => e.checkVisibility() && (e.querySelector('h1')?.innerText || '').trim() === 'Two')"#,
        )?;
        page.press_key("ArrowDown", "ArrowDown", 40)?;
        pf.wait_for(
            READY,
            POLL,
            r#"[...document.querySelectorAll('.slides-current .slide')].some(e => e.checkVisibility() && (e.querySelector('h1')?.innerText || '').trim() === 'Two, below' && !(e.innerText || '').includes('not shown'))"#,
        )?;
        wait_frame_text(&pf, ".slides-bar [role=status]", "2 / 2 · 2 / 2")?;
        wait_preview_place(
            page,
            &format!("{base}/deck.slides.md"),
            "slides [1,1] + sepia",
            &|places, entry| places["slide_theme"] == "sepia" && entry["slide"] == json!([1, 1]),
        )?;
        close_preview(page)?;

        // Reopen slides: restores slide index & theme!
        run_terminal(page, &format!("open {base}/deck.slides.md"), true)?;
        let pf = preview_frame(page)?;
        wait_frame_text(&pf, ".slides-bar [role=status]", "2 / 2 · 2 / 2")?;
        ensure(
            pf.evaluate("document.querySelector('.slides')?.getAttribute('data-theme')")? == "sepia",
            "reopened slides did not restore sepia theme",
        )?;
        close_preview(page)?;

        // PDF lazy worker renders all pages, supports pagination, and restores page position across close/reopen.
        // Use 1280x720 (matching Playwright's desktop viewport) so both 400x300 pages render eagerly
        // within IntersectionObserver's rootMargin and page 2's scroll target stays cleanly past the 1/3 line.
        page.set_viewport(1280, 720, false, 1.0)?;
        run_terminal(page, &format!("open {base}/two.pdf"), true)?;
        let pf = preview_frame(page)?;
        wait_frame_text(&pf, ".pdf-toolbar [role=status]", "1 / 2")?;
        pf.wait_for(
            READY,
            POLL,
            "[...document.querySelectorAll('.pdf-page')].filter(p => p.width > 0).length === 2",
        )?;
        ensure_surface_unobscured(page, "preview")?;
        pf.click_selector(r#"button[aria-label="Next page"]"#)?;
        if let Err(err) = wait_frame_text(&pf, ".pdf-toolbar [role=status]", "2 / 2") {
            let diag = pf
                .evaluate(
                    r#"(() => {
                        const st = document.querySelector('.pdf-stage');
                        const f0 = document.querySelector('.pdf-frame[data-index="0"]');
                        const f1 = document.querySelector('.pdf-frame[data-index="1"]');
                        const btn = document.querySelector('button[aria-label="Next page"]');
                        return {
                            status: document.querySelector('.pdf-toolbar [role=status]')?.textContent,
                            btnDisabled: btn?.disabled,
                            btnRect: btn?.getBoundingClientRect()?.toJSON?.(),
                            scrollTop: st?.scrollTop,
                            scrollHeight: st?.scrollHeight,
                            clientHeight: st?.clientHeight,
                            f0Top: f0?.offsetTop,
                            f0H: f0?.offsetHeight,
                            f1Top: f1?.offsetTop,
                            f1H: f1?.offsetHeight,
                        };
                    })()"#,
                )
                .unwrap_or(Value::Null);
            let pdiag = page
                .evaluate(
                    r#"(() => {
                        const s = document.querySelector('.surface[data-app-id="preview"]');
                        return { dataset: s ? { ...s.dataset } : null, rect: s?.getBoundingClientRect()?.toJSON?.() };
                    })()"#,
                )
                .unwrap_or(Value::Null);
            return Err(fail(format!("{err}; pdf_diag={diag} page={pdiag}")));
        }
        // `preview.js` persists 0-based PDF page index `current` (`0` = page 1, `1` = page 2).
        wait_preview_place(
            page,
            &format!("{base}/two.pdf"),
            "pdf page 2 (0-based index 1)",
            &|_places, entry| entry["page"] == 1,
        )?;
        close_preview(page)?;
        run_terminal(page, &format!("open {base}/two.pdf"), true)?;
        let pf = preview_frame(page)?;
        wait_frame_text(&pf, ".pdf-toolbar [role=status]", "2 / 2")?;
        close_preview(page)?;
        page.set_viewport(1440, 1000, false, 1.0)?;
        ensure(
            page.requested_urls()
                .iter()
                .any(|u| u.ends_with("/preview_pdf_loader.js")),
            "preview_pdf_loader.js was not lazily loaded",
        )?;

        // Long text scroll restore.
        run_terminal(page, &format!("open {base}/long.txt"), true)?;
        let pf = preview_frame(page)?;
        wait_frame_visible(&pf, ".text-preview")?;
        pf.evaluate("document.querySelector('#viewer-content').scrollTop = 2000")?;
        wait_preview_place(
            page,
            &format!("{base}/long.txt"),
            "long.txt scroll > 1500",
            &|_places, entry| entry["scroll"].as_i64().unwrap_or(0) > 1500,
        )?;
        close_preview(page)?;
        run_terminal(page, &format!("open {base}/long.txt"), true)?;
        let pf = preview_frame(page)?;
        wait_frame_visible(&pf, ".text-preview")?;
        pf.wait_for(
            READY,
            POLL,
            "document.querySelector('#viewer-content').scrollTop > 1500",
        )?;
        close_preview(page)?;

        // 4. Real DOM Fullscreen ('f' toggle, browser exit, close while fullscreen, rejected error) & Slides bounds.
        run_terminal(page, &format!("open {base}/doc.md"), true)?;
        let pf = preview_frame(page)?;
        wait_frame_visible(&pf, ".markdown h1")?;
        ensure(
            pf.evaluate("document.querySelectorAll('#fullscreen, #close-viewer').length")? == 0,
            "retired #fullscreen/#close-viewer controls present",
        )?;
        let enter_fullscreen = |page: &Page<'_>, pf: &OpaqueFrame<'_>| -> Result<()> {
            ensure_surface_unobscured(page, "preview")?;
            focus_preview(page, pf)?;
            page.press_key("f", "KeyF", 70)?;
            page.wait_for(
                READY,
                POLL,
                "document.fullscreenElement?.dataset?.appId === 'preview'",
            )?;
            pf.wait_for(
                READY,
                POLL,
                "document.querySelector('#viewer-surface')?.classList.contains('is-fullscreen') === true",
            )?;
            page.wait_for(
                READY,
                POLL,
                r#"(() => {
                    const b = document.querySelector('.surface[data-app-id="preview"]').getBoundingClientRect();
                    return Math.abs(b.width - innerWidth) + Math.abs(b.height - innerHeight) + Math.abs(b.x) + Math.abs(b.y) < 3;
                })()"#,
            )
        };
        enter_fullscreen(page, &pf)?;
        page.press_key("f", "KeyF", 70)?;
        page.wait_for(READY, POLL, "document.fullscreenElement === null")?;
        pf.wait_for(
            READY,
            POLL,
            "document.querySelector('#viewer-surface')?.classList.contains('is-fullscreen') === false",
        )?;
        wait_visible(page, r#".surface[data-app-id="preview"]"#)?;
        enter_fullscreen(page, &pf)?;
        page.evaluate_async("document.exitFullscreen()")?;
        pf.wait_for(
            READY,
            POLL,
            "document.querySelector('#viewer-surface')?.classList.contains('is-fullscreen') === false",
        )?;
        enter_fullscreen(page, &pf)?;
        close_preview(page)?;
        page.wait_for(READY, POLL, "document.fullscreenElement === null")?;

        // Rejected fullscreen surfaces error within preview modal.
        run_terminal(page, &format!("open {base}/doc.md"), true)?;
        let pf = preview_frame(page)?;
        wait_frame_visible(&pf, ".markdown h1")?;
        page.evaluate(
            r#"document.querySelector('.surface[data-app-id="preview"]').requestFullscreen = () => Promise.reject(new DOMException('denied by test policy', 'NotAllowedError'));"#,
        )?;
        focus_preview(page, &pf)?;
        page.press_key("f", "KeyF", 70)?;
        wait_frame_visible(&pf, "#fullscreen-error")?;
        wait_frame_text(&pf, "#fullscreen-error", "denied by test policy")?;
        close_preview(page)?;

        // Image-only slides fit stage bounds across desktop/mobile viewports + fullscreen.
        run_terminal(page, &format!("open {base}/fit.slides.md"), true)?;
        let pf = preview_frame(page)?;
        let check_slide_fitted = |pf: &OpaqueFrame<'_>| -> Result<()> {
            pf.wait_for(
                READY,
                POLL,
                r#"(() => {
                    const slide = [...document.querySelectorAll('.slides-current .slide')].find(e => e.checkVisibility());
                    const img = slide?.querySelector('img');
                    if (!slide || !img || img.naturalWidth <= 0) return false;
                    const stage = img.closest('.enhanced')?.getBoundingClientRect();
                    const frame = img.getBoundingClientRect();
                    if (!stage) return false;
                    const delta = Math.abs(frame.x - stage.x) + Math.abs(frame.y - stage.y) + Math.abs(frame.width - stage.width) + Math.abs(frame.height - stage.height);
                    const csImg = getComputedStyle(img);
                    const csSlide = getComputedStyle(slide);
                    return delta < 4 && csImg.objectFit === 'contain' && csSlide.zoom === '1' && (slide.scrollHeight - slide.clientHeight) < 2;
                })()"#,
            )
        };
        pf.wait_for(
            READY,
            POLL,
            r#"[...document.querySelectorAll('.slides-current .slide')].some(e => e.checkVisibility() && e.classList.contains('slide-image'))"#,
        )?;
        for (w, h) in [(1920u32, 1080u32), (1280, 800), (390, 844)] {
            page.set_viewport(w, h, false, 1.0)?;
            check_slide_fitted(&pf)?;
            enter_fullscreen(page, &pf)?;
            check_slide_fitted(&pf)?;
            if w == 1920 {
                let img_h = pf
                    .evaluate(
                        r#"[...document.querySelectorAll('.slides-current .slide')].find(e => e.checkVisibility())?.querySelector('img')?.getBoundingClientRect().height || 0"#,
                    )?
                    .as_f64()
                    .unwrap_or(0.0);
                ensure(img_h > 1000.0, format!("1920x1080 fullscreen slide image height={img_h}"))?;
            }
            page.evaluate_async("document.exitFullscreen()")?;
            page.wait_for(READY, POLL, "document.fullscreenElement === null")?;
            pf.wait_for(
                READY,
                POLL,
                "document.querySelector('#viewer-surface')?.classList.contains('is-fullscreen') === false",
            )?;
        }
        page.set_viewport(1440, 1000, false, 1.0)?;
        focus_preview(page, &pf)?;
        page.press_key("ArrowRight", "ArrowRight", 39)?;
        pf.wait_for(
            READY,
            POLL,
            r#"[...document.querySelectorAll('.slides-current .slide')].some(e => e.checkVisibility() && e.querySelector('img')?.getAttribute('alt') === 'Portrait slide')"#,
        )?;
        check_slide_fitted(&pf)?;
        page.press_key("ArrowRight", "ArrowRight", 39)?;
        pf.wait_for(
            READY,
            POLL,
            r#"(() => {
                const s = [...document.querySelectorAll('.slides-current .slide')].find(e => e.checkVisibility());
                return Boolean(s && !s.classList.contains('slide-image') && (s.innerText || '').includes('A caption') && getComputedStyle(s.querySelector('img')).maxHeight === '460px');
            })()"#,
        )?;
        close_preview(page)?;

        // 5. Hostile Markdown, SVG, `.game`, and ZIP zero-script CSP/opaque isolation.
        let hostile_md = "# Hostile Payload\n\n<script>window.hostileMd = \"script\";</script>\n<iframe src=\"https://evil.invalid/frame\"></iframe>\n<img src=\"x\" onerror=\"window.hostileMd = 'img'\">\n<svg onload=\"window.hostileMd = 'svg'\"></svg>\n\n[Click bad](javascript:window.hostileMd=\"js\")\n![hostile-svg](evil.svg)\n";
        let hostile_svg = r##"<svg xmlns="http://www.w3.org/2000/svg" width="32" height="32" onload="window.hostileSvg=1"><script>window.hostileSvg=2</script><rect width="32" height="32" fill="#2a6"/></svg>"##;
        page_put(page, &format!("{base}/hostile.md"), hostile_md.as_bytes(), 0o644, true, false)?;
        page_put(page, &format!("{base}/evil.svg"), hostile_svg.as_bytes(), 0o644, true, false)?;
        page_put(
            page,
            &format!("{base}/hostile.zip"),
            &zip_of(&[
                ("../../etc/passwd", b"not-really-passwd"),
                (r#"<img src=x onerror="window.hostileZip=1">.txt"#, b"payload"),
            ]),
            0o644,
            true,
            false,
        )?;

        run_terminal(page, &format!("open {base}/hostile.md"), true)?;
        let pf = preview_frame(page)?;
        wait_frame_text(&pf, ".markdown h1", "Hostile Payload")?;
        pf.wait_for(
            READY,
            POLL,
            r#"(document.querySelector('.markdown img[alt="hostile-svg"]')?.naturalWidth || 0) === 32"#,
        )?;
        let iframe_meta = page.evaluate(&format!(
            r#"(() => {{
                const el = document.querySelector({sel});
                return {{
                    sandbox: el?.getAttribute('sandbox'),
                    defaultNone: Boolean(el?.srcdoc?.includes("default-src 'none'")),
                    connectNone: Boolean(el?.srcdoc?.includes("connect-src 'none'")),
                    frameNone: Boolean(el?.srcdoc?.includes("frame-src 'none'")),
                }};
            }})()"#,
            sel = json!(PREVIEW_IFRAME)
        ))?;
        ensure(
            iframe_meta == json!({"sandbox": "allow-scripts", "defaultNone": true, "connectNone": true, "frameNone": true}),
            format!("Preview iframe CSP/sandbox mismatch: {iframe_meta}"),
        )?;
        let bad_nodes = pf.evaluate(
            r#"document.querySelectorAll('.markdown script, .markdown iframe, .markdown [onerror], .markdown [onload], .markdown a[href^="javascript:"]').length"#,
        )?;
        ensure(bad_nodes == 0, format!("hostile Markdown retained unsafe nodes: {bad_nodes}"))?;
        ensure(
            page.evaluate("[window.hostileMd, window.hostileSvg].every(v => v === undefined)")? == true
                && pf.evaluate("[window.hostileMd, window.hostileSvg].every(v => v === undefined)")? == true,
            "hostile Markdown/SVG script executed",
        )?;
        close_preview(page)?;

        // Standalone hostile SVG.
        run_terminal(page, &format!("open {base}/evil.svg"), true)?;
        let pf = preview_frame(page)?;
        pf.wait_for(
            READY,
            POLL,
            r#"(document.querySelector('.media-frame img')?.getAttribute('src') || '').startsWith('data:image/svg+xml') && (document.querySelector('.media-frame img')?.naturalWidth || 0) === 32"#,
        )?;
        ensure(
            page.evaluate("window.hostileSvg === undefined")? == true
                && pf.evaluate("window.hostileSvg === undefined")? == true,
            "standalone hostile SVG executed script",
        )?;
        close_preview(page)?;

        // Hostile / unregistered / prototype / external `.game` manifests rejected.
        for entry in ["../escape", "signal", "__proto__", "constructor", "https://example.com/game.html"] {
            let manifest = json!({"engine": "bevy", "entry": entry}).to_string();
            page_put(page, &format!("{base}/escape.game"), manifest.as_bytes(), 0o644, true, false)?;
            run_terminal(page, &format!("open {base}/escape.game"), true)?;
            let pf = preview_frame(page)?;
            wait_frame_text(&pf, "#viewer-content", "Game entry is not registered")?;
            ensure(
                page.evaluate(r#"document.querySelectorAll('.surface[data-app-id="preview"] iframe.game-embed-frame').length"#)? == 0
                    && pf.evaluate("document.querySelectorAll('iframe').length")? == 0,
                format!("unregistered .game entry {entry:?} created embed iframe"),
            )?;
            close_preview(page)?;
        }

        // Hostile ZIP renders traversal & HTML filenames as inert text.
        run_terminal(page, &format!("open {base}/hostile.zip"), true)?;
        let pf = preview_frame(page)?;
        wait_frame_text(&pf, ".archive", "../../etc/passwd")?;
        wait_frame_text(&pf, ".archive", r#"<img src=x onerror="window.hostileZip=1">.txt"#)?;
        ensure(
            pf.evaluate("document.querySelectorAll('.archive img').length")? == 0
                && page.evaluate("window.hostileZip === undefined")? == true
                && pf.evaluate("window.hostileZip === undefined")? == true,
            "hostile ZIP executed HTML/script",
        )?;
        close_preview(page)?;

        // 6. Registered `.game` embed runs in opaque sandbox (`WEB-R2-P1-08`) served via a dedicated
        //    loopback `StaticServer` overriding `/os-config.json`, `/usr/share/os/config.json`, and
        //    `/content/probe-game.html` so both the main page and `client-kernel.js` Worker see it.
        let game_server = StaticServer::start(ctx.dist_dir, None)?;
        let base_cfg: Value = fs::read(ctx.dist_dir.join("os-config.json"))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_else(|| json!({}));
        let mut page_cfg = base_cfg.clone();
        if !page_cfg.is_object() {
            page_cfg = json!({});
        }
        page_cfg["games"] = json!({"probe": "/content/probe-game.html"});
        game_server.set_route_override(
            "/os-config.json",
            200,
            "application/json",
            page_cfg.to_string().into_bytes(),
        );
        let usr_cfg_bytes =
            json!({"version": 1, "games": {"probe": "/content/probe-game.html"}})
                .to_string()
                .into_bytes();
        // Update the baked `/usr/share/os/config.json` byte length in `/client-kernel.js` so
        // `ImageFs` reads the full overridden config instead of truncating to the dist size.
        let orig_cfg_len = fs::metadata(ctx.dist_dir.join("usr/share/os/config.json"))
            .map(|m| m.len())
            .unwrap_or(24);
        if let Ok(ck_js) = fs::read_to_string(ctx.dist_dir.join("client-kernel.js")) {
            let needle = format!(r#""/usr/share/os/config.json":{orig_cfg_len}"#);
            let repl = format!(r#""/usr/share/os/config.json":{}"#, usr_cfg_bytes.len());
            if ck_js.contains(&needle) {
                game_server.set_route_override(
                    "/client-kernel.js",
                    200,
                    "application/javascript; charset=utf-8",
                    ck_js.replace(&needle, &repl).into_bytes(),
                );
            }
        }
        game_server.set_route_override_with_headers(
            "/usr/share/os/config.json",
            RouteOverride {
                status: 200,
                content_type: "application/json".into(),
                headers: vec![("Cross-Origin-Resource-Policy".into(), "same-origin".into())],
                body: usr_cfg_bytes,
            },
        );
        let probe_game_html = r#"<!doctype html><meta charset="utf-8"><body>probe game</body>"#;
        game_server.set_route_override_with_headers(
            "/content/probe-game.html",
            RouteOverride {
                status: 200,
                content_type: "text/html; charset=utf-8".into(),
                headers: vec![("Cross-Origin-Resource-Policy".into(), "same-origin".into())],
                body: probe_game_html.as_bytes().to_vec(),
            },
        );
        let game_ctx = ctx.browser.new_context()?;
        let game_page = game_ctx.new_page()?;
        game_page.navigate(&format!("{}/", game_server.url()))?;
        wait_for_desktop_ready(&game_page)?;
        let probe_path = format!("/root/probe-{suffix}.game");
        page_put(
            &game_page,
            &probe_path,
            json!({"engine": "bevy", "entry": "probe"}).to_string().as_bytes(),
            0o644,
            true,
            false,
        )?;
        run_terminal(&game_page, &format!("open {probe_path}"), true)?;
        let game_sel = r#".surface[data-app-id="preview"] iframe.game-embed-frame"#;
        wait_visible(&game_page, game_sel)?;
        let attrs = game_page.evaluate(&format!(
            r#"(() => {{
                const el = document.querySelector({sel});
                return {{ sandbox: el.getAttribute('sandbox'), referrerPolicy: el.getAttribute('referrerpolicy'), src: el.getAttribute('src') }};
            }})()"#,
            sel = json!(game_sel)
        ))?;
        ensure(
            attrs == json!({"sandbox": "allow-scripts", "referrerPolicy": "no-referrer", "src": "/content/probe-game.html"}),
            format!("game embed attrs mismatch: {attrs}"),
        )?;
        let game_frame = game_page.opaque_frame(game_sel, READY)?;
        let game_iso = game_frame.evaluate(
            r#"(() => {
                const blocked = fn => { try { fn(); return false; } catch { return true; } };
                return {
                    origin: window.origin,
                    parentBlocked: blocked(() => window.parent.document.title),
                    cookieBlocked: blocked(() => document.cookie),
                    storageBlocked: blocked(() => window.localStorage.getItem('probe')),
                };
            })()"#,
        )?;
        ensure(
            game_iso
                == json!({
                    "origin": "null",
                    "parentBlocked": true,
                    "cookieBlocked": true,
                    "storageBlocked": true,
                }),
            format!("game embed opaque isolation mismatch: {game_iso}"),
        )?;
        close_preview(&game_page)?;
        let _ = page_rmrf(&game_page, &probe_path, false);
        no_exceptions(&game_page)?;
        drop(game_page);

        no_exceptions(page)
    })();

    let _ = page.set_viewport(1440, 1000, false, 1.0);
    let _ = page_rmrf(page, &base, true);
    if server_svg_created
        && let Ok(mut api) = ctx.http_client()
        && ctx.login_root(&mut api).is_ok()
    {
        let _ = http_rmrf(&mut api, &server_svg_dir);
    }
    outcome
}

// ===========================================================================
// Suite 3: gui-settings-targets
// ===========================================================================

fn gui_settings_targets(ctx: &SuiteContext<'_>) -> Result<()> {
    let (page, url) = (ctx.page, ctx.base_url);
    let suffix = unique_suffix();

    // 1. Settings Portal persistence (`0600` ~/.config/os/settings.json) + reload restoration after clearing localStorage + Quick Settings sync.
    page.navigate(&format!("{url}/"))?;
    wait_for_desktop_ready(page)?;
    ensure(
        page.evaluate("document.querySelectorAll('.cloud-panel-popover').length")? == 0,
        "legacy .cloud-panel-popover present in Dock",
    )?;
    ensure(
        page.evaluate(
            r#"document.querySelectorAll('a[aria-label="Start session"], button[aria-label="App windows"]').length"#,
        )? == 0,
        "retired session/window controls present",
    )?;

    page.click_selector(r#".dock button[aria-label="Settings"]"#)?;
    let sf = settings_frame(page)?;
    wait_frame_text(&sf, "[data-local-summary]", "root (uid=0, gid=0)")?;
    wait_frame_text(&sf, "[data-cloud-badge]", "Offline / Signed out")?;

    sf.click_selector("#settings-tab-appearance")?;
    wait_frame_visible(&sf, "#settings-pane-appearance")?;
    sf.click_selector(r#"[data-theme-choice="dark"]"#)?;
    page.wait_for(READY, POLL, "document.documentElement.dataset.theme === 'dark'")?;
    sf.click_selector("[data-pref-autohide]")?;
    sf.wait_for(
        READY,
        POLL,
        "document.querySelector('[data-pref-autohide]')?.getAttribute('aria-checked') === 'true'",
    )?;

    let stat_res = exec_cmd_ok(
        page,
        &["stat", "-c", "%a", "/root/.config/os/settings.json"],
        ExecOpts::default(),
    )?;
    ensure(
        stat_res.stdout.trim() == "600",
        format!("settings.json mode expected 600, got {:?}", stat_res.stdout.trim()),
    )?;
    let cat_res = exec_cmd_ok(
        page,
        &["cat", "/root/.config/os/settings.json"],
        ExecOpts::default(),
    )?;
    let disk_prefs: Value = serde_json::from_str(&cat_res.stdout)
        .map_err(|e| fail(format!("invalid settings.json: {e}")))?;
    ensure(
        disk_prefs == json!({"version": 1, "theme": "dark", "dock_autohide": true}),
        format!("unexpected settings.json payload: {disk_prefs}"),
    )?;

    // Clear localStorage pre-paint cache and reload to prove restoration from ~/.config/os/settings.json!
    page.evaluate("localStorage.removeItem('os-theme'); localStorage.removeItem('os-dock-autohide');")?;
    page.evaluate_async("window.os.closeCleanRoot()")?;
    page.reload()?;
    wait_for_desktop_ready(page)?;
    page.wait_for(READY, POLL, "document.documentElement.dataset.theme === 'dark'")?;

    // Reopen Settings and verify bidirectional Quick Settings live sync back to Light.
    page.evaluate("window.os.openSettings('appearance')")?;
    let sf = settings_frame(page)?;
    sf.wait_for(
        READY,
        POLL,
        r#"document.querySelector('[data-theme-choice="dark"]')?.getAttribute('aria-pressed') === 'true' && document.querySelector('[data-pref-autohide]')?.getAttribute('aria-checked') === 'true'"#,
    )?;
    page.click_selector(".topbar-qs-btn")?;
    wait_visible(page, ".cc-popover")?;
    click_page_text(page, ".cc-popover button", "Light", true)?;
    page.wait_for(READY, POLL, "document.documentElement.dataset.theme === 'light'")?;
    sf.wait_for(
        READY,
        POLL,
        r#"document.querySelector('[data-theme-choice="light"]')?.getAttribute('aria-pressed') === 'true'"#,
    )?;
    page.wait_for(
        READY,
        POLL,
        r#"(async () => {
            const r = await window.os.exec([['cat', '/root/.config/os/settings.json']], { stdin: '' });
            try { return JSON.parse(r.stdout).theme === 'light'; } catch { return false; }
        })()"#,
    )?;
    // Close Quick Settings popover before interacting with Settings again, then restore auto-hide off
    // so the Dock stays visible for subsequent desktop checks.
    page.click_selector(".topbar-qs-btn")?;
    wait_hidden(page, ".cc-popover")?;
    sf.click_selector("#settings-tab-appearance")?;
    wait_frame_visible(&sf, "#settings-pane-appearance")?;
    sf.wait_for(
        READY,
        POLL,
        "document.querySelector('[data-pref-autohide]')?.disabled === false",
    )?;
    sf.click_selector("[data-pref-autohide]")?;
    sf.wait_for(
        READY,
        POLL,
        "document.querySelector('[data-pref-autohide]')?.getAttribute('aria-checked') === 'false'",
    )?;
    page.wait_for(
        READY,
        POLL,
        r#"!document.querySelector('.dock-autohide-active') && (document.querySelector('button[aria-label="Applications"]')?.getBoundingClientRect().bottom ?? 9999) <= window.innerHeight"#,
    )?;
    close_surface(page, "settings")?;

    // 2. Applications launcher anchor alignment across desktop & narrow viewports + fork smoke.
    ensure(
        page.evaluate("({ isolated: crossOriginIsolated, shared: typeof SharedArrayBuffer })")?
            == json!({"isolated": true, "shared": "function"}),
        "desktop missing crossOriginIsolated/SharedArrayBuffer",
    )?;
    let fork_ok = exec_cmd_ok(
        page,
        &["/usr/bin/sh", "-c", "printf fork-ok; /usr/bin/true"],
        ExecOpts::default(),
    )?;
    ensure(fork_ok.stdout == "fork-ok", format!("fork-ok mismatch: {:?}", fork_ok.stdout))?;

    for width in [1440u32, 390] {
        page.set_viewport(width, 900, false, 1.0)?;
        page.wait_for(
            READY,
            POLL,
            &format!(
                r#"(() => {{
                    if (window.innerWidth !== {width} || window.innerHeight !== 900) return false;
                    if (document.querySelector('.dock-autohide-active')) return false;
                    const btn = document.querySelector('button[aria-label="Applications"]');
                    const r = btn?.getBoundingClientRect();
                    if (!r || r.width <= 0 || r.height <= 0 || r.left < 0 || r.right > {width} || r.bottom > 900) return false;
                    const hit = document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2);
                    return Boolean(hit && btn.contains(hit));
                }})()"#
            ),
        )?;
        // Let two animation frames settle after viewport resize so dock reflow / icon layout
        // finishes before dispatching the launcher click (`#1128` width=390 flake).
        let _ = page.evaluate_async(
            "new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)))",
        )?;
        let open_deadline = Instant::now() + READY;
        loop {
            page.click_selector(r#"button[aria-label="Applications"]"#)?;
            if page
                .wait_for(
                    Duration::from_secs(2),
                    POLL,
                    r#"Boolean(document.querySelector('[role="menu"][aria-label="Applications"]')?.checkVisibility({checkVisibilityCSS:true, checkOpacity:true}))"#,
                )
                .is_ok()
            {
                break;
            }
            if Instant::now() >= open_deadline {
                let diag = page
                    .evaluate(
                        r#"(() => {
                            const btn = document.querySelector('button[aria-label="Applications"]');
                            const r = btn?.getBoundingClientRect();
                            const hit = r ? document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2) : null;
                            return {
                                innerWidth,
                                innerHeight,
                                autohide: Boolean(document.querySelector('.dock-autohide-active')),
                                expanded: btn?.getAttribute('aria-expanded'),
                                rect: r ? { x: r.x, y: r.y, w: r.width, h: r.height } : null,
                                hitTag: hit?.tagName || null,
                                hitClass: hit?.className || null,
                                hitAria: hit?.getAttribute?.('aria-label') || null,
                                menuCount: document.querySelectorAll('[role="menu"][aria-label="Applications"]').length,
                            };
                        })()"#,
                    )
                    .unwrap_or(Value::Null);
                return Err(fail(format!(
                    "width={width}: timed out opening Applications menu after viewport resize; diag={diag}"
                )));
            }
        }
        page.move_mouse(0.0, 0.0)?;
        page.wait_for(
            READY,
            POLL,
            &format!(
                r#"(() => {{
                    const a = document.querySelector('button[aria-label="Applications"]')?.getBoundingClientRect();
                    const b = document.querySelector('[role="menu"][aria-label="Applications"]')?.getBoundingClientRect();
                    if (!a || !b) return false;
                    return Math.abs(b.x - a.x) < 2 && (b.y + b.height) < a.y && (b.x + b.width) <= {width};
                }})()"#
            ),
        )?;
        page.click_selector(r#"[role="menu"][aria-label="Applications"] [role="menuitem"][aria-label="Terminal"]"#)?;
        page.wait_for(
            READY,
            POLL,
            r#"document.querySelector('.surface[data-app-id="terminal"]')?.dataset.focused === 'true'"#,
        )?;
        let reopen_deadline = Instant::now() + READY;
        loop {
            page.click_selector(r#"button[aria-label="Applications"]"#)?;
            if page
                .wait_for(
                    Duration::from_secs(2),
                    POLL,
                    r#"Boolean(document.querySelector('[role="menu"][aria-label="Applications"]')?.checkVisibility({checkVisibilityCSS:true, checkOpacity:true}))"#,
                )
                .is_ok()
            {
                break;
            }
            if Instant::now() >= reopen_deadline {
                return Err(fail(format!(
                    "width={width}: timed out reopening Applications menu after focusing Terminal"
                )));
            }
        }
        page.press_key("Escape", "Escape", 27)?;
        wait_hidden(page, r#"[role="menu"][aria-label="Applications"]"#)?;
    }
    page.set_viewport(1440, 1000, false, 1.0)?;

    // 3. `/login.html` zero-kernel boot, theme persistence, segmented Desktop/Shell target switch, mobile scroll & Worker Cloud scopes.
    let login_page = ctx.context.new_page()?;
    login_page.clear_requests();
    login_page.navigate(&format!("{url}/login.html?target=https://example.invalid"))?;
    wait_visible(&login_page, r#"button[aria-label="Toggle color theme"]"#)?;
    login_page.wait_for(
        READY,
        POLL,
        r#"document.querySelector('input[name="session-target"][value="desktop"]')?.checked === true && [...document.querySelectorAll('button')].some(b => !b.disabled && (b.innerText || '').trim() === 'Continue offline (local)')"#,
    )?;
    let boot_reqs: Vec<_> = login_page
        .requested_urls()
        .into_iter()
        .filter(|u| u.contains("client-kernel") || u.contains("executor-host") || u.contains("usr/bin"))
        .collect();
    ensure(
        boot_reqs.is_empty(),
        format!("/login.html booted kernel/executables unexpectedly: {boot_reqs:?}"),
    )?;

    // Theme toggle persists across reload on /login.html and boots Desktop in Dark theme.
    login_page.click_selector(r#"button[aria-label="Toggle color theme"]"#)?;
    login_page.wait_for(
        READY,
        POLL,
        "document.documentElement.dataset.theme === 'dark' && localStorage.getItem('os-theme') === 'dark'",
    )?;
    login_page.reload()?;
    wait_visible(&login_page, r#"button[aria-label="Toggle color theme"]"#)?;
    login_page.wait_for(
        READY,
        POLL,
        "document.documentElement.dataset.theme === 'dark' && (document.querySelector('button[aria-label=\"Toggle color theme\"]')?.innerText || '').trim() === 'Light' && document.querySelector('.greeter-target-fieldset')?.disabled === false",
    )?;
    // Toggle back to light for subsequent clean assertions after verifying dark persistence.
    login_page.click_selector(r#"button[aria-label="Toggle color theme"]"#)?;
    login_page.wait_for(READY, POLL, "document.documentElement.dataset.theme === 'light'")?;

    // Segmented control switches interactively to Shell -> lands on /shell.html.
    click_page_text(&login_page, ".greeter-segmented label.greeter-seg-opt", "Shell", true)?;
    login_page.wait_for(
        READY,
        POLL,
        r#"document.querySelector('input[name="session-target"][value="shell"]')?.checked === true"#,
    )?;
    click_page_text(&login_page, "button", "Continue offline (local)", true)?;
    login_page.wait_for(
        READY,
        POLL,
        r#"location.pathname.endsWith('/shell.html') || location.pathname.endsWith('/shell')"#,
    )?;
    login_page.wait_for(
        READY,
        POLL,
        r#"document.querySelector('input[aria-label="Shell input"]')?.disabled === false"#,
    )?;
    click_page_text(&login_page, "button", "End shell", true)?;
    login_page.wait_for(
        READY,
        POLL,
        r#"document.querySelector('input[aria-label="Shell input"]')?.disabled === true"#,
    )?;

    // Short mobile viewport scrolls /login.html cleanly with zero horizontal overflow.
    login_page.set_viewport(375, 380, false, 1.0)?;
    login_page.navigate(&format!("{url}/login.html?target=shell"))?;
    wait_visible(&login_page, "#login-password")?;
    login_page.wait_for(
        READY,
        POLL,
        "document.querySelector('.greeter-target-fieldset')?.disabled === false",
    )?;
    login_page.click_selector("#login-password")?;
    let mobile_login = login_page.evaluate(
        r#"(() => {
            const g = document.querySelector('.greeter');
            const b = document.querySelector('#login-password').getBoundingClientRect();
            return { scrollTop: g.scrollTop, y: b.y, bottom: b.y + b.height, overflow: document.documentElement.scrollWidth > 375 };
        })()"#,
    )?;
    ensure(
        mobile_login["scrollTop"].as_f64().unwrap_or(0.0) > 0.0
            && mobile_login["y"].as_f64().unwrap_or(-1.0) >= 0.0
            && mobile_login["bottom"].as_f64().unwrap_or(999.0) <= 382.0
            && mobile_login["overflow"] == false,
        format!("mobile greeter scroll check failed: {mobile_login}"),
    )?;
    login_page.set_viewport(1440, 1000, false, 1.0)?;

    // Worker Cloud sign-in failure + custom Requested Scopes activating cloud.mount & devattach@archive while keeping devattach@snd inactive!
    if ctx.is_worker {
        ctx.ensure_root_bootstrapped()?;
        let pw = ctx.root_password()?;
        login_page.navigate(&format!("{url}/login.html"))?;
        wait_visible(&login_page, "#login-user")?;
        login_page.wait_for(
            READY,
            POLL,
            "document.querySelector('.greeter-target-fieldset')?.disabled === false",
        )?;
        page_fill_input(&login_page, "#login-user", "root")?;
        page_fill_input(&login_page, "#login-password", &format!("incorrect-{suffix}"))?;
        click_page_text(&login_page, "button", "Sign in to Cloud & start", true)?;
        login_page.wait_for(
            READY,
            POLL,
            r#"Boolean((document.querySelector('[role="alert"]')?.textContent || '').trim()) && document.querySelector('#login-password')?.value === ''"#,
        )?;

        // Phase 1 (#132): default `cloud_fs` is unchecked — sign in without ticking it and verify
        // `/mnt/cloud` is NOT auto-mounted (`cloud.mount` stays inactive).
        login_page.click_selector(".greeter-scopes > summary")?;
        wait_visible(&login_page, r#".greeter-scopes input[name="cloud_fs"]"#)?;
        let cloud_fs_default = login_page
            .evaluate(r#"document.querySelector('.greeter-scopes input[name="cloud_fs"]')?.checked"#)?;
        ensure(
            cloud_fs_default == json!(false),
            format!("expected /login.html cloud_fs unchecked by default, got {cloud_fs_default}"),
        )?;
        page_fill_input(&login_page, "#login-password", &pw)?;
        click_page_text(&login_page, "button", "Sign in to Cloud & start", true)?;
        wait_visible(&login_page, r#".surface[data-app-id="terminal"]"#)?;
        login_page.wait_for(
            READY,
            POLL,
            "window.os?.cloudStatus && window.os.cloudStatus().then(s => s?.signed_in === true)",
        )?;
        let st_default = login_page.evaluate_async("window.os.cloudStatus()")?;
        ensure(
            st_default["scope"]["cloud_fs"] == false && st_default["cloud_mounted"] == false,
            format!("expected cloud_fs=false and /mnt/cloud unmounted by default: {st_default}"),
        )?;
        let mounts_default = exec_sh(&login_page, "cat /proc/mounts", ExecOpts::default())?.stdout;
        ensure(
            !mounts_default.contains(" /mnt/cloud cloud "),
            format!("unexpected /mnt/cloud auto-mount when cloud_fs unchecked: {mounts_default}"),
        )?;
        cloud_sign_out(&login_page)?;
        login_page.wait_for(
            READY,
            POLL,
            "window.os?.cloudStatus && window.os.cloudStatus().then(s => s?.signed_in === false)",
        )?;

        // Open scopes disclosure, explicitly check `cloud_fs` & uncheck `dev_snd`, sign in as root.
        login_page.navigate(&format!("{url}/login.html"))?;
        wait_visible(&login_page, "#login-user")?;
        login_page.wait_for(
            READY,
            POLL,
            "document.querySelector('.greeter-target-fieldset')?.disabled === false",
        )?;
        page_fill_input(&login_page, "#login-user", "root")?;
        login_page.click_selector(".greeter-scopes > summary")?;
        wait_visible(&login_page, r#".greeter-scopes input[name="cloud_fs"]"#)?;
        wait_visible(&login_page, r#".greeter-scopes input[name="dev_snd"]"#)?;
        login_page.click_selector(r#".greeter-scopes input[name="cloud_fs"]"#)?;
        login_page.click_selector(r#".greeter-scopes input[name="dev_snd"]"#)?;
        login_page.wait_for(
            READY,
            POLL,
            r#"document.querySelector('.greeter-scopes input[name="cloud_fs"]')?.checked === true && document.querySelector('.greeter-scopes input[name="dev_snd"]')?.checked === false"#,
        )?;
        page_fill_input(&login_page, "#login-password", &pw)?;
        click_page_text(&login_page, "button", "Sign in to Cloud & start", true)?;
        wait_visible(&login_page, r#".surface[data-app-id="terminal"]"#)?;
        login_page.wait_for(
            READY,
            POLL,
            "window.os?.cloudStatus && window.os.cloudStatus().then(s => s?.signed_in === true)",
        )?;
        let st = login_page.evaluate_async("window.os.cloudStatus()")?;
        let devices = st["scope"]["devices"].as_array().cloned().unwrap_or_default();
        ensure(
            st["scope"]["cloud_fs"] == true
                && devices.contains(&json!("archive"))
                && devices.contains(&json!("media"))
                && !devices.contains(&json!("snd")),
            format!("unexpected cloud scope after /login.html sign-in: {st}"),
        )?;
        // Phase 2 (#133): implicit default `cloud.mount` is retired (never auto-mounted on login;
        // explicit claims are mounted via `sudo sysrootctl attach`), while scoped devices still attach.
        login_page.wait_for(
            READY,
            POLL,
            r#"(async () => {
                const m = await window.os.exec([['/usr/bin/service', '--json', 'status', 'cloud.mount']], { stdin: '' });
                const a = await window.os.exec([['/usr/bin/service', '--json', 'status', 'devattach@archive.service']], { stdin: '' });
                const s = await window.os.exec([['/usr/bin/service', '--json', 'status', 'devattach@snd.service']], { stdin: '' });
                try {
                    return JSON.parse(m.stdout).unit?.state === 'inactive'
                        && JSON.parse(a.stdout).unit?.state === 'active'
                        && JSON.parse(s.stdout).unit?.state === 'inactive';
                } catch { return false; }
            })()"#,
        )?;
        cloud_sign_out(&login_page)?;
        login_page.wait_for(
            READY,
            POLL,
            r#"(async () => {
                const m = await window.os.exec([['/usr/bin/service', '--json', 'status', 'cloud.mount']], { stdin: '' });
                const a = await window.os.exec([['/usr/bin/service', '--json', 'status', 'devattach@archive.service']], { stdin: '' });
                try {
                    return JSON.parse(m.stdout).unit?.state === 'inactive'
                        && JSON.parse(a.stdout).unit?.state === 'inactive';
                } catch { return false; }
            })()"#,
        )?;

        // Phase 1 (#132) + Phase 2 (#133): REGISTRATION_MODE gating (open default in dev),
        // Settings iframe `[data-cloud-tab="register"]` tab toggle (#987 note), reserved usernames (403),
        // Create Account tab, mandatory 2-group recovery-key spot-check modal, personal workspace check, and relogin.
        let mut status_http = ctx.http_client()?;
        let status_resp = status_http.get("/api/cloud-auth/status", &[])?;
        ensure(
            status_resp.ok(),
            format!("GET /api/cloud-auth/status failed: {} {}", status_resp.status(), status_resp.text()),
        )?;
        let status_json: Value = status_resp.json()?;
        let reg_mode = status_json["registration_mode"]
            .as_str()
            .unwrap_or("")
            .to_owned();
        let reg_enabled = status_json["registration_enabled"]
            .as_bool()
            .unwrap_or(false);
        ensure(
            matches!(reg_mode.as_str(), "open" | "invite" | "closed")
                && reg_enabled == (reg_mode == "open"),
            format!("unexpected registration status fields: {status_json}"),
        )?;

        // Directly verify clicking `[data-cloud-tab="register"]` inside the Settings iframe (#987).
        open_app(&login_page, "settings")?;
        let sf_reg = settings_frame(&login_page)?;
        sf_reg.click_selector("#settings-tab-accounts")?;
        wait_frame_visible(&sf_reg, r#"[data-cloud-tab="register"]"#)?;
        sf_reg.click_selector(r#"[data-cloud-tab="register"]"#)?;
        sf_reg.wait_for(
            READY,
            POLL,
            &format!(
                r#"(() => {{
                    const tab = document.querySelector('[data-cloud-tab="register"]');
                    const confirmWrap = document.querySelector('[data-register-confirm-wrap]');
                    const note = document.querySelector('[data-register-disabled-note]');
                    const wantEnabled = {reg_enabled};
                    return tab?.getAttribute('aria-selected') === 'true'
                        && confirmWrap?.hidden === false
                        && Boolean(note) && note.hidden === wantEnabled;
                }})()"#,
            ),
        )?;

        login_page.navigate(&format!("{url}/login.html"))?;
        wait_visible(&login_page, r#"[data-cloud-tab="register"]"#)?;
        login_page.wait_for(
            READY,
            POLL,
            "document.querySelector('.greeter-target-fieldset')?.disabled === false",
        )?;
        login_page.click_selector(r#"[data-cloud-tab="register"]"#)?;
        wait_visible(&login_page, "#register-user")?;

        if !reg_enabled {
            // Closed / invite mode: Create Account submit disabled, policy note shown, POST returns 403.
            wait_visible(&login_page, ".cloud-register-disabled-note")?;
            let reg_btn_disabled = login_page
                .evaluate("Boolean(document.querySelector('.cloud-btn-register')?.disabled)")?;
            ensure(
                reg_btn_disabled == json!(true),
                format!("expected .cloud-btn-register disabled when registration_mode={reg_mode}"),
            )?;
            let mut closed_http = ctx.http_client()?;
            let denied = api_register_user(
                &mut closed_http,
                &format!("closed{suffix}"),
                "closed-mode-pass-123",
                false,
            )?;
            ensure(
                denied.status() == 403,
                format!(
                    "expected 403 for register under mode={reg_mode}, got {}: {}",
                    denied.status(),
                    denied.text()
                ),
            )?;
        } else {
            // Open mode: reserved usernames must be rejected with HTTP 403 before allocation.
            for reserved in ["admin", "official", "root-ops"] {
                let mut res_http = ctx.http_client()?;
                let r = api_register_user(&mut res_http, reserved, "reserved-pass-1234", false)?;
                let body = r.text();
                ensure(
                    r.status() == 403 && body.to_lowercase().contains("reserved"),
                    format!("expected 403 reserved for {reserved:?}, got {}: {body}", r.status()),
                )?;
            }

            // Register a brand-new Pure-PQC account via `/login.html` Create Account tab.
            let new_user = format!("regu{}", unique_suffix());
            let new_pass = format!("pqc-reg-pass-{suffix}!");
            page_fill_input(&login_page, "#register-user", &new_user)?;
            page_fill_input(&login_page, "#register-password", &new_pass)?;
            page_fill_input(&login_page, "#register-password-confirm", &new_pass)?;
            login_page.click_selector(".cloud-btn-register")?;

            // Mandatory recovery-key modal with 2-group spot-check blocks Escape & empty submit.
            wait_visible(&login_page, r#"[data-pqc-secret-modal="recovery-key"]"#)?;
            login_page.press_key("Escape", "Escape", 27)?;
            wait_visible(&login_page, r#"[data-pqc-secret-modal="recovery-key"]"#)?;
            let initially_disabled = login_page
                .evaluate("Boolean(document.querySelector('[data-pqc-secret-close]')?.disabled)")?;
            ensure(
                initially_disabled == json!(true),
                "recovery spot-check Verify & Continue must start disabled",
            )?;

            let secret_text = login_page
                .evaluate("document.querySelector('[data-pqc-secret-value]')?.textContent?.trim() || ''")?
                .as_str()
                .unwrap_or("")
                .to_owned();
            let groups: Vec<&str> = secret_text.split('-').filter(|g| !g.is_empty()).collect();
            ensure(
                groups.len() == 8 && groups.iter().all(|g| g.len() == 8),
                format!("expected 8x8 recovery key groups, got count={}", groups.len()),
            )?;
            let idxs = login_page.evaluate(
                "[...document.querySelectorAll('[data-pqc-spotcheck-input]')].map(el => Number(el.getAttribute('data-pqc-spotcheck-idx')))",
            )?;
            let idx_list: Vec<usize> = idxs
                .as_array()
                .ok_or_else(|| CdpError::Message(format!("missing spotcheck indices: {idxs}")))?
                .iter()
                .filter_map(|v| v.as_u64().map(|n| n as usize))
                .collect();
            ensure(
                idx_list.len() == 2 && idx_list[0] != idx_list[1] && idx_list.iter().all(|&i| i < 8),
                format!("expected 2 distinct spotcheck indices < 8, got {idx_list:?}"),
            )?;

            // Wrong group value surfaces inline mismatch error without closing modal.
            let wrong = if groups[idx_list[0]] == "00000000" { "FFFFFFFF" } else { "00000000" };
            page_fill_input(&login_page, r#"[data-pqc-spotcheck-input="0"]"#, wrong)?;
            page_fill_input(&login_page, r#"[data-pqc-spotcheck-input="1"]"#, groups[idx_list[1]])?;
            login_page.wait_for(
                READY,
                POLL,
                "Boolean((document.querySelector('[data-pqc-spotcheck-error]')?.textContent || '').trim())",
            )?;

            // Copy + enter exact 2 requested groups + check acknowledgement -> Verify & Continue.
            login_page.click_selector("[data-pqc-secret-copy]")?;
            page_fill_input(&login_page, r#"[data-pqc-spotcheck-input="0"]"#, groups[idx_list[0]])?;
            page_fill_input(&login_page, r#"[data-pqc-spotcheck-input="1"]"#, groups[idx_list[1]])?;
            login_page.click_selector("[data-pqc-secret-ack]")?;
            login_page.wait_for(
                READY,
                POLL,
                "document.querySelector('[data-pqc-secret-close]')?.disabled === false",
            )?;
            login_page.click_selector("[data-pqc-secret-close]")?;

            // Transitions to desktop signed in as the newly registered account with cloud_fs=false.
            wait_visible(&login_page, r#".surface[data-app-id="terminal"]"#)?;
            login_page.wait_for(
                READY,
                POLL,
                &format!(
                    "window.os?.cloudStatus && window.os.cloudStatus().then(s => s?.signed_in === true && s?.cloud_user === {})",
                    json!(new_user)
                ),
            )?;
            let reg_st = login_page.evaluate_async("window.os.cloudStatus()")?;
            ensure(
                reg_st["scope"]["cloud_fs"] == false && reg_st["cloud_mounted"] == false,
                format!("new registration should keep cloud_fs=false by default: {reg_st}"),
            )?;

            // Authenticated `/api/cloud-auth/status` exposes `recovery_pk_b64` for local dry-run.
            let enrolled_pk = login_page.evaluate_async(
                "fetch('/api/cloud-auth/status', { cache: 'no-store' }).then(r => r.json()).then(d => typeof d?.recovery_pk_b64 === 'string' && d.recovery_pk_b64.length > 0)",
            )?;
            ensure(
                enrolled_pk == json!(true),
                format!("expected non-empty recovery_pk_b64 for enrolled account, got {enrolled_pk}"),
            )?;

            // Phase 2 (#133): self-registered account lands solely in `org:personal-<uid>` (zero `org:default`).
            let reg_ctx = login_page.evaluate_async(
                "fetch('/api/cloud/context', { cache: 'no-store' }).then(r => r.json())",
            )?;
            let reg_uid = reg_ctx["uid"].as_u64().unwrap_or(0);
            let reg_orgs = reg_ctx["orgs"].as_array().cloned().unwrap_or_default();
            ensure(
                reg_uid > 0
                    && reg_ctx["default_sysroot_id"].as_str() == Some("")
                    && reg_orgs.len() == 1
                    && reg_orgs[0]["id"].as_str() == Some(format!("org:personal-{reg_uid}").as_str())
                    && !reg_orgs.iter().any(|o| o["id"] == "org:default"),
                format!("self-registered user must land solely in org:personal-<uid>: {reg_ctx}"),
            )?;

            // Settings -> Security reflects local verification recorded during signup spot-check.
            open_app(&login_page, "settings")?;
            let reg_sf = settings_frame(&login_page)?;
            reg_sf.click_selector("#settings-tab-security")?;
            wait_frame_text(&reg_sf, "[data-recovery-reminder-badge]", "Verified locally")?;

            // Sign out and verify relogin with the newly registered account password works cleanly.
            cloud_sign_out(&login_page)?;
            login_page.wait_for(
                READY,
                POLL,
                "window.os?.cloudStatus && window.os.cloudStatus().then(s => s?.signed_in === false)",
            )?;
            login_page.navigate(&format!("{url}/login.html"))?;
            wait_visible(&login_page, "#login-user")?;
            login_page.wait_for(
                READY,
                POLL,
                "document.querySelector('.greeter-target-fieldset')?.disabled === false",
            )?;
            page_fill_input(&login_page, "#login-user", &new_user)?;
            page_fill_input(&login_page, "#login-password", &new_pass)?;
            click_page_text(&login_page, "button", "Sign in to Cloud & start", true)?;
            wait_visible(&login_page, r#".surface[data-app-id="terminal"]"#)?;
            login_page.wait_for(
                READY,
                POLL,
                &format!(
                    "window.os?.cloudStatus && window.os.cloudStatus().then(s => s?.signed_in === true && s?.cloud_user === {})",
                    json!(new_user)
                ),
            )?;
            cloud_sign_out(&login_page)?;
            login_page.wait_for(
                READY,
                POLL,
                "window.os?.cloudStatus && window.os.cloudStatus().then(s => s?.signed_in === false)",
            )?;
        }
    }
    no_exceptions(&login_page)?;
    drop(login_page);

    // 4. `/shell.html` standalone shell: identity prompt, pipeline/redirection, Ctrl+C, `stty -echo`, alternate screen, resize, exit/restart!
    let shell_page = ctx.context.new_page()?;
    let sh_base = format!("/tmp/session-target-{suffix}");
    let shell_focus_input = |p: &Page<'_>| -> Result<()> {
        p.evaluate(r#"document.querySelector('input[aria-label="Shell input"]')?.focus()"#)?;
        Ok(())
    };
    let shell_cmd = |p: &Page<'_>, cmd: &str, expect_substr: &str| -> Result<()> {
        if let Err(err) = p.wait_for(
            READY,
            POLL,
            r#"/[#$]\s*$/.test(document.querySelector('.terminal-screen')?.textContent || '')"#,
        ) {
            let tail = p
                .evaluate("(document.querySelector('.terminal-screen')?.textContent || '').slice(-240)")
                .unwrap_or(Value::Null);
            return Err(fail(format!(
                "shell_cmd({cmd:?}) waiting for prompt failed: {err}; screen_tail={tail}"
            )));
        }
        shell_focus_input(p)?;
        if !cmd.is_empty() {
            p.insert_text(cmd)?;
        }
        p.press_key("Enter", "Enter", 13)?;
        if !expect_substr.is_empty() {
            wait_page_text(p, ".terminal-screen", expect_substr)?;
        }
        Ok(())
    };
    shell_page.navigate(&format!("{url}/shell.html"))?;
    shell_page.wait_for(
        READY,
        POLL,
        r#"document.querySelector('input[aria-label="Shell input"]')?.disabled === false"#,
    )?;
    let shell_creds = page_call(&shell_page, json!("getcreds"), false)?;
    let shell_uid = shell_creds["uid"].as_u64().unwrap_or(0);
    let shell_prompt_pred = if shell_uid == 0 {
        r#"/root@os:[^\n]* #\s*$/.test(document.querySelector('.terminal-screen')?.textContent || '')"#
            .to_owned()
    } else {
        let shell_user = shell_creds["user"].as_str().unwrap_or("user");
        format!(
            r#"/^{user}@os:[^\n]* \$\s*$/m.test(document.querySelector('.terminal-screen')?.textContent || '')"#,
            user = shell_user
        )
    };
    shell_page.wait_for(READY, POLL, &shell_prompt_pred)?;
    page_call(&shell_page, json!({"mkdir": {"path": sh_base, "mode": 0o700}}), false)?;
    shell_cmd(
        &shell_page,
        &format!("cd {sh_base}; printf 'a\\nb\\n' > letters; cat letters | wc -l; ls"),
        "\n2\nletters\n",
    )?;
    ensure(
        page_get_text(&shell_page, &format!("{sh_base}/letters"))?.as_deref() == Some("a\nb\n"),
        "/shell.html redirection file mismatch",
    )?;
    // `stty -echo` hides typed secret (type="password") and never leaks it to `.terminal-screen`.
    shell_cmd(
        &shell_page,
        r#"stty -echo; echo SECRET-READY; read answer; stty echo; printf "chars:%s\n" "${#answer}""#,
        "\nSECRET-READY\n",
    )?;
    shell_page.wait_for(
        READY,
        POLL,
        r#"document.querySelector('input[aria-label="Shell input"]')?.getAttribute('type') === 'password'"#,
    )?;
    shell_focus_input(&shell_page)?;
    shell_page.insert_text("quiet-secret")?;
    shell_page.press_key("Enter", "Enter", 13)?;
    wait_page_text(&shell_page, ".terminal-screen", "\nchars:12\n")?;
    let screen_now = shell_page
        .evaluate("document.querySelector('.terminal-screen')?.textContent || ''")?
        .as_str()
        .unwrap_or_default()
        .to_owned();
    ensure(!screen_now.contains("quiet-secret"), "stty -echo leaked secret to screen")?;

    // Alternate screen & PTY resize (`stty size`) before unbounded `yes` fills the screen grid.
    shell_cmd(&shell_page, r"printf '\033[?1049h'", "")?;
    shell_page.wait_for(
        READY,
        POLL,
        r#"document.querySelector('.terminal-screen')?.getAttribute('data-alternate') === 'true'"#,
    )?;
    shell_cmd(&shell_page, r"printf '\033[?1049l'", "")?;
    shell_page.wait_for(
        READY,
        POLL,
        r#"document.querySelector('.terminal-screen')?.getAttribute('data-alternate') === 'false'"#,
    )?;
    shell_cmd(&shell_page, "stty size", "")?;
    shell_page.wait_for(
        READY,
        POLL,
        r#"/\n\d+ \d+\n/.test(document.querySelector('.terminal-screen')?.textContent || '')"#,
    )?;
    let size_before = shell_page
        .evaluate(
            r#"(document.querySelector('.terminal-screen')?.textContent || '').match(/\n(\d+ \d+)\n/g)?.at(-1) || ''"#,
        )?
        .as_str()
        .unwrap_or_default()
        .to_owned();
    shell_page.set_viewport(700, 420, false, 1.0)?;
    thread::sleep(Duration::from_millis(250));
    shell_cmd(&shell_page, "stty size", "")?;
    shell_page.wait_for(
        READY,
        POLL,
        &format!(
            r#"(() => {{
                const cur = (document.querySelector('.terminal-screen')?.textContent || '').match(/\n(\d+ \d+)\n/g)?.at(-1) || '';
                return Boolean(cur) && cur !== {};
            }})()"#,
            json!(size_before)
        ),
    )?;
    shell_page.set_viewport(1440, 1000, false, 1.0)?;

    // Ctrl+C interrupts `yes` cleanly.
    shell_cmd(&shell_page, "yes SESSION-SPAM", "\nSESSION-SPAM\n")?;
    shell_focus_input(&shell_page)?;
    shell_page.press_key_chord("c", "KeyC", 67, MOD_CTRL)?;
    shell_cmd(&shell_page, "printf 'recovered\\n'", "\nrecovered\n")?;

    // `exit 7` disables input; explicit Start shell resets screen & echo type.
    shell_cmd(&shell_page, "printf 'OLD-SCREEN\\n'; exit 7", "")?;
    wait_page_text(&shell_page, ".console-connection", "Shell exited (7)")?;
    shell_page.wait_for(
        READY,
        POLL,
        r#"document.querySelector('input[aria-label="Shell input"]')?.disabled === true"#,
    )?;
    click_page_text(&shell_page, "button", "Start shell", true)?;
    shell_page.wait_for(
        READY,
        POLL,
        r#"document.querySelector('input[aria-label="Shell input"]')?.disabled === false"#,
    )?;
    shell_cmd(&shell_page, "echo restarted-ok", "\nrestarted-ok\n")?;
    ensure(
        !shell_page
            .evaluate("document.querySelector('.terminal-screen')?.textContent || ''")?
            .as_str()
            .unwrap_or_default()
            .contains("OLD-SCREEN"),
        "Start shell did not clear previous screen",
    )?;
    click_page_text(&shell_page, "button", "End shell", true)?;
    let _ = page_rmrf(&shell_page, &sh_base, false);
    no_exceptions(&shell_page)?;
    drop(shell_page);

    // 5. Missing COOP/COEP isolation fallback on both `/shell` and `/` (zero kernel/exec admission!).
    let no_iso_page = ctx.context.new_page()?;
    no_iso_page.enable_fetch(&[json!({
        "urlPattern": "*://*",
        "resourceType": "Document",
        "requestStage": "Response"
    })])?;
    let stop_iso = std::sync::atomic::AtomicBool::new(false);
    let iso_res = thread::scope(|scope| -> Result<()> {
        let stop_ref = &stop_iso;
        let np = &no_iso_page;
        let interceptor = scope.spawn(move || {
            while !stop_ref.load(std::sync::atomic::Ordering::Relaxed) {
                if let Ok(req) = np.next_paused_request(Duration::from_millis(100)) {
                    let status = req.response_status();
                    if status == 200
                        && let Ok(body) = np.fetch_get_response_body(&req)
                    {
                        let stripped = req.response_headers_without(&[
                            "cross-origin-opener-policy",
                            "cross-origin-embedder-policy",
                        ]);
                        let _ = np.fetch_fulfill(&req, status, &stripped, &body);
                    } else {
                        let _ = np.continue_request(&req);
                    }
                }
            }
        });
        let inner = (|| -> Result<()> {
            no_iso_page.clear_requests();
            no_iso_page.navigate(&format!("{url}/shell"))?;
            wait_page_text(
                &no_iso_page,
                "#app",
                "Command execution needs an isolated browser page",
            )?;
            ensure(
                no_iso_page.evaluate("crossOriginIsolated")? == false,
                "expected crossOriginIsolated === false after stripping COOP/COEP",
            )?;
            ensure(
                no_iso_page.evaluate(
                    r#"[...document.querySelectorAll('a')].find(a => (a.textContent || '').includes('Open the desktop'))?.getAttribute('href')"#,
                )? == "/",
                "missing Open the desktop fallback link",
            )?;
            ensure(
                no_iso_page.evaluate(r#"document.querySelectorAll('input[aria-label="Shell input"]').length"#)? == 0,
                "shell input rendered without cross-origin isolation",
            )?;
            let exec_reqs: Vec<_> = no_iso_page
                .requested_urls()
                .into_iter()
                .filter(|u| u.contains("client-kernel") || u.contains("usr/bin"))
                .collect();
            ensure(
                exec_reqs.is_empty(),
                format!("/shell started kernel/binaries without COOP/COEP: {exec_reqs:?}"),
            )?;

            // Also check `/` desktop refuses command admission without sequential fallback.
            no_iso_page.clear_requests();
            no_iso_page.navigate(&format!("{url}/"))?;
            wait_page_text(&no_iso_page, ".execution-notice", "isolated browser page")?;
            let rejected = no_iso_page.evaluate_async(
                r#"(async () => {
                    try {
                        await window.os.exec([['/usr/bin/yes']], { stdin: '' });
                        return 'resolved';
                    } catch (e) {
                        return String(e?.message || e);
                    }
                })()"#,
            )?;
            ensure(
                rejected
                    .as_str()
                    .is_some_and(|s| s.contains("isolated browser page")),
                format!("expected window.os.exec rejection without COOP/COEP, got {rejected}"),
            )?;
            let execve_posts: Vec<_> = no_iso_page
                .requested_posts()
                .into_iter()
                .filter(|r| {
                    r.url.contains("/api/sys")
                        && r.post_data.as_deref().unwrap_or("").contains("execve")
                })
                .collect();
            ensure(
                execve_posts.is_empty(),
                format!("unisolated desktop sent execve POSTs: {execve_posts:?}"),
            )?;
            Ok(())
        })();
        stop_ref.store(true, std::sync::atomic::Ordering::Relaxed);
        let _ = np.disable_fetch();
        interceptor.join().unwrap();
        inner
    });
    iso_res?;
    drop(no_iso_page);

    no_exceptions(page)
}

// ===========================================================================
// Suite 4: gui-mobile-ux-seat
// ===========================================================================

fn gui_mobile_ux_seat(ctx: &SuiteContext<'_>) -> Result<()> {
    let (page, url) = (ctx.page, ctx.base_url);
    let suffix = unique_suffix();
    let base = format!("/root/mobile-ux-{suffix}");

    // 1. Mobile 390x844 Pixel 7 viewport + touch: single-window Dock, virtual keyboard, soft keys, long-name scroll, `.os-select-menu` clamping.
    // Run in an isolated BrowserContext so mobile layout geometry never persists into the 1440x1000 desktop session in Part 2.
    let mobile_ctx = ctx.browser.new_context()?;
    let mobile_page = mobile_ctx.new_page()?;
    let mobile_res = (|| -> Result<()> {
        let page = &mobile_page;
        page.set_viewport(390, 844, true, 1.0)?;
        page.set_touch_enabled(true)?;
        page.navigate(&format!("{url}/"))?;
        let term = terminal_frame(page)?;
        page_mkdirp(page, &format!("{base}/docs"), 0o755, false)?;

        // Single-window mobile layout.
        wait_hidden(page, ".intro")?;
        wait_hidden(page, r#".surface[data-app-id="files"]"#)?;
        wait_visible(page, r#"nav[aria-label="Dock"]"#)?;
        let trigger_h = page
            .evaluate("document.querySelector('.cloud-panel-trigger')?.getBoundingClientRect().height || 999")?
            .as_f64()
            .unwrap_or(999.0);
        ensure(trigger_h < 60.0, format!("account trigger too tall on phone: {trigger_h}"))?;
        let input_attrs = term.evaluate(
            r#"(() => {
                const e = document.querySelector('#term-input');
                return { cap: e?.getAttribute('autocapitalize'), cor: e?.getAttribute('autocorrect') };
            })()"#,
        )?;
        ensure(
            input_attrs == json!({"cap": "off", "cor": "off"}),
            format!("terminal input autocapitalize/autocorrect mismatch: {input_attrs}"),
        )?;

        // Tap terminal viewport to focus command line, run `ls -l /`, verify output & zero horizontal overflow.
        tap_in_frame_selector(page, &term, "#viewport")?;
        focus_terminal_input(page, &term)?;
        let seq = prompt_seq(&term)?;
        page.insert_text("ls -l /")?;
        page.press_key("Enter", "Enter", 13)?;
        wait_frame_text(&term, "#screen", "drwx")?;
        wait_terminal_idle_after(&term, seq)?;
        ensure(
            page.evaluate("document.documentElement.scrollWidth <= innerWidth")? == true,
            "horizontal overflow on 390px phone viewport",
        )?;

        // Virtual keyboard simulation (`--app-height: 400px` + `.keyboard`).
        page.evaluate("document.documentElement.style.setProperty('--app-height', '400px'); document.documentElement.classList.add('keyboard');")?;
        wait_hidden(page, "header.topbar")?;
        wait_hidden(page, r#".surface[data-app-id="files"]"#)?;
        let input_bottom_deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let fy = term
                .evaluate("(() => { const r = document.querySelector('#term-input').getBoundingClientRect(); return r.bottom; })()")?
                .as_f64()
                .unwrap_or(999.0);
            let (_, vy) = term.viewport_point(10.0, fy)?;
            if vy <= 401.0 {
                break;
            }
            if Instant::now() >= input_bottom_deadline {
                return Err(fail(format!("terminal input bottom {vy} exceeded 400px keyboard area")));
            }
            thread::sleep(POLL);
        }
        // Tap transcript focuses command line.
        term.evaluate("document.querySelector('#term-input').blur()")?;
        tap_in_frame_selector(page, &term, "#viewport")?;
        term.wait_for(
            READY,
            POLL,
            "document.activeElement === document.querySelector('#term-input')",
        )?;
        page.evaluate("document.documentElement.style.removeProperty('--app-height'); document.documentElement.classList.remove('keyboard');")?;

        // Phone soft keys bar exists with expected sequences; tap them when `(pointer: coarse)` is active,
        // otherwise verify Tab/Ctrl+C/ArrowUp directly on the phone viewport.
        run_terminal(page, &format!("cd {base}"), true)?;
        wait_frame_text(&term, "#prompt-path", &base)?;
        let touch_keys_ok = term.evaluate(
            r#"(() => {
                const tab = document.querySelector('button[aria-label="Tab: complete"]')?.getAttribute('data-seq');
                const prev = document.querySelector('button[aria-label="Previous command"]')?.getAttribute('data-seq');
                const ctrlc = document.querySelector('button[aria-label="Ctrl+C: stop"]')?.getAttribute('data-seq');
                return tab === '\\t' && prev === '\\x1b[A' && ctrlc === '\\x03';
            })()"#,
        )?;
        ensure(touch_keys_ok == true, format!("touch-keys data-seq mismatch: {touch_keys_ok}"))?;
        let touch_keys_vis = term
            .evaluate(
                r#"Boolean(document.querySelector('button[aria-label="Tab: complete"]')?.checkVisibility({checkVisibilityCSS:true, checkOpacity:true}))"#,
            )?
            .as_bool()
            .unwrap_or(false);
        frame_fill_input(page, &term, "#term-input", "mkd")?;
        if touch_keys_vis {
            tap_in_frame_selector(page, &term, r#"button[aria-label="Tab: complete"]"#)?;
            wait_frame_text(&term, "#screen", "mkdir")?;
            tap_in_frame_selector(page, &term, r#"button[aria-label="Ctrl+C: stop"]"#)?;
            wait_frame_text(&term, "#screen", "^C")?;
            tap_in_frame_selector(page, &term, r#"button[aria-label="Previous command"]"#)?;
            term.wait_for(
                READY,
                POLL,
                &format!(
                    "(document.querySelector('#screen')?.innerText || '').replace(/\\n/g, '').includes({})",
                    json!(format!("cd {base}"))
                ),
            )?;
            tap_in_frame_selector(page, &term, r#"button[aria-label="Ctrl+C: stop"]"#)?;
        } else {
            page.press_key("Tab", "Tab", 9)?;
            wait_frame_text(&term, "#screen", "mkdir")?;
            page.press_key_chord("c", "KeyC", 67, MOD_CTRL)?;
            wait_frame_text(&term, "#screen", "^C")?;
            page.press_key("ArrowUp", "ArrowUp", 38)?;
            term.wait_for(
                READY,
                POLL,
                &format!(
                    "(document.querySelector('#screen')?.innerText || '').replace(/\\n/g, '').includes({})",
                    json!(format!("cd {base}"))
                ),
            )?;
            page.press_key_chord("c", "KeyC", 67, MOD_CTRL)?;
        }

        // Long filename single-line marquee + Preview bar overflow & Escape non-leak + Dock single-window switching.
        let long_name = "a-very-long-file-name-that-does-not-fit-on-a-phone-screen-at-all.txt";
        page_put(page, &format!("{base}/{long_name}"), b"long\n", 0o644, true, false)?;
        tap_page_selector(page, r#"nav[aria-label="Dock"] button[aria-label="Files"]"#)?;
        wait_visible(page, r#".surface[data-app-id="files"]"#)?;
        wait_hidden(page, r#".surface[data-app-id="terminal"]"#)?;
        browse_files(page, &base)?;
        let ff = files_frame(page)?;
        ff.wait_for(
            READY,
            POLL,
            &format!(
                r#"(() => {{
                    const el = [...document.querySelectorAll('.files .filename')].find(e => (e.innerText || '').includes({long}));
                    if (!el) return false;
                    return el.hasAttribute('data-overflow')
                        && el.getBoundingClientRect().height < 40
                        && getComputedStyle(el.querySelector('.filename-text')).animationName === 'name-scroll';
                }})()"#,
                long = json!(long_name)
            ),
        )?;
        tap_in_frame_text(page, &ff, ".files .filename", long_name, false)?;
        let pf = preview_frame(page)?;
        wait_frame_text(&pf, "#viewer-title", &format!("{base}/{long_name}"))?;
        ensure(
            pf.evaluate("document.querySelector('.viewer-bar').scrollWidth <= document.querySelector('.viewer-bar').clientWidth")? == true,
            "Preview viewer-bar overflowed on phone",
        )?;
        focus_preview(page, &pf)?;
        page.evaluate(
            "window.hostEscapeLeaked = false; window.addEventListener('keydown', e => { if (e.key === 'Escape' && !e.defaultPrevented) window.hostEscapeLeaked = true; });",
        )?;
        page.press_key("Escape", "Escape", 27)?;
        wait_hidden(page, r#".surface[data-app-id="preview"]"#)?;
        ensure(
            page.evaluate("window.hostEscapeLeaked")? == false,
            "Escape leaked un-prevented to host page",
        )?;

        // Tap a directory in Files keeps terminal hidden & Files location unfocused.
        wait_visible(page, r#".surface[data-app-id="files"]"#)?;
        ensure_surface_unobscured(page, "files")?;
        ff.evaluate("document.querySelector('input.location')?.blur()")?;
        tap_in_frame_text(page, &ff, ".files .file", "docs", false)?;
        ff.wait_for(
            READY,
            POLL,
            &format!(
                "document.querySelector('input.location')?.value === {}",
                json!(format!("{base}/docs"))
            ),
        )?;
        wait_hidden(page, r#".surface[data-app-id="terminal"]"#)?;

        // `.os-select-menu` clamping inside 390x844 viewport, keyboard cancel/select, programmatic sync & <dialog> modal.
        page.evaluate("window.os.localMounts('publish')")?;
        let mf = mounts_frame(page)?;
        click_in_frame_text(page, &mf, r#"[role="tab"]"#, "Sharing", true)?;
        wait_frame_visible(&mf, r#"[role="combobox"][aria-label="Expires in"]"#)?;
        mf.click_selector(r#"[role="combobox"][aria-label="Expires in"]"#)?;
        wait_frame_visible(&mf, r#"[role="listbox"][aria-label="Expires in"]"#)?;
        let clamped = mf.evaluate(
            r#"(() => {
                const m = document.querySelector('[role="listbox"][aria-label="Expires in"]');
                const r = m.getBoundingClientRect();
                return m.classList.contains('os-select-menu') && r.left >= 0 && r.right <= innerWidth && r.top >= 0 && r.bottom <= innerHeight;
            })()"#,
        )?;
        ensure(clamped == true, format!(".os-select-menu escaped 390x844 viewport: {clamped}"))?;
        // ArrowDown + Escape cancels without changing value.
        page.press_key("ArrowDown", "ArrowDown", 40)?;
        page.press_key("Escape", "Escape", 27)?;
        mf.wait_for(READY, POLL, "document.querySelectorAll('.os-select-menu').length === 0")?;
        wait_frame_text(&mf, r#"[role="combobox"][aria-label="Expires in"]"#, "15 minutes")?;
        // Enter + End + Enter selects 1 hour (3600).
        page.press_key("Enter", "Enter", 13)?;
        wait_frame_visible(&mf, ".os-select-menu")?;
        page.press_key("End", "End", 35)?;
        page.press_key("Enter", "Enter", 13)?;
        wait_frame_text(&mf, r#"[role="combobox"][aria-label="Expires in"]"#, "1 hour")?;
        ensure(
            mf.evaluate("document.querySelector('[name=seconds]')?.value")? == "3600",
            "select menu did not update underlying <select name=seconds>",
        )?;
        // Programmatic select change syncs combobox label.
        mf.evaluate("const s = document.querySelector('[name=seconds]'); s.value = '900'; s.dispatchEvent(new Event('change', {bubbles:true}));")?;
        wait_frame_text(&mf, r#"[role="combobox"][aria-label="Expires in"]"#, "15 minutes")?;
        close_surface(page, "mounts")?;

        // Modal <dialog> dropdown with disabled option + dynamic replaceChildren.
        page.evaluate(
            r#"(() => {
                const dialog = document.createElement('dialog');
                dialog.id = 'select-test-dialog';
                dialog.innerHTML = '<form><label>Transport<select name="transport"><option value="one">One</option><option value="two" disabled>Two</option><option value="three">Three</option></select></label><button type="button" id="next-ctrl">Next control</button></form>';
                document.body.append(dialog);
                dialog.showModal();
                dialog.querySelector('select').onchange = e => { window.selectedTransport = e.target.value; };
            })()"#,
        )?;
        wait_visible(page, r#"#select-test-dialog [role="combobox"]"#)?;
        page.click_selector(r#"#select-test-dialog [role="combobox"]"#)?;
        page.press_key("ArrowDown", "ArrowDown", 40)?;
        page.press_key("Tab", "Tab", 9)?;
        ensure(
            page.evaluate("window.selectedTransport")? == "three",
            "disabled option was not skipped in <dialog> select menu",
        )?;
        page.evaluate(
            "const s = document.querySelector('#select-test-dialog select'); s.replaceChildren(new Option('Replacement', 'new'), new Option('Another', 'another'));",
        )?;
        wait_page_text(page, r#"#select-test-dialog [role="combobox"]"#, "Replacement")?;
        page.evaluate("const d = document.querySelector('#select-test-dialog'); d.close(); d.remove();")?;
        Ok(())
    })();
    let _ = mobile_page.set_touch_enabled(false);
    drop(mobile_page);
    drop(mobile_ctx);
    mobile_res?;
    page.set_viewport(1440, 1000, false, 1.0)?;

    // 2. `.focus-shield` 1st-click-focus, drag resilience, multi-line terminal selection & lazy Dock bounce.
    page.navigate(&format!("{url}/"))?;
    wait_for_desktop_ready(page)?;
    let shield_dir = format!("{base}/shield");
    page_mkdirp(page, &shield_dir, 0o755, false)?;
    page_put(
        page,
        &format!("{shield_dir}/click-guard.md"),
        b"# Click Guard\n\nFirst click must only focus.\n",
        0o644,
        true,
        false,
    )?;
    browse_files(page, &shield_dir)?;
    let ff = files_frame(page)?;
    ff.wait_for(
        READY,
        POLL,
        r#"[...document.querySelectorAll('.files .file')].some(e => (e.innerText || '').includes('click-guard.md'))"#,
    )?;
    page.wait_for(
        READY,
        POLL,
        r#"document.querySelector('.surface[data-app-id="files"]')?.dataset.obscured === 'false' && document.querySelector('.surface[data-app-id="terminal"]')?.dataset.obscured === 'false'"#,
    )?;

    // Drag Terminal left so it overlaps Files while leaving left part of Files exposed.
    let drag_pts = page.evaluate(
        r#"(() => {
            const f = document.querySelector('.surface[data-app-id="files"]').getBoundingClientRect();
            const t = document.querySelector('.surface[data-app-id="terminal"]').getBoundingClientRect();
            const tb = document.querySelector('.surface[data-app-id="terminal"] > .titlebar').getBoundingClientRect();
            const dx = (f.x + f.width - 90) - t.x;
            return { sx: tb.x + tb.width / 2, sy: tb.y + tb.height / 2, dx };
        })()"#,
    )?;
    let sx = drag_pts["sx"].as_f64().unwrap();
    let sy = drag_pts["sy"].as_f64().unwrap();
    let dx = drag_pts["dx"].as_f64().unwrap();
    page.drag(sx, sy, sx + dx, sy, 10)?;
    page.wait_for(
        READY,
        POLL,
        r#"(() => {
            const f = document.querySelector('.surface[data-app-id="files"]');
            const t = document.querySelector('.surface[data-app-id="terminal"]');
            const fz = Number(getComputedStyle(f).zIndex) || 0;
            const tz = Number(getComputedStyle(t).zIndex) || 0;
            return t?.dataset.focused === 'true'
                && f?.dataset.obscured === 'true'
                && f?.querySelector('.focus-shield')?.checkVisibility()
                && tz > fz;
        })()"#,
    )?;
    // Allow drag commit (`interactive_op_end`) and post-drag terminal refocus microtask to settle.
    thread::sleep(Duration::from_millis(300));

    // Compute click point on exposed left part of `click-guard.md` row.
    let row_pt = ff.evaluate(
        r#"(() => {
            const row = [...document.querySelectorAll('.files .file')].find(e => (e.innerText || '').includes('click-guard.md'));
            const r = row.getBoundingClientRect();
            return { x: r.left + 28, y: r.top + r.height / 2 };
        })()"#,
    )?;
    let (rx, ry) = ff.viewport_point(row_pt["x"].as_f64().unwrap(), row_pt["y"].as_f64().unwrap())?;
    let t_left = page
        .evaluate(r#"document.querySelector('.surface[data-app-id="terminal"]').getBoundingClientRect().x"#)?
        .as_f64()
        .unwrap();
    let click_x = rx.min(t_left - 16.0);
    // 1st click: focuses Files ONLY; must NOT open Preview.
    page.click_point(click_x, ry)?;
    page.wait_for(
        READY,
        POLL,
        r#"document.querySelector('.surface[data-app-id="files"]')?.dataset.focused === 'true'
           && document.querySelector('.surface[data-app-id="files"]')?.dataset.obscured === 'false'
           && !document.querySelector('.surface[data-app-id="files"] .focus-shield')?.checkVisibility()"#,
    )?;
    thread::sleep(Duration::from_millis(450));
    ensure(
        page.evaluate(r#"document.querySelectorAll('.surface[data-app-id="preview"]').length"#)? == 0,
        "1st click on obscured Files leaked through .focus-shield to open Preview",
    )?;
    // 2nd click at same coordinates opens Preview!
    page.click_point(click_x, ry)?;
    let pf = preview_frame(page)?;
    wait_frame_text(&pf, ".markdown h1", "Click Guard")?;
    close_preview(page)?;

    // Mid-drag lostpointercapture on titlebar does not cancel window drag.
    let before_lost = page.evaluate(
        r#"(() => {
            const t = document.querySelector('.surface[data-app-id="terminal"]').getBoundingClientRect();
            const tb = document.querySelector('.surface[data-app-id="terminal"] > .titlebar').getBoundingClientRect();
            return { tx: t.x, ty: t.y, sx: tb.x + tb.width / 2, sy: tb.y + tb.height / 2 };
        })()"#,
    )?;
    let (btx, bty) = (before_lost["tx"].as_f64().unwrap(), before_lost["ty"].as_f64().unwrap());
    let (bsx, bsy) = (before_lost["sx"].as_f64().unwrap(), before_lost["sy"].as_f64().unwrap());
    page.mouse_move(bsx, bsy)?;
    page.mouse_down(bsx, bsy)?;
    page.mouse_move(bsx + 40.0, bsy + 15.0)?;
    page.evaluate(
        r#"document.querySelector('.surface[data-app-id="terminal"] > .titlebar').dispatchEvent(new PointerEvent('lostpointercapture', { pointerId: 1, bubbles: true }))"#,
    )?;
    page.mouse_move(bsx + 80.0, bsy + 30.0)?;
    page.mouse_up(bsx + 80.0, bsy + 30.0)?;
    page.wait_for(
        READY,
        POLL,
        &format!(
            r#"(() => {{
                const t = document.querySelector('.surface[data-app-id="terminal"]').getBoundingClientRect();
                return Math.abs(t.x - ({btx} + 80)) <= 6 && Math.abs(t.y - ({bty} + 30)) <= 6;
            }})()"#
        ),
    )?;

    // Multi-line drag text selection across Terminal rows + Ctrl+Shift+C preserves selection.
    run_terminal(page, "printf 'SEL-ALPHA-111\\nSEL-BETA-222\\nSEL-GAMMA-333\\n'", true)?;
    let term = terminal_frame(page)?;
    term.wait_for(
        READY,
        POLL,
        r#"[...document.querySelectorAll('.term-row')].some(e => (e.innerText || '').includes('SEL-GAMMA-333'))"#,
    )?;
    let sel_pts = term.evaluate(
        r#"(() => {
            const rows = [...document.querySelectorAll('.term-row')];
            const r1 = rows.filter(e => (e.innerText || '').includes('SEL-ALPHA-111')).at(-1).getBoundingClientRect();
            const r3 = rows.filter(e => (e.innerText || '').includes('SEL-GAMMA-333')).at(-1).getBoundingClientRect();
            return { x1: r1.x + 4, y1: r1.y + r1.height / 2, x2: r3.x + Math.min(r3.width - 4, 180), y2: r3.y + r3.height / 2 };
        })()"#,
    )?;
    let (vx1, vy1) = term.viewport_point(sel_pts["x1"].as_f64().unwrap(), sel_pts["y1"].as_f64().unwrap())?;
    let (vx2, vy2) = term.viewport_point(sel_pts["x2"].as_f64().unwrap(), sel_pts["y2"].as_f64().unwrap())?;
    page.drag(vx1, vy1, vx2, vy2, 10)?;
    let selected = term
        .evaluate("window.getSelection()?.toString() || ''")?
        .as_str()
        .unwrap_or_default()
        .to_owned();
    ensure(
        selected.contains("SEL-ALPHA-111")
            && selected.contains("SEL-BETA-222")
            && selected.contains("SEL-GAMMA-333"),
        format!("multi-line terminal drag selection incomplete: {selected:?}"),
    )?;
    page.press_key_chord("C", "KeyC", 67, MOD_CTRL | MOD_SHIFT)?;
    thread::sleep(Duration::from_millis(120));
    ensure(
        term.evaluate("window.getSelection()?.toString() || ''")?.as_str() == Some(selected.as_str()),
        "Ctrl+Shift+C cleared Terminal DOM selection",
    )?;

    // 3. Terminal ANSI/OSC-8 rendering & interactive job control (`&`, `jobs`, `kill %1`, `Ctrl+Z`, `ps`, `fg`, `Ctrl+D`, `bg`, `Ctrl+C`).
    run_terminal(
        page,
        r"printf '\033[1;31mred\033[0m plain \033[38;5;208morange\033[m \033]8;;https://example.com/\033\\site\033]8;;\033\\\n'",
        true,
    )?;
    term.wait_for(
        READY,
        POLL,
        r#"(() => {
            const red = [...document.querySelectorAll('#screen span[style*="color:"]')].filter(e => e.textContent === 'red').at(-1);
            const orange = [...document.querySelectorAll('#screen span[style*="color:"]')].filter(e => e.textContent === 'orange').at(-1);
            const link = [...document.querySelectorAll('#screen a')].filter(e => e.textContent === 'site').at(-1);
            return red?.getAttribute('style') === 'color:var(--ansi-1);font-weight:700;'
                && orange?.getAttribute('style') === 'color:rgb(255,135,0);'
                && link?.getAttribute('href') === 'https://example.com/';
        })()"#,
    )?;

    // Background job lifecycle (`&`, `jobs`, `kill %1`) and pipeline completion.
    run_terminal(page, "coreutils sleep 30 &", true)?;
    term.wait_for(READY, POLL, r#"/\[1\] \d+/.test(document.querySelector('#screen')?.innerText || '')"#)?;
    run_terminal(page, "jobs", true)?;
    term.wait_for(
        READY,
        POLL,
        r#"/\[1\]\+\s+Running\s+coreutils sleep 30/.test(document.querySelector('#screen')?.innerText || '')"#,
    )?;
    run_terminal(page, "kill %1", true)?;
    let poll_term_match = |term: &OpaqueFrame<'_>, regex_js: &str| -> Result<()> {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let matched = term.evaluate(&format!(
                "{regex_js}.test(document.querySelector('#screen')?.innerText || '')"
            ))? == true;
            if matched {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(fail(format!("timed out waiting for terminal screen to match {regex_js}")));
            }
            run_terminal(page, ":", true)?;
            thread::sleep(Duration::from_millis(200));
        }
    };
    poll_term_match(&term, r"/\[1\]\s+Exit 143\s+coreutils sleep 30/")?;
    run_terminal(page, "seq 3 | tr 123 abc &", true)?;
    wait_frame_text(&term, "#screen", "a\nb\nc")?;
    poll_term_match(&term, r"/\[\d+\]\s+Done\s+seq 3 \| tr 123 abc/")?;

    // Foreground Ctrl+Z -> ps shows T (stopped) -> fg + input + Ctrl+D -> bg completion!
    let seq = prompt_seq(&term)?;
    run_terminal(page, "tr a-z A-Z", false)?;
    term.wait_for(READY, POLL, "document.querySelector('#viewport')?.dataset.state === 'busy'")?;
    page.press_key_chord("z", "KeyZ", 90, MOD_CTRL)?;
    wait_terminal_idle_after(&term, seq)?;
    term.wait_for(
        READY,
        POLL,
        r#"/\[\d+\]\+\s+Stopped\s+tr a-z A-Z/.test(document.querySelector('#screen')?.innerText || '')"#,
    )?;
    run_terminal(page, "ps", true)?;
    term.wait_for(
        READY,
        POLL,
        r#"/T \(stopped\)\s+tr a-z A-Z/.test(document.querySelector('#screen')?.innerText || '')"#,
    )?;

    let seq = prompt_seq(&term)?;
    run_terminal(page, "fg", false)?;
    term.wait_for(READY, POLL, "document.querySelector('#viewport')?.dataset.state === 'busy'")?;
    frame_fill_input(page, &term, "#term-input", "hello")?;
    page.press_key("Enter", "Enter", 13)?;
    wait_frame_text(&term, "#screen", "hello\nHELLO")?;
    page.press_key_chord("d", "KeyD", 68, MOD_CTRL)?;
    wait_terminal_idle_after(&term, seq)?;

    let seq = prompt_seq(&term)?;
    run_terminal(page, "coreutils sleep 2", false)?;
    term.wait_for(READY, POLL, "document.querySelector('#viewport')?.dataset.state === 'busy'")?;
    page.press_key_chord("z", "KeyZ", 90, MOD_CTRL)?;
    wait_terminal_idle_after(&term, seq)?;
    run_terminal(page, "bg", true)?;
    poll_term_match(&term, r"/\[\d+\]\s+Done\s+coreutils sleep 2/")?;

    // Ctrl+C interrupts streaming pipeline; `yes | head -n 2` exits via SIGPIPE.
    let sigpipe = exec_sh(page, "yes | head -n 2", ExecOpts::default())?;
    ensure(sigpipe.stdout.trim() == "y\ny", format!("yes | head -n 2 mismatch: {:?}", sigpipe.stdout))?;
    let seq = prompt_seq(&term)?;
    run_terminal(page, "yes | wc -l", false)?;
    term.wait_for(READY, POLL, "document.querySelector('#viewport')?.dataset.state === 'busy'")?;
    thread::sleep(Duration::from_millis(350));
    page.press_key_chord("c", "KeyC", 67, MOD_CTRL)?;
    wait_terminal_idle_after(&term, seq)?;

    let _ = page_rmrf(page, &base, true);
    no_exceptions(page)?;

    // 4. `G-05..G-09` Chromium-native seat invariants on `/gui-session.html`.
    let seat_ctx = ctx.browser.new_context()?;
    seat_ctx.grant_permissions(Some(url), &["clipboard-read", "clipboard-write"])?;
    let seat_page = seat_ctx.new_page()?;
    seat_page.navigate(&format!("{url}/gui-session.html"))?;
    seat_page.wait_for(READY, POLL, "window.guiSession?.compositorPid > 0")?;
    let doc_iframe_sel = r#"section[data-role="window"] iframe"#;
    let doc_frame = seat_page.opaque_frame(doc_iframe_sel, READY)?;
    wait_frame_visible(&doc_frame, r#"textarea#notes"#)?;
    seat_page.wait_for(
        READY,
        POLL,
        r#"/Rendered generation/.test(document.querySelector('section[data-role="window"]:has(canvas) [aria-live]')?.textContent || '')"#,
    )?;
    seat_page.evaluate(
        "window.guiExits = []; window.guiSession.events('gui-exit', v => window.guiExits.push(v));",
    )?;

    // G-05: CSP, unique opaque origin, blocked storage/network, zero synthetic seat gestures.
    seat_page.clear_requests();
    let g05 = doc_frame.evaluate_async(
        r#"(async () => {
            const results = {};
            const probes = {
                cookie: () => document.cookie,
                local: () => localStorage.length,
                session: () => sessionStorage.length,
                indexed: () => indexedDB.open('gui-isolation'),
                parent: () => parent.document,
                caches: () => caches.open('gui-isolation'),
                opfs: () => navigator.storage.getDirectory(),
                worker: () => navigator.serviceWorker.getRegistrations(),
                network: () => fetch('/api/sys?gui-frame-probe'),
            };
            for (const [k, fn] of Object.entries(probes)) {
                try { await fn(); results[k] = 'accessible'; } catch (e) { results[k] = e.name; }
            }
            return { origin: window.origin, csp: document.querySelector('meta[http-equiv]')?.content || '', probes: results };
        })()"#,
    )?;
    ensure(
        g05["origin"] == "null"
            && g05["csp"].as_str().is_some_and(|c| c.contains("connect-src 'none'") && c.contains("script-src 'sha384-"))
            && g05["probes"]["cookie"] == "SecurityError"
            && g05["probes"]["local"] == "SecurityError"
            && g05["probes"]["session"] == "SecurityError"
            && g05["probes"]["indexed"] == "SecurityError"
            && g05["probes"]["parent"] == "SecurityError"
            && g05["probes"]["network"] == "TypeError",
        format!("G-05 opaque isolation check failed: {g05}"),
    )?;
    ensure(
        !seat_page
            .requested_urls()
            .iter()
            .any(|u| u.contains("gui-frame-probe")),
        "G-05 opaque iframe leaked network request",
    )?;

    // G-06: Escape-cancels-drag rolling back transform & geometry while preserving focus.
    doc_frame.click_selector(r#"textarea#notes"#)?;
    seat_page.wait_for(
        READY,
        POLL,
        r#"document.querySelector('section[data-role="window"]:has(iframe)')?.dataset.focused === 'true'"#,
    )?;
    let before_cancel = seat_page.evaluate(
        r#"(() => {
            const el = document.querySelector('section[data-role="window"]:has(iframe)');
            const id = Number(el.dataset.surfaceId);
            const rect = window.guiSession.adapter.surfaces.get(id).rect;
            const title = el.querySelector('.title').getBoundingClientRect();
            return { id, rect, x: Math.round(title.x + Math.min(35, title.width / 2)), y: Math.round(title.y + title.height / 2) };
        })()"#,
    )?;
    let sid = before_cancel["id"].as_u64().unwrap();
    let (dx0, dy0) = (before_cancel["x"].as_f64().unwrap(), before_cancel["y"].as_f64().unwrap());
    let rect_x = before_cancel["rect"]["x"].as_f64().unwrap();
    seat_page.mouse_move(dx0, dy0)?;
    seat_page.mouse_down(dx0, dy0)?;
    seat_page.wait_for(
        READY,
        POLL,
        &format!("window.guiSession.adapter.drag?.lease?.surface_id === {sid}"),
    )?;
    seat_page.mouse_move(dx0 + 52.0, dy0 + 28.0)?;
    seat_page.wait_for(
        READY,
        POLL,
        &format!(
            r#"new DOMMatrixReadOnly(getComputedStyle(document.querySelector('section[data-role="window"]:has(iframe)')).transform).m41 === {}"#,
            rect_x + 52.0
        ),
    )?;
    seat_page.press_key("Escape", "Escape", 27)?;
    seat_page.wait_for(READY, POLL, "!window.guiSession.adapter.drag")?;
    seat_page.mouse_up(dx0 + 52.0, dy0 + 28.0)?;
    let after_cancel = seat_page.evaluate(&format!(
        r#"({{
            rect: window.guiSession.adapter.surfaces.get({sid}).rect,
            m41: new DOMMatrixReadOnly(getComputedStyle(document.querySelector('section[data-role="window"]:has(iframe)')).transform).m41,
            focused: document.querySelector('section[data-role="window"]:has(iframe)')?.dataset.focused,
        }})"#
    ))?;
    ensure(
        after_cancel["rect"] == before_cancel["rect"]
            && after_cancel["m41"].as_f64() == Some(rect_x)
            && after_cancel["focused"] == "true",
        format!("G-06 Escape did not cancel drag cleanly: {after_cancel}"),
    )?;

    // G-07: `vk=229` IME composition preserves focus (does NOT trigger Alt+Backquote switch) + AXTree spans opaque srcdoc.
    doc_frame.click_selector(r#"textarea#notes"#)?;
    seat_page.ime_set_composition("にほん")?;
    doc_frame.wait_for(
        READY,
        POLL,
        r#"document.querySelector('textarea#notes')?.value === 'にほん'"#,
    )?;
    seat_page.press_raw_key_chord("`", "Backquote", 229, MOD_ALT)?;
    seat_page.insert_text("日本語")?;
    doc_frame.wait_for(
        READY,
        POLL,
        r#"document.querySelector('textarea#notes')?.value === '日本語' && (document.querySelector('output')?.textContent || '').trim() === '3 characters'"#,
    )?;
    ensure(
        seat_page.evaluate(r#"document.querySelector('section[data-role="window"]:has(iframe)')?.dataset.focused"#)? == "true",
        "G-07 vk=229 stole focus during IME composition",
    )?;
    let ax = doc_frame.full_ax_tree()?;
    let has_textbox = ax["nodes"]
        .as_array()
        .is_some_and(|nodes| {
            nodes.iter().any(|n| {
                n["role"]["value"] == "textbox" && n["name"]["value"] == "Document text"
            })
        });
    ensure(has_textbox, format!("G-07 AXTree missing opaque srcdoc textbox: {ax}"))?;

    // G-08: Simulated GPU loss replaces canvas with software2d & redraws expected RGB.
    seat_page.evaluate(
        r#"(() => {
            window.firstRender = new Map();
            window.guiSession.events('gui-display', cmd => {
                const m = cmd.op === 'set_a11y' && /^Rendered generation (\d+)$/.exec(cmd.a11y.live_announcement);
                if (m && !window.firstRender.has(cmd.surface_id)) window.firstRender.set(cmd.surface_id, Number(m[1]));
            });
        })()"#,
    )?;
    let loss_pid = seat_page
        .evaluate_async(r#"window.guiSession.call('gui_start', { program: 'gui-sample-pixel', argv: ['--simulate-loss'] })"#)?
        .as_u64()
        .ok_or_else(|| fail("gui_start gui-sample-pixel returned non-numeric pid"))?;
    let loss_sel = format!(r#"section[data-pid="{loss_pid}"]"#);
    seat_page.wait_for(
        READY,
        POLL,
        &format!(
            r#"document.querySelector('{loss_sel} canvas')?.getAttribute('data-backend') === 'software2d'"#
        ),
    )?;
    let loss_sid = seat_page
        .evaluate(&format!("Number(document.querySelector('{loss_sel}').dataset.surfaceId)"))?
        .as_u64()
        .unwrap();
    seat_page.wait_for(READY, POLL, &format!("window.firstRender.has({loss_sid})"))?;
    let expected_gen = seat_page
        .evaluate(&format!("window.firstRender.get({loss_sid}) + 1"))?
        .as_u64()
        .unwrap();
    seat_page.wait_for(
        READY,
        POLL,
        &format!(
            r#"document.querySelector('{loss_sel} canvas')?.getAttribute('data-generation') === '{expected_gen}'"#
        ),
    )?;
    let rgba = seat_page.evaluate_async(&format!(
        r#"(async () => {{
            const canvas = document.querySelector('{loss_sel} canvas');
            const bitmap = await createImageBitmap(canvas);
            const ctx = new OffscreenCanvas(1, 1).getContext('2d');
            ctx.drawImage(bitmap, 1, 1, 1, 1, 0, 0, 1, 1);
            bitmap.close();
            return [...ctx.getImageData(0, 0, 1, 1).data];
        }})()"#
    ))?;
    ensure(
        rgba == json!([41, 114, 104, 255]),
        format!("G-08 software redraw pixel mismatch: {rgba}"),
    )?;
    // Close the extra simulated-loss window so G-09 targets the single unobstructed pixel surface.
    seat_page.click_selector(&format!(
        r#"{loss_sel} > .titlebar button[aria-label="Close"]"#
    ))?;
    wait_hidden(&seat_page, &loss_sel)?;

    // G-09: Chromium-native clipboard copy & paste (Document + Pixel canvas).
    frame_fill_input(&seat_page, &doc_frame, r#"textarea#notes"#, "from this seat")?;
    click_in_frame_text(&seat_page, &doc_frame, "button", "Copy", true)?;
    seat_page.wait_for(
        READY,
        POLL,
        "navigator.clipboard.readText().then(t => t === 'from this seat')",
    )?;
    doc_frame.click_selector(r#"textarea#notes"#)?;
    seat_page.press_key_chord("v", "KeyV", 86, MOD_CTRL)?;
    wait_frame_text(&doc_frame, "output", "from this seat")?;
    seat_page.evaluate_async("navigator.clipboard.writeText('external clipboard')")?;
    doc_frame.click_selector(r#"textarea#notes"#)?;
    seat_page.press_key_chord("v", "KeyV", 86, MOD_CTRL)?;
    wait_frame_text(&doc_frame, "output", "external clipboard")?;
    seat_page.evaluate_async("navigator.clipboard.writeText('pixel native paste')")?;
    seat_page.click_selector(r#"section[data-role="window"]:has(canvas) canvas"#)?;
    seat_page.wait_for(
        READY,
        POLL,
        r#"document.querySelector('section[data-role="window"]:has(canvas)')?.dataset.focused === 'true'"#,
    )?;
    seat_page.click_selector(r#"section[data-role="window"]:has(canvas) canvas"#)?;
    seat_page.press_key_chord("v", "KeyV", 86, MOD_CTRL)?;
    wait_page_text(
        &seat_page,
        r#"section[data-role="window"]:has(canvas) [aria-live]"#,
        "Pasted 18 bytes",
    )?;
    no_exceptions(&seat_page)?;
    drop(seat_page);
    drop(seat_ctx);

    // 5. Live Worker multi-context `/api/ws/channels` + Preview -> Present handoff + staged PDF `/mnt/public` EROFS.
    if ctx.is_worker {
        let live_user = format!("live{suffix}");
        let live_pw = format!("live-pass-{suffix}");
        let live_dir = format!("/live-{suffix}");
        let stem = format!("talk{suffix}");
        let cloud_deck = format!("{live_dir}/{stem}.slides.md");

        let mut reg_api = ctx.http_client()?;
        let reg = api_register_user(&mut reg_api, &live_user, &live_pw, true)?;
        ensure(reg.ok(), format!("register {live_user} failed: {} {}", reg.status, reg.text()))?;

        // Phase 2 (#133): `live_user` owns its own personal named `cloudfs` claim (zero `root` cross-tenant `chown`).
        let live_slug = format!("live-{}", &suffix[..suffix.len().min(16)]);
        let live_claim = api_create_personal_cloudfs_claim(&mut reg_api, &live_slug)?;
        api_cloudfs_put(
            &mut reg_api,
            &live_claim,
            &cloud_deck,
            b"# One\n\n---\n\n# Two\n\n---\n\n# Three\n",
            0o644,
        )?;

        let host_ctx = ctx.browser.new_context()?;
        let guest_ctx = ctx.browser.new_context()?;
        let live_outcome = (|| -> Result<()> {
            let host = host_ctx.new_page()?;
            let guest = guest_ctx.new_page()?;
            host.navigate(&format!("{url}/"))?;
            guest.navigate(&format!("{url}/"))?;
            wait_for_desktop_ready(&host)?;
            wait_for_desktop_ready(&guest)?;
            cloud_sign_in(&host, &live_user, &live_pw, None)?;
            wait_page_text(&host, ".cloud-panel-trigger", &format!("Cloud: {live_user}"))?;
            attach_cloudfs_claim(&host, &live_claim, Some("/mnt/cloud"))?;
            wait_page_text(&guest, ".cloud-panel-trigger", "Cloud: Signed out")?;

            // /dev/present removed; /dev/snd present.
            let dev_ls = exec_cmd_ok(&host, &["/usr/bin/ls", "/dev"], ExecOpts::default())?;
            let devs: Vec<&str> = dev_ls.stdout.split_whitespace().collect();
            ensure(
                !devs.contains(&"present") && devs.contains(&"snd"),
                format!("unexpected /dev entries: {devs:?}"),
            )?;

            // Generic `/api/ws/channels` pub/sub, state, ACL & direct messaging across contexts.
            let chan = format!("chat-{suffix}");
            let created = host.evaluate_async(&format!(
                r#"(async () => {{
                    const res = await fetch('/api/ws/channels', {{
                        method: 'POST', credentials: 'same-origin',
                        headers: {{ 'Content-Type': 'application/json' }},
                        body: JSON.stringify({{ name: {chan}, kind: 'chat', access: 'public', state: {{ pinned: 'Welcome!' }} }}),
                    }});
                    return {{ status: res.status, kind: (await res.json())?.channel?.kind }};
                }})()"#,
                chan = json!(chan)
            ))?;
            ensure(
                created == json!({"status": 201, "kind": "chat"}),
                format!("POST /api/ws/channels failed: {created}"),
            )?;
            let guest_create = guest.evaluate_async(
                r#"(async () => {
                    const res = await fetch('/api/ws/channels', {
                        method: 'POST', credentials: 'same-origin',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({ name: 'guest-nope', kind: 'chat' }),
                    });
                    return res.status;
                })()"#,
            )?;
            ensure(guest_create == 403, format!("guest channel create returned {guest_create}"))?;

            let chan_ref = &chan;
            let (host_evs, guest_evs) = thread::scope(|scope| -> Result<(Value, Value)> {
                let h = scope.spawn(|| {
                    host.evaluate_async(&format!(
                        r#"new Promise((resolve, reject) => {{
                            const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
                            const ws = new WebSocket(`${{proto}}//${{location.host}}/api/ws/channels/{c}`);
                            const evs = [];
                            let sent = false;
                            const t = setTimeout(() => {{ ws.close(); reject(new Error('host ws timeout: ' + JSON.stringify(evs))); }}, 15000);
                            ws.onmessage = e => {{
                                const msg = JSON.parse(e.data);
                                evs.push(msg);
                                if (!sent && (msg.event === 'peer_joined' || (msg.event === 'welcome' && (msg.peers || []).some(p => p.peer_id !== msg.peer_id)))) {{
                                    sent = true;
                                    ws.send(JSON.stringify({{ op: 'state', state: {{ pinned: 'Updated topic' }} }}));
                                    ws.send(JSON.stringify({{ op: 'publish', payload: {{ text: 'hello everyone' }} }}));
                                }}
                                if (msg.event === 'from_peer') {{
                                    ws.send(JSON.stringify({{ op: 'to_peer', peer_id: msg.peer_id, payload: {{ reply: 'pong' }} }}));
                                    setTimeout(() => {{ ws.send(JSON.stringify({{ op: 'close' }})); clearTimeout(t); resolve(evs); }}, 150);
                                }}
                            }};
                            ws.onerror = () => {{ clearTimeout(t); reject(new Error('host ws error')); }};
                        }})"#,
                        c = chan_ref
                    ))
                });
                thread::sleep(Duration::from_millis(100));
                let g = scope.spawn(|| {
                    guest.evaluate_async(&format!(
                        r#"new Promise((resolve, reject) => {{
                            const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
                            const ws = new WebSocket(`${{proto}}//${{location.host}}/api/ws/channels/{c}`);
                            const evs = [];
                            const t = setTimeout(() => {{ ws.close(); reject(new Error('guest ws timeout')); }}, 15000);
                            ws.onmessage = e => {{
                                const msg = JSON.parse(e.data);
                                evs.push(msg);
                                if (msg.event === 'message' && msg.payload?.text === 'hello everyone') {{
                                    ws.send(JSON.stringify({{ op: 'to_owner', payload: {{ ping: 42 }} }}));
                                }}
                                if (msg.event === 'closed') {{ clearTimeout(t); resolve(evs); }}
                            }};
                            ws.onerror = () => {{ clearTimeout(t); reject(new Error('guest ws error')); }};
                        }})"#,
                        c = chan_ref
                    ))
                });
                Ok((h.join().unwrap()?, g.join().unwrap()?))
            })?;
            let has_ev = |arr: &Value, pred: fn(&Value) -> bool| {
                arr.as_array().is_some_and(|a| a.iter().any(pred))
            };
            ensure(
                has_ev(&host_evs, |e| e["event"] == "from_peer" && e["payload"]["ping"] == 42)
                    && has_ev(&guest_evs, |e| e["event"] == "welcome" && e["state"]["pinned"] == "Welcome!")
                    && has_ev(&guest_evs, |e| e["event"] == "state" && e["state"]["pinned"] == "Updated topic")
                    && has_ev(&guest_evs, |e| e["event"] == "message" && e["payload"]["text"] == "hello everyone")
                    && has_ev(&guest_evs, |e| e["event"] == "from_owner" && e["payload"]["reply"] == "pong")
                    && has_ev(&guest_evs, |e| e["event"] == "closed"),
                format!("ws channel exchange mismatch: host={host_evs} guest={guest_evs}"),
            )?;

            // Preview -> Present handoff, real-time slide sync, free-browse, Ask/Allow/Revoke, private ACL & stop.
            run_terminal(&host, &format!("open /mnt/cloud{cloud_deck}"), true)?;
            let hpf = preview_frame(&host)?;
            hpf.wait_for(
                READY,
                POLL,
                r#"[...document.querySelectorAll('.slides-current .slide')].some(e => e.checkVisibility() && (e.querySelector('h1')?.innerText || '').trim() === 'One')"#,
            )?;
            // Sound sharing moved out of Preview into Present.
            ensure(
                hpf.evaluate(r#"document.querySelectorAll('button[aria-label="Go live"]').length"#)? == 0,
                "Preview still has Go live button",
            )?;
            ensure_surface_unobscured(&host, "preview")?;
            wait_frame_visible(&hpf, r#"button[aria-label="Present to others"]"#)?;
            hpf.click_selector(r#"button[aria-label="Present to others"]"#)?;
            let hpr = present_frame(&host)?;
            wait_frame_text(&hpr, "[data-room-badge]", &format!("Room: {stem}"))?;
            wait_frame_text(&hpr, "[data-slide-canvas] h1", "One")?;

            let list_out = exec_cmd_ok(&guest, &["/usr/bin/present", "list"], ExecOpts::default())?;
            ensure(
                list_out.stdout.contains(&stem),
                format!("present list missing {stem}: {}", list_out.stdout),
            )?;
            run_terminal(&guest, &format!("present join {stem}"), true)?;
            let gpr = present_frame(&guest)?;
            wait_frame_text(&gpr, "[data-role-badge]", &format!("Following {live_user}"))?;
            wait_frame_text(&gpr, "[data-slide-canvas] h1", "One")?;

            // Host advances -> Guest follows live; Guest free-browses -> Back to host re-syncs.
            ensure_surface_unobscured(&host, "present")?;
            hpr.click_selector("[data-next-slide]")?;
            wait_frame_text(&hpr, "[data-slide-canvas] h1", "Two")?;
            wait_frame_text(&gpr, "[data-slide-canvas] h1", "Two")?;
            ensure_surface_unobscured(&guest, "present")?;
            gpr.click_selector("[data-prev-slide]")?;
            wait_frame_text(&gpr, "[data-slide-canvas] h1", "One")?;
            wait_frame_visible(&gpr, "[data-follow-host]")?;
            gpr.click_selector("[data-follow-host]")?;
            wait_frame_text(&gpr, "[data-slide-canvas] h1", "Two")?;

            // Guest asks to speak (`to_owner` allowed for guests) -> Host clicks Allow -> under Round 2
            // hardening (`ws_channels.rs`: `read_only: guest`), anonymous guests remain strictly read-only
            // (`Following`) and cannot be escalated to channel writers; then private ACL revokes guest.
            gpr.click_selector("[data-ask-speak]")?;
            hpr.click_selector("[data-toggle-people]")?;
            wait_frame_text(&hpr, "[data-requests-list]", "guest")?;
            click_in_frame_text(&host, &hpr, "[data-requests-list] button", "Allow", false)?;
            hpr.wait_for(
                READY,
                POLL,
                r#"!(document.querySelector('[data-requests-list]')?.innerText || '').includes('guest')"#,
            )?;
            thread::sleep(Duration::from_millis(300));
            wait_frame_text(&gpr, "[data-role-badge]", &format!("Following {live_user}"))?;
            exec_cmd_ok(&host, &["/usr/bin/present", "access", &stem, "private"], ExecOpts::default())?;
            wait_frame_visible(&gpr, "[data-ended-banner]")?;
            wait_frame_text(&gpr, "[data-ended-text]", "revoked")?;
            exec_cmd_ok(&host, &["/usr/bin/present", "stop", &stem], ExecOpts::default())?;
            wait_frame_visible(&hpr, "[data-ended-banner]")?;
            close_surface(&host, "present")?;
            close_surface(&guest, "present")?;
            let _ = close_preview(&host);

            // Large (>70 KiB) 2-page PDF staged in `/srv/present` -> `/mnt/public` strict EROFS!
            let pdf_room = format!("pdf-{suffix}");
            let pdf_bytes = minimal_pdf(2, 70_000);
            ensure(pdf_bytes.len() > 64 * 1024, "PDF fixture must exceed 64 KiB")?;
            page_put(&host, &format!("/root/{pdf_room}.pdf"), &pdf_bytes, 0o644, true, false)?;
            run_terminal(&host, &format!("present ~/{pdf_room}.pdf"), true)?;
            let hpr = present_frame(&host)?;
            wait_frame_text(&hpr, "[data-room-badge]", &format!("Room: {pdf_room}"))?;
            wait_frame_text(&hpr, "[data-slide-counter]", "1 / 2")?;
            wait_frame_visible(&hpr, "[data-pdf-canvas]")?;

            run_terminal(&guest, &format!("present join {pdf_room}"), true)?;
            let gpr = present_frame(&guest)?;
            wait_frame_text(&gpr, "[data-slide-counter]", "1 / 2")?;
            wait_frame_visible(&gpr, "[data-pdf-canvas]")?;
            let pub_pdf = format!("/mnt/public/present/{pdf_room}/deck.pdf");
            exec_cmd_ok(&guest, &["/usr/bin/stat", &pub_pdf], ExecOpts::default())?;
            ensure(
                page_errno(&guest, json!({"unlink": {"path": pub_pdf}}), false)?.as_deref() == Some("EROFS")
                    && page_errno(&guest, json!({"mkdir": {"path": "/mnt/public/ro-dir", "mode": 0o755}}), false)?.as_deref() == Some("EROFS"),
                "/mnt/public did not enforce EROFS",
            )?;
            hpr.click_selector("[data-stop-room]")?;
            wait_frame_visible(&gpr, "[data-ended-banner]")?;

            no_exceptions(&host)?;
            no_exceptions(&guest)
        })();
        let _ = api_delete_cloudfs_claim(&mut reg_api, &live_claim);
        drop(host_ctx);
        drop(guest_ctx);
        live_outcome?;
    }

    let _ = Path::new(&base);
    let _ = PRESENT_IFRAME;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suites_lists_all_four_gui_suites() {
        let list = suites();
        let names: Vec<_> = list.iter().map(|s| s.name).collect();
        assert_eq!(
            names,
            vec![
                "gui-files-editor",
                "gui-previews-security",
                "gui-settings-targets",
                "gui-mobile-ux-seat",
            ]
        );
    }

    #[test]
    fn fixtures_build_valid_headers() {
        let z = zip_of(&[("a.txt", b"hello")]);
        assert_eq!(&z[..4], b"PK\x03\x04");
        assert!(z.windows(4).any(|w| w == b"PK\x05\x06"));

        let t = tar_of(&[("docs/a.txt", b"alpha")]);
        assert_eq!(t.len() % 512, 0);
        assert_eq!(&t[257..263], b"ustar\0");

        let gz = gzip_store(&t);
        assert_eq!(&gz[..3], &[0x1f, 0x8b, 0x08]);

        let pdf = minimal_pdf(2, 70_000);
        assert!(pdf.starts_with(b"%PDF-1.4\n"));
        assert!(pdf.len() > 70_000);
        assert!(pdf.ends_with(b"%%EOF\n"));

        let wav = minimal_wav();
        assert_eq!(&wav[..4], b"RIFF");
        assert_eq!(&wav[8..12], b"WAVE");

        let png = pixel_png();
        assert_eq!(&png[..8], &[0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);

        let w1 = build_wasi_write_wasm();
        assert_eq!(&w1[..8], b"\x00asm\x01\x00\x00\x00");
        assert!(w1.windows(b"CLICKED_WASM\n".len()).any(|w| w == b"CLICKED_WASM\n"));

        let w2 = build_wasi_echo_wasm();
        assert_eq!(&w2[..8], b"\x00asm\x01\x00\x00\x00");
        assert!(w2.windows(b"fd_read".len()).any(|w| w == b"fd_read"));
        assert!(w2.windows(b"fd_write".len()).any(|w| w == b"fd_write"));
    }
}
