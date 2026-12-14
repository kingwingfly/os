//! Live Chromium CDP E2E suite for the built-in System Monitor (`/usr/bin/sysmon`, suite
//! `gui-sysmon`).
//!
//! Covers all 6 end-to-end scenarios against a live booted OS + `varlinkd.service`:
//! 1. Applications launcher open (`open_app(page, "sysmon")`), opaque sandboxed iframe, and
//!    single-instance PID reuse via `sysmon --tab services` in Terminal.
//! 2. Overview tab: live active boot slot, attempt ID, trust epoch, honest `Software Vault`
//!    (`has_tpm2 === false`), and `SoftRebootCheck` inline result.
//! 3. Services tab: filter `varlinkd.service` (active + non-zero PID), root lifecycle controls
//!    enabled + live action toast, and unprivileged `homed` user session showing `Read-only`
//!    banner + `aria-disabled="true"` action buttons with `.os-tooltip-portal` hover tooltip.
//! 4. Extensions & Updates + Storage & Homes tabs: `sysext`/`confext` cards, A/B boot slots,
//!    Check for Updates graceful result, `Repart.List` + `Inspect`, and `Home.List` +
//!    self-inspect vs cross-user tooltip gating.
//! 5. API / Varlink tab: `8/8 online`, View OpenAPI 3.1.0 (valid JSON with `"openapi": "3.1.0"`
//!    and `/v1/io.systemd.Boot/GetStatus` + `x-varlink-authz`), and one-click Copy OpenAPI 3.1.0
//!    (toast + live seat clipboard verification).
//! 6. Keyboard WAI-ARIA `ArrowDown`/`Home`/`End` roving-tabindex tab navigation and clean window
//!    close (`0` `/usr/bin/sysmon` PIDs remaining, `no_exceptions`).

use super::common::{
    ExecOpts, POLL, READY, SYSMON_IFRAME, SuiteContext, exec_cmd, exec_cmd_ok, no_exceptions,
    open_app, page_call, provision_homed_user, run_terminal, sysmon_frame, terminal_frame,
    unique_suffix, wait_for_desktop_ready,
};
use super::suites::Suite;
use crate::cdp::{CdpError, OpaqueFrame, Page, Result};
use serde_json::{Value, json};
use std::fmt;
use std::thread;
use std::time::{Duration, Instant};

const SYSTEMD_VARLINK_INTERFACES: &[&str] = &[
    "io.systemd.Manager",
    "io.systemd.Boot",
    "io.systemd.SysUpdate",
    "io.systemd.Sysext",
    "io.systemd.Confext",
    "io.systemd.Home",
    "io.systemd.Credentials",
    "io.systemd.Repart",
];

const S_IFMT: u64 = 0o170000;
const S_IFSOCK: u64 = 0o140000;

pub fn suites() -> Vec<Suite> {
    vec![Suite {
        name: "gui-sysmon",
        run: gui_sysmon,
    }]
}

fn fail(msg: impl Into<String>) -> CdpError {
    CdpError::Message(msg.into())
}

fn ensure(cond: bool, msg: impl Into<String>) -> Result<()> {
    if cond { Ok(()) } else { Err(fail(msg)) }
}

fn ensure_eq<T, U>(got: T, want: U, label: &str) -> Result<()>
where
    T: PartialEq<U> + fmt::Debug,
    U: fmt::Debug,
{
    if got == want {
        Ok(())
    } else {
        Err(fail(format!("{label}: got {got:?}, want {want:?}")))
    }
}

fn parse_json(raw: &str, label: &str) -> Result<Value> {
    serde_json::from_str(raw.trim())
        .map_err(|e| fail(format!("{label}: invalid JSON ({e}): {raw:?}")))
}

fn poll_until<T>(
    timeout: Duration,
    interval: Duration,
    label: &str,
    mut check: impl FnMut() -> Result<Option<T>>,
) -> Result<T> {
    let deadline = Instant::now() + timeout;
    let mut last_err: Option<String> = None;
    loop {
        match check() {
            Ok(Some(val)) => return Ok(val),
            Ok(None) => {}
            Err(err) => last_err = Some(err.to_string()),
        }
        if Instant::now() >= deadline {
            return Err(fail(match last_err {
                Some(err) => format!("timed out waiting for {label}: last error: {err}"),
                None => format!("timed out waiting for {label}"),
            }));
        }
        thread::sleep(interval);
    }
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

fn frame_text(frame: &OpaqueFrame<'_>, selector: &str) -> Result<String> {
    let val = frame.evaluate(&format!(
        "(() => {{ const e = document.querySelector({sel}); return e ? (e.innerText || e.textContent || '') : ''; }})()",
        sel = json!(selector)
    ))?;
    Ok(val.as_str().unwrap_or_default().trim().to_owned())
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

fn focus_surface(page: &Page<'_>, app_id: &str) -> Result<()> {
    let label = match app_id {
        "terminal" => "Terminal",
        "files" => "Files",
        "sysmon" => "System Monitor",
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
            return {{
                exists: Boolean(s),
                focused: s?.dataset.focused === 'true',
                hidden: Boolean(s?.hidden),
                dockExists: Boolean(d),
                dockPressed: d?.getAttribute('aria-pressed') ?? null,
                titleTopmost,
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
            if dock_exists {
                let _ = page.click_selector(&dock_sel);
            }
        } else if title_topmost {
            let _ = page.click_selector(&title_sel);
        } else if attempt.is_multiple_of(2) {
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

fn wait_for_varlinkd_ready(page: &Page<'_>) -> Result<u64> {
    let pid = poll_until(READY, POLL, "varlinkd.service active", || {
        let res = exec_cmd(
            page,
            &["service", "--json", "status", "varlinkd.service"],
            ExecOpts::default(),
        )?;
        if res.status != 0 {
            return Ok(None);
        }
        let doc = parse_json(&res.stdout, "service --json status varlinkd.service")?;
        let state = doc["unit"]["state"]
            .as_str()
            .or_else(|| doc["state"].as_str())
            .unwrap_or("");
        let pid = doc["unit"]["pid"]
            .as_u64()
            .or_else(|| doc["pid"].as_u64())
            .unwrap_or(0);
        if state == "active" && pid > 0 {
            Ok(Some(pid))
        } else {
            Ok(None)
        }
    })?;

    poll_until(READY, POLL, "all 8 /run/systemd/io.systemd.* sockets", || {
        for iface in SYSTEMD_VARLINK_INTERFACES {
            let sock_path = format!("/run/systemd/{iface}");
            let st = match page_call(page, json!({ "stat": { "path": sock_path } }), false) {
                Ok(v) => v,
                Err(_) => return Ok(None),
            };
            let mode = st["mode"].as_u64().unwrap_or(0);
            if (mode & S_IFMT) != S_IFSOCK {
                return Err(fail(format!(
                    "{sock_path} is not a Unix socket (mode={mode:#o})"
                )));
            }
        }
        Ok(Some(()))
    })?;
    Ok(pid)
}

fn select_sysmon_tab(frame: &OpaqueFrame<'_>, tab: &str) -> Result<()> {
    let tab_sel = format!(r#".sysmon-nav [role="tab"][data-tab="{tab}"]"#);
    let view_sel = format!(r#".sysmon-main > [role="tabpanel"][data-view="{tab}"]"#);
    wait_frame_visible(frame, &tab_sel)?;
    frame.click_selector(&tab_sel)?;
    frame.wait_for(
        READY,
        POLL,
        &format!(
            r#"(() => {{
                const app = document.querySelector('#sysmon-app');
                const btn = document.querySelector({tab_sel});
                const panel = document.querySelector({view_sel});
                return app?.dataset.activeTab === {tab}
                    && btn?.getAttribute('aria-selected') === 'true'
                    && Boolean(panel?.checkVisibility({{checkVisibilityCSS:true, checkOpacity:true}}));
            }})()"#,
            tab_sel = json!(tab_sel),
            view_sel = json!(view_sel),
            tab = json!(tab),
        ),
    )
}

fn fill_search_input(page: &Page<'_>, frame: &OpaqueFrame<'_>, selector: &str, text: &str) -> Result<()> {
    wait_frame_visible(frame, selector)?;
    frame.click_selector(selector)?;
    frame.evaluate(&format!(
        "(() => {{ const e = document.querySelector({sel}); e.focus(); e.select(); }})()",
        sel = json!(selector),
    ))?;
    page.press_key("Backspace", "Backspace", 8)?;
    if !text.is_empty() {
        page.insert_text(text)?;
    }
    frame.wait_for(
        READY,
        POLL,
        &format!(
            "document.querySelector({sel})?.value === {text}",
            sel = json!(selector),
            text = json!(text),
        ),
    )
}

fn hover_and_verify_tooltip(
    page: &Page<'_>,
    frame: &OpaqueFrame<'_>,
    trigger_selector: &str,
    any_expected_substrings: &[&str],
    label: &str,
) -> Result<String> {
    wait_frame_visible(frame, trigger_selector)?;
    let expected_attr = frame
        .evaluate_async(&format!(
            r#"(async () => {{
                const e = document.querySelector({sel});
                if (!e) return '';
                e.scrollIntoView({{block:'center', inline:'nearest', behavior:'instant'}});
                await new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)));
                return e.getAttribute('data-tooltip') || '';
            }})()"#,
            sel = json!(trigger_selector),
        ))?
        .as_str()
        .unwrap_or_default()
        .trim()
        .to_owned();
    ensure(
        !expected_attr.is_empty(),
        format!("{label}: missing data-tooltip on {trigger_selector}"),
    )?;

    // Move cursor off the trigger first so `hover_selector` crosses into the trigger and
    // reliably fires `pointerenter` even if `scrollIntoView` moved it under the prior pointer.
    let _ = page.move_mouse(4.0, 4.0);
    frame.hover_selector(trigger_selector)?;
    frame.wait_for(
        READY,
        POLL,
        &format!(
            r#"(() => {{
                const tip = document.querySelector('.os-tooltip-portal.is-visible');
                const trigger = document.querySelector({sel});
                if (!tip || !trigger) return false;
                const txt = (tip.textContent || '').trim();
                const described = (trigger.getAttribute('aria-describedby') || '')
                    .split(/\s+/)
                    .includes(tip.id);
                return txt.length > 0 && txt === {expected} && (!tip.id || described);
            }})()"#,
            sel = json!(trigger_selector),
            expected = json!(expected_attr),
        ),
    )?;
    let tip_text = frame_text(frame, ".os-tooltip-portal.is-visible")?;
    let lower = tip_text.to_ascii_lowercase();
    ensure(
        any_expected_substrings
            .iter()
            .any(|needle| lower.contains(&needle.to_ascii_lowercase())),
        format!(
            "{label}: tooltip text {tip_text:?} did not contain any of {any_expected_substrings:?}"
        ),
    )?;
    Ok(tip_text)
}

fn dismiss_visible_toasts(frame: &OpaqueFrame<'_>) {
    let _ = frame.evaluate(
        "(() => { for (const b of document.querySelectorAll('[data-toast-close]')) b.click(); })()",
    );
}

fn gui_sysmon(ctx: &SuiteContext<'_>) -> Result<()> {
    let (page, url) = (ctx.page, ctx.base_url);
    let sudo = ExecOpts {
        sudo: true,
        ..ExecOpts::default()
    };
    let suffix = unique_suffix();

    ctx.context
        .grant_permissions(Some(url), &["clipboard-read", "clipboard-write"])?;
    page.set_viewport(1280, 800, false, 1.0)?;
    page.navigate(&format!("{url}/"))?;
    wait_for_desktop_ready(page)?;
    let varlinkd_pid = wait_for_varlinkd_ready(page)?;

    // Capture live ground-truth Boot & Security state from varlinkd for Overview/Updates checks.
    let boot_status_raw = exec_cmd_ok(
        page,
        &[
            "varlinkctl",
            "call",
            "/run/systemd/io.systemd.Boot",
            "io.systemd.Boot.GetStatus",
            "{}",
        ],
        sudo.clone(),
    )?
    .stdout;
    let boot_status = parse_json(&boot_status_raw, "io.systemd.Boot.GetStatus")?;
    let active_entry_id = boot_status["status"]["active_entry_id"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| fail(format!("missing status.active_entry_id: {boot_status}")))?
        .to_owned();
    let active_attempt_id = boot_status["status"]["active_attempt_id"]
        .as_u64()
        .filter(|&id| id >= 1)
        .ok_or_else(|| fail(format!("expected active_attempt_id >= 1: {boot_status}")))?;

    let sec_state_raw = exec_cmd_ok(
        page,
        &[
            "varlinkctl",
            "call",
            "/run/systemd/io.systemd.Boot",
            "io.systemd.Boot.GetSecurityState",
            "{}",
        ],
        sudo.clone(),
    )?
    .stdout;
    let sec_state = parse_json(&sec_state_raw, "io.systemd.Boot.GetSecurityState")?;
    let trust_epoch = sec_state["security_state"]["trust_epoch"]
        .as_u64()
        .ok_or_else(|| fail(format!("missing numeric trust_epoch: {sec_state}")))?;

    // Provision two unprivileged `homed` users while root so Scenarios 3 & 4 can exercise both
    // non-root Read-only service gating AND Home.Inspect self-access vs cross-user gating.
    let signer_key = format!("/var/tmp/sysmon-homed-signer-{suffix}.key");
    let alice_user = "sysmonalice";
    let bob_user = "sysmonbob";
    let alice_pass = format!("SysmonAlice-{suffix}-41!");
    let bob_pass = format!("SysmonBob-{suffix}-42!");
    provision_homed_user(page, &signer_key, alice_user, &alice_pass, Some(60011), &[])?;
    provision_homed_user(page, &signer_key, bob_user, &bob_pass, Some(60012), &[])?;

    // -----------------------------------------------------------------------
    // 1. Launcher Open + Single-Instance PID Reuse (`sysmon --tab services`)
    // -----------------------------------------------------------------------
    open_app(page, "sysmon")?;
    let sandbox = page.evaluate(&format!(
        "document.querySelector({sel})?.getAttribute('sandbox')",
        sel = json!(SYSMON_IFRAME),
    ))?;
    ensure_eq(
        sandbox.as_str(),
        Some("allow-scripts"),
        "System Monitor iframe sandbox",
    )?;
    let sf = sysmon_frame(page)?;
    ensure_eq(
        sf.evaluate("window.origin")?.as_str(),
        Some("null"),
        "System Monitor opaque document origin",
    )?;

    sf.wait_for(
        READY,
        POLL,
        r#"(() => {
            const app = document.querySelector('#sysmon-app');
            return app?.dataset.ready === '1'
                && app.dataset.varlinkOnline === '8'
                && app.dataset.varlinkTotal === '8';
        })()"#,
    )?;
    let root_meta = sf.evaluate(
        r#"(() => {
            const app = document.querySelector('#sysmon-app');
            return {
                ready: app?.dataset.ready ?? null,
                online: app?.dataset.varlinkOnline ?? null,
                total: app?.dataset.varlinkTotal ?? null,
                isRoot: app?.dataset.isRoot ?? null,
                uid: app?.dataset.callerUid ?? null,
                tab: app?.dataset.activeTab ?? null,
            };
        })()"#,
    )?;
    ensure_eq(root_meta["ready"].as_str(), Some("1"), "sysmon data-ready")?;
    ensure_eq(root_meta["online"].as_str(), Some("8"), "sysmon varlink online")?;
    ensure_eq(root_meta["total"].as_str(), Some("8"), "sysmon varlink total")?;
    ensure_eq(root_meta["isRoot"].as_str(), Some("1"), "sysmon root session")?;
    ensure_eq(root_meta["uid"].as_str(), Some("0"), "sysmon root uid")?;

    let initial_pids = find_process_pids(page, "sysmon")?;
    ensure_eq(
        initial_pids.len(),
        1,
        "expected exactly 1 /usr/bin/sysmon PID after launcher open",
    )?;
    let initial_pid = initial_pids[0];

    // Run `sysmon --tab services` in Terminal -> must reuse exact same PID & switch tab to Services.
    run_terminal_focused(page, "sysmon --tab services", true)?;
    sf.wait_for(
        READY,
        POLL,
        r#"(() => {
            const app = document.querySelector('#sysmon-app');
            const tab = document.querySelector('.sysmon-nav [role="tab"][data-tab="services"]');
            const panel = document.querySelector('.sysmon-main > [role="tabpanel"][data-view="services"]');
            return app?.dataset.activeTab === 'services'
                && tab?.getAttribute('aria-selected') === 'true'
                && Boolean(panel?.checkVisibility({checkVisibilityCSS:true, checkOpacity:true}));
        })()"#,
    )?;
    page.wait_for(
        READY,
        POLL,
        r#"document.querySelector('.surface[data-app-id="sysmon"]')?.dataset.focused === 'true'"#,
    )?;
    let reused_pids = find_process_pids(page, "sysmon")?;
    ensure_eq(
        reused_pids,
        vec![initial_pid],
        "sysmon --tab services must reuse running single-instance PID",
    )?;

    // -----------------------------------------------------------------------
    // 2. Overview Tab (Live Varlink + Honest Software Vault + Soft-Reboot Check)
    // -----------------------------------------------------------------------
    select_sysmon_tab(&sf, "overview")?;
    let overview_info = sf.evaluate(
        r#"(() => ({
            health: document.querySelector('[data-health-pill]')?.dataset.health ?? null,
            bootSlot: (document.querySelector('[data-boot-slot-badge]')?.textContent || '').trim(),
            bootSub: (document.querySelector('[data-kpi-boot-sub]')?.textContent || '').trim(),
            epochVal: (document.querySelector('[data-kpi-epoch-val]')?.textContent || '').trim(),
            hwText: (document.querySelector('[data-kpi-hardware-val]')?.textContent || '').trim(),
            hasTpm2: document.querySelector('[data-kpi-hardware-val]')?.dataset.hasTpm2 ?? null,
            overviewText: (document.querySelector('[data-view="overview"]')?.innerText || '').trim(),
        }))()"#,
    )?;
    ensure(
        matches!(
            overview_info["health"].as_str(),
            Some("healthy" | "degraded")
        ),
        format!("unexpected overview health state: {overview_info}"),
    )?;
    let boot_slot_text = overview_info["bootSlot"].as_str().unwrap_or_default();
    let overview_text = overview_info["overviewText"].as_str().unwrap_or_default();
    ensure(
        boot_slot_text.contains(&active_entry_id) || overview_text.contains(&active_entry_id),
        format!(
            "Overview tab missing active boot slot {active_entry_id:?}: {overview_info}"
        ),
    )?;
    let expected_attempt = format!("Attempt #{active_attempt_id}");
    ensure(
        overview_info["bootSub"]
            .as_str()
            .is_some_and(|s| s.contains(&expected_attempt)),
        format!("Overview missing {expected_attempt:?}: {overview_info}"),
    )?;
    let expected_epoch = format!("Epoch {trust_epoch}");
    ensure(
        overview_info["epochVal"]
            .as_str()
            .is_some_and(|s| s.contains(&expected_epoch)),
        format!("Overview missing {expected_epoch:?}: {overview_info}"),
    )?;
    ensure_eq(
        overview_info["hasTpm2"].as_str(),
        Some("false"),
        "Overview honest browser has_tpm2 === false",
    )?;
    ensure(
        overview_info["hwText"]
            .as_str()
            .is_some_and(|s| s.contains("Software Vault")),
        format!("Overview must display honest 'Software Vault': {overview_info}"),
    )?;

    // Click Check Soft-Reboot Eligibility -> verify inline result renders cleanly.
    wait_frame_visible(&sf, "[data-soft-reboot-check]")?;
    sf.click_selector("[data-soft-reboot-check]")?;
    sf.wait_for(
        READY,
        POLL,
        r#"(() => {
            const box = document.querySelector('[data-soft-reboot-result]');
            const badge = document.querySelector('[data-soft-reboot-badge]');
            return Boolean(box?.checkVisibility({checkVisibilityCSS:true, checkOpacity:true}))
                && (badge?.dataset.eligible === 'true' || badge?.dataset.eligible === 'false');
        })()"#,
    )?;

    // -----------------------------------------------------------------------
    // 3. Services Tab (Root Controls + Switch to Unprivileged `homed` User)
    // -----------------------------------------------------------------------
    select_sysmon_tab(&sf, "services")?;
    wait_frame_hidden(&sf, "[data-readonly-banner]")?;

    fill_search_input(page, &sf, "input[data-services-search]", "varlinkd.service")?;
    wait_frame_visible(&sf, r#"[data-unit-row="varlinkd.service"]"#)?;
    let varlink_row = sf.evaluate(
        r#"(() => {
            const row = document.querySelector('[data-unit-row="varlinkd.service"]');
            if (!row) return null;
            const actions = ['start', 'stop', 'restart', 'reload'].map(a => {
                const b = row.querySelector(`button[data-unit-action="${a}"][data-unit-name="varlinkd.service"]`);
                return {
                    action: a,
                    exists: Boolean(b),
                    ariaDisabled: b?.getAttribute('aria-disabled') ?? null,
                };
            });
            return {
                state: row.dataset.unitState ?? null,
                pill: (row.querySelector('[data-unit-state-pill]')?.textContent || '').trim(),
                pid: (row.querySelector('[data-unit-pid]')?.textContent || '').trim(),
                actions,
            };
        })()"#,
    )?;
    ensure_eq(
        varlink_row["state"].as_str(),
        Some("active"),
        "varlinkd.service row state",
    )?;
    ensure(
        varlink_row["pid"]
            .as_str()
            .is_some_and(|p| p.contains(&varlinkd_pid.to_string())),
        format!(
            "varlinkd.service row PID did not match live pid {varlinkd_pid}: {varlink_row}"
        ),
    )?;
    for act in varlink_row["actions"]
        .as_array()
        .into_iter()
        .flatten()
    {
        let action_name = act["action"].as_str().unwrap_or_default();
        ensure_eq(
            act["exists"].as_bool(),
            Some(true),
            "root varlinkd action button exists",
        )?;
        // `varlinkd.service` is already active, so `stop`, `restart`, and `reload` MUST be enabled
        // for root (while `start` may be contextually disabled on an already-running unit).
        if matches!(action_name, "stop" | "restart" | "reload") {
            ensure(
                act["ariaDisabled"].as_str() != Some("true"),
                format!("root varlinkd '{action_name}' button should not be aria-disabled: {act}"),
            )?;
        }
    }

    // Trigger a safe root lifecycle action on `netd.service` (restart if active, else start) and
    // verify live toast + active state with non-zero PID.
    fill_search_input(page, &sf, "input[data-services-search]", "netd.service")?;
    wait_frame_visible(&sf, r#"[data-unit-row="netd.service"]"#)?;
    dismiss_visible_toasts(&sf);
    let netd_state = sf
        .evaluate(r#"document.querySelector('[data-unit-row="netd.service"]')?.dataset.unitState || ''"#)?
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let netd_action = if netd_state == "active" {
        "restart"
    } else {
        "start"
    };
    let netd_btn_sel = format!(
        r#"button[data-unit-action="{netd_action}"][data-unit-name="netd.service"]"#
    );
    sf.click_selector(&netd_btn_sel)?;
    sf.wait_for(
        READY,
        POLL,
        r#"(() => {
            const toasts = [...document.querySelectorAll('[data-toast]')];
            return toasts.some(t => !t.hidden
                && t.dataset.toastLevel === 'success'
                && (t.textContent || '').includes('netd.service'));
        })()"#,
    )?;
    sf.wait_for(
        READY,
        POLL,
        r#"(() => {
            const row = document.querySelector('[data-unit-row="netd.service"]');
            if (!row || row.dataset.unitState !== 'active') return false;
            const pidNum = Number((row.querySelector('[data-unit-pid]')?.textContent || '').replace(/[^0-9]/g, ''));
            return Number.isFinite(pidNum) && pidNum > 0;
        })()"#,
    )?;

    // Switch desktop session to unprivileged `homed` user (`sysmonalice`, uid 60011).
    page.evaluate_async(&format!(
        "window.osDesktop.switchLocalUser({}, {})",
        json!(alice_user),
        json!(alice_pass)
    ))?;
    wait_for_desktop_ready(page)?;

    open_app(page, "sysmon")?;
    let sf = sysmon_frame(page)?;
    sf.wait_for(
        READY,
        POLL,
        r#"(() => {
            const app = document.querySelector('#sysmon-app');
            return app?.dataset.ready === '1'
                && app.dataset.isRoot === '0'
                && app.dataset.callerUid === '60011';
        })()"#,
    )?;
    let caller_pill = frame_text(&sf, "[data-caller-pill]")?;
    ensure(
        caller_pill.contains(alice_user)
            && caller_pill.to_ascii_lowercase().contains("read-only"),
        format!("expected unprivileged caller pill for {alice_user} (Read-only), got {caller_pill:?}"),
    )?;

    // Overview still populates cleanly for unprivileged users (`LocalRule::AnyUid`).
    ensure_eq(
        sf.evaluate(r#"document.querySelector('[data-kpi-hardware-val]')?.dataset.hasTpm2 ?? null"#)?
            .as_str(),
        Some("false"),
        "unprivileged Overview honest has_tpm2",
    )?;

    // Services tab shows Read-only notice + `aria-disabled="true"` buttons with `.os-tooltip-portal`.
    select_sysmon_tab(&sf, "services")?;
    wait_frame_visible(&sf, "[data-readonly-banner]")?;
    let readonly_text = frame_text(&sf, "[data-readonly-banner]")?;
    ensure(
        readonly_text.to_ascii_lowercase().contains("read-only")
            || readonly_text.to_ascii_lowercase().contains("administrator"),
        format!("unexpected non-root readonly banner text: {readonly_text:?}"),
    )?;

    fill_search_input(page, &sf, "input[data-services-search]", "varlinkd.service")?;
    wait_frame_visible(&sf, r#"[data-unit-row="varlinkd.service"]"#)?;
    let gated_info = sf.evaluate(
        r#"(() => {
            const row = document.querySelector('[data-unit-row="varlinkd.service"]');
            if (!row) return null;
            return {
                state: row.dataset.unitState ?? null,
                pid: (row.querySelector('[data-unit-pid]')?.textContent || '').trim(),
                buttons: ['start', 'stop', 'restart', 'reload'].map(a => {
                    const b = row.querySelector(`button[data-unit-action="${a}"][data-unit-name="varlinkd.service"]`);
                    return {
                        action: a,
                        exists: Boolean(b),
                        ariaDisabled: b?.getAttribute('aria-disabled') ?? null,
                        nativeDisabled: b?.disabled ?? null,
                        tooltip: b?.getAttribute('data-tooltip') ?? '',
                    };
                }),
            };
        })()"#,
    )?;
    ensure_eq(
        gated_info["state"].as_str(),
        Some("active"),
        "non-root varlinkd.service row state",
    )?;
    for btn in gated_info["buttons"]
        .as_array()
        .into_iter()
        .flatten()
    {
        ensure_eq(btn["exists"].as_bool(), Some(true), "gated button exists")?;
        ensure_eq(
            btn["ariaDisabled"].as_str(),
            Some("true"),
            "non-root service action must use aria-disabled='true'",
        )?;
        ensure_eq(
            btn["nativeDisabled"].as_bool(),
            Some(false),
            "non-root service action must NOT use native HTML disabled (keeps tooltip reachable)",
        )?;
        ensure(
            btn["tooltip"]
                .as_str()
                .is_some_and(|t| !t.trim().is_empty()),
            format!("non-root service action missing data-tooltip: {btn}"),
        )?;
    }

    hover_and_verify_tooltip(
        page,
        &sf,
        r#"button[data-unit-action="restart"][data-unit-name="varlinkd.service"]"#,
        &["uid 0", "administrator"],
        "non-root service Restart tooltip",
    )?;

    // -----------------------------------------------------------------------
    // 4. Extensions & Updates + Storage & Homes Tabs
    // -----------------------------------------------------------------------
    select_sysmon_tab(&sf, "updates")?;
    wait_frame_visible(&sf, "[data-sysext-card]")?;
    wait_frame_visible(&sf, "[data-confext-card]")?;
    ensure(
        !frame_text(&sf, "[data-sysext-status]")?.is_empty(),
        "sysext status card should render non-empty status",
    )?;
    ensure(
        !frame_text(&sf, "[data-confext-status]")?.is_empty(),
        "confext status card should render non-empty status",
    )?;
    wait_frame_visible(&sf, "[data-boot-slots-list]")?;
    let active_slot_sel = format!(
        "[data-boot-slots-list] [data-boot-slot={}]",
        json!(active_entry_id)
    );
    wait_frame_visible(&sf, &active_slot_sel)?;

    // Click Check for Updates -> must produce a graceful inline result (zero uncaught exceptions).
    wait_frame_visible(&sf, "[data-check-updates]")?;
    sf.click_selector("[data-check-updates]")?;
    sf.wait_for(
        READY,
        POLL,
        r#"(() => {
            const el = document.querySelector('[data-update-check-result]');
            return Boolean(el?.checkVisibility({checkVisibilityCSS:true, checkOpacity:true}))
                && (el.textContent || '').trim().length > 0;
        })()"#,
    )?;

    // Storage & Homes tab: `Repart.List` + `Inspect`, `Home.List` + self-inspect vs cross-user gate.
    select_sysmon_tab(&sf, "storage")?;
    wait_frame_visible(&sf, "[data-repart-list]")?;
    let first_volume = sf
        .evaluate(
            r#"(() => {
                const row = document.querySelector('[data-repart-list] [data-volume-row]');
                return row ? row.getAttribute('data-volume-row') : null;
            })()"#,
        )?
        .as_str()
        .map(str::to_owned);
    if let Some(vol) = first_volume {
        let inspect_btn = format!("button[data-inspect-volume={}]", json!(vol));
        let detail_sel = format!("[data-volume-detail={}]", json!(vol));
        wait_frame_visible(&sf, &inspect_btn)?;
        sf.click_selector(&inspect_btn)?;
        sf.wait_for(
            READY,
            POLL,
            &format!(
                r#"(() => {{
                    const d = document.querySelector({sel});
                    return Boolean(d?.checkVisibility({{checkVisibilityCSS:true, checkOpacity:true}}))
                        && Boolean(d.querySelector('dl.meta-grid'));
                }})()"#,
                sel = json!(detail_sel),
            ),
        )?;
    } else {
        return Err(fail("expected at least one Repart volume row in [data-repart-list]"));
    }

    wait_frame_visible(&sf, "[data-homes-list]")?;
    wait_frame_visible(&sf, &format!(r#"[data-home-row="{alice_user}"]"#))?;
    wait_frame_visible(&sf, &format!(r#"[data-home-row="{bob_user}"]"#))?;

    // Self-inspect (`sysmonalice`, uid 60011) is allowed and renders public HomeRecord metadata only.
    let self_inspect_btn = format!(r#"button[data-inspect-home="{alice_user}"]"#);
    let self_detail_sel = format!(r#"[data-home-detail="{alice_user}"]"#);
    ensure(
        sf.evaluate(&format!(
            "document.querySelector({sel})?.getAttribute('aria-disabled') !== 'true'",
            sel = json!(self_inspect_btn),
        ))?
        .as_bool()
            == Some(true),
        "self Home.Inspect button must be enabled for logged-in homed user",
    )?;
    sf.click_selector(&self_inspect_btn)?;
    sf.wait_for(
        READY,
        POLL,
        &format!(
            r#"(() => {{
                const d = document.querySelector({sel});
                return Boolean(d?.checkVisibility({{checkVisibilityCSS:true, checkOpacity:true}}))
                    && Boolean(d.querySelector('dl.meta-grid'));
            }})()"#,
            sel = json!(self_detail_sel),
        ),
    )?;
    let self_detail_text = frame_text(&sf, &self_detail_sel)?;
    ensure(
        self_detail_text.to_ascii_lowercase().contains("luks2"),
        format!("self Home.Inspect detail should show luks2 storage: {self_detail_text:?}"),
    )?;
    ensure(
        !self_detail_text.contains(&alice_pass) && !self_detail_text.contains("hashed_password"),
        format!("self Home.Inspect detail leaked sensitive field: {self_detail_text:?}"),
    )?;

    // Cross-user inspect (`sysmonbob`, uid 60012) is gated with `aria-disabled="true"` + tooltip!
    let other_inspect_btn = format!(r#"button[data-inspect-home="{bob_user}"]"#);
    let other_gate = sf.evaluate(&format!(
        r#"(() => {{
            const b = document.querySelector({sel});
            return {{
                exists: Boolean(b),
                ariaDisabled: b?.getAttribute('aria-disabled') ?? null,
                nativeDisabled: b?.disabled ?? null,
            }};
        }})()"#,
        sel = json!(other_inspect_btn),
    ))?;
    ensure_eq(other_gate["exists"].as_bool(), Some(true), "cross-user home inspect button exists")?;
    ensure_eq(
        other_gate["ariaDisabled"].as_str(),
        Some("true"),
        "cross-user Home.Inspect must set aria-disabled='true'",
    )?;
    ensure_eq(
        other_gate["nativeDisabled"].as_bool(),
        Some(false),
        "cross-user Home.Inspect must NOT use native disabled",
    )?;
    hover_and_verify_tooltip(
        page,
        &sf,
        &other_inspect_btn,
        &["root", "uid"],
        "cross-user Home.Inspect tooltip",
    )?;

    // -----------------------------------------------------------------------
    // 5. API / Varlink Tab (`8/8 online`, View OpenAPI 3.1.0, Copy OpenAPI 3.1.0)
    // -----------------------------------------------------------------------
    select_sysmon_tab(&sf, "api")?;
    wait_frame_visible(&sf, "[data-api-online-badge]")?;
    let online_badge = frame_text(&sf, "[data-api-online-badge]")?;
    ensure(
        online_badge.contains("8/8 online"),
        format!("expected '8/8 online' badge on API tab, got {online_badge:?}"),
    )?;

    for iface in SYSTEMD_VARLINK_INTERFACES {
        let sel = format!(r#"[data-api-interfaces] [data-api-iface="{iface}"]"#);
        let ok = sf
            .evaluate(&format!(
                "document.querySelector({sel})?.dataset.online === 'true'",
                sel = json!(sel),
            ))?
            .as_bool()
            .unwrap_or(false);
        ensure(ok, format!("API tab missing online interface {iface}"))?;
    }

    // View OpenAPI 3.1.0 -> verify valid JSON with `"openapi": "3.1.0"` + `/v1/io.systemd.Boot/GetStatus`.
    wait_frame_visible(&sf, "[data-view-openapi]")?;
    sf.click_selector("[data-view-openapi]")?;
    sf.wait_for(
        READY,
        POLL,
        r#"(() => {
            const pre = document.querySelector('pre[data-api-schema-preview]');
            const code = document.querySelector('code[data-api-schema-code]');
            return Boolean(pre?.checkVisibility({checkVisibilityCSS:true, checkOpacity:true}))
                && pre.dataset.schemaFormat === 'openapi'
                && pre.dataset.schemaLoaded === '1'
                && (code?.textContent || '').trim().length > 0;
        })()"#,
    )?;
    let openapi_raw = sf
        .evaluate("document.querySelector('code[data-api-schema-code]')?.textContent || ''")?
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let openapi_doc = parse_json(&openapi_raw, "System Monitor View OpenAPI 3.1.0")?;
    ensure_eq(
        openapi_doc["openapi"].as_str(),
        Some("3.1.0"),
        "View OpenAPI version",
    )?;
    ensure(
        openapi_doc["paths"]["/v1/io.systemd.Boot/GetStatus"].is_object(),
        "View OpenAPI missing /v1/io.systemd.Boot/GetStatus path",
    )?;
    ensure(
        openapi_doc["paths"]["/v1/io.systemd.Boot/GetStatus"]["post"]["x-varlink-authz"]
            .is_object(),
        "View OpenAPI missing x-varlink-authz extension on Boot.GetStatus",
    )?;

    // Copy OpenAPI 3.1.0 -> verify toast confirmation AND live seat clipboard contents.
    dismiss_visible_toasts(&sf);
    wait_frame_visible(&sf, "[data-copy-openapi]")?;
    sf.click_selector("[data-copy-openapi]")?;
    sf.wait_for(
        READY,
        POLL,
        r#"(() => {
            const toasts = [...document.querySelectorAll('[data-toast]')];
            return toasts.some(t => !t.hidden
                && t.dataset.toastLevel === 'success'
                && /copied|openapi/i.test(t.textContent || ''));
        })()"#,
    )?;
    page.wait_for(
        READY,
        POLL,
        r#"navigator.clipboard.readText().then(t => t.includes('"openapi"') && t.includes('/v1/io.systemd.Boot/GetStatus'))"#,
    )?;
    let copied_raw = page
        .evaluate_async("navigator.clipboard.readText()")?
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let copied_doc = parse_json(&copied_raw, "Copied OpenAPI 3.1.0 clipboard JSON")?;
    ensure_eq(
        copied_doc["openapi"].as_str(),
        Some("3.1.0"),
        "Copied OpenAPI clipboard version",
    )?;
    ensure(
        copied_doc["paths"]["/v1/io.systemd.Boot/GetStatus"].is_object(),
        "Copied OpenAPI clipboard missing /v1/io.systemd.Boot/GetStatus",
    )?;

    // -----------------------------------------------------------------------
    // 6. Keyboard WAI-ARIA ArrowDown / End / Home Navigation + Clean Close
    // -----------------------------------------------------------------------
    select_sysmon_tab(&sf, "overview")?;
    sf.wait_for(
        READY,
        POLL,
        r#"document.activeElement?.getAttribute?.('data-tab') === 'overview'"#,
    )?;

    // ArrowDown: overview -> services
    page.press_key("ArrowDown", "ArrowDown", 40)?;
    sf.wait_for(
        READY,
        POLL,
        r#"(() => {
            const app = document.querySelector('#sysmon-app');
            const ov = document.querySelector('.sysmon-nav [role="tab"][data-tab="overview"]');
            const sv = document.querySelector('.sysmon-nav [role="tab"][data-tab="services"]');
            const panel = document.querySelector('.sysmon-main > [role="tabpanel"][data-view="services"]');
            return app?.dataset.activeTab === 'services'
                && document.activeElement === sv
                && sv?.getAttribute('aria-selected') === 'true'
                && sv?.getAttribute('tabindex') === '0'
                && ov?.getAttribute('tabindex') === '-1'
                && Boolean(panel?.checkVisibility({checkVisibilityCSS:true, checkOpacity:true}));
        })()"#,
    )?;

    // End: services -> api (last tab)
    page.press_key("End", "End", 35)?;
    sf.wait_for(
        READY,
        POLL,
        r#"(() => {
            const app = document.querySelector('#sysmon-app');
            const apiTab = document.querySelector('.sysmon-nav [role="tab"][data-tab="api"]');
            const panel = document.querySelector('.sysmon-main > [role="tabpanel"][data-view="api"]');
            return app?.dataset.activeTab === 'api'
                && document.activeElement === apiTab
                && apiTab?.getAttribute('aria-selected') === 'true'
                && apiTab?.getAttribute('tabindex') === '0'
                && Boolean(panel?.checkVisibility({checkVisibilityCSS:true, checkOpacity:true}));
        })()"#,
    )?;

    // Home: api -> overview (first tab)
    page.press_key("Home", "Home", 36)?;
    sf.wait_for(
        READY,
        POLL,
        r#"(() => {
            const app = document.querySelector('#sysmon-app');
            const ov = document.querySelector('.sysmon-nav [role="tab"][data-tab="overview"]');
            const panel = document.querySelector('.sysmon-main > [role="tabpanel"][data-view="overview"]');
            return app?.dataset.activeTab === 'overview'
                && document.activeElement === ov
                && ov?.getAttribute('aria-selected') === 'true'
                && ov?.getAttribute('tabindex') === '0'
                && Boolean(panel?.checkVisibility({checkVisibilityCSS:true, checkOpacity:true}));
        })()"#,
    )?;

    // Clean window close -> `.surface[data-app-id="sysmon"]` unmaps and 0 `/usr/bin/sysmon` PIDs left.
    page.click_selector(
        r#".surface[data-app-id="sysmon"] > .titlebar button[aria-label="Close"]"#,
    )?;
    wait_hidden(page, r#".surface[data-app-id="sysmon"]"#)?;
    poll_until(READY, POLL, "0 /usr/bin/sysmon PIDs after close", || {
        let pids = find_process_pids(page, "sysmon")?;
        Ok(pids.is_empty().then_some(()))
    })?;

    no_exceptions(page)
}
