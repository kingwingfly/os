use super::SuiteContext;
use crate::cdp::{CdpError, OpaqueFrame, Page, Result};
use serde_json::{Value, json};
use std::time::{Duration, Instant};

#[derive(Clone, Copy)]
pub(super) struct Suite {
    pub name: &'static str,
    pub run: fn(&SuiteContext<'_>) -> Result<()>,
}

pub(super) const ALL: &[Suite] = &[
    Suite {
        name: "desktop-boot",
        run: desktop_boot,
    },
    Suite {
        name: "stage0-menu",
        run: stage0_menu,
    },
    Suite {
        name: "browser-conformance",
        run: browser_conformance,
    },
    Suite {
        name: "local-isolation",
        run: local_isolation,
    },
    Suite {
        name: "system-menu-lock",
        run: system_menu_lock,
    },
    Suite {
        name: "desktop-shell",
        run: desktop_shell,
    },
];

const READY: Duration = Duration::from_secs(60);
const POLL: Duration = Duration::from_millis(100);
const TERMINAL: &str = r#".surface[data-app-id="terminal"] iframe"#;
const FILES: &str = r#".surface[data-app-id="files"] iframe"#;
const IDLE: &str = "document.querySelector('#viewport')?.dataset.state === 'idle'";

fn visible(page: &Page<'_>, selector: &str) -> Result<()> {
    let predicate = format!(
        r#"(() => {{
        const e = document.querySelector({});
        if (!e?.checkVisibility({{checkVisibilityCSS:true, checkOpacity:true}})) return false;
        const r = e.getBoundingClientRect();
        return r.width > 0 && r.height > 0;
    }})()"#,
        json!(selector)
    );
    page.wait_for(READY, POLL, &predicate)
}

fn ready_terminal<'p>(page: &'p Page<'_>) -> Result<OpaqueFrame<'p>> {
    let terminal = page.opaque_frame(TERMINAL, READY)?;
    terminal.wait_for(READY, POLL, IDLE)?;
    Ok(terminal)
}

fn desktop_boot(ctx: &SuiteContext<'_>) -> Result<()> {
    let (page, url) = (ctx.page, ctx.base_url);
    page.navigate(&format!("{url}/"))?;
    page.wait_for(READY, POLL, "window.crossOriginIsolated === true")?;
    visible(page, "header.topbar")?;
    let terminal = ready_terminal(page)?;
    page.opaque_frame(FILES, READY)?.wait_for(
        READY,
        POLL,
        "document.querySelector('input.location')?.value.startsWith('/') === true",
    )?;

    let seq = terminal
        .evaluate("Number(document.querySelector('#viewport').dataset.promptSeq)")?
        .as_u64()
        .ok_or_else(|| CdpError::Message("Terminal has no numeric data-prompt-seq".into()))?;
    terminal.fill_input("#term-input", "echo ok")?;
    terminal.press_key("Enter", "Enter", 13)?;
    terminal.wait_for(
        READY,
        POLL,
        &format!("{IDLE} && Number(document.querySelector('#viewport').dataset.promptSeq) > {seq}"),
    )?;
    let screen = terminal.evaluate("document.querySelector('#screen').innerText")?;
    if !screen
        .as_str()
        .is_some_and(|s| s.lines().any(|line| line.trim() == "ok"))
    {
        return Err(CdpError::Message(format!(
            "echo ok did not produce an ok output line in the Terminal: {screen}"
        )));
    }

    // Verify /dev/{stdin,stdout,stderr} work in both osh and dash while preserving devtmpfs symlinks,
    // and verify canonical PTY Tab+Backspace recovery in interactive dash.
    let link_ls = command(page, &["ls", "-l", "/dev/stdout"])?;
    if link_ls["status"] != 0
        || !link_ls["stdout"]
            .as_str()
            .is_some_and(|s| s.contains("/dev/stdout -> /proc/self/fd/1"))
    {
        return Err(CdpError::Message(format!(
            "ls -l /dev/stdout lost symlink metadata: {link_ls}"
        )));
    }
    for (argv, expect_out, expect_err) in [
        (&["osh", "-c", r#"echo "hello-osh" > /dev/stdout"#][..], "hello-osh\n", ""),
        (&["osh", "-c", r#"echo "append-osh" >> /dev/stdout"#][..], "append-osh\n", ""),
        (&["osh", "-c", r#"echo "err-osh" > /dev/stderr"#][..], "", "err-osh\n"),
        (&["dash", "-c", r#"echo "hello-dash" > /dev/stdout"#][..], "hello-dash\n", ""),
        (&["dash", "-c", r#"echo "append-dash" >> /dev/stdout"#][..], "append-dash\n", ""),
        (
            &[
                "dash",
                "-c",
                r#"ln -sf /proc/self/fd/1 /tmp/my-out && echo "link-dash" > /tmp/my-out"#,
            ][..],
            "link-dash\n",
            "",
        ),
    ] {
        let res = command(page, argv)?;
        if res["status"] != 0
            || res["stdout"].as_str() != Some(expect_out)
            || res["stderr"].as_str() != Some(expect_err)
        {
            return Err(CdpError::Message(format!(
                "unexpected /dev/std* result for {argv:?}: {res}"
            )));
        }
    }

    // Interactive PTY check in Terminal: osh > /dev/stdout, then dash with Tab+Backspace -> /dev/stdout.
    let seq2 = terminal
        .evaluate("Number(document.querySelector('#viewport').dataset.promptSeq)")?
        .as_u64()
        .unwrap_or(seq);
    terminal.fill_input("#term-input", r#"echo "pty-osh-stdout" > /dev/stdout"#)?;
    terminal.press_key("Enter", "Enter", 13)?;
    terminal.wait_for(
        READY,
        POLL,
        &format!("{IDLE} && Number(document.querySelector('#viewport').dataset.promptSeq) > {seq2}"),
    )?;
    terminal.fill_input("#term-input", "dash")?;
    terminal.press_key("Enter", "Enter", 13)?;
    terminal.wait_for(
        READY,
        POLL,
        "(document.querySelector('#screen')?.innerText || '').split('\\n').some(l => l.trim() === '$' || l.trim() === '#')",
    )?;
    terminal.fill_input("#term-input", r#"echo "pty-dash-stdout" > /dev/std"#)?;
    terminal.press_key("Tab", "Tab", 9)?;
    terminal.press_key("Backspace", "Backspace", 8)?;
    terminal.fill_input("#term-input", "out")?;
    terminal.press_key("Enter", "Enter", 13)?;
    terminal.wait_for(
        READY,
        POLL,
        "(document.querySelector('#screen')?.innerText || '').split('\\n').some(l => l.trim() === 'pty-dash-stdout')",
    )?;
    terminal.fill_input("#term-input", "exit")?;
    terminal.press_key("Enter", "Enter", 13)?;
    terminal.wait_for(READY, POLL, IDLE)?;
    let pty_screen = terminal.evaluate("document.querySelector('#screen').innerText")?;
    let pty_text = pty_screen.as_str().unwrap_or("");
    if !pty_text.lines().any(|l| l.trim() == "pty-osh-stdout")
        || !pty_text.lines().any(|l| l.trim() == "pty-dash-stdout")
    {
        return Err(CdpError::Message(format!(
            "interactive PTY /dev/stdout regression failed: {pty_text}"
        )));
    }
    no_exceptions(page)
}

fn no_exceptions(page: &Page<'_>) -> Result<()> {
    let setup_errors = page.setup_errors();
    if !setup_errors.is_empty() {
        return Err(CdpError::Message(format!(
            "CDP target setup errors: {setup_errors:?}"
        )));
    }
    let exceptions = page.exceptions();
    if !exceptions.is_empty() {
        return Err(CdpError::Message(format!(
            "uncaught page exceptions: {exceptions:?}"
        )));
    }
    Ok(())
}

fn command(page: &Page<'_>, argv: &[&str]) -> Result<Value> {
    page.evaluate_async(&format!(
        r#"(async () => {{
        let stdout = '', stderr = '';
        const result = await window.os.exec([{}], {{ stdin: '', onOutput(fd, text) {{
            if (fd === 1) stdout += text;
            if (fd === 2) stderr += text;
        }} }});
        return {{status: result.status, stdout: result.stdout || stdout, stderr}};
    }})()"#,
        json!(argv)
    ))
}

fn checked_command(page: &Page<'_>, argv: &[&str]) -> Result<String> {
    let result = command(page, argv)?;
    if result["status"] != 0 {
        return Err(CdpError::Message(format!("{argv:?} failed: {result}")));
    }
    result["stdout"]
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| CdpError::Message(format!("{argv:?} returned no stdout: {result}")))
}

fn verify_boot(page: &Page<'_>, expected_entry: &str, token: Option<&str>) -> Result<()> {
    let cmdline = checked_command(page, &["cat", "/proc/cmdline"])?;
    let cmdline = cmdline.trim();
    if !cmdline
        .split_whitespace()
        .any(|s| s.strip_prefix("root=").is_some_and(|v| !v.is_empty()))
        || token.is_some_and(|t| !cmdline.split_whitespace().any(|s| s == t))
    {
        return Err(CdpError::Message(format!(
            "unexpected /proc/cmdline: {cmdline}"
        )));
    }
    let record = checked_command(page, &["cat", "/run/os/boot-entry.json"])?;
    let entry: Value = serde_json::from_str(&record)
        .map_err(|e| CdpError::Message(format!("invalid /run/os/boot-entry.json: {e}")))?;
    let id = entry["entry_id"].as_str().unwrap_or_default();
    if !abi::boot::valid_bls_entry_id(id) || id != expected_entry || entry["cmdline"] != cmdline {
        return Err(CdpError::Message(format!(
            "boot record does not match {expected_entry} and /proc/cmdline: {entry}"
        )));
    }
    page.wait_for(
        READY,
        POLL,
        "fetch('/api/file?path=/run/os/boot-healthy', {method:'HEAD'}).then(r => r.ok)",
    )
}

fn stage0_menu(ctx: &SuiteContext<'_>) -> Result<()> {
    let (page, url) = (ctx.page, ctx.base_url);
    const ALT: &str = "os-e2e-alt.conf";
    page.navigate(&format!("{url}/"))?;
    ready_terminal(page)?;
    let cmdline = checked_command(page, &["cat", "/proc/cmdline"])?;
    let options = cmdline
        .split_whitespace()
        .filter(|word| !word.starts_with("BOOT_IMAGE="))
        .chain(["os.e2e=alt"])
        .collect::<Vec<_>>()
        .join(" ");
    checked_command(
        page,
        &[
            "sudo",
            "bootctl",
            "add",
            ALT,
            "--title",
            "E2E alternate entry",
            "--linux",
            "/vmlinuz-os-wasm",
            "--initrd",
            "/initramfs-os.img",
            "--options",
            &options,
        ],
    )?;

    let orig_loader = command_with_opts(page, &["cat", "/boot/loader/loader.conf"], true, "")?;
    let orig_timeout = orig_loader["stdout"]
        .as_str()
        .unwrap_or("")
        .lines()
        .find_map(|line| {
            let trimmed = line.trim();
            let rest = trimmed.strip_prefix("timeout")?;
            let val = rest.trim();
            (!val.is_empty() && rest.starts_with(char::is_whitespace)).then(|| val.to_owned())
        })
        .unwrap_or_else(|| "0".to_owned());
    checked_command(page, &["sudo", "bootctl", "set-timeout", "15"])?;

    let result = (|| {
        page.evaluate_async("window.os.closeCleanRoot()")?;
        // Boot without `?boot_menu=1` so the configured Stage 0 countdown bar activates.
        page.navigate(&format!("{url}/"))?;
        visible(page, "[data-stage0-menu]")?;
        visible(page, r#"[data-stage0-entry-id="local:os-local.conf"].selected"#)?;
        visible(
            page,
            r#"[data-stage0-countdown][data-stage0-countdown-state="active"]"#,
        )?;
        visible(page, "[data-stage0-countdown-bar]")?;
        visible(page, "[data-stage0-countdown-pause]")?;

        let initial_pct = page
            .evaluate(
                r#"(() => {
                    const bar = document.querySelector('[data-stage0-countdown-bar]');
                    window.__e2eStage0Bar = bar;
                    const pill = (document.querySelector('[data-stage0-countdown-seconds]')?.textContent || '').trim();
                    const pct = parseFloat(bar?.style.width || '0');
                    return { pill, pct };
                })()"#,
            )?;
        let start_pct = initial_pct["pct"].as_f64().unwrap_or(0.0);
        let pill_txt = initial_pct["pill"].as_str().unwrap_or("");
        if !(start_pct > 0.0 && pill_txt.ends_with('s')) {
            return Err(CdpError::Message(format!(
                "unexpected initial Stage 0 countdown state: {initial_pct}"
            )));
        }
        // Confirm in-place 100ms progress-bar updates without replacing the DOM node.
        page.wait_for(
            READY,
            POLL,
            &format!(
                "document.querySelector('[data-stage0-countdown-bar]') === window.__e2eStage0Bar && parseFloat(document.querySelector('[data-stage0-countdown-bar]')?.style.width || '100') < {start_pct}"
            ),
        )?;

        // Explicit Pause button freezes countdown cleanly into amber paused state.
        page.click_selector("[data-stage0-countdown-pause]")?;
        visible(
            page,
            r#"[data-stage0-countdown][data-stage0-countdown-state="paused"]"#,
        )?;
        let paused_pill = page.evaluate(
            "(document.querySelector('[data-stage0-countdown-seconds]')?.textContent || '').trim()",
        )?;
        if paused_pill != json!("Paused") {
            return Err(CdpError::Message(format!(
                "expected Paused countdown pill, got {paused_pill}"
            )));
        }

        // Verify selected+hover contrast in BOTH light and dark themes + theme toggle sync.
        let check_selected_hover_contrast = |label: &str| -> Result<(String, String)> {
            page.move_mouse(4.0, 4.0)?;
            page.wait_for(
                READY,
                POLL,
                r#"document.querySelector('[data-stage0-entry-id="local:os-local.conf"].selected')?.matches(':hover') === false"#,
            )?;
            let before = page.evaluate(
                r#"(() => {
                    const sel = document.querySelector('[data-stage0-entry-id="local:os-local.conf"].selected');
                    const card = document.querySelector('.stage0-card');
                    const r = sel.getBoundingClientRect();
                    const cs = getComputedStyle(sel);
                    const ccs = getComputedStyle(card);
                    return {
                        theme: document.documentElement.dataset.theme || '',
                        pressed: document.querySelector('[data-stage0-theme-toggle]')?.getAttribute('aria-pressed') || '',
                        cardBg: ccs.backgroundColor,
                        bg: cs.backgroundColor,
                        border: cs.borderTopColor,
                        cx: r.left + r.width / 2,
                        cy: r.top + r.height / 2,
                    };
                })()"#,
            )?;
            let cx = before["cx"].as_f64().unwrap_or(0.0);
            let cy = before["cy"].as_f64().unwrap_or(0.0);
            page.move_mouse(cx, cy)?;
            // Allow the 140ms CSS hover transition on `.stage0-entry` to advance.
            page.wait_for(
                Duration::from_secs(5),
                Duration::from_millis(50),
                &format!(
                    r#"(() => {{
                        const sel = document.querySelector('[data-stage0-entry-id="local:os-local.conf"].selected');
                        if (!sel || !sel.matches(':hover')) return false;
                        const cs = getComputedStyle(sel);
                        return cs.backgroundColor !== {} || cs.borderTopColor !== {};
                    }})()"#,
                    json!(before["bg"]),
                    json!(before["border"]),
                ),
            )?;
            // Wait one extra beat for the 140ms transition to settle near target colors.
            std::thread::sleep(Duration::from_millis(180));
            let hovered = page.evaluate(
                r#"(() => {
                    const parseRgba = s => {
                        const m = String(s || '').match(/rgba?\(\s*([\d.]+)\s*,\s*([\d.]+)\s*,\s*([\d.]+)(?:\s*,\s*([\d.]+))?\s*\)/i);
                        if (!m) return null;
                        return [Number(m[1]), Number(m[2]), Number(m[3]), m[4] === undefined ? 1 : Number(m[4])];
                    };
                    const over = (fg, bg) => {
                        const a = fg[3];
                        return [fg[0]*a + bg[0]*(1-a), fg[1]*a + bg[1]*(1-a), fg[2]*a + bg[2]*(1-a), 1];
                    };
                    const lum = c => {
                        const lin = v => {
                            const x = v / 255;
                            return x <= 0.03928 ? x / 12.92 : Math.pow((x + 0.055) / 1.055, 2.4);
                        };
                        return 0.2126 * lin(c[0]) + 0.7152 * lin(c[1]) + 0.0722 * lin(c[2]);
                    };
                    const sel = document.querySelector('[data-stage0-entry-id="local:os-local.conf"].selected');
                    const card = document.querySelector('.stage0-card');
                    const cs = getComputedStyle(sel);
                    const base = parseRgba(getComputedStyle(card).backgroundColor) || [15, 23, 42, 1];
                    const bgRaw = parseRgba(cs.backgroundColor);
                    const fgRaw = parseRgba(cs.color);
                    const effBg = bgRaw ? over(bgRaw, [base[0], base[1], base[2], 1]) : null;
                    let ratio = 0;
                    if (effBg && fgRaw) {
                        const l1 = lum(fgRaw);
                        const l2 = lum(effBg);
                        ratio = (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
                    }
                    return {
                        isHover: sel.matches(':hover'),
                        bg: cs.backgroundColor,
                        border: cs.borderTopColor,
                        color: cs.color,
                        ratio,
                    };
                })()"#,
            )?;
            let ratio = hovered["ratio"].as_f64().unwrap_or(0.0);
            if hovered["isHover"] != json!(true)
                || ratio < 4.5
                || (hovered["bg"] == before["bg"] && hovered["border"] == before["border"])
            {
                return Err(CdpError::Message(format!(
                    "Stage 0 selected+hover contrast check failed ({label}): before={before} hovered={hovered}"
                )));
            }
            let theme = before["theme"].as_str().unwrap_or("").to_owned();
            let expected_pressed = if theme == "dark" { "true" } else { "false" };
            if before["pressed"] != json!(expected_pressed) {
                return Err(CdpError::Message(format!(
                    "Stage 0 theme toggle aria-pressed mismatch ({label}): {before}"
                )));
            }
            Ok((theme, before["cardBg"].as_str().unwrap_or("").to_owned()))
        };

        let (theme_a, card_bg_a) = check_selected_hover_contrast("initial")?;
        page.click_selector("[data-stage0-theme-toggle]")?;
        page.wait_for(
            READY,
            POLL,
            &format!(
                "(document.documentElement.dataset.theme || '') !== {}",
                json!(theme_a)
            ),
        )?;
        let (theme_b, card_bg_b) = check_selected_hover_contrast("toggled")?;
        if theme_a == theme_b || card_bg_a == card_bg_b {
            return Err(CdpError::Message(format!(
                "Stage 0 theme toggle did not change theme/surface: ({theme_a}, {card_bg_a}) vs ({theme_b}, {card_bg_b})"
            )));
        }
        // Toggle back and clear persisted preference override.
        page.click_selector("[data-stage0-theme-toggle]")?;
        page.evaluate("try { localStorage.removeItem('os-theme'); } catch {}")?;

        let alternate = format!(r#"[data-stage0-entry-id="local:{ALT}"]"#);
        page.click_selector(&alternate)?;
        visible(page, &format!("{alternate}.selected"))?;
        page.click_selector("[data-stage0-boot-btn]")?;
        page.wait_for(
            READY,
            POLL,
            "document.querySelector('[data-stage0-menu]') === null",
        )?;
        visible(page, "header.topbar")?;
        ready_terminal(page)?;
        verify_boot(page, ALT, Some("os.e2e=alt"))?;
        no_exceptions(page)
    })();
    let cleanup = (|| {
        // A failed selection may have left Stage 0 paused with no shell to remove the entry.
        if result.is_err() {
            page.navigate(&format!("{url}/"))?;
            let _ = page.evaluate("document.querySelector('[data-stage0-boot-btn]')?.click()");
            ready_terminal(page)?;
        }
        let _ = page.evaluate("try { localStorage.removeItem('os-theme'); } catch {}");
        checked_command(page, &["sudo", "bootctl", "set-timeout", &orig_timeout])?;
        checked_command(page, &["sudo", "bootctl", "remove", ALT])?;
        no_exceptions(page)
    })();
    result.and(cleanup)
}

fn browser_conformance(ctx: &SuiteContext<'_>) -> Result<()> {
    let (page, url) = (ctx.page, ctx.base_url);
    page.navigate(&format!("{url}/"))?;
    let terminal = ready_terminal(page)?;
    let sandbox = page.evaluate(&format!(
        "document.querySelector({}).getAttribute('sandbox')",
        json!(TERMINAL)
    ))?;
    if sandbox != "allow-scripts" {
        return Err(CdpError::Message(format!(
            "expected Terminal sandbox allow-scripts, got {sandbox}"
        )));
    }
    // Check each access independently in the application's execution context.
    let isolation = terminal.evaluate(r#"(() => {
        const attempt = f => { try { f(); return 'allowed'; } catch (e) { return e.name; } };
        return { origin: window.origin, cookie: attempt(() => document.cookie),
                 storage: attempt(() => localStorage.length), parent: attempt(() => parent.document) };
    })()"#)?;
    if isolation
        != json!({"origin":"null", "cookie":"SecurityError", "storage":"SecurityError", "parent":"SecurityError"})
    {
        return Err(CdpError::Message(format!(
            "unexpected opaque Terminal access results: {isolation}"
        )));
    }

    page.wait_for(READY, POLL, "typeof window.os?.exec === 'function'")?;
    let status = page.evaluate_async("window.os.bootStatus()")?;
    let active = status["active_boot_entry"]["entry_id"]
        .as_str()
        .ok_or_else(|| CdpError::Message("boot_status has no active BLS entry ID".into()))?;
    verify_boot(page, active, None)?;
    no_exceptions(page)
}

fn sys_batch(calls: Value, sudo: bool) -> String {
    let body = json!({ "calls": calls, "sudo": sudo }).to_string();
    format!(
        r#"(async () => {{
        const res = await fetch('/api/sys', {{ method: 'POST', headers: {{'Content-Type':'application/json'}},
            body: {} }});
        if (!res.ok) throw new Error('local syscall HTTP ' + res.status);
        return (await res.json()).results;
    }})()"#,
        json!(body)
    )
}

fn local_call(page: &Page<'_>, call: Value, sudo: bool) -> Result<Value> {
    let batch = page.evaluate_async(&sys_batch(json!([call]), sudo))?;
    batch[0]
        .get("ok")
        .cloned()
        .ok_or_else(|| CdpError::Message(format!("local syscall failed: {batch}")))
}

fn wait_for_sockets(page: &Page<'_>, uid: u64) -> Result<()> {
    let paths: Vec<String> = if uid == 0 {
        vec![
            "/run/mount/control.sock".into(),
            "/run/export/control.sock".into(),
            "/run/user/0/desktop-actions.sock".into(),
        ]
    } else {
        ["mount", "export", "desktop-actions"]
            .iter()
            .map(|name| format!("/run/user/{uid}/{name}.sock"))
            .collect()
    };
    let calls: Vec<_> = paths
        .iter()
        .map(|path| json!({"stat":{"path":path}}))
        .collect();
    let batch = sys_batch(json!(calls), false);
    page.wait_for(READY, POLL, &format!("{batch}.then(rows => rows.length === 3 && rows.every(r => (r.ok?.mode & 0o170000) === 0o140000))"))
}

fn check_local_boot(page: &Page<'_>, url: &str) -> Result<()> {
    page.clear_requests();
    page.navigate(&format!("{url}/"))?;
    ready_terminal(page)?;
    page.opaque_frame(FILES, READY)?.wait_for(
        READY,
        POLL,
        "document.querySelector('input.location')?.value.startsWith('/') === true",
    )?;
    wait_for_sockets(page, 0)?;
    let urls = page.requested_urls();
    let sys = urls.iter().find(|url| {
        url.split_once("://")
            .and_then(|(_, host_path)| host_path.split_once('/'))
            .is_some_and(|(_, path)| path.split(['?', '#']).next() == Some("api/sys"))
    });
    if urls.is_empty() || page.dropped_requests() != 0 || sys.is_some() {
        return Err(CdpError::Message(format!(
            "incomplete or unexpected local boot traffic ({} recorded, {} dropped, /api/sys: {sys:?})",
            urls.len(),
            page.dropped_requests()
        )));
    }
    let missing = page.evaluate(
        r#"(() => [
        ...['bootStatus','exec','cloudSignIn'].filter(k => typeof window.os?.[k] !== 'function'),
        ...(typeof window.osUploads?.sha384 !== 'function' ? ['osUploads.sha384'] : [])
    ])()"#,
    )?;
    if missing != json!([]) {
        return Err(CdpError::Message(format!(
            "missing desktop APIs: {missing}"
        )));
    }
    let retired = page.evaluate(r#"(() => [
        ...['#auth','#viewer','#editor','#window-files','#window-mounts'].filter(s => document.querySelector(s)),
        ...['accountCommand','unlock','sudo','setDirectory'].filter(k => k in window.os || k in window),
        ...('setfacl' in (window.osUploads ?? {}) ? ['osUploads.setfacl'] : [])
    ])()"#)?;
    if retired != json!([]) {
        return Err(CdpError::Message(format!(
            "retired desktop controls present: {retired}"
        )));
    }
    Ok(())
}

fn close_preview(page: &Page<'_>, text: &str) -> Result<()> {
    let frame = page.opaque_frame(r#".surface[data-app-id="preview"] iframe"#, READY)?;
    frame.wait_for(READY, POLL, &format!(
        "document.querySelector('#viewer-content')?.innerText.toLowerCase().includes({}) === true", json!(text)
    ))?;
    page.click_selector(
        r#".surface[data-app-id="preview"] > .titlebar button[aria-label="Close"]"#,
    )?;
    page.wait_for(
        READY,
        POLL,
        r#"!document.querySelector('.surface[data-app-id="preview"]')?.checkVisibility()"#,
    )
}

fn owner_desktop_actions(page: &Page<'_>, note: &str) -> Result<()> {
    checked_command(page, &["open", note])?;
    close_preview(page, "owner-only")?;
    let manual = checked_command(page, &["man", "open"])?;
    if !manual.to_lowercase().contains("open") {
        return Err(CdpError::Message(format!("man open returned {manual:?}")));
    }
    // The interactive form of man opens Preview through the caller's desktop-actions socket.
    // Focus Terminal explicitly so Files (re-mapped last by `gui-session-rebind`) cannot obscure
    // `#viewport` or hold keyboard focus while typing `man open`.
    page.evaluate("window.osDesktop?.focusApp?.('terminal')")?;
    page.wait_for(
        READY,
        POLL,
        r#"document.querySelector('.surface[data-app-id="terminal"]')?.dataset.obscured !== 'true'"#,
    )?;
    crate::e2e::common::run_terminal(page, "man open", true)?;
    close_preview(page, "open")?;

    // vim waits for the editor to close before it reports success to the caller.
    std::thread::scope(|scope| {
        let vim = scope.spawn(|| checked_command(page, &["vim", note]));
        let close = r#".surface[data-app-id="editor"] > .titlebar button[aria-label="Close"]"#;
        visible(page, close)?;
        page.click_selector(close)?;
        vim.join().unwrap()?;
        Ok(())
    })
}

fn other_user_isolation(page: &Page<'_>, owner_uid: u64, grant_id: &str) -> Result<()> {
    local_call(
        page,
        json!({"login":{"username":"bob","password":"local-e2e-password"}}),
        false,
    )?;
    page.evaluate("window.dispatchEvent(new Event('os:login-changed'))")?;
    let bob = local_call(page, json!("getcreds"), false)?;
    let uid = bob["uid"]
        .as_u64()
        .filter(|&id| id != owner_uid && id != 0)
        .ok_or_else(|| {
            CdpError::Message(format!("expected a second unprivileged uid, got {bob}"))
        })?;
    if bob["user"] != "bob" {
        return Err(CdpError::Message(format!(
            "local login did not switch to bob: {bob}"
        )));
    }
    wait_for_sockets(page, uid)?;
    let note = "/home/bob/e2e-note.txt";
    checked_command(
        page,
        &["sh", "-c", "echo rebound-uid > /home/bob/e2e-note.txt"],
    )?;
    checked_command(page, &["open", note])?;
    close_preview(page, "rebound-uid")?;

    let calls = json!([
        {"stat":{"path":format!("/run/user/{owner_uid}/export.sock")}},
        {"stat":{"path":format!("/run/user/{owner_uid}/desktop-actions.sock")}},
    ]);
    let stats = page.evaluate_async(&sys_batch(calls, false))?;
    if stats[0]["err"]["errno"] != "EACCES" || stats[1]["err"]["errno"] != "EACCES" {
        return Err(CdpError::Message(format!(
            "expected EACCES for both owner sockets: {stats}"
        )));
    }
    let mount = command(
        page,
        &[
            "mount",
            "-t",
            "sharefs",
            "-o",
            "transport=ipc",
            &format!("osfs:{grant_id}"),
            "/mnt/shared/stolen",
        ],
    )?;
    if !mount["status"]
        .as_i64()
        .is_some_and(|code| (1..126).contains(&code))
    {
        return Err(CdpError::Message(format!(
            "unexpected cross-uid mount result: {mount}"
        )));
    }
    Ok(())
}

fn local_isolation(ctx: &SuiteContext<'_>) -> Result<()> {
    let (page, url) = (ctx.page, ctx.base_url);
    check_local_boot(page, url)?;
    let initial = local_call(page, json!("getcreds"), false)?;
    if initial["uid"] != 0 || initial["user"] != "root" {
        return Err(CdpError::Message(format!(
            "unexpected initial bootstrap account: {initial}"
        )));
    }
    // Provision two unprivileged portable `systemd-homed` users (`alice` & `bob`) on strict RO `/etc`.
    let alice_pass = "alice-local-e2e-password";
    let _ = crate::e2e::common::provision_homed_user(
        page,
        "/var/tmp/e2e-iso-homed.key",
        "alice",
        alice_pass,
        Some(60001),
        &[],
    )?;
    let _ = crate::e2e::common::provision_homed_user(
        page,
        "/var/tmp/e2e-iso-homed.key",
        "bob",
        "local-e2e-password",
        Some(60002),
        &[],
    )?;
    let prev_term_sid = page
        .evaluate(r#"document.querySelector('.surface[data-app-id="terminal"]')?.dataset.surfaceId || ''"#)?
        .as_str()
        .unwrap_or("")
        .to_owned();
    let prev_files_sid = page
        .evaluate(r#"document.querySelector('.surface[data-app-id="files"]')?.dataset.surfaceId || ''"#)?
        .as_str()
        .unwrap_or("")
        .to_owned();
    page.evaluate_async(&format!(
        "window.osDesktop.switchLocalUser('alice', {})",
        json!(alice_pass)
    ))?;
    wait_for_sockets(page, 60001)?;
    // Wait for `gui-session-rebind` to finish relaunching alice's Terminal and Files surfaces so
    // neither dying root surfaces nor late Files mapping steal focus during `owner_desktop_actions`.
    page.wait_for(
        READY,
        POLL,
        &format!(
            r#"(() => {{
                const t = document.querySelector('.surface[data-app-id="terminal"]')?.dataset.surfaceId || '';
                const f = document.querySelector('.surface[data-app-id="files"]')?.dataset.surfaceId || '';
                return Boolean(t && f && t !== {} && f !== {});
            }})()"#,
            json!(prev_term_sid),
            json!(prev_files_sid),
        ),
    )?;
    page.opaque_frame(FILES, READY)?.wait_for(
        READY,
        POLL,
        "(() => { const v = document.querySelector('input.location')?.value || ''; return v === '/' || v === '/home/alice' || v.startsWith('/home/alice/'); })()",
    )?;
    ready_terminal(page)?;
    let owner = local_call(page, json!("getcreds"), false)?;
    if owner["uid"] != 60001 || owner["user"] != "alice" {
        return Err(CdpError::Message(format!(
            "expected switched homed owner alice (60001), got {owner}"
        )));
    }
    let dir = "/home/alice/e2e-private";
    checked_command(page, &["mkdir", "-m", "700", dir])?;
    checked_command(
        page,
        &[
            "sh",
            "-c",
            "umask 077 && echo owner-only > /home/alice/e2e-private/note.txt",
        ],
    )?;
    owner_desktop_actions(page, "/home/alice/e2e-private/note.txt")?;
    let published = checked_command(page, &["exportctl", "publish", "--ipc-only", "--json", dir])?;
    let reply: Value = serde_json::from_str(&published)
        .map_err(|e| CdpError::Message(format!("invalid exportctl reply: {e} ({published})")))?;
    let grant = &reply["export"];
    let id = grant["id"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| CdpError::Message(format!("missing export id: {grant}")))?;
    let result = if grant["owner_uid"] == 60001 {
        other_user_isolation(page, 60001, id)
    } else {
        Err(CdpError::Message(format!(
            "incorrect IPC export owner: {grant}"
        )))
    };
    let cleanup = (|| {
        local_call(
            page,
            json!({"login":{"username":"alice","password":alice_pass}}),
            false,
        )?;
        page.evaluate("window.dispatchEvent(new Event('os:login-changed'))")?;
        wait_for_sockets(page, 60001)?;
        let revoke = command(page, &["exportctl", "revoke", id])?;
        if revoke["status"] != 0 {
            // Switching users can already have torn down the original user's exportd.
            let listing = checked_command(page, &["exportctl", "list", "--json"])?;
            let reply: Value = serde_json::from_str(&listing)
                .map_err(|e| CdpError::Message(format!("invalid export list: {e} ({listing})")))?;
            if !reply["exports"]
                .as_array()
                .is_some_and(|exports| exports.iter().all(|export| export["id"] != id))
            {
                return Err(CdpError::Message(format!(
                    "failed to revoke {id}: {revoke}"
                )));
            }
        }
        no_exceptions(page)
    })();
    result.and(cleanup)
}

fn command_with_opts(page: &Page<'_>, argv: &[&str], sudo: bool, stdin: &str) -> Result<Value> {
    page.evaluate_async(&format!(
        r#"(async () => {{
        let stdout = '', stderr = '';
        const result = await window.os.exec([{}], {{ stdin: {}, sudo: {}, onOutput(fd, text) {{
            if (fd === 1) stdout += text;
            if (fd === 2) stderr += text;
        }} }});
        return {{status: result.status, stdout: result.stdout || stdout, stderr}};
    }})()"#,
        json!(argv),
        json!(stdin),
        sudo
    ))
}

fn service_unit_json(page: &Page<'_>, user: bool, unit: &str) -> Result<Value> {
    let argv: Vec<&str> = if user {
        vec!["/usr/bin/service", "--user", "--json", "status", unit]
    } else {
        vec!["/usr/bin/service", "--json", "status", unit]
    };
    let out = command(page, &argv)?;
    if out["status"] != 0 {
        return Err(CdpError::Message(format!(
            "service status {unit} failed: {out}"
        )));
    }
    let stdout = out["stdout"]
        .as_str()
        .ok_or_else(|| CdpError::Message(format!("service status {unit} missing stdout")))?;
    let parsed: Value = serde_json::from_str(stdout)
        .map_err(|e| CdpError::Message(format!("invalid service json for {unit}: {e}")))?;
    Ok(parsed["unit"].clone())
}

fn wait_unit_state(page: &Page<'_>, user: bool, unit: &str, expected: &str) -> Result<Value> {
    let argv: Vec<&str> = if user {
        vec!["/usr/bin/service", "--user", "--json", "status", unit]
    } else {
        vec!["/usr/bin/service", "--json", "status", unit]
    };
    let check = format!(
        r#"(async () => {{
            const r = await window.os.exec([{}], {{ stdin: '' }});
            if (r.status !== 0) return false;
            try {{ return JSON.parse(r.stdout).unit?.state === {}; }} catch {{ return false; }}
        }})()"#,
        json!(argv),
        json!(expected)
    );
    page.wait_for(READY, POLL, &check)?;
    service_unit_json(page, user, unit)
}

fn wait_desktop_ready(page: &Page<'_>) -> Result<(u64, u64)> {
    ready_terminal(page)?;
    page.opaque_frame(FILES, READY)?.wait_for(
        READY,
        POLL,
        "document.querySelector('input.location')?.value.startsWith('/') === true",
    )?;
    let comp = wait_unit_state(page, false, "compositor.service", "active")?;
    let uid = local_call(page, json!("getcreds"), false)?["uid"]
        .as_u64()
        .unwrap_or(0);
    let (shell_is_user, shell_unit) = if uid == 0 {
        (false, "desktop-shell-root.service")
    } else {
        (true, "desktop-shell.service")
    };
    let shell = wait_unit_state(page, shell_is_user, shell_unit, "active")?;
    let comp_pid = comp["pid"]
        .as_u64()
        .ok_or_else(|| CdpError::Message(format!("compositor.service has no pid: {comp}")))?;
    let shell_pid = shell["pid"]
        .as_u64()
        .ok_or_else(|| CdpError::Message(format!("{shell_unit} has no pid: {shell}")))?;
    Ok((comp_pid, shell_pid))
}

/// Open the desktop topbar System Menu after two animation frames of layout/focus settle,
/// retrying clicks while transient iframe focus (`on:focusout`) dismisses the popover
/// (matching `gui_apps.rs`, `#1143` `system-menu-lock`).
fn open_system_menu(page: &Page<'_>) -> Result<()> {
    let _ = page.evaluate_async(
        "new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)))",
    )?;
    let deadline = Instant::now() + READY;
    loop {
        let already_open = page
            .evaluate(
                r#"Boolean(document.querySelector('[role="menu"][aria-label="System Menu"]')?.checkVisibility({checkVisibilityCSS:true, checkOpacity:true}))"#,
            )
            .ok()
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if already_open {
            return Ok(());
        }
        page.click_selector(".topbar .wordmark-btn")?;
        if page
            .wait_for(
                Duration::from_secs(2),
                POLL,
                r#"Boolean(document.querySelector('[role="menu"][aria-label="System Menu"]')?.checkVisibility({checkVisibilityCSS:true, checkOpacity:true}))"#,
            )
            .is_ok()
        {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return visible(page, r#"[role="menu"][aria-label="System Menu"]"#);
        }
        let _ = page.evaluate_async(
            "new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)))",
        )?;
    }
}

fn click_menu_item(page: &Page<'_>, label_substr: &str) -> Result<()> {
    let point = page.evaluate(&format!(
        r#"(() => {{
            const menu = document.querySelector('[role="menu"][aria-label="System Menu"]');
            if (!menu) throw new Error('System Menu is not open');
            const item = [...menu.querySelectorAll('[role="menuitem"]')].find(el =>
                (el.innerText || el.textContent || '').includes({})
            );
            if (!item) throw new Error('missing System Menu item matching ' + {});
            const r = item.getBoundingClientRect();
            if (!r.width || !r.height) throw new Error('empty bounds for menu item ' + {});
            return {{ x: r.left + r.width / 2, y: r.top + r.height / 2 }};
        }})()"#,
        json!(label_substr),
        json!(label_substr),
        json!(label_substr)
    ))?;
    let (Some(x), Some(y)) = (point["x"].as_f64(), point["y"].as_f64()) else {
        return Err(CdpError::Message(format!(
            "invalid System Menu item point for {label_substr}: {point}"
        )));
    };
    page.drag(x, y, x, y, 1)
}

fn click_overlay_button(page: &Page<'_>, label: &str) -> Result<()> {
    let point = page.evaluate(&format!(
        r#"(() => {{
            const overlay = document.querySelector('.greeter-modal-overlay');
            if (!overlay) throw new Error('missing .greeter-modal-overlay');
            const btn = [...overlay.querySelectorAll('button')].find(el =>
                !el.disabled && (el.innerText || el.textContent || '').trim() === {}
            );
            if (!btn) throw new Error('missing enabled overlay button ' + {});
            const r = btn.getBoundingClientRect();
            if (!r.width || !r.height) throw new Error('empty bounds for overlay button ' + {});
            return {{ x: r.left + r.width / 2, y: r.top + r.height / 2 }};
        }})()"#,
        json!(label),
        json!(label),
        json!(label)
    ))?;
    let (Some(x), Some(y)) = (point["x"].as_f64(), point["y"].as_f64()) else {
        return Err(CdpError::Message(format!(
            "invalid overlay button point for {label}: {point}"
        )));
    };
    page.drag(x, y, x, y, 1)
}

fn surface_rect(page: &Page<'_>, app_id: &str) -> Result<(f64, f64, f64, f64)> {
    let v = page.evaluate(&format!(
        r#"(() => {{
            const el = document.querySelector('.surface[data-app-id=' + {} + ']');
            if (!el) return null;
            const r = el.getBoundingClientRect();
            return {{ x: Math.round(r.left), y: Math.round(r.top), width: Math.round(r.width), height: Math.round(r.height) }};
        }})()"#,
        json!(app_id)
    ))?;
    let (Some(x), Some(y), Some(w), Some(h)) = (
        v["x"].as_f64(),
        v["y"].as_f64(),
        v["width"].as_f64(),
        v["height"].as_f64(),
    ) else {
        return Err(CdpError::Message(format!(
            "missing rect for surface {app_id}: {v}"
        )));
    };
    Ok((x, y, w, h))
}

fn system_menu_lock(ctx: &SuiteContext<'_>) -> Result<()> {
    let (page, url) = (ctx.page, ctx.base_url);
    page.navigate(&format!("{url}/"))?;
    let (before_comp_pid, _shell_pid) = wait_desktop_ready(page)?;

    // 1. Open macOS-style System / Power Menu via the top-left wordmark button.
    visible(page, ".topbar .wordmark-btn")?;
    open_system_menu(page)?;
    let menu_check = page.evaluate(
        r#"(() => {
            const menu = document.querySelector('[role="menu"][aria-label="System Menu"]');
            const labels = [...menu.querySelectorAll('[role="menuitem"]')].map(e => (e.innerText || e.textContent || '').trim());
            const required = ['About This OS', 'System Settings…', 'Lock Screen', 'Switch Local Account…', 'Cloud & Session Picker…', 'Reboot…', 'Reboot to Boot Menu', 'Power Off'];
            const forbidden = ['Restart Graphical Session', 'Applications', 'Terminal Shell'];
            return {
                missing: required.filter(req => !labels.some(l => l.includes(req))),
                unexpected: forbidden.filter(bad => labels.some(l => l.includes(bad))),
            };
        })()"#,
    )?;
    if menu_check != json!({"missing": [], "unexpected": []}) {
        return Err(CdpError::Message(format!(
            "System Menu items mismatch: {menu_check}"
        )));
    }

    // 2. Lock Screen from System Menu and verify greeter.service active + topbar/dock inert.
    click_menu_item(page, "Lock Screen")?;
    visible(page, ".greeter-modal-overlay")?;
    visible(page, r#".greeter-modal-overlay [data-role="greeter"]"#)?;
    visible(page, ".greeter-modal-overlay .greeter-lock-time")?;
    wait_unit_state(page, false, "greeter.service", "active")?;
    let inert_locked = page.evaluate(
        r#"({ topbar: Boolean(document.querySelector('.topbar')?.inert), dock: Boolean(document.querySelector('.dock')?.inert) })"#,
    )?;
    if inert_locked != json!({"topbar": true, "dock": true}) {
        return Err(CdpError::Message(format!(
            "expected topbar and dock inert while locked, got {inert_locked}"
        )));
    }

    // 3. Passwordless fresh local bootstrap (`root`) unlocks cleanly via the Unlock button.
    page.wait_for(
        READY,
        POLL,
        r#"[...document.querySelectorAll('.greeter-modal-overlay button')].some(b => !b.disabled && (b.innerText || b.textContent || '').trim() === 'Unlock')"#,
    )?;
    click_overlay_button(page, "Unlock")?;
    page.wait_for(
        READY,
        POLL,
        "document.querySelector('.greeter-modal-overlay') === null",
    )?;
    wait_unit_state(page, false, "greeter.service", "inactive")?;
    let inert_unlocked = page.evaluate(
        r#"({ topbar: Boolean(document.querySelector('.topbar')?.inert), dock: Boolean(document.querySelector('.dock')?.inert) })"#,
    )?;
    if inert_unlocked != json!({"topbar": false, "dock": false}) {
        return Err(CdpError::Message(format!(
            "expected topbar and dock restored after unlock, got {inert_unlocked}"
        )));
    }
    visible(page, r#".surface[data-app-id="terminal"]"#)?;

    // 4. Verify `homed` Argon2id password enforcement on lock screen (wrong rejected, right unlocks)
    //    without mutating strict RO `/etc/shadow`.
    let secret = "os-lock-passphrase-42";
    let _ = crate::e2e::common::provision_homed_user(
        page,
        "/var/tmp/e2e-lock-homed.key",
        "lockusr",
        secret,
        Some(60003),
        &[],
    )?;
    page.evaluate_async(&format!(
        "window.osDesktop.switchLocalUser('lockusr', {})",
        json!(secret)
    ))?;
    wait_desktop_ready(page)?;
    open_system_menu(page)?;
    click_menu_item(page, "Lock Screen")?;
    visible(page, ".greeter-modal-overlay #lock-password")?;
    page.fill_input(".greeter-modal-overlay #lock-password", "wrong-password-123")?;
    click_overlay_button(page, "Unlock")?;
    page.wait_for(
        READY,
        POLL,
        r#"/Incorrect password/i.test(document.querySelector('.greeter-modal-overlay [role="alert"]')?.textContent || '')"#,
    )?;
    let still_locked = service_unit_json(page, false, "greeter.service")?;
    if still_locked["state"] != "active" {
        return Err(CdpError::Message(format!(
            "greeter.service should remain active after wrong password: {still_locked}"
        )));
    }
    page.fill_input(".greeter-modal-overlay #lock-password", secret)?;
    click_overlay_button(page, "Unlock")?;
    page.wait_for(
        READY,
        POLL,
        "document.querySelector('.greeter-modal-overlay') === null",
    )?;
    wait_unit_state(page, false, "greeter.service", "inactive")?;
    page.evaluate_async(r#"window.osDesktop.switchLocalUser('root', '')"#)?;
    wait_desktop_ready(page)?;

    // 5. Restart graphical session live without hang; verify new compositor PID + interactive UI.
    page.evaluate("void window.osDesktop.restartGraphical()")?;
    page.wait_for(
        READY,
        POLL,
        &format!(
            r#"(async () => {{
                const r = await window.os.exec([['/usr/bin/service', '--json', 'status', 'compositor.service']], {{ stdin: '' }});
                if (r.status !== 0) return false;
                try {{
                    const u = JSON.parse(r.stdout).unit;
                    return u?.state === 'active' && u.pid !== {before_comp_pid};
                }} catch {{ return false; }}
            }})()"#
        ),
    )?;
    let (after_comp_pid, _after_shell_pid) = wait_desktop_ready(page)?;
    if after_comp_pid == before_comp_pid {
        return Err(CdpError::Message(format!(
            "compositor PID did not advance on restartGraphical: {after_comp_pid}"
        )));
    }
    let ended_banner = page.evaluate("document.querySelectorAll('.graphical-ended-banner').length")?;
    if ended_banner != 0 {
        return Err(CdpError::Message(format!(
            "unexpected .graphical-ended-banner after restartGraphical: {ended_banner}"
        )));
    }
    open_system_menu(page)?;
    click_menu_item(page, "System Settings")?;
    visible(page, r#".surface[data-app-id="settings"]"#)?;

    // 6. Phase 1 (#132): Ordered `reboot`, `reboot_to_boot_menu`, and `poweroff` from System Menu
    //    must complete cleanly without `serially` deadlock or spurious `.graphical-ended-banner`.
    // 6a. Normal Reboot reloads cleanly without `?boot_menu=1` or power error.
    page.evaluate("window.__e2ePowerMarker = 'pre-reboot'")?;
    open_system_menu(page)?;
    page.click_selector(r#"[data-sys-menu-action="reboot"]"#)?;
    page.wait_for(
        READY,
        POLL,
        "window.__e2ePowerMarker !== 'pre-reboot' && document.readyState === 'complete'",
    )?;
    wait_desktop_ready(page)?;
    let reboot_diag = page.evaluate(
        r#"({
            search: location.search,
            stage0: document.querySelectorAll('[data-stage0-menu]').length,
            powerErr: document.querySelectorAll('[data-power-error]').length,
        })"#,
    )?;
    if reboot_diag != json!({"search": "", "stage0": 0, "powerErr": 0}) {
        return Err(CdpError::Message(format!(
            "unexpected state after System Menu reboot: {reboot_diag}"
        )));
    }

    // 6b. Reboot to Boot Menu shuts down cleanly and reopens the Stage 0 boot menu.
    page.evaluate("window.__e2ePowerMarker = 'pre-boot-menu'")?;
    open_system_menu(page)?;
    page.click_selector(r#"[data-sys-menu-action="reboot-boot-menu"]"#)?;
    page.wait_for(
        READY,
        POLL,
        "window.__e2ePowerMarker !== 'pre-boot-menu' && document.querySelector('[data-stage0-menu]') !== null",
    )?;
    visible(page, "[data-stage0-menu]")?;
    page.click_selector("[data-stage0-boot-btn]")?;
    page.wait_for(
        READY,
        POLL,
        "document.querySelector('[data-stage0-menu]') === null",
    )?;
    wait_desktop_ready(page)?;

    // 6c. Power Off shuts down cleanly into `[data-poweroff-overlay="1"]` with no error/ended banner,
    //     and Power On boots back cleanly.
    open_system_menu(page)?;
    page.click_selector(r#"[data-sys-menu-action="poweroff"]"#)?;
    visible(page, r#"[data-poweroff-overlay="1"]"#)?;
    let poweroff_diag = page.evaluate(
        r#"({
            ended: document.querySelectorAll('.graphical-ended-banner').length,
            powerErr: document.querySelectorAll('[data-power-error]').length,
            powerOnBtn: document.querySelectorAll('[data-power-on-btn="1"]').length,
            bootMenuBtn: document.querySelectorAll('[data-power-on-boot-menu-btn="1"]').length,
        })"#,
    )?;
    if poweroff_diag != json!({"ended": 0, "powerErr": 0, "powerOnBtn": 1, "bootMenuBtn": 1}) {
        return Err(CdpError::Message(format!(
            "unexpected state on poweroff overlay: {poweroff_diag}"
        )));
    }
    page.evaluate("window.__e2ePowerMarker = 'pre-power-on'")?;
    page.click_selector(r#"[data-power-on-btn="1"]"#)?;
    page.wait_for(
        READY,
        POLL,
        "window.__e2ePowerMarker !== 'pre-power-on' && document.readyState === 'complete'",
    )?;
    wait_desktop_ready(page)?;
    no_exceptions(page)
}

fn desktop_shell(ctx: &SuiteContext<'_>) -> Result<()> {
    let (page, url) = (ctx.page, ctx.base_url);
    page.navigate(&format!("{url}/"))?;
    wait_desktop_ready(page)?;

    // 1. Launch Settings as a sandboxed opaque Document GUI app alongside Terminal & Files.
    open_system_menu(page)?;
    click_menu_item(page, "System Settings")?;
    visible(page, r#".surface[data-app-id="settings"]"#)?;
    let settings_frame = page.opaque_frame(r#".surface[data-app-id="settings"] iframe"#, READY)?;
    let settings_origin = settings_frame.evaluate("window.origin")?;
    if settings_origin != "null" {
        return Err(CdpError::Message(format!(
            "expected opaque origin 'null' for Settings iframe, got {settings_origin}"
        )));
    }

    // 2. Focus switching across Terminal, Files, and Settings (titlebar clicks + Dock activation).
    page.wait_for(
        READY,
        POLL,
        r#"document.querySelector('.surface[data-app-id="settings"]')?.dataset.focused === 'true'"#,
    )?;
    // Close Settings after verifying it maps, focuses, and runs in an opaque sandbox, then test
    // focus switching between side-by-side Terminal and Files, plus re-opening via Dock/Menu.
    page.click_selector(
        r#".surface[data-app-id="settings"] > .titlebar button[aria-label="Close"]"#,
    )?;
    page.wait_for(
        READY,
        POLL,
        r#"document.querySelector('.surface[data-app-id="settings"]') === null"#,
    )?;
    page.click_selector(r#".surface[data-app-id="files"] > .titlebar .title"#)?;
    page.wait_for(
        READY,
        POLL,
        r#"document.querySelector('.surface[data-app-id="files"]')?.dataset.focused === 'true'"#,
    )?;
    page.click_selector(r#".surface[data-app-id="terminal"] > .titlebar .title"#)?;
    page.wait_for(
        READY,
        POLL,
        r#"document.querySelector('.surface[data-app-id="terminal"]')?.dataset.focused === 'true' && document.querySelector('.surface[data-app-id="files"]')?.dataset.focused === 'false'"#,
    )?;

    // 4. Move Terminal by dragging its titlebar and verify updated coordinates.
    let resize_count = page.evaluate(
        r#"document.querySelectorAll('.surface[data-app-id="terminal"] .resize').length"#,
    )?;
    if resize_count != 8 {
        return Err(CdpError::Message(format!(
            "expected 8 resize handles on Terminal, got {resize_count}"
        )));
    }
    let (start_x, start_y, start_w, start_h) = surface_rect(page, "terminal")?;
    let title_pt = page.evaluate(
        r#"(() => {
            const el = document.querySelector('.surface[data-app-id="terminal"] > .titlebar .title');
            const r = el.getBoundingClientRect();
            return { x: r.left + r.width / 2, y: r.top + r.height / 2 };
        })()"#,
    )?;
    let (tx, ty) = (
        title_pt["x"].as_f64().unwrap(),
        title_pt["y"].as_f64().unwrap(),
    );
    let move_dx = if start_x > 220.0 { -80.0 } else { 80.0 };
    let move_dy = if start_y > 180.0 { -50.0 } else { 50.0 };
    page.drag(tx, ty, tx + move_dx, ty + move_dy, 8)?;
    page.wait_for(
        READY,
        POLL,
        &format!(
            r#"(() => {{
                const r = document.querySelector('.surface[data-app-id="terminal"]')?.getBoundingClientRect();
                return Boolean(r && Math.abs(r.left - {start_x}) >= 30 && Math.abs(r.top - {start_y}) >= 20);
            }})()"#
        ),
    )?;
    let (moved_x, moved_y, moved_w, moved_h) = surface_rect(page, "terminal")?;

    // 5. Resize Terminal via its SE corner handle and verify updated dimensions.
    let handle_pt = page.evaluate(
        r#"(() => {
            const el = document.querySelector('.surface[data-app-id="terminal"] .resize[data-edge="se"]');
            const r = el.getBoundingClientRect();
            return { x: r.left + r.width / 2, y: r.top + r.height / 2 };
        })()"#,
    )?;
    let (hx, hy) = (
        handle_pt["x"].as_f64().unwrap(),
        handle_pt["y"].as_f64().unwrap(),
    );
    let resize_dx = if moved_x + moved_w < 1260.0 { 70.0 } else { -70.0 };
    let resize_dy = if moved_y + moved_h < 820.0 { 55.0 } else { -55.0 };
    page.drag(hx, hy, hx + resize_dx, hy + resize_dy, 8)?;
    page.wait_for(
        READY,
        POLL,
        &format!(
            r#"(() => {{
                const r = document.querySelector('.surface[data-app-id="terminal"]')?.getBoundingClientRect();
                return Boolean(r && Math.abs(r.width - {moved_w}) >= 25 && Math.abs(r.height - {moved_h}) >= 20);
            }})()"#
        ),
    )?;
    let (final_x, final_y, final_w, final_h) = surface_rect(page, "terminal")?;
    let _ = (start_w, start_h);

    // 6. Wait for desktop-shell to persist `~/.config/os/desktop-layout.json`, cleanly reload,
    //    and verify Terminal restores its persisted window geometry across reload!
    page.wait_for(
        READY,
        POLL,
        &format!(
            r#"(async () => {{
                const r = await window.os.exec([['cat', '/root/.config/os/desktop-layout.json']], {{ stdin: '' }});
                if (r.status !== 0) return false;
                try {{
                    const layout = JSON.parse(r.stdout);
                    const displays = Object.values(layout.displays || {{}});
                    return displays.some(d => d?.terminal && Math.abs(d.terminal.rect.width - {final_w}) <= 12 && Math.abs(d.terminal.rect.height - {final_h}) <= 12);
                }} catch {{ return false; }}
            }})()"#
        ),
    )?;

    page.evaluate_async("window.os.closeCleanRoot()")?;
    page.navigate(&format!("{url}/"))?;
    wait_desktop_ready(page)?;
    let (restored_x, restored_y, restored_w, restored_h) = surface_rect(page, "terminal")?;
    if (restored_x - final_x).abs() > 16.0
        || (restored_y - final_y).abs() > 16.0
        || (restored_w - final_w).abs() > 16.0
        || (restored_h - final_h).abs() > 16.0
    {
        return Err(CdpError::Message(format!(
            "Terminal layout did not persist across reload: before=({final_x},{final_y},{final_w}x{final_h}) after=({restored_x},{restored_y},{restored_w}x{restored_h})"
        )));
    }
    no_exceptions(page)
}
