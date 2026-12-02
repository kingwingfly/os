use crate::cdp::{CdpError, OpaqueFrame, Page, Result};
use serde_json::json;
use std::time::Duration;

pub(super) struct Suite {
    pub name: &'static str,
    pub run: fn(&Page<'_>, &str) -> Result<()>,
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

fn desktop_boot(page: &Page<'_>, url: &str) -> Result<()> {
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
    Ok(())
}

fn stage0_menu(page: &Page<'_>, url: &str) -> Result<()> {
    page.navigate(&format!("{url}/?boot_menu=1"))?;
    visible(page, "[data-stage0-menu]")?;
    visible(page, r#"[data-stage0-entry-id="os-local.conf"]"#)?;
    page.wait_for(
        READY,
        POLL,
        "document.querySelector('[data-stage0-boot-btn]')?.disabled === false",
    )?;
    page.click_selector("[data-stage0-boot-btn]")?;
    page.wait_for(
        READY,
        POLL,
        "document.querySelector('[data-stage0-menu]') === null",
    )?;
    visible(page, "header.topbar")?;
    ready_terminal(page)?;
    page.wait_for(READY, POLL, "typeof window.os?.exec === 'function'")
}

fn browser_conformance(page: &Page<'_>, url: &str) -> Result<()> {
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
    let cmd = page.evaluate_async(
        r#"(async () => {
        let stdout = '', stderr = '';
        const r = await window.os.exec([['cat', '/proc/cmdline']], { stdin: '', onOutput(fd, text) {
            if (fd === 1) stdout += text;
            if (fd === 2) stderr += text;
        }});
        return { status: r.status, stdout: r.stdout || stdout, stderr };
    })()"#,
    )?;
    if cmd["status"] != 0
        || !cmd["stdout"]
            .as_str()
            .is_some_and(|out| out.contains("root=") || out.contains("init="))
    {
        return Err(CdpError::Message(format!("reading /proc/cmdline: {cmd}")));
    }
    if !page.exceptions().is_empty() {
        return Err(CdpError::Message(
            "uncaught page exceptions during browser conformance".into(),
        ));
    }
    Ok(())
}
