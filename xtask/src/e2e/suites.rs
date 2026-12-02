use crate::cdp::{CdpError, OpaqueFrame, Page, Result};
use serde_json::{Value, json};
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
    Suite {
        name: "local-isolation",
        run: local_isolation,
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
    no_exceptions(page)
}

fn no_exceptions(page: &Page<'_>) -> Result<()> {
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

fn stage0_menu(page: &Page<'_>, url: &str) -> Result<()> {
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

    let result = (|| {
        page.evaluate_async("window.os.closeCleanRoot()")?;
        page.navigate(&format!("{url}/?boot_menu=1"))?;
        visible(page, "[data-stage0-menu]")?;
        visible(page, r#"[data-stage0-entry-id="os-local.conf"].selected"#)?;
        let alternate = format!(r#"[data-stage0-entry-id="{ALT}"]"#);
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
            ready_terminal(page)?;
        }
        checked_command(page, &["sudo", "bootctl", "remove", ALT])?;
        no_exceptions(page)
    })();
    result.and(cleanup)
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
    let calls: Vec<_> = ["mount", "export", "desktop-actions"]
        .iter()
        .map(|name| json!({"stat":{"path":format!("/run/user/{uid}/{name}.sock")}}))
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
    wait_for_sockets(page, 1000)?;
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
        ...(typeof window.osUploads?.sha256 !== 'function' ? ['osUploads.sha256'] : [])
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
    let terminal = ready_terminal(page)?;
    terminal.fill_input("#term-input", "man open")?;
    terminal.press_key("Enter", "Enter", 13)?;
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

fn other_user_isolation(page: &Page<'_>, grant_id: &str) -> Result<()> {
    local_call(
        page,
        json!({"login":{"username":"bob","password":"local-e2e-password"}}),
        false,
    )?;
    page.evaluate("window.dispatchEvent(new Event('os:login-changed'))")?;
    let bob = local_call(page, json!("getcreds"), false)?;
    let uid = bob["uid"]
        .as_u64()
        .filter(|&id| id != 1000 && id != 0)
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
        {"stat":{"path":"/run/user/1000/export.sock"}},
        {"stat":{"path":"/run/user/1000/desktop-actions.sock"}},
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

fn local_isolation(page: &Page<'_>, url: &str) -> Result<()> {
    check_local_boot(page, url)?;
    let owner = local_call(page, json!("getcreds"), false)?;
    if owner["uid"] != 1000 || owner["user"] != "user" {
        return Err(CdpError::Message(format!(
            "unexpected initial account: {owner}"
        )));
    }
    let dir = "/home/user/e2e-private";
    checked_command(page, &["mkdir", "-m", "700", dir])?;
    checked_command(
        page,
        &[
            "sh",
            "-c",
            "umask 077 && echo owner-only > /home/user/e2e-private/note.txt",
        ],
    )?;
    owner_desktop_actions(page, "/home/user/e2e-private/note.txt")?;
    local_call(
        page,
        json!({"useradd":{"name":"bob","password":"local-e2e-password","create_home":true}}),
        true,
    )?;
    let published = checked_command(page, &["exportctl", "publish", "--ipc-only", "--json", dir])?;
    let reply: Value = serde_json::from_str(&published)
        .map_err(|e| CdpError::Message(format!("invalid exportctl reply: {e} ({published})")))?;
    let grant = &reply["export"];
    let id = grant["id"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| CdpError::Message(format!("missing export id: {grant}")))?;
    let result = if grant["owner_uid"] == 1000 {
        other_user_isolation(page, id)
    } else {
        Err(CdpError::Message(format!(
            "incorrect IPC export owner: {grant}"
        )))
    };
    let cleanup = (|| {
        local_call(page, json!("logout"), false)?;
        page.evaluate("window.dispatchEvent(new Event('os:login-changed'))")?;
        wait_for_sockets(page, 1000)?;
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
