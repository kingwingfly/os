//! Browser-hosted sign-in and session selection. The authority owns authentication.
use leptos::prelude::*;
use serde::Deserialize;
use wasm_bindgen::{JsCast, prelude::*};
use wasm_bindgen_futures::{JsFuture, spawn_local};

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(js_namespace = osGreeter)]
    fn target() -> String;
    #[wasm_bindgen(js_namespace = osGreeter)]
    fn identity() -> js_sys::Promise;
    #[wasm_bindgen(js_namespace = osGreeter)]
    fn enter(mode: &str, target: &str, username: &str, password: &str, scope_json: &str) -> js_sys::Promise;
    #[wasm_bindgen(js_namespace = osGreeter)]
    fn lifecycle(operation: &str) -> js_sys::Promise;
}
fn default_registration_mode() -> String {
    "closed".into()
}

#[derive(Deserialize)]
struct Identity {
    user: String,
    signed_in: bool,
    can_end: bool,
    root: bool,
    #[serde(default = "default_registration_mode")]
    registration_mode: String,
    #[serde(default)]
    registration_enabled: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
struct LocalAccountOption {
    username: String,
    uid: u32,
    #[allow(dead_code)]
    home: String,
    has_password: bool,
}

#[derive(Deserialize)]
struct LockStatus {
    username: String,
    #[allow(dead_code)]
    uid: u32,
    has_password: bool,
    #[serde(default)]
    accounts: Vec<LocalAccountOption>,
}

fn focus_element_by_id(id: &'static str) {
    if let Some(win) = web_sys::window() {
        let cb = wasm_bindgen::closure::Closure::once(move || {
            if let Some(el) = web_sys::window()
                .and_then(|w| w.document())
                .and_then(|d| d.get_element_by_id(id))
                .and_then(|e| e.dyn_into::<web_sys::HtmlElement>().ok())
            {
                let _ = el.focus();
            }
        });
        let _ = win.set_timeout_with_callback_and_timeout_and_arguments_0(
            cb.as_ref().unchecked_ref(),
            0,
        );
        cb.forget();
    }
}

#[component]
pub fn Greeter(
    #[prop(optional)] in_session: bool,
    #[prop(optional)] initial_switch_mode: Option<RwSignal<bool>>,
    #[prop(optional)] on_dismiss: Option<Callback<()>>,
    #[prop(optional)] clock_time: Option<RwSignal<String>>,
    #[prop(optional)] clock_date: Option<RwSignal<String>>,
    #[prop(optional)] fallback_user: Option<Signal<String>>,
) -> impl IntoView {
    if in_session {
        let initial_user = fallback_user
            .map(|sig| sig.get_untracked())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "user".into());
        let username = RwSignal::new(initial_user.clone());
        let has_password = RwSignal::new(false);
        let accounts = RwSignal::new(Vec::<LocalAccountOption>::new());
        let switch_mode = RwSignal::new(
            initial_switch_mode
                .map(|s| s.get_untracked())
                .unwrap_or(false),
        );
        let selected_account = RwSignal::new(initial_user);
        let ready = RwSignal::new(false);
        let password = RwSignal::new(String::new());
        let busy = RwSignal::new(false);
        let error = RwSignal::new(String::new());

        if let Some(ext_mode) = initial_switch_mode {
            Effect::new(move |_| {
                let want_switch = ext_mode.get();
                switch_mode.set(want_switch);
                error.set(String::new());
                password.set(String::new());
            });
        }

        spawn_local(async move {
            if let Ok(val) = JsFuture::from(crate::desktop::bridge_greeter_status()).await
                && let Ok(status) = serde_wasm_bindgen::from_value::<LockStatus>(val)
            {
                if !status.username.is_empty() {
                    username.set(status.username.clone());
                    selected_account.set(status.username);
                }
                has_password.set(status.has_password);
                accounts.set(status.accounts);
                if !switch_mode.get_untracked() && status.has_password {
                    focus_element_by_id("lock-password");
                }
            }
            ready.set(true);
        });

        let unlock = move || {
            if busy.get_untracked() {
                return;
            }
            busy.set(true);
            error.set(String::new());
            let secret = password.get_untracked();
            password.set(String::new());
            spawn_local(async move {
                match JsFuture::from(crate::desktop::bridge_stop_greeter(&secret)).await {
                    Ok(_) => {
                        if let Some(cb) = on_dismiss {
                            cb.run(());
                        }
                    }
                    Err(err) => {
                        let errno = js_sys::Reflect::get(&err, &JsValue::from_str("errno"))
                            .ok()
                            .and_then(|v| v.as_string());
                        if errno.as_deref() == Some("EACCES") {
                            error.set("Incorrect password. Please try again.".into());
                        } else {
                            let msg = crate::js_message(err);
                            if msg == "Operation failed" && has_password.get_untracked() {
                                error.set("Incorrect password. Please try again.".into());
                            } else {
                                error.set(msg);
                            }
                        }
                        if has_password.get_untracked() {
                            focus_element_by_id("lock-password");
                        }
                    }
                }
                busy.set(false);
            });
        };

        let switch_to_selected = move || {
            if busy.get_untracked() {
                return;
            }
            let target = selected_account.get_untracked();
            if target == username.get_untracked() {
                unlock();
                return;
            }
            busy.set(true);
            error.set(String::new());
            let secret = password.get_untracked();
            password.set(String::new());
            spawn_local(async move {
                match JsFuture::from(crate::desktop::bridge_switch_local_user(&target, &secret)).await {
                    Ok(_) => {
                        if let Some(cb) = on_dismiss {
                            cb.run(());
                        }
                    }
                    Err(err) => {
                        let msg = crate::js_message(err.clone());
                        let errno = js_sys::Reflect::get(&err, &JsValue::from_str("errno"))
                            .ok()
                            .and_then(|v| v.as_string());
                        if !msg.is_empty() && msg != "Operation failed" && msg != "Permission denied" {
                            error.set(msg);
                        } else if errno.as_deref() == Some("EACCES") {
                            error.set("Incorrect password. Please try again.".into());
                        } else {
                            error.set(msg);
                        }
                        focus_element_by_id("switch-password");
                    }
                }
                busy.set(false);
            });
        };

        let selected_option = move || {
            let sel = selected_account.get();
            accounts.with(|list| list.iter().find(|a| a.username == sel).cloned())
        };

        let avatar_initial = move || {
            username
                .get()
                .chars()
                .next()
                .map(|c| c.to_ascii_uppercase().to_string())
                .unwrap_or_else(|| "U".into())
        };
        let hero_time = move || clock_time.map(|s| s.get()).unwrap_or_default();
        let hero_date = move || clock_date.map(|s| s.get()).unwrap_or_default();

        return view! {
            <div class="greeter greeter-lock-shell">
                <Show when=move || !hero_time().is_empty()>
                    <div class="greeter-lock-hero" aria-hidden="true">
                        <div class="greeter-lock-date">{hero_date}</div>
                        <div class="greeter-lock-time">{hero_time}</div>
                    </div>
                </Show>
                <section
                    class="greeter-card greeter-lock-card"
                    role="dialog"
                    aria-modal="true"
                    data-role="greeter"
                    aria-labelledby="greeter-title"
                    on:keydown=move |e: web_sys::KeyboardEvent| {
                        crate::trap_tab_focus(&e, ".greeter-lock-card");
                    }
                >
                    <Show
                        when=move || switch_mode.get()
                        fallback=move || view! {
                            <div class="greeter-lock-avatar" aria-hidden="true">{avatar_initial}</div>
                            <h1 id="greeter-title" class="greeter-lock-user">{move || username.get()}</h1>
                            <p class="greeter-lock-subtitle">
                                <svg class="greeter-lock-icon" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                                    <rect x="3.5" y="7" width="9" height="6.5" rx="1.8"/>
                                    <path d="M5.5 7V5a2.5 2.5 0 0 1 5 0v2"/>
                                </svg>
                                <span>"Session Locked"</span>
                            </p>
                            <Show
                                when=move || has_password.get()
                                fallback=move || view! {
                                    <button
                                        type="button"
                                        class="primary greeter-unlock-btn"
                                        disabled=move || busy.get() || !ready.get()
                                        on:click=move |_| unlock()
                                    >
                                        {move || if busy.get() { "Unlocking…" } else { "Unlock" }}
                                    </button>
                                    <Show when=move || ready.get()>
                                        <p class="greeter-lock-hint">
                                            "No password set"
                                            <span
                                                class="info-tip"
                                                tabindex="0"
                                                role="img"
                                                aria-label="More info"
                                                data-tooltip=move || format!("Run sudo passwd {} in Terminal to set a password.", username.get())
                                            >
                                                "i"
                                            </span>
                                        </p>
                                    </Show>
                                }
                            >
                                <form class="greeter-lock-form" on:submit=move |event| {
                                    event.prevent_default();
                                    unlock();
                                }>
                                    <label class="sr-only" for="lock-password">"Password"</label>
                                    <input
                                        id="lock-password"
                                        name="password"
                                        type="password"
                                        autocomplete="current-password"
                                        placeholder="Enter password"
                                        required
                                        disabled=move || busy.get()
                                        prop:value=move || password.get()
                                        on:input=move |event| password.set(event_target_value(&event))
                                    />
                                    <button type="submit" class="primary greeter-unlock-btn" disabled=move || busy.get()>
                                        {move || if busy.get() { "Unlocking…" } else { "Unlock" }}
                                    </button>
                                </form>
                            </Show>
                            <p class="greeter-error" role="alert">{move || error.get()}</p>
                            <div class="greeter-lock-footer">
                                <Show when=move || accounts.with(|list| list.len() > 1)>
                                    <button
                                        type="button"
                                        class="greeter-footer-btn"
                                        on:click=move |_| {
                                            error.set(String::new());
                                            password.set(String::new());
                                            switch_mode.set(true);
                                        }
                                    >
                                        "Switch local account"
                                    </button>
                                </Show>
                                <a href="/login.html">"Cloud & session picker…"</a>
                            </div>
                        }
                    >
                        <h1 id="greeter-title" class="greeter-lock-user">"Switch Local Account"</h1>
                        <div
                            class="greeter-account-list"
                            role="radiogroup"
                            aria-label="Local accounts"
                            on:keydown=move |e: web_sys::KeyboardEvent| {
                                let list = accounts.get_untracked();
                                let cur = selected_account.get_untracked();
                                let idx = list.iter().position(|a| a.username == cur);
                                if let Some(next_idx) = crate::next_cycle_index(&e.key(), idx, list.len()) {
                                    e.prevent_default();
                                    let next_acc = list[next_idx].username.clone();
                                    error.set(String::new());
                                    password.set(String::new());
                                    selected_account.set(next_acc);
                                    crate::focus_selector_async(".greeter-account-list [role=\"radio\"][aria-checked=\"true\"]");
                                }
                            }
                        >
                            {move || {
                                let cur_name = username.get();
                                let sel_name = selected_account.get();
                                accounts.get().into_iter().map(move |acc| {
                                    let acc_name = acc.username.clone();
                                    let acc_name_click = acc.username.clone();
                                    let is_current = acc.username == cur_name;
                                    let is_selected = acc.username == sel_name;
                                    let acc_has_pw = acc.has_password;
                                    let initial = acc
                                        .username
                                        .chars()
                                        .next()
                                        .map(|c| c.to_ascii_uppercase().to_string())
                                        .unwrap_or_else(|| "U".into());
                                    let meta = if is_current {
                                        format!("uid {} · current", acc.uid)
                                    } else if acc.has_password {
                                        format!("uid {}", acc.uid)
                                    } else {
                                        format!("uid {} · no password", acc.uid)
                                    };
                                    view! {
                                        <button
                                            type="button"
                                            role="radio"
                                            class="greeter-account-item"
                                            class:selected=is_selected
                                            aria-checked=is_selected.to_string()
                                            tabindex=if is_selected { "0" } else { "-1" }
                                            on:click=move |_| {
                                                error.set(String::new());
                                                password.set(String::new());
                                                selected_account.set(acc_name_click.clone());
                                                if acc_has_pw {
                                                    if is_current {
                                                        focus_element_by_id("lock-password");
                                                    } else {
                                                        focus_element_by_id("switch-password");
                                                    }
                                                }
                                            }
                                        >
                                            <span class="greeter-account-avatar" aria-hidden="true">{initial}</span>
                                            <span class="greeter-account-meta">
                                                <strong>{acc_name}</strong>
                                                <small>{meta}</small>
                                            </span>
                                        </button>
                                    }
                                }).collect_view()
                            }}
                        </div>
                        {move || {
                            let cur = username.get();
                            let sel = selected_account.get();
                            let opt = selected_option();
                            let is_current = sel == cur;
                            let needs_pw = opt.as_ref().map(|a| a.has_password).unwrap_or(has_password.get());
                            if is_current {
                                if needs_pw {
                                    view! {
                                        <form class="greeter-lock-form" on:submit=move |event| {
                                            event.prevent_default();
                                            unlock();
                                        }>
                                            <label class="sr-only" for="lock-password">"Password"</label>
                                            <input
                                                id="lock-password"
                                                name="password"
                                                type="password"
                                                autocomplete="current-password"
                                                placeholder=format!("Password for {sel}")
                                                required
                                                disabled=move || busy.get()
                                                prop:value=move || password.get()
                                                on:input=move |event| password.set(event_target_value(&event))
                                            />
                                            <button type="submit" class="primary greeter-unlock-btn" disabled=move || busy.get()>
                                                {move || if busy.get() { "Unlocking…" } else { "Unlock" }}
                                            </button>
                                        </form>
                                    }.into_any()
                                } else {
                                    let label = format!("Return to {sel}");
                                    view! {
                                        <button
                                            type="button"
                                            class="primary greeter-unlock-btn"
                                            disabled=move || busy.get() || !ready.get()
                                            on:click=move |_| unlock()
                                        >
                                            {label}
                                        </button>
                                    }.into_any()
                                }
                            } else if needs_pw {
                                let placeholder = format!("Password for {sel}");
                                let btn_label = format!("Sign in as {sel}");
                                view! {
                                    <form class="greeter-lock-form" on:submit=move |event| {
                                        event.prevent_default();
                                        switch_to_selected();
                                    }>
                                        <label class="sr-only" for="switch-password">"Account password"</label>
                                        <input
                                            id="switch-password"
                                            name="password"
                                            type="password"
                                            autocomplete="current-password"
                                            placeholder=placeholder
                                            required
                                            disabled=move || busy.get()
                                            prop:value=move || password.get()
                                            on:input=move |event| password.set(event_target_value(&event))
                                        />
                                        <button type="submit" class="primary greeter-unlock-btn" disabled=move || busy.get()>
                                            {move || if busy.get() { "Switching…".into() } else { btn_label.clone() }}
                                        </button>
                                    </form>
                                }.into_any()
                            } else {
                                let hint_tip = format!("Run sudo passwd {sel} in Terminal first to sign in as {sel}.");
                                view! {
                                    <p class="greeter-lock-hint">
                                        "Password required"
                                        <span
                                            class="info-tip"
                                            tabindex="0"
                                            role="img"
                                            aria-label="More info"
                                            data-tooltip=hint_tip
                                        >
                                            "i"
                                        </span>
                                    </p>
                                }.into_any()
                            }
                        }}
                        <p class="greeter-error" role="alert">{move || error.get()}</p>
                        <div class="greeter-lock-footer">
                            <button
                                type="button"
                                class="greeter-footer-btn"
                                on:click=move |_| {
                                    error.set(String::new());
                                    password.set(String::new());
                                    selected_account.set(username.get_untracked());
                                    switch_mode.set(false);
                                }
                            >
                                "Back to Lock Screen"
                            </button>
                            <a href="/login.html">"Cloud & session picker…"</a>
                        </div>
                    </Show>
                </section>
            </div>
        }.into_any();
    }
    let selected = RwSignal::new(target());
    let auth_tab = RwSignal::new("signin");
    let username = RwSignal::new(String::new());
    let password = RwSignal::new(String::new());
    let confirm_password = RwSignal::new(String::new());
    let current = RwSignal::new(String::new());
    let signed_in = RwSignal::new(false);
    let registration_mode = RwSignal::new(default_registration_mode());
    let registration_enabled = RwSignal::new(false);
    let busy = RwSignal::new(false);
    let known = RwSignal::new(false);
    let can_end = RwSignal::new(false);
    let root = RwSignal::new(false);
    let notice = RwSignal::new(String::new());
    let error = RwSignal::new(String::new());
    let refresh = move || {
        if busy.get_untracked() {
            return;
        }
        busy.set(true);
        error.set(String::new());
        spawn_local(async move {
            match JsFuture::from(identity()).await {
                Ok(value) => match serde_wasm_bindgen::from_value::<Identity>(value) {
                    Ok(who) => {
                        current.set(who.user);
                        signed_in.set(who.signed_in);
                        can_end.set(who.can_end);
                        root.set(who.root);
                        registration_mode.set(crate::cloud_panel::normalize_registration_mode(
                            &who.registration_mode,
                        ));
                        registration_enabled.set(who.registration_enabled);
                        known.set(true);
                    }
                    Err(_) => error.set("The account response could not be read.".into()),
                },
                Err(value) => error.set(crate::js_message(value)),
            }
            busy.set(false);
        });
    };
    refresh();
    let stop = move |operation: &'static str| {
        if busy.get_untracked() {
            return;
        }
        busy.set(true);
        error.set(String::new());
        notice.set(
            if operation == "end" {
                "Ending this session…"
            } else {
                "Restarting this Machine…"
            }
            .into(),
        );
        spawn_local(async move {
            match JsFuture::from(lifecycle(operation)).await {
                Ok(_) => notice.set(
                    if operation == "end" {
                        "Session ended. Choose a session to start again."
                    } else {
                        "Machine restarted. Files and account settings are preserved."
                    }
                    .into(),
                ),
                Err(value) => {
                    notice.set(String::new());
                    error.set(crate::js_message(value));
                }
            }
            busy.set(false);
            // Keep failure feedback visible; refresh after successful completion only.
            if error.get_untracked().is_empty() {
                refresh();
            }
        });
    };
    // Phase 1 (#132): Cloud sign-in authenticates your account only; `/mnt/cloud` is opt-in.
    let scope_cloud_fs = RwSignal::new(crate::cloud_panel::DEFAULT_SCOPE_CLOUD_FS);
    let scope_dev_archive = RwSignal::new(true);
    let scope_dev_media = RwSignal::new(true);
    let scope_dev_snd = RwSignal::new(true);
    let scope_containers = RwSignal::new(true);
    let scope_relay = RwSignal::new(false);
    let scope_volumes = RwSignal::new(false);
    let scope_volume_ids = RwSignal::new(String::new());
    let scope_volumes_ro = RwSignal::new(false);

    let build_scope_json = move || {
        let mut devices = Vec::new();
        if scope_dev_archive.get_untracked() {
            devices.push("archive");
        }
        if scope_dev_media.get_untracked() {
            devices.push("media");
        }
        if scope_dev_snd.get_untracked() {
            devices.push("snd");
        }
        let volumes = scope_volumes.get_untracked();
        let volume_ids: Vec<String> = if volumes {
            scope_volume_ids
                .get_untracked()
                .split(|c: char| c == ',' || c.is_whitespace())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect()
        } else {
            Vec::new()
        };
        serde_json::json!({
            "cloud_fs": scope_cloud_fs.get_untracked(),
            "devices": devices,
            "containers": scope_containers.get_untracked(),
            "relay": scope_relay.get_untracked(),
            "volumes": volumes,
            "volume_ids": volume_ids,
            "volumes_ro": volumes && scope_volumes_ro.get_untracked(),
        })
        .to_string()
    };

    let scope_summary = move || {
        let mut parts: Vec<String> = Vec::new();
        if scope_cloud_fs.get() {
            parts.push("/mnt/cloud".into());
        }
        let dev_count = [
            scope_dev_archive.get(),
            scope_dev_media.get(),
            scope_dev_snd.get(),
        ]
        .into_iter()
        .filter(|&v| v)
        .count();
        if dev_count > 0 {
            parts.push(format!(
                "{dev_count} device{}",
                if dev_count == 1 { "" } else { "s" }
            ));
        }
        if scope_containers.get() {
            parts.push("containers".into());
        }
        if scope_relay.get() {
            parts.push("relay".into());
        }
        if scope_volumes.get() {
            parts.push(if scope_volumes_ro.get() {
                "volumes (ro)".into()
            } else {
                "volumes".into()
            });
        }
        if parts.is_empty() {
            "Requested scopes (none)".into()
        } else {
            format!("Requested scopes ({})", parts.join(", "))
        }
    };

    let submit = move |mode: &'static str| {
        if busy.get_untracked() {
            return;
        }
        let mut user_value = username.get_untracked();
        let secret = password.get_untracked();
        if mode == "register" {
            if !registration_enabled.get_untracked() {
                error.set(
                    crate::cloud_panel::registration_disabled_note(
                        &registration_mode.get_untracked(),
                    )
                    .into(),
                );
                return;
            }
            if signed_in.get_untracked() {
                error.set(
                    "Sign out of your current Cloud account before creating a new account.".into(),
                );
                return;
            }
            match crate::cloud_panel::validate_registration_username(&user_value) {
                Ok(valid) => user_value = valid,
                Err(msg) => {
                    error.set(msg.into());
                    return;
                }
            }
            let confirm = confirm_password.get_untracked();
            if let Err(msg) = crate::cloud_panel::validate_registration_passwords(&secret, &confirm) {
                error.set(msg.into());
                return;
            }
            confirm_password.set(String::new());
        }
        busy.set(true);
        error.set(String::new());
        password.set(String::new());
        let scope_json = build_scope_json();
        let promise = enter(
            mode,
            &selected.get_untracked(),
            &user_value,
            &secret,
            &scope_json,
        );
        spawn_local(async move {
            if let Err(value) = JsFuture::from(promise).await {
                error.set(crate::js_message(value));
            }
            busy.set(false);
        });
    };
    let register_user_hint = move || {
        let raw = username.get();
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        crate::cloud_panel::validate_registration_username(trimmed).err()
    };
    let register_confirm_hint = move || {
        let pw = password.get();
        let confirm = confirm_password.get();
        if confirm.is_empty() {
            return None;
        }
        if pw != confirm {
            Some("Passphrase confirmation does not match.")
        } else {
            None
        }
    };
    let theme = RwSignal::new({
        let cur = web_sys::window()
            .and_then(|w| w.document())
            .and_then(|d| d.document_element())
            .and_then(|el| el.get_attribute("data-theme"));
        if cur.as_deref() == Some("dark") {
            "dark".to_string()
        } else {
            "light".to_string()
        }
    });
    let toggle_theme = move |_| {
        let next = if theme.get_untracked() == "dark" {
            "light"
        } else {
            "dark"
        };
        theme.set(next.into());
        if let Some(win) = web_sys::window() {
            if let Some(doc) = win.document()
                && let Some(el) = doc.document_element()
            {
                let _ = el.set_attribute("data-theme", next);
            }
            if let Ok(Some(storage)) = win.local_storage() {
                let _ = storage.set_item("os-theme", next);
            }
        }
    };
    view! {
        <main class="greeter">
            <section class="greeter-card greeter-login-card" role="dialog" aria-modal="true" data-role="greeter" aria-labelledby="greeter-title">
                <header class="greeter-header">
                    <div class="greeter-brand">
                        <div class="greeter-emblem" aria-hidden="true">
                            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round">
                                <rect x="3" y="4" width="18" height="13" rx="3"/>
                                <path d="M8 20h8M12 17v3"/>
                                <path d="M7.5 10.5l2.2 2-2.2 2M12 12.5h4"/>
                            </svg>
                        </div>
                        <div class="greeter-brand-text">
                            <h1 id="greeter-title">"OS"</h1>
                            <p class="greeter-subtitle">"Browser OS"</p>
                        </div>
                    </div>
                    <button
                        type="button"
                        class="greeter-theme-btn"
                        aria-label="Toggle color theme"
                        data-tooltip="Switch Light / Dark theme"
                        data-tooltip-align="end"
                        on:click=toggle_theme
                    >
                        {move || if theme.get() == "dark" { "Light" } else { "Dark" }}
                    </button>
                </header>

                <fieldset class="greeter-target-fieldset" disabled=move || busy.get()>
                    <legend>"Session"</legend>
                    <div class="greeter-segmented">
                        <label class="greeter-seg-opt">
                            <input
                                type="radio"
                                name="session-target"
                                value="desktop"
                                prop:checked=move || selected.get() == "desktop"
                                on:change=move |_| selected.set("desktop".into())
                            />
                            <svg class="greeter-seg-ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                                <rect x="3" y="4" width="18" height="12" rx="2.5"/>
                                <path d="M8 20h8M12 16v4"/>
                            </svg>
                            <span>"Desktop"</span>
                        </label>
                        <label class="greeter-seg-opt">
                            <input
                                type="radio"
                                name="session-target"
                                value="shell"
                                prop:checked=move || selected.get() == "shell"
                                on:change=move |_| selected.set("shell".into())
                            />
                            <svg class="greeter-seg-ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                                <rect x="3" y="4" width="18" height="16" rx="2.5"/>
                                <path d="M7.5 9.5l3 2.5-3 2.5M12.5 14.5h4"/>
                            </svg>
                            <span>"Shell"</span>
                        </label>
                    </div>
                </fieldset>

                <Show when=move || known.get()>
                    <div class="greeter-quick-panel">
                        <div class="greeter-account-status">
                            <span class=move || if signed_in.get() { "greeter-dot online" } else { "greeter-dot" } aria-hidden="true"></span>
                            <p class="greeter-account">
                                {move || if signed_in.get() {
                                    format!("Signed in as {}", current.get())
                                } else {
                                    "Local mode".into()
                                }}
                                <Show when=move || signed_in.get()>
                                    <span
                                        class="info-tip"
                                        tabindex="0"
                                        role="img"
                                        aria-label="More info"
                                        data-tooltip="Your local OS account stays independent of Cloud."
                                    >
                                        "i"
                                    </span>
                                </Show>
                            </p>
                        </div>
                        <button
                            type="button"
                            class=move || if signed_in.get() { "primary greeter-btn-full" } else { "greeter-btn-secondary greeter-btn-full" }
                            disabled=move || busy.get()
                            on:click=move |_| submit("current")
                        >
                            {move || if signed_in.get() { format!("Continue with Cloud ({})", current.get()) } else { "Continue offline (local)".into() }}
                        </button>
                        <Show when=move || signed_in.get()>
                            <button
                                type="button"
                                class="greeter-btn-ghost greeter-btn-full"
                                disabled=move || busy.get()
                                on:click=move |_| submit("guest")
                            >
                                "Sign out & continue offline"
                            </button>
                        </Show>
                    </div>
                </Show>

                <Show when=move || !known.get() && !busy.get()>
                    <button type="button" class="greeter-btn-secondary greeter-btn-full" on:click=move |_| refresh()>"Retry connection"</button>
                </Show>

                <div class="greeter-divider" aria-hidden="true">
                    <span>{move || if signed_in.get() { "Switch Cloud account" } else { "Optional Cloud sign-in" }}</span>
                </div>

                <form
                    class="greeter-cloud-form"
                    on:submit=move |event| {
                        event.prevent_default();
                        if auth_tab.get_untracked() == "register" {
                            submit("register");
                        } else {
                            submit("login");
                        }
                    }
                >
                    <div class="greeter-form-head">
                        <h2>
                            {move || if auth_tab.get() == "register" { "Create Cloud account" } else { "Cloud sign-in" }}
                            <Show
                                when=move || auth_tab.get() == "register"
                                fallback=move || view! {
                                    <span
                                        class="info-tip"
                                        tabindex="0"
                                        role="img"
                                        aria-label="More info"
                                        data-tooltip=crate::cloud_panel::CLOUD_MOUNT_EXPLICIT_NOTE
                                    >
                                        "i"
                                    </span>
                                }
                            >
                                <span
                                    class="pqc-badge"
                                    tabindex="0"
                                    data-tooltip="Post-quantum encryption (CNSA 2.0: ML-KEM-1024 + ML-DSA-87 + Argon2id + AES-256-GCM). Passphrase never leaves your browser."
                                >
                                    "PQC"
                                </span>
                            </Show>
                        </h2>
                    </div>
                    <div
                        class="cloud-auth-tabs"
                        role="tablist"
                        aria-label="Cloud authentication mode"
                    >
                        <button
                            type="button"
                            role="tab"
                            class="cloud-auth-tab"
                            class:active=move || auth_tab.get() == "signin"
                            aria-selected=move || (auth_tab.get() == "signin").to_string()
                            data-cloud-tab="signin"
                            disabled=move || busy.get()
                            on:click=move |_| {
                                auth_tab.set("signin");
                                confirm_password.set(String::new());
                                error.set(String::new());
                            }
                        >
                            "Sign in"
                        </button>
                        <button
                            type="button"
                            role="tab"
                            class="cloud-auth-tab"
                            class:active=move || auth_tab.get() == "register"
                            aria-selected=move || (auth_tab.get() == "register").to_string()
                            data-cloud-tab="register"
                            disabled=move || busy.get()
                            on:click=move |_| {
                                auth_tab.set("register");
                                password.set(String::new());
                                confirm_password.set(String::new());
                                error.set(String::new());
                            }
                        >
                            "Create account"
                        </button>
                    </div>
                    <Show
                        when=move || auth_tab.get() == "register"
                        fallback=move || view! {
                            <div class="greeter-field">
                                <label for="login-user">"Username"</label>
                                <input
                                    id="login-user"
                                    name="username"
                                    placeholder="e.g. root"
                                    autocomplete="username"
                                    required
                                    maxlength="64"
                                    disabled=move || busy.get()
                                    prop:value=move || username.get()
                                    on:input=move |event| username.set(event_target_value(&event))
                                />
                            </div>
                            <div class="greeter-field">
                                <label for="login-password">"Password"</label>
                                <input
                                    id="login-password"
                                    name="password"
                                    type="password"
                                    placeholder="Enter password"
                                    autocomplete="current-password"
                                    required
                                    disabled=move || busy.get()
                                    prop:value=move || password.get()
                                    on:input=move |event| password.set(event_target_value(&event))
                                />
                            </div>
                        }
                    >
                        <Show when=move || !registration_enabled.get()>
                            <p
                                class="greeter-form-hint cloud-register-disabled-note"
                                role="status"
                            >
                                {move || crate::cloud_panel::registration_disabled_note(&registration_mode.get())}
                            </p>
                        </Show>
                        <Show when=move || signed_in.get() && registration_enabled.get()>
                            <p class="greeter-form-hint" role="status">
                                "Sign out of your current Cloud account above before registering a new account."
                            </p>
                        </Show>
                        <div class="greeter-field">
                            <label for="register-user">
                                "Username"
                                <span
                                    class="info-tip"
                                    tabindex="0"
                                    role="img"
                                    aria-label="More info"
                                    data-tooltip="Start with a lowercase letter; up to 32 lowercase letters, digits, _ or -. Reserved names (root, admin, system, guest, root-*) are disallowed."
                                >
                                    "i"
                                </span>
                            </label>
                            <input
                                id="register-user"
                                name="register_username"
                                placeholder="e.g. alice"
                                autocomplete="username"
                                required
                                maxlength="32"
                                pattern="[a-z][a-z0-9_-]{0,31}"
                                disabled=move || busy.get()
                                prop:value=move || username.get()
                                on:input=move |event| {
                                    username.set(event_target_value(&event));
                                    error.set(String::new());
                                }
                            />
                            <Show when=move || register_user_hint().is_some()>
                                <p class="greeter-error" role="alert">
                                    {move || register_user_hint().unwrap_or_default()}
                                </p>
                            </Show>
                        </div>
                        <div class="greeter-field">
                            <label for="register-password">
                                "Password"
                                <span
                                    class="info-tip"
                                    tabindex="0"
                                    role="img"
                                    aria-label="More info"
                                    data-tooltip="Derived locally — never sent to server."
                                >
                                    "i"
                                </span>
                            </label>
                            <input
                                id="register-password"
                                name="register_password"
                                type="password"
                                placeholder="Create passphrase (stays on device)"
                                autocomplete="new-password"
                                required
                                maxlength="512"
                                disabled=move || busy.get()
                                prop:value=move || password.get()
                                on:input=move |event| {
                                    password.set(event_target_value(&event));
                                    error.set(String::new());
                                }
                            />
                        </div>
                        <div class="greeter-field">
                            <label for="register-password-confirm">"Confirm password"</label>
                            <input
                                id="register-password-confirm"
                                name="register_password_confirm"
                                type="password"
                                placeholder="Re-enter password"
                                autocomplete="new-password"
                                required
                                maxlength="512"
                                disabled=move || busy.get()
                                prop:value=move || confirm_password.get()
                                on:input=move |event| {
                                    confirm_password.set(event_target_value(&event));
                                    error.set(String::new());
                                }
                            />
                            <Show when=move || register_confirm_hint().is_some()>
                                <p class="greeter-error" role="alert">
                                    {move || register_confirm_hint().unwrap_or_default()}
                                </p>
                            </Show>
                        </div>
                    </Show>
                    <details class="greeter-scopes">
                        <summary>{scope_summary}</summary>
                        <fieldset class="greeter-scope-box" disabled=move || busy.get()>
                            <p class="greeter-form-hint">{crate::cloud_panel::CLOUD_MOUNT_EXPLICIT_NOTE}</p>
                            <div class="greeter-scope-grid">
                                <label class="greeter-check-row">
                                    <input type="checkbox" name="cloud_fs" prop:checked=move || scope_cloud_fs.get()
                                        on:change=move |e| scope_cloud_fs.set(event_target_checked(&e))/>
                                    <span>"Cloud filesystem ("<code>"/mnt/cloud"</code>")"</span>
                                </label>
                                <label class="greeter-check-row">
                                    <input type="checkbox" name="dev_archive" prop:checked=move || scope_dev_archive.get()
                                        on:change=move |e| scope_dev_archive.set(event_target_checked(&e))/>
                                    <span>"Device: "<code>"/dev/archive"</code></span>
                                </label>
                                <label class="greeter-check-row">
                                    <input type="checkbox" name="dev_media" prop:checked=move || scope_dev_media.get()
                                        on:change=move |e| scope_dev_media.set(event_target_checked(&e))/>
                                    <span>"Device: "<code>"/dev/media"</code></span>
                                </label>
                                <label class="greeter-check-row">
                                    <input type="checkbox" name="dev_snd" prop:checked=move || scope_dev_snd.get()
                                        on:change=move |e| scope_dev_snd.set(event_target_checked(&e))/>
                                    <span>"Device: "<code>"/dev/snd"</code></span>
                                </label>
                                <label class="greeter-check-row">
                                    <input type="checkbox" name="containers" prop:checked=move || scope_containers.get()
                                        on:change=move |e| scope_containers.set(event_target_checked(&e))/>
                                    <span>"Remote containers"</span>
                                </label>
                                <label class="greeter-check-row">
                                    <input type="checkbox" name="relay" prop:checked=move || scope_relay.get()
                                        on:change=move |e| scope_relay.set(event_target_checked(&e))/>
                                    <span>"Shared-mount relay"</span>
                                </label>
                                <label class="greeter-check-row">
                                    <input type="checkbox" name="volumes" prop:checked=move || scope_volumes.get()
                                        on:change=move |e| scope_volumes.set(event_target_checked(&e))/>
                                    <span>"Volumes"</span>
                                </label>
                            </div>
                            <Show when=move || scope_volumes.get()>
                                <div class="greeter-volume-extra">
                                    <label for="greeter-volume-ids">"Volume IDs (optional)"</label>
                                    <input id="greeter-volume-ids" type="text" name="volume_ids" autocomplete="off"
                                        placeholder="vol-1, vol-2"
                                        prop:value=move || scope_volume_ids.get()
                                        on:input=move |e| scope_volume_ids.set(event_target_value(&e))/>
                                    <label class="greeter-check-row">
                                        <input type="checkbox" name="volumes_ro" prop:checked=move || scope_volumes_ro.get()
                                            on:change=move |e| scope_volumes_ro.set(event_target_checked(&e))/>
                                        <span>"Read-only volumes"</span>
                                    </label>
                                </div>
                            </Show>
                        </fieldset>
                    </details>
                    <Show
                        when=move || auth_tab.get() == "register"
                        fallback=move || view! {
                            <button
                                type="submit"
                                class=move || if signed_in.get() { "greeter-btn-secondary greeter-btn-full" } else { "primary greeter-btn-full" }
                                disabled=move || busy.get()
                            >
                                "Sign in to Cloud & start"
                            </button>
                        }
                    >
                        <button
                            type="submit"
                            class="primary greeter-btn-full cloud-btn-register"
                            disabled=move || busy.get() || !registration_enabled.get() || signed_in.get()
                        >
                            "Create account & start"
                        </button>
                    </Show>
                </form>

                <p class="greeter-error" role="alert">{move || error.get()}</p>
                <p class="greeter-status" role="status">{move || notice.get()}</p>

                <Show when=move || known.get() && !error.get().is_empty()>
                    <button type="button" class="greeter-btn-secondary greeter-btn-full" disabled=move || busy.get() on:click=move |_| refresh()>"Refresh account"</button>
                </Show>

                <Show when=move || can_end.get() || root.get()>
                    <details class="greeter-controls">
                        <summary>"Session controls"</summary>
                        <div class="greeter-controls-body">
                            <p>"Stops running workloads. Your files are kept."</p>
                            <div class="greeter-controls-actions">
                                <Show when=move || can_end.get()>
                                    <button type="button" class="greeter-btn-secondary" disabled=move || busy.get() on:click=move |_| stop("end")>"End session"</button>
                                </Show>
                                <Show when=move || root.get()>
                                    <button type="button" class="greeter-btn-danger" disabled=move || busy.get() on:click=move |_| stop("reboot")>"Restart Machine"</button>
                                </Show>
                            </div>
                        </div>
                    </details>
                </Show>
            </section>
        </main>
    }
    .into_any()
}
