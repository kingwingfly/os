use super::transport::{Event, Transport};
use super::{Browser, CLOSE_TIMEOUT, COMMAND_TIMEOUT, CdpError, Result};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

fn string_field<'a>(value: &'a Value, field: &str) -> Result<&'a str> {
    value[field]
        .as_str()
        .ok_or_else(|| CdpError::Message(format!("missing CDP field {field} in {value}")))
}

fn normalize_permission_name(perm: &str) -> &str {
    match perm {
        "clipboard-read" => "clipboardReadWrite",
        "clipboard-write" => "clipboardSanitizedWrite",
        "microphone" => "audioCapture",
        "camera" => "videoCapture",
        "local-network-access" => "localNetworkAccess",
        other => other,
    }
}

fn abs_path_string(path: &Path) -> String {
    std::path::absolute(path)
        .unwrap_or_else(|_| path.to_path_buf())
        .to_string_lossy()
        .into_owned()
}

impl Browser {
    pub fn new_context(&self) -> Result<BrowserContext<'_>> {
        let reply = self.transport.send(
            None,
            "Target.createBrowserContext",
            json!({"disposeOnDetach": true}),
            COMMAND_TIMEOUT,
        )?;
        Ok(BrowserContext {
            browser: self,
            id: string_field(&reply, "browserContextId")?.to_owned(),
        })
    }

    /// Open a page in Chromium's default (non-incognito) profile context — useful when launching
    /// with a persistent `BrowserConfig::user_data_dir`.
    pub fn new_default_page(&self) -> Result<Page<'_>> {
        let reply = self.transport.send(
            None,
            "Target.createTarget",
            json!({"url": "about:blank"}),
            COMMAND_TIMEOUT,
        )?;
        Page::attach(
            &self.transport,
            string_field(&reply, "targetId")?.to_owned(),
        )
    }

    pub fn grant_permissions(&self, origin: Option<&str>, permissions: &[&str]) -> Result<()> {
        let perms: Vec<&str> = permissions
            .iter()
            .map(|p| normalize_permission_name(p))
            .collect();
        let mut params = json!({"permissions": perms});
        if let Some(origin) = origin {
            params["origin"] = json!(origin);
        }
        self.transport
            .send(None, "Browser.grantPermissions", params, COMMAND_TIMEOUT)?;
        Ok(())
    }

    pub fn set_download_behavior(&self, download_path: &Path) -> Result<()> {
        let path = abs_path_string(download_path);
        self.transport.send(
            None,
            "Browser.setDownloadBehavior",
            json!({
                "behavior": "allow",
                "downloadPath": path,
                "eventsEnabled": true
            }),
            COMMAND_TIMEOUT,
        )?;
        Ok(())
    }

    pub fn set_ignore_cert_errors(&self, ignore: bool) -> Result<()> {
        self.transport.send(
            None,
            "Security.setIgnoreCertificateErrors",
            json!({"ignore": ignore}),
            COMMAND_TIMEOUT,
        )?;
        Ok(())
    }
}

pub struct BrowserContext<'a> {
    browser: &'a Browser,
    id: String,
}

impl BrowserContext<'_> {
    pub fn clear_cookies(&self) -> Result<()> {
        self.browser.transport.send(
            None,
            "Storage.clearCookies",
            json!({"browserContextId": self.id}),
            COMMAND_TIMEOUT,
        )?;
        Ok(())
    }

    pub fn grant_permissions(&self, origin: Option<&str>, permissions: &[&str]) -> Result<()> {
        let perms: Vec<&str> = permissions
            .iter()
            .map(|p| normalize_permission_name(p))
            .collect();
        let mut params = json!({"permissions": perms, "browserContextId": self.id});
        if let Some(origin) = origin {
            params["origin"] = json!(origin);
        }
        self.browser.transport.send(
            None,
            "Browser.grantPermissions",
            params,
            COMMAND_TIMEOUT,
        )?;
        Ok(())
    }

    pub fn set_download_behavior(&self, download_path: &Path) -> Result<()> {
        let path = abs_path_string(download_path);
        self.browser.transport.send(
            None,
            "Browser.setDownloadBehavior",
            json!({
                "behavior": "allow",
                "browserContextId": self.id,
                "downloadPath": path,
                "eventsEnabled": true
            }),
            COMMAND_TIMEOUT,
        )?;
        Ok(())
    }
}

impl Drop for BrowserContext<'_> {
    fn drop(&mut self) {
        let _ = self.browser.transport.send(
            None,
            "Target.disposeBrowserContext",
            json!({"browserContextId": self.id}),
            CLOSE_TIMEOUT,
        );
    }
}

struct Target<'a> {
    transport: &'a Arc<Transport>,
    id: String,
}

impl Drop for Target<'_> {
    fn drop(&mut self) {
        let _ = self.transport.send(
            None,
            "Target.closeTarget",
            json!({"targetId": self.id}),
            CLOSE_TIMEOUT,
        );
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
enum TargetKind {
    #[default]
    Frame,
    Worker,
    ServiceWorker,
}

fn enable_domains(transport: &Transport, session: &str, kind: TargetKind) -> Result<()> {
    let domains: &[&str] = match kind {
        TargetKind::Frame => &[
            "Page.enable",
            "Runtime.enable",
            "DOM.enable",
            "Network.enable",
            "Log.enable",
        ],
        TargetKind::Worker | TargetKind::ServiceWorker => &["Runtime.enable", "Network.enable"],
    };
    for method in domains {
        transport.send(Some(session), method, json!({}), COMMAND_TIMEOUT)?;
    }
    if kind != TargetKind::ServiceWorker {
        transport.send(
            Some(session),
            "Target.setAutoAttach",
            json!({
                "autoAttach": true, "waitForDebuggerOnStart": true, "flatten": true
            }),
            COMMAND_TIMEOUT,
        )?;
    }
    Ok(())
}

#[derive(Clone, Debug)]
pub struct ConsoleEntry {
    pub session_id: String,
    pub level: String,
    pub text: String,
}

#[derive(Clone, Debug)]
pub struct PageException {
    pub session_id: String,
    pub text: String,
}

#[derive(Clone, Debug)]
pub struct NetworkFailure {
    pub session_id: String,
    pub request_id: String,
    pub error_text: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetworkRequestRecord {
    pub session_id: String,
    pub method: String,
    pub url: String,
    pub post_data: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DownloadEvent {
    pub guid: String,
    pub url: String,
    pub suggested_filename: String,
    pub state: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileChooserEvent {
    pub session_id: String,
    pub frame_id: String,
    pub mode: String,
    pub backend_node_id: i64,
}

#[derive(Debug)]
pub struct PausedRequest {
    pub session_id: String,
    pub request_id: String,
    pub params: Value,
}

impl PausedRequest {
    pub fn url(&self) -> &str {
        self.params["request"]["url"].as_str().unwrap_or_default()
    }

    pub fn method(&self) -> &str {
        self.params["request"]["method"].as_str().unwrap_or("GET")
    }

    pub fn resource_type(&self) -> &str {
        self.params["resourceType"].as_str().unwrap_or_default()
    }

    pub fn response_status(&self) -> u16 {
        self.params["responseStatusCode"].as_u64().unwrap_or(200) as u16
    }

    pub fn response_headers(&self) -> Vec<(String, String)> {
        self.params["responseHeaders"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|entry| {
                let name = entry["name"].as_str()?.to_owned();
                let value = entry["value"].as_str()?.to_owned();
                Some((name, value))
            })
            .collect()
    }

    pub fn response_headers_without(&self, strip: &[&str]) -> Vec<(String, String)> {
        self.response_headers()
            .into_iter()
            .filter(|(name, _)| !strip.iter().any(|s| name.eq_ignore_ascii_case(s)))
            .collect()
    }
}

fn remote_text(object: &Value) -> String {
    if let Some(value) = object.get("value") {
        return value
            .as_str()
            .map(str::to_owned)
            .unwrap_or_else(|| value.to_string());
    }
    ["description", "unserializableValue", "type"]
        .iter()
        .find_map(|k| object[k].as_str())
        .unwrap_or("")
        .to_owned()
}

fn exception_text(details: &Value) -> String {
    let text = details
        .get("exception")
        .map(remote_text)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            details["text"]
                .as_str()
                .unwrap_or("JavaScript exception")
                .to_owned()
        });
    match details["url"].as_str().filter(|s| !s.is_empty()) {
        Some(url) => format!(
            "{text} at {url}:{}",
            details["lineNumber"].as_u64().unwrap_or(0) + 1
        ),
        None => text,
    }
}

struct World {
    id: i64,
    is_default: bool,
}

#[derive(Default)]
struct Session {
    kind: TargetKind,
    parent: Option<String>,
    target_id: String,
    url: String,
    network_ready: bool,
    worlds: HashMap<String, Vec<World>>, // frameId -> execution contexts in this renderer
}

const HISTORY_LIMIT: usize = 2048;

struct History<T> {
    entries: VecDeque<T>,
    dropped: usize,
}

impl<T> History<T> {
    fn new() -> Self {
        Self {
            entries: VecDeque::new(),
            dropped: 0,
        }
    }

    fn push(&mut self, entry: T) {
        if self.entries.len() == HISTORY_LIMIT {
            self.entries.pop_front();
            self.dropped += 1;
        }
        self.entries.push_back(entry);
    }

    fn clear(&mut self) {
        self.entries.clear();
        self.dropped = 0;
    }

    fn snapshot(&self) -> Vec<T>
    where
        T: Clone,
    {
        self.entries.iter().cloned().collect()
    }
}

struct AttachedChild {
    session_id: String,
    kind: Option<TargetKind>,
    waiting_for_debugger: bool,
}

struct PageState {
    target_id: String,
    sessions: HashMap<String, Session>,
    console: History<ConsoleEntry>,
    exceptions: History<PageException>,
    failures: History<NetworkFailure>,
    requests: History<NetworkRequestRecord>,
    downloads: History<DownloadEvent>,
    download_meta: HashMap<String, (String, String)>,
    seen_popups: HashSet<String>,
    setup_errors: History<String>,
    paused: mpsc::Sender<PausedRequest>,
    file_choosers: mpsc::Sender<FileChooserEvent>,
    download_events: mpsc::Sender<DownloadEvent>,
    popups: mpsc::Sender<String>,
    attached: mpsc::Sender<AttachedChild>,
}

impl PageState {
    fn detach(&mut self, session: &str) {
        self.sessions.remove(session);
        let children: Vec<_> = self
            .sessions
            .iter()
            .filter(|(_, child)| child.parent.as_deref() == Some(session))
            .map(|(id, _)| id.clone())
            .collect();
        for child in children {
            self.detach(&child);
        }
    }

    fn record_popup(&mut self, target_id: &str) {
        if target_id != self.target_id && self.seen_popups.insert(target_id.to_owned()) {
            let _ = self.popups.send(target_id.to_owned());
        }
    }

    fn record_download(&mut self, method: &str, p: &Value) -> bool {
        match method {
            "Browser.downloadWillBegin" | "Page.downloadWillBegin" => {
                if let Some(guid) = p["guid"].as_str() {
                    let url = p["url"].as_str().unwrap_or_default().to_owned();
                    let suggested = p["suggestedFilename"]
                        .as_str()
                        .unwrap_or_default()
                        .to_owned();
                    self.download_meta.insert(guid.to_owned(), (url, suggested));
                }
                true
            }
            "Browser.downloadProgress" | "Page.downloadProgress" => {
                let state = p["state"].as_str().unwrap_or_default();
                if matches!(state, "completed" | "canceled")
                    && let Some(guid) = p["guid"].as_str()
                {
                    let (url, suggested_filename) =
                        self.download_meta.remove(guid).unwrap_or_default();
                    let item = DownloadEvent {
                        guid: guid.to_owned(),
                        url,
                        suggested_filename,
                        state: state.to_owned(),
                    };
                    self.downloads.push(item.clone());
                    let _ = self.download_events.send(item);
                }
                true
            }
            _ => false,
        }
    }

    fn record(&mut self, event: &Event) {
        let p = &event.params;
        if self.record_download(event.method.as_str(), p) {
            return;
        }
        if event.session_id.is_none() {
            if event.method == "Target.targetCreated" {
                let info = &p["targetInfo"];
                if info["type"].as_str() == Some("page")
                    && info["openerId"].as_str() == Some(self.target_id.as_str())
                    && let Some(tid) = info["targetId"].as_str()
                {
                    self.record_popup(tid);
                }
            }
            return;
        }
        let Some(source) = event.session_id.as_deref() else {
            return;
        };
        let Some(session) = self.sessions.get_mut(source) else {
            return;
        };
        match event.method.as_str() {
            "Target.attachedToTarget" => {
                let Some(child) = p["sessionId"].as_str() else {
                    return;
                };
                let waiting_for_debugger = p["waitingForDebugger"] == true;
                let target_type = p["targetInfo"]["type"].as_str();
                if target_type == Some("page")
                    && let Some(tid) = p["targetInfo"]["targetId"].as_str()
                {
                    self.record_popup(tid);
                }
                let kind = match target_type {
                    Some("iframe") => Some(TargetKind::Frame),
                    Some("worker" | "dedicated_worker" | "shared_worker") => {
                        Some(TargetKind::Worker)
                    }
                    Some("service_worker") => Some(TargetKind::ServiceWorker),
                    _ => None,
                };
                if let (Some(kind), Some(target)) = (kind, p["targetInfo"]["targetId"].as_str()) {
                    let url = p["targetInfo"]["url"]
                        .as_str()
                        .unwrap_or_default()
                        .to_owned();
                    self.sessions.insert(
                        child.to_owned(),
                        Session {
                            kind,
                            parent: Some(source.to_owned()),
                            target_id: target.to_owned(),
                            url,
                            ..Session::default()
                        },
                    );
                    let _ = self.attached.send(AttachedChild {
                        session_id: child.to_owned(),
                        kind: Some(kind),
                        waiting_for_debugger,
                    });
                } else if waiting_for_debugger {
                    let _ = self.attached.send(AttachedChild {
                        session_id: child.to_owned(),
                        kind: None,
                        waiting_for_debugger: true,
                    });
                }
            }
            "Target.detachedFromTarget" => {
                if let Some(child) = p["sessionId"].as_str() {
                    self.detach(child);
                }
            }
            "Runtime.executionContextCreated" if session.kind == TargetKind::Frame => {
                let context = &p["context"];
                let aux = &context["auxData"];
                if let (Some(id), Some(frame)) = (context["id"].as_i64(), aux["frameId"].as_str()) {
                    session
                        .worlds
                        .entry(frame.to_owned())
                        .or_default()
                        .push(World {
                            id,
                            is_default: aux["isDefault"] == true,
                        });
                }
            }
            "Runtime.executionContextDestroyed" => {
                if let Some(id) = p["executionContextId"].as_i64() {
                    session.worlds.retain(|_, worlds| {
                        worlds.retain(|world| world.id != id);
                        !worlds.is_empty()
                    });
                }
            }
            "Runtime.executionContextsCleared" => session.worlds.clear(),
            "Runtime.consoleAPICalled" => self.console.push(ConsoleEntry {
                session_id: source.to_owned(),
                level: p["type"].as_str().unwrap_or("log").to_owned(),
                text: p["args"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(remote_text)
                    .collect::<Vec<_>>()
                    .join(" "),
            }),
            "Log.entryAdded" => self.console.push(ConsoleEntry {
                session_id: source.to_owned(),
                level: p["entry"]["level"].as_str().unwrap_or("log").to_owned(),
                text: p["entry"]["text"].as_str().unwrap_or_default().to_owned(),
            }),
            "Runtime.exceptionThrown" => self.exceptions.push(PageException {
                session_id: source.to_owned(),
                text: exception_text(&p["exceptionDetails"]),
            }),
            "Network.loadingFailed" => self.failures.push(NetworkFailure {
                session_id: source.to_owned(),
                request_id: p["requestId"].as_str().unwrap_or_default().to_owned(),
                error_text: p["errorText"].as_str().unwrap_or_default().to_owned(),
            }),
            "Network.requestWillBeSent" => {
                if let Some(url) = p["request"]["url"].as_str() {
                    let method = p["request"]["method"]
                        .as_str()
                        .unwrap_or("GET")
                        .to_owned();
                    let post_data = p["request"]["postData"].as_str().map(str::to_owned);
                    self.requests.push(NetworkRequestRecord {
                        session_id: source.to_owned(),
                        method,
                        url: url.to_owned(),
                        post_data,
                    });
                }
            }
            "Fetch.requestPaused" => {
                if let Some(id) = p["requestId"].as_str() {
                    let _ = self.paused.send(PausedRequest {
                        session_id: source.to_owned(),
                        request_id: id.to_owned(),
                        params: p.clone(),
                    });
                }
            }
            "Page.fileChooserOpened" => {
                if let Some(backend_node_id) = p["backendNodeId"].as_i64() {
                    let _ = self.file_choosers.send(FileChooserEvent {
                        session_id: source.to_owned(),
                        frame_id: p["frameId"].as_str().unwrap_or_default().to_owned(),
                        mode: p["mode"].as_str().unwrap_or_default().to_owned(),
                        backend_node_id,
                    });
                }
            }
            _ => {}
        }
    }

    fn frame_context(&self, frame: &str) -> Option<(String, i64)> {
        self.sessions
            .iter()
            .filter_map(|(id, session)| {
                let world = session
                    .worlds
                    .get(frame)?
                    .iter()
                    .max_by_key(|w| w.is_default)?;
                Some(((world.is_default, session.target_id == frame), id, world.id))
            })
            .max_by_key(|(priority, _, _)| *priority)
            .map(|(_, id, world)| (id.clone(), world))
    }

    fn worker_session(&self, url_contains: &str) -> Option<String> {
        self.sessions
            .iter()
            .find(|(_, s)| {
                s.kind == TargetKind::Worker && s.network_ready && s.url.contains(url_contains)
            })
            .map(|(id, _)| id.clone())
    }
}

struct AttachWorker(Option<JoinHandle<()>>);

impl Drop for AttachWorker {
    fn drop(&mut self) {
        if let Some(worker) = self.0.take() {
            let _ = worker.join();
        }
    }
}

pub struct Page<'a> {
    // Field drop order closes the target and the attach queue before joining its worker.
    target: Target<'a>,
    session: String,
    state: Arc<Mutex<PageState>>,
    network: Arc<Mutex<BTreeMap<&'static str, Value>>>,
    paused: Mutex<mpsc::Receiver<PausedRequest>>,
    file_choosers: Mutex<mpsc::Receiver<FileChooserEvent>>,
    download_events: Mutex<mpsc::Receiver<DownloadEvent>>,
    popups: Mutex<mpsc::Receiver<String>>,
    mouse_buttons: AtomicU32,
    _attach_worker: AttachWorker,
}

impl BrowserContext<'_> {
    pub fn new_page(&self) -> Result<Page<'_>> {
        let transport = &self.browser.transport;
        let reply = transport.send(
            None,
            "Target.createTarget",
            json!({"url":"about:blank", "browserContextId":self.id}),
            COMMAND_TIMEOUT,
        )?;
        Page::attach(transport, string_field(&reply, "targetId")?.to_owned())
    }
}

impl<'a> Page<'a> {
    fn attach(transport: &'a Arc<Transport>, id: String) -> Result<Self> {
        // Own the target before attaching so partial setup also closes it.
        let target = Target { transport, id };
        let reply = transport.send(
            None,
            "Target.attachToTarget",
            json!({"targetId":target.id, "flatten":true}),
            COMMAND_TIMEOUT,
        )?;
        let session = string_field(&reply, "sessionId")?.to_owned();
        let (paused_tx, paused) = mpsc::channel();
        let (file_choosers_tx, file_choosers) = mpsc::channel();
        let (download_events_tx, download_events) = mpsc::channel();
        let (popups_tx, popups) = mpsc::channel();
        let (attached, children) = mpsc::channel();
        let state = Arc::new(Mutex::new(PageState {
            target_id: target.id.clone(),
            sessions: HashMap::from([(
                session.clone(),
                Session {
                    target_id: target.id.clone(),
                    network_ready: true,
                    ..Session::default()
                },
            )]),
            console: History::new(),
            exceptions: History::new(),
            failures: History::new(),
            requests: History::new(),
            downloads: History::new(),
            download_meta: HashMap::new(),
            seen_popups: HashSet::new(),
            setup_errors: History::new(),
            paused: paused_tx,
            file_choosers: file_choosers_tx,
            download_events: download_events_tx,
            popups: popups_tx,
            attached,
        }));
        // Record events before the reader delivers the next command response.
        // Only a weak reference is retained when the owning page goes away.
        let observer = Arc::downgrade(&state);
        transport.listen(move |event| {
            let Some(state) = observer.upgrade() else {
                return false;
            };
            state.lock().unwrap().record(event);
            true
        });
        // Enabling an OOPIF/worker/service worker produces responses on the same reader, so perform
        // its round trips off the reader thread while the child is paused at start, then resume.
        let child_transport = Arc::clone(transport);
        let observer = Arc::downgrade(&state);
        let network = Arc::new(Mutex::new(BTreeMap::<&'static str, Value>::new()));
        let child_network = Arc::clone(&network);
        let worker = thread::Builder::new()
            .name("cdp-attached-targets".into())
            .spawn(move || {
                let configure = |child: &str, kind| -> Result<()> {
                    if let Some(state) = observer.upgrade()
                        && !state.lock().unwrap().sessions.contains_key(child)
                    {
                        return Ok(());
                    }
                    enable_domains(&child_transport, child, kind)?;
                    let settings: Vec<(&'static str, Value)> = child_network
                        .lock()
                        .unwrap()
                        .iter()
                        .map(|(&m, v)| (m, v.clone()))
                        .collect();
                    for (method, params) in settings {
                        if method == "Page.setInterceptFileChooserDialog"
                            && kind != TargetKind::Frame
                        {
                            continue;
                        }
                        if (method == "Fetch.enable"
                            || method == "Network.emulateNetworkConditions"
                            || method == "Network.setExtraHTTPHeaders")
                            && kind == TargetKind::Worker
                        {
                            continue;
                        }
                        child_transport.send(Some(child), method, params, COMMAND_TIMEOUT)?;
                    }
                    if let Some(state) = observer.upgrade()
                        && let Some(session) = state.lock().unwrap().sessions.get_mut(child)
                    {
                        session.network_ready = true;
                    }
                    Ok(())
                };
                for item in children {
                    let setup_res = if let Some(kind) = item.kind {
                        configure(&item.session_id, kind)
                    } else {
                        Ok(())
                    };
                    if item.waiting_for_debugger {
                        let resume_res = child_transport.send(
                            Some(&item.session_id),
                            "Runtime.runIfWaitingForDebugger",
                            json!({}),
                            COMMAND_TIMEOUT,
                        );
                        if setup_res.is_ok()
                            && let Err(err) = resume_res
                            && !matches!(err, CdpError::Protocol { code: -32001, .. })
                            && let Some(state) = observer.upgrade()
                        {
                            let mut state = state.lock().unwrap();
                            if state.sessions.contains_key(&item.session_id) {
                                state.setup_errors.push(format!(
                                    "resuming child target {}: {err}",
                                    item.session_id
                                ));
                            }
                        }
                    }
                    if let Err(err) = setup_res
                        && !matches!(err, CdpError::Protocol { code: -32001, .. })
                        && let Some(state) = observer.upgrade()
                    {
                        let mut state = state.lock().unwrap();
                        if state.sessions.contains_key(&item.session_id) {
                            state.setup_errors.push(format!(
                                "attaching child target {}: {err}",
                                item.session_id
                            ));
                        }
                    }
                }
            })?;
        let page = Page {
            target,
            session,
            state,
            network,
            paused: Mutex::new(paused),
            file_choosers: Mutex::new(file_choosers),
            download_events: Mutex::new(download_events),
            popups: Mutex::new(popups),
            mouse_buttons: AtomicU32::new(0),
            _attach_worker: AttachWorker(Some(worker)),
        };
        enable_domains(transport, &page.session, TargetKind::Frame)?;
        page.command(
            "Emulation.setDeviceMetricsOverride",
            json!({"width":1440, "height":1000, "deviceScaleFactor":1, "mobile":false}),
        )?;
        page.command(
            "Emulation.setFocusEmulationEnabled",
            json!({"enabled":true}),
        )?;
        Ok(page)
    }
}

impl<'a> Page<'a> {
    fn command(&self, method: &str, params: Value) -> Result<Value> {
        self.target
            .transport
            .send(Some(&self.session), method, params, COMMAND_TIMEOUT)
    }

    pub fn navigate(&self, url: &str) -> Result<()> {
        let reply = self.command("Page.navigate", json!({"url":url}))?;
        if let Some(error) = reply["errorText"].as_str() {
            return Err(CdpError::Message(format!("navigating to {url}: {error}")));
        }
        Ok(())
    }

    pub fn current_url(&self) -> Result<String> {
        self.evaluate("location.href")?
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| CdpError::Message("location.href did not return a URL".into()))
    }

    fn runtime_evaluate(
        &self,
        session: &str,
        world: Option<i64>,
        js: &str,
        by_value: bool,
        timeout: Duration,
    ) -> Result<Value> {
        let mut params = json!({"expression":js, "returnByValue":by_value, "awaitPromise":true});
        if let Some(id) = world {
            params["contextId"] = json!(id);
        }
        let mut reply =
            self.target
                .transport
                .send(Some(session), "Runtime.evaluate", params, timeout)?;
        if let Some(details) = reply.get("exceptionDetails") {
            return Err(CdpError::Message(exception_text(details)));
        }
        Ok(reply["result"].take())
    }

    pub fn evaluate(&self, js: &str) -> Result<Value> {
        self.evaluate_async(js)
    }

    pub fn evaluate_async(&self, js: &str) -> Result<Value> {
        Ok(self.runtime_evaluate(&self.session, None, js, true, COMMAND_TIMEOUT)?["value"].take())
    }

    fn poll<T>(
        &self,
        timeout: Duration,
        interval: Duration,
        label: &str,
        mut check: impl FnMut(Duration) -> Result<Option<T>>,
    ) -> Result<T> {
        let start = Instant::now();
        let mut last_error = None;
        loop {
            let remaining = timeout.saturating_sub(start.elapsed());
            if remaining.is_zero() {
                let error = last_error
                    .map(|e| format!("; last error: {e}"))
                    .unwrap_or_default();
                return Err(CdpError::Timeout(format!(
                    "{label} after {timeout:?}{error}\n{}",
                    self.diagnostics()
                )));
            }
            match check(remaining.min(COMMAND_TIMEOUT)) {
                Ok(Some(value)) => return Ok(value),
                Ok(None) => {}
                Err(e @ CdpError::Timeout(_)) => last_error = Some(e),
                // Navigation can replace an execution context between discovery and evaluation.
                Err(e @ CdpError::Protocol { .. }) if e.is_context_gone() => last_error = Some(e),
                Err(e) => return Err(e),
            }
            thread::sleep(interval.min(timeout.saturating_sub(start.elapsed())));
        }
    }

    pub fn wait_for(&self, timeout: Duration, interval: Duration, predicate: &str) -> Result<()> {
        self.poll(timeout, interval, predicate, |budget| {
            let result = self.runtime_evaluate(&self.session, None, predicate, true, budget)?;
            Ok((result["value"] == true).then_some(()))
        })
    }

    fn iframe_id(&self, selector: &str, budget: Duration) -> Result<Option<String>> {
        let started = Instant::now();
        let js = format!("document.querySelector({})", json!(selector));
        let element = self.runtime_evaluate(&self.session, None, &js, false, budget)?;
        let Some(id) = element["objectId"].as_str() else {
            return Ok(None);
        };
        let remaining = || budget.saturating_sub(started.elapsed());
        let reply = self.target.transport.send(
            Some(&self.session),
            "DOM.describeNode",
            json!({"objectId":id, "depth":0}),
            remaining(),
        );
        let _ = self.target.transport.send(
            Some(&self.session),
            "Runtime.releaseObject",
            json!({"objectId":id}),
            remaining(),
        );
        let node = &reply?["node"];
        Ok(node["contentDocument"]["frameId"]
            .as_str()
            .or_else(|| node["frameId"].as_str())
            .map(str::to_owned))
    }

    pub fn opaque_frame(
        &self,
        iframe_selector: &str,
        timeout: Duration,
    ) -> Result<OpaqueFrame<'_>> {
        let frame_id = self.poll(
            timeout,
            Duration::from_millis(50),
            iframe_selector,
            |budget| {
                let frame = self.iframe_id(iframe_selector, budget)?;
                Ok(frame.filter(|id| self.state.lock().unwrap().frame_context(id).is_some()))
            },
        )?;
        Ok(OpaqueFrame {
            page: self,
            frame_id,
            selector: iframe_selector.to_owned(),
        })
    }

    // Serialize changes with iframe setup. A newly attached renderer either
    // receives these settings here or replays them before becoming ready.
    fn configure_network(&self, method: &'static str, params: Value) -> Result<()> {
        let mut settings = self.network.lock().unwrap();
        settings.insert(method, params.clone());
        let sessions: Vec<_> = self
            .state
            .lock()
            .unwrap()
            .sessions
            .iter()
            .filter(|(_, s)| {
                s.network_ready
                    && !((method == "Fetch.enable"
                        || method == "Network.emulateNetworkConditions"
                        || method == "Network.setExtraHTTPHeaders")
                        && s.kind == TargetKind::Worker)
            })
            .map(|(id, _)| id.clone())
            .collect();
        for id in sessions {
            if let Err(err) =
                self.target
                    .transport
                    .send(Some(&id), method, params.clone(), COMMAND_TIMEOUT)
                && self.state.lock().unwrap().sessions.contains_key(&id)
            {
                return Err(err);
            }
        }
        Ok(())
    }

    pub fn set_offline(&self, offline: bool) -> Result<()> {
        self.configure_network(
            "Network.emulateNetworkConditions",
            json!({
                "offline":offline, "latency":0, "downloadThroughput":-1, "uploadThroughput":-1
            }),
        )
    }

    pub fn set_extra_http_headers(&self, headers: &[(&str, &str)]) -> Result<()> {
        let mut map = serde_json::Map::new();
        for &(k, v) in headers {
            map.insert(k.to_owned(), json!(v));
        }
        self.configure_network(
            "Network.setExtraHTTPHeaders",
            json!({"headers": Value::Object(map)}),
        )
    }

    pub fn clear_cookies(&self) -> Result<()> {
        self.command("Network.clearBrowserCookies", json!({}))?;
        Ok(())
    }

    pub fn enable_fetch(&self, patterns: &[Value]) -> Result<()> {
        self.configure_network(
            "Fetch.enable",
            if patterns.is_empty() {
                json!({})
            } else {
                json!({"patterns":patterns})
            },
        )
    }

    pub fn enable_fetch_response(&self, url_pattern: &str) -> Result<()> {
        self.enable_fetch(&[json!({
            "urlPattern": url_pattern,
            "requestStage": "Response"
        })])
    }

    pub fn disable_fetch(&self) -> Result<()> {
        {
            let mut settings = self.network.lock().unwrap();
            settings.remove("Fetch.enable");
        }
        let sessions: Vec<_> = self
            .state
            .lock()
            .unwrap()
            .sessions
            .iter()
            .filter(|(_, s)| s.network_ready && s.kind != TargetKind::Worker)
            .map(|(id, _)| id.clone())
            .collect();
        for id in sessions {
            if let Err(err) =
                self.target
                    .transport
                    .send(Some(&id), "Fetch.disable", json!({}), COMMAND_TIMEOUT)
                && self.state.lock().unwrap().sessions.contains_key(&id)
            {
                return Err(err);
            }
        }
        let paused = self.paused.lock().unwrap();
        while paused.try_recv().is_ok() {}
        Ok(())
    }

    pub fn next_paused_request(&self, timeout: Duration) -> Result<PausedRequest> {
        self.paused
            .lock()
            .unwrap()
            .recv_timeout(timeout)
            .map_err(|e| match e {
                mpsc::RecvTimeoutError::Timeout => {
                    CdpError::Timeout(format!("Fetch.requestPaused after {timeout:?}"))
                }
                mpsc::RecvTimeoutError::Disconnected => CdpError::Closed,
            })
    }

    fn fetch_reply(&self, request: &PausedRequest, method: &str, mut params: Value) -> Result<()> {
        params["requestId"] = json!(request.request_id);
        self.target
            .transport
            .send(Some(&request.session_id), method, params, COMMAND_TIMEOUT)?;
        Ok(())
    }

    pub fn continue_request(&self, request: &PausedRequest) -> Result<()> {
        self.fetch_reply(request, "Fetch.continueRequest", json!({}))
    }

    pub fn fail_request(&self, request: &PausedRequest, reason: &str) -> Result<()> {
        self.fetch_reply(request, "Fetch.failRequest", json!({"errorReason":reason}))
    }

    pub fn fetch_get_response_body(&self, request: &PausedRequest) -> Result<Vec<u8>> {
        let reply = self.target.transport.send(
            Some(&request.session_id),
            "Fetch.getResponseBody",
            json!({"requestId": request.request_id}),
            COMMAND_TIMEOUT,
        )?;
        let body = string_field(&reply, "body")?;
        if reply["base64Encoded"] == true {
            STANDARD
                .decode(body)
                .map_err(|e| CdpError::Message(format!("decoding Fetch.getResponseBody: {e}")))
        } else {
            Ok(body.as_bytes().to_vec())
        }
    }

    pub fn fulfill_request(
        &self,
        request: &PausedRequest,
        status: u16,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> Result<()> {
        self.fetch_fulfill(request, status, headers, body)
    }

    pub fn fetch_fulfill<K: AsRef<str>, V: AsRef<str>>(
        &self,
        request: &PausedRequest,
        status: u16,
        headers: &[(K, V)],
        body: &[u8],
    ) -> Result<()> {
        let headers: Vec<_> = headers
            .iter()
            .map(|(name, value)| json!({"name": name.as_ref(), "value": value.as_ref()}))
            .collect();
        self.fetch_reply(
            request,
            "Fetch.fulfillRequest",
            json!({
                "responseCode": status,
                "responseHeaders": headers,
                "body": STANDARD.encode(body)
            }),
        )
    }

    pub fn continue_response<K: AsRef<str>, V: AsRef<str>>(
        &self,
        request: &PausedRequest,
        status: Option<u16>,
        headers: Option<&[(K, V)]>,
    ) -> Result<()> {
        let mut params = json!({});
        if let Some(code) = status {
            params["responseCode"] = json!(code);
        }
        if let Some(headers) = headers {
            let list: Vec<_> = headers
                .iter()
                .map(|(name, value)| json!({"name": name.as_ref(), "value": value.as_ref()}))
                .collect();
            params["responseHeaders"] = json!(list);
        }
        self.fetch_reply(request, "Fetch.continueResponse", params)
    }

    pub fn set_viewport(&self, width: u32, height: u32, mobile: bool, dpr: f64) -> Result<()> {
        self.command(
            "Emulation.setDeviceMetricsOverride",
            json!({
                "width": width,
                "height": height,
                "deviceScaleFactor": dpr,
                "mobile": mobile
            }),
        )?;
        Ok(())
    }

    pub fn set_touch_enabled(&self, enabled: bool) -> Result<()> {
        let params = if enabled {
            json!({"enabled": true, "maxTouchPoints": 5})
        } else {
            json!({"enabled": false})
        };
        self.command("Emulation.setTouchEmulationEnabled", params)?;
        Ok(())
    }

    pub fn tap_point(&self, x: f64, y: f64) -> Result<()> {
        self.command(
            "Input.dispatchTouchEvent",
            json!({
                "type": "touchStart",
                "touchPoints": [{"x": x, "y": y, "id": 1}]
            }),
        )?;
        self.command(
            "Input.dispatchTouchEvent",
            json!({
                "type": "touchEnd",
                "touchPoints": []
            }),
        )?;
        Ok(())
    }

    pub fn add_init_script(&self, js: &str) -> Result<String> {
        let reply = self.command("Page.addScriptToEvaluateOnNewDocument", json!({"source": js}))?;
        Ok(reply["identifier"].as_str().unwrap_or_default().to_owned())
    }

    pub fn remove_init_script(&self, identifier: &str) -> Result<()> {
        self.command(
            "Page.removeScriptToEvaluateOnNewDocument",
            json!({"identifier": identifier}),
        )?;
        Ok(())
    }

    pub fn dispatch_drag_files(&self, x: f64, y: f64, paths: &[&Path]) -> Result<()> {
        let files: Vec<String> = paths.iter().map(|p| abs_path_string(p)).collect();
        for kind in ["dragEnter", "dragOver", "drop"] {
            self.command(
                "Input.dispatchDragEvent",
                json!({
                    "type": kind,
                    "x": x,
                    "y": y,
                    "data": {
                        "items": [],
                        "files": files,
                        "dragOperationsMask": 1
                    }
                }),
            )?;
        }
        Ok(())
    }

    pub fn set_intercept_file_chooser(&self, enabled: bool) -> Result<()> {
        let params = json!({"enabled": enabled});
        {
            let mut settings = self.network.lock().unwrap();
            if enabled {
                settings.insert("Page.setInterceptFileChooserDialog", params.clone());
            } else {
                settings.remove("Page.setInterceptFileChooserDialog");
            }
        }
        let sessions: Vec<_> = self
            .state
            .lock()
            .unwrap()
            .sessions
            .iter()
            .filter(|(_, s)| s.network_ready && s.kind == TargetKind::Frame)
            .map(|(id, _)| id.clone())
            .collect();
        for id in sessions {
            if let Err(err) = self.target.transport.send(
                Some(&id),
                "Page.setInterceptFileChooserDialog",
                params.clone(),
                COMMAND_TIMEOUT,
            ) && self.state.lock().unwrap().sessions.contains_key(&id)
            {
                return Err(err);
            }
        }
        if !enabled {
            let rx = self.file_choosers.lock().unwrap();
            while rx.try_recv().is_ok() {}
        }
        Ok(())
    }

    pub fn next_file_chooser(&self, timeout: Duration) -> Result<FileChooserEvent> {
        self.file_choosers
            .lock()
            .unwrap()
            .recv_timeout(timeout)
            .map_err(|e| match e {
                mpsc::RecvTimeoutError::Timeout => {
                    CdpError::Timeout(format!("Page.fileChooserOpened after {timeout:?}"))
                }
                mpsc::RecvTimeoutError::Disconnected => CdpError::Closed,
            })
    }

    pub fn accept_file_chooser(&self, event: &FileChooserEvent, paths: &[&Path]) -> Result<()> {
        let files: Vec<String> = paths.iter().map(|p| abs_path_string(p)).collect();
        self.target.transport.send(
            Some(&event.session_id),
            "DOM.setFileInputFiles",
            json!({
                "backendNodeId": event.backend_node_id,
                "files": files
            }),
            COMMAND_TIMEOUT,
        )?;
        Ok(())
    }

    pub fn wait_for_file_chooser_and_accept(
        &self,
        paths: &[&Path],
        timeout: Duration,
    ) -> Result<()> {
        let event = self.next_file_chooser(timeout)?;
        self.accept_file_chooser(&event, paths)
    }

    pub fn set_ignore_cert_errors(&self, ignore: bool) -> Result<()> {
        self.command("Security.setIgnoreCertificateErrors", json!({"ignore": ignore}))?;
        Ok(())
    }

    pub fn wait_for_download(&self, timeout: Duration) -> Result<DownloadEvent> {
        self.download_events
            .lock()
            .unwrap()
            .recv_timeout(timeout)
            .map_err(|e| match e {
                mpsc::RecvTimeoutError::Timeout => {
                    CdpError::Timeout(format!("Browser.downloadProgress after {timeout:?}"))
                }
                mpsc::RecvTimeoutError::Disconnected => CdpError::Closed,
            })
    }

    pub fn downloads(&self) -> Vec<DownloadEvent> {
        self.state.lock().unwrap().downloads.snapshot()
    }

    pub fn clear_downloads(&self) {
        self.state.lock().unwrap().downloads.clear();
        let rx = self.download_events.lock().unwrap();
        while rx.try_recv().is_ok() {}
    }

    pub fn wait_for_popup(&self, timeout: Duration) -> Result<Page<'a>> {
        let target_id = self
            .popups
            .lock()
            .unwrap()
            .recv_timeout(timeout)
            .map_err(|e| match e {
                mpsc::RecvTimeoutError::Timeout => {
                    CdpError::Timeout(format!("popup Target.targetCreated after {timeout:?}"))
                }
                mpsc::RecvTimeoutError::Disconnected => CdpError::Closed,
            })?;
        Page::attach(self.target.transport, target_id)
    }

    pub fn frame_tree(&self) -> Result<Value> {
        self.command("Page.getFrameTree", json!({}))
    }

    pub fn full_ax_tree(&self) -> Result<Value> {
        self.command("Accessibility.getFullAXTree", json!({}))
    }

    pub fn full_ax_tree_for_frame(&self, frame_id: &str) -> Result<Value> {
        let session = self
            .state
            .lock()
            .unwrap()
            .frame_context(frame_id)
            .map(|(id, _)| id)
            .unwrap_or_else(|| self.session.clone());
        self.target.transport.send(
            Some(&session),
            "Accessibility.getFullAXTree",
            json!({"frameId": frame_id}),
            COMMAND_TIMEOUT,
        )
    }

    pub fn ime_set_composition(&self, text: &str) -> Result<()> {
        let len = text.encode_utf16().count();
        self.command(
            "Input.imeSetComposition",
            json!({"text": text, "selectionStart": len, "selectionEnd": len}),
        )?;
        Ok(())
    }

    pub fn worker_urls(&self) -> Vec<String> {
        self.state
            .lock()
            .unwrap()
            .sessions
            .values()
            .filter(|s| s.kind == TargetKind::Worker)
            .map(|s| s.url.clone())
            .collect()
    }

    pub fn evaluate_worker(&self, url_contains: &str, expr: &str) -> Result<Value> {
        let session_id = self.poll(
            Duration::from_secs(10),
            Duration::from_millis(25),
            &format!("worker matching {url_contains:?}"),
            |_| Ok(self.state.lock().unwrap().worker_session(url_contains)),
        )?;
        Ok(
            self.runtime_evaluate(&session_id, None, expr, true, COMMAND_TIMEOUT)?["value"]
                .take(),
        )
    }

    pub fn capture_screenshot(&self) -> Result<Vec<u8>> {
        let reply = self.command("Page.captureScreenshot", json!({"format":"png"}))?;
        STANDARD
            .decode(string_field(&reply, "data")?)
            .map_err(|e| CdpError::Message(format!("decoding screenshot: {e}")))
    }

    pub fn move_mouse(&self, x: f64, y: f64) -> Result<()> {
        self.mouse_move(x, y)
    }

    pub fn mouse_move(&self, x: f64, y: f64) -> Result<()> {
        let buttons = self.mouse_buttons.load(Ordering::Relaxed);
        let params = if buttons != 0 {
            json!({"type": "mouseMoved", "x": x, "y": y, "button": "left", "buttons": buttons})
        } else {
            json!({"type": "mouseMoved", "x": x, "y": y, "buttons": 0})
        };
        self.command("Input.dispatchMouseEvent", params)?;
        Ok(())
    }

    pub fn mouse_down(&self, x: f64, y: f64) -> Result<()> {
        self.mouse_buttons.store(1, Ordering::Relaxed);
        self.command(
            "Input.dispatchMouseEvent",
            json!({"type": "mousePressed", "x": x, "y": y, "button": "left", "buttons": 1, "clickCount": 1}),
        )?;
        Ok(())
    }

    pub fn mouse_up(&self, x: f64, y: f64) -> Result<()> {
        self.mouse_buttons.store(0, Ordering::Relaxed);
        self.command(
            "Input.dispatchMouseEvent",
            json!({"type": "mouseReleased", "x": x, "y": y, "button": "left", "buttons": 0, "clickCount": 1}),
        )?;
        Ok(())
    }

    pub fn click_point(&self, x: f64, y: f64) -> Result<()> {
        self.mouse_buttons.store(0, Ordering::Relaxed);
        self.command(
            "Input.dispatchMouseEvent",
            json!({"type":"mouseMoved","x":x,"y":y}),
        )?;
        self.command(
            "Input.dispatchMouseEvent",
            json!({"type":"mousePressed","x":x,"y":y,"button":"left","buttons":1,"clickCount":1}),
        )?;
        self.command(
            "Input.dispatchMouseEvent",
            json!({"type":"mouseReleased","x":x,"y":y,"button":"left","buttons":0,"clickCount":1}),
        )?;
        Ok(())
    }

    pub fn dblclick_point(&self, x: f64, y: f64) -> Result<()> {
        self.mouse_buttons.store(0, Ordering::Relaxed);
        self.command(
            "Input.dispatchMouseEvent",
            json!({"type":"mouseMoved","x":x,"y":y}),
        )?;
        for count in [1, 2] {
            self.command(
                "Input.dispatchMouseEvent",
                json!({"type":"mousePressed","x":x,"y":y,"button":"left","buttons":1,"clickCount":count}),
            )?;
            self.command(
                "Input.dispatchMouseEvent",
                json!({"type":"mouseReleased","x":x,"y":y,"button":"left","buttons":0,"clickCount":count}),
            )?;
        }
        Ok(())
    }

    pub fn click_selector(&self, selector: &str) -> Result<()> {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let info = self.evaluate(&element_center(selector))?;
            let (x, y) = point_xy(&info)?;
            if info["occluded"] == true && Instant::now() < deadline {
                thread::sleep(Duration::from_millis(100));
                continue;
            }
            return self.click_point(x, y);
        }
    }

    pub fn dblclick_selector(&self, selector: &str) -> Result<()> {
        let (x, y) = point_xy(&self.evaluate(&element_center(selector))?)?;
        self.dblclick_point(x, y)
    }

    pub fn reload(&self) -> Result<()> {
        self.command("Page.reload", json!({}))?;
        Ok(())
    }

    pub fn fill_input(&self, selector: &str, text: &str) -> Result<()> {
        self.evaluate(&format!(
            "(() => {{ const e = document.querySelector({}); if (!e) throw new Error('missing input ' + {}); e.focus(); e.select?.(); }})()",
            json!(selector),
            json!(selector)
        ))?;
        if text.is_empty() {
            self.press_key("Backspace", "Backspace", 8)
        } else {
            self.insert_text(text)
        }
    }

    pub fn drag(&self, from_x: f64, from_y: f64, to_x: f64, to_y: f64, steps: u32) -> Result<()> {
        let steps = steps.max(1);
        self.mouse_buttons.store(0, Ordering::Relaxed);
        self.command(
            "Input.dispatchMouseEvent",
            json!({"type":"mouseMoved","x":from_x,"y":from_y}),
        )?;
        self.command(
            "Input.dispatchMouseEvent",
            json!({"type":"mousePressed","x":from_x,"y":from_y,"button":"left","buttons":1,"clickCount":1}),
        )?;
        for step in 1..=steps {
            let t = f64::from(step) / f64::from(steps);
            let x = from_x + (to_x - from_x) * t;
            let y = from_y + (to_y - from_y) * t;
            self.command(
                "Input.dispatchMouseEvent",
                json!({"type":"mouseMoved","x":x,"y":y,"button":"left","buttons":1}),
            )?;
            thread::sleep(Duration::from_millis(10));
        }
        self.command(
            "Input.dispatchMouseEvent",
            json!({"type":"mouseReleased","x":to_x,"y":to_y,"button":"left","buttons":0,"clickCount":1}),
        )?;
        Ok(())
    }

    pub fn insert_text(&self, text: &str) -> Result<()> {
        self.command("Input.insertText", json!({"text":text}))?;
        Ok(())
    }

    pub fn press_key(&self, key: &str, code: &str, vk: u32) -> Result<()> {
        self.press_key_chord(key, code, vk, 0)
    }

    pub fn press_key_chord(&self, key: &str, code: &str, vk: u32, modifiers: u32) -> Result<()> {
        for kind in ["keyDown", "keyUp"] {
            self.command("Input.dispatchKeyEvent", json!({
                "type":kind,"key":key,"code":code,"windowsVirtualKeyCode":vk,"nativeVirtualKeyCode":vk,"modifiers":modifiers
            }))?;
        }
        Ok(())
    }

    pub fn press_raw_key_chord(
        &self,
        key: &str,
        code: &str,
        vk: u32,
        modifiers: u32,
    ) -> Result<()> {
        for kind in ["rawKeyDown", "keyUp"] {
            self.command("Input.dispatchKeyEvent", json!({
                "type":kind,"key":key,"code":code,"windowsVirtualKeyCode":vk,"nativeVirtualKeyCode":vk,"modifiers":modifiers
            }))?;
        }
        Ok(())
    }

    pub fn console_messages(&self) -> Vec<ConsoleEntry> {
        self.state.lock().unwrap().console.snapshot()
    }

    pub fn exceptions(&self) -> Vec<PageException> {
        self.state.lock().unwrap().exceptions.snapshot()
    }

    pub fn setup_errors(&self) -> Vec<String> {
        self.state.lock().unwrap().setup_errors.snapshot()
    }

    pub fn clear_exceptions(&self) {
        self.state.lock().unwrap().exceptions.clear();
    }

    pub fn network_failures(&self) -> Vec<NetworkFailure> {
        self.state.lock().unwrap().failures.snapshot()
    }

    pub fn requested_urls(&self) -> Vec<String> {
        self.state
            .lock()
            .unwrap()
            .requests
            .entries
            .iter()
            .map(|r| r.url.clone())
            .collect()
    }

    pub fn network_requests(&self) -> Vec<NetworkRequestRecord> {
        self.state.lock().unwrap().requests.snapshot()
    }

    pub fn requested_posts(&self) -> Vec<NetworkRequestRecord> {
        self.state
            .lock()
            .unwrap()
            .requests
            .entries
            .iter()
            .filter(|r| r.method.eq_ignore_ascii_case("POST"))
            .cloned()
            .collect()
    }

    pub fn dropped_requests(&self) -> usize {
        self.state.lock().unwrap().requests.dropped
    }

    pub fn clear_requests(&self) {
        self.state.lock().unwrap().requests.clear();
    }

    pub fn diagnostics(&self) -> String {
        let state = self.state.lock().unwrap();
        let mut lines = vec![format!(
            "Browser console ({}), exceptions ({}), setup errors ({}), network failures ({}), requests ({})\nDropped: {} console, {} exceptions, {} setup errors, {} failures, {} requests",
            state.console.entries.len(),
            state.exceptions.entries.len(),
            state.setup_errors.entries.len(),
            state.failures.entries.len(),
            state.requests.entries.len(),
            state.console.dropped,
            state.exceptions.dropped,
            state.setup_errors.dropped,
            state.failures.dropped,
            state.requests.dropped,
        )];
        lines.extend(
            state
                .console
                .entries
                .iter()
                .map(|e| format!("  console.{} [{}] {}", e.level, e.session_id, e.text)),
        );
        lines.extend(
            state
                .exceptions
                .entries
                .iter()
                .map(|e| format!("  exception [{}] {}", e.session_id, e.text)),
        );
        lines.extend(
            state
                .setup_errors
                .entries
                .iter()
                .map(|e| format!("  setup_error {e}")),
        );
        lines.extend(state.failures.entries.iter().map(|e| {
            format!(
                "  network [{}] {} {}",
                e.session_id, e.request_id, e.error_text
            )
        }));
        lines.join("\n")
    }
}

fn point_xy(point: &Value) -> Result<(f64, f64)> {
    match (point["x"].as_f64(), point["y"].as_f64()) {
        (Some(x), Some(y)) => Ok((x, y)),
        _ => Err(CdpError::Message(format!(
            "invalid coordinates: {point}"
        ))),
    }
}

/// Wait until a completed (non-`.crdownload`) file appears inside `dir`, returning its path.
pub fn wait_for_download_file(dir: &Path, timeout: Duration) -> Result<PathBuf> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Ok(entries) = std::fs::read_dir(dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_file()
                    && path.extension().and_then(|e| e.to_str()) != Some("crdownload")
                    && !path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.starts_with('.'))
                {
                    return Ok(path);
                }
            }
        }
        if Instant::now() >= deadline {
            return Err(CdpError::Timeout(format!(
                "downloaded file in {}",
                dir.display()
            )));
        }
        thread::sleep(Duration::from_millis(50));
    }
}

impl CdpError {
    fn is_context_gone(&self) -> bool {
        matches!(self, Self::Protocol { message, .. }
            if ["Cannot find context", "Cannot find default execution context", "Cannot find object", "Execution context was destroyed",
                "Inspected target navigated", "Session with given id not found"].iter().any(|s| message.contains(s)))
    }
}

fn element_center(selector: &str) -> String {
    format!(
        r#"(() => {{
        const e = document.querySelector({selector});
        if (!e) throw new Error('missing element ' + {selector});
        e.scrollIntoView({{block:'nearest', inline:'nearest', behavior:'instant'}});
        const r = e.getBoundingClientRect();
        if (!r.width || !r.height) throw new Error('empty bounds for ' + {selector});
        const x = r.left + r.width/2, y = r.top + r.height/2;
        const hit = document.elementFromPoint(x, y);
        const occluded = Boolean(hit && hit !== e && !e.contains(hit) && !hit.contains(e) && hit.closest?.('.toast, .toast-stack'));
        return {{x, y, occluded}};
    }})()"#,
        selector = json!(selector)
    )
}

fn element_center_settled(selector: &str) -> String {
    format!(
        r#"(async () => {{
        let e = document.querySelector({selector});
        if (!e) throw new Error('missing element ' + {selector});
        e.scrollIntoView({{block:'nearest', inline:'nearest', behavior:'instant'}});
        await new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)));
        if (!e.isConnected) {{
            e = document.querySelector({selector});
            if (!e) throw new Error('missing element ' + {selector});
            e.scrollIntoView({{block:'nearest', inline:'nearest', behavior:'instant'}});
            await new Promise(r => requestAnimationFrame(r));
        }}
        const r = e.getBoundingClientRect();
        if (!r.width || !r.height) throw new Error('empty bounds for ' + {selector});
        const x = r.left + r.width/2, y = r.top + r.height/2;
        const hit = document.elementFromPoint(x, y);
        const occluded = Boolean(hit && hit !== e && !e.contains(hit) && !hit.contains(e) && hit.closest?.('.toast, .toast-stack'));
        return {{x, y, occluded}};
    }})()"#,
        selector = json!(selector)
    )
}

pub struct OpaqueFrame<'a> {
    page: &'a Page<'a>,
    frame_id: String,
    selector: String,
}

impl OpaqueFrame<'_> {
    pub fn frame_id(&self) -> &str {
        &self.frame_id
    }

    fn context(&self) -> Option<(String, i64)> {
        self.page
            .state
            .lock()
            .unwrap()
            .frame_context(&self.frame_id)
    }

    pub fn evaluate(&self, js: &str) -> Result<Value> {
        self.evaluate_async(js)
    }

    pub fn evaluate_async(&self, js: &str) -> Result<Value> {
        let (session, world) = self.context().ok_or_else(|| {
            CdpError::Message(format!("no execution context for {}", self.selector))
        })?;
        Ok(self
            .page
            .runtime_evaluate(&session, Some(world), js, true, COMMAND_TIMEOUT)?["value"]
            .take())
    }

    pub fn wait_for(&self, timeout: Duration, interval: Duration, predicate: &str) -> Result<()> {
        self.page.poll(
            timeout,
            interval,
            &format!("{} in {}", predicate, self.selector),
            |budget| {
                let Some((session, world)) = self.context() else {
                    return Ok(None);
                };
                let result =
                    self.page
                        .runtime_evaluate(&session, Some(world), predicate, true, budget)?;
                Ok((result["value"] == true).then_some(()))
            },
        )
    }

    pub fn viewport_point(&self, frame_x: f64, frame_y: f64) -> Result<(f64, f64)> {
        // Input.dispatchMouseEvent uses the top-level viewport. Account for the
        // owning iframe's position, border and CSS scale in the desktop.
        let point = self.page.evaluate(&format!(
            r#"(() => {{
            const frame = document.querySelector({});
            frame.scrollIntoView({{block:'nearest', inline:'nearest', behavior:'instant'}});
            const r = frame.getBoundingClientRect(), p = {{x:{}, y:{}}};
            return {{x:r.x + (frame.clientLeft + p.x)*r.width/frame.offsetWidth,
                     y:r.y + (frame.clientTop + p.y)*r.height/frame.offsetHeight}};
        }})()"#,
            json!(self.selector),
            frame_x,
            frame_y
        ))?;
        point_xy(&point)
    }

    fn selector_viewport_point(&self, selector: &str) -> Result<(f64, f64)> {
        let (fx, fy) = point_xy(&self.evaluate(&element_center(selector))?)?;
        self.viewport_point(fx, fy)
    }

    pub fn click_selector(&self, selector: &str) -> Result<()> {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let info = self.evaluate_async(&element_center_settled(selector))?;
            let (fx, fy) = point_xy(&info)?;
            if info["occluded"] == true && Instant::now() < deadline {
                thread::sleep(Duration::from_millis(100));
                continue;
            }
            let (x, y) = self.viewport_point(fx, fy)?;
            let host_hit = self.page.evaluate_async(&format!(
                r#"(async () => {{
                    await new Promise(r => requestAnimationFrame(r));
                    const frame = document.querySelector({sel});
                    const surface = frame?.closest?.('.surface');
                    const hit = document.elementFromPoint({x}, {y});
                    if (!hit) return 'none';
                    if (hit.closest?.('.toast, .toast-stack, .surface-loading')) return 'toast';
                    if (surface && hit.closest?.('.focus-shield') && surface.contains(hit)) return 'shield';
                    return 'ok';
                }})()"#,
                sel = json!(self.selector),
                x = x,
                y = y,
            ))?;
            if host_hit == "toast" && Instant::now() < deadline {
                thread::sleep(Duration::from_millis(100));
                continue;
            }
            if host_hit == "shield" && Instant::now() < deadline {
                self.page.click_point(x, y)?;
                let _ = self.page.wait_for(
                    Duration::from_secs(3),
                    Duration::from_millis(40),
                    &format!(
                        r#"(() => {{
                            const s = document.querySelector({sel})?.closest?.('.surface');
                            return !s?.querySelector('.focus-shield')?.checkVisibility();
                        }})()"#,
                        sel = json!(self.selector),
                    ),
                );
                continue;
            }
            return self.page.click_point(x, y);
        }
    }

    pub fn hover_selector(&self, selector: &str) -> Result<()> {
        let (x, y) = self.selector_viewport_point(selector)?;
        self.page.move_mouse(x, y)
    }

    pub fn dblclick_selector(&self, selector: &str) -> Result<()> {
        let (x, y) = self.selector_viewport_point(selector)?;
        self.page.dblclick_point(x, y)
    }

    pub fn drag_selector_by(&self, selector: &str, dx: f64, dy: f64) -> Result<()> {
        let (x, y) = self.selector_viewport_point(selector)?;
        self.page.drag(x, y, x + dx, y + dy, 8)
    }

    fn ensure_user_activation(&self) {
        let has_focus = self
            .evaluate("document.hasFocus()")
            .ok()
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if !has_focus && self.click_selector("#viewport").is_err() {
            let _ = self.click_selector("body");
        }
    }

    pub fn fill_input(&self, selector: &str, text: &str) -> Result<()> {
        // Phase 4 R2 (#1338 #8): Establish Chromium user activation inside the opaque iframe
        // before focusing `#term-input` or form controls (matching `common::run_terminal`,
        // preventing Chromium `focus-without-user-activation`).
        if selector == "#term-input" {
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                let _ = self.click_selector("#viewport");
                if self
                    .evaluate("document.hasFocus() && document.activeElement?.id === 'term-input'")
                    .ok()
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false)
                {
                    break;
                }
                if Instant::now() >= deadline {
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        } else if self.click_selector(selector).is_err() {
            self.ensure_user_activation();
        }
        self.evaluate(&format!(
            "(() => {{ const e = document.querySelector({}); e.focus(); e.select(); }})()",
            json!(selector)
        ))?;
        if text.is_empty() {
            self.page.press_key("Backspace", "Backspace", 8)
        } else {
            self.page.insert_text(text)
        }
    }

    pub fn press_key(&self, key: &str, code: &str, vk: u32) -> Result<()> {
        self.ensure_user_activation();
        self.evaluate("window.focus()")?;
        self.page.press_key(key, code, vk)
    }

    pub fn press_key_chord(&self, modifiers: u32, key: &str, code: &str, vk: i64) -> Result<()> {
        self.ensure_user_activation();
        self.evaluate("window.focus()")?;
        let vk_u32 = u32::try_from(vk).unwrap_or(0);
        self.page.press_key_chord(key, code, vk_u32, modifiers)
    }

    pub fn ime_set_composition(&self, text: &str) -> Result<()> {
        self.page.ime_set_composition(text)
    }

    pub fn full_ax_tree(&self) -> Result<Value> {
        self.page.full_ax_tree_for_frame(&self.frame_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cdp::transport::test_pipe::{pipes, read_command, respond};
    use std::io::PipeWriter;

    #[test]
    fn diagnostic_history_retains_the_latest_entries_and_counts_drops() {
        let mut history = History::new();
        for i in 0..HISTORY_LIMIT + 7 {
            history.push(i);
        }
        assert_eq!(
            history.snapshot(),
            (7..HISTORY_LIMIT + 7).collect::<Vec<_>>()
        );
        assert_eq!(history.dropped, 7);
        history.clear();
        assert!(history.entries.is_empty());
        assert_eq!(history.dropped, 0);
    }

    fn event(pipe: &mut PipeWriter, session: &str, method: &str, params: Value) {
        respond(
            pipe,
            json!({"sessionId":session, "method":method, "params":params}),
        );
    }

    fn world(pipe: &mut PipeWriter, session: &str, id: i64, default: bool) {
        event(
            pipe,
            session,
            "Runtime.executionContextCreated",
            json!({
                "context":{"id":id, "auxData":{"frameId":"frame", "isDefault":default}}
            }),
        );
    }

    #[test]
    fn attached_iframe_uses_its_default_world_and_its_own_fetch_session() {
        let (transport, mut commands, mut replies) = pipes();
        let transport = Arc::new(transport);
        let timeout = Duration::from_secs(3);
        thread::scope(|scope| {
            scope.spawn(move || {
                let mut active_world = 7;
                loop {
                    let command = read_command(&mut commands);
                    let method = command["method"].as_str().unwrap();
                    let p = &command["params"];
                    let session = command["sessionId"].as_str();
                    let mut result = json!({});
                    match method {
                        "Target.attachToTarget" => result = json!({"sessionId":"page"}),
                        "Page.navigate" => {
                            event(&mut replies, "page", "Target.attachedToTarget", json!({"sessionId":"child","targetInfo":{"type":"iframe","targetId":"frame"}}));
                        }
                        "Runtime.enable" if session == Some("child") => {
                            world(&mut replies, "child", active_world, true);
                            world(&mut replies, "child", 8, false);
                            event(&mut replies, "other-page", "Runtime.exceptionThrown", json!({"exceptionDetails":{"text":"unrelated"}}));
                            event(&mut replies, "child", "Runtime.exceptionThrown", json!({"exceptionDetails":{"exception":{"description":"frame error"}}}));
                            event(&mut replies, "child", "Runtime.consoleAPICalled", json!({"type":"warn","args":[{"value":"frame log"}]}));
                        }
                        "Fetch.enable" if session == Some("child") => {
                            assert_eq!(p["patterns"][0]["urlPattern"], "*fixture*");
                            event(&mut replies, "child", "Network.requestWillBeSent", json!({"request":{"url":"https://example.test/fixture"}}));
                            event(&mut replies, "child", "Fetch.requestPaused", json!({"requestId":"paused","request":{"url":"https://example.test/fixture"}}));
                        }
                        "Fetch.fulfillRequest" => {
                            assert_eq!(session, Some("child"));
                            assert_eq!(p["requestId"], "paused");
                            assert_eq!(p["body"], STANDARD.encode("response"));
                        }
                        "Runtime.evaluate" => {
                            assert_eq!(p["awaitPromise"], true);
                            if p["returnByValue"] == false {
                                assert_eq!(session, Some("page"));
                                result = json!({"result":{"objectId":"owner"}});
                            } else if p["expression"] == "replace document" {
                                // A numeric world ID can also be used in a different renderer.
                                event(&mut replies, "page", "Runtime.executionContextDestroyed", json!({"executionContextId":active_world}));
                                event(&mut replies, "child", "Runtime.executionContextsCleared", json!({}));
                                active_world = 10;
                                world(&mut replies, "child", active_world, true);
                            } else {
                                assert_eq!(session, Some("child"));
                                assert_eq!(p["contextId"], active_world);
                                result = json!({"result":{"type":"string","value":"null"}});
                            }
                        }
                        "DOM.describeNode" => {
                            assert_eq!(p, &json!({"objectId":"owner","depth":0}));
                            result = json!({"node":{"frameId":"frame"}});
                        }
                        "Runtime.releaseObject" => assert_eq!(p["objectId"], "owner"),
                        "Target.closeTarget" => assert_eq!(p["targetId"], "target"),
                        _ => {}
                    }
                    respond(&mut replies, json!({"id":command["id"], "result":result}));
                    if method == "Target.closeTarget" { break }
                }
            });
            let page = Page::attach(&transport, "target".into()).unwrap();
            page.enable_fetch(&[json!({"urlPattern":"*fixture*"})])
                .unwrap();
            // Interception can run concurrently with the command that triggers the request.
            thread::scope(|requests| {
                requests.spawn(|| {
                    let paused = page.next_paused_request(timeout).unwrap();
                    page.fulfill_request(&paused, 200, &[], b"response")
                        .unwrap();
                });
                page.navigate("https://example.test/").unwrap();
            });
            let frame = page.opaque_frame("iframe", timeout).unwrap();
            assert_eq!(frame.evaluate("window.origin").unwrap(), "null");
            page.evaluate("replace document").unwrap();
            assert_eq!(frame.evaluate_async("window.origin").unwrap(), "null");
            assert_eq!(page.exceptions().len(), 1);
            assert_eq!(page.console_messages()[0].text, "frame log");
            assert_eq!(page.requested_urls(), ["https://example.test/fixture"]);
            page.clear_requests();
            assert!(page.requested_urls().is_empty());
            let err = page
                .wait_for(Duration::ZERO, Duration::ZERO, "missing")
                .unwrap_err()
                .to_string();
            assert!(err.contains("frame log") && err.contains("frame error"));
            page.clear_exceptions();
            assert!(page.exceptions().is_empty());
        });
    }

    #[test]
    fn paused_service_worker_attaches_domains_before_resume_and_propagates_setup_errors() {
        let (transport, mut commands, mut replies) = pipes();
        let transport = Arc::new(transport);
        thread::scope(|scope| {
            scope.spawn(move || {
                let mut sw_steps: Vec<String> = Vec::new();
                loop {
                    let command = read_command(&mut commands);
                    let method = command["method"].as_str().unwrap().to_owned();
                    let p = &command["params"];
                    let session = command["sessionId"].as_str().map(str::to_owned);
                    let mut result = json!({});
                    let mut error: Option<Value> = None;
                    match (session.as_deref(), method.as_str()) {
                        (None, "Target.attachToTarget") => result = json!({"sessionId": "page"}),
                        (Some("page"), "Target.setAutoAttach") => {
                            assert_eq!(p["waitForDebuggerOnStart"], true);
                        }
                        (Some("page"), "Page.navigate") => {
                            event(
                                &mut replies,
                                "page",
                                "Target.attachedToTarget",
                                json!({
                                    "sessionId": "sw1",
                                    "waitingForDebugger": true,
                                    "targetInfo": {"type": "service_worker", "targetId": "sw-target-1"}
                                }),
                            );
                            event(
                                &mut replies,
                                "page",
                                "Target.attachedToTarget",
                                json!({
                                    "sessionId": "sw-bad",
                                    "waitingForDebugger": true,
                                    "targetInfo": {"type": "service_worker", "targetId": "sw-target-bad"}
                                }),
                            );
                        }
                        (Some("sw1"), _) => {
                            sw_steps.push(method.clone());
                            if method == "Runtime.runIfWaitingForDebugger" {
                                assert_eq!(
                                    sw_steps,
                                    vec![
                                        "Runtime.enable",
                                        "Network.enable",
                                        "Fetch.enable",
                                        "Runtime.runIfWaitingForDebugger",
                                    ],
                                    "domains and network settings must complete before resuming paused service worker"
                                );
                                event(
                                    &mut replies,
                                    "sw1",
                                    "Network.requestWillBeSent",
                                    json!({"request": {"url": "https://example.test/sw-init"}}),
                                );
                            }
                        }
                        (Some("sw-bad"), "Network.enable") => {
                            error = Some(json!({"code": -32000, "message": "network attach denied"}));
                        }
                        (None, "Target.closeTarget") => {}
                        _ => {}
                    }
                    if let Some(err) = error {
                        respond(&mut replies, json!({"id": command["id"], "error": err}));
                    } else {
                        respond(&mut replies, json!({"id": command["id"], "result": result}));
                    }
                    if method == "Target.closeTarget" {
                        break;
                    }
                }
            });
            let page = Page::attach(&transport, "target".into()).unwrap();
            page.enable_fetch(&[]).unwrap();
            page.navigate("https://example.test/").unwrap();
            page.poll(
                Duration::from_secs(3),
                Duration::from_millis(20),
                "sw request and setup error",
                |_| {
                    let has_req = page
                        .requested_urls()
                        .iter()
                        .any(|u| u == "https://example.test/sw-init");
                    let has_err = page
                        .setup_errors()
                        .iter()
                        .any(|e| e.contains("network attach denied"));
                    Ok((has_req && has_err).then_some(()))
                },
            )
            .unwrap();
        });
    }

    #[test]
    fn extended_cdp_primitives_fetch_response_worker_filechooser_download_popup_and_input() {
        let (transport, mut commands, mut replies) = pipes();
        let transport = Arc::new(transport);
        let timeout = Duration::from_secs(3);
        thread::scope(|scope| {
            scope.spawn(move || {
                let mut closed_targets = 0usize;
                let mut drag_types = Vec::new();
                let mut touch_types = Vec::new();
                let mut mouse_events = Vec::new();
                loop {
                    let command = read_command(&mut commands);
                    let method = command["method"].as_str().unwrap().to_owned();
                    let p = &command["params"];
                    let session = command["sessionId"].as_str().map(str::to_owned);
                    let mut result = json!({});
                    match method.as_str() {
                        "Target.attachToTarget" => {
                            let tid = p["targetId"].as_str().unwrap();
                            result = json!({"sessionId": format!("sess-{tid}")});
                        }
                        "Fetch.enable" => {
                            assert_eq!(p["patterns"][0]["requestStage"], "Response");
                            event(
                                &mut replies,
                                "sess-target",
                                "Network.requestWillBeSent",
                                json!({
                                    "request": {
                                        "method": "POST",
                                        "url": "http://127.0.0.1/api/sys",
                                        "postData": "{\"calls\":[]}"
                                    }
                                }),
                            );
                            event(
                                &mut replies,
                                "sess-target",
                                "Fetch.requestPaused",
                                json!({
                                    "requestId": "req-resp",
                                    "request": {"url": "http://127.0.0.1/", "method": "GET"},
                                    "resourceType": "Document",
                                    "responseStatusCode": 200,
                                    "responseHeaders": [
                                        {"name": "Content-Type", "value": "text/html"},
                                        {"name": "Cross-Origin-Opener-Policy", "value": "same-origin"},
                                        {"name": "Cross-Origin-Embedder-Policy", "value": "require-corp"}
                                    ]
                                }),
                            );
                        }
                        "Fetch.getResponseBody" => {
                            assert_eq!(p["requestId"], "req-resp");
                            result = json!({"body": STANDARD.encode("<html>ok</html>"), "base64Encoded": true});
                        }
                        "Fetch.fulfillRequest" => {
                            let hdrs = p["responseHeaders"].as_array().unwrap();
                            assert_eq!(hdrs.len(), 1);
                            assert_eq!(hdrs[0]["name"], "Content-Type");
                        }
                        "Page.setInterceptFileChooserDialog" if p["enabled"] == true => {
                            event(
                                &mut replies,
                                "sess-target",
                                "Page.fileChooserOpened",
                                json!({"frameId": "target", "mode": "selectSingle", "backendNodeId": 77}),
                            );
                        }
                        "DOM.setFileInputFiles" => {
                            assert_eq!(p["backendNodeId"], 77);
                            assert_eq!(p["files"].as_array().unwrap().len(), 1);
                        }
                        "Input.dispatchDragEvent" => {
                            drag_types.push(p["type"].as_str().unwrap().to_owned());
                            assert_eq!(p["data"]["files"].as_array().unwrap().len(), 1);
                        }
                        "Input.dispatchTouchEvent" => {
                            touch_types.push(p["type"].as_str().unwrap().to_owned());
                        }
                        "Input.dispatchMouseEvent" => {
                            mouse_events.push((
                                p["type"].as_str().unwrap().to_owned(),
                                p["buttons"].as_u64().unwrap_or(0),
                                p["clickCount"].as_u64().unwrap_or(0),
                            ));
                        }
                        "Page.addScriptToEvaluateOnNewDocument" => {
                            assert_eq!(p["source"], "delete WebAssembly.Suspending;");
                            result = json!({"identifier": "init-1"});
                        }
                        "Page.getFrameTree" => {
                            result = json!({"frameTree": {"frame": {"id": "target"}}});
                        }
                        "Accessibility.getFullAXTree" => {
                            result = json!({"nodes": [{"role": {"value": "RootWebArea"}}]});
                        }
                        "Input.imeSetComposition" => {
                            assert_eq!(p["text"], "にほん");
                            assert_eq!(p["selectionStart"], 3);
                            assert_eq!(p["selectionEnd"], 3);
                        }
                        "Page.navigate" => {
                            event(
                                &mut replies,
                                "sess-target",
                                "Target.attachedToTarget",
                                json!({
                                    "sessionId": "w1",
                                    "waitingForDebugger": true,
                                    "targetInfo": {
                                        "type": "worker",
                                        "targetId": "wt1",
                                        "url": "http://127.0.0.1/client-kernel.js"
                                    }
                                }),
                            );
                            respond(
                                &mut replies,
                                json!({
                                    "method": "Browser.downloadWillBegin",
                                    "params": {"guid": "dl-1", "url": "blob:1", "suggestedFilename": "notes.txt"}
                                }),
                            );
                            respond(
                                &mut replies,
                                json!({
                                    "method": "Browser.downloadProgress",
                                    "params": {"guid": "dl-1", "state": "completed"}
                                }),
                            );
                            respond(
                                &mut replies,
                                json!({
                                    "method": "Target.targetCreated",
                                    "params": {
                                        "targetInfo": {
                                            "targetId": "popup-1",
                                            "type": "page",
                                            "openerId": "target"
                                        }
                                    }
                                }),
                            );
                        }
                        "Runtime.evaluate" if session.as_deref() == Some("w1") => {
                            assert_eq!(p["expression"], "self.kernelReady");
                            result = json!({"result": {"type": "boolean", "value": true}});
                        }
                        "Target.closeTarget" => {
                            closed_targets += 1;
                        }
                        _ => {}
                    }
                    respond(&mut replies, json!({"id": command["id"], "result": result}));
                    if closed_targets == 2 {
                        assert_eq!(drag_types, vec!["dragEnter", "dragOver", "drop"]);
                        assert_eq!(touch_types, vec!["touchStart", "touchEnd"]);
                        assert!(mouse_events.contains(&("mousePressed".into(), 1, 1)));
                        assert!(mouse_events.contains(&("mouseMoved".into(), 1, 0)));
                        assert!(mouse_events.contains(&("mouseReleased".into(), 0, 1)));
                        assert!(mouse_events.contains(&("mousePressed".into(), 1, 2)));
                        break;
                    }
                }
            });

            let page = Page::attach(&transport, "target".into()).unwrap();
            page.enable_fetch_response("*").unwrap();
            let paused = page.next_paused_request(timeout).unwrap();
            assert_eq!(paused.response_status(), 200);
            let body = page.fetch_get_response_body(&paused).unwrap();
            assert_eq!(body, b"<html>ok</html>");
            let stripped = paused.response_headers_without(&[
                "cross-origin-opener-policy",
                "cross-origin-embedder-policy",
            ]);
            page.fetch_fulfill(&paused, 200, &stripped, &body).unwrap();
            page.disable_fetch().unwrap();

            let posts = page.requested_posts();
            assert_eq!(posts.len(), 1);
            assert_eq!(posts[0].post_data.as_deref(), Some("{\"calls\":[]}"));

            page.set_viewport(390, 844, true, 2.0).unwrap();
            page.set_touch_enabled(true).unwrap();
            page.tap_point(10.0, 20.0).unwrap();
            let init_id = page
                .add_init_script("delete WebAssembly.Suspending;")
                .unwrap();
            assert_eq!(init_id, "init-1");
            page.dispatch_drag_files(50.0, 60.0, &[Path::new("/tmp/host-dir")])
                .unwrap();
            page.set_intercept_file_chooser(true).unwrap();
            page.wait_for_file_chooser_and_accept(&[Path::new("/tmp/a.txt")], timeout)
                .unwrap();
            page.set_ignore_cert_errors(true).unwrap();
            page.ime_set_composition("にほん").unwrap();
            assert_eq!(page.frame_tree().unwrap()["frameTree"]["frame"]["id"], "target");
            assert_eq!(
                page.full_ax_tree().unwrap()["nodes"][0]["role"]["value"],
                "RootWebArea"
            );

            page.mouse_down(10.0, 10.0).unwrap();
            page.mouse_move(20.0, 20.0).unwrap();
            page.mouse_up(20.0, 20.0).unwrap();
            page.dblclick_point(30.0, 30.0).unwrap();

            page.navigate("http://127.0.0.1/").unwrap();
            assert_eq!(
                page.evaluate_worker("client-kernel.js", "self.kernelReady")
                    .unwrap(),
                true
            );
            let dl = page.wait_for_download(timeout).unwrap();
            assert_eq!(dl.suggested_filename, "notes.txt");
            assert_eq!(dl.state, "completed");

            let popup = page.wait_for_popup(timeout).unwrap();
            assert_eq!(popup.target.id, "popup-1");
            drop(popup);
            drop(page);
        });
    }

    #[test]
    #[ignore = "launches real Chromium to smoke-test all CDP protocol methods end-to-end"]
    fn live_chromium_cdp_primitives_smoke() {
        use crate::cdp::{BrowserConfig, TempDir, server::StaticServer};
        let fixture = TempDir::new("os-cdp-live-smoke").unwrap();
        let root = fixture.path();
        let dl_dir = root.join("downloads");
        let drop_dir = root.join("drop-host-dir");
        let profile_dir = root.join("persist-profile");
        let upload_file = root.join("hello.txt");
        std::fs::create_dir_all(&dl_dir).unwrap();
        std::fs::create_dir_all(&drop_dir).unwrap();
        std::fs::write(&upload_file, b"uploaded-payload").unwrap();
        std::fs::write(drop_dir.join("inside.txt"), b"from-host").unwrap();
        std::fs::write(root.join("worker.js"), "self.workerPing = 42;").unwrap();
        std::fs::write(
            root.join("popup.html"),
            "<!doctype html><title>Popup</title><div id=p>popup-ok</div>",
        )
        .unwrap();
        std::fs::write(
            root.join("index.html"),
            r#"<!doctype html><html><body>
            <input id="box" type="text" aria-label="Text Box" />
            <input id="picker" type="file" />
            <button id="open-popup" onclick="window.open('/popup.html')">Open</button>
            <button id="dl" onclick="const a=document.createElement('a');a.href=window.URL.createObjectURL(new Blob(['hi'], {type:'text/plain'}));a.download='smoke.txt';a.click();">DL</button>
            <script>
                window.w = new Worker('/worker.js');
                window.taps = 0;
                window.addEventListener('touchstart', () => { window.taps++; });
                window.addEventListener('dragover', e => e.preventDefault());
                window.addEventListener('drop', e => {
                    e.preventDefault();
                    window.droppedPromise = e.dataTransfer?.items?.[0]?.getAsFileSystemHandle?.();
                });
                document.getElementById('picker').addEventListener('change', async e => {
                    const f = e.target.files[0];
                    window.pickedText = f ? await f.text() : null;
                });
            </script></body></html>"#,
        )
        .unwrap();

        let srv = StaticServer::start(root, None).unwrap();
        let origin = srv.url();
        let browser = Browser::launch(BrowserConfig {
            extra_args: vec![
                "--use-fake-device-for-media-stream".into(),
                "--use-fake-ui-for-media-stream".into(),
            ],
            user_data_dir: Some(profile_dir.clone()),
            ..BrowserConfig::default()
        })
        .unwrap();

        let ctx = browser.new_context().unwrap();
        // 1. grant_permissions (browser + context)
        browser
            .grant_permissions(
                Some(&origin),
                &[
                    "clipboard-read",
                    "clipboard-write",
                    "microphone",
                    "local-network-access",
                ],
            )
            .unwrap();
        ctx.grant_permissions(
            Some(&origin),
            &[
                "clipboard-read",
                "clipboard-write",
                "microphone",
                "local-network-access",
            ],
        )
        .unwrap();
        // 2. set_download_behavior
        browser.set_download_behavior(&dl_dir).unwrap();
        ctx.set_download_behavior(&dl_dir).unwrap();

        let page = ctx.new_page().unwrap();
        let timeout = Duration::from_secs(10);

        // 3. set_ignore_cert_errors & add_init_script
        page.set_ignore_cert_errors(true).unwrap();
        let init_id = page.add_init_script("window.__initRan = 'yes';").unwrap();
        assert!(!init_id.is_empty());

        // 4. Fetch Response-stage header stripping -> crossOriginIsolated === false -> disable_fetch -> true
        page.enable_fetch_response(&format!("{origin}/")).unwrap();
        thread::scope(|s| {
            s.spawn(|| {
                let paused = page.next_paused_request(timeout).unwrap();
                let body = page.fetch_get_response_body(&paused).unwrap();
                let stripped = paused.response_headers_without(&[
                    "cross-origin-opener-policy",
                    "cross-origin-embedder-policy",
                ]);
                page.fetch_fulfill(&paused, paused.response_status(), &stripped, &body)
                    .unwrap();
            });
            page.navigate(&format!("{origin}/")).unwrap();
        });
        page.wait_for(timeout, Duration::from_millis(25), "window.__initRan === 'yes'")
            .unwrap();
        assert_eq!(page.evaluate("window.crossOriginIsolated").unwrap(), false);
        page.disable_fetch().unwrap();
        page.reload().unwrap();
        page.wait_for(
            timeout,
            Duration::from_millis(25),
            "window.crossOriginIsolated === true",
        )
        .unwrap();

        // 5. clear_cookies (context + page)
        page.evaluate("document.cookie = 'a=1; path=/'").unwrap();
        assert!(page.evaluate("document.cookie").unwrap().as_str().unwrap().contains("a=1"));
        ctx.clear_cookies().unwrap();
        assert_eq!(page.evaluate("document.cookie").unwrap(), "");
        page.evaluate("document.cookie = 'b=2; path=/'").unwrap();
        page.clear_cookies().unwrap();
        assert_eq!(page.evaluate("document.cookie").unwrap(), "");

        // 6. viewport + touch + tap_point
        page.set_viewport(390, 844, true, 2.0).unwrap();
        page.set_touch_enabled(true).unwrap();
        page.tap_point(50.0, 50.0).unwrap();
        assert!(page.evaluate("window.taps").unwrap().as_u64().unwrap() >= 1);
        page.set_touch_enabled(false).unwrap();
        page.set_viewport(1440, 1000, false, 1.0).unwrap();

        // 7. evaluate_worker
        assert_eq!(
            page.evaluate_worker("worker.js", "self.workerPing").unwrap(),
            42
        );

        // 8. dispatch_drag_files (real OS dir handle!)
        page.dispatch_drag_files(100.0, 100.0, &[&drop_dir]).unwrap();
        let dropped_kind = page
            .evaluate_async("(async () => (await window.droppedPromise)?.kind)()")
            .unwrap();
        assert_eq!(dropped_kind, "directory");

        // 9. set_intercept_file_chooser + wait_for_file_chooser_and_accept
        page.set_intercept_file_chooser(true).unwrap();
        thread::scope(|s| {
            s.spawn(|| {
                page.wait_for_file_chooser_and_accept(&[&upload_file], timeout)
                    .unwrap();
            });
            page.click_selector("#picker").unwrap();
        });
        page.wait_for(
            timeout,
            Duration::from_millis(25),
            "window.pickedText === 'uploaded-payload'",
        )
        .unwrap();
        page.set_intercept_file_chooser(false).unwrap();

        // 10. ime_set_composition + frame_tree + full_ax_tree
        page.click_selector("#box").unwrap();
        page.ime_set_composition("にほん").unwrap();
        assert_eq!(
            page.evaluate("document.getElementById('box').value").unwrap(),
            "にほん"
        );
        assert!(page.frame_tree().unwrap()["frameTree"]["frame"]["id"].is_string());
        let ax = page.full_ax_tree().unwrap();
        assert!(
            ax["nodes"]
                .as_array()
                .unwrap()
                .iter()
                .any(|n| n["name"]["value"] == "Text Box")
        );

        // 11. download capture
        page.click_selector("#dl").unwrap();
        let dl = page.wait_for_download(timeout).unwrap();
        assert_eq!(dl.suggested_filename, "smoke.txt");
        assert_eq!(dl.state, "completed");
        assert!(wait_for_download_file(&dl_dir, timeout).unwrap().ends_with("smoke.txt"));

        // 12. wait_for_popup
        page.click_selector("#open-popup").unwrap();
        let popup = page.wait_for_popup(timeout).unwrap();
        popup
            .wait_for(
                timeout,
                Duration::from_millis(25),
                "document.getElementById('p')?.textContent === 'popup-ok'",
            )
            .unwrap();
        drop(popup);
        drop(page);
        drop(ctx);
        drop(browser);
        // Persistent user_data_dir survives Browser::drop!
        assert!(profile_dir.join("Default/Preferences").is_file());
    }
}
