use super::transport::{Event, Transport};
use super::{Browser, CLOSE_TIMEOUT, COMMAND_TIMEOUT, CdpError, Result};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

fn string_field<'a>(value: &'a Value, field: &str) -> Result<&'a str> {
    value[field]
        .as_str()
        .ok_or_else(|| CdpError::Message(format!("missing CDP field {field} in {value}")))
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
}

pub struct BrowserContext<'a> {
    browser: &'a Browser,
    id: String,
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
    transport: &'a Transport,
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

#[derive(Debug)]
pub struct PausedRequest {
    pub session_id: String,
    pub request_id: String,
    pub params: Value,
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
    sessions: HashMap<String, Session>,
    console: History<ConsoleEntry>,
    exceptions: History<PageException>,
    failures: History<NetworkFailure>,
    requests: History<String>,
    setup_errors: History<String>,
    paused: mpsc::Sender<PausedRequest>,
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

    fn record(&mut self, event: &Event) {
        let Some(source) = event.session_id.as_deref() else {
            return;
        };
        let Some(session) = self.sessions.get_mut(source) else {
            return;
        };
        let p = &event.params;
        match event.method.as_str() {
            "Target.attachedToTarget" => {
                let Some(child) = p["sessionId"].as_str() else {
                    return;
                };
                let waiting_for_debugger = p["waitingForDebugger"] == true;
                let kind = match p["targetInfo"]["type"].as_str() {
                    Some("iframe") => Some(TargetKind::Frame),
                    Some("worker" | "dedicated_worker" | "shared_worker") => {
                        Some(TargetKind::Worker)
                    }
                    Some("service_worker") => Some(TargetKind::ServiceWorker),
                    _ => None,
                };
                if let (Some(kind), Some(target)) = (kind, p["targetInfo"]["targetId"].as_str()) {
                    self.sessions.insert(
                        child.to_owned(),
                        Session {
                            kind,
                            parent: Some(source.to_owned()),
                            target_id: target.to_owned(),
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
                    self.requests.push(url.to_owned());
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
        let (attached, children) = mpsc::channel();
        let state = Arc::new(Mutex::new(PageState {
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
            setup_errors: History::new(),
            paused: paused_tx,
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
                    enable_domains(&child_transport, child, kind)?;
                    let settings = child_network.lock().unwrap();
                    for (method, params) in settings.iter() {
                        child_transport.send(
                            Some(child),
                            method,
                            params.clone(),
                            COMMAND_TIMEOUT,
                        )?;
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

impl Page<'_> {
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
            .filter(|(_, s)| s.network_ready)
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

    pub fn fulfill_request(
        &self,
        request: &PausedRequest,
        status: u16,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> Result<()> {
        let headers: Vec<_> = headers
            .iter()
            .map(|(name, value)| json!({"name":name,"value":value}))
            .collect();
        self.fetch_reply(request, "Fetch.fulfillRequest", json!({"responseCode":status, "responseHeaders":headers, "body": STANDARD.encode(body)}))
    }

    pub fn capture_screenshot(&self) -> Result<Vec<u8>> {
        let reply = self.command("Page.captureScreenshot", json!({"format":"png"}))?;
        STANDARD
            .decode(string_field(&reply, "data")?)
            .map_err(|e| CdpError::Message(format!("decoding screenshot: {e}")))
    }

    pub fn click_selector(&self, selector: &str) -> Result<()> {
        let point = self.evaluate(&element_center(selector))?;
        self.click_point(&point)
    }

    fn click_point(&self, point: &Value) -> Result<()> {
        let (Some(x), Some(y)) = (point["x"].as_f64(), point["y"].as_f64()) else {
            return Err(CdpError::Message(format!(
                "invalid click coordinates: {point}"
            )));
        };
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
        self.state.lock().unwrap().requests.snapshot()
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
        return {{x:r.left + r.width/2, y:r.top + r.height/2}};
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

    pub fn click_selector(&self, selector: &str) -> Result<()> {
        let point = self.evaluate(&element_center(selector))?;
        // Input.dispatchMouseEvent uses the top-level viewport. Account for the
        // owning iframe's position, border and CSS scale in the desktop.
        let point = self.page.evaluate(&format!(
            r#"(() => {{
            const frame = document.querySelector({});
            frame.scrollIntoView({{block:'nearest', inline:'nearest', behavior:'instant'}});
            const r = frame.getBoundingClientRect(), p = {};
            return {{x:r.x + (frame.clientLeft + p.x)*r.width/frame.offsetWidth,
                     y:r.y + (frame.clientTop + p.y)*r.height/frame.offsetHeight}};
        }})()"#,
            json!(self.selector),
            point
        ))?;
        self.page.click_point(&point)
    }

    pub fn fill_input(&self, selector: &str, text: &str) -> Result<()> {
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
        self.evaluate("window.focus()")?;
        self.page.press_key(key, code, vk)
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
}
