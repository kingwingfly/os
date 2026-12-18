//! Content-addressed compilation outside the filesystem authority. Every request reaches
//! this internal binding only after files.rs has authorized access to the original image.
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::rc::Rc;
use std::time::Duration;
use worker::*;

pub const VERSION: &str = "fork-v4";
pub const RESOURCES: &str = "resources-v1";
const CACHE_LIFETIME: i64 = 7 * 24 * 60 * 60 * 1000;
/// Application-level concurrency cap replacing legacy `max_instances = 4` under
/// `scheduling_policy = "durable_object"`: all compilations shard across 4 DO slots.
pub const MAX_COMPILER_SLOTS: usize = 4;

pub fn prefix(content: &str) -> String {
    format!("compiled/{}/", crate::auth::token_hash(content))
}

/// Deterministically map a content-addressed compile key into `0..MAX_COMPILER_SLOTS`
/// so at most `MAX_COMPILER_SLOTS` compiler containers can run concurrently.
pub(crate) fn compiler_slot(key: &str) -> usize {
    let mut hash: u64 = 0xcbf29ce484222325;
    for byte in key.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    (hash as usize) % MAX_COMPILER_SLOTS
}

/// Merge expired cache deletions against the latest persisted `cached_keys` map so entries
/// freshly written or refreshed while R2 deletes were awaiting are never dropped.
pub(crate) fn apply_expired_cache_deletions(
    current: &mut BTreeMap<String, i64>,
    deleted_keys: &[String],
    now_ms: i64,
) -> Option<i64> {
    for key in deleted_keys {
        if current.get(key).is_some_and(|&exp| exp <= now_ms) {
            current.remove(key);
        }
    }
    current.values().copied().min()
}

#[durable_object]
pub struct ModuleCompiler {
    state: State,
    env: Env,
    busy: Cell<bool>,
}

/// Replacement Durable Object class for `scheduling_policy = "durable_object"` container
/// scheduling (`ModuleCompiler` is retained without a container for zero-downtime upgrades
/// from legacy default-scheduled deployments).
#[durable_object]
pub struct ModuleCompilerV2 {
    inner: ModuleCompiler,
}

impl DurableObject for ModuleCompilerV2 {
    fn new(state: State, env: Env) -> Self {
        Self {
            inner: <ModuleCompiler as DurableObject>::new(state, env),
        }
    }
    async fn fetch(&self, req: Request) -> Result<Response> {
        <ModuleCompiler as DurableObject>::fetch(&self.inner, req).await
    }
    async fn alarm(&self) -> Result<Response> {
        <ModuleCompiler as DurableObject>::alarm(&self.inner).await
    }
}

impl DurableObject for ModuleCompiler {
    fn new(state: State, env: Env) -> Self {
        Self {
            state,
            env,
            busy: Cell::new(false),
        }
    }
    async fn fetch(&self, req: Request) -> Result<Response> {
        let key = req.path().trim_start_matches('/').to_string();
        let bucket = self.env.bucket("FILES")?;
        // Up to MAX_COMPILER_SLOTS slots run concurrently; requests on the same slot wait
        // for the cached output or for the slot to become idle before compiling.
        for _ in 0..140 {
            if let Some(object) = bucket.get(&key).execute().await? {
                let headers = Headers::new();
                headers.set("Content-Type", "application/wasm")?;
                return Ok(Response::from_body(
                    object
                        .body()
                        .ok_or_else(|| Error::RustError("missing compiler output".into()))?
                        .response_body()?,
                )?
                .with_headers(headers));
            }
            if !self.busy.get() {
                break;
            }
            Delay::from(Duration::from_millis(500)).await;
        }
        if self.busy.replace(true) {
            return Response::error("Compiler busy", 503);
        }
        let result = self.compile(req, &key).await;
        self.busy.set(false);
        result
    }
    async fn alarm(&self) -> Result<Response> {
        if let Some(container) = self.state.container() {
            container.destroy(None).await?;
        }
        // If a compilation currently holds `busy`, this alarm is the 120s watchdog for a
        // stalled container: after destroying the container, defer cache cleanup briefly so
        // it never interleaves with in-flight `cached_keys` updates.
        if self.busy.replace(true) {
            self.state.storage().set_alarm(5_000).await?;
            return Response::ok("");
        }
        let result = self.cleanup_expired_cache().await;
        self.busy.set(false);
        result?;
        Response::ok("")
    }
}

impl ModuleCompiler {
    async fn cleanup_expired_cache(&self) -> Result<()> {
        let bucket = self.env.bucket("FILES")?;
        // Backward-compatible cleanup of legacy single-key entries.
        if let Some(key) = self.state.storage().get::<String>("cached").await? {
            bucket.delete(&key).await?;
            self.state.storage().delete("cached").await?;
        }
        // Expire cached outputs recorded on this compiler slot, re-reading current storage
        // after R2 awaits so no concurrently inserted/refreshed key can ever be lost.
        if let Some(raw) = self.state.storage().get::<String>("cached_keys").await?
            && let Ok(snapshot) = serde_json::from_str::<BTreeMap<String, i64>>(&raw)
        {
            let now_ms = Date::now().as_millis() as i64;
            let expired: Vec<String> = snapshot
                .iter()
                .filter_map(|(k, &exp)| (exp <= now_ms).then(|| k.clone()))
                .collect();
            for key in &expired {
                bucket.delete(key).await?;
            }
            let mut current: BTreeMap<String, i64> = self
                .state
                .storage()
                .get::<String>("cached_keys")
                .await?
                .and_then(|fresh| serde_json::from_str(&fresh).ok())
                .unwrap_or_default();
            let next_deadline = apply_expired_cache_deletions(&mut current, &expired, now_ms);
            if current.is_empty() {
                self.state.storage().delete("cached_keys").await?;
            } else {
                self.state
                    .storage()
                    .put(
                        "cached_keys",
                        serde_json::to_string(&current).unwrap_or_default(),
                    )
                    .await?;
                if let Some(deadline) = next_deadline {
                    self.state
                        .storage()
                        .set_alarm((deadline - now_ms).max(1_000))
                        .await?;
                }
            }
        }
        Ok(())
    }
    async fn compile(&self, req: Request, key: &str) -> Result<Response> {
        let container = self
            .state
            .container()
            .ok_or_else(|| Error::RustError("Compiler container unavailable".into()))?;
        // An alarm also bounds a stalled compiler. No executable or account token enters it.
        self.state.storage().set_alarm(120_000).await?;
        let ended = Rc::new(RefCell::new(None::<String>));
        if !container.running() {
            crate::start_managed_container(&container, "compiler", "basic", false)?;
            if let Some(watched) = self.state.container() {
                let ended = ended.clone();
                wasm_bindgen_futures::spawn_local(async move {
                    let why = match watched.wait_for_exit().await {
                        Ok(()) => "it exited".to_string(),
                        Err(e) => e.to_string(),
                    };
                    *ended.borrow_mut() = Some(why);
                });
            }
        }
        let fetcher = container.get_tcp_port(8080)?;
        let mut ready = false;
        let mut last_err: Option<String> = None;
        for _ in 0..100 {
            let early_exit = ended.borrow_mut().take();
            if let Some(why) = early_exit {
                console_error!("compiler container exited before ready: {why}");
                let _ = container.destroy(None).await;
                return Response::error(format!("Compiler did not start: {why}"), 503);
            }
            match fetcher.fetch("http://compiler/status", None).await {
                Ok(response) if response.status_code() == 200 => {
                    ready = true;
                    break;
                }
                Ok(response) => {
                    last_err = Some(format!("status {}", response.status_code()));
                }
                Err(err) => {
                    last_err = Some(err.to_string());
                }
            }
            Delay::from(Duration::from_millis(500)).await;
        }
        if !ready {
            if let Some(why) = last_err {
                console_error!("compiler container timed out waiting for /status: {why}");
            }
            let _ = container.destroy(None).await;
            return Response::error("Compiler did not start", 503);
        }
        let mut init = RequestInit::new();
        let Some(stream) = req.inner().body() else {
            return Response::error("Missing image", 400);
        };
        init.with_method(Method::Post)
            .with_body(Some(stream.into()));
        let compiled = fetcher
            .fetch_request(Request::new_with_init(
                if key.ends_with(RESOURCES) {
                    "http://compiler/compile?profile=resources-v1"
                } else {
                    "http://compiler/compile"
                },
                &init,
            )?)
            .await?;
        if compiled.status_code() != 200 {
            return Ok(compiled);
        }
        let length = compiled
            .headers()
            .get("Content-Length")?
            .and_then(|value| value.parse::<u64>().ok())
            .filter(|length| (8..=abi::EXEC_MAX).contains(length));
        let Some(length) = length else {
            return Response::error("Invalid compiler output length", 502);
        };
        let ResponseBody::Stream(stream) = compiled.body() else {
            return Response::error("Missing output", 502);
        };
        // R2 requires a stream with a known length. Keep bytes in native streams, as the
        // archive runner does, and reject a truncated or oversized compiler response.
        let output = Data::ReadableStream(crate::streams::fixed_length(stream, length));
        self.env.bucket("FILES")?.put(key, output).execute().await?;
        container.destroy(None).await?;
        let now_ms = Date::now().as_millis() as i64;
        let mut entries: BTreeMap<String, i64> = self
            .state
            .storage()
            .get::<String>("cached_keys")
            .await?
            .and_then(|raw| serde_json::from_str(&raw).ok())
            .unwrap_or_default();
        entries.insert(key.to_string(), now_ms + CACHE_LIFETIME);
        self.state
            .storage()
            .put("cached_keys", serde_json::to_string(&entries).unwrap_or_default())
            .await?;
        let next_delay = entries
            .values()
            .copied()
            .min()
            .map(|deadline| (deadline - now_ms).max(1_000))
            .unwrap_or(CACHE_LIFETIME);
        self.state.storage().set_alarm(next_delay).await?;
        let object = self
            .env
            .bucket("FILES")?
            .get(key)
            .execute()
            .await?
            .ok_or_else(|| Error::RustError("Missing compiler output".into()))?;
        let headers = Headers::new();
        headers.set("Content-Type", "application/wasm")?;
        Ok(Response::from_body(
            object
                .body()
                .ok_or_else(|| Error::RustError("Missing compiler output".into()))?
                .response_body()?,
        )?
        .with_headers(headers))
    }
}

pub async fn image(env: &Env, content: &str, body: Response, profile: &str) -> Result<Response> {
    let key = format!("{}{profile}", prefix(content));
    let ResponseBody::Stream(stream) = body.body() else {
        return Response::error("Missing image", 400);
    };
    let mut init = RequestInit::new();
    init.with_method(Method::Post)
        .with_body(Some(stream.clone().into()));
    let slot_name = format!("slot-{}", compiler_slot(&key));
    env.durable_object("COMPILER")?
        .id_from_name(&slot_name)?
        .get_stub()?
        .fetch_with_request(Request::new_with_init(
            &format!("https://compiler/{key}"),
            &init,
        )?)
        .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compiler_slot_is_deterministic_and_bounded_to_four_slots() {
        let mut seen = [false; MAX_COMPILER_SLOTS];
        for i in 0..64 {
            let key = format!("compiled/{i:064x}/{VERSION}");
            let slot = compiler_slot(&key);
            assert!(slot < MAX_COMPILER_SLOTS);
            assert_eq!(slot, compiler_slot(&key));
            seen[slot] = true;
        }
        assert!(seen.iter().all(|&s| s), "expected all 4 slots to be reachable");
    }

    #[test]
    fn apply_expired_cache_deletions_preserves_concurrently_added_and_refreshed_entries() {
        let mut current = BTreeMap::from([
            ("compiled/old-a".to_string(), 1_000),
            ("compiled/refreshed".to_string(), 8_000),
            ("compiled/new-concurrent".to_string(), 9_000),
            ("compiled/live-a".to_string(), 5_000),
        ]);
        let deleted = vec!["compiled/old-a".to_string(), "compiled/refreshed".to_string()];
        let next = apply_expired_cache_deletions(&mut current, &deleted, 2_000);
        assert_eq!(next, Some(5_000));
        assert!(!current.contains_key("compiled/old-a"));
        assert!(current.contains_key("compiled/refreshed"));
        assert!(current.contains_key("compiled/new-concurrent"));
        assert!(current.contains_key("compiled/live-a"));
    }
}
