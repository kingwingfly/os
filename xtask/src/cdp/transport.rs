use super::{CdpError, Result, fcntl};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::io::{self, BufRead, BufReader, PipeReader, PipeWriter, Write};
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, TryLockError, mpsc};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Debug)]
pub struct Event {
    pub session_id: Option<String>,
    pub method: String,
    pub params: Value,
}

type Subscriber = Box<dyn Fn(&Arc<Event>) -> bool + Send>;

const MAX_FRAME: usize = 16 * 1024 * 1024;

fn read_frame(reader: &mut impl BufRead, frame: &mut Vec<u8>) -> io::Result<()> {
    frame.clear();
    loop {
        let chunk = match reader.fill_buf() {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            other => other?,
        };
        if chunk.is_empty() {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        let end = chunk.iter().position(|&b| b == 0);
        let len = end.unwrap_or(chunk.len());
        if len > MAX_FRAME - frame.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "CDP frame exceeds 16 MiB",
            ));
        }
        frame.extend_from_slice(&chunk[..len]);
        reader.consume(len + usize::from(end.is_some()));
        if end.is_some() {
            return Ok(());
        }
    }
}

#[derive(Default)]
struct Router {
    closed: bool,
    pending: HashMap<u64, (Option<String>, mpsc::SyncSender<Result<Value>>)>,
    subscribers: Vec<Subscriber>,
}

impl Router {
    fn close(&mut self) {
        self.closed = true;
        for (_, (_, reply)) in self.pending.drain() {
            let _ = reply.send(Err(CdpError::Closed));
        }
        self.subscribers.clear();
    }

    fn detach_session(&mut self, detached: &str) {
        let mut stale = Vec::new();
        for (&id, (sess, _)) in &self.pending {
            if sess.as_deref() == Some(detached) {
                stale.push(id);
            }
        }
        for id in stale {
            if let Some((_, reply)) = self.pending.remove(&id) {
                let _ = reply.send(Err(CdpError::Protocol {
                    code: -32001,
                    message: format!("Session with given id not found: {detached}"),
                }));
            }
        }
    }

    fn dispatch(&mut self, mut frame: Value) {
        if let Some(id) = frame["id"].as_u64() {
            if let Some((_, reply)) = self.pending.remove(&id) {
                let result = if let Some(error) = frame.get("error") {
                    Err(CdpError::Protocol {
                        code: error["code"].as_i64().unwrap_or_default(),
                        message: error["message"]
                            .as_str()
                            .unwrap_or("unknown protocol error")
                            .to_owned(),
                    })
                } else if let Some(result) = frame.get_mut("result") {
                    Ok(result.take())
                } else {
                    Err(CdpError::Message(format!(
                        "CDP reply {id} has neither result nor error"
                    )))
                };
                let _ = reply.send(result);
            }
        } else if let Some(method) = frame["method"].as_str() {
            let event = Arc::new(Event {
                method: method.to_owned(),
                session_id: frame["sessionId"].as_str().map(str::to_owned),
                params: frame["params"].take(),
            });
            if event.method == "Target.detachedFromTarget"
                && let Some(detached) = event.params["sessionId"].as_str()
            {
                self.detach_session(detached);
            }
            self.subscribers.retain(|receive| receive(&event));
        }
    }
}

pub struct Transport {
    next_id: AtomicU64,
    writer: Mutex<PipeWriter>,
    router: Arc<Mutex<Router>>,
}

impl Transport {
    pub fn new(reader: PipeReader, writer: PipeWriter) -> io::Result<Self> {
        // Only the parent's write end is nonblocking. A full pipe must not
        // prevent EOF, command deadlines, or Browser::drop from taking effect.
        const F_GETFL: i32 = 3;
        const F_SETFL: i32 = 4;
        const O_NONBLOCK: i32 = if cfg!(any(
            target_arch = "mips",
            target_arch = "mips32r6",
            target_arch = "mips64",
            target_arch = "mips64r6"
        )) {
            0x80
        } else if cfg!(any(target_arch = "sparc", target_arch = "sparc64")) {
            0x4000
        } else {
            0o4000
        };
        let fd = writer.as_raw_fd();
        // SAFETY: writer owns fd through both calls. GETFL takes no argument
        // and SETFL takes the current status flags with O_NONBLOCK added.
        unsafe {
            let flags = fcntl(fd, F_GETFL);
            if flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0 {
                return Err(io::Error::last_os_error());
            }
        }
        let router = Arc::new(Mutex::new(Router::default()));
        let incoming = Arc::clone(&router);
        thread::Builder::new()
            .name("cdp-reader".into())
            .spawn(move || {
                let mut reader = BufReader::new(reader);
                let mut frame = Vec::new();
                while read_frame(&mut reader, &mut frame).is_ok() {
                    let Ok(value) = serde_json::from_slice(&frame) else {
                        break;
                    };
                    incoming.lock().unwrap().dispatch(value);
                }
                incoming.lock().unwrap().close();
            })?;
        Ok(Self {
            next_id: AtomicU64::new(1),
            writer: Mutex::new(writer),
            router,
        })
    }

    pub fn subscribe(&self) -> mpsc::Receiver<Arc<Event>> {
        let (tx, rx) = mpsc::channel();
        self.listen(move |event| tx.send(Arc::clone(event)).is_ok());
        rx
    }

    // Callbacks run on the reader in wire order. Only record or enqueue events here.
    pub(super) fn listen(&self, receive: impl Fn(&Arc<Event>) -> bool + Send + 'static) {
        let mut router = self.router.lock().unwrap();
        if !router.closed {
            router.subscribers.push(Box::new(receive));
        }
    }

    fn write_frame(
        &self,
        frame: &[u8],
        start: Instant,
        timeout: Duration,
        method: &str,
    ) -> Result<()> {
        let retry = || {
            if self.router.lock().unwrap().closed {
                return Err(CdpError::Closed);
            }
            let remaining = timeout.saturating_sub(start.elapsed());
            if remaining.is_zero() {
                return Err(CdpError::Timeout(format!("writing {method} ({timeout:?})")));
            }
            thread::sleep(remaining.min(Duration::from_millis(1)));
            Ok(())
        };
        let closed = || {
            self.router.lock().unwrap().close();
            CdpError::Closed
        };
        let mut writer = loop {
            match self.writer.try_lock() {
                Ok(guard) => break guard,
                Err(TryLockError::WouldBlock) => retry()?,
                Err(TryLockError::Poisoned(_)) => return Err(closed()),
            }
        };
        if self.router.lock().unwrap().closed {
            return Err(CdpError::Closed);
        }
        let mut remaining = frame;
        while !remaining.is_empty() {
            match writer.write(remaining) {
                Ok(n) if n > 0 => remaining = &remaining[n..],
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) =>
                {
                    if let Err(err) = retry() {
                        // Appending another command to a partial JSON frame would corrupt it.
                        if remaining.len() < frame.len() {
                            self.router.lock().unwrap().close();
                        }
                        return Err(err);
                    }
                }
                _ => return Err(closed()),
            }
        }
        writer.flush().map_err(|_| closed())
    }

    pub fn send(
        &self,
        session_id: Option<&str>,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> Result<Value> {
        let start = Instant::now();
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let mut command = json!({ "id": id, "method": method, "params": params });
        if let Some(session) = session_id {
            command["sessionId"] = json!(session);
        }
        let mut frame = serde_json::to_vec(&command).expect("JSON value");
        frame.push(0);
        let (tx, rx) = mpsc::sync_channel(1);
        {
            let mut router = self.router.lock().unwrap();
            if router.closed {
                return Err(CdpError::Closed);
            }
            router
                .pending
                .insert(id, (session_id.map(str::to_owned), tx));
        }
        if let Err(err) = self.write_frame(&frame, start, timeout, method) {
            self.router.lock().unwrap().pending.remove(&id);
            return Err(err);
        }
        match rx.recv_timeout(timeout.saturating_sub(start.elapsed())) {
            Ok(reply) => reply,
            Err(mpsc::RecvTimeoutError::Disconnected) => Err(CdpError::Closed),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                self.router.lock().unwrap().pending.remove(&id);
                Err(CdpError::Timeout(format!(
                    "{method} (request {id}, {timeout:?})"
                )))
            }
        }
    }
}

#[cfg(test)]
pub(super) mod test_pipe {
    use super::*;

    pub(crate) fn pipes() -> (Transport, BufReader<PipeReader>, PipeWriter) {
        let (commands, writer) = io::pipe().unwrap();
        let (reader, replies) = io::pipe().unwrap();
        (
            Transport::new(reader, writer).unwrap(),
            BufReader::new(commands),
            replies,
        )
    }

    pub(crate) fn read_command(commands: &mut impl BufRead) -> Value {
        let mut frame = Vec::new();
        read_frame(commands, &mut frame).unwrap();
        serde_json::from_slice(&frame).unwrap()
    }

    pub(crate) fn respond(writer: &mut impl Write, payload: Value) {
        serde_json::to_writer(&mut *writer, &payload).unwrap();
        writer.write_all(&[0]).unwrap();
    }
}

#[cfg(test)]
mod tests {
    use super::{test_pipe::*, *};

    #[test]
    fn concurrent_commands_get_their_own_replies_and_events_are_broadcast() {
        let (transport, mut commands, mut replies) = pipes();
        let first = transport.subscribe();
        let second = transport.subscribe();
        drop(transport.subscribe());
        let timeout = Duration::from_secs(3);
        thread::scope(|scope| {
            let good = scope
                .spawn(|| transport.send(Some("page"), "read", json!({"key":"a\0b"}), timeout));
            let bad = scope.spawn(|| transport.send(None, "bad", json!({}), timeout));
            let calls = [read_command(&mut commands), read_command(&mut commands)];
            assert_ne!(calls[0]["id"], calls[1]["id"]);
            // Split one event across writes and put the replies in reverse wire order.
            replies.write_all(br#"{"method":"Runtime.console"#).unwrap();
            replies
                .write_all(b"APICalled\",\"sessionId\":\"page\",\"params\":{\"n\":7}}\0")
                .unwrap();
            for call in calls.iter().rev() {
                let id = &call["id"];
                if call["method"] == "read" {
                    assert_eq!(call["sessionId"], "page");
                    assert_eq!(call["params"]["key"], "a\0b");
                    respond(&mut replies, json!({"id":id, "result":{"ok":true}}));
                } else {
                    assert!(call.get("sessionId").is_none());
                    respond(
                        &mut replies,
                        json!({"id":id, "error":{"code":-32601,"message":"unknown method"}}),
                    );
                }
            }
            assert_eq!(good.join().unwrap().unwrap()["ok"], true);
            assert!(matches!(
                bad.join().unwrap(),
                Err(CdpError::Protocol { code: -32601, .. })
            ));
        });
        for subscriber in [first, second] {
            let event = subscriber.recv_timeout(timeout).unwrap();
            assert_eq!(event.method, "Runtime.consoleAPICalled");
            assert_eq!(event.session_id.as_deref(), Some("page"));
            assert_eq!(event.params["n"], 7);
        }
        assert_eq!(transport.router.lock().unwrap().subscribers.len(), 2);
    }

    #[test]
    fn eof_fails_inflight_and_future_calls_and_disconnects_subscribers() {
        let (transport, mut commands, replies) = pipes();
        let events = transport.subscribe();
        let call = || transport.send(None, "pending", json!({}), Duration::from_secs(3));
        thread::scope(|scope| {
            let a = scope.spawn(call);
            let b = scope.spawn(call);
            read_command(&mut commands);
            read_command(&mut commands);
            drop(replies);
            assert!(matches!(a.join().unwrap(), Err(CdpError::Closed)));
            assert!(matches!(b.join().unwrap(), Err(CdpError::Closed)));
        });
        assert!(matches!(call(), Err(CdpError::Closed)));
        assert!(events.recv().is_err());
        assert!(transport.subscribe().recv().is_err());
    }

    #[test]
    fn eof_wakes_a_caller_even_when_the_command_pipe_is_full() {
        let (transport, mut commands, replies) = pipes();
        const F_GETPIPE_SZ: i32 = 1032;
        // SAFETY: the reader owns this pipe descriptor for the duration of the call.
        let capacity = unsafe { fcntl(commands.get_ref().as_raw_fd(), F_GETPIPE_SZ) };
        assert!(capacity > 0);
        let params = json!({"body":"x".repeat(3 * capacity as usize)});
        thread::scope(|scope| {
            let (done, result) = mpsc::channel();
            scope.spawn(move || {
                done.send(transport.send(None, "large", params, Duration::from_secs(10)))
                    .unwrap()
            });
            assert!(!commands.fill_buf().unwrap().is_empty());
            drop(replies);
            let reply = result.recv_timeout(Duration::from_secs(2));
            drop(commands);
            assert!(matches!(reply, Ok(Err(CdpError::Closed))));
        });
    }

    #[test]
    fn timeout_removes_only_that_request_and_ignores_its_late_reply() {
        let (transport, mut commands, mut replies) = pipes();
        let result = transport.send(None, "slow", json!({}), Duration::from_millis(5));
        assert!(matches!(result, Err(CdpError::Timeout(_))));
        assert!(transport.router.lock().unwrap().pending.is_empty());
        let late = read_command(&mut commands);
        thread::scope(|scope| {
            let next =
                scope.spawn(|| transport.send(None, "next", json!({}), Duration::from_secs(2)));
            let new = read_command(&mut commands);
            respond(&mut replies, json!({"id":late["id"], "result":"late"}));
            respond(&mut replies, json!({"id":new["id"], "result":"current"}));
            assert_eq!(next.join().unwrap().unwrap(), "current");
        });
    }

    #[test]
    fn oversized_unterminated_frame_closes_transport() {
        let (transport, _commands, mut replies) = pipes();
        let events = transport.subscribe();
        replies.write_all(&vec![b' '; MAX_FRAME + 1]).unwrap();
        assert!(matches!(
            events.recv_timeout(Duration::from_secs(3)),
            Err(mpsc::RecvTimeoutError::Disconnected)
        ));
        assert!(matches!(
            transport.send(None, "next", json!({}), Duration::from_secs(1)),
            Err(CdpError::Closed)
        ));
    }

    #[test]
    fn reply_without_result_or_error_fails_the_request() {
        let (transport, mut commands, mut replies) = pipes();
        thread::scope(|scope| {
            let pending =
                scope.spawn(|| transport.send(None, "query", json!({}), Duration::from_secs(3)));
            let command = read_command(&mut commands);
            respond(&mut replies, json!({"id": command["id"]}));
            assert!(
                matches!(pending.join().unwrap(), Err(CdpError::Message(msg)) if msg.contains("neither result nor error"))
            );
        });
    }

    #[test]
    fn detached_child_session_immediately_aborts_its_pending_commands() {
        let (transport, mut commands, mut replies) = pipes();
        thread::scope(|scope| {
            let pending = scope.spawn(|| {
                transport.send(Some("dead-worker"), "Runtime.enable", json!({}), Duration::from_secs(10))
            });
            let _cmd = read_command(&mut commands);
            respond(
                &mut replies,
                json!({
                    "sessionId": "page",
                    "method": "Target.detachedFromTarget",
                    "params": {"sessionId": "dead-worker"}
                }),
            );
            assert!(matches!(
                pending.join().unwrap(),
                Err(CdpError::Protocol { code: -32001, .. })
            ));
        });
    }
}
