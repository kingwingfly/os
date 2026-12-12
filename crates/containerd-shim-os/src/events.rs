//! Containerd Runtime v2 lifecycle event encoding and publishing (`CLOUD2-P2-19`).
//!
//! Emits namespace-qualified `containerd.events.Task{Create,Start,Exit,Delete}` Protobuf v3
//! payloads via containerd's `-publish-binary` (`--address <addr> publish --topic <topic>
//! --namespace <ns>`) or an injected [`EventPublisher`] for deterministic testing.

use crate::task_proto::{Mount, Timestamp};
use crate::ttrpc::{
    encode_bool_field, encode_message_field, encode_string_field, encode_u32_field,
};
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, mpsc};

pub const TOPIC_TASK_CREATE: &str = "/tasks/create";
pub const TOPIC_TASK_START: &str = "/tasks/start";
pub const TOPIC_TASK_EXIT: &str = "/tasks/exit";
pub const TOPIC_TASK_DELETE: &str = "/tasks/delete";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublishedEvent {
    pub namespace: String,
    pub topic: String,
    pub payload: Vec<u8>,
}

pub trait EventPublisher: Send + Sync + std::fmt::Debug {
    fn publish(&self, event: PublishedEvent);
}

/// Ordered FIFO event publisher invoking containerd's `-publish-binary` helper.
#[derive(Debug)]
pub struct PublishBinaryEventPublisher {
    tx: mpsc::Sender<PublishedEvent>,
}

impl PublishBinaryEventPublisher {
    pub fn spawn(publish_binary: PathBuf, address: String) -> Self {
        let (tx, rx) = mpsc::channel::<PublishedEvent>();
        let _ = std::thread::Builder::new()
            .name("os-shim-events".into())
            .spawn(move || {
                while let Ok(ev) = rx.recv() {
                    let mut cmd = Command::new(&publish_binary);
                    if !address.is_empty() {
                        cmd.arg("--address").arg(&address);
                    }
                    cmd.arg("publish")
                        .arg("--topic")
                        .arg(&ev.topic)
                        .arg("--namespace")
                        .arg(&ev.namespace)
                        .stdin(Stdio::piped())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null());
                    if let Ok(mut child) = cmd.spawn() {
                        if let Some(mut stdin) = child.stdin.take() {
                            let _ = stdin.write_all(&ev.payload);
                        }
                        let _ = child.wait();
                    }
                }
            });
        Self { tx }
    }
}

impl EventPublisher for PublishBinaryEventPublisher {
    fn publish(&self, event: PublishedEvent) {
        let _ = self.tx.send(event);
    }
}

/// In-memory thread-safe publisher for deterministic lifecycle event testing.
#[derive(Clone, Debug, Default)]
pub struct RecordingEventPublisher {
    events: Arc<Mutex<Vec<PublishedEvent>>>,
}

impl RecordingEventPublisher {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn snapshot(&self) -> Vec<PublishedEvent> {
        self.events.lock().unwrap().clone()
    }
}

impl EventPublisher for RecordingEventPublisher {
    fn publish(&self, event: PublishedEvent) {
        self.events.lock().unwrap().push(event);
    }
}

/// Borrowed fields for encoding a `containerd.events.TaskCreate` Protobuf v3 payload.
pub struct TaskCreateEvent<'a> {
    pub container_id: &'a str,
    pub bundle: &'a str,
    pub rootfs: &'a [Mount],
    pub stdin: &'a str,
    pub stdout: &'a str,
    pub stderr: &'a str,
    pub terminal: bool,
    pub checkpoint: &'a str,
    pub pid: u32,
}

pub fn encode_task_create_event(event: &TaskCreateEvent<'_>) -> Vec<u8> {
    let mut out = Vec::new();
    encode_string_field(&mut out, 1, event.container_id);
    encode_string_field(&mut out, 2, event.bundle);
    for m in event.rootfs {
        encode_message_field(&mut out, 3, &m.encode());
    }
    let mut io_msg = Vec::new();
    encode_string_field(&mut io_msg, 1, event.stdin);
    encode_string_field(&mut io_msg, 2, event.stdout);
    encode_string_field(&mut io_msg, 3, event.stderr);
    encode_bool_field(&mut io_msg, 4, event.terminal);
    encode_message_field(&mut out, 4, &io_msg);
    encode_string_field(&mut out, 5, event.checkpoint);
    encode_u32_field(&mut out, 6, event.pid);
    out
}

pub fn encode_task_start_event(container_id: &str, pid: u32) -> Vec<u8> {
    let mut out = Vec::new();
    encode_string_field(&mut out, 1, container_id);
    encode_u32_field(&mut out, 2, pid);
    out
}

pub fn encode_task_exit_event(
    container_id: &str,
    id: &str,
    pid: u32,
    exit_status: u32,
    exited_at: Option<Timestamp>,
    exec_id: &str,
) -> Vec<u8> {
    let mut out = Vec::new();
    encode_string_field(&mut out, 1, container_id);
    encode_string_field(&mut out, 2, id);
    encode_u32_field(&mut out, 3, pid);
    encode_u32_field(&mut out, 4, exit_status);
    if let Some(ts) = exited_at {
        encode_message_field(&mut out, 5, &ts.encode());
    }
    encode_string_field(&mut out, 6, exec_id);
    out
}

pub fn encode_task_delete_event(
    container_id: &str,
    pid: u32,
    exit_status: u32,
    exited_at: Option<Timestamp>,
    id: &str,
) -> Vec<u8> {
    let mut out = Vec::new();
    encode_string_field(&mut out, 1, container_id);
    encode_u32_field(&mut out, 2, pid);
    encode_u32_field(&mut out, 3, exit_status);
    if let Some(ts) = exited_at {
        encode_message_field(&mut out, 4, &ts.encode());
    }
    encode_string_field(&mut out, 5, id);
    out
}
