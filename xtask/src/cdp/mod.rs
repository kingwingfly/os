//! Chromium's Linux debugging pipe and the browser primitives used by the E2E suites.
mod chromium;
pub mod http_client;
mod page;
pub mod server;
pub mod transport;

pub use chromium::{Browser, BrowserConfig, write_directory_permissions_prefs};
pub use http_client::{
    CookieJar, HttpClient, HttpResponse, StreamingRequest, WsClient, WsFrame,
    generate_ml_dsa_87_sa_keypair, ml_dsa_87_public_jwk, rsa_test_public_jwk, sign_ml_dsa_87_jwt,
    sign_ml_dsa_87_jwt_from_jwk, sign_rs256_test_jwt,
};
pub use page::{
    BrowserContext, ConsoleEntry, DownloadEvent, FileChooserEvent, NetworkFailure,
    NetworkRequestRecord, OpaqueFrame, Page, PageException, PausedRequest, wait_for_download_file,
};

use std::fmt;
use std::fs;
use std::io;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

pub type Result<T> = std::result::Result<T, CdpError>;
const COMMAND_TIMEOUT: Duration = Duration::from_secs(30);
const CLOSE_TIMEOUT: Duration = Duration::from_secs(1);

unsafe extern "C" {
    fn fcntl(fd: i32, cmd: i32, ...) -> i32;
}

#[derive(Debug)]
pub enum CdpError {
    Closed,
    Timeout(String),
    Protocol { code: i64, message: String },
    Io(io::Error),
    Message(String),
}

impl fmt::Display for CdpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Closed => write!(f, "Chromium closed the debugging pipe"),
            Self::Timeout(message) => write!(f, "timed out waiting for {message}"),
            Self::Protocol { code, message } => write!(f, "CDP error {code}: {message}"),
            Self::Io(error) => error.fmt(f),
            Self::Message(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for CdpError {}

impl From<io::Error> for CdpError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// Atomically claim the directory before writing a Chromium profile or test fixture.
struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> io::Result<Self> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        loop {
            let serial = NEXT.fetch_add(1, Ordering::Relaxed);
            let path =
                std::env::temp_dir().join(format!("{prefix}-{}-{serial}", std::process::id()));
            match fs::DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => return Ok(Self(path)),
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(err),
            }
        }
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
