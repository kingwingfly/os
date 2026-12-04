//! Authenticated `HostAdapter v2` remote seat/PTY wire protocol, `$STATE/seat-tokens.json`
//! (`0600`) constant-time SHA-384 token store, and `$STATE/host-ctl.sock` (`0600`) control frames.

#[cfg(test)]
use crate::dev_backend::random_hex;
use crate::dev_backend::try_random_hex;
use crate::kernel_actor::now_secs;
use crate::kernel_rpc::HostInspect;
use abi::Errno;
use abi::contract::{Boundary, HOST_ADAPTER_VERSION, Hello, negotiate};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha384};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

pub const TOKEN_PREFIX: &str = "osnt_";

/// The server's `HostAdapter v2` handshake banner.
pub fn server_hello() -> Hello {
    Hello {
        boundary: Boundary::HostAdapter,
        versions: vec![HOST_ADAPTER_VERSION],
    }
}

/// Negotiate `HostAdapter v2` against a peer's `Hello`, returning `EPROTONOSUPPORT` on mismatch.
pub fn negotiate_host_adapter(peer: &Hello) -> Result<u32, Errno> {
    negotiate(&server_hello(), peer).ok_or(Errno::EPROTONOSUPPORT)
}

/// Client -> Server frames over Unix socket, TCP, or RFC-6455 WebSocket.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClientFrame {
    Hello {
        boundary: Boundary,
        versions: Vec<u32>,
    },
    Auth {
        token: String,
    },
    ListSeats,
    Inspect,
    Attach {
        #[serde(default)]
        seat: Option<u32>,
        #[serde(default)]
        spawn_if_missing: bool,
        #[serde(default)]
        cols: Option<u16>,
        #[serde(default)]
        rows: Option<u16>,
    },
    Input {
        data_b64: String,
    },
    Resize {
        cols: u16,
        rows: u16,
    },
    Detach,
    Exec {
        argv: Vec<String>,
        #[serde(default)]
        env: Vec<String>,
        #[serde(default)]
        cwd: Option<String>,
        #[serde(default)]
        stdin_b64: Option<String>,
        #[serde(default)]
        timeout_ms: Option<u64>,
    },
}

/// Server -> Client frames over Unix socket, TCP, or RFC-6455 WebSocket.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerFrame {
    HelloOk {
        boundary: Boundary,
        version: u32,
        instance_id: String,
        release_id: String,
    },
    AuthOk {
        token_id: String,
        uid: u32,
        allowed_seats: Vec<u32>,
        can_exec: bool,
    },
    Seats {
        seats: Vec<u32>,
    },
    Inspect(HostInspect),
    Attached {
        seat: u32,
        cols: u16,
        rows: u16,
        scrollback_b64: String,
    },
    Output {
        seat: u32,
        data_b64: String,
    },
    Detached {
        seat: u32,
    },
    ExecResult {
        exit_code: i32,
        signal: Option<u8>,
        stdout_b64: String,
        stderr_b64: String,
    },
    Error {
        errno: String,
        code: i32,
        message: String,
    },
}

impl ServerFrame {
    pub fn err(errno: Errno, message: impl Into<String>) -> Self {
        Self::Error {
            errno: format!("{errno:?}"),
            code: errno as i32,
            message: message.into(),
        }
    }
}

/// Persisted token record stored in `$STATE/seat-tokens.json` (never stores the raw secret!).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TokenRecord {
    pub id: String,
    pub label: String,
    pub token_sha384: String,
    pub uid: u32,
    /// Empty means all seats permitted; otherwise explicit list of PTY seat numbers.
    #[serde(default)]
    pub allowed_seats: Vec<u32>,
    #[serde(default = "default_true")]
    pub can_exec: bool,
    pub created_at: u64,
    pub expires_at: Option<u64>,
    #[serde(default)]
    pub revoked: bool,
    #[serde(default)]
    pub revoked_at: Option<u64>,
}

fn default_true() -> bool {
    true
}

impl TokenRecord {
    pub fn permits_seat(&self, seat: u32) -> bool {
        self.allowed_seats.is_empty() || self.allowed_seats.contains(&seat)
    }

    pub fn is_expired(&self, now: u64) -> bool {
        self.expires_at.is_some_and(|exp| now >= exp)
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct TokenFile {
    version: u32,
    #[serde(default)]
    revision: u64,
    tokens: Vec<TokenRecord>,
}

/// Constant-time 48-byte SHA-384 hex digest comparison (no early exit).
fn ct_eq_sha384_hex(a_hex: &str, b_bytes: &[u8; 48]) -> bool {
    if a_hex.len() != 96 {
        return false;
    }
    let mut a = [0u8; 48];
    for i in 0..48 {
        let Ok(byte) = u8::from_str_radix(&a_hex[i * 2..i * 2 + 2], 16) else {
            return false;
        };
        a[i] = byte;
    }
    let mut diff = 0u8;
    for i in 0..48 {
        diff |= a[i] ^ b_bytes[i];
    }
    diff == 0
}

fn sha384_bytes(input: &[u8]) -> [u8; 48] {
    let mut hasher = Sha384::new();
    hasher.update(input);
    let digest = hasher.finalize();
    let mut out = [0u8; 48];
    out.copy_from_slice(&digest);
    out
}

/// Validate raw bearer token syntax (`osnt_` + 64 ASCII hex chars = 32 random bytes),
/// kept distinct from 96-hex SHA-384 stored hashes.
fn valid_bearer_token(presented: &str) -> bool {
    let Some(secret_hex) = presented.strip_prefix(TOKEN_PREFIX) else {
        return false;
    };
    secret_hex.len() == 64 && secret_hex.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Thread- and process-safe, `0600` file-backed seat token store at `$STATE/seat-tokens.json`.
/// All read-modify-write and read operations coordinate via a stable interprocess `flock`
/// lockfile (`$STATE/seat-tokens.json.lock`, never unlinked) so concurrent daemon and offline CLI
/// instances can never lose writes or revert a token revocation.
pub struct TokenStore {
    path: PathBuf,
    lock_path: PathBuf,
    lock: Mutex<()>,
}

impl TokenStore {
    pub fn new(state_dir: impl AsRef<Path>) -> Self {
        let dir = state_dir.as_ref();
        Self {
            path: dir.join("seat-tokens.json"),
            lock_path: dir.join("seat-tokens.json.lock"),
            lock: Mutex::new(()),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn acquire_file_lock(&self, exclusive: bool) -> Result<Option<fs::File>, String> {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

        if let Some(parent) = self.lock_path.parent() {
            if exclusive {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("create dir {}: {e}", parent.display()))?;
            } else if !parent.exists() {
                return Ok(None);
            }
        }
        let lock_file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&self.lock_path)
            .map_err(|e| format!("open token lock {}: {e}", self.lock_path.display()))?;
        let meta = lock_file
            .metadata()
            .map_err(|e| format!("stat token lock {}: {e}", self.lock_path.display()))?;
        let euid = unsafe { libc::geteuid() };
        if !meta.file_type().is_file() || meta.uid() != euid {
            return Err(format!(
                "refusing to use token lock {}: expected an owned regular file",
                self.lock_path.display()
            ));
        }
        let fd = lock_file.as_raw_fd();
        let _ = unsafe { libc::fchmod(fd, 0o600) };
        let op = if exclusive {
            libc::LOCK_EX
        } else {
            libc::LOCK_SH
        };
        loop {
            let rc = unsafe { libc::flock(fd, op) };
            if rc == 0 {
                return Ok(Some(lock_file));
            }
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(format!("flock {}: {err}", self.lock_path.display()));
        }
    }

    fn load_unlocked(&self) -> Result<TokenFile, String> {
        let raw = match fs::read(&self.path) {
            Ok(raw) => raw,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(TokenFile {
                    version: 2,
                    revision: 0,
                    tokens: Vec::new(),
                });
            }
            Err(e) => return Err(format!("read {}: {e}", self.path.display())),
        };
        let parsed: TokenFile = serde_json::from_slice(&raw)
            .map_err(|e| format!("parse {}: {e}", self.path.display()))?;
        if parsed.version != 2 {
            return Err(format!(
                "unsupported seat token store version {} in {}",
                parsed.version,
                self.path.display()
            ));
        }
        Ok(parsed)
    }

    fn save_unlocked(&self, file: &mut TokenFile) -> Result<(), String> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("create dir {}: {e}", parent.display()))?;
        }
        // Monotonic revocation invariant: under the exclusive interprocess lock, never allow a
        // previously persisted revocation to be reverted or the file revision to go backwards.
        let on_disk = self.load_unlocked()?;
        for existing in &on_disk.tokens {
            if existing.revoked {
                if let Some(tok) = file.tokens.iter_mut().find(|t| t.id == existing.id) {
                    tok.revoked = true;
                    if tok.revoked_at.is_none() {
                        tok.revoked_at = existing.revoked_at;
                    }
                } else {
                    file.tokens.push(existing.clone());
                }
            }
        }
        file.version = 2;
        file.revision = file.revision.max(on_disk.revision).saturating_add(1);
        let bytes =
            serde_json::to_vec_pretty(file).map_err(|e| format!("serialize tokens: {e}"))?;
        crate::dev_backend::atomic_replace(&self.path, &bytes)
            .map_err(|e| format!("persist {}: {e:?}", self.path.display()))
    }

    /// Create a new scoped seat token. Returns `(record, plaintext_secret)`.
    pub fn create_token(
        &self,
        uid: u32,
        label: String,
        allowed_seats: Vec<u32>,
        can_exec: bool,
        ttl_secs: Option<u64>,
    ) -> Result<(TokenRecord, String), String> {
        let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let _flock = self.acquire_file_lock(true)?;
        let mut file = self.load_unlocked()?;
        let now = now_secs();
        let id = format!(
            "tok_{}",
            try_random_hex(8).map_err(|e| format!("token entropy: {e:?}"))?
        );
        let secret = format!(
            "{TOKEN_PREFIX}{}",
            try_random_hex(32).map_err(|e| format!("token entropy: {e:?}"))?
        );
        let digest = sha384_bytes(secret.as_bytes());
        let record = TokenRecord {
            id,
            label,
            token_sha384: os_image::hex(&digest),
            uid,
            allowed_seats,
            can_exec,
            created_at: now,
            expires_at: ttl_secs.map(|t| now.saturating_add(t)),
            revoked: false,
            revoked_at: None,
        };
        file.version = 2;
        file.tokens.push(record.clone());
        self.save_unlocked(&mut file)?;
        Ok((record, secret))
    }

    /// List all persisted tokens (metadata only; hashes stay private unless inspected).
    pub fn list_tokens(&self) -> Result<Vec<TokenRecord>, String> {
        let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let _flock = self.acquire_file_lock(false)?;
        Ok(self.load_unlocked()?.tokens)
    }

    /// Revoke all tokens whose `id` equals or starts with `id_or_prefix`.
    /// Returns the list of newly/already revoked token IDs.
    pub fn revoke_token(&self, id_or_prefix: &str) -> Result<Vec<String>, String> {
        if id_or_prefix.is_empty() {
            return Err("token id/prefix must not be empty".into());
        }
        let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let _flock = self.acquire_file_lock(true)?;
        let mut file = self.load_unlocked()?;
        let now = now_secs();
        let mut matched = Vec::new();
        for tok in &mut file.tokens {
            if tok.id == id_or_prefix || tok.id.starts_with(id_or_prefix) {
                tok.revoked = true;
                if tok.revoked_at.is_none() {
                    tok.revoked_at = Some(now);
                }
                matched.push(tok.id.clone());
            }
        }
        if matched.is_empty() {
            return Err(format!("no token matching '{id_or_prefix}'"));
        }
        self.save_unlocked(&mut file)?;
        Ok(matched)
    }

    /// Constant-time authenticate a presented bearer token against `$STATE/seat-tokens.json`.
    pub fn authenticate(&self, presented: &str) -> Result<TokenRecord, Errno> {
        if !valid_bearer_token(presented) {
            return Err(Errno::EACCES);
        }
        let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let _flock = self.acquire_file_lock(false).map_err(|_| Errno::EACCES)?;
        let file = self.load_unlocked().map_err(|_| Errno::EACCES)?;
        let presented_digest = sha384_bytes(presented.as_bytes());
        let now = now_secs();

        let mut matched: Option<TokenRecord> = None;
        for rec in &file.tokens {
            if ct_eq_sha384_hex(&rec.token_sha384, &presented_digest) {
                matched = Some(rec.clone());
            }
        }
        let Some(rec) = matched else {
            return Err(Errno::EACCES);
        };
        if rec.revoked || rec.is_expired(now) {
            return Err(Errno::EACCES);
        }
        Ok(rec)
    }
}

/// Control request sent over `$STATE/host-ctl.sock` (`0600`) by `os-native token|inspect`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ControlRequest {
    CreateToken {
        uid: u32,
        label: String,
        #[serde(default)]
        allowed_seats: Vec<u32>,
        #[serde(default = "default_true")]
        can_exec: bool,
        #[serde(default)]
        ttl_secs: Option<u64>,
    },
    ListTokens,
    RevokeToken {
        id_or_prefix: String,
    },
    Inspect,
}

/// Control reply sent over `$STATE/host-ctl.sock`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ControlReply {
    TokenCreated {
        record: TokenRecord,
        token: String,
    },
    Tokens {
        tokens: Vec<TokenRecord>,
    },
    Revoked {
        token_ids: Vec<String>,
        disconnected_clients: usize,
    },
    Inspect(HostInspect),
    Error {
        message: String,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(test)]
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn host_adapter_v2_negotiation_and_rejection() {
        let ok_hello = Hello {
            boundary: Boundary::HostAdapter,
            versions: vec![HOST_ADAPTER_VERSION],
        };
        assert_eq!(negotiate_host_adapter(&ok_hello), Ok(HOST_ADAPTER_VERSION));

        let bad_ver = Hello {
            boundary: Boundary::HostAdapter,
            versions: vec![1],
        };
        assert_eq!(
            negotiate_host_adapter(&bad_ver).unwrap_err(),
            Errno::EPROTONOSUPPORT
        );

        let bad_boundary = Hello {
            boundary: Boundary::ServiceAuth,
            versions: vec![HOST_ADAPTER_VERSION],
        };
        assert_eq!(
            negotiate_host_adapter(&bad_boundary).unwrap_err(),
            Errno::EPROTONOSUPPORT
        );
    }

    #[test]
    fn token_store_0600_auth_and_revocation() {
        let dir = std::env::temp_dir().join(format!("os-native-tok-unit-{}", random_hex(6)));
        std::fs::create_dir_all(&dir).unwrap();
        let store = TokenStore::new(&dir);
        let (rec, secret) = store
            .create_token(1000, "unit".into(), vec![0], true, None)
            .unwrap();
        let mode = std::fs::metadata(store.path())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "seat-tokens.json must be 0600");
        // Stored digest is 96-hex SHA-384; raw bearer token remains osnt_ + 64-hex (32B secret).
        assert_eq!(rec.token_sha384.len(), 96);
        assert_eq!(secret.len(), TOKEN_PREFIX.len() + 64);
        assert!(valid_bearer_token(&secret));
        assert!(!valid_bearer_token(&format!("{TOKEN_PREFIX}{}", "0".repeat(96))));
        assert!(!ct_eq_sha384_hex(&"0".repeat(64), &sha384_bytes(secret.as_bytes())));

        let authed = store.authenticate(&secret).expect("valid token must auth");
        assert_eq!(authed.id, rec.id);
        assert_eq!(authed.uid, 1000);
        assert!(authed.permits_seat(0));
        assert!(!authed.permits_seat(1));

        assert_eq!(store.authenticate("osnt_bad").unwrap_err(), Errno::EACCES);
        assert_eq!(
            store
                .authenticate(&format!("{TOKEN_PREFIX}{}", "a".repeat(96)))
                .unwrap_err(),
            Errno::EACCES
        );

        let revoked = store.revoke_token(&rec.id).unwrap();
        assert_eq!(revoked, vec![rec.id]);
        assert_eq!(store.authenticate(&secret).unwrap_err(), Errno::EACCES);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn concurrent_token_store_instances_never_revert_revocation() {
        let dir = std::env::temp_dir().join(format!("os-native-tok-race-{}", random_hex(6)));
        std::fs::create_dir_all(&dir).unwrap();

        // Pre-create tokens to be revoked concurrently with independent TokenStore writers
        // (mirroring live daemon + offline CLI instances).
        let seed_store = TokenStore::new(&dir);
        let mut to_revoke = Vec::new();
        for i in 0..8 {
            let (rec, secret) = seed_store
                .create_token(1000, format!("victim-{i}"), vec![0], true, None)
                .unwrap();
            to_revoke.push((rec.id, secret));
        }

        let created_ids = std::sync::Mutex::new(Vec::new());
        std::thread::scope(|s| {
            // Writer threads simulating independent TokenStore instances creating tokens.
            for t in 0..4 {
                let dir = dir.clone();
                let created_ids = &created_ids;
                s.spawn(move || {
                    for j in 0..10 {
                        let store = TokenStore::new(&dir);
                        let (rec, _) = store
                            .create_token(1000, format!("t{t}-{j}"), vec![0], true, None)
                            .unwrap();
                        created_ids.lock().unwrap().push(rec.id);
                    }
                });
            }
            // Revoker threads simulating independent TokenStore instances revoking tokens.
            for (id, _) in &to_revoke {
                let dir = dir.clone();
                let id = id.clone();
                s.spawn(move || {
                    let store = TokenStore::new(&dir);
                    let revoked = store.revoke_token(&id).unwrap();
                    assert_eq!(revoked, vec![id]);
                });
            }
        });

        let verify_store = TokenStore::new(&dir);
        let all = verify_store.list_tokens().unwrap();
        let created = created_ids.into_inner().unwrap();
        assert_eq!(all.len(), to_revoke.len() + created.len());

        // Every created token must still exist, and every revoked token must stay revoked!
        for id in &created {
            assert!(
                all.iter().any(|t| &t.id == id && !t.revoked),
                "created token {id} lost during concurrent updates"
            );
        }
        for (id, secret) in &to_revoke {
            let rec = all
                .iter()
                .find(|t| &t.id == id)
                .expect("revoked token record must remain persisted");
            assert!(rec.revoked, "revocation for {id} was reverted!");
            assert_eq!(
                verify_store.authenticate(secret).unwrap_err(),
                Errno::EACCES
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
