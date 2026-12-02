//! Loopback HTTP fixtures with the isolation headers the browser OS requires.
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

pub struct StaticServer {
    address: SocketAddr,
    stopped: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl StaticServer {
    pub fn start(root: &Path, boot_entries: Option<Value>) -> io::Result<Self> {
        let root = root.canonicalize()?;
        if !root.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::NotADirectory,
                root.display().to_string(),
            ));
        }
        let boot_entries = boot_entries.map(|v| v.to_string().into_bytes());
        let listener = TcpListener::bind(("127.0.0.1", 0))?;
        let address = listener.local_addr()?;
        let stopped = Arc::new(AtomicBool::new(false));
        let stopping = Arc::clone(&stopped);
        let worker = thread::Builder::new()
            .name("cdp-http".into())
            .spawn(move || {
                thread::scope(|scope| {
                    for stream in listener.incoming() {
                        if stopping.load(Ordering::Acquire) {
                            break;
                        }
                        let stream = match stream {
                            Ok(stream) => stream,
                            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                            Err(_) => break,
                        };
                        // An idle speculative connection must not block other asset requests.
                        let root = &root;
                        let entries = boot_entries.as_deref();
                        scope.spawn(move || {
                            if stream
                                .set_read_timeout(Some(Duration::from_secs(5)))
                                .is_ok()
                                && stream
                                    .set_write_timeout(Some(Duration::from_secs(15)))
                                    .is_ok()
                            {
                                let _ = serve(root, entries, &stream, &stream);
                            }
                        });
                    }
                });
            })?;
        Ok(Self {
            address,
            stopped,
            worker: Some(worker),
        })
    }

    pub fn url(&self) -> String {
        format!("http://{}", self.address)
    }
}

impl Drop for StaticServer {
    fn drop(&mut self) {
        self.stopped.store(true, Ordering::Release);
        let _ = TcpStream::connect(self.address); // wake accept
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn mime(path: &Path) -> &'static str {
    match path.extension().and_then(|s| s.to_str()).unwrap_or("") {
        "html" | "htm" => "text/html; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" | "map" => "application/json",
        "wasm" => "application/wasm",
        "webmanifest" => "application/manifest+json",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "webp" => "image/webp",
        "ico" => "image/x-icon",
        "woff2" => "font/woff2",
        "mp4" => "video/mp4",
        "txt" | "conf" => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

fn local_path(target: &str) -> Option<PathBuf> {
    let path = target.split('?').next()?.strip_prefix('/')?;
    let mut decoded = Vec::with_capacity(path.len());
    let mut bytes = path.bytes();
    while let Some(b) = bytes.next() {
        decoded.push(if b == b'%' {
            let hi = char::from(bytes.next()?).to_digit(16)?;
            let lo = char::from(bytes.next()?).to_digit(16)?;
            (hi * 16 + lo) as u8
        } else {
            b
        });
    }
    let decoded = std::str::from_utf8(&decoded).ok()?;
    if decoded.contains(['\0', '\\']) {
        return None;
    }
    let path = Path::new(decoded);
    path.components()
        .all(|c| matches!(c, Component::Normal(_) | Component::CurDir))
        .then(|| path.to_owned())
}

// Return an exclusive end for slicing. HTTP byte positions are inclusive.
fn byte_range(range: &str, size: usize) -> Option<std::ops::Range<usize>> {
    let (first, last) = range.strip_prefix("bytes=")?.split_once('-')?;
    if size == 0 {
        return None;
    }
    if first.is_empty() {
        let count = last.parse::<usize>().ok()?;
        return (count > 0).then(|| size.saturating_sub(count)..size);
    }
    let start = first.parse::<usize>().ok()?;
    let end = if last.is_empty() {
        size
    } else {
        last.parse::<usize>().ok()?.saturating_add(1).min(size)
    };
    (start < end).then_some(start..end)
}

const ISOLATION_HEADERS: &str = "Cross-Origin-Opener-Policy: same-origin\r\n\
    Cross-Origin-Embedder-Policy: require-corp\r\n\
    Cross-Origin-Resource-Policy: same-origin\r\n";

fn response(
    mut writer: impl Write,
    status: &str,
    headers: &str,
    body: &[u8],
    head: bool,
) -> io::Result<()> {
    write!(
        writer,
        "HTTP/1.1 {status}\r\n{ISOLATION_HEADERS}Connection: close\r\n{headers}"
    )?;
    if status != "304 Not Modified" {
        write!(writer, "Content-Length: {}\r\n", body.len())?;
    }
    writer.write_all(b"\r\n")?;
    if !head {
        writer.write_all(body)?;
    }
    writer.flush()
}

fn serve(
    root: &Path,
    boot_entries: Option<&[u8]>,
    stream: impl Read,
    writer: impl Write,
) -> io::Result<()> {
    let mut reader = BufReader::new(stream.take(64 * 1024));
    let mut line = String::new();
    reader.read_line(&mut line)?;
    let mut fields = line.split_ascii_whitespace();
    let (Some(method), Some(target), Some("HTTP/1.1" | "HTTP/1.0")) =
        (fields.next(), fields.next(), fields.next())
    else {
        return response(writer, "400 Bad Request", "", &[], false);
    };
    let head = method == "HEAD";
    if method != "GET" && !head {
        return response(
            writer,
            "405 Method Not Allowed",
            "Allow: GET, HEAD\r\n",
            &[],
            false,
        );
    }
    let Some(path) = local_path(target) else {
        return response(writer, "403 Forbidden", "", &[], head);
    };
    let mut if_none_match = String::new();
    let mut range = None;
    loop {
        line.clear();
        if reader.read_line(&mut line)? == 0 {
            return response(writer, "400 Bad Request", "", &[], head);
        }
        if line == "\r\n" || line == "\n" {
            break;
        }
        let Some((name, value)) = line.split_once(':') else {
            return response(writer, "400 Bad Request", "", &[], head);
        };
        if name.eq_ignore_ascii_case("If-None-Match") {
            if_none_match.push(',');
            if_none_match.push_str(value.trim());
        } else if name.eq_ignore_ascii_case("Range") {
            range = Some(value.trim().to_owned());
        }
    }
    let file;
    let (body, content_type) = if path == Path::new("boot/entries")
        && let Some(entries) = boot_entries
    {
        (entries, "application/json")
    } else {
        let mut candidate = root.join(path);
        if candidate.is_dir() {
            candidate.push("index.html");
        }
        let Ok(file_path) = candidate.canonicalize() else {
            return response(writer, "404 Not Found", "", &[], head);
        };
        if !file_path.starts_with(root) {
            return response(writer, "403 Forbidden", "", &[], head);
        }
        if !file_path.is_file() {
            return response(writer, "404 Not Found", "", &[], head);
        }
        file = match fs::read(&file_path) {
            Ok(data) => data,
            Err(_) => return response(writer, "404 Not Found", "", &[], head),
        };
        (file.as_slice(), mime(&file_path))
    };
    let hash: String = Sha256::digest(body)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let etag = format!("\"{hash}\"");
    let mut headers =
        format!("Content-Type: {content_type}\r\nETag: {etag}\r\nAccept-Ranges: bytes\r\n");
    if if_none_match
        .split(',')
        .map(str::trim)
        .any(|v| v == "*" || v.strip_prefix("W/").unwrap_or(v) == etag)
    {
        return response(writer, "304 Not Modified", &headers, &[], head);
    }
    if let Some(range) = range {
        let size = body.len();
        let Some(span) = byte_range(&range, size) else {
            headers.push_str(&format!("Content-Range: bytes */{size}\r\n"));
            return response(writer, "416 Range Not Satisfiable", &headers, &[], head);
        };
        headers.push_str(&format!(
            "Content-Range: bytes {}-{}/{size}\r\n",
            span.start,
            span.end - 1
        ));
        return response(writer, "206 Partial Content", &headers, &body[span], head);
    }
    response(writer, "200 OK", &headers, body, head)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cdp::TempDir;
    use std::os::unix::fs::symlink;

    fn request(root: &Path, request: &str) -> (String, String) {
        let mut out = Vec::new();
        serve(
            root,
            Some(br#"["os-local.conf"]"#),
            request.as_bytes(),
            &mut out,
        )
        .unwrap();
        let out = String::from_utf8(out).unwrap();
        let (headers, body) = out.split_once("\r\n\r\n").unwrap();
        for header in ISOLATION_HEADERS.lines() {
            assert!(headers.lines().any(|line| line == header), "{headers}");
        }
        (headers.to_owned(), body.to_owned())
    }

    #[test]
    fn static_mime_sha256_etag_conditional_get_and_ranges() {
        let tmp = TempDir::new("os-static").unwrap();
        let root = tmp.path();
        fs::write(root.join("kernel.wasm"), b"abcdef").unwrap();
        let (headers, body) = request(root, "GET /kernel.wasm?v=1 HTTP/1.1\r\n\r\n");
        assert!(headers.starts_with("HTTP/1.1 200 OK"));
        assert!(headers.contains("Content-Type: application/wasm"));
        assert_eq!(body, "abcdef");
        let etag = "\"bef57ec7f53a6d40beb640a780a639c83bc29ac8a9816f1fc6c5c6dcd93c4721\"";
        assert!(headers.contains(&format!("ETag: {etag}")));
        let (headers, body) = request(
            root,
            &format!(
                "GET /kernel.wasm HTTP/1.1\r\nif-none-match: W/{etag}\r\nRange: bytes=1-3\r\n\r\n"
            ),
        );
        assert!(headers.starts_with("HTTP/1.1 304 Not Modified"));
        assert!(body.is_empty());
        for (range, expected, span) in [
            ("1-3", "bcd", "1-3"),
            ("-2", "ef", "4-5"),
            ("3-", "def", "3-5"),
            ("4-99", "ef", "4-5"),
        ] {
            let (headers, body) = request(
                root,
                &format!("GET /kernel.wasm HTTP/1.1\r\nrange: bytes={range}\r\n\r\n"),
            );
            assert!(headers.starts_with("HTTP/1.1 206 Partial Content"));
            assert!(headers.contains(&format!("Content-Range: bytes {span}/6")));
            assert!(headers.contains(&format!("Content-Length: {}", expected.len())));
            assert_eq!(body, expected);
        }
        let (headers, _) = request(
            root,
            "GET /kernel.wasm HTTP/1.1\r\nRange: bytes=9-10\r\n\r\n",
        );
        assert!(headers.starts_with("HTTP/1.1 416"));
        assert!(headers.contains("Content-Range: bytes */6"));
    }

    #[test]
    fn rejects_traversal_and_symlinks_and_serves_index_and_boot_entries() {
        let tmp = TempDir::new("os-http-root").unwrap();
        let root = tmp.path().join("public");
        fs::create_dir(&root).unwrap();
        fs::write(root.join("index.html"), "desktop").unwrap();
        fs::write(tmp.path().join("secret"), "private").unwrap();
        symlink("../secret", root.join("link")).unwrap();
        for target in ["/../secret", "/%2E%2e%2fsecret", "/%2fetc", "/link"] {
            let (headers, body) = request(&root, &format!("GET {target} HTTP/1.1\r\n\r\n"));
            assert!(headers.starts_with("HTTP/1.1 403"));
            assert!(body.is_empty());
        }
        let (headers, body) = request(&root, "HEAD / HTTP/1.1\r\n\r\n");
        assert!(headers.contains("Content-Length: 7"));
        assert!(body.is_empty());
        let (headers, body) = request(&root, "GET /boot/entries HTTP/1.1\r\n\r\n");
        assert!(headers.contains("Content-Type: application/json"));
        assert_eq!(body, r#"["os-local.conf"]"#);
    }

    #[test]
    fn serves_over_loopback_and_joins_on_drop() {
        let tmp = TempDir::new("os-http").unwrap();
        fs::write(tmp.path().join("index.html"), "desktop").unwrap();
        let server = StaticServer::start(tmp.path(), None).unwrap();
        let addr = server.address;
        let mut stream = TcpStream::connect(addr).unwrap();
        stream
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        let mut out = String::new();
        stream.read_to_string(&mut out).unwrap();
        assert!(out.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(out.ends_with("\r\n\r\ndesktop"));
        drop(server);
        assert!(TcpStream::connect(addr).is_err());
    }
}
