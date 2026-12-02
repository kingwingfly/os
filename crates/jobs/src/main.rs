//! The job container's HTTP server, for the JobRunner Durable Object, which
//! sends it one job's files and takes back what it makes, a request at a time:
//!
//! - `PUT /archive`: the archive to read; `POST /list[?unpack=1]`: its members, and their
//!   content unpacked to disk; `GET /entry?index=&offset=&length=`: part of one member.
//! - `PUT /input?index=`: a file to archive; `POST /build`: build the archive, returning its
//!   size and the SHA-256 of each chunk; `GET /output?offset=&length=`: part of it.
//! - `POST /faststart`: input 0, an MP4, made faststart as the output, sized and hashed as an
//!   archive is; or `already`, if its index already comes first.
//! - `GET /status`, and `DELETE /job` to forget everything.
//!
//! Every request names its job (`?job=`); a request for another job starts again from nothing.

use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use os_core::archive::Format;
use os_jobs::faststart::{Outcome, faststart};
use os_jobs::{Input, MIN_CHUNK_SIZE, VERSION, build, chunk_hashes, list};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Value, json};
use tiny_http::{Header, Method, Request, Response, Server, StatusCode};

type Reply = Response<Box<dyn Read + Send>>;

fn json_reply(status: u16, value: Value) -> Reply {
    let body = value.to_string().into_bytes();
    let length = body.len();
    Response::new(
        StatusCode(status),
        vec![Header::from_bytes("Content-Type", "application/json").unwrap()],
        Box::new(io::Cursor::new(body)),
        Some(length),
        None,
    )
}
fn error(status: u16, message: impl std::fmt::Display) -> Reply {
    json_reply(status, json!({"error": message.to_string()}))
}

const MAX_UPLOAD: u64 = os_core::archive::EXPANDED_MAX;
const MAX_JSON: usize = 4 * 1024 * 1024;

fn json_body<T: DeserializeOwned>(request: &mut Request) -> Result<T, Reply> {
    let mut bytes = Vec::new();
    if request.body_length().is_some_and(|len| len > MAX_JSON) {
        return Err(error(413, "JSON body exceeds limit"));
    }
    request
        .as_reader()
        .take(MAX_JSON as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| error(400, e))?;
    if bytes.len() > MAX_JSON {
        return Err(error(413, "JSON body exceeds limit"));
    }
    serde_json::from_slice(&bytes).map_err(|e| error(400, e))
}

struct Jobs {
    root: PathBuf,
    job: Option<String>,
}
impl Jobs {
    fn dir(&self) -> PathBuf {
        self.root.join("job")
    }
    fn path(&self, name: &str) -> PathBuf {
        self.dir().join(name)
    }
    /// Make `job` the one this container holds, forgetting another's files.
    fn select(&mut self, job: &str) -> io::Result<()> {
        if self.job.as_deref() != Some(job) {
            let _ = fs::remove_dir_all(self.dir());
            fs::create_dir_all(self.dir().join("in"))?;
            self.job = Some(job.to_string());
        }
        Ok(())
    }
    fn ready_size(&self) -> Option<u64> {
        let size = fs::read_to_string(self.path("output.ready"))
            .ok()?
            .parse()
            .ok()?;
        fs::metadata(self.path("output"))
            .ok()
            .filter(|m| m.is_file() && m.len() == size)
            .map(|_| size)
    }

    fn begin_output(&self, chunk_size: u64) -> Result<PathBuf, String> {
        if chunk_size < MIN_CHUNK_SIZE {
            return Err("chunk_size must be at least 4096".into());
        }
        match fs::remove_file(self.path("output.ready")) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e.to_string()),
            _ => {}
        }
        Ok(self.path("output.partial"))
    }

    fn finish_output(&self, partial: &Path, chunk_size: u64) -> Result<(u64, Vec<String>), String> {
        let chunks = chunk_hashes(partial, chunk_size)?;
        let commit = || -> io::Result<u64> {
            let file = File::open(partial)?;
            file.sync_all()?;
            let size = file.metadata()?.len();
            fs::rename(partial, self.path("output"))?;
            let marker = self.path("output.ready.partial");
            fs::write(&marker, size.to_string())?;
            File::open(&marker)?.sync_all()?;
            fs::rename(marker, self.path("output.ready"))?;
            File::open(self.dir())?.sync_all()?;
            Ok(size)
        };
        Ok((commit().map_err(|e| e.to_string())?, chunks))
    }
    fn handle(&mut self, request: &mut Request) -> Reply {
        let url = request.url().to_string();
        let (path, query) = url.split_once('?').unwrap_or((&url, ""));
        let param = |name: &str| {
            query
                .split('&')
                .filter_map(|pair| pair.split_once('='))
                .find(|(k, _)| *k == name)
                .map(|(_, v)| v.to_string())
        };
        let number = |name: &str| param(name).and_then(|v| v.parse::<u64>().ok());
        let method = request.method().clone();
        if (method.clone(), path) == (Method::Get, "/status") {
            let inputs: Vec<String> = fs::read_dir(self.path("in"))
                .into_iter()
                .flatten()
                .flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect();
            return json_reply(
                200,
                json!({
                    "job": self.job, "version": VERSION, "archive": self.path("archive").exists(),
                    "listed": self.path("unpacked").exists(), "inputs": inputs,
                    "output": self.ready_size(),
                }),
            );
        }
        let Some(job) =
            param("job").filter(|j| !j.is_empty() && j.bytes().all(|b| b.is_ascii_alphanumeric()))
        else {
            return error(400, "name the job with ?job=");
        };
        if let Err(e) = self.select(&job) {
            return error(500, e);
        }
        match (method, path) {
            (Method::Put, "/archive") => {
                let _ = fs::remove_dir_all(self.path("unpacked"));
                receive(request, &self.path("archive"), MAX_UPLOAD)
            }
            (Method::Post, "/list") => {
                let unpack = param("unpack").is_some_and(|v| v == "1");
                // Unpacked aside, and named `unpacked` only once whole, as status says it is.
                let target = self.path("unpacked");
                let staging = self.path("unpacking");
                let _ = fs::remove_dir_all(&target);
                let _ = fs::remove_dir_all(&staging);
                match list(&self.path("archive"), unpack.then_some(staging.as_path())) {
                    Ok((format, members)) => {
                        if unpack && let Err(e) = fs::rename(&staging, &target) {
                            return error(500, e);
                        }
                        json_reply(200, json!({"format": format, "members": members}))
                    }
                    Err(e) => {
                        let _ = fs::remove_dir_all(&staging);
                        error(422, e)
                    }
                }
            }
            (Method::Get, "/entry") => match number("index") {
                Some(index) => send(
                    &self.path(&format!("unpacked/{index}")),
                    number("offset").unwrap_or(0),
                    number("length"),
                ),
                None => error(400, "name the member with ?index="),
            },
            (Method::Put, "/input") => match number("index") {
                Some(index) => receive(request, &self.path(&format!("in/{index}")), MAX_UPLOAD),
                None => error(400, "name the input with ?index="),
            },
            (Method::Post, "/build") => {
                #[derive(Deserialize)]
                struct Build {
                    format: Format,
                    mtime: u64,
                    chunk_size: u64,
                    inputs: Vec<Input>,
                }
                let build_request: Build = match json_body(request) {
                    Ok(b) => b,
                    Err(reply) => return reply,
                };
                let partial = match self.begin_output(build_request.chunk_size) {
                    Ok(p) => p,
                    Err(e) => return error(422, e),
                };
                let built = build(
                    build_request.format,
                    build_request.mtime,
                    &build_request.inputs,
                    &self.path("in"),
                    &partial,
                )
                .and_then(|_| self.finish_output(&partial, build_request.chunk_size));
                if built.is_err() {
                    let _ = fs::remove_file(partial);
                }
                match built {
                    Ok((size, chunks)) => json_reply(
                        200,
                        json!({"size": size, "chunks": chunks, "version": VERSION}),
                    ),
                    Err(e) => error(422, e),
                }
            }
            (Method::Post, "/faststart") => {
                #[derive(Deserialize)]
                struct Faststart {
                    chunk_size: u64,
                }
                let wanted: Faststart = match json_body(request) {
                    Ok(w) => w,
                    Err(reply) => return reply,
                };
                let making = match self.begin_output(wanted.chunk_size) {
                    Ok(p) => p,
                    Err(e) => return error(422, e),
                };
                match faststart(&self.path("in/0"), &making) {
                    Ok(Outcome::Already) => {
                        json_reply(200, json!({"already": true, "version": VERSION}))
                    }
                    Ok(Outcome::Moved(moov)) => {
                        match self.finish_output(&making, wanted.chunk_size) {
                            Ok((size, chunks)) => json_reply(
                                200,
                                json!({
                                    "size": size,
                                    "chunks": chunks, "moov": moov, "version": VERSION,
                                }),
                            ),
                            Err(e) => error(500, e),
                        }
                    }
                    Err(e) => {
                        let _ = fs::remove_file(&making);
                        error(422, e)
                    }
                }
            }
            (Method::Get, "/output") if self.ready_size().is_some() => send(
                &self.path("output"),
                number("offset").unwrap_or(0),
                number("length"),
            ),
            (Method::Delete, "/job") => {
                let _ = fs::remove_dir_all(self.dir());
                self.job = None;
                json_reply(200, json!({"cleared": true}))
            }
            _ => error(404, "unknown endpoint"),
        }
    }
}

/// Write the request's body to `path`, which appears only once all of it has arrived: a body
/// cut short reads as ended, and status would take what it left for the whole file.
fn receive(request: &mut Request, path: &Path, max_bytes: u64) -> Reply {
    let expected = request.body_length().map(|n| n as u64);
    if expected.is_some_and(|n| n > max_bytes) {
        return error(413, "upload exceeds limit");
    }
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let partial = path.with_file_name(format!(".{name}.partial"));
    let written = File::create(&partial)
        .and_then(|mut file| io::copy(&mut request.as_reader().take(max_bytes + 1), &mut file));
    let reply = match written {
        Ok(size) if size > max_bytes => error(413, "upload exceeds limit"),
        Ok(size) if expected.is_some_and(|expected| expected != size) => error(
            400,
            format!("received {size} of {} bytes", expected.unwrap_or_default()),
        ),
        Ok(size) => match fs::rename(&partial, path) {
            Ok(()) => return json_reply(200, json!({"size": size})),
            Err(e) => error(500, e),
        },
        Err(e) => error(500, e),
    };
    let _ = fs::remove_file(&partial);
    reply
}
/// `length` bytes of the file at `path` from `offset`, or the rest of it.
fn send(path: &Path, offset: u64, length: Option<u64>) -> Reply {
    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(_) => return error(404, "no such content; send or build it first"),
    };
    let size = file.metadata().map(|m| m.len()).unwrap_or(0);
    if offset > size {
        return error(416, "offset beyond the end");
    }
    let length = length.unwrap_or(size - offset).min(size - offset);
    if let Err(e) = file.seek(SeekFrom::Start(offset)) {
        return error(500, e);
    }
    Response::new(
        StatusCode(200),
        vec![Header::from_bytes("Content-Type", "application/octet-stream").unwrap()],
        Box::new(file.take(length)),
        Some(length as usize),
        None,
    )
}

fn main() {
    let port = std::env::var("PORT").unwrap_or_else(|_| "8080".into());
    let root = PathBuf::from(std::env::var("JOBS_DATA").unwrap_or_else(|_| "/tmp/jobs".into()));
    let server = Server::http(format!("0.0.0.0:{port}")).expect("listen");
    let mut jobs = Jobs { root, job: None };
    eprintln!("jobs {VERSION} listening on {port}");
    // One job at a time, a request at a time: the runner sends them in order.
    for mut request in server.incoming_requests() {
        let reply = jobs.handle(&mut request);
        let _ = request.respond(reply);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capped_upload_and_json_bodies_never_commit_partial_content() {
        use tiny_http::TestRequest;
        let mut json: Request = TestRequest::new()
            .with_header(Header::from_bytes("Content-Length", (MAX_JSON + 1).to_string()).unwrap())
            .into();
        assert!(matches!(json_body::<Value>(&mut json),Err(reply) if reply.status_code().0==413));
        let mut body: Request = TestRequest::new().with_body("12345").into();
        let root = std::env::temp_dir().join(format!("jobs-upload-{}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        let dest = root.join("slot");
        fs::write(&dest, b"complete").unwrap();
        assert_eq!(receive(&mut body, &dest, 4).status_code().0, 413);
        assert_eq!(fs::read(&dest).unwrap(), b"complete");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn only_completed_build_is_ready() {
        let root = std::env::temp_dir().join(format!("jobs-ready-{}", std::process::id()));
        let mut jobs = Jobs {
            root: root.clone(),
            job: None,
        };
        jobs.select("one").unwrap();
        let partial = jobs.begin_output(MIN_CHUNK_SIZE).unwrap();
        fs::write(&partial, b"partial").unwrap();
        assert_eq!(jobs.ready_size(), None);
        jobs.finish_output(&partial, MIN_CHUNK_SIZE).unwrap();
        assert_eq!(jobs.ready_size(), Some(7));
        jobs.begin_output(MIN_CHUNK_SIZE).unwrap();
        fs::write(&partial, b"interrupted").unwrap();
        assert_eq!(jobs.ready_size(), None);
        fs::remove_dir_all(root).unwrap();
    }
}
