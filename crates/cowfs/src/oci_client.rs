//! Portable OCI Distribution v1.1 HTTP client, generic recursive artifact mirror, and
//! ML-DSA-87 / SLH-DSA-SHA2-256s detached signature referrer publisher/verifier (`docs/architecture/contract.md` §2.15,
//! §6; #81).
//!
//! Zero DOM, `web-sys`, or `wasm-bindgen` types: runs identically in browser kernel Workers,
//! `xtask` host tooling, `os-native`, and headless Rust conformance tests.

use abi::Errno;
use os_oci::{
    OCI_EMPTY_CONFIG_MEDIA_TYPE, OCI_EMPTY_JSON_BYTES, OCI_EMPTY_JSON_DIGEST,
    OCI_IMAGE_INDEX_MEDIA_TYPE, OCI_IMAGE_MANIFEST_MEDIA_TYPE, OS_SIGNATURE_ARTIFACT_TYPE_V3,
    OS_SIGNATURE_ARTIFACT_TYPE_V4, OciDescriptor, OciImageIndex, OciImageManifest, OciTagsList,
    OciTokenResponse, parse_sha256_digest, valid_repo_name,
};
pub use os_image::{
    ALG_ML_DSA_87, ALG_SLH_DSA_SHA2_256S, CATALOG_DDI_VERSION, CatalogDdiManifestV4, CatalogScope,
    ColdRootDelegationV4, DdiKind, Detached, DualSignatureV4, ENCRYPTION_MODE_ENCRYPTED,
    ENCRYPTION_MODE_PUBLIC_UNENCRYPTED, OFFICIAL_PUBLISHER, SIGNING_DOMAIN_CATALOG_DDI_V4,
    SIGNING_DOMAIN_DELEGATION_V4, SIGNING_DOMAIN_OCI_ARTIFACT_V4, SIGNING_DOMAIN_PKG_INDEX,
    SIGNATURE_VERSION, SignedColdRootDelegationV4, Trust, audit_app_tree_symlinks,
    audit_extension_tree_symlinks, catalog_ddi_v4_transcript, is_forbidden_app_path,
    is_forbidden_extension_entry, verify_catalog_ddi_v4, verify_local_app_manifest_v4,
    verify_official_catalog_ddi_v4,
};
use cowtree::{oci_sha256, oci_sha256_from_hex, oci_sha256_to_hex};
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::rc::Rc;
pub use vfs::vblk::{OciHttpReply, OciTransport};
use vfs::{BoxFuture, Result};

/// Parsed `WWW-Authenticate: Bearer realm="...",service="...",scope="..."` challenge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BearerChallenge {
    pub realm: String,
    pub service: Option<String>,
    pub scope: Option<String>,
}

pub fn parse_www_authenticate(header: &str) -> Option<BearerChallenge> {
    let trimmed = header.trim();
    if trimmed.len() <= 7 || !trimmed[..7].eq_ignore_ascii_case("bearer ") {
        return None;
    }
    let mut rest = trimmed[7..].trim();
    let mut realm = None;
    let mut service = None;
    let mut scope = None;
    while !rest.is_empty() {
        let eq = rest.find('=')?;
        let key = rest[..eq].trim().to_ascii_lowercase();
        rest = rest[eq + 1..].trim_start();
        let val = if let Some(after_quote) = rest.strip_prefix('"') {
            let mut out = String::new();
            let mut chars = after_quote.char_indices();
            let mut end_idx = None;
            while let Some((i, ch)) = chars.next() {
                if ch == '\\' {
                    if let Some((_, next_ch)) = chars.next() {
                        out.push(next_ch);
                    }
                } else if ch == '"' {
                    end_idx = Some(i);
                    break;
                } else {
                    out.push(ch);
                }
            }
            let close = end_idx?;
            rest = after_quote[close + 1..].trim_start();
            if let Some(after_comma) = rest.strip_prefix(',') {
                rest = after_comma.trim_start();
            }
            out
        } else {
            let comma = rest.find(',').unwrap_or(rest.len());
            let v = rest[..comma].trim().to_string();
            rest = if comma < rest.len() {
                rest[comma + 1..].trim_start()
            } else {
                ""
            };
            v
        };
        match key.as_str() {
            "realm" => realm = Some(val),
            "service" => service = Some(val),
            "scope" => scope = Some(val),
            _ => {}
        }
    }
    Some(BearerChallenge {
        realm: realm?,
        service,
        scope,
    })
}

fn percent_encode_query(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn percent_decode_query(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).ok()?;
            let val = u8::from_str_radix(hex, 16).ok()?;
            out.push(val);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// Maximum number of paginated HTTP responses followed by [`OciClient::list_referrers`].
pub const MAX_REFERRER_PAGES: usize = 64;

/// Maximum total referrer descriptors accepted across all pages by [`OciClient::list_referrers`].
pub const MAX_REFERRER_ITEMS: usize = 4096;

/// Parse an `http://` or `https://` URL into `(scheme_lower, canonical_host, port, rest)`.
/// Rejects control characters, whitespace, backslashes, fragments, userinfo (`@`), and invalid hosts/ports.
fn parse_http_url(u: &str) -> Option<(String, String, u16, &str)> {
    if u.is_empty()
        || u.bytes()
            .any(|b| b < 0x20 || b == 0x7f || b == b' ' || b == b'\\' || b == b'#')
    {
        return None;
    }
    let scheme_end = u.find("://")?;
    let scheme = u[..scheme_end].to_ascii_lowercase();
    let default_port = match scheme.as_str() {
        "http" => 80u16,
        "https" => 443u16,
        _ => return None,
    };
    let after_scheme = &u[scheme_end + 3..];
    let auth_end = after_scheme.find(['/', '?']).unwrap_or(after_scheme.len());
    let authority = &after_scheme[..auth_end];
    let rest = &after_scheme[auth_end..];
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let (host, port) = if let Some(after_bracket) = authority.strip_prefix('[') {
        let close = after_bracket.find(']')?;
        let ip: std::net::Ipv6Addr = after_bracket[..close].parse().ok()?;
        let tail = &after_bracket[close + 1..];
        let port = if tail.is_empty() {
            default_port
        } else {
            let p_str = tail.strip_prefix(':')?;
            p_str.parse::<u16>().ok().filter(|&p| p != 0)?
        };
        (format!("[{ip}]"), port)
    } else if let Some((h, p_str)) = authority.rsplit_once(':') {
        if h.is_empty() || h.contains(':') {
            return None;
        }
        let port = p_str.parse::<u16>().ok().filter(|&p| p != 0)?;
        (h.to_ascii_lowercase(), port)
    } else {
        (authority.to_ascii_lowercase(), default_port)
    };
    if !host.starts_with('[')
        && (host.is_empty()
            || !host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-')))
    {
        return None;
    }
    Some((scheme, host, port, rest))
}

/// Parse RFC 8288 `Link` headers and return the first `rel="next"` target URI, if present.
fn parse_next_link(headers: &[(String, String)]) -> Result<Option<String>> {
    for (name, value) in headers {
        if !name.eq_ignore_ascii_case("link") {
            continue;
        }
        let mut rest = value.as_str();
        while !rest.is_empty() {
            rest = rest.trim_start_matches(|c: char| c.is_ascii_whitespace() || c == ',');
            if rest.is_empty() {
                break;
            }
            let Some(after_open) = rest.strip_prefix('<') else {
                break;
            };
            let Some(close_idx) = after_open.find('>') else {
                return Err(Errno::EIO);
            };
            let target = &after_open[..close_idx];
            rest = &after_open[close_idx + 1..];

            let mut is_next = false;
            loop {
                rest = rest.trim_start();
                if rest.is_empty() {
                    break;
                }
                if let Some(after_comma) = rest.strip_prefix(',') {
                    rest = after_comma;
                    break;
                }
                let Some(after_semi) = rest.strip_prefix(';') else {
                    if let Some(comma) = rest.find(',') {
                        rest = &rest[comma + 1..];
                    } else {
                        rest = "";
                    }
                    break;
                };
                rest = after_semi.trim_start();
                let key_end = rest
                    .find(|c: char| c == '=' || c == ';' || c == ',' || c.is_ascii_whitespace())
                    .unwrap_or(rest.len());
                let key = &rest[..key_end];
                rest = rest[key_end..].trim_start();
                let val = if let Some(after_eq) = rest.strip_prefix('=') {
                    rest = after_eq.trim_start();
                    if let Some(after_quote) = rest.strip_prefix('"') {
                        let mut out = String::new();
                        let mut chars = after_quote.char_indices();
                        let mut end_idx = None;
                        while let Some((i, ch)) = chars.next() {
                            if ch == '\\' {
                                if let Some((_, next_ch)) = chars.next() {
                                    out.push(next_ch);
                                }
                            } else if ch == '"' {
                                end_idx = Some(i);
                                break;
                            } else {
                                out.push(ch);
                            }
                        }
                        let close = end_idx.ok_or(Errno::EIO)?;
                        rest = &after_quote[close + 1..];
                        out
                    } else {
                        let val_end = rest
                            .find(|c: char| c == ';' || c == ',' || c.is_ascii_whitespace())
                            .unwrap_or(rest.len());
                        let v = rest[..val_end].to_string();
                        rest = &rest[val_end..];
                        v
                    }
                } else {
                    String::new()
                };
                if key.eq_ignore_ascii_case("rel")
                    && val
                        .split_ascii_whitespace()
                        .any(|tok| tok.eq_ignore_ascii_case("next"))
                {
                    is_next = true;
                }
            }
            if is_next {
                let target = target.trim();
                if target.is_empty() {
                    return Err(Errno::EIO);
                }
                return Ok(Some(target.to_string()));
            }
        }
    }
    Ok(None)
}

fn map_http_status(status: u16) -> Errno {
    match status {
        401 | 403 => Errno::EACCES,
        404 => Errno::ENOENT,
        409 => Errno::EBUSY,
        413 => Errno::EFBIG,
        416 => Errno::ERANGE,
        429 => Errno::EAGAIN,
        503 => Errno::EPROTONOSUPPORT,
        507 => Errno::EDQUOT,
        400 => Errno::EINVAL,
        _ => Errno::EIO,
    }
}

/// Portable OCI Distribution v1.1 client with automatic Bearer token negotiation & caching.
pub struct OciClient<T: OciTransport> {
    transport: Rc<T>,
    base_url: String,
    tokens: RefCell<HashMap<String, String>>,
}

impl<T: OciTransport> Clone for OciClient<T> {
    fn clone(&self) -> Self {
        Self {
            transport: Rc::clone(&self.transport),
            base_url: self.base_url.clone(),
            tokens: RefCell::new(self.tokens.borrow().clone()),
        }
    }
}

impl<T: OciTransport> OciClient<T> {
    pub fn new(base_url: impl Into<String>, transport: Rc<T>) -> Self {
        let base = base_url.into().trim_end_matches('/').to_string();
        Self {
            transport,
            base_url: base,
            tokens: RefCell::new(HashMap::new()),
        }
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    pub fn transport(&self) -> &Rc<T> {
        &self.transport
    }

    fn resolve_url(&self, path_or_url: &str) -> String {
        let is_http = (path_or_url.len() >= 7
            && path_or_url[..7].eq_ignore_ascii_case("http://"))
            || (path_or_url.len() >= 8 && path_or_url[..8].eq_ignore_ascii_case("https://"));
        if is_http {
            path_or_url.to_string()
        } else if path_or_url.starts_with('/') {
            format!("{}{}", self.base_url, path_or_url)
        } else {
            format!("{}/{}", self.base_url, path_or_url)
        }
    }

    fn realm_same_origin(&self, realm_url: &str) -> bool {
        if realm_url.is_empty()
            || realm_url
                .bytes()
                .any(|b| b < 0x20 || b == 0x7f || b == b' ' || b == b'\\' || b == b'#')
        {
            return false;
        }
        if realm_url.starts_with('/') && !realm_url.starts_with("//") {
            return true;
        }
        let Some((ts, th, tp, trest)) = parse_http_url(realm_url) else {
            return false;
        };
        if self.base_url.is_empty() {
            // Transport owns the origin (e.g. BrowserOciTransport -> self.ociRegistryFetch checks
            // `resolved.origin === self.location.origin`); still require http(s) + `/v2` path.
            return trest == "/v2" || trest.starts_with("/v2/");
        }
        match parse_http_url(&self.base_url) {
            Some((bs, bh, bp, _)) => bs == ts && bh == th && bp == tp,
            None => false,
        }
    }

    /// Validate a registry-returned blob upload `Location` header before forwarding
    /// `Authorization: Bearer` tokens and upload payload bytes via [`Self::send_authed`].
    ///
    /// Rejects control characters, whitespace, backslashes, fragments, protocol-relative URLs,
    /// non-`http(s)` schemes, userinfo (`@`), cross-origin URLs, and absolute URLs when
    /// `self.base_url` is empty (relative browser transport).
    fn validate_upload_location(&self, raw_loc: &str) -> Result<String> {
        if raw_loc.is_empty()
            || raw_loc
                .bytes()
                .any(|b| b < 0x20 || b == 0x7f || b == b' ' || b == b'\\' || b == b'#')
            || raw_loc.starts_with("//")
        {
            return Err(Errno::EACCES);
        }
        if raw_loc.starts_with('/') {
            if !self.realm_same_origin(raw_loc) {
                return Err(Errno::EACCES);
            }
            return Ok(raw_loc.to_string());
        }
        if raw_loc.contains("://") {
            if self.base_url.is_empty() {
                // Without an explicit client origin (e.g. browser relative transport),
                // absolute Location targets cannot be verified same-origin.
                return Err(Errno::EACCES);
            }
            let Some((_, _, _, rest)) = parse_http_url(raw_loc) else {
                return Err(Errno::EACCES);
            };
            if !rest.starts_with('/') || !self.realm_same_origin(raw_loc) {
                return Err(Errno::EACCES);
            }
            return Ok(raw_loc.to_string());
        }
        Err(Errno::EACCES)
    }

    async fn fetch_bearer_token(
        &self,
        challenge: &BearerChallenge,
        explicit_scopes: &[String],
    ) -> Result<String> {
        if challenge.realm.starts_with("//") {
            return Err(Errno::EACCES);
        }
        let mut url = self.resolve_url(&challenge.realm);
        if !self.realm_same_origin(&url) {
            return Err(Errno::EACCES);
        }
        let mut sep = if url.contains('?') { '&' } else { '?' };
        if let Some(ref svc) = challenge.service {
            url.push(sep);
            url.push_str("service=");
            url.push_str(&percent_encode_query(svc));
            sep = '&';
        }
        if !explicit_scopes.is_empty() {
            for s in explicit_scopes {
                url.push(sep);
                url.push_str("scope=");
                url.push_str(&percent_encode_query(s));
                sep = '&';
            }
        } else if let Some(ref s) = challenge.scope {
            url.push(sep);
            url.push_str("scope=");
            url.push_str(&percent_encode_query(s));
        }
        let auth_hdrs = self.transport.token_auth_headers();
        let reply = self.transport.request("GET", &url, &auth_hdrs, &[]).await?;
        if reply.status != 200 {
            return Err(map_http_status(reply.status));
        }
        let parsed: OciTokenResponse =
            serde_json::from_slice(&reply.body).map_err(|_| Errno::EIO)?;
        if !parsed.token.is_empty() {
            Ok(parsed.token)
        } else if !parsed.access_token.is_empty() {
            Ok(parsed.access_token)
        } else {
            Err(Errno::EACCES)
        }
    }

    async fn send_authed(
        &self,
        method: &str,
        path_or_url: &str,
        extra_headers: &[(String, String)],
        body: &[u8],
        scopes: &[String],
    ) -> Result<OciHttpReply> {
        let url = self.resolve_url(path_or_url);
        let cache_key = scopes.join(" ");
        let cached = self.tokens.borrow().get(&cache_key).cloned();

        let mut hdrs = extra_headers.to_vec();
        if let Some(tok) = cached {
            hdrs.push(("Authorization".into(), format!("Bearer {tok}")));
        }
        let reply = self.transport.request(method, &url, &hdrs, body).await?;
        if reply.status != 401 {
            return Ok(reply);
        }
        let Some(www_auth) = reply.header("WWW-Authenticate") else {
            return Ok(reply);
        };
        let Some(challenge) = parse_www_authenticate(www_auth) else {
            return Ok(reply);
        };
        let tok = self.fetch_bearer_token(&challenge, scopes).await?;
        self.tokens.borrow_mut().insert(cache_key, tok.clone());

        let mut retry_hdrs = extra_headers.to_vec();
        retry_hdrs.push(("Authorization".into(), format!("Bearer {tok}")));
        self.transport
            .request(method, &url, &retry_hdrs, body)
            .await
    }

    pub async fn ping(&self) -> Result<()> {
        let reply = self.send_authed("GET", "/v2/", &[], &[], &[]).await?;
        if reply.status == 200 {
            Ok(())
        } else {
            Err(map_http_status(reply.status))
        }
    }

    pub async fn head_blob(&self, repo: &str, digest: &str) -> Result<Option<u64>> {
        if !valid_repo_name(repo) || parse_sha256_digest(digest).is_none() {
            return Err(Errno::EINVAL);
        }
        let scopes = vec![format!("repository:{repo}:pull")];
        let reply = self
            .send_authed(
                "HEAD",
                &format!("/v2/{repo}/blobs/{digest}"),
                &[],
                &[],
                &scopes,
            )
            .await?;
        match reply.status {
            200 => {
                let len = reply
                    .header("Content-Length")
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0);
                Ok(Some(len))
            }
            404 => Ok(None),
            other => Err(map_http_status(other)),
        }
    }

    pub async fn get_blob(&self, repo: &str, digest: &str) -> Result<Vec<u8>> {
        if !valid_repo_name(repo) {
            return Err(Errno::EINVAL);
        }
        let expected_hex = parse_sha256_digest(digest).ok_or(Errno::EINVAL)?;
        let expected = oci_sha256_from_hex(expected_hex)?;
        let scopes = vec![format!("repository:{repo}:pull")];
        let reply = self
            .send_authed(
                "GET",
                &format!("/v2/{repo}/blobs/{digest}"),
                &[],
                &[],
                &scopes,
            )
            .await?;
        if reply.status != 200 {
            return Err(map_http_status(reply.status));
        }
        if oci_sha256(&reply.body) != expected {
            return Err(Errno::EIO);
        }
        Ok(reply.body)
    }

    pub async fn get_blob_range(
        &self,
        repo: &str,
        digest: &str,
        offset: u64,
        len: u64,
    ) -> Result<Vec<u8>> {
        if !valid_repo_name(repo) || parse_sha256_digest(digest).is_none() {
            return Err(Errno::EINVAL);
        }
        if len == 0 {
            return Ok(Vec::new());
        }
        let end = offset
            .checked_add(len)
            .and_then(|v| v.checked_sub(1))
            .ok_or(Errno::EINVAL)?;
        let scopes = vec![format!("repository:{repo}:pull")];
        let hdrs = vec![("Range".into(), format!("bytes={offset}-{end}"))];
        let reply = self
            .send_authed(
                "GET",
                &format!("/v2/{repo}/blobs/{digest}"),
                &hdrs,
                &[],
                &scopes,
            )
            .await?;
        match reply.status {
            206 => {
                if reply.body.len() as u64 != len {
                    return Err(Errno::EIO);
                }
                Ok(reply.body)
            }
            200 => {
                let start = usize::try_from(offset).map_err(|_| Errno::EIO)?;
                let count = usize::try_from(len).map_err(|_| Errno::EIO)?;
                let stop = start.checked_add(count).ok_or(Errno::EIO)?;
                if stop > reply.body.len() {
                    return Err(Errno::EIO);
                }
                Ok(reply.body[start..stop].to_vec())
            }
            other => Err(map_http_status(other)),
        }
    }

    pub async fn put_blob_monolithic(&self, repo: &str, digest: &str, bytes: &[u8]) -> Result<()> {
        if !valid_repo_name(repo) {
            return Err(Errno::EINVAL);
        }
        let expected_hex = parse_sha256_digest(digest).ok_or(Errno::EINVAL)?;
        if oci_sha256_to_hex(&oci_sha256(bytes)) != expected_hex {
            return Err(Errno::EINVAL);
        }
        let scopes = vec![format!("repository:{repo}:pull,push")];
        let hdrs = vec![("Content-Type".into(), "application/octet-stream".into())];
        let reply = self
            .send_authed(
                "POST",
                &format!("/v2/{repo}/blobs/uploads/?digest={digest}"),
                &hdrs,
                bytes,
                &scopes,
            )
            .await?;
        if reply.status == 201 {
            return Ok(());
        }
        // Fallback to chunked upload if a registry returns 202 for monolithic POST.
        if reply.status == 202
            && let Some(raw_loc) = reply.header("Location")
        {
            let loc = self.validate_upload_location(raw_loc)?;
            let sep = if loc.contains('?') { '&' } else { '?' };
            let fin = self
                .send_authed(
                    "PUT",
                    &format!("{loc}{sep}digest={digest}"),
                    &hdrs,
                    bytes,
                    &scopes,
                )
                .await?;
            if fin.status == 201 {
                return Ok(());
            }
            return Err(map_http_status(fin.status));
        }
        Err(map_http_status(reply.status))
    }

    pub async fn put_blob_chunked(
        &self,
        repo: &str,
        digest: &str,
        bytes: &[u8],
        chunk_size: usize,
    ) -> Result<()> {
        if !valid_repo_name(repo) || chunk_size == 0 {
            return Err(Errno::EINVAL);
        }
        let expected_hex = parse_sha256_digest(digest).ok_or(Errno::EINVAL)?;
        if oci_sha256_to_hex(&oci_sha256(bytes)) != expected_hex {
            return Err(Errno::EINVAL);
        }
        let scopes = vec![format!("repository:{repo}:pull,push")];
        let start = self
            .send_authed(
                "POST",
                &format!("/v2/{repo}/blobs/uploads/"),
                &[],
                &[],
                &scopes,
            )
            .await?;
        if start.status != 202 {
            return Err(map_http_status(start.status));
        }
        let mut loc = self.validate_upload_location(start.header("Location").ok_or(Errno::EIO)?)?;
        let mut offset = 0usize;
        for chunk in bytes.chunks(chunk_size) {
            let end = offset + chunk.len() - 1;
            let hdrs = vec![
                ("Content-Type".into(), "application/octet-stream".into()),
                ("Content-Range".into(), format!("{offset}-{end}")),
            ];
            let patch = self
                .send_authed("PATCH", &loc, &hdrs, chunk, &scopes)
                .await?;
            if patch.status != 202 {
                return Err(map_http_status(patch.status));
            }
            if let Some(next_loc) = patch.header("Location") {
                loc = self.validate_upload_location(next_loc)?;
            }
            offset += chunk.len();
        }
        let sep = if loc.contains('?') { '&' } else { '?' };
        let fin = self
            .send_authed(
                "PUT",
                &format!("{loc}{sep}digest={digest}"),
                &[("Content-Type".into(), "application/octet-stream".into())],
                &[],
                &scopes,
            )
            .await?;
        if fin.status == 201 {
            Ok(())
        } else {
            Err(map_http_status(fin.status))
        }
    }

    pub async fn mount_blob(&self, repo: &str, from_repo: &str, digest: &str) -> Result<bool> {
        if !valid_repo_name(repo)
            || !valid_repo_name(from_repo)
            || parse_sha256_digest(digest).is_none()
        {
            return Err(Errno::EINVAL);
        }
        let scopes = vec![
            format!("repository:{repo}:pull,push"),
            format!("repository:{from_repo}:pull"),
        ];
        let reply = self
            .send_authed(
                "POST",
                &format!(
                    "/v2/{repo}/blobs/uploads/?mount={}&from={}",
                    percent_encode_query(digest),
                    percent_encode_query(from_repo)
                ),
                &[],
                &[],
                &scopes,
            )
            .await?;
        match reply.status {
            201 => Ok(true),
            202 => Ok(false),
            other => Err(map_http_status(other)),
        }
    }

    pub async fn head_manifest(
        &self,
        repo: &str,
        reference: &str,
    ) -> Result<Option<(String, String, u64)>> {
        if !valid_repo_name(repo) {
            return Err(Errno::EINVAL);
        }
        let scopes = vec![format!("repository:{repo}:pull")];
        let hdrs = vec![(
            "Accept".into(),
            format!("{OCI_IMAGE_MANIFEST_MEDIA_TYPE}, {OCI_IMAGE_INDEX_MEDIA_TYPE}"),
        )];
        let reply = self
            .send_authed(
                "HEAD",
                &format!("/v2/{repo}/manifests/{reference}"),
                &hdrs,
                &[],
                &scopes,
            )
            .await?;
        match reply.status {
            200 => {
                let digest = reply
                    .header("Docker-Content-Digest")
                    .ok_or(Errno::EIO)?
                    .to_string();
                let media_type = reply
                    .header("Content-Type")
                    .unwrap_or(OCI_IMAGE_MANIFEST_MEDIA_TYPE)
                    .to_string();
                let size = reply
                    .header("Content-Length")
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0);
                Ok(Some((digest, media_type, size)))
            }
            404 => Ok(None),
            other => Err(map_http_status(other)),
        }
    }

    pub async fn get_manifest(
        &self,
        repo: &str,
        reference: &str,
    ) -> Result<(String, String, Vec<u8>)> {
        if !valid_repo_name(repo) {
            return Err(Errno::EINVAL);
        }
        let scopes = vec![format!("repository:{repo}:pull")];
        let hdrs = vec![(
            "Accept".into(),
            format!("{OCI_IMAGE_MANIFEST_MEDIA_TYPE}, {OCI_IMAGE_INDEX_MEDIA_TYPE}"),
        )];
        let reply = self
            .send_authed(
                "GET",
                &format!("/v2/{repo}/manifests/{reference}"),
                &hdrs,
                &[],
                &scopes,
            )
            .await?;
        if reply.status != 200 {
            return Err(map_http_status(reply.status));
        }
        let actual = oci_sha256(&reply.body).to_prefixed();
        if parse_sha256_digest(reference).is_some() && actual != reference {
            return Err(Errno::EIO);
        }
        if let Some(hdr_digest) = reply.header("Docker-Content-Digest")
            && hdr_digest != actual
        {
            return Err(Errno::EIO);
        }
        let media_type = reply
            .header("Content-Type")
            .unwrap_or(OCI_IMAGE_MANIFEST_MEDIA_TYPE)
            .to_string();
        Ok((actual, media_type, reply.body))
    }

    pub async fn put_manifest(
        &self,
        repo: &str,
        reference: &str,
        media_type: &str,
        body: &[u8],
    ) -> Result<(String, Option<String>)> {
        if !valid_repo_name(repo) {
            return Err(Errno::EINVAL);
        }
        let scopes = vec![format!("repository:{repo}:pull,push")];
        let hdrs = vec![("Content-Type".into(), media_type.to_string())];
        let reply = self
            .send_authed(
                "PUT",
                &format!("/v2/{repo}/manifests/{reference}"),
                &hdrs,
                body,
                &scopes,
            )
            .await?;
        if reply.status != 201 {
            return Err(map_http_status(reply.status));
        }
        let actual = oci_sha256(body).to_prefixed();
        let digest = reply
            .header("Docker-Content-Digest")
            .map(str::to_string)
            .unwrap_or(actual);
        let subject = reply.header("OCI-Subject").map(str::to_string);
        Ok((digest, subject))
    }

    pub async fn delete_manifest(&self, repo: &str, reference: &str) -> Result<()> {
        if !valid_repo_name(repo) {
            return Err(Errno::EINVAL);
        }
        let scopes = vec![format!("repository:{repo}:pull,push")];
        let reply = self
            .send_authed(
                "DELETE",
                &format!("/v2/{repo}/manifests/{reference}"),
                &[],
                &[],
                &scopes,
            )
            .await?;
        if matches!(reply.status, 200 | 202) {
            Ok(())
        } else {
            Err(map_http_status(reply.status))
        }
    }

    pub async fn delete_blob(&self, repo: &str, digest: &str) -> Result<()> {
        if !valid_repo_name(repo) || parse_sha256_digest(digest).is_none() {
            return Err(Errno::EINVAL);
        }
        let scopes = vec![format!("repository:{repo}:pull,push")];
        let reply = self
            .send_authed(
                "DELETE",
                &format!("/v2/{repo}/blobs/{digest}"),
                &[],
                &[],
                &scopes,
            )
            .await?;
        if matches!(reply.status, 200 | 202) {
            Ok(())
        } else {
            Err(map_http_status(reply.status))
        }
    }

    pub async fn list_tags(
        &self,
        repo: &str,
        n: Option<usize>,
        last: Option<&str>,
    ) -> Result<(Vec<String>, Option<String>)> {
        if !valid_repo_name(repo) {
            return Err(Errno::EINVAL);
        }
        let mut path = format!("/v2/{repo}/tags/list");
        let mut sep = '?';
        if let Some(limit) = n {
            path.push(sep);
            path.push_str(&format!("n={limit}"));
            sep = '&';
        }
        if let Some(cursor) = last {
            path.push(sep);
            path.push_str("last=");
            path.push_str(&percent_encode_query(cursor));
        }
        let scopes = vec![format!("repository:{repo}:pull")];
        let reply = self.send_authed("GET", &path, &[], &[], &scopes).await?;
        if reply.status != 200 {
            return Err(map_http_status(reply.status));
        }
        let list: OciTagsList = serde_json::from_slice(&reply.body).map_err(|_| Errno::EIO)?;
        let link = reply.header("Link").map(str::to_string);
        Ok((list.tags, link))
    }

    fn resolve_next_referrer_path(
        &self,
        repo: &str,
        digest: &str,
        raw_next: &str,
        artifact_type: Option<&str>,
    ) -> Result<String> {
        if raw_next.is_empty()
            || raw_next
                .bytes()
                .any(|b| b < 0x20 || b == 0x7f || b == b' ' || b == b'\\' || b == b'#')
        {
            return Err(Errno::EACCES);
        }
        let expected_path = format!("/v2/{repo}/referrers/{digest}");
        let base_parsed = (!self.base_url.is_empty())
            .then(|| parse_http_url(&self.base_url))
            .flatten();
        let base_path = base_parsed
            .as_ref()
            .map(|(_, _, _, rest)| {
                rest.split_once('?')
                    .map_or(*rest, |(p, _)| p)
                    .trim_end_matches('/')
            })
            .unwrap_or("");
        fn strip_base_path<'a>(base_path: &str, s: &'a str) -> &'a str {
            if !base_path.is_empty()
                && let Some(tail) = s.strip_prefix(base_path)
                && tail.starts_with('/')
            {
                tail
            } else {
                s
            }
        }

        let rel_path_and_query: String = if raw_next.starts_with("//") {
            return Err(Errno::EACCES);
        } else if raw_next.starts_with('?') {
            format!("{expected_path}{raw_next}")
        } else if raw_next.starts_with('/') {
            strip_base_path(base_path, raw_next).to_string()
        } else if raw_next.contains("://") {
            let Some((bs, bh, bp, _)) = base_parsed else {
                // Without an explicit client origin (e.g. browser relative transport),
                // absolute Link targets cannot be verified same-origin.
                return Err(Errno::EACCES);
            };
            let Some((ns, nh, np, nrest)) = parse_http_url(raw_next) else {
                return Err(Errno::EACCES);
            };
            if bs != ns || bh != nh || bp != np || !nrest.starts_with('/') {
                return Err(Errno::EACCES);
            }
            strip_base_path(base_path, nrest).to_string()
        } else {
            return Err(Errno::EACCES);
        };

        let (raw_path, query_opt) = match rel_path_and_query.split_once('?') {
            Some((p, q)) => (p, Some(q)),
            None => (rel_path_and_query.as_str(), None),
        };
        let path_lower = raw_path.to_ascii_lowercase();
        if raw_path.contains("//")
            || path_lower.contains("%2f")
            || path_lower.contains("%5c")
            || raw_path.split('/').any(|seg| seg == "." || seg == "..")
        {
            return Err(Errno::EACCES);
        }
        let encoded_upper = format!("/v2/{repo}/referrers/{}", digest.replacen(':', "%3A", 1));
        let encoded_lower = format!("/v2/{repo}/referrers/{}", digest.replacen(':', "%3a", 1));
        if raw_path != expected_path && raw_path != encoded_upper && raw_path != encoded_lower {
            return Err(Errno::EACCES);
        }

        let want_at = artifact_type.filter(|s| !s.is_empty());
        let mut has_at = false;
        if let Some(q) = query_opt {
            for part in q.split('&').filter(|s| !s.is_empty()) {
                let (k, v) = part.split_once('=').unwrap_or((part, ""));
                if k == "artifactType" {
                    let decoded = percent_decode_query(v).ok_or(Errno::EIO)?;
                    match want_at {
                        Some(want) if decoded == want => has_at = true,
                        _ => return Err(Errno::EIO),
                    }
                }
            }
        }

        let mut next = expected_path;
        match (query_opt.filter(|q| !q.is_empty()), want_at, has_at) {
            (Some(q), Some(want), false) => {
                next.push('?');
                next.push_str(q);
                next.push_str("&artifactType=");
                next.push_str(&percent_encode_query(want));
            }
            (Some(q), _, _) => {
                next.push('?');
                next.push_str(q);
            }
            (None, Some(want), false) => {
                next.push_str("?artifactType=");
                next.push_str(&percent_encode_query(want));
            }
            (None, _, _) => {}
        }
        Ok(next)
    }

    pub async fn list_referrers(
        &self,
        repo: &str,
        digest: &str,
        artifact_type: Option<&str>,
    ) -> Result<(OciImageIndex, bool)> {
        if !valid_repo_name(repo) || parse_sha256_digest(digest).is_none() {
            return Err(Errno::EINVAL);
        }
        let want_at = artifact_type.filter(|s| !s.is_empty());
        let mut path = format!("/v2/{repo}/referrers/{digest}");
        if let Some(at) = want_at {
            path.push_str("?artifactType=");
            path.push_str(&percent_encode_query(at));
        }
        let scopes = vec![format!("repository:{repo}:pull")];

        let mut visited: HashSet<String> = HashSet::new();
        visited.insert(path.clone());
        let mut seen_digests: HashSet<String> = HashSet::new();
        let mut combined: Option<OciImageIndex> = None;
        let mut total_items_seen: usize = 0;
        let mut all_filtered = true;

        for page in 0..MAX_REFERRER_PAGES {
            let reply = self.send_authed("GET", &path, &[], &[], &scopes).await?;
            if reply.status != 200 {
                return Err(map_http_status(reply.status));
            }
            let mut index: OciImageIndex =
                serde_json::from_slice(&reply.body).map_err(|_| Errno::EIO)?;
            let page_filtered = reply
                .headers
                .iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case("oci-filters-applied"))
                .any(|(_, v)| v.split(',').any(|tok| tok.trim() == "artifactType"));
            all_filtered &= page_filtered;

            total_items_seen = total_items_seen
                .checked_add(index.manifests.len())
                .ok_or(Errno::EFBIG)?;
            if total_items_seen > MAX_REFERRER_ITEMS {
                return Err(Errno::EFBIG);
            }

            let page_manifests = std::mem::take(&mut index.manifests);
            let out = combined.get_or_insert(index);
            for desc in page_manifests {
                if seen_digests.insert(desc.digest.clone()) {
                    out.manifests.push(desc);
                }
            }

            let Some(raw_next) = parse_next_link(&reply.headers)? else {
                let index = combined.ok_or(Errno::EIO)?;
                return Ok((index, all_filtered));
            };
            if page + 1 >= MAX_REFERRER_PAGES {
                return Err(Errno::ELOOP);
            }
            let next_path = self.resolve_next_referrer_path(repo, digest, &raw_next, want_at)?;
            if !visited.insert(next_path.clone()) {
                return Err(Errno::ELOOP);
            }
            path = next_path;
        }

        Err(Errno::ELOOP)
    }
}

/// Generic OCI recursive artifact mirror (`oras cp -r` semantics).
/// Copies an OCI Image Manifest or OCI Image Index (including all child manifests, config & layer
/// blobs, and optionally OCI 1.1 referrers) from `src` to an independent registry `dst`.
pub async fn mirror_oci_artifact<S: OciTransport, D: OciTransport>(
    src: &OciClient<S>,
    src_repo: &str,
    src_ref: &str,
    dst: &OciClient<D>,
    dst_repo: &str,
    dst_ref: &str,
    include_referrers: bool,
) -> Result<String> {
    let mut copied_blobs: HashSet<String> = HashSet::new();
    let mut copied_manifests: HashSet<String> = HashSet::new();
    mirror_manifest_recursive(
        src,
        src_repo,
        src_ref,
        dst,
        dst_repo,
        dst_ref,
        include_referrers,
        0,
        &mut copied_blobs,
        &mut copied_manifests,
    )
    .await
}

const MAX_MIRROR_DEPTH: usize = 8;

#[allow(clippy::too_many_arguments)]
fn mirror_manifest_recursive<'a, S: OciTransport, D: OciTransport>(
    src: &'a OciClient<S>,
    src_repo: &'a str,
    src_ref: &'a str,
    dst: &'a OciClient<D>,
    dst_repo: &'a str,
    dst_ref: &'a str,
    include_referrers: bool,
    depth: usize,
    copied_blobs: &'a mut HashSet<String>,
    copied_manifests: &'a mut HashSet<String>,
) -> BoxFuture<'a, String> {
    Box::pin(async move {
        if depth >= MAX_MIRROR_DEPTH {
            return Err(Errno::ELOOP);
        }
        let (digest, media_type, raw_bytes) = src.get_manifest(src_repo, src_ref).await?;
        let val: serde_json::Value = serde_json::from_slice(&raw_bytes).map_err(|_| Errno::EIO)?;
        let obj = val.as_object().ok_or(Errno::EIO)?;

        if obj.contains_key("manifests") {
            let index: OciImageIndex = serde_json::from_value(val).map_err(|_| Errno::EIO)?;
            for child in &index.manifests {
                if !copied_manifests.contains(&child.digest) {
                    mirror_manifest_recursive(
                        src,
                        src_repo,
                        &child.digest,
                        dst,
                        dst_repo,
                        &child.digest,
                        include_referrers,
                        depth + 1,
                        copied_blobs,
                        copied_manifests,
                    )
                    .await?;
                }
            }
        } else if obj.contains_key("config") && obj.contains_key("layers") {
            let manifest: OciImageManifest = serde_json::from_value(val).map_err(|_| Errno::EIO)?;
            let mut blob_digests = Vec::with_capacity(1 + manifest.layers.len());
            blob_digests.push(manifest.config.digest);
            for l in manifest.layers {
                blob_digests.push(l.digest);
            }
            for bd in blob_digests {
                if copied_blobs.insert(bd.clone()) && dst.head_blob(dst_repo, &bd).await?.is_none()
                {
                    let bytes = src.get_blob(src_repo, &bd).await?;
                    dst.put_blob_monolithic(dst_repo, &bd, &bytes).await?;
                }
            }
        } else {
            return Err(Errno::EIO);
        }

        let (pushed_digest, _) = dst
            .put_manifest(dst_repo, dst_ref, &media_type, &raw_bytes)
            .await?;
        if pushed_digest != digest {
            return Err(Errno::EIO);
        }
        copied_manifests.insert(digest.clone());

        if include_referrers {
            let (ref_index, _) = src.list_referrers(src_repo, &digest, None).await?;
            for r in ref_index.manifests {
                if !copied_manifests.contains(&r.digest) {
                    mirror_manifest_recursive(
                        src,
                        src_repo,
                        &r.digest,
                        dst,
                        dst_repo,
                        &r.digest,
                        false,
                        depth + 1,
                        copied_blobs,
                        copied_manifests,
                    )
                    .await?;
                }
            }
        }

        Ok(digest)
    })
}

/// Publish a mandatory detached dual signature (`os_image::DualSignatureV4`: `ML-DSA-87` +
/// `SLH-DSA-SHA2-256s` signed over identical canonical bytes under
/// `os_image::SIGNING_DOMAIN_OCI_ARTIFACT_V4`) as an OCI 1.1 referrer manifest (`v4`) targeting
/// `subject_digest`. Legacy single-signature v3 payloads are strictly rejected (`EINVAL`).
pub async fn attach_pqc_signature<T: OciTransport>(
    client: &OciClient<T>,
    repo: &str,
    subject_digest: &str,
    subject_media_type: &str,
    subject_size: u64,
    detached_signature_json: &[u8],
) -> Result<(String, Option<String>)> {
    let parsed = os_image::DualSignatureV4::parse(detached_signature_json)
        .map_err(|_| Errno::EINVAL)?;
    parsed
        .validate_structure(os_image::SIGNING_DOMAIN_OCI_ARTIFACT_V4)
        .map_err(|_| Errno::EINVAL)?;
    if parse_sha256_digest(subject_digest).is_none() {
        return Err(Errno::EINVAL);
    }

    if client
        .head_blob(repo, OCI_EMPTY_JSON_DIGEST)
        .await?
        .is_none()
    {
        client
            .put_blob_monolithic(repo, OCI_EMPTY_JSON_DIGEST, OCI_EMPTY_JSON_BYTES)
            .await?;
    }
    let sig_digest = oci_sha256(detached_signature_json).to_prefixed();
    if client.head_blob(repo, &sig_digest).await?.is_none() {
        client
            .put_blob_monolithic(repo, &sig_digest, detached_signature_json)
            .await?;
    }

    let mut annotations = BTreeMap::new();
    annotations.insert("org.os.signature.version".into(), "4".into());
    annotations.insert(
        "org.os.signature.domain".into(),
        os_image::SIGNING_DOMAIN_OCI_ARTIFACT_V4.into(),
    );
    annotations.insert(
        "org.os.signature.alg".into(),
        format!(
            "{}+{}",
            os_image::ALG_ML_DSA_87,
            os_image::ALG_SLH_DSA_SHA2_256S
        ),
    );
    annotations.insert("org.os.signature.key".into(), parsed.mldsa.key.clone());
    annotations.insert("org.os.signature.mldsa.key".into(), parsed.mldsa.key);
    annotations.insert("org.os.signature.slh.key".into(), parsed.slh.key);
    let referrer_manifest = OciImageManifest {
        schema_version: 2,
        media_type: Some(OCI_IMAGE_MANIFEST_MEDIA_TYPE.into()),
        artifact_type: Some(OS_SIGNATURE_ARTIFACT_TYPE_V4.into()),
        config: OciDescriptor {
            media_type: OCI_EMPTY_CONFIG_MEDIA_TYPE.into(),
            digest: OCI_EMPTY_JSON_DIGEST.into(),
            size: OCI_EMPTY_JSON_BYTES.len() as u64,
            urls: None,
            annotations: None,
            artifact_type: None,
            platform: None,
            data: None,
        },
        layers: vec![OciDescriptor {
            media_type: OS_SIGNATURE_ARTIFACT_TYPE_V4.into(),
            digest: sig_digest,
            size: detached_signature_json.len() as u64,
            urls: None,
            annotations: None,
            artifact_type: None,
            platform: None,
            data: None,
        }],
        subject: Some(OciDescriptor {
            media_type: subject_media_type.into(),
            digest: subject_digest.into(),
            size: subject_size,
            urls: None,
            annotations: None,
            artifact_type: None,
            platform: None,
            data: None,
        }),
        annotations: Some(annotations),
    };
    let manifest_bytes = serde_json::to_vec(&referrer_manifest).map_err(|_| Errno::EIO)?;
    let manifest_digest = oci_sha256(&manifest_bytes).to_prefixed();
    client
        .put_manifest(
            repo,
            &manifest_digest,
            OCI_IMAGE_MANIFEST_MEDIA_TYPE,
            &manifest_bytes,
        )
        .await
}

/// Verify at least one trusted, non-revoked mandatory dual-signature (`ML-DSA-87` +
/// `SLH-DSA-SHA2-256s`, `os.oci.artifact.v4`, `application/vnd.os.signature.v4+json`) referrer
/// over the exact subject manifest bytes resolved at `repo`/`reference`, returning
/// `(subject_digest, mldsa_key_id, slh_key_id)`.
///
/// Legacy single-signature v3 referrers (`application/vnd.os.signature.v3+json`) and single-sig
/// payloads are strictly rejected (`EACCES`). When `now` is `Some(ts)`, embedded verified
/// `ColdRootDelegationV4` entries in `trust.delegations` are also evaluated at Unix timestamp `ts`.
pub async fn verify_pqc_referrers_dual_at<T: OciTransport>(
    client: &OciClient<T>,
    repo: &str,
    reference: &str,
    trust: &os_image::Trust,
    now: Option<u64>,
) -> Result<(String, String, String)> {
    let (subject_digest, _subject_mt, subject_bytes) = client.get_manifest(repo, reference).await?;
    let (ref_index, _) = client
        .list_referrers(repo, &subject_digest, Some(OS_SIGNATURE_ARTIFACT_TYPE_V4))
        .await?;
    for desc in ref_index.manifests {
        if let Some(ref at) = desc.artifact_type
            && (at == OS_SIGNATURE_ARTIFACT_TYPE_V3 || at != OS_SIGNATURE_ARTIFACT_TYPE_V4)
        {
            continue;
        }
        let Ok((_ref_digest, _ref_mt, ref_bytes)) = client.get_manifest(repo, &desc.digest).await
        else {
            continue;
        };
        let Ok(manifest) = serde_json::from_slice::<OciImageManifest>(&ref_bytes) else {
            continue;
        };
        if manifest.effective_artifact_type() != Some(OS_SIGNATURE_ARTIFACT_TYPE_V4) {
            continue;
        }
        if manifest.subject.as_ref().map(|s| s.digest.as_str()) != Some(subject_digest.as_str()) {
            continue;
        }
        for layer in manifest.layers {
            if layer.media_type == OS_SIGNATURE_ARTIFACT_TYPE_V3
                || layer.media_type != OS_SIGNATURE_ARTIFACT_TYPE_V4
            {
                continue;
            }
            let Ok(sig_bytes) = client.get_blob(repo, &layer.digest).await else {
                continue;
            };
            let verified = match now {
                Some(ts) => trust.verify_dual_at(
                    os_image::SIGNING_DOMAIN_OCI_ARTIFACT_V4,
                    &subject_bytes,
                    &sig_bytes,
                    ts,
                ),
                None => trust.verify_dual(
                    os_image::SIGNING_DOMAIN_OCI_ARTIFACT_V4,
                    &subject_bytes,
                    &sig_bytes,
                ),
            };
            if let Ok((mldsa_kid, slh_kid)) = verified {
                return Ok((subject_digest, mldsa_kid, slh_kid));
            }
        }
    }
    Err(Errno::EACCES)
}

/// Verify at least one trusted, non-revoked v4 dual-signature referrer (`ML-DSA-87` +
/// `SLH-DSA-SHA2-256s`, `os.oci.artifact.v4`), returning `(subject_digest, mldsa_key_id, slh_key_id)`.
pub async fn verify_pqc_referrers_dual<T: OciTransport>(
    client: &OciClient<T>,
    repo: &str,
    reference: &str,
    trust: &os_image::Trust,
) -> Result<(String, String, String)> {
    verify_pqc_referrers_dual_at(client, repo, reference, trust, None).await
}

/// Verify at least one trusted, non-revoked mandatory v4 dual-signature (`ML-DSA-87` +
/// `SLH-DSA-SHA2-256s`, `os.oci.artifact.v4`) referrer for the exact subject manifest bytes
/// resolved at `repo`/`reference`, returning `(subject_digest, mldsa_key_id)`. Fails closed
/// (`EACCES`) if no valid dual signature exists, if only a legacy v3 single-sig referrer exists,
/// or if either signature is tampered/untrusted/revoked.
pub async fn verify_pqc_referrers<T: OciTransport>(
    client: &OciClient<T>,
    repo: &str,
    reference: &str,
    trust: &os_image::Trust,
) -> Result<(String, String)> {
    let (subject_digest, mldsa_kid, _slh_kid) =
        verify_pqc_referrers_dual_at(client, repo, reference, trust, None).await?;
    Ok((subject_digest, mldsa_kid))
}

#[cfg(test)]
mod tests {
    use super::*;
    use vfs::now_or_never;

    const SUBJECT: &str =
        "sha256:1111111111111111111111111111111111111111111111111111111111111111";

    fn desc(hex_char: char, idx: usize) -> OciDescriptor {
        let hex = format!("{:064x}", idx + 1);
        let digest = format!("sha256:{}{}", hex_char, &hex[1..]);
        OciDescriptor {
            media_type: OCI_IMAGE_MANIFEST_MEDIA_TYPE.into(),
            digest,
            size: 128,
            urls: None,
            annotations: None,
            artifact_type: Some(OS_SIGNATURE_ARTIFACT_TYPE_V4.into()),
            platform: None,
            data: None,
        }
    }

    fn index_body(manifests: Vec<OciDescriptor>) -> Vec<u8> {
        serde_json::to_vec(&OciImageIndex {
            schema_version: 2,
            media_type: Some(OCI_IMAGE_INDEX_MEDIA_TYPE.into()),
            artifact_type: None,
            manifests,
            subject: None,
            annotations: None,
        })
        .unwrap()
    }

    struct ScriptedTransport {
        handler: Box<dyn Fn(&str) -> OciHttpReply>,
        seen_urls: RefCell<Vec<String>>,
    }

    impl ScriptedTransport {
        fn new(handler: impl Fn(&str) -> OciHttpReply + 'static) -> Rc<Self> {
            Rc::new(Self {
                handler: Box::new(handler),
                seen_urls: RefCell::new(Vec::new()),
            })
        }
    }

    impl OciTransport for ScriptedTransport {
        fn request<'a>(
            &'a self,
            _method: &'a str,
            url: &'a str,
            _headers: &'a [(String, String)],
            _body: &'a [u8],
        ) -> BoxFuture<'a, OciHttpReply> {
            self.seen_urls.borrow_mut().push(url.to_string());
            let reply = (self.handler)(url);
            Box::pin(async move { Ok(reply) })
        }
    }

    #[test]
    fn list_referrers_follows_same_origin_pagination_preserves_artifact_type_and_dedups() {
        let d1 = desc('a', 1);
        let d2 = desc('a', 2);
        let d3 = desc('a', 3);
        let d4 = desc('a', 4);
        let want_at = OS_SIGNATURE_ARTIFACT_TYPE_V4;
        let encoded_at = percent_encode_query(want_at);

        let d1c = d1.clone();
        let d2c = d2.clone();
        let d3c = d3.clone();
        let d4c = d4.clone();
        let transport = ScriptedTransport::new(move |url| {
            // Page 1: server omits `artifactType` from Link header! Client MUST re-attach it.
            if !url.contains("last=") {
                OciHttpReply {
                    status: 200,
                    headers: vec![
                        ("OCI-Filters-Applied".into(), "artifactType".into()),
                        (
                            "Link".into(),
                            format!(
                                "</v2/org/app/referrers/{SUBJECT}?n=2&last=p1>; rel=\"prev\", \
                                 </v2/org/app/referrers/{SUBJECT}?n=2&last=p2>; rel=\"next\""
                            ),
                        ),
                    ],
                    body: index_body(vec![d1c.clone(), d2c.clone()]),
                }
            } else if url.contains("last=p2") {
                // Page 2: same-origin absolute URL with uppercase host + explicit default port :80
                // and percent-encoded colon in digest + unquoted rel=next; also overlaps d2c.
                assert!(
                    url.contains(&format!("artifactType={encoded_at}")),
                    "client must preserve artifactType on continuation: {url}"
                );
                let enc_subj = SUBJECT.replacen(':', "%3A", 1);
                OciHttpReply {
                    status: 200,
                    headers: vec![
                        ("OCI-Filters-Applied".into(), "artifactType".into()),
                        (
                            "Link".into(),
                            format!(
                                "<http://ORIGIN.INVALID:80/v2/org/app/referrers/{enc_subj}?n=2&last=p3&artifactType={encoded_at}>; rel=next"
                            ),
                        ),
                    ],
                    body: index_body(vec![d2c.clone(), d3c.clone()]),
                }
            } else {
                // Page 3: final page with only rel="prev" (no next).
                assert!(
                    url.contains(&format!("artifactType={encoded_at}")),
                    "page 3 must retain artifactType: {url}"
                );
                OciHttpReply {
                    status: 200,
                    headers: vec![
                        ("OCI-Filters-Applied".into(), "artifactType".into()),
                        (
                            "Link".into(),
                            format!("</v2/org/app/referrers/{SUBJECT}?n=2&last=p2>; rel=\"prev\""),
                        ),
                    ],
                    body: index_body(vec![d4c.clone()]),
                }
            }
        });

        let client = OciClient::new("http://origin.invalid", Rc::clone(&transport));
        let (index, filtered) = now_or_never(client.list_referrers("org/app", SUBJECT, Some(want_at)))
            .unwrap()
            .unwrap();
        assert!(filtered);
        let digests: Vec<&str> = index.manifests.iter().map(|m| m.digest.as_str()).collect();
        assert_eq!(digests, vec![d1.digest, d2.digest, d3.digest, d4.digest]);
        assert_eq!(transport.seen_urls.borrow().len(), 3);

        // If any page omits OCI-Filters-Applied, overall `filtered` MUST be false.
        let partial_transport = ScriptedTransport::new(move |url| {
            if !url.contains("last=") {
                OciHttpReply {
                    status: 200,
                    headers: vec![
                        ("OCI-Filters-Applied".into(), "artifactType".into()),
                        (
                            "Link".into(),
                            format!("</v2/org/app/referrers/{SUBJECT}?last=p2>; rel=\"next\""),
                        ),
                    ],
                    body: index_body(vec![desc('b', 1)]),
                }
            } else {
                OciHttpReply {
                    status: 200,
                    headers: vec![],
                    body: index_body(vec![desc('b', 2)]),
                }
            }
        });
        let partial_client = OciClient::new("http://origin.invalid", partial_transport);
        let (idx, filt) =
            now_or_never(partial_client.list_referrers("org/app", SUBJECT, Some(want_at)))
                .unwrap()
                .unwrap();
        assert_eq!(idx.manifests.len(), 2);
        assert!(!filt);
    }

    #[test]
    fn list_referrers_rejects_cross_origin_and_path_escape_links() {
        let bad_links = [
            format!("<https://evil.invalid/v2/org/app/referrers/{SUBJECT}?last=p2>; rel=\"next\""),
            format!("<http://evil.invalid/v2/org/app/referrers/{SUBJECT}?last=p2>; rel=\"next\""),
            format!("<http://origin.invalid:8080/v2/org/app/referrers/{SUBJECT}?last=p2>; rel=\"next\""),
            format!("<https://origin.invalid/v2/org/app/referrers/{SUBJECT}?last=p2>; rel=\"next\""),
            format!("<//evil.invalid/v2/org/app/referrers/{SUBJECT}?last=p2>; rel=\"next\""),
            format!("<http://origin.invalid@evil.invalid/v2/org/app/referrers/{SUBJECT}?last=p2>; rel=\"next\""),
            format!("</v2/other/app/referrers/{SUBJECT}?last=p2>; rel=\"next\""),
            "</api/admin?last=p2>; rel=\"next\"".to_string(),
            "</v2/org/app/referrers/sha256:2222222222222222222222222222222222222222222222222222222222222222?last=p2>; rel=\"next\"".to_string(),
        ];
        for link in bad_links {
            let link_clone = link.clone();
            let transport = ScriptedTransport::new(move |_| OciHttpReply {
                status: 200,
                headers: vec![("Link".into(), link_clone.clone())],
                body: index_body(vec![desc('c', 1)]),
            });
            let client = OciClient::new("http://origin.invalid", Rc::clone(&transport));
            let err = now_or_never(client.list_referrers("org/app", SUBJECT, None))
                .unwrap()
                .unwrap_err();
            assert_eq!(err, Errno::EACCES, "must reject link {link}");
            assert_eq!(
                transport.seen_urls.borrow().len(),
                1,
                "must never issue request to rejected link {link}"
            );
        }

        // Empty base_url (relative browser transport) MUST also reject absolute Link URLs.
        let abs_transport = ScriptedTransport::new(move |_| OciHttpReply {
            status: 200,
            headers: vec![(
                "Link".into(),
                format!("<http://origin.invalid/v2/org/app/referrers/{SUBJECT}?last=p2>; rel=\"next\""),
            )],
            body: index_body(vec![desc('c', 2)]),
        });
        let rel_client = OciClient::new("", Rc::clone(&abs_transport));
        assert_eq!(
            now_or_never(rel_client.list_referrers("org/app", SUBJECT, None))
                .unwrap()
                .unwrap_err(),
            Errno::EACCES
        );
        assert_eq!(abs_transport.seen_urls.borrow().len(), 1);

        // Mutated `artifactType` in Link header fails closed with EIO.
        let bad_at_transport = ScriptedTransport::new(move |_| OciHttpReply {
            status: 200,
            headers: vec![(
                "Link".into(),
                format!(
                    "</v2/org/app/referrers/{SUBJECT}?last=p2&artifactType=application%2Fother>; rel=\"next\""
                ),
            )],
            body: index_body(vec![desc('c', 3)]),
        });
        let client = OciClient::new("http://origin.invalid", bad_at_transport);
        assert_eq!(
            now_or_never(client.list_referrers("org/app", SUBJECT, Some(OS_SIGNATURE_ARTIFACT_TYPE_V4)))
                .unwrap()
                .unwrap_err(),
            Errno::EIO
        );
    }

    #[test]
    fn list_referrers_detects_loops_and_enforces_page_and_item_caps() {
        // 1. Direct self-loop (even via same-origin absolute URL + %3A encoded colon).
        let enc_subj = SUBJECT.replacen(':', "%3A", 1);
        let self_loop = ScriptedTransport::new(move |_| OciHttpReply {
            status: 200,
            headers: vec![(
                "Link".into(),
                format!("<http://origin.invalid/v2/org/app/referrers/{enc_subj}>; rel=\"next\""),
            )],
            body: index_body(vec![desc('d', 1)]),
        });
        let client = OciClient::new("http://origin.invalid", Rc::clone(&self_loop));
        assert_eq!(
            now_or_never(client.list_referrers("org/app", SUBJECT, None))
                .unwrap()
                .unwrap_err(),
            Errno::ELOOP
        );
        assert_eq!(self_loop.seen_urls.borrow().len(), 1);

        // 2. Multi-step cycle: page 1 -> page 2 -> page 1.
        let cycle = ScriptedTransport::new(move |url| {
            let next = if url.contains("last=p2") {
                format!("</v2/org/app/referrers/{SUBJECT}>; rel=\"next\"")
            } else {
                format!("</v2/org/app/referrers/{SUBJECT}?last=p2>; rel=\"next\"")
            };
            OciHttpReply {
                status: 200,
                headers: vec![("Link".into(), next)],
                body: index_body(vec![desc('d', 2)]),
            }
        });
        let client = OciClient::new("http://origin.invalid", Rc::clone(&cycle));
        assert_eq!(
            now_or_never(client.list_referrers("org/app", SUBJECT, None))
                .unwrap()
                .unwrap_err(),
            Errno::ELOOP
        );
        assert_eq!(cycle.seen_urls.borrow().len(), 2);

        // 3. Unbounded distinct cursors MUST stop at MAX_REFERRER_PAGES with ELOOP.
        let counter = std::cell::Cell::new(0usize);
        let endless = ScriptedTransport::new(move |_| {
            let n = counter.get() + 1;
            counter.set(n);
            OciHttpReply {
                status: 200,
                headers: vec![(
                    "Link".into(),
                    format!("</v2/org/app/referrers/{SUBJECT}?last=page-{n}>; rel=\"next\""),
                )],
                body: index_body(vec![desc('e', n)]),
            }
        });
        let client = OciClient::new("http://origin.invalid", Rc::clone(&endless));
        assert_eq!(
            now_or_never(client.list_referrers("org/app", SUBJECT, None))
                .unwrap()
                .unwrap_err(),
            Errno::ELOOP
        );
        assert_eq!(endless.seen_urls.borrow().len(), MAX_REFERRER_PAGES);

        // 4. Excessive total items MUST fail with EFBIG (even across pages or with duplicates).
        let big_page: Vec<OciDescriptor> = (0..1025).map(|i| desc('f', i)).collect();
        let page_num = std::cell::Cell::new(0usize);
        let flood = ScriptedTransport::new(move |_| {
            let n = page_num.get() + 1;
            page_num.set(n);
            OciHttpReply {
                status: 200,
                headers: vec![(
                    "Link".into(),
                    format!("</v2/org/app/referrers/{SUBJECT}?last=chunk-{n}>; rel=\"next\""),
                )],
                body: index_body(big_page.clone()),
            }
        });
        let client = OciClient::new("http://origin.invalid", Rc::clone(&flood));
        assert_eq!(
            now_or_never(client.list_referrers("org/app", SUBJECT, None))
                .unwrap()
                .unwrap_err(),
            Errno::EFBIG
        );
        // 4 * 1025 = 4100 > MAX_REFERRER_ITEMS (4096) -> trips on page 4!
        assert_eq!(flood.seen_urls.borrow().len(), 4);
    }

    #[test]
    fn blob_uploads_reject_cross_origin_and_malformed_location_headers() {
        let payload = b"secret-layer-payload";
        let digest = oci_sha256(payload).to_prefixed();
        let bad_locations = [
            "https://evil.invalid/v2/org/app/blobs/uploads/u1",
            "http://evil.invalid/v2/org/app/blobs/uploads/u1",
            "http://origin.invalid:8080/v2/org/app/blobs/uploads/u1",
            "https://origin.invalid/v2/org/app/blobs/uploads/u1",
            "//evil.invalid/v2/org/app/blobs/uploads/u1",
            "http://origin.invalid@evil.invalid/v2/org/app/blobs/uploads/u1",
            "ftp://origin.invalid/v2/org/app/blobs/uploads/u1",
            "javascript:alert(1)",
            "/v2/org/app/blobs/uploads/u1\r\nX-Injected: 1",
            "/v2/org/app/blobs/uploads/u1 with space",
            "/v2/org/app/blobs/uploads/u1\\evil",
            "/v2/org/app/blobs/uploads/u1#frag",
            "http://origin.invalid?nopath=1",
        ];

        for bad in bad_locations {
            // 1. Monolithic 202 fallback must reject bad Location BEFORE issuing PUT.
            let bad_str = bad.to_string();
            let mono_transport = ScriptedTransport::new(move |_| OciHttpReply {
                status: 202,
                headers: vec![("Location".into(), bad_str.clone())],
                body: Vec::new(),
            });
            let client = OciClient::new("http://origin.invalid", Rc::clone(&mono_transport));
            client
                .tokens
                .borrow_mut()
                .insert("repository:org/app:pull,push".into(), "push-secret".into());
            assert_eq!(
                now_or_never(client.put_blob_monolithic("org/app", &digest, payload))
                    .unwrap()
                    .unwrap_err(),
                Errno::EACCES,
                "monolithic must reject Location {bad:?}"
            );
            assert_eq!(
                mono_transport.seen_urls.borrow().len(),
                1,
                "monolithic must never send PUT/Authorization to rejected Location {bad:?}"
            );

            // 2. Chunked POST must reject bad initial Location BEFORE issuing PATCH/PUT.
            let bad_str = bad.to_string();
            let chunk_start_transport = ScriptedTransport::new(move |_| OciHttpReply {
                status: 202,
                headers: vec![("Location".into(), bad_str.clone())],
                body: Vec::new(),
            });
            let client = OciClient::new("http://origin.invalid", Rc::clone(&chunk_start_transport));
            client
                .tokens
                .borrow_mut()
                .insert("repository:org/app:pull,push".into(), "push-secret".into());
            assert_eq!(
                now_or_never(client.put_blob_chunked("org/app", &digest, payload, 8))
                    .unwrap()
                    .unwrap_err(),
                Errno::EACCES,
                "chunked start must reject Location {bad:?}"
            );
            assert_eq!(
                chunk_start_transport.seen_urls.borrow().len(),
                1,
                "chunked start must never send PATCH/Authorization to rejected Location {bad:?}"
            );

            // 3. Chunked PATCH must reject bad updated Location BEFORE issuing next PATCH/PUT.
            let bad_str = bad.to_string();
            let step = std::cell::Cell::new(0u32);
            let chunk_patch_transport = ScriptedTransport::new(move |_| {
                let n = step.get();
                step.set(n + 1);
                if n == 0 {
                    OciHttpReply {
                        status: 202,
                        headers: vec![("Location".into(), "/v2/org/app/blobs/uploads/u1".into())],
                        body: Vec::new(),
                    }
                } else {
                    OciHttpReply {
                        status: 202,
                        headers: vec![("Location".into(), bad_str.clone())],
                        body: Vec::new(),
                    }
                }
            });
            let client = OciClient::new("http://origin.invalid", Rc::clone(&chunk_patch_transport));
            client
                .tokens
                .borrow_mut()
                .insert("repository:org/app:pull,push".into(), "push-secret".into());
            assert_eq!(
                now_or_never(client.put_blob_chunked("org/app", &digest, payload, 8))
                    .unwrap()
                    .unwrap_err(),
                Errno::EACCES,
                "chunked PATCH must reject Location {bad:?}"
            );
            assert_eq!(
                chunk_patch_transport.seen_urls.borrow().len(),
                2,
                "chunked PATCH must stop before following rejected Location {bad:?}"
            );
        }

        // Empty base_url (browser relative transport) must reject absolute Location URLs.
        let abs_transport = ScriptedTransport::new(move |_| OciHttpReply {
            status: 202,
            headers: vec![(
                "Location".into(),
                "http://origin.invalid/v2/org/app/blobs/uploads/u1".into(),
            )],
            body: Vec::new(),
        });
        let rel_client = OciClient::new("", Rc::clone(&abs_transport));
        assert_eq!(
            now_or_never(rel_client.put_blob_monolithic("org/app", &digest, payload))
                .unwrap()
                .unwrap_err(),
            Errno::EACCES
        );
        assert_eq!(abs_transport.seen_urls.borrow().len(), 1);

        // Valid relative & canonical same-origin upload Locations succeed cleanly.
        let step = std::cell::Cell::new(0u32);
        let ok_transport = ScriptedTransport::new(move |url| {
            let n = step.get();
            step.set(n + 1);
            match n {
                0 => OciHttpReply {
                    status: 202,
                    headers: vec![(
                        "Location".into(),
                        "http://ORIGIN.INVALID:80/v2/org/app/blobs/uploads/u1".into(),
                    )],
                    body: Vec::new(),
                },
                1 => {
                    assert!(url.contains("/v2/org/app/blobs/uploads/u1"));
                    OciHttpReply {
                        status: 202,
                        headers: vec![("Location".into(), "/v2/org/app/blobs/uploads/u2".into())],
                        body: Vec::new(),
                    }
                }
                _ => {
                    assert!(url.contains("/v2/org/app/blobs/uploads/u2?digest="));
                    OciHttpReply {
                        status: 201,
                        headers: vec![],
                        body: Vec::new(),
                    }
                }
            }
        });
        let ok_client = OciClient::new("http://origin.invalid", Rc::clone(&ok_transport));
        now_or_never(ok_client.put_blob_chunked("org/app", &digest, payload, payload.len()))
            .unwrap()
            .unwrap();
        assert_eq!(ok_transport.seen_urls.borrow().len(), 3);
    }
}
