//! Shared HTTP endpoint URL validation and loopback transport-security enforcement for
//! `ClusterState` HTTP clients (`os-cni`, `os-csi`).

use crate::ClusterError;
use abi::Errno;
use std::net::IpAddr;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedHttpEndpoint {
    pub host: String,
    pub port: u16,
    pub path: String,
    pub host_header: String,
    pub is_loopback: bool,
}

/// Returns `true` if `host` refers strictly to a loopback address (`localhost`, `127.0.0.0/8`, `::1`).
pub fn is_loopback_host(host: &str) -> bool {
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
    if trimmed.eq_ignore_ascii_case("localhost") {
        return true;
    }
    trimmed.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Validate a `ClusterState` RPC HTTP endpoint URL.
///
/// Plaintext `http://` is permitted ONLY for loopback targets (`127.0.0.0/8`, `::1`, `localhost`)
/// unless `allow_insecure_remote` is explicitly enabled for development. `https://` returns
/// `EPROTONOSUPPORT` rather than downgrading credentials to plaintext TCP.
pub fn validate_http_endpoint(
    raw: &str,
    allow_insecure_remote: bool,
) -> Result<ParsedHttpEndpoint, ClusterError> {
    if raw.starts_with("https://") {
        return Err(ClusterError::because(
            Errno::EPROTONOSUPPORT,
            "direct https:// is unavailable in this build; terminate TLS via a loopback proxy (http://127.0.0.1:...)",
        ));
    }
    let rest = raw.strip_prefix("http://").ok_or_else(|| {
        ClusterError::because(
            Errno::EINVAL,
            format!("unsupported URL '{raw}' (expected http:// loopback endpoint)"),
        )
    })?;
    let (authority, path) = match rest.find(['/', '?']) {
        Some(idx) => {
            let p = &rest[idx..];
            let p = if p.starts_with('/') {
                p.to_string()
            } else {
                format!("/{p}")
            };
            (&rest[..idx], p)
        }
        None => (rest, "/".to_string()),
    };
    if authority.is_empty() {
        return Err(ClusterError::because(
            Errno::EINVAL,
            format!("missing host in URL '{raw}'"),
        ));
    }
    if authority.contains('@') {
        return Err(ClusterError::because(
            Errno::EINVAL,
            "userinfo is not permitted in endpoint URL",
        ));
    }
    let (host, port, host_header) = if let Some(after_lbr) = authority.strip_prefix('[') {
        let close = after_lbr.find(']').ok_or_else(|| {
            ClusterError::because(Errno::EINVAL, format!("unterminated IPv6 host in '{raw}'"))
        })?;
        let ip = &after_lbr[..close];
        let tail = &after_lbr[close + 1..];
        let port = if let Some(p) = tail.strip_prefix(':') {
            p.parse::<u16>().map_err(|_| {
                ClusterError::because(Errno::EINVAL, format!("invalid port in '{raw}'"))
            })?
        } else if tail.is_empty() {
            80
        } else {
            return Err(ClusterError::because(
                Errno::EINVAL,
                format!("invalid authority in '{raw}'"),
            ));
        };
        let hh = if port == 80 {
            format!("[{ip}]")
        } else {
            format!("[{ip}]:{port}")
        };
        (ip.to_string(), port, hh)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        let port = p.parse::<u16>().map_err(|_| {
            ClusterError::because(Errno::EINVAL, format!("invalid port in '{raw}'"))
        })?;
        let hh = if port == 80 {
            h.to_string()
        } else {
            format!("{h}:{port}")
        };
        (h.to_string(), port, hh)
    } else {
        (authority.to_string(), 80, authority.to_string())
    };
    if host.is_empty() {
        return Err(ClusterError::because(
            Errno::EINVAL,
            format!("missing host in URL '{raw}'"),
        ));
    }
    validate_req_target(&path)?;
    validate_req_target(&host_header)?;
    let is_loopback = is_loopback_host(&host);
    if !is_loopback && !allow_insecure_remote {
        return Err(ClusterError::because(
            Errno::EACCES,
            format!(
                "refusing to send credentials over plaintext http:// to non-loopback host '{host}'; use a local TLS proxy on loopback or opt in explicitly for dev"
            ),
        ));
    }
    Ok(ParsedHttpEndpoint {
        host,
        port,
        path,
        host_header,
        is_loopback,
    })
}

pub fn validate_http_header_value(val: &str) -> Result<(), ClusterError> {
    if val
        .bytes()
        .any(|b| b == b'\r' || b == b'\n' || b == 0 || (b < 0x20 && b != b'\t') || b == 0x7f)
    {
        return Err(ClusterError::because(
            Errno::EINVAL,
            "invalid control character in HTTP header",
        ));
    }
    Ok(())
}

pub fn validate_req_target(val: &str) -> Result<(), ClusterError> {
    if val.is_empty() || val.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(ClusterError::because(
            Errno::EINVAL,
            "invalid character in HTTP request target or host",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_non_loopback_plaintext_http_by_default() {
        assert!(validate_http_endpoint("http://127.0.0.1:8787/api/cluster/rpc", false).is_ok());
        assert!(validate_http_endpoint("http://[::1]:8787/api/cluster/rpc", false).is_ok());
        assert!(validate_http_endpoint("http://localhost:8787/api/cluster/rpc", false).is_ok());
        assert!(validate_http_endpoint("http://127.0.1.5:8787/api/cluster/rpc", false).is_ok());

        let remote_ip = validate_http_endpoint("http://10.0.0.5:8787/api/cluster/rpc", false)
            .unwrap_err();
        assert_eq!(remote_ip.errno, Errno::EACCES);

        let remote_dns =
            validate_http_endpoint("http://cluster.example.com/api/cluster/rpc", false)
                .unwrap_err();
        assert_eq!(remote_dns.errno, Errno::EACCES);

        let https =
            validate_http_endpoint("https://cluster.example.com/api/cluster/rpc", false)
                .unwrap_err();
        assert_eq!(https.errno, Errno::EPROTONOSUPPORT);

        // Explicit dev opt-in permits remote plaintext HTTP.
        let allowed =
            validate_http_endpoint("http://10.0.0.5:8787/api/cluster/rpc", true).unwrap();
        assert!(!allowed.is_loopback);
        assert_eq!(allowed.host, "10.0.0.5");
        assert_eq!(allowed.port, 8787);
    }
}
