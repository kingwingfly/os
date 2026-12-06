//! Native-only CNSA 2.0 / Pure-PQC TLS 1.3 configuration profiles for `os-native` (Wave F).
//!
//! Two locked profiles, both strictly **TLS 1.3 ONLY** (`rustls::version::TLS13`, zero TLS 1.2):
//!
//! 1. [`TlsProfile::OsStrict`] (`os_strict_tls_config` / `os_strict_server_config`):
//!    - Cipher suites: `TLS13_AES_256_GCM_SHA384` ONLY.
//!    - Key exchange: `MLKEM1024` ONLY (pure PQC FIPS 203).
//!    - Certificate & handshake signature verification: `ML_DSA_87` ONLY (pure PQC FIPS 204).
//!    - Explicit non-empty [`RootCertStore`] required (fails closed when empty).
//!
//! 2. [`TlsProfile::ThirdParty`] (`third_party_tls_config`):
//!    - Key exchange order: `[MLKEM1024, X25519MLKEM768, SECP384R1]` (no classical `X25519`).
//!    - Cipher suites: `[TLS13_AES_256_GCM_SHA384, TLS13_AES_128_GCM_SHA256]` (AES-256 preferred,
//!      AES-128 fallback for RFC 8446 public Web PKI interoperability).
//!    - Trust roots: `webpki_roots::TLS_SERVER_ROOTS` plus optional `extra_ca_pem` (fail-closed if
//!      `Some(pem)` is empty, malformed PEM, contains unparseable DER, or yields zero certs).

use rustls::crypto::aws_lc_rs;
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use rustls::{ClientConfig, RootCertStore, ServerConfig, SignatureScheme};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use std::io::Read as _;
use std::net::{IpAddr, Ipv6Addr};
use std::path::Path;
use std::sync::{Arc, OnceLock};

/// Maximum PEM CA bundle size read from disk or accepted in memory (4 MiB).
pub const MAX_CA_PEM_BYTES: usize = 4 * 1024 * 1024;

/// Pure-PQC FIPS 204 `ML-DSA-87`-only certificate and TLS 1.3 signature verification table.
const OS_STRICT_SIG_ALGS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[webpki::aws_lc_rs::ML_DSA_87],
    mapping: &[(SignatureScheme::ML_DSA_87, &[webpki::aws_lc_rs::ML_DSA_87])],
};

/// TLS 1.3 client security profile selector.
#[derive(Clone, Debug)]
pub enum TlsProfile {
    /// CNSA 2.0 pure-PQC profile for OS-controlled endpoints (`MLKEM1024` + `ML_DSA_87` +
    /// `TLS13_AES_256_GCM_SHA384`, explicit non-empty root store required).
    OsStrict { roots: Arc<RootCertStore> },
    /// Public Web PKI interop profile (TLS 1.3 only; `MLKEM1024` -> `X25519MLKEM768` -> `SECP384R1`;
    /// `AES_256_GCM_SHA384` -> `AES_128_GCM_SHA256`; `webpki-roots` + optional extra CA PEM).
    ThirdParty { extra_ca_pem: Option<Vec<u8>> },
}

/// Build the pure-PQC CNSA 2.0 [`CryptoProvider`] for `os-strict` clients and servers.
pub fn os_strict_crypto_provider() -> CryptoProvider {
    let base = aws_lc_rs::default_provider();
    CryptoProvider {
        cipher_suites: vec![aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384],
        kx_groups: vec![aws_lc_rs::kx_group::MLKEM1024],
        signature_verification_algorithms: OS_STRICT_SIG_ALGS,
        secure_random: base.secure_random,
        key_provider: base.key_provider,
    }
}

/// Build the `third-party` TLS 1.3 [`CryptoProvider`] with exact PQC-first preference order.
pub fn third_party_crypto_provider() -> CryptoProvider {
    let base = aws_lc_rs::default_provider();
    CryptoProvider {
        cipher_suites: vec![
            aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384,
            aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256,
        ],
        kx_groups: vec![
            aws_lc_rs::kx_group::MLKEM1024,
            aws_lc_rs::kx_group::X25519MLKEM768,
            aws_lc_rs::kx_group::SECP384R1,
        ],
        signature_verification_algorithms: base.signature_verification_algorithms,
        secure_random: base.secure_random,
        key_provider: base.key_provider,
    }
}

/// Build a [`ClientConfig`] from a [`TlsProfile`].
pub fn build_client_config(profile: &TlsProfile) -> Result<Arc<ClientConfig>, String> {
    match profile {
        TlsProfile::OsStrict { roots } => os_strict_tls_config_arc(Arc::clone(roots)),
        TlsProfile::ThirdParty { extra_ca_pem } => {
            if let Some(pem) = extra_ca_pem.as_deref() {
                third_party_tls_config(Some(pem))
            } else {
                default_third_party_tls_config()
            }
        }
    }
}

/// Return the process-wide cached default `third-party` TLS 1.3 [`ClientConfig`].
pub fn default_third_party_tls_config() -> Result<Arc<ClientConfig>, String> {
    static DEFAULT: OnceLock<Result<Arc<ClientConfig>, String>> = OnceLock::new();
    DEFAULT
        .get_or_init(|| third_party_tls_config(None))
        .clone()
}

fn os_strict_tls_config_arc(roots: Arc<RootCertStore>) -> Result<Arc<ClientConfig>, String> {
    if roots.is_empty() {
        return Err("os-strict TLS config requires at least one trusted root certificate".into());
    }
    let cfg = ClientConfig::builder_with_provider(Arc::new(os_strict_crypto_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("configure os-strict TLS 1.3 provider: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

/// Build an `os-strict` TLS 1.3 client configuration. Fails closed if `roots` is empty.
pub fn os_strict_tls_config(roots: RootCertStore) -> Result<Arc<ClientConfig>, String> {
    os_strict_tls_config_arc(Arc::new(roots))
}

/// Build an `os-strict` TLS 1.3 client configuration from PEM-encoded root CA certificate(s).
pub fn os_strict_tls_config_from_pem(pem: &[u8]) -> Result<Arc<ClientConfig>, String> {
    let roots = load_root_store_from_pem(pem)?;
    os_strict_tls_config(roots)
}

/// Build an `os-strict` TLS 1.3 server configuration (`TLS13` + `TLS13_AES_256_GCM_SHA384` +
/// `MLKEM1024` + `ML_DSA_87`). Fails closed if `cert_chain` is empty or `key` does not support
/// `SignatureScheme::ML_DSA_87`.
pub fn os_strict_server_config(
    cert_chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<Arc<ServerConfig>, String> {
    if cert_chain.is_empty() {
        return Err("os-strict TLS server config requires a non-empty certificate chain".into());
    }
    let provider = Arc::new(os_strict_crypto_provider());
    let signing_key = provider
        .key_provider
        .load_private_key(key)
        .map_err(|e| format!("load os-strict server private key: {e}"))?;
    if signing_key
        .choose_scheme(&[SignatureScheme::ML_DSA_87])
        .is_none()
    {
        return Err(
            "os-strict TLS server private key must support SignatureScheme::ML_DSA_87".into(),
        );
    }
    let certified_key = CertifiedKey::new(cert_chain, signing_key);
    certified_key
        .keys_match()
        .map_err(|e| format!("os-strict server certificate/key mismatch: {e}"))?;
    let cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("configure os-strict TLS 1.3 server provider: {e}"))?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(SingleCertAndKey::from(certified_key)));
    Ok(Arc::new(cfg))
}

/// Build a `third-party` TLS 1.3 client configuration anchored on `webpki-roots` plus optional
/// `extra_ca_pem`. Fails closed if `extra_ca_pem` is `Some` and empty, malformed, contains any
/// unparseable certificate DER, or yields zero certificates.
pub fn third_party_tls_config(extra_ca_pem: Option<&[u8]>) -> Result<Arc<ClientConfig>, String> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(pem) = extra_ca_pem {
        add_pem_certs_to_store(&mut roots, pem)?;
    }
    third_party_tls_config_with_roots(roots)
}

/// Build a `third-party` TLS 1.3 client configuration with an explicit [`RootCertStore`].
/// Fails closed if `roots` is empty.
pub fn third_party_tls_config_with_roots(roots: RootCertStore) -> Result<Arc<ClientConfig>, String> {
    if roots.is_empty() {
        return Err("third-party TLS config requires at least one trusted root certificate".into());
    }
    let cfg = ClientConfig::builder_with_provider(Arc::new(third_party_crypto_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("configure third-party TLS 1.3 provider: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

/// Parse a CLI `--tls-profile` (`os-strict` | `third-party`) and optional `--ca-cert` path into an
/// optional [`ClientConfig`].
///
/// - When both are `None`, returns `Ok(None)` so callers retain lazy `default_third_party_tls_config`.
/// - When `--tls-profile os-strict` (or `strict`) is set without `--ca-cert`, fails closed.
pub fn parse_cli_tls_config(
    profile: Option<&str>,
    ca_cert: Option<&Path>,
) -> Result<Option<Arc<ClientConfig>>, String> {
    match profile {
        None => match ca_cert {
            None => Ok(None),
            Some(path) => {
                let pem = read_ca_pem_from_path(path)?;
                Ok(Some(third_party_tls_config(Some(&pem))?))
            }
        },
        Some("os-strict" | "strict") => {
            let Some(path) = ca_cert else {
                return Err("--tls-profile os-strict requires --ca-cert <PATH>".into());
            };
            let roots = load_root_store_from_path(path)?;
            Ok(Some(os_strict_tls_config(roots)?))
        }
        Some("third-party") => match ca_cert {
            None => Ok(Some(default_third_party_tls_config()?)),
            Some(path) => {
                let pem = read_ca_pem_from_path(path)?;
                Ok(Some(third_party_tls_config(Some(&pem))?))
            }
        },
        Some(other) => Err(format!(
            "invalid --tls-profile '{other}' (expected os-strict|third-party)"
        )),
    }
}

/// Parse a requested host string into a rustls [`ServerName<'static>`].
///
/// Supports IPv4 literals, bracketed or unbracketed IPv6 literals (without zone IDs), and DNS
/// hostnames (stripping a single optional trailing root dot `.`).
pub fn parse_server_name(host: &str) -> Result<ServerName<'static>, String> {
    if host.is_empty()
        || host
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(format!("invalid TLS server name {host:?}"));
    }
    if host.contains('%') {
        return Err(format!("zone ID not permitted in TLS server name {host:?}"));
    }
    if host.starts_with('[') || host.ends_with(']') {
        let inner = host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .ok_or_else(|| format!("malformed bracketed IPv6 server name {host:?}"))?;
        let v6 = inner
            .parse::<Ipv6Addr>()
            .map_err(|_| format!("invalid bracketed IPv6 server name {host:?}"))?;
        return Ok(ServerName::IpAddress(IpAddr::V6(v6).into()));
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(ServerName::IpAddress(ip.into()));
    }
    if let Some(dns) = host.strip_suffix('.') {
        if dns.is_empty() || dns.ends_with('.') || dns.parse::<IpAddr>().is_ok() {
            return Err(format!("invalid DNS server name {host:?}"));
        }
        return ServerName::try_from(dns.to_string())
            .map_err(|_| format!("invalid DNS server name {host:?}"));
    }
    ServerName::try_from(host.to_string())
        .map_err(|_| format!("invalid DNS server name {host:?}"))
}

const PEM_BEGIN_CERT: &str = "-----BEGIN CERTIFICATE-----";
const PEM_END_CERT: &str = "-----END CERTIFICATE-----";

fn validate_strict_cert_pem(pem: &[u8]) -> Result<usize, String> {
    if !pem.is_ascii() {
        return Err("malformed PEM in CA bundle: contains non-ASCII bytes".into());
    }
    let text = std::str::from_utf8(pem)
        .map_err(|_| "malformed PEM in CA bundle: invalid UTF-8".to_string())?;
    let mut in_block = false;
    let mut body_has_bytes = false;
    let mut saw_padding = false;
    let mut blocks = 0usize;

    for raw_line in text.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.contains('\r') {
            return Err("malformed PEM in CA bundle: unexpected carriage return".into());
        }
        if !in_block {
            if line.bytes().all(|b| b == b' ' || b == b'\t') {
                continue;
            }
            if line == PEM_BEGIN_CERT {
                in_block = true;
                body_has_bytes = false;
                saw_padding = false;
            } else if line == PEM_END_CERT || line.starts_with("-----END ") {
                return Err(format!(
                    "malformed PEM in CA bundle: stray end marker {line:?} outside CERTIFICATE block"
                ));
            } else if line.starts_with("-----BEGIN ") {
                return Err(format!(
                    "malformed PEM in CA bundle: unexpected non-CERTIFICATE PEM block {line:?}"
                ));
            } else {
                return Err(
                    "malformed PEM in CA bundle: unexpected non-whitespace data outside CERTIFICATE block"
                        .into(),
                );
            }
        } else if line == PEM_END_CERT {
            if !body_has_bytes {
                return Err("malformed PEM in CA bundle: empty CERTIFICATE block".into());
            }
            in_block = false;
            blocks += 1;
        } else if line == PEM_BEGIN_CERT || line.starts_with("-----BEGIN ") {
            return Err(
                "malformed PEM in CA bundle: consecutive/nested BEGIN marker without matching END"
                    .into(),
            );
        } else if line.starts_with("-----END ") {
            return Err(format!(
                "malformed PEM in CA bundle: mismatched end marker {line:?}"
            ));
        } else {
            if line.is_empty() {
                return Err(
                    "malformed PEM in CA bundle: unexpected blank line inside CERTIFICATE block"
                        .into(),
                );
            }
            for b in line.bytes() {
                if b.is_ascii_alphanumeric() || b == b'+' || b == b'/' {
                    if saw_padding {
                        return Err(
                            "malformed PEM in CA bundle: base64 data after '=' padding".into(),
                        );
                    }
                    body_has_bytes = true;
                } else if b == b'=' {
                    saw_padding = true;
                    body_has_bytes = true;
                } else {
                    return Err(
                        "malformed PEM in CA bundle: invalid base64 character inside CERTIFICATE block"
                            .into(),
                    );
                }
            }
        }
    }

    if in_block {
        return Err("malformed PEM in CA bundle: unclosed CERTIFICATE block".into());
    }
    if blocks == 0 {
        return Err("CA PEM bundle contains zero valid CERTIFICATE blocks".into());
    }
    Ok(blocks)
}

fn add_pem_certs_to_store(roots: &mut RootCertStore, pem: &[u8]) -> Result<usize, String> {
    if pem.is_empty() {
        return Err("CA PEM bundle is empty".into());
    }
    if pem.len() > MAX_CA_PEM_BYTES {
        return Err(format!(
            "CA PEM bundle exceeds maximum size of {MAX_CA_PEM_BYTES} bytes"
        ));
    }
    let expected_blocks = validate_strict_cert_pem(pem)?;
    let mut added = 0usize;
    for item in CertificateDer::pem_slice_iter(pem) {
        let cert = item.map_err(|e| format!("malformed PEM in CA bundle: {e}"))?;
        roots
            .add(cert)
            .map_err(|e| format!("invalid X.509 certificate in CA bundle: {e}"))?;
        added += 1;
    }
    if added == 0 || added != expected_blocks {
        return Err(format!(
            "malformed PEM in CA bundle: expected {expected_blocks} CERTIFICATE block(s), parsed {added}"
        ));
    }
    Ok(added)
}

/// Parse one or more PEM-encoded X.509 certificates into a new [`RootCertStore`].
/// Fails closed if `pem` is empty, exceeds [`MAX_CA_PEM_BYTES`], contains malformed PEM or any
/// invalid DER certificate, or contains zero `CERTIFICATE` blocks.
pub fn load_root_store_from_pem(pem: &[u8]) -> Result<RootCertStore, String> {
    let mut roots = RootCertStore::empty();
    add_pem_certs_to_store(&mut roots, pem)?;
    Ok(roots)
}

/// Read a CA PEM file from disk as a regular file bounded to [`MAX_CA_PEM_BYTES`] (4 MiB).
pub fn read_ca_pem_from_path(path: &Path) -> Result<Vec<u8>, String> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // Avoid blocking on FIFOs/special files before checking `metadata().is_file()`.
        opts.custom_flags(libc::O_NONBLOCK);
    }
    let file = opts
        .open(path)
        .map_err(|e| format!("open CA cert {}: {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("stat CA cert {}: {e}", path.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!(
            "CA cert {} must be a regular file",
            path.display()
        ));
    }
    if meta.len() > MAX_CA_PEM_BYTES as u64 {
        return Err(format!(
            "CA cert {} exceeds maximum size of {MAX_CA_PEM_BYTES} bytes",
            path.display()
        ));
    }
    let mut buf = Vec::with_capacity((meta.len() as usize).min(MAX_CA_PEM_BYTES));
    file.take((MAX_CA_PEM_BYTES as u64) + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("read CA cert {}: {e}", path.display()))?;
    if buf.len() > MAX_CA_PEM_BYTES {
        return Err(format!(
            "CA cert {} exceeds maximum size of {MAX_CA_PEM_BYTES} bytes",
            path.display()
        ));
    }
    if buf.is_empty() {
        return Err(format!("CA cert {} is empty", path.display()));
    }
    Ok(buf)
}

/// Read and parse a CA PEM bundle file (`<= 4 MiB`, regular file) into a [`RootCertStore`].
pub fn load_root_store_from_path(path: &Path) -> Result<RootCertStore, String> {
    let pem = read_ca_pem_from_path(path)?;
    load_root_store_from_pem(&pem)
}

#[cfg(test)]
pub(crate) mod test_certs {
    use super::*;
    use ::aws_lc_rs::rand::SystemRandom;
    use ::aws_lc_rs::signature::{
        ECDSA_P384_SHA384_ASN1_SIGNING, EcdsaKeyPair, KeyPair, ML_DSA_87_SIGNING, PqdsaKeyPair,
    };
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD as B64;
    use rustls_pki_types::{PrivatePkcs8KeyDer, alg_id};
    use std::net::IpAddr;

    pub(crate) struct TestCertBundle {
        pub ca_cert_der: CertificateDer<'static>,
        pub ca_cert_pem: Vec<u8>,
        pub leaf_chain: Vec<CertificateDer<'static>>,
        pub leaf_key_der: PrivateKeyDer<'static>,
    }

    impl TestCertBundle {
        pub(crate) fn root_store(&self) -> RootCertStore {
            let mut store = RootCertStore::empty();
            store.add(self.ca_cert_der.clone()).unwrap();
            store
        }

        pub(crate) fn clone_key(&self) -> PrivateKeyDer<'static> {
            self.leaf_key_der.clone_key()
        }
    }

    fn der_len(len: usize, out: &mut Vec<u8>) {
        if len < 0x80 {
            out.push(len as u8);
        } else if len <= 0xff {
            out.push(0x81);
            out.push(len as u8);
        } else if len <= 0xffff {
            out.push(0x82);
            out.extend_from_slice(&(len as u16).to_be_bytes());
        } else {
            out.push(0x83);
            out.push(((len >> 16) & 0xff) as u8);
            out.push(((len >> 8) & 0xff) as u8);
            out.push((len & 0xff) as u8);
        }
    }

    fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + body.len());
        out.push(tag);
        der_len(body.len(), &mut out);
        out.extend_from_slice(body);
        out
    }

    fn der_seq(parts: &[Vec<u8>]) -> Vec<u8> {
        let mut body = Vec::new();
        for p in parts {
            body.extend_from_slice(p);
        }
        der_tlv(0x30, &body)
    }

    fn der_set(parts: &[Vec<u8>]) -> Vec<u8> {
        let mut body = Vec::new();
        for p in parts {
            body.extend_from_slice(p);
        }
        der_tlv(0x31, &body)
    }

    fn der_bit_string(bytes: &[u8], unused_bits: u8) -> Vec<u8> {
        let mut body = Vec::with_capacity(1 + bytes.len());
        body.push(unused_bits);
        body.extend_from_slice(bytes);
        der_tlv(0x03, &body)
    }

    fn der_integer_u64(val: u64) -> Vec<u8> {
        let raw = val.to_be_bytes();
        let first = raw.iter().position(|&b| b != 0).unwrap_or(raw.len() - 1);
        let slice = &raw[first..];
        let mut body = Vec::with_capacity(slice.len() + 1);
        if slice[0] & 0x80 != 0 {
            body.push(0);
        }
        body.extend_from_slice(slice);
        der_tlv(0x02, &body)
    }

    fn der_cn_name(cn: &str) -> Vec<u8> {
        // OID 2.5.4.3 (commonName)
        let oid = vec![0x06, 0x03, 0x55, 0x04, 0x03];
        let val = der_tlv(0x0c, cn.as_bytes()); // UTF8String
        der_seq(&[der_set(&[der_seq(&[oid, val])])])
    }

    fn der_ext(oid_tlv: &[u8], critical: bool, value_der: &[u8]) -> Vec<u8> {
        let mut parts = vec![oid_tlv.to_vec()];
        if critical {
            parts.push(vec![0x01, 0x01, 0xff]);
        }
        parts.push(der_tlv(0x04, value_der));
        der_seq(&parts)
    }

    #[allow(clippy::too_many_arguments)]
    fn build_x509_v3(
        serial: u64,
        issuer_cn: &str,
        subject_cn: &str,
        is_ca: bool,
        dns_names: &[&str],
        ips: &[IpAddr],
        pk_alg_inner: &[u8],
        pk_bytes: &[u8],
        sig_alg_inner: &[u8],
        sign_fn: impl FnOnce(&[u8]) -> Vec<u8>,
    ) -> CertificateDer<'static> {
        let version = der_tlv(0xa0, &[0x02, 0x01, 0x02]); // v3
        let serial_der = der_integer_u64(serial);
        let sig_alg = der_tlv(0x30, sig_alg_inner);
        let issuer = der_cn_name(issuer_cn);
        // UTCTime valid from 2020-01-01 to 2049-12-31 (RFC 5280).
        let validity = der_seq(&[
            der_tlv(0x17, b"200101000000Z"),
            der_tlv(0x17, b"491231235959Z"),
        ]);
        let subject = der_cn_name(subject_cn);
        let spki = der_seq(&[der_tlv(0x30, pk_alg_inner), der_bit_string(pk_bytes, 0)]);

        let mut exts = Vec::new();
        if is_ca {
            // basicConstraints: cA=TRUE (OID 2.5.29.19)
            let bc = der_seq(&[vec![0x01, 0x01, 0xff]]);
            exts.push(der_ext(&[0x06, 0x03, 0x55, 0x1d, 0x13], true, &bc));
            // keyUsage: keyCertSign | cRLSign (OID 2.5.29.15)
            let ku = der_bit_string(&[0x06], 1);
            exts.push(der_ext(&[0x06, 0x03, 0x55, 0x1d, 0x0f], true, &ku));
        } else {
            // basicConstraints: cA=FALSE
            let bc = der_seq(&[]);
            exts.push(der_ext(&[0x06, 0x03, 0x55, 0x1d, 0x13], true, &bc));
            // keyUsage: digitalSignature
            let ku = der_bit_string(&[0x80], 7);
            exts.push(der_ext(&[0x06, 0x03, 0x55, 0x1d, 0x0f], true, &ku));
            // extKeyUsage: id-kp-serverAuth (1.3.6.1.5.5.7.3.1)
            let eku = der_seq(&[vec![0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01]]);
            exts.push(der_ext(&[0x06, 0x03, 0x55, 0x1d, 0x25], false, &eku));
            // subjectAltName (OID 2.5.29.17)
            let mut san_entries = Vec::new();
            for dns in dns_names {
                san_entries.push(der_tlv(0x82, dns.as_bytes()));
            }
            for ip in ips {
                match ip {
                    IpAddr::V4(v4) => san_entries.push(der_tlv(0x87, &v4.octets())),
                    IpAddr::V6(v6) => san_entries.push(der_tlv(0x87, &v6.octets())),
                }
            }
            let san = der_seq(&san_entries);
            exts.push(der_ext(&[0x06, 0x03, 0x55, 0x1d, 0x11], false, &san));
        }
        let exts_der = der_tlv(0xa3, &der_seq(&exts));

        let tbs = der_seq(&[
            version,
            serial_der,
            sig_alg.clone(),
            issuer,
            validity,
            subject,
            spki,
            exts_der,
        ]);
        let sig = sign_fn(&tbs);
        let cert = der_seq(&[tbs, sig_alg, der_bit_string(&sig, 0)]);
        CertificateDer::from(cert)
    }

    pub(crate) fn encode_cert_pem(der: &[u8]) -> Vec<u8> {
        let b64 = B64.encode(der);
        let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
        for chunk in b64.as_bytes().chunks(64) {
            out.push_str(std::str::from_utf8(chunk).unwrap());
            out.push('\n');
        }
        out.push_str("-----END CERTIFICATE-----\n");
        out.into_bytes()
    }

    fn sign_mldsa87(kp: &PqdsaKeyPair, msg: &[u8]) -> Vec<u8> {
        let mut sig = vec![0u8; kp.algorithm().signature_len()];
        let n = kp.sign(msg, &mut sig).unwrap();
        sig.truncate(n);
        sig
    }

    /// Generate a fresh FIPS 204 `ML-DSA-87` (OID `2.16.840.1.101.3.4.3.19`) CA + server leaf cert
    /// with the given DNS/IP SANs.
    pub(crate) fn generate_ml_dsa_87_bundle(dns_names: &[&str], ips: &[IpAddr]) -> TestCertBundle {
        // Explicit check that alg_id::ML_DSA_87 encodes OID 2.16.840.1.101.3.4.3.19.
        assert_eq!(
            alg_id::ML_DSA_87.as_ref(),
            &[0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13]
        );
        let ca_kp = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).unwrap();
        let leaf_kp = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).unwrap();
        let ca_cert = build_x509_v3(
            1,
            "os-native-test-mldsa87-ca",
            "os-native-test-mldsa87-ca",
            true,
            &[],
            &[],
            alg_id::ML_DSA_87.as_ref(),
            ca_kp.public_key().as_ref(),
            alg_id::ML_DSA_87.as_ref(),
            |tbs| sign_mldsa87(&ca_kp, tbs),
        );
        let leaf_cn = dns_names.first().copied().unwrap_or("localhost");
        let leaf_cert = build_x509_v3(
            2,
            "os-native-test-mldsa87-ca",
            leaf_cn,
            false,
            dns_names,
            ips,
            alg_id::ML_DSA_87.as_ref(),
            leaf_kp.public_key().as_ref(),
            alg_id::ML_DSA_87.as_ref(),
            |tbs| sign_mldsa87(&ca_kp, tbs),
        );
        let pkcs8 = leaf_kp.to_pkcs8v1().unwrap();
        let ca_cert_pem = encode_cert_pem(ca_cert.as_ref());
        TestCertBundle {
            ca_cert_der: ca_cert,
            ca_cert_pem,
            leaf_chain: vec![leaf_cert],
            leaf_key_der: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8.as_ref().to_vec())),
        }
    }

    /// Generate a fresh `ECDSA-P384` (SHA-384) CA + server leaf cert with the given DNS/IP SANs.
    pub(crate) fn generate_ecdsa_p384_bundle(dns_names: &[&str], ips: &[IpAddr]) -> TestCertBundle {
        let rng = SystemRandom::new();
        let ca_pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, &rng).unwrap();
        let ca_kp =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, ca_pkcs8.as_ref()).unwrap();
        let leaf_pkcs8 =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, &rng).unwrap();
        let leaf_kp =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, leaf_pkcs8.as_ref()).unwrap();
        let ca_cert = build_x509_v3(
            1,
            "os-native-test-p384-ca",
            "os-native-test-p384-ca",
            true,
            &[],
            &[],
            alg_id::ECDSA_P384.as_ref(),
            ca_kp.public_key().as_ref(),
            alg_id::ECDSA_SHA384.as_ref(),
            |tbs| ca_kp.sign(&rng, tbs).unwrap().as_ref().to_vec(),
        );
        let leaf_cn = dns_names.first().copied().unwrap_or("localhost");
        let leaf_cert = build_x509_v3(
            2,
            "os-native-test-p384-ca",
            leaf_cn,
            false,
            dns_names,
            ips,
            alg_id::ECDSA_P384.as_ref(),
            leaf_kp.public_key().as_ref(),
            alg_id::ECDSA_SHA384.as_ref(),
            |tbs| ca_kp.sign(&rng, tbs).unwrap().as_ref().to_vec(),
        );
        let ca_cert_pem = encode_cert_pem(ca_cert.as_ref());
        TestCertBundle {
            ca_cert_der: ca_cert,
            ca_cert_pem,
            leaf_chain: vec![leaf_cert],
            leaf_key_der: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                leaf_pkcs8.as_ref().to_vec(),
            )),
        }
    }

    pub(crate) fn loopback_ml_dsa_87_bundle() -> TestCertBundle {
        generate_ml_dsa_87_bundle(
            &["localhost"],
            &[
                IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
            ],
        )
    }
}

#[cfg(test)]
mod tests {
    use super::test_certs::*;
    use super::*;
    use rustls::crypto::SupportedKxGroup;
    use rustls::{CipherSuite, NamedGroup, ProtocolVersion, SupportedCipherSuite};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    fn custom_server_config(
        cipher_suites: Vec<SupportedCipherSuite>,
        kx_groups: Vec<&'static dyn SupportedKxGroup>,
        bundle: &TestCertBundle,
    ) -> Arc<ServerConfig> {
        let base = aws_lc_rs::default_provider();
        let provider = CryptoProvider {
            cipher_suites,
            kx_groups,
            signature_verification_algorithms: base.signature_verification_algorithms,
            secure_random: base.secure_random,
            key_provider: base.key_provider,
        };
        let cfg = ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(bundle.leaf_chain.clone(), bundle.clone_key())
            .unwrap();
        Arc::new(cfg)
    }

    async fn loopback_handshake(
        server_cfg: Arc<ServerConfig>,
        client_cfg: Arc<ClientConfig>,
        sni: &str,
    ) -> Result<(ProtocolVersion, CipherSuite, NamedGroup), String> {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let acceptor = TlsAcceptor::from(server_cfg);
        let srv = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            if let Ok(mut tls) = acceptor.accept(sock).await {
                let mut buf = [0u8; 4];
                if tls.read_exact(&mut buf).await.is_ok() {
                    let _ = tls.write_all(&buf).await;
                    let _ = tls.shutdown().await;
                }
            }
        });

        let sock = TcpStream::connect(addr).await.unwrap();
        let server_name = parse_server_name(sni)?;
        let connector = TlsConnector::from(client_cfg);
        let res = match connector.connect(server_name, sock).await {
            Ok(mut tls) => {
                let (_, conn) = tls.get_ref();
                let ver = conn.protocol_version().expect("protocol_version");
                let suite = conn.negotiated_cipher_suite().expect("cipher_suite").suite();
                let kx = conn
                    .negotiated_key_exchange_group()
                    .expect("kx_group")
                    .name();
                tls.write_all(b"ping").await.map_err(|e| e.to_string())?;
                tls.flush().await.map_err(|e| e.to_string())?;
                let mut pong = [0u8; 4];
                tls.read_exact(&mut pong).await.map_err(|e| e.to_string())?;
                assert_eq!(&pong, b"ping");
                let _ = tls.shutdown().await;
                Ok((ver, suite, kx))
            }
            Err(e) => Err(e.to_string()),
        };
        let _ = srv.await;
        res
    }

    #[tokio::test]
    async fn os_strict_positive_ml_dsa_87_and_mlkem1024_aes256() {
        let bundle = loopback_ml_dsa_87_bundle();
        let server_cfg = os_strict_server_config(bundle.leaf_chain.clone(), bundle.clone_key())
            .expect("os_strict server config");
        let client_cfg = os_strict_tls_config_from_pem(&bundle.ca_cert_pem)
            .expect("os_strict client config from pem");

        // Verify both DNS SNI (with trailing dot normalized) and IPv4 SAN.
        for sni in ["localhost", "localhost.", "127.0.0.1"] {
            let (ver, suite, kx) =
                loopback_handshake(Arc::clone(&server_cfg), Arc::clone(&client_cfg), sni)
                    .await
                    .expect("os_strict handshake must succeed");
            assert_eq!(ver, ProtocolVersion::TLSv1_3);
            assert_eq!(suite, CipherSuite::TLS13_AES_256_GCM_SHA384);
            assert_eq!(kx, NamedGroup::MLKEM1024);
        }

        // Also test via `build_client_config(&TlsProfile::OsStrict { .. })`.
        let via_profile = build_client_config(&TlsProfile::OsStrict {
            roots: Arc::new(bundle.root_store()),
        })
        .unwrap();
        let (ver, suite, kx) = loopback_handshake(server_cfg, via_profile, "localhost")
            .await
            .unwrap();
        assert_eq!(ver, ProtocolVersion::TLSv1_3);
        assert_eq!(suite, CipherSuite::TLS13_AES_256_GCM_SHA384);
        assert_eq!(kx, NamedGroup::MLKEM1024);
    }

    #[tokio::test]
    async fn os_strict_rejects_all_downgrades_classical_and_untrusted_peers() {
        let mldsa = loopback_ml_dsa_87_bundle();
        let other_mldsa = loopback_ml_dsa_87_bundle();
        let ecdsa = generate_ecdsa_p384_bundle(
            &["localhost"],
            &[IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)],
        );

        let strict_client = os_strict_tls_config(mldsa.root_store()).unwrap();

        // 1. TLS13_AES_128_GCM_SHA256-only server -> REJECTED!
        let srv_aes128 = custom_server_config(
            vec![aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256],
            vec![aws_lc_rs::kx_group::MLKEM1024],
            &mldsa,
        );
        assert!(
            loopback_handshake(srv_aes128, Arc::clone(&strict_client), "localhost")
                .await
                .is_err(),
            "os_strict must reject AES-128-only server"
        );

        // 2. X25519-only server -> REJECTED!
        let srv_x25519 = custom_server_config(
            vec![aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384],
            vec![aws_lc_rs::kx_group::X25519],
            &mldsa,
        );
        assert!(
            loopback_handshake(srv_x25519, Arc::clone(&strict_client), "localhost")
                .await
                .is_err(),
            "os_strict must reject X25519-only server"
        );

        // 3. X25519MLKEM768-only server -> REJECTED!
        let srv_hybrid = custom_server_config(
            vec![aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384],
            vec![aws_lc_rs::kx_group::X25519MLKEM768],
            &mldsa,
        );
        assert!(
            loopback_handshake(srv_hybrid, Arc::clone(&strict_client), "localhost")
                .await
                .is_err(),
            "os_strict must reject X25519MLKEM768-only server"
        );

        // 4. SECP384R1-only server -> REJECTED!
        let srv_p384 = custom_server_config(
            vec![aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384],
            vec![aws_lc_rs::kx_group::SECP384R1],
            &mldsa,
        );
        assert!(
            loopback_handshake(srv_p384, Arc::clone(&strict_client), "localhost")
                .await
                .is_err(),
            "os_strict must reject SECP384R1-only server"
        );

        // 5. ECDSA-P384 certificate server (even pinned in `roots`!) -> REJECTED!
        let srv_ecdsa = custom_server_config(
            vec![aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384],
            vec![aws_lc_rs::kx_group::MLKEM1024],
            &ecdsa,
        );
        let strict_pinning_ecdsa = os_strict_tls_config(ecdsa.root_store()).unwrap();
        assert!(
            loopback_handshake(srv_ecdsa, strict_pinning_ecdsa, "localhost")
                .await
                .is_err(),
            "os_strict must reject ECDSA-P384 certificate even when pinned in RootCertStore"
        );

        // 6. Empty RootCertStore -> REJECTED!
        assert!(os_strict_tls_config(RootCertStore::empty()).is_err());

        // 7. Untrusted ML-DSA-87 cert -> REJECTED!
        let srv_untrusted =
            os_strict_server_config(other_mldsa.leaf_chain.clone(), other_mldsa.clone_key())
                .unwrap();
        assert!(
            loopback_handshake(srv_untrusted, strict_client, "localhost")
                .await
                .is_err(),
            "os_strict must reject untrusted ML-DSA-87 cert"
        );

        // 8. os_strict_server_config rejects ECDSA-P384 signing key and empty cert chain!
        assert!(os_strict_server_config(ecdsa.leaf_chain.clone(), ecdsa.clone_key()).is_err());
        assert!(os_strict_server_config(Vec::new(), mldsa.clone_key()).is_err());
    }

    #[tokio::test]
    async fn third_party_exact_preference_order_fallbacks_and_x25519_rejection() {
        let provider = third_party_crypto_provider();
        let kx_names: Vec<NamedGroup> = provider.kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(
            kx_names,
            vec![
                NamedGroup::MLKEM1024,
                NamedGroup::X25519MLKEM768,
                NamedGroup::secp384r1,
            ]
        );
        let suite_names: Vec<CipherSuite> =
            provider.cipher_suites.iter().map(|s| s.suite()).collect();
        assert_eq!(
            suite_names,
            vec![
                CipherSuite::TLS13_AES_256_GCM_SHA384,
                CipherSuite::TLS13_AES_128_GCM_SHA256,
            ]
        );

        let mldsa = loopback_ml_dsa_87_bundle();
        let ecdsa = generate_ecdsa_p384_bundle(
            &["localhost"],
            &[IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)],
        );
        let client_mldsa = third_party_tls_config(Some(&mldsa.ca_cert_pem)).unwrap();
        let client_ecdsa = third_party_tls_config_with_roots(ecdsa.root_store()).unwrap();

        // Preferred: MLKEM1024 + TLS13_AES_256_GCM_SHA384.
        let srv_pref = custom_server_config(
            vec![
                aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384,
                aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256,
            ],
            vec![
                aws_lc_rs::kx_group::MLKEM1024,
                aws_lc_rs::kx_group::X25519MLKEM768,
                aws_lc_rs::kx_group::SECP384R1,
            ],
            &mldsa,
        );
        let (ver, suite, kx) =
            loopback_handshake(srv_pref, Arc::clone(&client_mldsa), "localhost")
                .await
                .unwrap();
        assert_eq!(ver, ProtocolVersion::TLSv1_3);
        assert_eq!(suite, CipherSuite::TLS13_AES_256_GCM_SHA384);
        assert_eq!(kx, NamedGroup::MLKEM1024);

        // Fallback to X25519MLKEM768.
        let srv_hybrid = custom_server_config(
            vec![aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384],
            vec![aws_lc_rs::kx_group::X25519MLKEM768],
            &mldsa,
        );
        let (_, suite, kx) =
            loopback_handshake(srv_hybrid, Arc::clone(&client_mldsa), "localhost")
                .await
                .unwrap();
        assert_eq!(suite, CipherSuite::TLS13_AES_256_GCM_SHA384);
        assert_eq!(kx, NamedGroup::X25519MLKEM768);

        // Fallback to SECP384R1 + AES_128 with ECDSA-P384 Web PKI cert.
        let srv_p384_aes128 = custom_server_config(
            vec![aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256],
            vec![aws_lc_rs::kx_group::SECP384R1],
            &ecdsa,
        );
        let (_, suite, kx) =
            loopback_handshake(srv_p384_aes128, Arc::clone(&client_ecdsa), "localhost")
                .await
                .unwrap();
        assert_eq!(suite, CipherSuite::TLS13_AES_128_GCM_SHA256);
        assert_eq!(kx, NamedGroup::secp384r1);

        // Rejects classical X25519-only peer!
        let srv_x25519 = custom_server_config(
            vec![aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384],
            vec![aws_lc_rs::kx_group::X25519],
            &ecdsa,
        );
        assert!(
            loopback_handshake(srv_x25519, client_ecdsa, "localhost")
                .await
                .is_err(),
            "third_party must reject X25519-only peer"
        );

        // Default cached third-party config returns same Arc pointer on repeat calls.
        let a = default_third_party_tls_config().unwrap();
        let b = default_third_party_tls_config().unwrap();
        assert!(Arc::ptr_eq(&a, &b));
    }

    #[test]
    fn pem_loading_server_name_and_cli_parsing_fail_closed() {
        assert!(third_party_tls_config(Some(b"")).is_err());
        assert!(third_party_tls_config(Some(b"not a pem block")).is_err());
        assert!(
            third_party_tls_config(Some(
                b"-----BEGIN CERTIFICATE-----\n!!!bad!!!\n-----END CERTIFICATE-----\n"
            ))
            .is_err()
        );
        assert!(
            third_party_tls_config(Some(
                b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
            ))
            .is_err()
        );
        assert!(third_party_tls_config_with_roots(RootCertStore::empty()).is_err());

        // ServerName parsing: IPv4, bracketed/unbracketed IPv6, DNS with trailing dot.
        assert!(matches!(
            parse_server_name("127.0.0.1").unwrap(),
            ServerName::IpAddress(_)
        ));
        assert!(matches!(
            parse_server_name("::1").unwrap(),
            ServerName::IpAddress(_)
        ));
        assert!(matches!(
            parse_server_name("[::1]").unwrap(),
            ServerName::IpAddress(_)
        ));
        assert_eq!(
            parse_server_name("example.com.").unwrap(),
            parse_server_name("example.com").unwrap()
        );
        for bad in ["", " ", "bad\r\nhost", "[::1", "::1]", "[127.0.0.1]", "127.0.0.1.", "fe80::1%eth0", "example..com", "example.com..", "."] {
            assert!(parse_server_name(bad).is_err(), "must reject {bad:?}");
        }

        // Bounded file read (> 4 MiB rejected, directory rejected) & CLI flag validation.
        let dir = std::env::temp_dir().join(crate::dev_backend::new_uuid_v4());
        std::fs::create_dir(&dir).unwrap();
        assert!(load_root_store_from_path(&dir).is_err());
        let big = dir.join("big.pem");
        std::fs::write(&big, vec![b'A'; MAX_CA_PEM_BYTES + 1]).unwrap();
        assert!(load_root_store_from_path(&big).is_err());

        let mldsa = loopback_ml_dsa_87_bundle();
        let ca_path = dir.join("ca.pem");
        std::fs::write(&ca_path, &mldsa.ca_cert_pem).unwrap();

        assert!(parse_cli_tls_config(None, None).unwrap().is_none());
        assert!(parse_cli_tls_config(Some("os-strict"), None).is_err());
        assert!(parse_cli_tls_config(Some("strict"), None).is_err());
        assert!(parse_cli_tls_config(Some("bogus"), None).is_err());
        assert!(parse_cli_tls_config(Some("os-strict"), Some(&ca_path)).unwrap().is_some());
        assert!(parse_cli_tls_config(Some("third-party"), None).unwrap().is_some());
        assert!(parse_cli_tls_config(Some("third-party"), Some(&ca_path)).unwrap().is_some());
        assert!(parse_cli_tls_config(None, Some(&ca_path)).unwrap().is_some());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn strict_pem_rejects_duplicate_begin_unclosed_stray_end_and_garbage() {
        let mldsa = loopback_ml_dsa_87_bundle();
        let valid_str = std::str::from_utf8(&mldsa.ca_cert_pem).unwrap();

        // Consecutive duplicate BEGIN markers followed by one valid body and one END marker.
        let dup_begin = format!("-----BEGIN CERTIFICATE-----\n{valid_str}");
        assert!(
            load_root_store_from_pem(dup_begin.as_bytes()).is_err(),
            "must reject consecutive BEGIN CERTIFICATE markers"
        );

        // Unclosed trailing BEGIN marker.
        let unclosed = format!("{valid_str}-----BEGIN CERTIFICATE-----\n");
        assert!(load_root_store_from_pem(unclosed.as_bytes()).is_err());

        // Stray END marker before and after valid cert.
        let stray_before = format!("-----END CERTIFICATE-----\n{valid_str}");
        let stray_after = format!("{valid_str}-----END CERTIFICATE-----\n");
        assert!(load_root_store_from_pem(stray_before.as_bytes()).is_err());
        assert!(load_root_store_from_pem(stray_after.as_bytes()).is_err());

        // Unexpected non-CERTIFICATE PEM block.
        let non_cert = format!(
            "{valid_str}-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"
        );
        assert!(load_root_store_from_pem(non_cert.as_bytes()).is_err());

        // Mismatched END marker.
        let mismatched_end = valid_str.replace(
            "-----END CERTIFICATE-----",
            "-----END PRIVATE KEY-----",
        );
        assert!(load_root_store_from_pem(mismatched_end.as_bytes()).is_err());

        // Leading and trailing non-whitespace garbage.
        let leading_garbage = format!("comment garbage\n{valid_str}");
        let trailing_garbage = format!("{valid_str}trailing garbage\n");
        assert!(load_root_store_from_pem(leading_garbage.as_bytes()).is_err());
        assert!(load_root_store_from_pem(trailing_garbage.as_bytes()).is_err());

        // Empty CERTIFICATE block and blank line inside block.
        assert!(
            load_root_store_from_pem(b"-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n")
                .is_err()
        );
        let blank_inside = valid_str.replacen(
            "-----BEGIN CERTIFICATE-----\n",
            "-----BEGIN CERTIFICATE-----\n\n",
            1,
        );
        assert!(load_root_store_from_pem(blank_inside.as_bytes()).is_err());

        // Trailing data on BEGIN/END line and non-ASCII bytes.
        let bad_begin = valid_str.replacen(
            "-----BEGIN CERTIFICATE-----",
            "-----BEGIN CERTIFICATE-----extra",
            1,
        );
        assert!(load_root_store_from_pem(bad_begin.as_bytes()).is_err());
        let non_ascii = format!("{valid_str}\u{00e9}\n");
        assert!(load_root_store_from_pem(non_ascii.as_bytes()).is_err());

        // Positive case: multi-cert bundle with CRLF line endings and blank lines between blocks.
        let other = loopback_ml_dsa_87_bundle();
        let other_str = std::str::from_utf8(&other.ca_cert_pem).unwrap();
        let multi_crlf = format!("\r\n{valid_str}\r\n  \t \r\n{other_str}")
            .replace("\r\n", "\n")
            .replace('\n', "\r\n");
        let store = load_root_store_from_pem(multi_crlf.as_bytes())
            .expect("valid CRLF multi-cert bundle must load");
        assert_eq!(store.len(), 2);
    }
}
