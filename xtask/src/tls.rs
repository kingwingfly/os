//! Native TLS 1.3 configuration profiles for `xtask` (CNSA 2.0 / Pure-PQC Wave F).
//!
//! Two explicit TLS 1.3-only profiles are provided (TLS 1.2 is compiled out and never offered):
//! - [`TlsProfile::OsStrict`]: pure-PQC CNSA 2.0 mode for OS-controlled endpoints with a pinned
//!   private trust anchor (`TLS13_AES_256_GCM_SHA384`, `MLKEM1024`, `ML_DSA_87` only).
//! - [`TlsProfile::ThirdParty`]: public Web PKI interoperability mode preferring pure-PQC then
//!   hybrid then CNSA-aligned classical key exchange (`[MLKEM1024, X25519MLKEM768, SECP384R1]`)
//!   and `[TLS13_AES_256_GCM_SHA384, TLS13_AES_128_GCM_SHA256]` against `webpki-roots` plus an
//!   optional extra CA PEM bundle.

use rustls::crypto::aws_lc_rs;
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::{ClientConfig, RootCertStore, SignatureScheme};
use rustls_pki_types::pem::PemObject as _;
use rustls_pki_types::{CertificateDer, DnsName, ServerName};
use std::fmt;
use std::fs::OpenOptions;
use std::io::Read as _;
use std::net::{IpAddr, Ipv6Addr};
use std::path::Path;
use std::str::FromStr;
use std::sync::Arc;

/// Maximum size accepted for a CA PEM bundle (4 MiB).
pub const MAX_CA_PEM_BYTES: usize = 4 * 1024 * 1024;

/// Signature verification algorithms permitted in [`TlsProfile::OsStrict`]: pure FIPS 204
/// `ML-DSA-87` only.
static OS_STRICT_SIG_ALGS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[webpki::aws_lc_rs::ML_DSA_87],
    mapping: &[(SignatureScheme::ML_DSA_87, &[webpki::aws_lc_rs::ML_DSA_87])],
};

/// Native TLS 1.3 policy profile selected by `--tls-profile`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum TlsProfile {
    /// Pure-PQC CNSA 2.0 strict profile (`MLKEM1024` + `ML_DSA_87` + `AES_256_GCM_SHA384`).
    /// Requires an explicit pinned `--ca-cert`.
    OsStrict,
    /// Public Web PKI interop profile (`[MLKEM1024, X25519MLKEM768, SECP384R1]` +
    /// `[AES_256_GCM_SHA384, AES_128_GCM_SHA256]`) using `webpki-roots` (+ optional `--ca-cert`).
    #[default]
    ThirdParty,
}

impl TlsProfile {
    /// Parse a CLI `--tls-profile` value (`"os-strict"` / `"strict"` or `"third-party"`).
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim() {
            "os-strict" | "strict" => Ok(Self::OsStrict),
            "third-party" => Ok(Self::ThirdParty),
            other => Err(format!(
                "invalid --tls-profile '{other}' (expected 'os-strict' or 'third-party')"
            )),
        }
    }

    #[allow(dead_code)]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OsStrict => "os-strict",
            Self::ThirdParty => "third-party",
        }
    }
}

impl FromStr for TlsProfile {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl fmt::Display for TlsProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

fn os_strict_crypto_provider() -> CryptoProvider {
    let base = aws_lc_rs::default_provider();
    CryptoProvider {
        cipher_suites: vec![aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384],
        kx_groups: vec![aws_lc_rs::kx_group::MLKEM1024],
        signature_verification_algorithms: OS_STRICT_SIG_ALGS,
        secure_random: base.secure_random,
        key_provider: base.key_provider,
    }
}

fn third_party_crypto_provider() -> CryptoProvider {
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

/// Build the pure-PQC CNSA 2.0 TLS 1.3 client configuration against explicit `roots`.
///
/// Fails closed if `roots` is empty.
pub fn os_strict_tls_config(roots: RootCertStore) -> Result<Arc<ClientConfig>, String> {
    if roots.is_empty() {
        return Err("os-strict TLS config requires at least one pinned root certificate".into());
    }
    let provider = Arc::new(os_strict_crypto_provider());
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("failed to configure TLS 1.3 os-strict protocol version: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

/// Build the pure-PQC CNSA 2.0 TLS 1.3 client configuration from a PEM-encoded CA bundle.
#[allow(dead_code)]
pub fn os_strict_tls_config_from_pem(pem: &[u8]) -> Result<Arc<ClientConfig>, String> {
    let roots = load_root_store_from_pem(pem)?;
    os_strict_tls_config(roots)
}

/// Build the pure-PQC CNSA 2.0 TLS 1.3 server configuration for loopback tests.
#[cfg(test)]
pub fn os_strict_server_config(
    cert_chain: Vec<CertificateDer<'static>>,
    key: rustls_pki_types::PrivateKeyDer<'static>,
) -> Result<Arc<rustls::ServerConfig>, String> {
    if cert_chain.is_empty() {
        return Err("os-strict TLS server config requires a non-empty certificate chain".into());
    }
    let provider = Arc::new(os_strict_crypto_provider());
    let signing_key = provider
        .key_provider
        .load_private_key(key.clone_key())
        .map_err(|e| format!("failed to load os-strict server private key: {e}"))?;
    if signing_key
        .choose_scheme(&[SignatureScheme::ML_DSA_87])
        .is_none()
    {
        return Err("os-strict TLS server config requires an ML-DSA-87 private key".into());
    }
    let cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("failed to configure TLS 1.3 os-strict server version: {e}"))?
        .with_no_client_auth()
        .with_single_cert(cert_chain, key)
        .map_err(|e| format!("failed to install os-strict server certificate: {e}"))?;
    Ok(Arc::new(cfg))
}

/// Build the third-party TLS 1.3 client configuration using explicit `roots`.
///
/// Fails closed if `roots` is empty.
pub fn third_party_tls_config_with_roots(roots: RootCertStore) -> Result<Arc<ClientConfig>, String> {
    if roots.is_empty() {
        return Err("third-party TLS config requires at least one root certificate".into());
    }
    let provider = Arc::new(third_party_crypto_provider());
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("failed to configure TLS 1.3 third-party protocol version: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

/// Build the third-party TLS 1.3 client configuration using `webpki-roots` plus an optional
/// extra PEM-encoded CA bundle.
///
/// Fails closed if `extra_ca_pem` is `Some(pem)` and contains malformed PEM, any invalid DER
/// certificate, exceeds [`MAX_CA_PEM_BYTES`], or yields zero certificates.
pub fn third_party_tls_config(extra_ca_pem: Option<&[u8]>) -> Result<Arc<ClientConfig>, String> {
    let mut roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(pem) = extra_ca_pem {
        append_pem_certs(&mut roots, pem)?;
    }
    third_party_tls_config_with_roots(roots)
}

/// Build a [`ClientConfig`] for a CLI [`TlsProfile`] and optional `--ca-cert` file path.
///
/// Fails closed when `profile == TlsProfile::OsStrict` without `ca_cert_path`.
pub fn client_config_for_profile(
    profile: TlsProfile,
    ca_cert_path: Option<&Path>,
) -> Result<Arc<ClientConfig>, String> {
    match profile {
        TlsProfile::OsStrict => {
            let path = ca_cert_path.ok_or_else(|| {
                "--tls-profile os-strict requires --ca-cert <path> (pinned ML-DSA-87 trust anchor)"
                    .to_string()
            })?;
            let roots = load_root_store_from_path(path)?;
            os_strict_tls_config(roots)
        }
        TlsProfile::ThirdParty => match ca_cert_path {
            Some(path) => {
                let pem = read_bounded_pem_file(path)?;
                third_party_tls_config(Some(&pem))
            }
            None => third_party_tls_config(None),
        },
    }
}

/// Parse a host string into a TLS [`ServerName`] for SNI and certificate verification.
///
/// Supports IPv4 literals, bracketed and unbracketed IPv6 literals, and DNS hostnames
/// (stripping at most one trailing `.`). Rejects empty hosts, control characters, whitespace,
/// malformed brackets, and bracketed non-IPv6 values.
pub fn parse_server_name(host: &str) -> Result<ServerName<'static>, String> {
    if host.is_empty() {
        return Err("TLS server name must not be empty".into());
    }
    if host.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(format!(
            "TLS server name contains whitespace or control characters: {host:?}"
        ));
    }
    if host.starts_with('[') || host.ends_with(']') {
        let inner = host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .ok_or_else(|| format!("malformed bracketed IPv6 host: {host:?}"))?;
        let v6: Ipv6Addr = inner
            .parse()
            .map_err(|_| format!("invalid bracketed IPv6 address: {host:?}"))?;
        return Ok(ServerName::IpAddress(IpAddr::V6(v6).into()));
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(ServerName::IpAddress(ip.into()));
    }
    let normalized = host.strip_suffix('.').unwrap_or(host);
    if normalized.is_empty() || normalized.ends_with('.') {
        return Err(format!("invalid TLS server name: {host:?}"));
    }
    DnsName::try_from(normalized.to_string())
        .map(ServerName::DnsName)
        .map_err(|e| format!("invalid TLS DNS server name {host:?}: {e}"))
}

/// Parse one or more X.509 certificates from a PEM bundle into a new [`RootCertStore`].
///
/// Fails closed if `pem` exceeds [`MAX_CA_PEM_BYTES`], is malformed PEM, contains any invalid
/// certificate DER, or yields zero certificates.
pub fn load_root_store_from_pem(pem: &[u8]) -> Result<RootCertStore, String> {
    let mut roots = RootCertStore::empty();
    append_pem_certs(&mut roots, pem)?;
    Ok(roots)
}

/// Read a PEM-encoded CA bundle from `path` (bounded to [`MAX_CA_PEM_BYTES`], 4 MiB) into a
/// [`RootCertStore`].
pub fn load_root_store_from_path(path: &Path) -> Result<RootCertStore, String> {
    let pem = read_bounded_pem_file(path)?;
    load_root_store_from_pem(&pem)
        .map_err(|e| format!("failed to parse CA cert bundle '{}': {e}", path.display()))
}

const PEM_BEGIN_CERT: &str = "-----BEGIN CERTIFICATE-----";
const PEM_END_CERT: &str = "-----END CERTIFICATE-----";

#[cfg(unix)]
const UNIX_O_NONBLOCK: i32 = {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        0x0004
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "mips",
            target_arch = "mips32r6",
            target_arch = "mips64",
            target_arch = "mips64r6"
        )
    ))]
    {
        0x0080
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "sparc", target_arch = "sparc64")
    ))]
    {
        0x4000
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        not(any(
            target_arch = "mips",
            target_arch = "mips32r6",
            target_arch = "mips64",
            target_arch = "mips64r6",
            target_arch = "sparc",
            target_arch = "sparc64"
        ))
    ))]
    {
        0o4000
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux",
        target_os = "android"
    )))]
    {
        0x0080
    }
};

fn read_bounded_pem_file(path: &Path) -> Result<Vec<u8>, String> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        // Avoid blocking on FIFOs/special files before checking `metadata().is_file()`.
        opts.custom_flags(UNIX_O_NONBLOCK);
    }
    let file = opts
        .open(path)
        .map_err(|e| format!("failed to open CA cert file '{}': {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("failed to stat CA cert file '{}': {e}", path.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!(
            "CA cert path '{}' must be a regular file",
            path.display()
        ));
    }
    if meta.len() > MAX_CA_PEM_BYTES as u64 {
        return Err(format!(
            "CA cert file '{}' ({} bytes) exceeds maximum allowed size ({} bytes)",
            path.display(),
            meta.len(),
            MAX_CA_PEM_BYTES
        ));
    }
    let mut buf = Vec::with_capacity(meta.len() as usize);
    file.take((MAX_CA_PEM_BYTES as u64) + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed to read CA cert file '{}': {e}", path.display()))?;
    if buf.len() > MAX_CA_PEM_BYTES {
        return Err(format!(
            "CA cert file '{}' exceeds maximum allowed size ({} bytes)",
            path.display(),
            MAX_CA_PEM_BYTES
        ));
    }
    Ok(buf)
}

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
        return Err("CA PEM bundle contains no valid certificates".into());
    }
    Ok(blocks)
}

fn append_pem_certs(roots: &mut RootCertStore, pem: &[u8]) -> Result<usize, String> {
    if pem.is_empty() {
        return Err("CA PEM bundle is empty".into());
    }
    if pem.len() > MAX_CA_PEM_BYTES {
        return Err(format!(
            "CA PEM bundle ({} bytes) exceeds maximum allowed size ({} bytes)",
            pem.len(),
            MAX_CA_PEM_BYTES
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

#[cfg(test)]
pub mod test_certs {
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{
        ECDSA_P384_SHA384_ASN1_SIGNING, EcdsaKeyPair, KeyPair as _, ML_DSA_87_SIGNING, PqdsaKeyPair,
    };
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, alg_id};
    use std::net::IpAddr;

    /// FIPS 204 `id-ml-dsa-87` (`2.16.840.1.101.3.4.3.19`) AlgorithmIdentifier body (no NULL).
    pub const ML_DSA_87_OID_TLV: &[u8] = &[
        0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13,
    ];

    pub struct TestCertBundle {
        pub cert_der: CertificateDer<'static>,
        pub cert_pem: Vec<u8>,
        pub key_der: PrivateKeyDer<'static>,
    }

    pub fn generate_mldsa87_self_signed(
        common_name: &str,
        dns_names: &[&str],
        ips: &[IpAddr],
    ) -> TestCertBundle {
        let key_pair = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).expect("ML-DSA-87 keygen");
        let pkcs8 = key_pair.to_pkcs8v1().expect("ML-DSA-87 PKCS#8 export");
        let tbs = build_tbs_cert(
            common_name,
            ML_DSA_87_OID_TLV,
            ML_DSA_87_OID_TLV,
            key_pair.public_key().as_ref(),
            dns_names,
            ips,
        );
        let mut sig = vec![0u8; ML_DSA_87_SIGNING.signature_len()];
        let sig_len = key_pair.sign(&tbs, &mut sig).expect("ML-DSA-87 TBS sign");
        sig.truncate(sig_len);
        let der = wrap_signed_cert(&tbs, ML_DSA_87_OID_TLV, &sig);
        let cert_pem = encode_cert_pem(&der);
        TestCertBundle {
            cert_der: CertificateDer::from(der),
            cert_pem,
            key_der: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8.as_ref().to_vec())),
        }
    }

    pub fn generate_ecdsa_p384_self_signed(
        common_name: &str,
        dns_names: &[&str],
        ips: &[IpAddr],
    ) -> TestCertBundle {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, &rng)
            .expect("ECDSA-P384 keygen");
        let key_pair =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, pkcs8.as_ref())
                .expect("ECDSA-P384 parse");
        let tbs = build_tbs_cert(
            common_name,
            alg_id::ECDSA_SHA384.as_ref(),
            alg_id::ECDSA_P384.as_ref(),
            key_pair.public_key().as_ref(),
            dns_names,
            ips,
        );
        let sig = key_pair.sign(&rng, &tbs).expect("ECDSA-P384 TBS sign");
        let der = wrap_signed_cert(&tbs, alg_id::ECDSA_SHA384.as_ref(), sig.as_ref());
        let cert_pem = encode_cert_pem(&der);
        TestCertBundle {
            cert_der: CertificateDer::from(der),
            cert_pem,
            key_der: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8.as_ref().to_vec())),
        }
    }

    fn encode_cert_pem(der: &[u8]) -> Vec<u8> {
        let b64 = STANDARD.encode(der);
        let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
        for chunk in b64.as_bytes().chunks(64) {
            pem.push_str(std::str::from_utf8(chunk).expect("ascii base64"));
            pem.push('\n');
        }
        pem.push_str("-----END CERTIFICATE-----\n");
        pem.into_bytes()
    }

    fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(body.len() + 5);
        out.push(tag);
        let len = body.len();
        if len < 0x80 {
            out.push(len as u8);
        } else if len <= 0xff {
            out.push(0x81);
            out.push(len as u8);
        } else if len <= 0xffff {
            out.push(0x82);
            out.push((len >> 8) as u8);
            out.push(len as u8);
        } else {
            out.push(0x83);
            out.push((len >> 16) as u8);
            out.push((len >> 8) as u8);
            out.push(len as u8);
        }
        out.extend_from_slice(body);
        out
    }

    fn der_seq(parts: &[&[u8]]) -> Vec<u8> {
        let total: usize = parts.iter().map(|p| p.len()).sum();
        let mut body = Vec::with_capacity(total);
        for part in parts {
            body.extend_from_slice(part);
        }
        der_tlv(0x30, &body)
    }

    fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
        let mut body = Vec::with_capacity(bytes.len() + 1);
        body.push(0x00);
        body.extend_from_slice(bytes);
        der_tlv(0x03, &body)
    }

    fn der_name_cn(cn: &str) -> Vec<u8> {
        // OID 2.5.4.3 (commonName)
        let oid_cn = der_tlv(0x06, &[0x55, 0x04, 0x03]);
        let val = der_tlv(0x0c, cn.as_bytes());
        let atv = der_seq(&[&oid_cn, &val]);
        let rdn = der_tlv(0x31, &atv);
        der_seq(&[&rdn])
    }

    fn build_san_extension(dns_names: &[&str], ips: &[IpAddr]) -> Vec<u8> {
        let mut general_names = Vec::new();
        for dns in dns_names {
            general_names.extend_from_slice(&der_tlv(0x82, dns.as_bytes()));
        }
        for ip in ips {
            match ip {
                IpAddr::V4(v4) => general_names.extend_from_slice(&der_tlv(0x87, &v4.octets())),
                IpAddr::V6(v6) => general_names.extend_from_slice(&der_tlv(0x87, &v6.octets())),
            }
        }
        let san_seq = der_tlv(0x30, &general_names);
        // OID 2.5.29.17 (subjectAltName)
        let oid_san = der_tlv(0x06, &[0x55, 0x1d, 0x11]);
        let ext_val = der_tlv(0x04, &san_seq);
        der_seq(&[&oid_san, &ext_val])
    }

    fn build_eku_server_auth_extension() -> Vec<u8> {
        // OID 2.5.29.37 (extKeyUsage) -> { id-kp-serverAuth (1.3.6.1.5.5.7.3.1) }
        let oid_eku = der_tlv(0x06, &[0x55, 0x1d, 0x25]);
        let oid_server_auth = der_tlv(0x06, &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01]);
        let eku_seq = der_seq(&[&oid_server_auth]);
        let ext_val = der_tlv(0x04, &eku_seq);
        der_seq(&[&oid_eku, &ext_val])
    }

    fn build_key_usage_digital_sig_extension() -> Vec<u8> {
        // OID 2.5.29.15 (keyUsage), critical = TRUE, BIT STRING digitalSignature (bit 0)
        let oid_ku = der_tlv(0x06, &[0x55, 0x1d, 0x0f]);
        let critical = [0x01, 0x01, 0xff];
        let ku_bits = [0x03, 0x02, 0x07, 0x80];
        let ext_val = der_tlv(0x04, &ku_bits);
        der_seq(&[&oid_ku, &critical, &ext_val])
    }

    fn build_tbs_cert(
        common_name: &str,
        sig_alg_id_body: &[u8],
        pub_alg_id_body: &[u8],
        raw_public_key: &[u8],
        dns_names: &[&str],
        ips: &[IpAddr],
    ) -> Vec<u8> {
        // version [0] EXPLICIT INTEGER 2 (X.509 v3)
        let v3_int = der_tlv(0x02, &[0x02]);
        let version = der_tlv(0xa0, &v3_int);
        // serialNumber INTEGER 1
        let serial = der_tlv(0x02, &[0x01]);
        let sig_alg = der_tlv(0x30, sig_alg_id_body);
        let name = der_name_cn(common_name);
        // UTCTime validity 2025-01-01..2049-12-31
        let not_before = der_tlv(0x17, b"250101000000Z");
        let not_after = der_tlv(0x17, b"491231235959Z");
        let validity = der_seq(&[&not_before, &not_after]);
        let spki_alg = der_tlv(0x30, pub_alg_id_body);
        let spki_bits = der_bit_string(raw_public_key);
        let spki = der_seq(&[&spki_alg, &spki_bits]);

        let san_ext = build_san_extension(dns_names, ips);
        let eku_ext = build_eku_server_auth_extension();
        let ku_ext = build_key_usage_digital_sig_extension();
        let exts_seq = der_seq(&[&ku_ext, &eku_ext, &san_ext]);
        let exts_explicit = der_tlv(0xa3, &exts_seq);

        der_seq(&[
            &version,
            &serial,
            &sig_alg,
            &name,
            &validity,
            &name,
            &spki,
            &exts_explicit,
        ])
    }

    fn wrap_signed_cert(tbs: &[u8], sig_alg_id_body: &[u8], signature: &[u8]) -> Vec<u8> {
        let sig_alg = der_tlv(0x30, sig_alg_id_body);
        let sig_bits = der_bit_string(signature);
        der_seq(&[tbs, &sig_alg, &sig_bits])
    }
}

#[cfg(test)]
mod tests {
    use super::test_certs::{
        ML_DSA_87_OID_TLV, generate_ecdsa_p384_self_signed, generate_mldsa87_self_signed,
    };
    use super::*;
    use rustls::crypto::SupportedKxGroup;
    use rustls::{
        ClientConnection, NamedGroup, ProtocolVersion, ServerConfig, ServerConnection,
        SupportedCipherSuite,
    };
    use std::io::{Read, Write};
    use std::net::{Ipv4Addr, TcpListener, TcpStream};
    use std::thread;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    struct HandshakeInfo {
        version: Option<ProtocolVersion>,
        cipher: Option<SupportedCipherSuite>,
        kx_group: Option<NamedGroup>,
        echo: Vec<u8>,
    }

    fn custom_server_config(
        cert: CertificateDer<'static>,
        key: rustls_pki_types::PrivateKeyDer<'static>,
        cipher_suites: Vec<SupportedCipherSuite>,
        kx_groups: Vec<&'static dyn SupportedKxGroup>,
    ) -> Arc<ServerConfig> {
        let base = aws_lc_rs::default_provider();
        let provider = Arc::new(CryptoProvider {
            cipher_suites,
            kx_groups,
            signature_verification_algorithms: base.signature_verification_algorithms,
            secure_random: base.secure_random,
            key_provider: base.key_provider,
        });
        Arc::new(
            ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .expect("TLS 1.3")
                .with_no_client_auth()
                .with_single_cert(vec![cert], key)
                .expect("server cert"),
        )
    }

    fn run_loopback_handshake(
        server_cfg: Arc<ServerConfig>,
        client_cfg: Arc<ClientConfig>,
        sni: &str,
    ) -> Result<HandshakeInfo, String> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(|e| e.to_string())?;
        let addr = listener.local_addr().map_err(|e| e.to_string())?;

        let server_thread = thread::spawn(move || {
            let Ok((tcp, _)) = listener.accept() else {
                return;
            };
            let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
            let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));
            let Ok(conn) = ServerConnection::new(server_cfg) else {
                return;
            };
            let mut tls = rustls::StreamOwned::new(conn, tcp);
            let mut buf = [0u8; 4];
            if tls.read_exact(&mut buf).is_ok() {
                let _ = tls.write_all(&buf);
                let _ = tls.flush();
                tls.conn.send_close_notify();
                let _ = tls.conn.complete_io(&mut tls.sock);
            }
        });

        let tcp = TcpStream::connect(addr).map_err(|e| e.to_string())?;
        let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));
        let server_name = parse_server_name(sni)?;
        let conn = ClientConnection::new(client_cfg, server_name).map_err(|e| e.to_string())?;
        let mut tls = rustls::StreamOwned::new(conn, tcp);
        let outcome = (|| -> std::io::Result<HandshakeInfo> {
            while tls.conn.is_handshaking() {
                tls.conn.complete_io(&mut tls.sock)?;
            }
            tls.write_all(b"ping")?;
            tls.flush()?;
            let mut echo = [0u8; 4];
            tls.read_exact(&mut echo)?;
            let info = HandshakeInfo {
                version: tls.conn.protocol_version(),
                cipher: tls.conn.negotiated_cipher_suite(),
                kx_group: tls.conn.negotiated_key_exchange_group().map(|g| g.name()),
                echo: echo.to_vec(),
            };
            tls.conn.send_close_notify();
            let _ = tls.conn.complete_io(&mut tls.sock);
            Ok(info)
        })()
        .map_err(|e| e.to_string());

        let _ = server_thread.join();
        outcome
    }

    #[test]
    fn ml_dsa_87_oid_matches_rustls_pki_types() {
        assert_eq!(ML_DSA_87_OID_TLV, rustls_pki_types::alg_id::ML_DSA_87.as_ref());
    }

    #[test]
    fn tls_profile_parsing() {
        assert_eq!(TlsProfile::default(), TlsProfile::ThirdParty);
        assert_eq!(TlsProfile::parse("os-strict").unwrap(), TlsProfile::OsStrict);
        assert_eq!(TlsProfile::parse("strict").unwrap(), TlsProfile::OsStrict);
        assert_eq!(
            TlsProfile::parse("third-party").unwrap(),
            TlsProfile::ThirdParty
        );
        assert_eq!("os-strict".parse::<TlsProfile>().unwrap(), TlsProfile::OsStrict);
        assert_eq!(TlsProfile::OsStrict.to_string(), "os-strict");
        assert_eq!(TlsProfile::ThirdParty.to_string(), "third-party");
        for bad in ["", "tls12", "OS-STRICT", "default", "insecure"] {
            assert!(TlsProfile::parse(bad).is_err(), "expected error for {bad:?}");
        }
    }

    #[test]
    fn parse_server_name_handles_ipv4_ipv6_and_dns() {
        assert_eq!(
            parse_server_name("127.0.0.1").unwrap(),
            ServerName::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST).into())
        );
        assert_eq!(
            parse_server_name("::1").unwrap(),
            ServerName::IpAddress(IpAddr::V6(Ipv6Addr::LOCALHOST).into())
        );
        assert_eq!(
            parse_server_name("[::1]").unwrap(),
            ServerName::IpAddress(IpAddr::V6(Ipv6Addr::LOCALHOST).into())
        );
        assert_eq!(
            parse_server_name("registry.example.com.").unwrap(),
            ServerName::try_from("registry.example.com".to_string()).unwrap()
        );
        assert_eq!(
            parse_server_name("localhost").unwrap(),
            ServerName::try_from("localhost".to_string()).unwrap()
        );
        for bad in [
            "",
            ".",
            "example.com..",
            "[::1",
            "::1]",
            "[127.0.0.1]",
            "[localhost]",
            "bad host",
            "bad\r\nhost",
            "example.com:443",
            "127.0.0.1.",
            "::1.",
        ] {
            assert!(
                parse_server_name(bad).is_err(),
                "expected parse_server_name to reject {bad:?}"
            );
        }
    }

    #[test]
    fn os_strict_rejects_empty_root_store() {
        let err = os_strict_tls_config(RootCertStore::empty()).unwrap_err();
        assert!(err.contains("at least one pinned root certificate"), "{err}");
    }

    #[test]
    fn os_strict_positive_loopback_tls13_aes256_mlkem1024_mldsa87() {
        let bundle = generate_mldsa87_self_signed(
            "localhost",
            &["localhost"],
            &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
        );
        let server_cfg = os_strict_server_config(vec![bundle.cert_der.clone()], bundle.key_der)
            .expect("os_strict server config");
        let client_cfg =
            os_strict_tls_config_from_pem(&bundle.cert_pem).expect("os_strict client config");

        let dns_info = run_loopback_handshake(Arc::clone(&server_cfg), Arc::clone(&client_cfg), "localhost")
            .expect("os_strict DNS handshake must succeed");
        assert_eq!(dns_info.version, Some(ProtocolVersion::TLSv1_3));
        assert_eq!(
            dns_info.cipher,
            Some(aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384)
        );
        assert_eq!(dns_info.kx_group, Some(NamedGroup::MLKEM1024));
        assert_eq!(dns_info.echo, b"ping");

        // Also verify trailing-dot DNS and IP SAN negotiation.
        let ip_info = run_loopback_handshake(server_cfg, client_cfg, "127.0.0.1")
            .expect("os_strict IP handshake must succeed");
        assert_eq!(ip_info.kx_group, Some(NamedGroup::MLKEM1024));
    }

    #[test]
    fn os_strict_rejects_aes128_only_server() {
        let bundle = generate_mldsa87_self_signed("localhost", &["localhost"], &[]);
        let server_cfg = custom_server_config(
            bundle.cert_der,
            bundle.key_der,
            vec![aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256],
            vec![aws_lc_rs::kx_group::MLKEM1024],
        );
        let client_cfg = os_strict_tls_config_from_pem(&bundle.cert_pem).unwrap();
        assert!(
            run_loopback_handshake(server_cfg, client_cfg, "localhost").is_err(),
            "os_strict must reject AES-128-GCM-only server"
        );
    }

    #[test]
    fn os_strict_rejects_non_mlkem1024_kx_groups() {
        for (label, group) in [
            ("X25519", aws_lc_rs::kx_group::X25519),
            ("X25519MLKEM768", aws_lc_rs::kx_group::X25519MLKEM768),
            ("SECP384R1", aws_lc_rs::kx_group::SECP384R1),
        ] {
            let bundle = generate_mldsa87_self_signed("localhost", &["localhost"], &[]);
            let server_cfg = custom_server_config(
                bundle.cert_der,
                bundle.key_der,
                vec![aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384],
                vec![group],
            );
            let client_cfg = os_strict_tls_config_from_pem(&bundle.cert_pem).unwrap();
            assert!(
                run_loopback_handshake(server_cfg, client_cfg, "localhost").is_err(),
                "os_strict must reject {label}-only server"
            );
        }
    }

    #[test]
    fn os_strict_rejects_pinned_ecdsa_p384_cert() {
        let bundle = generate_ecdsa_p384_self_signed("localhost", &["localhost"], &[]);
        // os_strict_server_config itself also refuses ECDSA keys.
        assert!(
            os_strict_server_config(vec![bundle.cert_der.clone()], bundle.key_der.clone_key())
                .is_err()
        );
        let server_cfg = custom_server_config(
            bundle.cert_der,
            bundle.key_der,
            vec![aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384],
            vec![aws_lc_rs::kx_group::MLKEM1024],
        );
        // Pin the ECDSA-P384 cert explicitly — os_strict MUST still reject it because only
        // ML_DSA_87 is in signature_verification_algorithms.
        let client_cfg = os_strict_tls_config_from_pem(&bundle.cert_pem).unwrap();
        assert!(
            run_loopback_handshake(server_cfg, client_cfg, "localhost").is_err(),
            "os_strict must reject ECDSA-P384 cert even when pinned"
        );
    }

    #[test]
    fn os_strict_rejects_untrusted_mldsa87_cert() {
        let server_bundle = generate_mldsa87_self_signed("localhost", &["localhost"], &[]);
        let other_ca = generate_mldsa87_self_signed("localhost", &["localhost"], &[]);
        let server_cfg =
            os_strict_server_config(vec![server_bundle.cert_der], server_bundle.key_der).unwrap();
        let client_cfg = os_strict_tls_config_from_pem(&other_ca.cert_pem).unwrap();
        assert!(
            run_loopback_handshake(server_cfg, client_cfg, "localhost").is_err(),
            "os_strict must reject untrusted ML-DSA-87 cert"
        );
    }

    #[test]
    fn third_party_exact_kx_and_cipher_order_and_rejects_x25519_only() {
        let cfg = third_party_tls_config(None).expect("third_party default config");
        let provider = cfg.crypto_provider();
        let kx_names: Vec<NamedGroup> = provider.kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(
            kx_names,
            vec![
                NamedGroup::MLKEM1024,
                NamedGroup::X25519MLKEM768,
                NamedGroup::secp384r1,
            ]
        );
        assert_eq!(
            provider.cipher_suites,
            vec![
                aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384,
                aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256,
            ]
        );

        let bundle = generate_ecdsa_p384_self_signed("localhost", &["localhost"], &[]);
        let x25519_server = custom_server_config(
            bundle.cert_der.clone(),
            bundle.key_der.clone_key(),
            vec![aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384],
            vec![aws_lc_rs::kx_group::X25519],
        );
        let client_with_ca =
            third_party_tls_config(Some(&bundle.cert_pem)).expect("third_party extra CA");
        assert!(
            run_loopback_handshake(x25519_server, Arc::clone(&client_with_ca), "localhost")
                .is_err(),
            "third_party must reject X25519-only peer"
        );

        // With an ECDSA-P384 peer supporting SECP384R1 and AES-128 fallback, third_party succeeds.
        let p384_server = custom_server_config(
            bundle.cert_der,
            bundle.key_der,
            vec![aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256],
            vec![aws_lc_rs::kx_group::SECP384R1],
        );
        let info = run_loopback_handshake(p384_server, client_with_ca, "localhost")
            .expect("third_party should interop with SECP384R1 + AES-128");
        assert_eq!(info.version, Some(ProtocolVersion::TLSv1_3));
        assert_eq!(info.kx_group, Some(NamedGroup::secp384r1));
        assert_eq!(
            info.cipher,
            Some(aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256)
        );
    }

    #[test]
    fn third_party_prefers_mlkem1024_and_aes256_and_fails_closed_on_bad_pem() {
        let bundle = generate_mldsa87_self_signed("localhost", &["localhost"], &[]);
        let server_cfg = custom_server_config(
            bundle.cert_der,
            bundle.key_der,
            vec![
                aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384,
                aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256,
            ],
            vec![
                aws_lc_rs::kx_group::MLKEM1024,
                aws_lc_rs::kx_group::X25519MLKEM768,
                aws_lc_rs::kx_group::SECP384R1,
            ],
        );
        let client_cfg = third_party_tls_config(Some(&bundle.cert_pem)).unwrap();
        let info = run_loopback_handshake(server_cfg, client_cfg, "localhost").unwrap();
        assert_eq!(info.kx_group, Some(NamedGroup::MLKEM1024));
        assert_eq!(
            info.cipher,
            Some(aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384)
        );

        assert!(third_party_tls_config(Some(b"")).is_err());
        assert!(third_party_tls_config(Some(b"not a pem")).is_err());
        assert!(
            third_party_tls_config(Some(b"-----BEGIN CERTIFICATE-----\n!!!invalid!!!\n-----END CERTIFICATE-----\n"))
                .is_err()
        );
        assert!(
            third_party_tls_config(Some(b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"))
                .is_err()
        );
        // Valid cert followed by truncated/malformed PEM must also fail closed.
        let mut mixed = bundle.cert_pem.clone();
        mixed.extend_from_slice(b"-----BEGIN CERTIFICATE-----\nYWJj");
        assert!(third_party_tls_config(Some(&mixed)).is_err());
        assert!(third_party_tls_config_with_roots(RootCertStore::empty()).is_err());
    }

    #[test]
    fn load_root_store_from_path_enforces_4mib_cap() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "xtask-tls-oversized-{}-{stamp}.pem",
            std::process::id()
        ));
        let oversized = vec![b'A'; MAX_CA_PEM_BYTES + 1];
        std::fs::write(&path, &oversized).expect("write oversized file");
        let err = load_root_store_from_path(&path).unwrap_err();
        let _ = std::fs::remove_file(&path);
        assert!(err.contains("exceeds maximum allowed size"), "{err}");

        let missing_ca = client_config_for_profile(TlsProfile::OsStrict, None).unwrap_err();
        assert!(missing_ca.contains("--ca-cert"), "{missing_ca}");
    }

    #[test]
    fn strict_pem_rejects_duplicate_begin_unclosed_stray_end_and_garbage() {
        let bundle = generate_mldsa87_self_signed("localhost", &["localhost"], &[]);
        let valid_str = std::str::from_utf8(&bundle.cert_pem).unwrap();

        let dup_begin = format!("-----BEGIN CERTIFICATE-----\n{valid_str}");
        assert!(
            load_root_store_from_pem(dup_begin.as_bytes()).is_err(),
            "must reject consecutive BEGIN CERTIFICATE markers"
        );

        let unclosed = format!("{valid_str}-----BEGIN CERTIFICATE-----\n");
        assert!(load_root_store_from_pem(unclosed.as_bytes()).is_err());

        let stray_before = format!("-----END CERTIFICATE-----\n{valid_str}");
        let stray_after = format!("{valid_str}-----END CERTIFICATE-----\n");
        assert!(load_root_store_from_pem(stray_before.as_bytes()).is_err());
        assert!(load_root_store_from_pem(stray_after.as_bytes()).is_err());

        let non_cert = format!(
            "{valid_str}-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"
        );
        assert!(load_root_store_from_pem(non_cert.as_bytes()).is_err());

        let mismatched_end = valid_str.replace(
            "-----END CERTIFICATE-----",
            "-----END PRIVATE KEY-----",
        );
        assert!(load_root_store_from_pem(mismatched_end.as_bytes()).is_err());

        let leading_garbage = format!("leading garbage\n{valid_str}");
        let trailing_garbage = format!("{valid_str}trailing garbage\n");
        assert!(load_root_store_from_pem(leading_garbage.as_bytes()).is_err());
        assert!(load_root_store_from_pem(trailing_garbage.as_bytes()).is_err());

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

        let non_ascii = format!("{valid_str}\u{00e9}\n");
        assert!(load_root_store_from_pem(non_ascii.as_bytes()).is_err());

        // Positive case: multi-cert bundle with CRLF line endings and blank lines between blocks.
        let other = generate_mldsa87_self_signed("other", &["other.local"], &[]);
        let other_str = std::str::from_utf8(&other.cert_pem).unwrap();
        let multi_crlf = format!("\r\n{valid_str}\r\n \t \r\n{other_str}")
            .replace("\r\n", "\n")
            .replace('\n', "\r\n");
        let store = load_root_store_from_pem(multi_crlf.as_bytes())
            .expect("valid CRLF multi-cert bundle must load");
        assert_eq!(store.len(), 2);
    }

    #[cfg(unix)]
    #[test]
    fn load_root_store_from_path_rejects_fifo_without_blocking() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let fifo_path = std::env::temp_dir().join(format!(
            "xtask-tls-fifo-{}-{stamp}.pem",
            std::process::id()
        ));
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo_path)
            .status()
            .expect("spawn mkfifo");
        assert!(status.success(), "mkfifo failed with {status}");

        let path_clone = fifo_path.clone();
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        thread::spawn(move || {
            let _ = tx.send(load_root_store_from_path(&path_clone));
        });
        let res = rx
            .recv_timeout(Duration::from_secs(2))
            .expect("opening FIFO CA cert must not block");
        let _ = std::fs::remove_file(&fifo_path);
        let err = res.expect_err("FIFO CA cert must be rejected");
        assert!(err.contains("must be a regular file"), "{err}");
    }
}
