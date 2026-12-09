//! TLS client configuration with `rustls` (`ring` provider), `webpki-roots`,
//! custom PEM root CAs, and optional SHA-256 leaf-certificate fingerprint pinning
//! (e.g., for local mail bridges such as Proton Mail Bridge).

use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{
    CryptoProvider, WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature,
};
use rustls::{
    ClientConfig, DigitallySignedStruct, Error as RustlsError, RootCertStore, SignatureScheme,
};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use sha2::{Digest, Sha256};
use tokio_rustls::TlsConnector;

use crate::error::NetError;

/// Options for constructing a `rustls::ClientConfig`.
#[derive(Debug, Clone, Default)]
pub struct TlsOptions {
    /// Additional PEM-encoded root CA bundles to trust alongside `webpki-roots`.
    pub custom_ca_pems: Vec<Vec<u8>>,
    /// Optional list of allowed leaf certificate SHA-256 hex fingerprints
    /// (case-insensitive, optional `:` separators). When non-empty, the leaf
    /// certificate must match one of these SHA-256 digests, allowing self-signed
    /// certificates on local bridges (such as Proton Mail Bridge) while still
    /// verifying handshake signatures.
    pub pinned_sha256_fingerprints: Vec<String>,
    /// Optional ALPN protocols (e.g. `[b"h2", b"http/1.1"]`).
    pub alpn_protocols: Vec<Vec<u8>>,
}

impl TlsOptions {
    /// Create default TLS options trusting `webpki-roots`.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a PEM-encoded root CA certificate or bundle.
    #[must_use]
    pub fn with_custom_ca_pem(mut self, pem: impl Into<Vec<u8>>) -> Self {
        self.custom_ca_pems.push(pem.into());
        self
    }

    /// Add an allowed SHA-256 leaf certificate fingerprint (hex string, `:` allowed).
    #[must_use]
    pub fn with_pinned_sha256(mut self, fingerprint_hex: impl Into<String>) -> Self {
        self.pinned_sha256_fingerprints.push(fingerprint_hex.into());
        self
    }

    /// Configure ALPN protocol identifiers.
    #[must_use]
    pub fn with_alpn_protocols(mut self, protocols: Vec<Vec<u8>>) -> Self {
        self.alpn_protocols = protocols;
        self
    }
}

/// Compute lowercase hex SHA-256 fingerprint of a DER-encoded X.509 certificate.
#[must_use]
pub fn sha256_fingerprint_hex(cert_der: &[u8]) -> String {
    let digest = Sha256::digest(cert_der);
    encode_hex_lower(&digest)
}

/// Parse a hex-encoded SHA-256 fingerprint (ignoring `:` and ASCII whitespace)
/// into its 32-byte digest.
pub fn parse_sha256_fingerprint(input: &str) -> Result<[u8; 32], NetError> {
    let cleaned: String = input
        .chars()
        .filter(|c| *c != ':' && !c.is_ascii_whitespace())
        .collect();

    if cleaned.len() != 64 {
        return Err(NetError::TlsConfigError(format!(
            "SHA-256 fingerprint must be 64 hex characters, got {}",
            cleaned.len()
        )));
    }

    let mut out = [0u8; 32];
    let bytes = cleaned.as_bytes();
    for (idx, chunk) in bytes.as_chunks::<2>().0.iter().enumerate() {
        let hi = decode_hex_nibble(chunk[0]).ok_or_else(|| {
            NetError::TlsConfigError(format!(
                "invalid hex character '{}' in SHA-256 fingerprint",
                chunk[0] as char
            ))
        })?;
        let lo = decode_hex_nibble(chunk[1]).ok_or_else(|| {
            NetError::TlsConfigError(format!(
                "invalid hex character '{}' in SHA-256 fingerprint",
                chunk[1] as char
            ))
        })?;
        out[idx] = (hi << 4) | lo;
    }

    Ok(out)
}

/// Build a `rustls::ClientConfig` backed by the `ring` crypto provider.
pub fn build_rustls_client_config(options: &TlsOptions) -> Result<ClientConfig, NetError> {
    // Explicitly use the pure-Rust/MIT-friendly `ring` provider per runtime-net requirements.
    #[allow(deprecated)]
    let provider: Arc<CryptoProvider> = Arc::new(rustls::crypto::ring::default_provider());

    let mut config = if options.pinned_sha256_fingerprints.is_empty() {
        let mut root_store = RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

        for pem_bytes in &options.custom_ca_pems {
            let mut parsed_any = false;
            for cert_res in CertificateDer::pem_slice_iter(pem_bytes) {
                let cert = cert_res.map_err(|e| {
                    NetError::TlsConfigError(format!("failed to parse custom CA PEM: {e}"))
                })?;
                root_store.add(cert).map_err(|e| {
                    NetError::TlsConfigError(format!("failed to add custom CA certificate: {e}"))
                })?;
                parsed_any = true;
            }
            if !parsed_any {
                return Err(NetError::TlsConfigError(
                    "custom CA PEM contained no certificates".to_string(),
                ));
            }
        }

        ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| NetError::TlsConfigError(format!("protocol versions error: {e}")))?
            .with_root_certificates(root_store)
            .with_no_client_auth()
    } else {
        let mut pins = Vec::with_capacity(options.pinned_sha256_fingerprints.len());
        for raw in &options.pinned_sha256_fingerprints {
            pins.push(parse_sha256_fingerprint(raw)?);
        }
        let verifier = Arc::new(PinnedSha256CertVerifier {
            pins,
            supported_algs: provider.signature_verification_algorithms,
        });

        ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| NetError::TlsConfigError(format!("protocol versions error: {e}")))?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth()
    };

    if !options.alpn_protocols.is_empty() {
        config.alpn_protocols = options.alpn_protocols.clone();
    }

    Ok(config)
}

/// Build a `tokio_rustls::TlsConnector` from [`TlsOptions`].
pub fn build_tls_connector(options: &TlsOptions) -> Result<TlsConnector, NetError> {
    let config = build_rustls_client_config(options)?;
    Ok(TlsConnector::from(Arc::new(config)))
}

/// Parse a host or IP string (including bracketed IPv6 like `[::1]`) into an owned
/// `rustls_pki_types::ServerName<'static>`.
pub fn server_name_from_str(host: &str) -> Result<ServerName<'static>, NetError> {
    let trimmed = host.trim();
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed)
        .trim_end_matches('.');
    ServerName::try_from(unbracketed.to_string())
        .map_err(|e| NetError::TlsConfigError(format!("invalid TLS server name '{host}': {e}")))
}

#[derive(Debug)]
struct PinnedSha256CertVerifier {
    pins: Vec<[u8; 32]>,
    supported_algs: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for PinnedSha256CertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        let actual: [u8; 32] = Sha256::digest(end_entity.as_ref()).into();
        let matched = self.pins.iter().any(|pin| ct_eq_32(pin, &actual));
        if matched {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(RustlsError::General(format!(
                "certificate SHA-256 fingerprint mismatch: got {}",
                encode_hex_lower(&actual)
            )))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls12_signature(message, cert, dss, &self.supported_algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls13_signature(message, cert, dss, &self.supported_algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.supported_algs.supported_schemes()
    }
}

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}
