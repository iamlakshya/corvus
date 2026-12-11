//! Happy Eyeballs v2 dual-stack TCP connector, greeting-safe HTTP CONNECT and
//! SOCKS5h proxy tunnels, and the CVE-2021-3618 pre-STARTTLS command injection guard.

use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use rustls_pki_types::ServerName;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep_until, timeout};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use crate::error::NetError;

/// RFC 8305 Happy Eyeballs v2 connection attempt delay (250ms).
pub const HAPPY_EYEBALLS_STAGGER: Duration = Duration::from_millis(250);

/// Maximum allowed HTTP CONNECT response header size (16 KiB).
pub const MAX_PROXY_RESPONSE_BYTES: usize = 16 * 1024;

/// Optional username/password credentials for HTTP CONNECT or SOCKS5 proxies.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyCredentials {
    /// Proxy username.
    pub username: String,
    /// Proxy password.
    pub password: String,
}

impl std::fmt::Debug for ProxyCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxyCredentials")
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .finish()
    }
}

/// Proxy configuration for outbound mail/API TCP streams.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ProxyConfig {
    /// HTTP `CONNECT` proxy tunnel.
    HttpConnect {
        /// Proxy hostname or IP address.
        host: String,
        /// Proxy TCP port.
        port: u16,
        /// Optional Basic authentication credentials.
        credentials: Option<ProxyCredentials>,
    },
    /// SOCKS5 proxy using remote hostname resolution (`socks5h`, ATYP `0x03`).
    Socks5h {
        /// Proxy hostname or IP address.
        host: String,
        /// Proxy TCP port.
        port: u16,
        /// Optional RFC 1929 username/password credentials.
        credentials: Option<ProxyCredentials>,
    },
}

impl ProxyConfig {
    /// Return the proxy server's `(host, port)`.
    #[must_use]
    pub fn endpoint(&self) -> (&str, u16) {
        match self {
            Self::HttpConnect { host, port, .. } | Self::Socks5h { host, port, .. } => {
                (host.as_str(), *port)
            }
        }
    }

    /// Negotiate a greeting-safe tunnel over an already-connected proxy stream.
    pub async fn establish_tunnel<S>(
        &self,
        stream: &mut S,
        target_host: &str,
        target_port: u16,
        io_timeout: Duration,
    ) -> Result<(), NetError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        match self {
            Self::HttpConnect { credentials, .. } => {
                http_connect_tunnel(
                    stream,
                    target_host,
                    target_port,
                    credentials.as_ref(),
                    io_timeout,
                )
                .await
            }
            Self::Socks5h { credentials, .. } => {
                socks5h_tunnel(
                    stream,
                    target_host,
                    target_port,
                    credentials.as_ref(),
                    io_timeout,
                )
                .await
            }
        }
    }
}

/// Interleave IPv6 and IPv4 socket addresses per RFC 8305 (Happy Eyeballs v2),
/// preferring IPv6 first while preserving relative ordering within each family.
#[must_use]
pub fn interleave_v6_v4(addrs: &[SocketAddr]) -> Vec<SocketAddr> {
    let mut v6 = addrs.iter().copied().filter(SocketAddr::is_ipv6);
    let mut v4 = addrs.iter().copied().filter(SocketAddr::is_ipv4);
    let mut result = Vec::with_capacity(addrs.len());

    loop {
        let next_v6 = v6.next();
        let next_v4 = v4.next();
        match (next_v6, next_v4) {
            (Some(a), Some(b)) => {
                result.push(a);
                result.push(b);
            }
            (Some(a), None) => result.push(a),
            (None, Some(b)) => result.push(b),
            (None, None) => break,
        }
    }

    result
}

/// Establish a TCP connection using Happy Eyeballs v2:
/// - Interleaves IPv6 and IPv4 via [`interleave_v6_v4`]
/// - Launches attempts staggered by `250ms` (or immediately when a prior attempt fails fast)
/// - Enables `TCP_NODELAY` on the winning connection and cancels losers
pub async fn happy_eyeballs_connect(
    addrs: &[SocketAddr],
    connect_timeout: Duration,
) -> Result<TcpStream, NetError> {
    happy_eyeballs_connect_with_stagger(addrs, connect_timeout, HAPPY_EYEBALLS_STAGGER).await
}

/// Variant of [`happy_eyeballs_connect`] with configurable stagger delay (useful for tests).
pub async fn happy_eyeballs_connect_with_stagger(
    addrs: &[SocketAddr],
    connect_timeout: Duration,
    stagger: Duration,
) -> Result<TcpStream, NetError> {
    if addrs.is_empty() {
        return Err(NetError::ConnectionFailed(
            "no target socket addresses provided".to_string(),
        ));
    }

    let ordered = interleave_v6_v4(addrs);
    let deadline = Instant::now() + connect_timeout;

    timeout(connect_timeout, async move {
        let mut join_set: JoinSet<Result<TcpStream, (SocketAddr, std::io::Error)>> = JoinSet::new();
        let mut next_idx = 0usize;
        let mut last_err: Option<String> = None;

        let spawn_next = |join_set: &mut JoinSet<
            Result<TcpStream, (SocketAddr, std::io::Error)>,
        >,
                          idx: &mut usize| {
            let addr = ordered[*idx];
            *idx += 1;
            join_set.spawn(async move { TcpStream::connect(addr).await.map_err(|e| (addr, e)) });
        };

        spawn_next(&mut join_set, &mut next_idx);
        let mut next_launch = Instant::now() + stagger;

        loop {
            if join_set.is_empty() && next_idx >= ordered.len() {
                return Err(NetError::ConnectionFailed(
                    last_err.unwrap_or_else(|| "all connection attempts failed".to_string()),
                ));
            }

            let next_event = if next_idx < ordered.len() {
                tokio::select! {
                    biased;
                    Some(res) = join_set.join_next() => Some(res),
                    () = sleep_until(next_launch.min(deadline)) => None,
                }
            } else {
                join_set.join_next().await
            };

            match next_event {
                None => {
                    if next_idx < ordered.len() {
                        spawn_next(&mut join_set, &mut next_idx);
                        next_launch = Instant::now() + stagger;
                    }
                }
                Some(Ok(Ok(stream))) => {
                    stream.set_nodelay(true).map_err(|e| {
                        NetError::ConnectionFailed(format!("failed to set TCP_NODELAY: {e}"))
                    })?;
                    join_set.abort_all();
                    return Ok(stream);
                }
                Some(Ok(Err((addr, err)))) => {
                    last_err = Some(format!("{addr}: {err}"));
                    // Fast-failover: immediately launch next candidate if queue isn't exhausted.
                    if next_idx < ordered.len() {
                        spawn_next(&mut join_set, &mut next_idx);
                        next_launch = Instant::now() + stagger;
                    }
                }
                Some(Err(join_err)) => {
                    last_err = Some(format!("connect task aborted: {join_err}"));
                }
            }
        }
    })
    .await
    .map_err(|_| {
        NetError::Timeout(format!(
            "Happy Eyeballs connect timed out after {}ms",
            connect_timeout.as_millis()
        ))
    })?
}

/// Establish an HTTP `CONNECT` tunnel over an existing stream without swallowing any
/// coalesced server-speaks-first protocol greetings (IMAP `* OK`, POP3 `+OK`,
/// SMTP `220`, ManageSieve).
///
/// **Greeting-safety invariant:** Reads the proxy HTTP response **strictly 1 byte at a time**
/// until `\r\n\r\n`, never using a buffered reader (`BufReader`). Any trailing bytes coalesced
/// in the same TCP packet remain untouched in `stream`.
pub async fn http_connect_tunnel<S>(
    stream: &mut S,
    target_host: &str,
    target_port: u16,
    credentials: Option<&ProxyCredentials>,
    io_timeout: Duration,
) -> Result<(), NetError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    validate_tunnel_target(target_host, target_port)?;
    let authority = format_authority(target_host, target_port);

    let mut request = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");

    if let Some(creds) = credentials {
        validate_header_token(&creds.username, "proxy username")?;
        validate_header_token(&creds.password, "proxy password")?;
        if creds.username.contains(':') {
            return Err(NetError::ProxyTunnelFailed(
                "HTTP Basic proxy username must not contain ':'".to_string(),
            ));
        }
        let encoded =
            BASE64_STANDARD.encode(format!("{}:{}", creds.username, creds.password).as_bytes());
        request.push_str("Proxy-Authorization: Basic ");
        request.push_str(&encoded);
        request.push_str("\r\n");
    }

    request.push_str("\r\n");

    timeout(io_timeout, async {
        stream.write_all(request.as_bytes()).await?;
        stream.flush().await?;

        let mut header_buf = Vec::with_capacity(128);
        let mut byte = [0u8; 1];

        loop {
            if header_buf.len() >= MAX_PROXY_RESPONSE_BYTES {
                return Err(NetError::ProxyTunnelFailed(format!(
                    "HTTP CONNECT response exceeded {} byte limit",
                    MAX_PROXY_RESPONSE_BYTES
                )));
            }

            let read = stream.read(&mut byte).await?;
            if read == 0 {
                return Err(NetError::ProxyTunnelFailed(
                    "proxy closed connection before completing HTTP CONNECT response".to_string(),
                ));
            }
            header_buf.push(byte[0]);

            if header_buf.ends_with(b"\r\n\r\n") {
                break;
            }
        }

        parse_connect_status_line(&header_buf)
    })
    .await
    .map_err(|_| {
        NetError::Timeout(format!(
            "HTTP CONNECT handshake timed out after {}ms",
            io_timeout.as_millis()
        ))
    })?
}

fn parse_connect_status_line(header_bytes: &[u8]) -> Result<(), NetError> {
    let text = std::str::from_utf8(header_bytes).map_err(|_| {
        NetError::ProxyTunnelFailed("HTTP CONNECT response contained non-UTF-8 bytes".to_string())
    })?;
    let status_line = text
        .lines()
        .next()
        .unwrap_or_default()
        .trim_end_matches('\r');
    let mut parts = status_line.split_whitespace();
    let version = parts.next().unwrap_or_default();
    let code = parts.next().unwrap_or_default();

    if (version != "HTTP/1.1" && version != "HTTP/1.0") || code != "200" {
        return Err(NetError::ProxyTunnelFailed(format!(
            "HTTP CONNECT rejected with status line: '{status_line}'"
        )));
    }

    Ok(())
}

/// Perform a SOCKS5 (`0x05`) tunnel handshake over an existing stream.
///
/// Uses ATYP `0x03` (domain name, `socks5h` semantics) for hostnames so DNS resolution
/// happens on the proxy and never leaks locally. Reads exact protocol lengths without
/// over-reading so coalesced server-speaks-first greetings are preserved.
pub async fn socks5h_tunnel<S>(
    stream: &mut S,
    target_host: &str,
    target_port: u16,
    credentials: Option<&ProxyCredentials>,
    io_timeout: Duration,
) -> Result<(), NetError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    validate_tunnel_target(target_host, target_port)?;

    timeout(io_timeout, async {
        // 1. Greeting / auth method negotiation.
        if credentials.is_some() {
            stream.write_all(&[0x05, 0x02, 0x00, 0x02]).await?;
        } else {
            stream.write_all(&[0x05, 0x01, 0x00]).await?;
        }
        stream.flush().await?;

        let mut method_resp = [0u8; 2];
        stream.read_exact(&mut method_resp).await?;
        if method_resp[0] != 0x05 {
            return Err(NetError::ProxyTunnelFailed(format!(
                "invalid SOCKS version in greeting reply: 0x{:02x}",
                method_resp[0]
            )));
        }

        match method_resp[1] {
            0x00 => {}
            0x02 => {
                let creds = credentials.ok_or_else(|| {
                    NetError::ProxyTunnelFailed(
                        "SOCKS5 proxy required username/password auth but none provided"
                            .to_string(),
                    )
                })?;
                let user_bytes = creds.username.as_bytes();
                let pass_bytes = creds.password.as_bytes();
                if user_bytes.len() > 255 || pass_bytes.len() > 255 {
                    return Err(NetError::ProxyTunnelFailed(
                        "SOCKS5 credentials exceed RFC 1929 255-byte limit".to_string(),
                    ));
                }

                let mut auth_req = Vec::with_capacity(3 + user_bytes.len() + pass_bytes.len());
                auth_req.push(0x01); // RFC 1929 subnegotiation version
                auth_req.push(user_bytes.len() as u8);
                auth_req.extend_from_slice(user_bytes);
                auth_req.push(pass_bytes.len() as u8);
                auth_req.extend_from_slice(pass_bytes);

                stream.write_all(&auth_req).await?;
                stream.flush().await?;

                let mut auth_resp = [0u8; 2];
                stream.read_exact(&mut auth_resp).await?;
                if auth_resp[0] != 0x01 || auth_resp[1] != 0x00 {
                    return Err(NetError::ProxyTunnelFailed(format!(
                        "SOCKS5 username/password authentication failed (status 0x{:02x})",
                        auth_resp[1]
                    )));
                }
            }
            0xff => {
                return Err(NetError::ProxyTunnelFailed(
                    "SOCKS5 proxy rejected all offered authentication methods".to_string(),
                ));
            }
            other => {
                return Err(NetError::ProxyTunnelFailed(format!(
                    "SOCKS5 proxy selected unsupported auth method 0x{other:02x}"
                )));
            }
        }

        // 2. CONNECT request (`0x05, 0x01, 0x00, ATYP, DST.ADDR, DST.PORT`).
        let mut req = Vec::with_capacity(7 + target_host.len());
        req.extend_from_slice(&[0x05, 0x01, 0x00]);

        let stripped = target_host.trim_start_matches('[').trim_end_matches(']');
        if let Ok(ip) = stripped.parse::<IpAddr>() {
            match ip {
                IpAddr::V4(v4) => {
                    req.push(0x01);
                    req.extend_from_slice(&v4.octets());
                }
                IpAddr::V6(v6) => {
                    req.push(0x04);
                    req.extend_from_slice(&v6.octets());
                }
            }
        } else {
            let host_bytes = target_host.as_bytes();
            if host_bytes.is_empty() || host_bytes.len() > 255 {
                return Err(NetError::ProxyTunnelFailed(format!(
                    "SOCKS5h domain length must be 1..=255 bytes, got {}",
                    host_bytes.len()
                )));
            }
            // ATYP 0x03: DOMAINNAME — remote DNS resolution (no local DNS leak).
            req.push(0x03);
            req.push(host_bytes.len() as u8);
            req.extend_from_slice(host_bytes);
        }

        req.extend_from_slice(&target_port.to_be_bytes());
        stream.write_all(&req).await?;
        stream.flush().await?;

        // 3. Read exact reply header + bound address + port (zero over-reading).
        let mut head = [0u8; 4];
        stream.read_exact(&mut head).await?;
        if head[0] != 0x05 {
            return Err(NetError::ProxyTunnelFailed(format!(
                "invalid SOCKS version in CONNECT reply: 0x{:02x}",
                head[0]
            )));
        }
        if head[1] != 0x00 {
            return Err(NetError::ProxyTunnelFailed(format!(
                "SOCKS5 CONNECT failed with reply code 0x{:02x}",
                head[1]
            )));
        }

        match head[3] {
            0x01 => {
                let mut skip = [0u8; 4 + 2];
                stream.read_exact(&mut skip).await?;
            }
            0x04 => {
                let mut skip = [0u8; 16 + 2];
                stream.read_exact(&mut skip).await?;
            }
            0x03 => {
                let mut len_buf = [0u8; 1];
                stream.read_exact(&mut len_buf).await?;
                let mut skip = vec![0u8; usize::from(len_buf[0]) + 2];
                stream.read_exact(&mut skip).await?;
            }
            other => {
                return Err(NetError::ProxyTunnelFailed(format!(
                    "SOCKS5 CONNECT reply contained unknown ATYP 0x{other:02x}"
                )));
            }
        }

        Ok(())
    })
    .await
    .map_err(|_| {
        NetError::Timeout(format!(
            "SOCKS5h handshake timed out after {}ms",
            io_timeout.as_millis()
        ))
    })?
}

/// **CVE-2021-3618 (ALPACA / STARTTLS Command Injection Guard):**
///
/// Verifies that zero unread cleartext bytes remain in the protocol reader buffer after
/// receiving the server's `OK` / `+OK` / `220` STARTTLS acknowledgement and before
/// initiating the TLS handshake. If an active MITM injected pipelined plaintext commands
/// immediately after the STARTTLS response, this guard fails closed immediately.
pub fn ensure_pre_tls_buffer_empty(buffered_bytes: &[u8]) -> Result<(), NetError> {
    if buffered_bytes.is_empty() {
        Ok(())
    } else {
        Err(NetError::PreTlsInjectionDetected {
            trailing_bytes: buffered_bytes.len(),
        })
    }
}

/// Enforce the CVE-2021-3618 pre-STARTTLS guard and upgrade `stream` to TLS.
pub async fn upgrade_starttls<S>(
    stream: S,
    buffered_bytes: &[u8],
    connector: &TlsConnector,
    server_name: ServerName<'static>,
) -> Result<TlsStream<S>, NetError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    ensure_pre_tls_buffer_empty(buffered_bytes)?;
    connector
        .connect(server_name, stream)
        .await
        .map_err(|e| NetError::ConnectionFailed(format!("STARTTLS handshake failed: {e}")))
}

fn validate_tunnel_target(host: &str, port: u16) -> Result<(), NetError> {
    if port == 0 {
        return Err(NetError::ProxyTunnelFailed(
            "proxy tunnel target port must be non-zero".to_string(),
        ));
    }
    if host.is_empty()
        || host.bytes().any(|b| {
            b.is_ascii_control()
                || b.is_ascii_whitespace()
                || matches!(b, b'/' | b'\\' | b'@' | b'?' | b'#')
        })
    {
        return Err(NetError::ProxyTunnelFailed(format!(
            "invalid proxy tunnel target host '{host}'"
        )));
    }
    // Only valid IPv6 literals (optionally bracketed) may contain ':'.
    if host.contains(':') {
        let stripped = host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(host);
        if stripped.parse::<Ipv6Addr>().is_err() {
            return Err(NetError::ProxyTunnelFailed(format!(
                "invalid proxy tunnel target host '{host}'"
            )));
        }
    }
    Ok(())
}

fn validate_header_token(value: &str, label: &str) -> Result<(), NetError> {
    if value.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
        return Err(NetError::ProxyTunnelFailed(format!(
            "{label} contains forbidden control characters"
        )));
    }
    Ok(())
}

fn format_authority(host: &str, port: u16) -> String {
    if host.parse::<Ipv6Addr>().is_ok() {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}
