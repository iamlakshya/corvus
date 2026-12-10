//! Async transport abstraction, `EndpointRuntime` connector, buffered protocol
//! line/literal framing, and CVE-2021-3618 pre-STARTTLS command injection guard.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use engine::{DriverCtx, DriverError, DriverResult};
use runtime_net::{NetError, ensure_pre_tls_buffer_empty, server_name_from_str, upgrade_starttls};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

/// Default maximum length for a single protocol response line (256 KiB).
pub const DEFAULT_MAX_LINE_BYTES: usize = 256 * 1024;

/// Default maximum length for a single protocol binary literal (64 MiB).
pub const DEFAULT_MAX_LITERAL_BYTES: usize = 64 * 1024 * 1024;

/// Default read chunk size when filling the line/literal buffer (8 KiB).
const READ_CHUNK_SIZE: usize = 8 * 1024;

/// Transport security mode for classic mail protocols (IMAP, SMTP, POP3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransportSecurity {
    /// Implicit TLS from byte 0 (RFC 8314 preferred: IMAPS 993, SMTPS 465, POP3S 995).
    #[default]
    ImplicitTls,
    /// Cleartext greeting followed by explicit `STARTTLS` / `STLS` upgrade guarded against
    /// CVE-2021-3618 plaintext pipelining injection.
    StartTls,
    /// Cleartext TCP without TLS upgrade (intended for loopback/local-bridge test fixtures).
    Plaintext,
}

/// Maps a [`runtime_net::NetError`] into a canonical [`engine::DriverError`].
#[must_use]
pub fn map_net_error(err: NetError) -> DriverError {
    match err {
        NetError::CircuitOpen {
            endpoint,
            retry_after_secs,
        } => DriverError::RateLimited {
            detail: format!("circuit breaker open for '{endpoint}'"),
            retry_after_secs: Some(retry_after_secs),
        },
        NetError::AuthLockedOut {
            endpoint,
            retry_after_secs,
        } => DriverError::AuthRequired {
            detail: format!("auth lockout active for '{endpoint}' (retry in {retry_after_secs}s)"),
        },
        NetError::OAuthError(detail) | NetError::InvalidXoauth2Input(detail) => {
            DriverError::AuthRequired { detail }
        }
        NetError::Timeout(detail) => DriverError::Transient { detail },
        NetError::SsrfBlocked { reason } => DriverError::InvalidInput {
            detail: format!("SSRF policy blocked target: {reason}"),
        },
        NetError::InvalidUrl(detail) => DriverError::InvalidInput { detail },
        other => DriverError::Transport {
            detail: other.to_string(),
        },
    }
}

/// Unified async stream supporting cleartext TCP and rustls TLS sockets.
pub enum MailStream {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

impl MailStream {
    /// Returns `true` if this stream is already protected by TLS.
    #[must_use]
    pub const fn is_tls(&self) -> bool {
        matches!(self, Self::Tls(_))
    }
}

impl AsyncRead for MailStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_read(cx, buf),
            Self::Tls(stream) => Pin::new(stream.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for MailStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_write(cx, buf),
            Self::Tls(stream) => Pin::new(stream.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_flush(cx),
            Self::Tls(stream) => Pin::new(stream.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_shutdown(cx),
            Self::Tls(stream) => Pin::new(stream.as_mut()).poll_shutdown(cx),
        }
    }
}

/// Injectable TCP/TLS/STARTTLS transport connector allowing production code to route
/// strictly through [`runtime_net::EndpointRuntime`] while enabling loopback mock servers
/// in integration tests without relaxing SSRF policies.
#[async_trait]
pub trait MailConnector: Send + Sync {
    async fn connect_tcp(&self, ctx: &DriverCtx, host: &str, port: u16)
    -> DriverResult<MailStream>;

    async fn connect_tls(&self, ctx: &DriverCtx, host: &str, port: u16)
    -> DriverResult<MailStream>;

    async fn upgrade_starttls(
        &self,
        ctx: &DriverCtx,
        stream: MailStream,
        unread_cleartext: &[u8],
        host: &str,
    ) -> DriverResult<MailStream>;
}

/// Production [`MailConnector`] delegating every socket operation to [`runtime_net::EndpointRuntime`]
/// (SSRF-safe DNS, Happy Eyeballs v2, greeting-safe SOCKS5h/HTTP CONNECT proxies, custom TLS
/// roots/SHA-256 pins, and CVE-2021-3618 pre-STARTTLS guard).
#[derive(Debug, Default, Clone, Copy)]
pub struct RuntimeNetConnector;

#[async_trait]
impl MailConnector for RuntimeNetConnector {
    async fn connect_tcp(
        &self,
        ctx: &DriverCtx,
        host: &str,
        port: u16,
    ) -> DriverResult<MailStream> {
        let tcp = ctx
            .runtime
            .connect_tcp(host, port)
            .await
            .map_err(map_net_error)?;
        Ok(MailStream::Plain(tcp))
    }

    async fn connect_tls(
        &self,
        ctx: &DriverCtx,
        host: &str,
        port: u16,
    ) -> DriverResult<MailStream> {
        let tls = ctx
            .runtime
            .connect_tls(host, port)
            .await
            .map_err(map_net_error)?;
        Ok(MailStream::Tls(Box::new(tls)))
    }

    async fn upgrade_starttls(
        &self,
        ctx: &DriverCtx,
        stream: MailStream,
        unread_cleartext: &[u8],
        host: &str,
    ) -> DriverResult<MailStream> {
        ensure_pre_tls_buffer_empty(unread_cleartext).map_err(map_net_error)?;
        let tcp = match stream {
            MailStream::Plain(tcp) => tcp,
            MailStream::Tls(_) => {
                return Err(DriverError::InvalidInput {
                    detail: "cannot execute STARTTLS on an already-encrypted stream".to_owned(),
                });
            }
        };
        let tls = ctx
            .runtime
            .upgrade_stream_starttls(tcp, unread_cleartext, host)
            .await
            .map_err(map_net_error)?;
        Ok(MailStream::Tls(Box::new(tls)))
    }
}

/// Direct TCP connector for loopback/local-bridge fixtures that bypasses DNS/SSRF loopback
/// restrictions while still enforcing [`runtime_net::ensure_pre_tls_buffer_empty`] and TLS
/// upgrades through a configured [`TlsConnector`].
#[derive(Clone)]
pub struct DirectTcpConnector {
    tls_connector: Option<TlsConnector>,
    connect_timeout: Duration,
}

impl Default for DirectTcpConnector {
    fn default() -> Self {
        Self::new()
    }
}

impl DirectTcpConnector {
    /// Creates a direct TCP connector using default timeout (10s) and `EndpointRuntime`'s TLS connector.
    #[must_use]
    pub fn new() -> Self {
        Self {
            tls_connector: None,
            connect_timeout: Duration::from_secs(10),
        }
    }

    /// Attaches a custom `TlsConnector` (e.g. trusting a test self-signed certificate).
    #[must_use]
    pub fn with_tls_connector(mut self, tls_connector: TlsConnector) -> Self {
        self.tls_connector = Some(tls_connector);
        self
    }

    /// Overrides the TCP connect timeout.
    #[must_use]
    pub const fn with_timeout(mut self, connect_timeout: Duration) -> Self {
        self.connect_timeout = connect_timeout;
        self
    }
}

#[async_trait]
impl MailConnector for DirectTcpConnector {
    async fn connect_tcp(
        &self,
        _ctx: &DriverCtx,
        host: &str,
        port: u16,
    ) -> DriverResult<MailStream> {
        let tcp = timeout(self.connect_timeout, TcpStream::connect((host, port)))
            .await
            .map_err(|_| DriverError::Transient {
                detail: format!("TCP connect to {host}:{port} timed out"),
            })?
            .map_err(|err| DriverError::Transport {
                detail: format!("TCP connect to {host}:{port} failed: {err}"),
            })?;
        let _ = tcp.set_nodelay(true);
        Ok(MailStream::Plain(tcp))
    }

    async fn connect_tls(
        &self,
        ctx: &DriverCtx,
        host: &str,
        port: u16,
    ) -> DriverResult<MailStream> {
        let stream = self.connect_tcp(ctx, host, port).await?;
        let MailStream::Plain(tcp) = stream else {
            return Err(DriverError::Transport {
                detail: "unexpected TLS stream during implicit TLS setup".to_owned(),
            });
        };
        let connector = self
            .tls_connector
            .as_ref()
            .unwrap_or_else(|| ctx.runtime.tls_connector());
        let server_name = server_name_from_str(host).map_err(map_net_error)?;
        let tls =
            connector
                .connect(server_name, tcp)
                .await
                .map_err(|err| DriverError::Transport {
                    detail: format!("TLS handshake failed for {host}:{port}: {err}"),
                })?;
        Ok(MailStream::Tls(Box::new(tls)))
    }

    async fn upgrade_starttls(
        &self,
        ctx: &DriverCtx,
        stream: MailStream,
        unread_cleartext: &[u8],
        host: &str,
    ) -> DriverResult<MailStream> {
        ensure_pre_tls_buffer_empty(unread_cleartext).map_err(map_net_error)?;
        let MailStream::Plain(tcp) = stream else {
            return Err(DriverError::InvalidInput {
                detail: "cannot execute STARTTLS on an already-encrypted stream".to_owned(),
            });
        };
        let connector = self
            .tls_connector
            .as_ref()
            .unwrap_or_else(|| ctx.runtime.tls_connector());
        let server_name = server_name_from_str(host).map_err(map_net_error)?;
        let tls = upgrade_starttls(tcp, unread_cleartext, connector, server_name)
            .await
            .map_err(map_net_error)?;
        Ok(MailStream::Tls(Box::new(tls)))
    }
}

/// Line- and literal-oriented protocol stream with explicit visibility into buffered
/// unread bytes so STARTTLS/STLS upgrades enforce the CVE-2021-3618 guard cleanly.
pub struct LineStream {
    inner: MailStream,
    buf: Vec<u8>,
    pos: usize,
    io_timeout: Duration,
}

impl LineStream {
    /// Wraps an established [`MailStream`] with an explicit I/O timeout.
    #[must_use]
    pub fn new(inner: MailStream, io_timeout: Duration) -> Self {
        Self {
            inner,
            buf: Vec::with_capacity(READ_CHUNK_SIZE),
            pos: 0,
            io_timeout,
        }
    }

    /// Connects a new [`LineStream`] according to [`TransportSecurity`].
    pub async fn connect(
        connector: &dyn MailConnector,
        ctx: &DriverCtx,
        host: &str,
        port: u16,
        security: TransportSecurity,
        io_timeout: Duration,
    ) -> DriverResult<Self> {
        let stream = match security {
            TransportSecurity::ImplicitTls => connector.connect_tls(ctx, host, port).await?,
            TransportSecurity::StartTls | TransportSecurity::Plaintext => {
                connector.connect_tcp(ctx, host, port).await?
            }
        };
        Ok(Self::new(stream, io_timeout))
    }

    /// Returns any unread bytes currently sitting in the receive buffer.
    #[must_use]
    pub fn unread_bytes(&self) -> &[u8] {
        &self.buf[self.pos..]
    }

    /// Returns `true` if the underlying stream is TLS-encrypted.
    #[must_use]
    pub const fn is_tls(&self) -> bool {
        self.inner.is_tls()
    }

    /// Reads one CRLF- or LF-terminated line (stripped of trailing `\r\n` / `\n`), bounded
    /// by `max_len` bytes to protect against unbounded peer frames.
    pub async fn read_line(&mut self, max_len: usize) -> DriverResult<String> {
        self.read_line_with_timeout(max_len, self.io_timeout).await
    }

    /// Variant of [`Self::read_line`] with an explicit timeout (useful for IMAP `IDLE`).
    pub async fn read_line_with_timeout(
        &mut self,
        max_len: usize,
        limit: Duration,
    ) -> DriverResult<String> {
        timeout(limit, self.read_line_inner(max_len))
            .await
            .map_err(|_| DriverError::Transient {
                detail: format!("protocol read timed out after {}ms", limit.as_millis()),
            })?
    }

    async fn read_line_inner(&mut self, max_len: usize) -> DriverResult<String> {
        loop {
            if let Some(rel_nl) = self.buf[self.pos..].iter().position(|&b| b == b'\n') {
                let end = self.pos + rel_nl;
                let line_slice = &self.buf[self.pos..end];
                let trimmed = line_slice.strip_suffix(b"\r").unwrap_or(line_slice);
                if trimmed.len() > max_len {
                    return Err(DriverError::Transport {
                        detail: format!("protocol line exceeded maximum length of {max_len} bytes"),
                    });
                }
                let line = String::from_utf8_lossy(trimmed).into_owned();
                self.pos = end + 1;
                self.maybe_compact();
                return Ok(line);
            }

            if self.buf.len().saturating_sub(self.pos) > max_len {
                return Err(DriverError::Transport {
                    detail: format!("protocol line exceeded maximum length of {max_len} bytes"),
                });
            }

            self.fill_more().await?;
        }
    }

    /// Reads exactly `len` raw octets (e.g. an IMAP `{len}` literal payload), bounded by
    /// [`DEFAULT_MAX_LITERAL_BYTES`].
    pub async fn read_exact_bytes(&mut self, len: usize) -> DriverResult<Vec<u8>> {
        self.read_exact_bytes_bounded(len, DEFAULT_MAX_LITERAL_BYTES)
            .await
    }

    /// Reads exactly `len` raw octets, rejecting any literal larger than `max_len` bytes
    /// before allocating memory.
    pub async fn read_exact_bytes_bounded(
        &mut self,
        len: usize,
        max_len: usize,
    ) -> DriverResult<Vec<u8>> {
        if len > max_len {
            return Err(DriverError::Transport {
                detail: format!(
                    "protocol literal length ({len} bytes) exceeds maximum allowed ({max_len} bytes)"
                ),
            });
        }
        timeout(self.io_timeout, self.read_exact_inner(len))
            .await
            .map_err(|_| DriverError::Transient {
                detail: format!(
                    "protocol literal read ({len} bytes) timed out after {}ms",
                    self.io_timeout.as_millis()
                ),
            })?
    }

    async fn read_exact_inner(&mut self, len: usize) -> DriverResult<Vec<u8>> {
        // Cap initial capacity so a malicious peer claiming a huge literal before EOF
        // cannot force a multi-megabyte upfront allocation.
        let mut out = Vec::with_capacity(len.min(64 * 1024));
        while out.len() < len {
            let available = self.buf.len().saturating_sub(self.pos);
            if available > 0 {
                let take = available.min(len - out.len());
                out.extend_from_slice(&self.buf[self.pos..self.pos + take]);
                self.pos += take;
                self.maybe_compact();
            } else {
                self.fill_more().await?;
            }
        }
        Ok(out)
    }

    async fn fill_more(&mut self) -> DriverResult<()> {
        let mut chunk = [0u8; READ_CHUNK_SIZE];
        let n = self
            .inner
            .read(&mut chunk)
            .await
            .map_err(|err| DriverError::Transport {
                detail: format!("socket read failed: {err}"),
            })?;
        if n == 0 {
            return Err(DriverError::Transport {
                detail: "remote peer closed connection unexpectedly (EOF)".to_owned(),
            });
        }
        self.buf.extend_from_slice(&chunk[..n]);
        Ok(())
    }

    fn maybe_compact(&mut self) {
        if self.pos == self.buf.len() {
            self.buf.clear();
            self.pos = 0;
        } else if self.pos >= READ_CHUNK_SIZE {
            self.buf.drain(..self.pos);
            self.pos = 0;
        }
    }

    /// Writes `data` completely and flushes the socket within `io_timeout`.
    pub async fn write_all_and_flush(&mut self, data: &[u8]) -> DriverResult<()> {
        timeout(self.io_timeout, async {
            self.inner.write_all(data).await?;
            self.inner.flush().await?;
            Ok::<(), io::Error>(())
        })
        .await
        .map_err(|_| DriverError::Transient {
            detail: format!(
                "socket write timed out after {}ms",
                self.io_timeout.as_millis()
            ),
        })?
        .map_err(|err| DriverError::Transport {
            detail: format!("socket write failed: {err}"),
        })
    }

    /// Enforces CVE-2021-3618 (`ensure_pre_tls_buffer_empty`) and upgrades this stream via
    /// STARTTLS/STLS. Any trailing unread plaintext bytes fail closed immediately.
    pub async fn upgrade_starttls(
        self,
        connector: &dyn MailConnector,
        ctx: &DriverCtx,
        host: &str,
    ) -> DriverResult<Self> {
        let unread = &self.buf[self.pos..];
        ensure_pre_tls_buffer_empty(unread).map_err(map_net_error)?;
        let tls = connector
            .upgrade_starttls(ctx, self.inner, unread, host)
            .await?;
        Ok(Self::new(tls, self.io_timeout))
    }
}

/// Returns the default production [`MailConnector`] backed by [`runtime_net::EndpointRuntime`].
#[must_use]
pub fn default_connector() -> Arc<dyn MailConnector> {
    Arc::new(RuntimeNetConnector)
}
