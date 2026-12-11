//! Async SMTP submission client (RFC 5321 / RFC 6409) with STARTTLS CVE-2021-3618 guard,
//! `AUTH PLAIN`/`LOGIN`/`XOAUTH2` (incl. M365 Delegated Shared Mailboxes), `SIZE`,
//! `8BITMIME`, `SMTPUTF8`, `DSN`, `PIPELINING`, dot-stuffing, and the **crash-safe
//! `data_dot_sent` fence** mapping post-`.` I/O errors strictly to `DriverError::AmbiguousSend`.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use bytes::Bytes;
use engine::{DriverCtx, DriverError, DriverResult, RawMimePayload, SendResult};
use serde::{Deserialize, Serialize};

use crate::quirks::{DelegatedMailboxAuthMode, build_delegated_xoauth2_initial_response};
use crate::transport::{
    DEFAULT_MAX_LINE_BYTES, LineStream, MailConnector, TransportSecurity, default_connector,
};

/// Maximum continuation lines accepted in a single multi-line SMTP reply before failing closed.
const MAX_SMTP_REPLY_LINES: usize = 512;

/// SMTP authentication mechanism and credentials.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SmtpAuth {
    None,
    Plain {
        username: String,
        password: String,
    },
    Login {
        username: String,
        password: String,
    },
    XOAuth2 {
        username: String,
        access_token: String,
    },
}

impl std::fmt::Debug for SmtpAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::None => f.write_str("None"),
            Self::Plain { username, .. } => f
                .debug_struct("Plain")
                .field("username", username)
                .field("password", &"[REDACTED]")
                .finish(),
            Self::Login { username, .. } => f
                .debug_struct("Login")
                .field("username", username)
                .field("password", &"[REDACTED]")
                .finish(),
            Self::XOAuth2 { username, .. } => f
                .debug_struct("XOAuth2")
                .field("username", username)
                .field("access_token", &"[REDACTED]")
                .finish(),
        }
    }
}

/// Connection & protocol configuration for an SMTP submission endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmtpConfig {
    pub host: String,
    pub port: u16,
    pub security: TransportSecurity,
    pub auth: SmtpAuth,
    /// Optional delegated shared mailbox email (e.g. Microsoft 365 `shared@org.com`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shared_mailbox: Option<String>,
    /// Delegated SASL `XOAUTH2` formatting mode (defaults to Exchange Online shared-user format).
    #[serde(default)]
    pub delegated_auth_mode: DelegatedMailboxAuthMode,
    /// Client hostname advertised in `EHLO` (defaults to `"corvus.local"`).
    pub ehlo_domain: String,
    /// Request RFC 3461 DSN (`NOTIFY=FAILURE,DELAY`) when server advertises `DSN`.
    pub request_dsn: bool,
    /// Per-command socket timeout in milliseconds (default 30s).
    pub io_timeout_ms: u64,
}

impl SmtpConfig {
    /// Creates an implicit-TLS SMTPS (`465`) configuration.
    #[must_use]
    pub fn smtps(host: impl Into<String>, auth: SmtpAuth) -> Self {
        Self {
            host: host.into(),
            port: 465,
            security: TransportSecurity::ImplicitTls,
            auth,
            shared_mailbox: None,
            delegated_auth_mode: DelegatedMailboxAuthMode::ExchangeSharedUser,
            ehlo_domain: "corvus.local".to_owned(),
            request_dsn: false,
            io_timeout_ms: 30_000,
        }
    }

    #[must_use]
    pub const fn io_timeout(&self) -> Duration {
        Duration::from_millis(self.io_timeout_ms)
    }
}

/// Capabilities advertised by the SMTP server in response to `EHLO`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SmtpCapabilities {
    pub starttls: bool,
    pub auth_mechanisms: BTreeSet<String>,
    pub max_size_bytes: Option<u64>,
    pub eight_bit_mime: bool,
    pub smtputf8: bool,
    pub dsn: bool,
    pub pipelining: bool,
}

/// Parsed SMTP response code and lines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SmtpReply {
    pub code: u16,
    pub lines: Vec<String>,
}

impl SmtpReply {
    #[must_use]
    pub fn summary(&self) -> String {
        format!("{} {}", self.code, self.lines.join(" | "))
    }
}

/// Reusable async SMTP submission client backed by an injectable [`MailConnector`].
#[derive(Clone)]
pub struct SmtpClient {
    config: SmtpConfig,
    connector: Arc<dyn MailConnector>,
}

impl SmtpClient {
    /// Builds an [`SmtpClient`] using the default production [`crate::transport::RuntimeNetConnector`].
    #[must_use]
    pub fn new(config: SmtpConfig) -> Self {
        Self {
            config,
            connector: default_connector(),
        }
    }

    /// Builds an [`SmtpClient`] with an injected [`MailConnector`].
    #[must_use]
    pub fn with_connector(config: SmtpConfig, connector: Arc<dyn MailConnector>) -> Self {
        Self { config, connector }
    }

    #[must_use]
    pub fn config(&self) -> &SmtpConfig {
        &self.config
    }

    /// Verifies connectivity, TLS/STARTTLS upgrade, EHLO capabilities, and authentication.
    pub async fn test_connection(&self, ctx: &DriverCtx) -> DriverResult<SmtpCapabilities> {
        let (mut stream, caps) = self.connect_and_auth(ctx).await?;
        send_cmd(&mut stream, "NOOP").await?;
        let noop_reply = read_reply(&mut stream).await?;
        expect_code(&noop_reply, &[250])?;
        let _ = send_cmd(&mut stream, "QUIT").await;
        let _ = read_reply(&mut stream).await;
        Ok(caps)
    }

    /// Submits a verified RFC 5322 message over SMTP while enforcing the crash-safe
    /// `data_dot_sent` fence:
    /// - I/O errors **before** transmitting the final `.\r\n` terminator return
    ///   `DriverError::Transport` / `DriverError::Transient` (safe to retry).
    /// - I/O errors, EOF, or timeouts **on or after** transmitting the final `.\r\n`
    ///   terminator return `DriverError::AmbiguousSend` so Corvus parks the message in
    ///   `AutomationState::MaybeSent` and never double-sends.
    pub(crate) async fn submit_payload(
        &self,
        ctx: &DriverCtx,
        payload: &RawMimePayload,
    ) -> DriverResult<SendResult> {
        if payload.envelope_recipients.is_empty() {
            return Err(DriverError::InvalidInput {
                detail: "SMTP outbound submission must have at least one envelope recipient"
                    .to_owned(),
            });
        }

        validate_envelope_addr(&payload.from.address)?;
        for rcpt in &payload.envelope_recipients {
            validate_envelope_addr(rcpt)?;
        }

        let (mut stream, caps) = self.connect_and_auth(ctx).await?;

        let raw_len = payload.raw_mime.len() as u64;
        if let Some(max_size) = caps.max_size_bytes
            && max_size > 0
            && raw_len > max_size
        {
            return Err(DriverError::InvalidInput {
                detail: format!(
                    "message size ({raw_len} bytes) exceeds SMTP server SIZE limit ({max_size} bytes)"
                ),
            });
        }

        let needs_utf8 = !payload.from.address.is_ascii()
            || payload.envelope_recipients.iter().any(|r| !r.is_ascii());
        let has_8bit_body = payload.raw_mime.iter().any(|&b| b >= 0x80);

        let mut mail_from = format!("MAIL FROM:<{}>", payload.from.address);
        if caps.max_size_bytes.is_some() {
            mail_from.push_str(&format!(" SIZE={raw_len}"));
        }
        if has_8bit_body && caps.eight_bit_mime {
            mail_from.push_str(" BODY=8BITMIME");
        }
        if (needs_utf8 || has_8bit_body) && caps.smtputf8 {
            mail_from.push_str(" SMTPUTF8");
        }
        if self.config.request_dsn && caps.dsn {
            mail_from.push_str(" RET=HDRS");
        }

        let mut rcpt_cmds = Vec::with_capacity(payload.envelope_recipients.len());
        for rcpt in &payload.envelope_recipients {
            let mut cmd = format!("RCPT TO:<{rcpt}>");
            if self.config.request_dsn && caps.dsn {
                cmd.push_str(" NOTIFY=FAILURE,DELAY");
            }
            rcpt_cmds.push(cmd);
        }

        if caps.pipelining {
            let mut batch = String::new();
            batch.push_str(&mail_from);
            batch.push_str("\r\n");
            for cmd in &rcpt_cmds {
                batch.push_str(cmd);
                batch.push_str("\r\n");
            }
            batch.push_str("DATA\r\n");
            stream.write_all_and_flush(batch.as_bytes()).await?;

            let mail_reply = read_reply(&mut stream).await?;
            expect_code(&mail_reply, &[250])?;
            for _ in &rcpt_cmds {
                let rcpt_reply = read_reply(&mut stream).await?;
                expect_code(&rcpt_reply, &[250, 251])?;
            }
            let data_reply = read_reply(&mut stream).await?;
            expect_code(&data_reply, &[354])?;
        } else {
            send_cmd(&mut stream, &mail_from).await?;
            let mail_reply = read_reply(&mut stream).await?;
            expect_code(&mail_reply, &[250])?;

            for cmd in &rcpt_cmds {
                send_cmd(&mut stream, cmd).await?;
                let rcpt_reply = read_reply(&mut stream).await?;
                expect_code(&rcpt_reply, &[250, 251])?;
            }

            send_cmd(&mut stream, "DATA").await?;
            let data_reply = read_reply(&mut stream).await?;
            expect_code(&data_reply, &[354])?;
        }

        let stuffed_body = dot_stuff_rfc5322(&payload.raw_mime);
        let final_reply = transmit_data_with_dot_fence(&mut stream, &stuffed_body).await?;

        // Explicit 4xx/5xx reply AFTER `.` means the server definitively rejected delivery.
        expect_code(&final_reply, &[250])?;

        let submission_id = extract_queue_id(&final_reply);
        let _ = send_cmd(&mut stream, "QUIT").await;
        let _ = read_reply(&mut stream).await;

        Ok(SendResult {
            remote_message_id: Some(payload.message_id.clone()),
            remote_submission_id: submission_id,
            held_until: None,
            sent_copy_filed: false,
        })
    }

    async fn connect_and_auth(
        &self,
        ctx: &DriverCtx,
    ) -> DriverResult<(LineStream, SmtpCapabilities)> {
        let mut stream = LineStream::connect(
            self.connector.as_ref(),
            ctx,
            &self.config.host,
            self.config.port,
            self.config.security,
            self.config.io_timeout(),
        )
        .await?;

        let greeting = read_reply(&mut stream).await?;
        expect_code(&greeting, &[220])?;

        let mut caps = send_ehlo(&mut stream, &self.config.ehlo_domain).await?;

        if self.config.security == TransportSecurity::StartTls && !stream.is_tls() {
            if !caps.starttls {
                return Err(DriverError::Transport {
                    detail: "SMTP server does not advertise STARTTLS".to_owned(),
                });
            }
            send_cmd(&mut stream, "STARTTLS").await?;
            let reply = read_reply(&mut stream).await?;
            expect_code(&reply, &[220])?;

            // Enforces CVE-2021-3618 pre-STARTTLS empty-buffer guard before upgrading to TLS.
            stream = stream
                .upgrade_starttls(self.connector.as_ref(), ctx, &self.config.host)
                .await?;
            // RFC 3207 §4.2: discard pre-TLS EHLO knowledge and re-issue EHLO over TLS.
            caps = send_ehlo(&mut stream, &self.config.ehlo_domain).await?;
        }

        self.authenticate(&mut stream, &caps).await?;
        Ok((stream, caps))
    }

    async fn authenticate(
        &self,
        stream: &mut LineStream,
        caps: &SmtpCapabilities,
    ) -> DriverResult<()> {
        match &self.config.auth {
            SmtpAuth::None => Ok(()),
            SmtpAuth::Plain { username, password } => {
                validate_auth_secret(username, "username")?;
                validate_auth_secret(password, "password")?;
                let authzid = self.config.shared_mailbox.as_deref().unwrap_or("");
                validate_auth_secret(authzid, "shared mailbox authzid")?;
                let mut raw =
                    Vec::with_capacity(authzid.len() + username.len() + password.len() + 2);
                raw.extend_from_slice(authzid.as_bytes());
                raw.push(0);
                raw.extend_from_slice(username.as_bytes());
                raw.push(0);
                raw.extend_from_slice(password.as_bytes());
                let encoded = BASE64_STANDARD.encode(&raw);

                send_cmd(stream, &format!("AUTH PLAIN {encoded}")).await?;
                let reply = read_reply(stream).await?;
                expect_auth_ok(&reply)
            }
            SmtpAuth::Login { username, password } => {
                validate_auth_secret(username, "username")?;
                validate_auth_secret(password, "password")?;
                send_cmd(stream, "AUTH LOGIN").await?;
                let r1 = read_reply(stream).await?;
                expect_code(&r1, &[334])?;
                send_cmd(stream, &BASE64_STANDARD.encode(username.as_bytes())).await?;
                let r2 = read_reply(stream).await?;
                expect_code(&r2, &[334])?;
                send_cmd(stream, &BASE64_STANDARD.encode(password.as_bytes())).await?;
                let r3 = read_reply(stream).await?;
                expect_auth_ok(&r3)
            }
            SmtpAuth::XOAuth2 {
                username,
                access_token,
            } => {
                if !caps.auth_mechanisms.is_empty() && !caps.auth_mechanisms.contains("XOAUTH2") {
                    return Err(DriverError::AuthRequired {
                        detail: "SMTP server does not advertise AUTH XOAUTH2".to_owned(),
                    });
                }
                let encoded = build_delegated_xoauth2_initial_response(
                    username,
                    self.config.shared_mailbox.as_deref(),
                    access_token,
                    self.config.delegated_auth_mode,
                )?;
                send_cmd(stream, &format!("AUTH XOAUTH2 {encoded}")).await?;
                let reply = read_reply(stream).await?;
                if reply.code == 334 {
                    // XOAUTH2 error challenge — send empty line to elicit final 535.
                    send_cmd(stream, "").await?;
                    let err_reply = read_reply(stream).await?;
                    return Err(DriverError::AuthRequired {
                        detail: format!("SMTP XOAUTH2 rejected: {}", err_reply.summary()),
                    });
                }
                expect_auth_ok(&reply)
            }
        }
    }
}

/// Applies RFC 5321 §4.5.2 dot-stuffing and CRLF normalization to an RFC 5322 message body
/// WITHOUT appending the terminating `.\r\n` line (which is transmitted separately behind
/// the crash-safe `data_dot_sent` fence).
#[must_use]
pub fn dot_stuff_rfc5322(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len() + 64);
    let mut at_line_start = true;
    let mut i = 0usize;

    while i < raw.len() {
        let b = raw[i];
        if at_line_start && b == b'.' {
            out.push(b'.');
        }
        if b == b'\r' {
            out.extend_from_slice(b"\r\n");
            i += if raw.get(i + 1) == Some(&b'\n') { 2 } else { 1 };
            at_line_start = true;
            continue;
        }
        if b == b'\n' {
            out.extend_from_slice(b"\r\n");
            i += 1;
            at_line_start = true;
            continue;
        }
        out.push(b);
        at_line_start = false;
        i += 1;
    }

    if !out.ends_with(b"\r\n") {
        out.extend_from_slice(b"\r\n");
    }
    out
}

/// Parses `EHLO` response lines into structured [`SmtpCapabilities`].
#[must_use]
pub fn parse_ehlo_capabilities(lines: &[String]) -> SmtpCapabilities {
    let mut caps = SmtpCapabilities::default();
    for line in lines.iter().skip(1) {
        let trimmed = line.trim();
        let mut parts = trimmed.split_ascii_whitespace();
        let Some(keyword) = parts.next() else {
            continue;
        };
        match keyword.to_ascii_uppercase().as_str() {
            "STARTTLS" => caps.starttls = true,
            "8BITMIME" => caps.eight_bit_mime = true,
            "SMTPUTF8" => caps.smtputf8 = true,
            "DSN" => caps.dsn = true,
            "PIPELINING" => caps.pipelining = true,
            "SIZE" => {
                let limit = parts
                    .next()
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0);
                caps.max_size_bytes = Some(limit);
            }
            "AUTH" => {
                for mech in parts {
                    caps.auth_mechanisms.insert(mech.to_ascii_uppercase());
                }
            }
            other => {
                if let Some(rest) = other.strip_prefix("AUTH=") {
                    if !rest.is_empty() {
                        caps.auth_mechanisms.insert(rest.to_owned());
                    }
                    for mech in parts {
                        caps.auth_mechanisms.insert(mech.to_ascii_uppercase());
                    }
                }
            }
        }
    }
    caps
}

async fn send_ehlo(stream: &mut LineStream, domain: &str) -> DriverResult<SmtpCapabilities> {
    let ehlo = validate_ehlo_domain(domain)?;
    send_cmd(stream, &format!("EHLO {ehlo}")).await?;
    let reply = read_reply(stream).await?;
    expect_code(&reply, &[250])?;
    Ok(parse_ehlo_capabilities(&reply.lines))
}

fn validate_ehlo_domain(domain: &str) -> DriverResult<&str> {
    if domain.bytes().any(|b| b <= 0x1f || b == 0x7f) {
        return Err(DriverError::InvalidInput {
            detail: "SMTP EHLO domain contains forbidden control characters".to_owned(),
        });
    }
    let trimmed = domain.trim();
    if trimmed.is_empty() {
        return Ok("corvus.local");
    }
    if trimmed
        .bytes()
        .any(|b| b.is_ascii_whitespace() || !b.is_ascii())
    {
        return Err(DriverError::InvalidInput {
            detail: format!("invalid SMTP EHLO domain '{trimmed}'"),
        });
    }
    Ok(trimmed)
}

async fn send_cmd(stream: &mut LineStream, line: &str) -> DriverResult<()> {
    stream
        .write_all_and_flush(format!("{line}\r\n").as_bytes())
        .await
}

async fn transmit_data_with_dot_fence(
    stream: &mut LineStream,
    stuffed_body: &[u8],
) -> DriverResult<SmtpReply> {
    let mut data_dot_sent = false;
    let outcome = async {
        // Transmit message body strictly before crossing the dot fence.
        stream.write_all_and_flush(stuffed_body).await?;
        // Cross the crash-safe fence: the server may accept the message as soon as `.\r\n` arrives.
        data_dot_sent = true;
        stream.write_all_and_flush(b".\r\n").await?;
        read_reply(stream).await
    }
    .await;

    match outcome {
        Ok(reply) => Ok(reply),
        Err(err) if data_dot_sent => Err(DriverError::AmbiguousSend {
            reason: format!(
                "SMTP transport failed after crossing DATA '.' terminator fence: {err}"
            ),
        }),
        Err(err) => Err(err),
    }
}

async fn read_reply(stream: &mut LineStream) -> DriverResult<SmtpReply> {
    let mut lines = Vec::new();

    loop {
        if lines.len() >= MAX_SMTP_REPLY_LINES {
            return Err(DriverError::Transport {
                detail: format!("SMTP reply exceeded maximum of {MAX_SMTP_REPLY_LINES} lines"),
            });
        }
        let line = stream.read_line(DEFAULT_MAX_LINE_BYTES).await?;
        let code_str = line.get(..3).ok_or_else(|| DriverError::Transport {
            detail: format!("malformed short SMTP reply line: '{line}'"),
        })?;
        let code = code_str
            .parse::<u16>()
            .map_err(|_| DriverError::Transport {
                detail: format!("non-numeric SMTP reply code in '{line}'"),
            })?;
        let sep = line.as_bytes().get(3).copied().unwrap_or(b' ');
        if sep != b' ' && sep != b'-' {
            return Err(DriverError::Transport {
                detail: format!("unexpected SMTP reply continuation separator in '{line}'"),
            });
        }
        let text = line.get(4..).unwrap_or("").to_owned();
        lines.push(text);

        if sep == b' ' {
            return Ok(SmtpReply { code, lines });
        }
    }
}

fn expect_code(reply: &SmtpReply, expected: &[u16]) -> DriverResult<()> {
    if expected.contains(&reply.code) {
        return Ok(());
    }
    Err(map_smtp_error_reply(reply))
}

fn expect_auth_ok(reply: &SmtpReply) -> DriverResult<()> {
    if reply.code == 235 {
        return Ok(());
    }
    Err(DriverError::AuthRequired {
        detail: format!("SMTP authentication failed: {}", reply.summary()),
    })
}

fn map_smtp_error_reply(reply: &SmtpReply) -> DriverError {
    match reply.code {
        530 | 534 | 535 | 538 => DriverError::AuthRequired {
            detail: reply.summary(),
        },
        421 | 450 | 451 | 452 => {
            if reply
                .lines
                .iter()
                .any(|l| l.to_ascii_lowercase().contains("rate"))
            {
                DriverError::RateLimited {
                    detail: reply.summary(),
                    retry_after_secs: None,
                }
            } else {
                DriverError::Transient {
                    detail: reply.summary(),
                }
            }
        }
        500..=599 => DriverError::InvalidInput {
            detail: format!("SMTP permanent error: {}", reply.summary()),
        },
        _ => DriverError::Transient {
            detail: format!("unexpected SMTP reply: {}", reply.summary()),
        },
    }
}

fn extract_queue_id(reply: &SmtpReply) -> Option<String> {
    let first = reply.lines.first()?;
    let lower = first.to_ascii_lowercase();
    for marker in ["queued as ", "id=", "ok "] {
        if let Some(idx) = lower.find(marker) {
            let tail = &first[idx + marker.len()..];
            if let Some(tok) = tail.split_ascii_whitespace().next() {
                let cleaned = tok.trim_matches(|c| c == ';' || c == ',');
                if !cleaned.is_empty() {
                    return Some(cleaned.to_owned());
                }
            }
        }
    }
    None
}

fn validate_envelope_addr(addr: &str) -> DriverResult<()> {
    if addr.is_empty()
        || addr
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || b == b'>' || b == b'<')
    {
        return Err(DriverError::InvalidInput {
            detail: format!("invalid SMTP envelope address '{addr}'"),
        });
    }
    Ok(())
}

fn validate_auth_secret(value: &str, label: &str) -> DriverResult<()> {
    if value.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
        return Err(DriverError::AuthRequired {
            detail: format!("SMTP {label} contains forbidden control characters"),
        });
    }
    Ok(())
}

/// Defense-in-depth RFC 3834 stamping: if `VerifiedOutbound::stamp_auto_submitted()` is `true`
/// and `payload.raw_mime` does not already carry an `Auto-Submitted` header, prepends
/// `Auto-Submitted: auto-generated\r\n`.
pub(crate) fn apply_auto_submitted_if_required(payload: &mut RawMimePayload, stamp: bool) {
    if !stamp {
        return;
    }
    if let std::borrow::Cow::Owned(stamped) =
        mime_context::ensure_auto_submitted_header(&payload.raw_mime)
    {
        payload.raw_mime = Bytes::from(stamped);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::transport::MailStream;
    use tokio::io::AsyncWriteExt;
    use tokio::net::{TcpListener, TcpStream};

    async fn read_reply_from_raw_bytes(payload: &'static [u8]) -> DriverResult<SmtpReply> {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            socket.write_all(payload).await.unwrap();
            socket.shutdown().await.unwrap();
        });

        let client = TcpStream::connect(addr).await.unwrap();
        let mut line_stream = LineStream::new(MailStream::Plain(client), Duration::from_secs(2));
        let res = read_reply(&mut line_stream).await;
        server.await.unwrap();
        res
    }

    #[tokio::test]
    async fn read_reply_rejects_invalid_utf8_bytes_at_code_and_sep_without_panicking() {
        for malformed in [
            &b"2\xff\r\n"[..],
            &b"25\xff\r\n"[..],
            &b"250\xff\r\n"[..],
            &b"\xff\xff\xff\r\n"[..],
        ] {
            let err = read_reply_from_raw_bytes(malformed).await.unwrap_err();
            assert!(
                matches!(err, DriverError::Transport { .. }),
                "expected DriverError::Transport for {malformed:?}, got {err:?}"
            );
        }

        let short_ok = read_reply_from_raw_bytes(b"250\r\n").await.unwrap();
        assert_eq!(short_ok.code, 250);
        assert_eq!(short_ok.lines, vec![""]);
    }
}
