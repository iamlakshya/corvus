//! POP3 [`engine::MailDriver`] implementation (RFC 1939 / RFC 2595 `STLS` / `UIDL`)
//! with CVE-2021-3618 pre-STARTTLS guard, `USER`/`PASS`/`AUTH XOAUTH2`, `TOP`/`RETR`,
//! optional paired SMTP send, and a **crash-safe pre-`QUIT` commit fence**.

use std::collections::BTreeSet;
use std::io::Cursor;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use core_model::{
    Container, ContainerId, ContainerKind, Keyword, SearchQueryAst, StandardContainerRole,
};
use engine::{
    BoxAsyncRead, ContainerCreateInput, ContainerUpdateInput, DraftUploadResult, DriverCtx,
    DriverError, DriverResult, MailDriver, MailDriverCapabilities, MessageMutation, RawMimePayload,
    SendResult, ServerQuirkProfile, SyncBatch, VerifiedOutbound,
};
use runtime_net::build_xoauth2_initial_response;
use serde::{Deserialize, Serialize};

use crate::quirks::validate_sasl_field;
use crate::smtp::{SmtpClient, SmtpConfig, apply_auto_submitted_if_required};
use crate::transport::{
    DEFAULT_MAX_LINE_BYTES, LineStream, MailConnector, TransportSecurity, default_connector,
};

/// Maximum total bytes accepted in a single multi-line POP3 response (64 MiB).
const MAX_POP3_RESPONSE_BYTES: usize = 64 * 1024 * 1024;

/// Maximum number of lines accepted in a single multi-line POP3 response.
const MAX_POP3_MULTILINE_COUNT: usize = 200_000;

/// POP3 authentication method.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Pop3Auth {
    UserPass {
        username: String,
        password: String,
    },
    XOAuth2 {
        username: String,
        access_token: String,
    },
}

impl std::fmt::Debug for Pop3Auth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UserPass { username, .. } => f
                .debug_struct("UserPass")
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

/// Configuration for [`Pop3MailDriver`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pop3Config {
    pub host: String,
    pub port: u16,
    pub security: TransportSecurity,
    pub auth: Pop3Auth,
    /// When `true`, deletes fetched messages on the POP3 server ONLY AFTER the durable
    /// commit sink returns `Ok(())` (crash-safe pre-`QUIT` fence).
    pub delete_after_fetch: bool,
    /// If `Some(n)`, fetches headers + first `n` body lines via `TOP` instead of full `RETR`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub top_preview_lines: Option<u32>,
    /// Maximum unseen messages fetched per `sync_delta` batch.
    pub batch_limit: usize,
    /// Per-command socket timeout in milliseconds (default 30s).
    pub io_timeout_ms: u64,
}

impl Pop3Config {
    /// Creates an implicit-TLS POP3S (`995`) configuration with `delete_after_fetch = false`.
    #[must_use]
    pub fn pop3s(host: impl Into<String>, auth: Pop3Auth) -> Self {
        Self {
            host: host.into(),
            port: 995,
            security: TransportSecurity::ImplicitTls,
            auth,
            delete_after_fetch: false,
            top_preview_lines: None,
            batch_limit: 50,
            io_timeout_ms: 30_000,
        }
    }

    #[must_use]
    pub const fn io_timeout(&self) -> Duration {
        Duration::from_millis(self.io_timeout_ms)
    }
}

/// Incremental POP3 `UIDL` checkpoint stored in `SyncBatch::next_checkpoint`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Pop3Checkpoint {
    pub seen_uidls: BTreeSet<String>,
}

impl Pop3Checkpoint {
    pub fn decode(raw: Option<&str>) -> DriverResult<Self> {
        let Some(text) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
            return Ok(Self::default());
        };
        serde_json::from_str(text).map_err(|err| DriverError::InvalidInput {
            detail: format!("invalid POP3 checkpoint JSON: {err}"),
        })
    }

    pub fn encode(&self) -> DriverResult<String> {
        serde_json::to_string(self).map_err(|err| DriverError::InvalidInput {
            detail: format!("failed to serialize POP3 checkpoint: {err}"),
        })
    }
}

/// A message retrieved from POP3 via `RETR` or `TOP`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pop3FetchedMessage {
    pub uidl: String,
    pub msg_num: u32,
    pub raw_bytes: Bytes,
    pub is_preview_only: bool,
}

/// Durable commit sink invoked BEFORE POP3 issues `DELE` + `QUIT`.
///
/// If [`Self::commit_message`] returns `Err(_)`, [`Pop3MailDriver::sync_delta`] aborts
/// immediately WITHOUT issuing `DELE` or `QUIT` (ensuring zero message loss on crash).
#[async_trait]
pub trait Pop3MessageSink: Send + Sync {
    async fn commit_message(&self, message: Pop3FetchedMessage) -> DriverResult<()>;
}

/// Default no-op sink accepting messages when callers only track checkpoints.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopPop3Sink;

#[async_trait]
impl Pop3MessageSink for NoopPop3Sink {
    async fn commit_message(&self, _message: Pop3FetchedMessage) -> DriverResult<()> {
        Ok(())
    }
}

/// POP3 [`engine::MailDriver`] with optional paired [`SmtpClient`] for outbound delivery.
pub struct Pop3MailDriver {
    config: Pop3Config,
    smtp_client: Option<SmtpClient>,
    connector: Arc<dyn MailConnector>,
    sink: Arc<dyn Pop3MessageSink>,
}

impl Pop3MailDriver {
    /// Creates a [`Pop3MailDriver`] backed by `EndpointRuntime`.
    #[must_use]
    pub fn new(config: Pop3Config, smtp_config: Option<SmtpConfig>) -> Self {
        Self::with_connector(config, smtp_config, default_connector())
    }

    /// Creates a [`Pop3MailDriver`] with an injectable [`MailConnector`].
    #[must_use]
    pub fn with_connector(
        config: Pop3Config,
        smtp_config: Option<SmtpConfig>,
        connector: Arc<dyn MailConnector>,
    ) -> Self {
        let smtp_client =
            smtp_config.map(|cfg| SmtpClient::with_connector(cfg, Arc::clone(&connector)));
        Self {
            config,
            smtp_client,
            connector,
            sink: Arc::new(NoopPop3Sink),
        }
    }

    /// Attaches a durable [`Pop3MessageSink`] that fences server-side `DELE` + `QUIT`.
    #[must_use]
    pub fn with_sink(mut self, sink: Arc<dyn Pop3MessageSink>) -> Self {
        self.sink = sink;
        self
    }

    async fn connect_and_auth(&self, ctx: &DriverCtx) -> DriverResult<LineStream> {
        let mut stream = LineStream::connect(
            self.connector.as_ref(),
            ctx,
            &self.config.host,
            self.config.port,
            self.config.security,
            self.config.io_timeout(),
        )
        .await?;

        let greeting = stream.read_line(DEFAULT_MAX_LINE_BYTES).await?;
        expect_ok(&greeting, "POP3 greeting")?;

        if self.config.security == TransportSecurity::StartTls && !stream.is_tls() {
            send_pop3_cmd(&mut stream, "STLS").await?;
            let resp = stream.read_line(DEFAULT_MAX_LINE_BYTES).await?;
            expect_ok(&resp, "STLS")?;

            // Enforces CVE-2021-3618 pre-STARTTLS empty-buffer guard before upgrading to TLS.
            stream = stream
                .upgrade_starttls(self.connector.as_ref(), ctx, &self.config.host)
                .await?;
        }

        match &self.config.auth {
            Pop3Auth::UserPass { username, password } => {
                validate_pop3_username(username)?;
                validate_pop3_password(password)?;
                send_pop3_cmd(&mut stream, &format!("USER {username}")).await?;
                let u_resp = stream.read_line(DEFAULT_MAX_LINE_BYTES).await?;
                expect_auth_ok(&u_resp)?;

                send_pop3_cmd(&mut stream, &format!("PASS {password}")).await?;
                let p_resp = stream.read_line(DEFAULT_MAX_LINE_BYTES).await?;
                expect_auth_ok(&p_resp)?;
            }
            Pop3Auth::XOAuth2 {
                username,
                access_token,
            } => {
                validate_sasl_field(username, "username")?;
                validate_sasl_field(access_token, "access token")?;
                let b64 = build_xoauth2_initial_response(username, access_token)
                    .map_err(DriverError::from)?;
                send_pop3_cmd(&mut stream, &format!("AUTH XOAUTH2 {b64}")).await?;
                let resp = stream.read_line(DEFAULT_MAX_LINE_BYTES).await?;
                if resp == "+" || resp == "+ " {
                    // Server requested challenge-response without inline initial response.
                    send_pop3_cmd(&mut stream, &b64).await?;
                    let resp2 = stream.read_line(DEFAULT_MAX_LINE_BYTES).await?;
                    expect_auth_ok(&resp2)?;
                } else if resp.starts_with("+ ") {
                    // Non-empty XOAUTH2 error challenge — acknowledge with empty CRLF to get -ERR.
                    send_pop3_cmd(&mut stream, "").await?;
                    let err_resp = stream.read_line(DEFAULT_MAX_LINE_BYTES).await?;
                    return Err(DriverError::AuthRequired {
                        detail: format!("POP3 XOAUTH2 rejected: '{err_resp}'"),
                    });
                } else {
                    expect_auth_ok(&resp)?;
                }
            }
        }

        Ok(stream)
    }

    async fn list_uidls(stream: &mut LineStream) -> DriverResult<Vec<(u32, String)>> {
        send_pop3_cmd(stream, "UIDL").await?;
        let head = stream.read_line(DEFAULT_MAX_LINE_BYTES).await?;
        expect_ok(&head, "UIDL")?;
        let lines = read_multiline_lines(stream).await?;
        let mut out = Vec::with_capacity(lines.len());
        for line in lines {
            let mut parts = line.split_ascii_whitespace();
            if let (Some(num_s), Some(uidl)) = (parts.next(), parts.next())
                && let Ok(num) = num_s.parse::<u32>()
            {
                out.push((num, uidl.to_owned()));
            }
        }
        Ok(out)
    }

    async fn fetch_message_bytes(
        &self,
        stream: &mut LineStream,
        msg_num: u32,
        force_full_retr: bool,
    ) -> DriverResult<(Bytes, bool)> {
        let (cmd, is_preview) = match self.config.top_preview_lines {
            Some(lines) if !force_full_retr => (format!("TOP {msg_num} {lines}"), true),
            _ => (format!("RETR {msg_num}"), false),
        };
        send_pop3_cmd(stream, &cmd).await?;
        let head = stream.read_line(DEFAULT_MAX_LINE_BYTES).await?;
        expect_ok(&head, &cmd)?;
        let lines = read_multiline_lines(stream).await?;
        let mut raw = Vec::new();
        for line in lines {
            raw.extend_from_slice(line.as_bytes());
            raw.extend_from_slice(b"\r\n");
        }
        Ok((Bytes::from(raw), is_preview))
    }
}

#[async_trait]
impl MailDriver for Pop3MailDriver {
    fn capabilities(&self) -> MailDriverCapabilities {
        MailDriverCapabilities {
            multi_mailbox_per_message: false,
            server_threading: false,
            supports_push: false,
            syncs_drafts_to_server: false,
            submission_auto_files_sent: false,
            supports_server_held_send: false,
            supports_server_search: false,
            quirks: ServerQuirkProfile {
                profile_name: "pop3".to_owned(),
                max_concurrent_connections: 1,
                supports_move: false,
                supports_expunge: true,
                delegated_shared_mailbox: false,
                max_message_size_bytes: None,
                max_held_send_secs: None,
            },
        }
    }

    async fn sync_containers(&self, ctx: &DriverCtx) -> DriverResult<Vec<Container>> {
        let mut stream = self.connect_and_auth(ctx).await?;
        send_pop3_cmd(&mut stream, "STAT").await?;
        let stat = stream.read_line(DEFAULT_MAX_LINE_BYTES).await?;
        expect_ok(&stat, "STAT")?;
        let count = stat
            .split_ascii_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        let _ = send_pop3_cmd(&mut stream, "QUIT").await;
        let _ = stream.read_line(DEFAULT_MAX_LINE_BYTES).await;

        Ok(vec![Container {
            id: ContainerId::new_v7(),
            account_id: ctx.account_id,
            parent_id: None,
            name: "Inbox".to_owned(),
            full_path: "INBOX".to_owned(),
            kind: ContainerKind::Folder,
            role: Some(StandardContainerRole::Inbox),
            role_override: None,
            is_exclusive: true,
            is_selectable: true,
            sync_enabled: true,
            visible: true,
            oldest_first: false,
            color: None,
            total_messages: count,
            unread_messages: count,
        }])
    }

    async fn create_container(
        &self,
        _ctx: &DriverCtx,
        _input: &ContainerCreateInput,
    ) -> DriverResult<Container> {
        Err(DriverError::NotSupported {
            detail: "POP3 does not support creating server-side folders".to_owned(),
        })
    }

    async fn update_container(
        &self,
        _ctx: &DriverCtx,
        _remote_id: &str,
        _input: &ContainerUpdateInput,
    ) -> DriverResult<Container> {
        Err(DriverError::NotSupported {
            detail: "POP3 does not support renaming or modifying server-side folders".to_owned(),
        })
    }

    async fn delete_container(&self, _ctx: &DriverCtx, _remote_id: &str) -> DriverResult<()> {
        Err(DriverError::NotSupported {
            detail: "POP3 does not support deleting server-side folders".to_owned(),
        })
    }

    async fn sync_delta(
        &self,
        ctx: &DriverCtx,
        checkpoint: Option<&str>,
    ) -> DriverResult<SyncBatch> {
        let mut cp = Pop3Checkpoint::decode(checkpoint)?;
        let mut stream = self.connect_and_auth(ctx).await?;
        let uidls = Self::list_uidls(&mut stream).await?;

        let unseen: Vec<(u32, String)> = uidls
            .into_iter()
            .filter(|(_, uidl)| !cp.seen_uidls.contains(uidl))
            .collect();

        let batch_limit = self.config.batch_limit.max(1);
        let has_more = unseen.len() > batch_limit;
        let to_fetch = unseen.into_iter().take(batch_limit);

        let mut committed_nums: Vec<u32> = Vec::new();
        let mut upserted_count = 0usize;

        // PHASE 1: Fetch AND durably commit every message BEFORE issuing any `DELE`.
        for (msg_num, uidl) in to_fetch {
            let (raw_bytes, is_preview_only) = self
                .fetch_message_bytes(&mut stream, msg_num, false)
                .await?;
            let fetched = Pop3FetchedMessage {
                uidl: uidl.clone(),
                msg_num,
                raw_bytes,
                is_preview_only,
            };

            // CRASH-SAFE PRE-QUIT FENCE:
            // If committing fails, return immediately WITHOUT sending `DELE` or `QUIT`
            // so the POP3 server rolls back and preserves every message.
            self.sink.commit_message(fetched).await?;

            cp.seen_uidls.insert(uidl);
            committed_nums.push(msg_num);
            upserted_count += 1;
        }

        // PHASE 2: Only after every message in this batch is durably committed,
        // issue `DELE` for committed messages (when `delete_after_fetch` is enabled)
        // and finalize with `QUIT` (entering POP3 UPDATE state).
        let mut deleted_count = 0usize;
        if self.config.delete_after_fetch {
            for msg_num in committed_nums {
                send_pop3_cmd(&mut stream, &format!("DELE {msg_num}")).await?;
                let del_resp = stream.read_line(DEFAULT_MAX_LINE_BYTES).await?;
                expect_ok(&del_resp, "DELE")?;
                deleted_count += 1;
            }
        }

        send_pop3_cmd(&mut stream, "QUIT").await?;
        let quit_resp = stream.read_line(DEFAULT_MAX_LINE_BYTES).await?;
        expect_ok(&quit_resp, "QUIT")?;

        Ok(SyncBatch {
            next_checkpoint: Some(cp.encode()?),
            has_more,
            upserted_count,
            deleted_count,
        })
    }

    async fn fetch_raw_message(&self, ctx: &DriverCtx, remote_id: &str) -> DriverResult<Bytes> {
        let mut stream = self.connect_and_auth(ctx).await?;
        let uidls = Self::list_uidls(&mut stream).await?;
        let msg_num = uidls
            .into_iter()
            .find(|(_, uidl)| uidl == remote_id)
            .map(|(n, _)| n)
            .ok_or_else(|| DriverError::NotFound {
                resource: "pop3_message",
                id: remote_id.to_owned(),
            })?;

        let (raw, _) = self.fetch_message_bytes(&mut stream, msg_num, true).await?;
        let _ = send_pop3_cmd(&mut stream, "QUIT").await;
        let _ = stream.read_line(DEFAULT_MAX_LINE_BYTES).await;
        Ok(raw)
    }

    async fn fetch_attachment_stream(
        &self,
        ctx: &DriverCtx,
        remote_message_id: &str,
        part_id: &str,
    ) -> DriverResult<BoxAsyncRead> {
        let raw = self.fetch_raw_message(ctx, remote_message_id).await?;
        let parsed = mime_context::inbound::parse_raw_mime(&raw).map_err(|err| {
            DriverError::InvalidInput {
                detail: format!("failed to parse POP3 MIME payload: {err}"),
            }
        })?;
        let idx = part_id
            .parse::<usize>()
            .ok()
            .and_then(|n| n.checked_sub(1))
            .unwrap_or(0);
        let attachment = parsed
            .attachments
            .iter()
            .find(|a| a.filename.as_deref() == Some(part_id) || a.sha256_hex == part_id)
            .or_else(|| parsed.attachments.get(idx))
            .ok_or_else(|| DriverError::NotFound {
                resource: "attachment",
                id: format!("{remote_message_id}:{part_id}"),
            })?;
        Ok(Box::pin(Cursor::new(Bytes::from(attachment.bytes.clone()))))
    }

    async fn mutate_message(
        &self,
        _ctx: &DriverCtx,
        _remote_id: &str,
        _mutation: &MessageMutation,
    ) -> DriverResult<()> {
        Err(DriverError::NotSupported {
            detail: "POP3 does not support server-side flag or folder mutations".to_owned(),
        })
    }

    async fn append_raw_message(
        &self,
        _ctx: &DriverCtx,
        _remote_container_id: &str,
        _raw_mime: Bytes,
        _keywords: &[Keyword],
    ) -> DriverResult<String> {
        Err(DriverError::NotSupported {
            detail: "POP3 does not support uploading/appending messages".to_owned(),
        })
    }

    async fn purge_message(&self, ctx: &DriverCtx, remote_id: &str) -> DriverResult<()> {
        let mut stream = self.connect_and_auth(ctx).await?;
        let uidls = Self::list_uidls(&mut stream).await?;
        let msg_num = uidls
            .into_iter()
            .find(|(_, uidl)| uidl == remote_id)
            .map(|(n, _)| n)
            .ok_or_else(|| DriverError::NotFound {
                resource: "pop3_message",
                id: remote_id.to_owned(),
            })?;

        send_pop3_cmd(&mut stream, &format!("DELE {msg_num}")).await?;
        let del_resp = stream.read_line(DEFAULT_MAX_LINE_BYTES).await?;
        expect_ok(&del_resp, "DELE")?;

        send_pop3_cmd(&mut stream, "QUIT").await?;
        let quit_resp = stream.read_line(DEFAULT_MAX_LINE_BYTES).await?;
        expect_ok(&quit_resp, "QUIT")?;
        Ok(())
    }

    async fn upsert_draft(
        &self,
        _ctx: &DriverCtx,
        _existing_remote_id: Option<&str>,
        _raw_mime: Bytes,
    ) -> DriverResult<DraftUploadResult> {
        Err(DriverError::NotSupported {
            detail: "POP3 does not support server-side drafts".to_owned(),
        })
    }

    async fn delete_draft(&self, _ctx: &DriverCtx, _remote_id: &str) -> DriverResult<()> {
        Err(DriverError::NotSupported {
            detail: "POP3 does not support server-side drafts".to_owned(),
        })
    }

    async fn send_raw(
        &self,
        ctx: &DriverCtx,
        outbound: VerifiedOutbound<RawMimePayload>,
    ) -> DriverResult<SendResult> {
        let Some(smtp) = &self.smtp_client else {
            return Err(DriverError::NotSupported {
                detail: "no SMTP submission endpoint configured for this POP3 account".to_owned(),
            });
        };
        let stamp_auto_submitted = outbound.stamp_auto_submitted();
        let mut payload = outbound.into_payload();
        apply_auto_submitted_if_required(&mut payload, stamp_auto_submitted);
        smtp.submit_payload(ctx, &payload).await
    }

    async fn cancel_held_send(
        &self,
        _ctx: &DriverCtx,
        _remote_submission_id: &str,
    ) -> DriverResult<bool> {
        Ok(false)
    }

    async fn server_search(
        &self,
        _ctx: &DriverCtx,
        _query: &SearchQueryAst,
    ) -> DriverResult<Vec<String>> {
        Err(DriverError::NotSupported {
            detail: "POP3 does not support server-side search".to_owned(),
        })
    }
}

async fn send_pop3_cmd(stream: &mut LineStream, cmd: &str) -> DriverResult<()> {
    stream
        .write_all_and_flush(format!("{cmd}\r\n").as_bytes())
        .await
}

async fn read_multiline_lines(stream: &mut LineStream) -> DriverResult<Vec<String>> {
    let mut lines = Vec::new();
    let mut total_bytes = 0usize;
    loop {
        if lines.len() >= MAX_POP3_MULTILINE_COUNT {
            return Err(DriverError::Transport {
                detail: format!(
                    "POP3 multiline response exceeded maximum of {MAX_POP3_MULTILINE_COUNT} lines"
                ),
            });
        }
        let line = stream.read_line(DEFAULT_MAX_LINE_BYTES).await?;
        if line == "." {
            break;
        }
        // RFC 1939 §3 byte-stuffing unescape: leading `..` becomes single `.`.
        let unstuffed = if let Some(rest) = line.strip_prefix("..") {
            format!(".{rest}")
        } else {
            line
        };
        total_bytes = total_bytes.saturating_add(unstuffed.len() + 2);
        if total_bytes > MAX_POP3_RESPONSE_BYTES {
            return Err(DriverError::Transport {
                detail: format!(
                    "POP3 multiline response exceeded maximum of {MAX_POP3_RESPONSE_BYTES} bytes"
                ),
            });
        }
        lines.push(unstuffed);
    }
    Ok(lines)
}

fn expect_ok(line: &str, context: &str) -> DriverResult<()> {
    if line.starts_with("+OK") {
        Ok(())
    } else {
        Err(DriverError::Transient {
            detail: format!("POP3 {context} failed: '{line}'"),
        })
    }
}

fn expect_auth_ok(line: &str) -> DriverResult<()> {
    if line.starts_with("+OK") {
        Ok(())
    } else {
        Err(DriverError::AuthRequired {
            detail: format!("POP3 authentication failed: '{line}'"),
        })
    }
}

fn validate_pop3_username(value: &str) -> DriverResult<()> {
    if value.is_empty() || value.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(DriverError::AuthRequired {
            detail: "POP3 username is empty or contains forbidden whitespace/control characters"
                .to_owned(),
        });
    }
    Ok(())
}

fn validate_pop3_password(value: &str) -> DriverResult<()> {
    if value.is_empty() || value.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
        return Err(DriverError::AuthRequired {
            detail: "POP3 password is empty or contains forbidden control characters".to_owned(),
        });
    }
    Ok(())
}
