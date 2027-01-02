//! Async IMAP4rev2 / IMAP4rev1 protocol session over [`crate::transport::LineStream`].
//!
//! Handles capability negotiation (`IMAP4rev2`, `CONDSTORE`, `QRESYNC`, `IDLE`, `MOVE`,
//! `UIDPLUS`, `SPECIAL-USE`, `LIST-STATUS`, `LITERAL-`, `UTF8=ACCEPT`, `SASL-IR`, `XOAUTH2`),
//! CVE-2021-3618 pre-STARTTLS guard, M365 Delegated Shared Mailbox SASL `XOAUTH2`,
//! literal framing, and command execution.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use bytes::Bytes;
use engine::{DriverCtx, DriverError, DriverResult};
use serde::{Deserialize, Serialize};

use crate::imap::parse::{
    ImapFetchItem, ImapMailboxInfo, SelectedMailbox, apply_select_untagged, extract_capabilities,
    extract_literal_section_key, parse_appenduid, parse_copyuid_first_dest, parse_fetch_response,
    parse_id_response, parse_list_line, parse_search_line, parse_status_line, quote_imap_string,
    reject_crlf_nul, strip_prefix_ci, trailing_literal_len, validate_imap_flag,
    validate_imap_store_action, validate_imap_uid_set,
};
use crate::quirks::{
    DelegatedMailboxAuthMode, DetectedQuirkProfile, QuirkDetector,
    build_delegated_xoauth2_initial_response, reject_forbidden_sasl_bytes,
};
use crate::transport::{
    DEFAULT_MAX_LINE_BYTES, DEFAULT_MAX_LITERAL_BYTES, LineStream, MailConnector, TransportSecurity,
};

/// Maximum `LITERAL-` non-synchronizing literal payload size per RFC 7888 / RFC 9051 (4096 bytes).
const LITERAL_MINUS_MAX_BYTES: usize = 4096;

/// Maximum untagged response lines accepted for a single IMAP command before failing closed.
const MAX_IMAP_UNTAGGED_LINES: usize = 100_000;

/// Maximum SASL continuation challenges accepted during a single IMAP authentication exchange.
const MAX_AUTH_CONTINUATIONS: usize = 8;

/// Maximum binary literals allowed inside a single `* <seq> FETCH` response item.
const MAX_FETCH_LITERALS_PER_ITEM: usize = 64;

/// Authentication credentials for an IMAP session.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ImapAuth {
    /// Traditional username + password (`LOGIN`).
    Password { username: String, password: String },
    /// OAuth 2.0 Bearer access token (`AUTHENTICATE XOAUTH2`).
    XOAuth2 {
        username: String,
        access_token: String,
    },
}

impl std::fmt::Debug for ImapAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Password { username, .. } => f
                .debug_struct("Password")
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

/// Connection & protocol configuration for an IMAP endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImapEndpointConfig {
    pub host: String,
    pub port: u16,
    pub security: TransportSecurity,
    pub auth: ImapAuth,
    /// Optional delegated shared mailbox email (e.g. Microsoft 365 `shared@org.com`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shared_mailbox: Option<String>,
    /// Override for delegated shared mailbox SASL formatting (defaults to quirk-detected mode).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delegated_auth_mode: Option<DelegatedMailboxAuthMode>,
    /// Per-command I/O timeout in milliseconds (default 30s).
    pub io_timeout_ms: u64,
    /// Optional explicit quirk profile override.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quirk_override: Option<DetectedQuirkProfile>,
}

impl ImapEndpointConfig {
    /// Convenience constructor for IMAPS (`993`, `ImplicitTls`).
    #[must_use]
    pub fn imaps(host: impl Into<String>, auth: ImapAuth) -> Self {
        Self {
            host: host.into(),
            port: 993,
            security: TransportSecurity::ImplicitTls,
            auth,
            shared_mailbox: None,
            delegated_auth_mode: None,
            io_timeout_ms: 30_000,
            quirk_override: None,
        }
    }

    #[must_use]
    pub const fn io_timeout(&self) -> Duration {
        Duration::from_millis(self.io_timeout_ms)
    }
}

/// Active authenticated IMAP4rev2/rev1 session.
pub struct ImapSession {
    stream: LineStream,
    next_tag: u64,
    pub greeting: String,
    pub capabilities: BTreeSet<String>,
    pub id_info: BTreeMap<String, String>,
    pub quirks: DetectedQuirkProfile,
    pub utf8_enabled: bool,
    pub qresync_enabled: bool,
    pub selected: Option<SelectedMailbox>,
}

/// Result of an IMAP `APPEND` command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppendResult {
    pub uid_validity: Option<u32>,
    pub uid: Option<u32>,
}

impl ImapSession {
    /// Connects, negotiates STARTTLS (with CVE-2021-3618 guard), detects server quirks,
    /// authenticates (including M365 Delegated Shared Mailboxes), and enables extensions.
    pub async fn connect(
        config: &ImapEndpointConfig,
        connector: &dyn MailConnector,
        ctx: &DriverCtx,
    ) -> DriverResult<Self> {
        let mut stream = LineStream::connect(
            connector,
            ctx,
            &config.host,
            config.port,
            config.security,
            config.io_timeout(),
        )
        .await?;

        let greeting = stream.read_line(DEFAULT_MAX_LINE_BYTES).await?;
        let is_preauth = strip_prefix_ci(&greeting, "* PREAUTH").is_some();
        if strip_prefix_ci(&greeting, "* OK").is_none() && !is_preauth {
            return Err(DriverError::Transport {
                detail: format!("unexpected IMAP greeting: '{greeting}'"),
            });
        }
        if is_preauth && config.security == TransportSecurity::StartTls && !stream.is_tls() {
            return Err(DriverError::Transport {
                detail: "refusing plaintext IMAP PREAUTH greeting when STARTTLS is required"
                    .to_owned(),
            });
        }

        let mut capabilities = BTreeSet::new();
        extract_capabilities(&greeting, &mut capabilities);

        let mut session = Self {
            stream,
            next_tag: 1,
            greeting,
            capabilities,
            id_info: BTreeMap::new(),
            quirks: config.quirk_override.clone().unwrap_or_default(),
            utf8_enabled: false,
            qresync_enabled: false,
            selected: None,
        };

        if session.capabilities.is_empty() {
            session.refresh_capabilities().await?;
        }

        if config.security == TransportSecurity::StartTls && !session.stream.is_tls() {
            if !session.has_cap("STARTTLS") {
                return Err(DriverError::Transport {
                    detail: "IMAP server does not advertise STARTTLS".to_owned(),
                });
            }
            let _ = session.run_simple_command("STARTTLS").await?;
            session.stream = session
                .stream
                .upgrade_starttls(connector, ctx, &config.host)
                .await?;
            // RFC 9051 §6.2.1: discard pre-TLS capabilities and re-fetch after upgrade.
            session.capabilities.clear();
            session.refresh_capabilities().await?;
        }

        if session.has_cap("ID") {
            let _ = session.query_server_id().await;
        }

        session.update_quirks(config);
        if !is_preauth {
            session.authenticate(config).await?;
        }
        session.refresh_capabilities().await?;
        session.update_quirks(config);
        session.enable_supported_extensions().await?;

        Ok(session)
    }

    /// Returns `true` if `cap` (case-insensitive) was advertised by the server.
    #[must_use]
    pub fn has_cap(&self, cap: &str) -> bool {
        self.capabilities.contains(&cap.to_ascii_uppercase())
    }

    /// Allocates the next monotonic IMAP command tag (`C0001`, `C0002`, ...).
    pub(crate) fn next_tag(&mut self) -> String {
        let tag = format!("C{:04}", self.next_tag);
        self.next_tag = self.next_tag.saturating_add(1);
        tag
    }

    /// Exposes the underlying [`LineStream`] for `IDLE` event reading.
    pub(crate) fn stream_mut(&mut self) -> &mut LineStream {
        &mut self.stream
    }

    fn update_quirks(&mut self, config: &ImapEndpointConfig) {
        if let Some(override_profile) = &config.quirk_override {
            self.quirks = override_profile.clone();
        } else {
            self.quirks = QuirkDetector::detect(
                &self.greeting,
                &self.id_info,
                &self.capabilities,
                Some(&config.host),
            );
        }
    }

    async fn refresh_capabilities(&mut self) -> DriverResult<()> {
        let (untagged, tagged) = self.run_simple_command("CAPABILITY").await?;
        for line in untagged {
            extract_capabilities(&line, &mut self.capabilities);
        }
        extract_capabilities(&tagged, &mut self.capabilities);
        Ok(())
    }

    async fn query_server_id(&mut self) -> DriverResult<()> {
        let (untagged, _) = self
            .run_simple_command("ID (\"name\" \"Corvus\" \"version\" \"0.2.0\")")
            .await?;
        for line in untagged {
            if strip_prefix_ci(&line, "* ID ").is_some() {
                self.id_info = parse_id_response(&line);
            }
        }
        Ok(())
    }

    async fn authenticate(&mut self, config: &ImapEndpointConfig) -> DriverResult<()> {
        match &config.auth {
            ImapAuth::Password { username, password } => {
                let effective_user = match config.shared_mailbox.as_deref() {
                    Some(raw) => {
                        reject_forbidden_sasl_bytes(raw, "shared mailbox")?;
                        let trimmed = raw.trim();
                        if trimmed.is_empty() {
                            username.clone()
                        } else {
                            format!("{username}\\{trimmed}")
                        }
                    }
                    None => username.clone(),
                };
                let cmd = format!(
                    "LOGIN {} {}",
                    quote_imap_string(&effective_user)?,
                    quote_imap_string(password)?
                );
                self.run_auth_command(&cmd, None).await
            }
            ImapAuth::XOAuth2 {
                username,
                access_token,
            } => {
                let mode = config
                    .delegated_auth_mode
                    .unwrap_or(self.quirks.delegated_auth_mode);
                let b64 = build_delegated_xoauth2_initial_response(
                    username,
                    config.shared_mailbox.as_deref(),
                    access_token,
                    mode,
                )?;
                if self.quirks.supports_sasl_ir {
                    let cmd = format!("AUTHENTICATE XOAUTH2 {b64}");
                    self.run_auth_command(&cmd, None).await
                } else {
                    self.run_auth_command("AUTHENTICATE XOAUTH2", Some(&b64))
                        .await
                }
            }
        }
    }

    async fn run_auth_command(
        &mut self,
        command: &str,
        continuation_payload: Option<&str>,
    ) -> DriverResult<()> {
        let tag = self.next_tag();
        self.stream
            .write_all_and_flush(format!("{tag} {command}\r\n").as_bytes())
            .await?;

        let mut sent_continuation = false;
        let mut continuations = 0usize;
        let mut untagged_count = 0usize;
        loop {
            let line = self.stream.read_line(DEFAULT_MAX_LINE_BYTES).await?;
            if line.starts_with('+') {
                continuations += 1;
                if continuations > MAX_AUTH_CONTINUATIONS {
                    return Err(DriverError::Transport {
                        detail: "IMAP authentication exceeded maximum continuation challenges"
                            .to_owned(),
                    });
                }
                if let Some(payload) = continuation_payload
                    && !sent_continuation
                {
                    sent_continuation = true;
                    self.stream
                        .write_all_and_flush(format!("{payload}\r\n").as_bytes())
                        .await?;
                } else {
                    // XOAUTH2 error challenge — acknowledge with empty CRLF so server sends tagged NO.
                    self.stream.write_all_and_flush(b"\r\n").await?;
                }
                continue;
            }
            if let Some(status) = parse_tagged_status(&tag, &line) {
                return match status {
                    TaggedStatus::Ok(rest) => {
                        extract_capabilities(rest, &mut self.capabilities);
                        Ok(())
                    }
                    TaggedStatus::No(msg) | TaggedStatus::Bad(msg) => {
                        Err(DriverError::AuthRequired {
                            detail: format!("IMAP authentication rejected: {msg}"),
                        })
                    }
                };
            }
            untagged_count += 1;
            if untagged_count > MAX_IMAP_UNTAGGED_LINES {
                return Err(DriverError::Transport {
                    detail: "IMAP authentication response exceeded untagged line limit".to_owned(),
                });
            }
            extract_capabilities(&line, &mut self.capabilities);
        }
    }

    async fn enable_supported_extensions(&mut self) -> DriverResult<()> {
        if !self.has_cap("ENABLE") && !self.quirks.supports_imap4rev2 {
            return Ok(());
        }
        let mut requested = Vec::new();
        if self.quirks.supports_qresync {
            requested.push("QRESYNC");
        } else if self.quirks.supports_condstore {
            requested.push("CONDSTORE");
        }
        if self.quirks.supports_utf8_accept {
            requested.push("UTF8=ACCEPT");
        }
        if requested.is_empty() {
            return Ok(());
        }
        let cmd = format!("ENABLE {}", requested.join(" "));
        if let Ok((untagged, _)) = self.run_simple_command(&cmd).await {
            for line in untagged {
                let upper = line.to_ascii_uppercase();
                if upper.starts_with("* ENABLED ") {
                    if upper.contains("QRESYNC") {
                        self.qresync_enabled = true;
                    }
                    if upper.contains("UTF8=ACCEPT") {
                        self.utf8_enabled = true;
                    }
                }
            }
        }
        Ok(())
    }

    /// Lists mailboxes, combining RFC 6154 `SPECIAL-USE` and RFC 5819 `LIST-STATUS` when supported.
    pub async fn list_mailboxes(&mut self) -> DriverResult<Vec<ImapMailboxInfo>> {
        let cmd = if self.quirks.supports_list_status && self.quirks.supports_special_use {
            "LIST \"\" \"*\" RETURN (SPECIAL-USE STATUS (MESSAGES UNSEEN))"
        } else if self.quirks.supports_list_status {
            "LIST \"\" \"*\" RETURN (STATUS (MESSAGES UNSEEN))"
        } else if self.quirks.supports_special_use {
            "LIST \"\" \"*\" RETURN (SPECIAL-USE)"
        } else {
            "LIST \"\" \"*\""
        };

        let (untagged, _) = self.run_simple_command(cmd).await?;
        let mut mailboxes = Vec::new();
        let mut statuses: BTreeMap<String, (u64, u64)> = BTreeMap::new();

        for line in untagged {
            if let Some(mbx) = parse_list_line(&line) {
                mailboxes.push(mbx);
            } else if let Some((name, msgs, unseen)) = parse_status_line(&line) {
                statuses.insert(name, (msgs, unseen));
            }
        }

        for mbx in &mut mailboxes {
            if let Some(&(msgs, unseen)) = statuses.get(&mbx.name) {
                mbx.total_messages = msgs;
                mbx.unread_messages = unseen;
            }
        }
        Ok(mailboxes)
    }

    /// Selects a mailbox, passing `(QRESYNC (uidvalidity modseq))` or `(CONDSTORE)` when supported.
    pub async fn select_mailbox(
        &mut self,
        mailbox: &str,
        qresync: Option<(u32, u64)>,
    ) -> DriverResult<SelectedMailbox> {
        let quoted = quote_imap_string(mailbox)?;
        let cmd = match qresync {
            Some((uv, modseq)) if self.qresync_enabled && uv > 0 && modseq > 0 => {
                format!("SELECT {quoted} (QRESYNC ({uv} {modseq}))")
            }
            _ if self.quirks.supports_condstore => format!("SELECT {quoted} (CONDSTORE)"),
            _ => format!("SELECT {quoted}"),
        };

        let (untagged, tagged) = self.run_simple_command(&cmd).await?;
        let mut state = SelectedMailbox {
            name: mailbox.to_owned(),
            ..SelectedMailbox::default()
        };
        for line in untagged {
            apply_select_untagged(&line, &mut state);
        }
        apply_select_untagged(&tagged, &mut state);
        self.selected = Some(state.clone());
        Ok(state)
    }

    /// Runs `UID FETCH <uid_set> (<items>)` with optional `(CHANGEDSINCE <modseq>)`.
    pub async fn uid_fetch(
        &mut self,
        uid_set: &str,
        items: &str,
        changed_since: Option<u64>,
    ) -> DriverResult<Vec<ImapFetchItem>> {
        validate_imap_uid_set(uid_set)?;
        reject_crlf_nul(items, "IMAP FETCH items")?;
        let cmd = match changed_since {
            Some(modseq) if self.quirks.supports_condstore && modseq > 0 => {
                format!("UID FETCH {uid_set} ({items}) (CHANGEDSINCE {modseq})")
            }
            _ => format!("UID FETCH {uid_set} ({items})"),
        };

        let tag = self.next_tag();
        self.stream
            .write_all_and_flush(format!("{tag} {cmd}\r\n").as_bytes())
            .await?;

        let mut results = Vec::new();
        let mut untagged_lines = 0usize;
        loop {
            let line = self.stream.read_line(DEFAULT_MAX_LINE_BYTES).await?;
            if let Some(status) = parse_tagged_status(&tag, &line) {
                return match status {
                    TaggedStatus::Ok(_) => Ok(results),
                    TaggedStatus::No(msg) => Err(map_imap_no_error(msg)),
                    TaggedStatus::Bad(msg) => Err(DriverError::InvalidInput {
                        detail: format!("IMAP UID FETCH rejected: {msg}"),
                    }),
                };
            }
            untagged_lines += 1;
            if untagged_lines > MAX_IMAP_UNTAGGED_LINES {
                return Err(DriverError::Transport {
                    detail: "IMAP UID FETCH exceeded maximum untagged response lines".to_owned(),
                });
            }

            if line.starts_with("* ") && line.to_ascii_uppercase().contains(" FETCH ") {
                let mut combined = line.clone();
                let mut literals = Vec::new();
                let mut current_line = line;

                while let Some(lit_len) = trailing_literal_len(&current_line) {
                    if literals.len() >= MAX_FETCH_LITERALS_PER_ITEM {
                        return Err(DriverError::Transport {
                            detail: "IMAP FETCH item exceeded maximum literal count".to_owned(),
                        });
                    }
                    let sec_key = extract_literal_section_key(&current_line);
                    let raw = self
                        .stream
                        .read_exact_bytes_bounded(lit_len, DEFAULT_MAX_LITERAL_BYTES)
                        .await?;
                    literals.push((sec_key, Bytes::from(raw)));
                    let cont = self.stream.read_line(DEFAULT_MAX_LINE_BYTES).await?;
                    combined.push(' ');
                    combined.push_str(&cont);
                    current_line = cont;
                }

                if let Some(item) = parse_fetch_response(&combined, literals) {
                    results.push(item);
                }
            }
        }
    }

    /// Executes `UID STORE <uid_set> <action> (<flags>)` (e.g. `+FLAGS.SILENT`, `-FLAGS.SILENT`).
    pub async fn uid_store_flags(
        &mut self,
        uid_set: &str,
        action: &str,
        flags: &[String],
    ) -> DriverResult<()> {
        if flags.is_empty() {
            return Ok(());
        }
        validate_imap_uid_set(uid_set)?;
        validate_imap_store_action(action)?;
        for flag in flags {
            validate_imap_flag(flag)?;
        }
        let cmd = format!("UID STORE {uid_set} {action} ({})", flags.join(" "));
        let _ = self.run_simple_command(&cmd).await?;
        Ok(())
    }

    /// Moves UIDs to `dest_mailbox`, using RFC 6851 `UID MOVE` when supported or falling back
    /// to `UID COPY` + `UID STORE +FLAGS.SILENT (\Deleted)` + RFC 4315 `UID EXPUNGE`.
    ///
    /// Refuses with [`DriverError::Rejected`] when neither `MOVE` nor `UIDPLUS` is available,
    /// ensuring a bare `EXPUNGE` can never purge unrelated `\Deleted` messages.
    pub async fn uid_move(
        &mut self,
        uid_set: &str,
        dest_mailbox: &str,
    ) -> DriverResult<Option<u32>> {
        validate_imap_uid_set(uid_set)?;
        let dest = quote_imap_string(dest_mailbox)?;
        if self.quirks.supports_move {
            let (_, tagged) = self
                .run_simple_command(&format!("UID MOVE {uid_set} {dest}"))
                .await?;
            return Ok(parse_copyuid_first_dest(&tagged).map(|(_, uid)| uid));
        }

        if !self.quirks.supports_uidplus {
            return Err(DriverError::Rejected {
                detail: format!(
                    "IMAP server supports neither MOVE (RFC 6851) nor UIDPLUS (RFC 4315); \
                     refusing unsafe bare EXPUNGE while moving UID {uid_set} to '{dest_mailbox}'"
                ),
            });
        }

        let (_, copy_tagged) = self
            .run_simple_command(&format!("UID COPY {uid_set} {dest}"))
            .await?;
        self.uid_store_flags(uid_set, "+FLAGS.SILENT", &["\\Deleted".to_owned()])
            .await?;
        self.uid_expunge(uid_set).await?;
        Ok(parse_copyuid_first_dest(&copy_tagged).map(|(_, uid)| uid))
    }

    /// Copies UIDs into `dest_mailbox` via `UID COPY`.
    pub async fn uid_copy(
        &mut self,
        uid_set: &str,
        dest_mailbox: &str,
    ) -> DriverResult<Option<u32>> {
        validate_imap_uid_set(uid_set)?;
        let dest = quote_imap_string(dest_mailbox)?;
        let (_, tagged) = self
            .run_simple_command(&format!("UID COPY {uid_set} {dest}"))
            .await?;
        Ok(parse_copyuid_first_dest(&tagged).map(|(_, uid)| uid))
    }

    /// Permanently expunges deleted UIDs via RFC 4315 `UID EXPUNGE`.
    ///
    /// Refuses with [`DriverError::Rejected`] when `UIDPLUS` is not advertised rather than
    /// issuing a bare `EXPUNGE` that could delete unrelated `\Deleted` messages.
    pub async fn uid_expunge(&mut self, uid_set: &str) -> DriverResult<()> {
        validate_imap_uid_set(uid_set)?;
        if !self.quirks.supports_uidplus {
            return Err(DriverError::Rejected {
                detail: format!(
                    "IMAP server does not advertise UIDPLUS (RFC 4315); \
                     refusing unsafe bare EXPUNGE for UID {uid_set}"
                ),
            });
        }
        let cmd = format!("UID EXPUNGE {uid_set}");
        let _ = self.run_simple_command(&cmd).await?;
        Ok(())
    }

    /// Appends raw RFC 5322 bytes to `mailbox` (using `LITERAL-` non-synchronizing literal when
    /// advertised and `<= 4096` bytes, otherwise synchronizing literal `{len}`).
    pub async fn append(
        &mut self,
        mailbox: &str,
        flags: &[String],
        raw_mime: &[u8],
    ) -> DriverResult<AppendResult> {
        let mbx = quote_imap_string(mailbox)?;
        for flag in flags {
            validate_imap_flag(flag)?;
        }
        let tag = self.next_tag();
        let flags_part = if flags.is_empty() {
            String::new()
        } else {
            format!(" ({})", flags.join(" "))
        };

        let non_sync =
            self.quirks.supports_literal_minus && raw_mime.len() <= LITERAL_MINUS_MAX_BYTES;
        let len_spec = if non_sync {
            format!("{{{}+}}", raw_mime.len())
        } else {
            format!("{{{}}}", raw_mime.len())
        };

        let header = format!("{tag} APPEND {mbx}{flags_part} {len_spec}\r\n");
        if non_sync {
            let mut payload = Vec::with_capacity(header.len() + raw_mime.len() + 2);
            payload.extend_from_slice(header.as_bytes());
            payload.extend_from_slice(raw_mime);
            payload.extend_from_slice(b"\r\n");
            self.stream.write_all_and_flush(&payload).await?;
        } else {
            self.stream.write_all_and_flush(header.as_bytes()).await?;
            let cont = self.stream.read_line(DEFAULT_MAX_LINE_BYTES).await?;
            if !cont.starts_with('+') {
                return Err(DriverError::Transport {
                    detail: format!("IMAP APPEND expected '+' continuation, got '{cont}'"),
                });
            }
            let mut payload = Vec::with_capacity(raw_mime.len() + 2);
            payload.extend_from_slice(raw_mime);
            payload.extend_from_slice(b"\r\n");
            self.stream.write_all_and_flush(&payload).await?;
        }

        let (_, tagged) = self.read_until_tagged(&tag).await?;
        let (uid_validity, uid) =
            parse_appenduid(&tagged).map_or((None, None), |(uv, u)| (Some(uv), Some(u)));
        Ok(AppendResult { uid_validity, uid })
    }

    pub async fn create_mailbox(&mut self, name: &str) -> DriverResult<()> {
        let cmd = format!("CREATE {}", quote_imap_string(name)?);
        let _ = self.run_simple_command(&cmd).await?;
        Ok(())
    }

    pub async fn rename_mailbox(&mut self, old_name: &str, new_name: &str) -> DriverResult<()> {
        let cmd = format!(
            "RENAME {} {}",
            quote_imap_string(old_name)?,
            quote_imap_string(new_name)?
        );
        let _ = self.run_simple_command(&cmd).await?;
        Ok(())
    }

    pub async fn delete_mailbox(&mut self, name: &str) -> DriverResult<()> {
        let cmd = format!("DELETE {}", quote_imap_string(name)?);
        let _ = self.run_simple_command(&cmd).await?;
        Ok(())
    }

    /// Runs `UID SEARCH` and returns matched UIDs.
    pub async fn uid_search(
        &mut self,
        criteria: &str,
        requires_utf8_charset: bool,
    ) -> DriverResult<Vec<u32>> {
        reject_crlf_nul(criteria, "IMAP SEARCH criteria")?;
        let cmd = if requires_utf8_charset && !self.utf8_enabled {
            format!("UID SEARCH CHARSET UTF-8 {criteria}")
        } else {
            format!("UID SEARCH {criteria}")
        };
        let (untagged, _) = self.run_simple_command(&cmd).await?;
        let mut uids = Vec::new();
        for line in untagged {
            uids.extend(parse_search_line(&line));
        }
        Ok(uids)
    }

    /// Gracefully closes the session via `LOGOUT`.
    pub async fn logout(mut self) -> DriverResult<()> {
        let _ = self.run_simple_command("LOGOUT").await;
        Ok(())
    }

    pub(crate) async fn run_simple_command(
        &mut self,
        command: &str,
    ) -> DriverResult<(Vec<String>, String)> {
        let tag = self.next_tag();
        self.stream
            .write_all_and_flush(format!("{tag} {command}\r\n").as_bytes())
            .await?;
        self.read_until_tagged(&tag).await
    }

    pub(crate) async fn read_until_tagged(
        &mut self,
        tag: &str,
    ) -> DriverResult<(Vec<String>, String)> {
        let mut untagged = Vec::new();
        loop {
            let line = self.stream.read_line(DEFAULT_MAX_LINE_BYTES).await?;
            if let Some(status) = parse_tagged_status(tag, &line) {
                return match status {
                    TaggedStatus::Ok(_) => Ok((untagged, line)),
                    TaggedStatus::No(msg) => Err(map_imap_no_error(msg)),
                    TaggedStatus::Bad(msg) => Err(DriverError::InvalidInput {
                        detail: format!("IMAP BAD response: {msg}"),
                    }),
                };
            }
            if untagged.len() >= MAX_IMAP_UNTAGGED_LINES {
                return Err(DriverError::Transport {
                    detail: "IMAP response exceeded maximum untagged line limit".to_owned(),
                });
            }
            untagged.push(line);
        }
    }
}

enum TaggedStatus<'a> {
    Ok(&'a str),
    No(&'a str),
    Bad(&'a str),
}

fn parse_tagged_status<'a>(tag: &str, line: &'a str) -> Option<TaggedStatus<'a>> {
    let rest = line.strip_prefix(tag)?;
    let rest = rest.strip_prefix(' ')?;
    if let Some(msg) = strip_prefix_ci(rest, "OK") {
        Some(TaggedStatus::Ok(msg.trim_start()))
    } else if let Some(msg) = strip_prefix_ci(rest, "NO") {
        Some(TaggedStatus::No(msg.trim_start()))
    } else {
        strip_prefix_ci(rest, "BAD").map(|msg| TaggedStatus::Bad(msg.trim_start()))
    }
}

fn map_imap_no_error(msg: &str) -> DriverError {
    let lower = msg.to_ascii_lowercase();
    if lower.contains("authentication")
        || lower.contains("invalid credentials")
        || lower.contains("auth")
    {
        DriverError::AuthRequired {
            detail: msg.to_owned(),
        }
    } else if lower.contains("nonexistent")
        || lower.contains("not found")
        || lower.contains("trycreate")
    {
        DriverError::NotFound {
            resource: "mailbox_or_message",
            id: msg.to_owned(),
        }
    } else if lower.contains("uidvalidity")
        || lower.contains("sync state")
        || lower.contains("invalid modseq")
        || lower.contains("expired")
    {
        DriverError::CursorExpired {
            detail: format!("IMAP sync cursor expired: {msg}"),
        }
    } else if lower.contains("overquota") || lower.contains("rate") || lower.contains("throttl") {
        DriverError::RateLimited {
            detail: msg.to_owned(),
            retry_after_secs: None,
        }
    } else {
        DriverError::Transient {
            detail: format!("IMAP NO: {msg}"),
        }
    }
}
