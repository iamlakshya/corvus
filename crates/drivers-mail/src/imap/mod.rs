//! IMAP4rev2 / IMAP4rev1 + SMTP composite [`engine::MailDriver`] implementation
//! (`ImapSmtpMailDriver`) with quirk detection, M365 Delegated Shared Mailboxes,
//! `QRESYNC`/`VANISHED` & UID-watermark sync, `MimePlan` selective fetching, and `IDLE`.

pub mod bodystructure;
pub mod idle;
pub mod parse;
pub mod protocol;
pub mod search;
pub mod sync;

use std::io::Cursor;
use std::sync::{Arc, PoisonError, RwLock};

use async_trait::async_trait;
use bytes::Bytes;
use core_model::{Container, Keyword, SearchQueryAst, StandardContainerRole};
use engine::{
    BoxAsyncRead, ContainerCreateInput, ContainerUpdateInput, DraftUploadResult, DriverCtx,
    DriverError, DriverResult, MailDriver, MailDriverCapabilities, MessageMutation, RawMimePayload,
    SendResult, SentCopyPolicy, SyncBatch, VerifiedOutbound,
};
use mime_context::mime_plan::DEFAULT_EAGER_ATTACHMENT_MAX_BYTES;
use tokio::sync::mpsc;

use crate::imap::idle::{IdleConfig, IdleEvent, run_idle_loop};
use crate::imap::parse::{keyword_to_imap_flag, validate_imap_part_id};
use crate::imap::protocol::{ImapEndpointConfig, ImapSession};
use crate::imap::search::compile_imap_search;
use crate::imap::sync::{
    ImapMessageLocator, ImapMessageSink, NoopImapSink, mailbox_to_container,
    resolve_container_role, run_incremental_sync,
};
use crate::quirks::{DetectedQuirkProfile, ServerSentCopyPolicy};
use crate::smtp::{SmtpClient, SmtpConfig, apply_auto_submitted_if_required};
use crate::transport::{MailConnector, default_connector};

/// Composite IMAP + SMTP driver implementing [`engine::MailDriver`].
pub struct ImapSmtpMailDriver {
    imap_config: ImapEndpointConfig,
    smtp_client: Option<SmtpClient>,
    connector: Arc<dyn MailConnector>,
    sink: Arc<dyn ImapMessageSink>,
    max_eager_attachment_bytes: u64,
    cached_quirks: RwLock<DetectedQuirkProfile>,
}

impl ImapSmtpMailDriver {
    /// Builds a new [`ImapSmtpMailDriver`] using the production `EndpointRuntime` connector.
    #[must_use]
    pub fn new(imap_config: ImapEndpointConfig, smtp_config: Option<SmtpConfig>) -> Self {
        Self::with_connector(imap_config, smtp_config, default_connector())
    }

    /// Builds a new [`ImapSmtpMailDriver`] with an injectable [`MailConnector`].
    #[must_use]
    pub fn with_connector(
        imap_config: ImapEndpointConfig,
        smtp_config: Option<SmtpConfig>,
        connector: Arc<dyn MailConnector>,
    ) -> Self {
        let initial_quirks = imap_config.quirk_override.clone().unwrap_or_default();
        let smtp_client =
            smtp_config.map(|cfg| SmtpClient::with_connector(cfg, Arc::clone(&connector)));
        Self {
            imap_config,
            smtp_client,
            connector,
            sink: Arc::new(NoopImapSink),
            max_eager_attachment_bytes: DEFAULT_EAGER_ATTACHMENT_MAX_BYTES,
            cached_quirks: RwLock::new(initial_quirks),
        }
    }

    /// Attaches a custom [`ImapMessageSink`] to persist synced messages and vanished UIDs.
    #[must_use]
    pub fn with_sink(mut self, sink: Arc<dyn ImapMessageSink>) -> Self {
        self.sink = sink;
        self
    }

    /// Overrides the `MimePlan` eager attachment threshold in bytes.
    #[must_use]
    pub const fn with_max_eager_attachment_bytes(mut self, bytes: u64) -> Self {
        self.max_eager_attachment_bytes = bytes;
        self
    }

    /// Returns the most recently detected [`DetectedQuirkProfile`].
    #[must_use]
    pub fn detected_quirks(&self) -> DetectedQuirkProfile {
        self.cached_quirks
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Opens an authenticated [`ImapSession`] and caches its detected quirk profile.
    pub async fn open_session(&self, ctx: &DriverCtx) -> DriverResult<ImapSession> {
        let session = ImapSession::connect(&self.imap_config, self.connector.as_ref(), ctx).await?;
        let mut guard = self
            .cached_quirks
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        *guard = session.quirks.clone();
        Ok(session)
    }

    /// Runs an RFC 2177 `IDLE` push-wakeup loop on `mailbox` (defaulting to `"INBOX"`),
    /// renewing every 14 minutes until `ctx.cancel` is triggered.
    pub async fn watch_idle(
        &self,
        ctx: &DriverCtx,
        mailbox: &str,
        config: IdleConfig,
        events_tx: mpsc::Sender<IdleEvent>,
    ) -> DriverResult<()> {
        let mut session = self.open_session(ctx).await?;
        let _ = session.select_mailbox(mailbox, None).await?;
        let res = run_idle_loop(&mut session, ctx, config, events_tx).await;
        let _ = session.logout().await;
        res
    }

    async fn resolve_special_mailbox(
        &self,
        session: &mut ImapSession,
        target_role: StandardContainerRole,
        fallback_name: &str,
    ) -> DriverResult<String> {
        let mailboxes = session.list_mailboxes().await?;
        if let Some(found) = mailboxes
            .iter()
            .find(|m| resolve_container_role(&m.attributes, &m.name) == Some(target_role))
        {
            return Ok(found.name.clone());
        }
        Ok(fallback_name.to_owned())
    }

    async fn select_verified_locator(
        session: &mut ImapSession,
        loc: &ImapMessageLocator,
    ) -> DriverResult<()> {
        let selected = session.select_mailbox(&loc.mailbox, None).await?;
        if loc.uid_validity > 0
            && selected.uid_validity > 0
            && selected.uid_validity != loc.uid_validity
        {
            return Err(DriverError::CursorExpired {
                detail: format!(
                    "IMAP UIDVALIDITY changed for '{}' (expected {}, server has {}); resync required",
                    loc.mailbox, loc.uid_validity, selected.uid_validity
                ),
            });
        }
        Ok(())
    }
}

#[async_trait]
impl MailDriver for ImapSmtpMailDriver {
    fn capabilities(&self) -> MailDriverCapabilities {
        let quirks = self.detected_quirks();
        let delegated = self
            .imap_config
            .shared_mailbox
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());

        MailDriverCapabilities {
            multi_mailbox_per_message: quirks.supports_gmail_extensions,
            server_threading: quirks.supports_gmail_extensions,
            supports_push: quirks.supports_idle,
            syncs_drafts_to_server: true,
            submission_auto_files_sent: quirks.sent_copy_policy
                == ServerSentCopyPolicy::ImplicitServerCopy,
            supports_server_held_send: false,
            supports_server_search: true,
            quirks: quirks.to_engine_profile(delegated),
        }
    }

    async fn sync_containers(&self, ctx: &DriverCtx) -> DriverResult<Vec<Container>> {
        let mut session = self.open_session(ctx).await?;
        let mailboxes = session.list_mailboxes().await?;
        let containers = mailboxes
            .iter()
            .map(|m| mailbox_to_container(ctx.account_id, m))
            .collect();
        let _ = session.logout().await;
        Ok(containers)
    }

    async fn create_container(
        &self,
        ctx: &DriverCtx,
        input: &ContainerCreateInput,
    ) -> DriverResult<Container> {
        let full_path = match &input.parent_remote_id {
            Some(parent) if !parent.trim().is_empty() => {
                format!("{}/{}", parent.trim(), input.name)
            }
            _ => input.name.clone(),
        };
        let mut session = self.open_session(ctx).await?;
        session.create_mailbox(&full_path).await?;
        let mailboxes = session.list_mailboxes().await?;
        let _ = session.logout().await;

        let info = mailboxes
            .into_iter()
            .find(|m| m.name == full_path)
            .unwrap_or(parse::ImapMailboxInfo {
                name: full_path,
                delimiter: Some("/".to_owned()),
                attributes: Vec::new(),
                total_messages: 0,
                unread_messages: 0,
            });
        let mut container = mailbox_to_container(ctx.account_id, &info);
        if container.role.is_none() {
            container.role = input.role;
        }
        container.color.clone_from(&input.color);
        Ok(container)
    }

    async fn update_container(
        &self,
        ctx: &DriverCtx,
        remote_id: &str,
        input: &ContainerUpdateInput,
    ) -> DriverResult<Container> {
        let mut session = self.open_session(ctx).await?;
        let target_path = if let Some(new_name) = &input.name
            && new_name != remote_id
        {
            session.rename_mailbox(remote_id, new_name).await?;
            new_name.clone()
        } else {
            remote_id.to_owned()
        };
        let mailboxes = session.list_mailboxes().await?;
        let _ = session.logout().await;

        let info = mailboxes
            .into_iter()
            .find(|m| m.name == target_path)
            .unwrap_or(parse::ImapMailboxInfo {
                name: target_path,
                delimiter: Some("/".to_owned()),
                attributes: Vec::new(),
                total_messages: 0,
                unread_messages: 0,
            });
        let mut container = mailbox_to_container(ctx.account_id, &info);
        if let Some(role_override) = input.role_override {
            container.role_override = role_override;
        }
        if let Some(visible) = input.visible {
            container.visible = visible;
        }
        if let Some(sync_enabled) = input.sync_enabled {
            container.sync_enabled = sync_enabled;
        }
        if let Some(oldest_first) = input.oldest_first {
            container.oldest_first = oldest_first;
        }
        if let Some(color) = &input.color {
            container.color.clone_from(color);
        }
        Ok(container)
    }

    async fn delete_container(&self, ctx: &DriverCtx, remote_id: &str) -> DriverResult<()> {
        let mut session = self.open_session(ctx).await?;
        let res = session.delete_mailbox(remote_id).await;
        let _ = session.logout().await;
        res
    }

    async fn sync_delta(
        &self,
        ctx: &DriverCtx,
        checkpoint: Option<&str>,
    ) -> DriverResult<SyncBatch> {
        let mut session = self.open_session(ctx).await?;
        let batch = run_incremental_sync(
            &mut session,
            checkpoint,
            self.max_eager_attachment_bytes,
            self.sink.as_ref(),
        )
        .await;
        let _ = session.logout().await;
        batch
    }

    async fn fetch_raw_message(&self, ctx: &DriverCtx, remote_id: &str) -> DriverResult<Bytes> {
        let loc = ImapMessageLocator::parse(remote_id)?;
        let mut session = self.open_session(ctx).await?;
        Self::select_verified_locator(&mut session, &loc).await?;
        let items = session
            .uid_fetch(&loc.uid.to_string(), "UID BODY.PEEK[]", None)
            .await?;
        let _ = session.logout().await;

        let item = items
            .into_iter()
            .next()
            .ok_or_else(|| DriverError::NotFound {
                resource: "message",
                id: remote_id.to_owned(),
            })?;
        item.sections
            .get("")
            .cloned()
            .or_else(|| item.sections.values().next().cloned())
            .ok_or_else(|| DriverError::NotFound {
                resource: "message_raw_body",
                id: remote_id.to_owned(),
            })
    }

    async fn fetch_attachment_stream(
        &self,
        ctx: &DriverCtx,
        remote_message_id: &str,
        part_id: &str,
    ) -> DriverResult<BoxAsyncRead> {
        validate_imap_part_id(part_id)?;

        let loc = ImapMessageLocator::parse(remote_message_id)?;
        let mut session = self.open_session(ctx).await?;
        Self::select_verified_locator(&mut session, &loc).await?;
        let fetch_item = format!("UID BODY.PEEK[{part_id}]");
        let items = session
            .uid_fetch(&loc.uid.to_string(), &fetch_item, None)
            .await?;
        let _ = session.logout().await;

        let item = items
            .into_iter()
            .next()
            .ok_or_else(|| DriverError::NotFound {
                resource: "attachment",
                id: format!("{remote_message_id}:{part_id}"),
            })?;
        let bytes = item
            .sections
            .get(&part_id.to_ascii_uppercase())
            .cloned()
            .or_else(|| item.sections.values().next().cloned())
            .ok_or_else(|| DriverError::NotFound {
                resource: "attachment_part",
                id: format!("{remote_message_id}:{part_id}"),
            })?;

        Ok(Box::pin(Cursor::new(bytes)))
    }

    async fn mutate_message(
        &self,
        ctx: &DriverCtx,
        remote_id: &str,
        mutation: &MessageMutation,
    ) -> DriverResult<()> {
        let loc = ImapMessageLocator::parse(remote_id)?;
        let mut session = self.open_session(ctx).await?;
        Self::select_verified_locator(&mut session, &loc).await?;
        let uid_str = loc.uid.to_string();

        if !mutation.add_keywords.is_empty() {
            let flags: Vec<String> = mutation
                .add_keywords
                .iter()
                .map(keyword_to_imap_flag)
                .collect();
            session
                .uid_store_flags(&uid_str, "+FLAGS.SILENT", &flags)
                .await?;
        }
        if !mutation.remove_keywords.is_empty() {
            let flags: Vec<String> = mutation
                .remove_keywords
                .iter()
                .map(keyword_to_imap_flag)
                .collect();
            session
                .uid_store_flags(&uid_str, "-FLAGS.SILENT", &flags)
                .await?;
        }

        let removing_source = mutation
            .remove_remote_containers
            .iter()
            .any(|c| c == &loc.mailbox);

        if removing_source && !mutation.add_remote_containers.is_empty() {
            let needs_move = mutation
                .add_remote_containers
                .first()
                .is_some_and(|dest| dest != &loc.mailbox);
            if needs_move && !session.quirks.supports_move && !session.quirks.supports_uidplus {
                let _ = session.logout().await;
                return Err(DriverError::Rejected {
                    detail: format!(
                        "IMAP server supports neither MOVE (RFC 6851) nor UIDPLUS (RFC 4315); \
                         refusing unsafe bare EXPUNGE while moving UID {} out of '{}'",
                        loc.uid, loc.mailbox
                    ),
                });
            }
            // Move to the first destination container; copy to any additional destinations first.
            for extra in mutation.add_remote_containers.iter().skip(1) {
                if extra != &loc.mailbox {
                    let _ = session.uid_copy(&uid_str, extra).await?;
                }
            }
            if let Some(primary_dest) = mutation.add_remote_containers.first()
                && primary_dest != &loc.mailbox
            {
                let _ = session.uid_move(&uid_str, primary_dest).await?;
            }
        } else {
            if removing_source && !session.quirks.supports_uidplus {
                let _ = session.logout().await;
                return Err(DriverError::Rejected {
                    detail: format!(
                        "IMAP server does not advertise UIDPLUS (RFC 4315); \
                         refusing unsafe bare EXPUNGE while removing UID {} from '{}'",
                        loc.uid, loc.mailbox
                    ),
                });
            }
            for dest in &mutation.add_remote_containers {
                if dest != &loc.mailbox {
                    let _ = session.uid_copy(&uid_str, dest).await?;
                }
            }
            if removing_source {
                session
                    .uid_store_flags(&uid_str, "+FLAGS.SILENT", &["\\Deleted".to_owned()])
                    .await?;
                session.uid_expunge(&uid_str).await?;
            }
        }

        let _ = session.logout().await;
        Ok(())
    }

    async fn append_raw_message(
        &self,
        ctx: &DriverCtx,
        remote_container_id: &str,
        raw_mime: Bytes,
        keywords: &[Keyword],
    ) -> DriverResult<String> {
        let mut session = self.open_session(ctx).await?;
        let flags: Vec<String> = keywords.iter().map(keyword_to_imap_flag).collect();
        let append_res = session
            .append(remote_container_id, &flags, &raw_mime)
            .await?;
        let _ = session.logout().await;

        let uid_validity = append_res.uid_validity.unwrap_or(0);
        let uid = append_res.uid.unwrap_or(0);
        Ok(ImapMessageLocator {
            mailbox: remote_container_id.to_owned(),
            uid_validity,
            uid,
        }
        .to_remote_id())
    }

    async fn purge_message(&self, ctx: &DriverCtx, remote_id: &str) -> DriverResult<()> {
        let loc = ImapMessageLocator::parse(remote_id)?;
        let mut session = self.open_session(ctx).await?;
        Self::select_verified_locator(&mut session, &loc).await?;
        if !session.quirks.supports_uidplus {
            let _ = session.logout().await;
            return Err(DriverError::Rejected {
                detail: format!(
                    "IMAP server does not advertise UIDPLUS (RFC 4315); \
                     refusing unsafe bare EXPUNGE when purging UID {} in '{}'",
                    loc.uid, loc.mailbox
                ),
            });
        }
        let uid_str = loc.uid.to_string();
        session
            .uid_store_flags(&uid_str, "+FLAGS.SILENT", &["\\Deleted".to_owned()])
            .await?;
        session.uid_expunge(&uid_str).await?;
        let _ = session.logout().await;
        Ok(())
    }

    async fn upsert_draft(
        &self,
        ctx: &DriverCtx,
        existing_remote_id: Option<&str>,
        raw_mime: Bytes,
    ) -> DriverResult<DraftUploadResult> {
        let mut session = self.open_session(ctx).await?;
        let drafts_mailbox = self
            .resolve_special_mailbox(&mut session, StandardContainerRole::Drafts, "Drafts")
            .await?;

        let flags = vec!["\\Draft".to_owned(), "\\Seen".to_owned()];
        let appended = session.append(&drafts_mailbox, &flags, &raw_mime).await?;

        if let Some(old_id) = existing_remote_id
            && let Ok(old_loc) = ImapMessageLocator::parse(old_id)
            && session.quirks.supports_uidplus
            && Self::select_verified_locator(&mut session, &old_loc)
                .await
                .is_ok()
        {
            let uid_str = old_loc.uid.to_string();
            let _ = session
                .uid_store_flags(&uid_str, "+FLAGS.SILENT", &["\\Deleted".to_owned()])
                .await;
            let _ = session.uid_expunge(&uid_str).await;
        }

        let _ = session.logout().await;

        let new_locator = ImapMessageLocator {
            mailbox: drafts_mailbox,
            uid_validity: appended.uid_validity.unwrap_or(0),
            uid: appended.uid.unwrap_or(0),
        };
        Ok(DraftUploadResult {
            remote_id: new_locator.to_remote_id(),
            etag_or_modseq: None,
        })
    }

    async fn delete_draft(&self, ctx: &DriverCtx, remote_id: &str) -> DriverResult<()> {
        self.purge_message(ctx, remote_id).await
    }

    async fn send_raw(
        &self,
        ctx: &DriverCtx,
        outbound: VerifiedOutbound<RawMimePayload>,
    ) -> DriverResult<SendResult> {
        let Some(smtp) = &self.smtp_client else {
            return Err(DriverError::NotSupported {
                detail: "no SMTP submission endpoint configured for this IMAP account".to_owned(),
            });
        };

        let stamp_auto_submitted = outbound.stamp_auto_submitted();
        let mut payload = outbound.into_payload();
        apply_auto_submitted_if_required(&mut payload, stamp_auto_submitted);
        let mut result = smtp.submit_payload(ctx, &payload).await?;

        let quirks = self.detected_quirks();
        match (payload.sent_copy_policy, quirks.sent_copy_policy) {
            (SentCopyPolicy::None, _) => {
                result.sent_copy_filed = false;
            }
            (SentCopyPolicy::AutoFiledByServer, _)
            | (_, ServerSentCopyPolicy::ImplicitServerCopy) => {
                // Server (e.g. Gmail, Exchange Online, Proton Bridge) implicitly copies to Sent.
                result.sent_copy_filed = true;
            }
            (SentCopyPolicy::AppendToSent, ServerSentCopyPolicy::ClientAppend) => {
                let mut session = self.open_session(ctx).await?;
                let sent_mailbox = self
                    .resolve_special_mailbox(&mut session, StandardContainerRole::Sent, "Sent")
                    .await?;
                let _ = session
                    .append(&sent_mailbox, &["\\Seen".to_owned()], &payload.raw_mime)
                    .await?;
                let _ = session.logout().await;
                result.sent_copy_filed = true;
            }
        }

        Ok(result)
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
        ctx: &DriverCtx,
        query: &SearchQueryAst,
    ) -> DriverResult<Vec<String>> {
        let mut session = self.open_session(ctx).await?;
        let compiled = compile_imap_search(query, &session.quirks)?;
        let mailbox = compiled
            .target_container
            .unwrap_or_else(|| "INBOX".to_owned());
        let selected = session.select_mailbox(&mailbox, None).await?;
        let uids = session
            .uid_search(&compiled.criteria, compiled.requires_utf8_charset)
            .await?;
        let _ = session.logout().await;

        let limit = usize::try_from(query.limit).unwrap_or(50).max(1);
        let remote_ids = uids
            .into_iter()
            .rev()
            .take(limit)
            .map(|uid| {
                ImapMessageLocator {
                    mailbox: mailbox.clone(),
                    uid_validity: selected.uid_validity,
                    uid,
                }
                .to_remote_id()
            })
            .collect();
        Ok(remote_ids)
    }
}
