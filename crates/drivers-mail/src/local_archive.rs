//! Server-local offline archive [`engine::MailDriver`] backed purely by
//! [`storage_core::MailStore`] and [`storage_core::BlobCasStore`].
//!
//! Enables users to archive, import, organize, search, and browse mail locally
//! without connecting to any upstream IMAP/JMAP/POP3/SMTP server.

use std::io::Cursor;
use std::sync::Arc;

use async_trait::async_trait;
use bytes::Bytes;
use chrono::Utc;
use core_model::{
    AccountId, AttachmentAvailability, AttachmentId, AttachmentLocation, AttachmentMeta, Container,
    ContainerId, ContainerKind, Draft, DraftId, Keyword, MessageId, SearchQueryAst,
    StandardContainerRole, ThreadId,
};
use engine::{
    BoxAsyncRead, ContainerCreateInput, ContainerUpdateInput, DraftUploadResult, DriverCtx,
    DriverError, DriverResult, MailDriver, MailDriverCapabilities, MessageMutation, RawMimePayload,
    SendResult, ServerQuirkProfile, SyncBatch, VerifiedOutbound,
};
use mime_context::inbound::{AttachmentDisposition, ParsedMimeMessage, parse_raw_mime};
use storage_core::{BlobCasStore, LocatorKind, LocatorRecord, MailStore, MessageListFilter};

use crate::local_archive_helpers::{
    build_archived_records, convert_addr, convert_addresses, eval_local_search_expr,
    map_storage_err, message_contains_ci,
};

/// Offline, server-local mail archive driver backed by `MailStore` + `BlobCasStore`.
pub struct LocalArchiveDriver {
    account_id: AccountId,
    mail_store: Arc<dyn MailStore>,
    blob_store: Arc<dyn BlobCasStore>,
}

impl LocalArchiveDriver {
    /// Creates a new [`LocalArchiveDriver`] bound to `account_id`.
    #[must_use]
    pub fn new(
        account_id: AccountId,
        mail_store: Arc<dyn MailStore>,
        blob_store: Arc<dyn BlobCasStore>,
    ) -> Self {
        Self {
            account_id,
            mail_store,
            blob_store,
        }
    }

    async fn save_locator(
        &self,
        kind: LocatorKind,
        entity_id: String,
        remote_id: String,
        secondary_key: Option<String>,
        etag_or_modseq: Option<String>,
    ) -> DriverResult<()> {
        self.mail_store
            .upsert_locator(&LocatorRecord {
                account_id: self.account_id,
                kind,
                entity_id,
                remote_id,
                secondary_key,
                etag_or_modseq,
                updated_at: Utc::now(),
            })
            .await
            .map_err(map_storage_err)
    }

    fn new_folder_container(
        &self,
        parent_id: Option<ContainerId>,
        name: String,
        full_path: String,
        role: Option<StandardContainerRole>,
        color: Option<String>,
    ) -> Container {
        Container {
            id: ContainerId::new_v7(),
            account_id: self.account_id,
            parent_id,
            name,
            full_path,
            kind: ContainerKind::Folder,
            role,
            role_override: None,
            is_exclusive: true,
            is_selectable: true,
            sync_enabled: true,
            visible: true,
            oldest_first: false,
            color,
            total_messages: 0,
            unread_messages: 0,
        }
    }

    async fn resolve_container_id(&self, remote_container_id: &str) -> DriverResult<ContainerId> {
        if let Ok(parsed) = remote_container_id.parse::<ContainerId>()
            && self
                .mail_store
                .get_container(parsed)
                .await
                .map_err(map_storage_err)?
                .is_some_and(|c| c.account_id == self.account_id)
        {
            return Ok(parsed);
        }

        if let Some(loc) = self
            .mail_store
            .resolve_entity_by_remote_locator(
                self.account_id,
                LocatorKind::Container,
                remote_container_id,
                None,
            )
            .await
            .map_err(map_storage_err)?
            && let Ok(cid) = loc.entity_id.parse::<ContainerId>()
        {
            return Ok(cid);
        }

        let containers = self
            .mail_store
            .list_containers(self.account_id)
            .await
            .map_err(map_storage_err)?;
        containers
            .into_iter()
            .find(|c| {
                c.full_path.eq_ignore_ascii_case(remote_container_id)
                    || c.name.eq_ignore_ascii_case(remote_container_id)
            })
            .map(|c| c.id)
            .ok_or_else(|| DriverError::NotFound {
                resource: "local_archive_container",
                id: remote_container_id.to_owned(),
            })
    }

    async fn resolve_message_id(&self, remote_id: &str) -> DriverResult<MessageId> {
        if let Ok(parsed) = remote_id.parse::<MessageId>()
            && self
                .mail_store
                .get_message(parsed)
                .await
                .map_err(map_storage_err)?
                .is_some_and(|m| m.account_id == self.account_id)
        {
            return Ok(parsed);
        }

        if let Some(loc) = self
            .mail_store
            .resolve_entity_by_remote_locator(
                self.account_id,
                LocatorKind::Message,
                remote_id,
                None,
            )
            .await
            .map_err(map_storage_err)?
            && let Ok(mid) = loc.entity_id.parse::<MessageId>()
        {
            return Ok(mid);
        }

        Err(DriverError::NotFound {
            resource: "local_archive_message",
            id: remote_id.to_owned(),
        })
    }

    async fn ensure_default_containers(&self) -> DriverResult<Vec<Container>> {
        let existing = self
            .mail_store
            .list_containers(self.account_id)
            .await
            .map_err(map_storage_err)?;
        if !existing.is_empty() {
            return Ok(existing);
        }

        let defaults = [
            ("Archive", Some(StandardContainerRole::Archive)),
            ("Drafts", Some(StandardContainerRole::Drafts)),
            ("Trash", Some(StandardContainerRole::Trash)),
        ];

        let mut created = Vec::with_capacity(defaults.len());
        for (name, role) in defaults {
            let container =
                self.new_folder_container(None, name.to_owned(), name.to_owned(), role, None);
            self.mail_store
                .upsert_container(&container)
                .await
                .map_err(map_storage_err)?;
            self.save_locator(
                LocatorKind::Container,
                container.id.to_string(),
                container.full_path.clone(),
                None,
                None,
            )
            .await?;
            created.push(container);
        }
        Ok(created)
    }

    async fn persist_attachments(
        &self,
        message_id: MessageId,
        parsed: &ParsedMimeMessage,
    ) -> DriverResult<bool> {
        let mut has_attachments = false;
        for att in &parsed.attachments {
            let att_blob = self
                .blob_store
                .put_bytes(Bytes::from(att.bytes.clone()))
                .await
                .map_err(map_storage_err)?;
            let meta = AttachmentMeta {
                id: AttachmentId::new_v7(),
                message_id: Some(message_id),
                draft_id: None,
                account_id: self.account_id,
                blob_sha256: Some(att_blob.sha256),
                filename: att.filename.clone(),
                mime_type: att.mime_type.clone(),
                size_bytes: att.size_bytes as u64,
                disposition: match att.disposition {
                    AttachmentDisposition::Attachment => "attachment".to_owned(),
                    AttachmentDisposition::Inline => "inline".to_owned(),
                },
                content_id: att.content_id.clone(),
                location: AttachmentLocation::StandaloneAttachment,
                is_likely_decorative: false,
                availability: AttachmentAvailability::Stored,
            };
            self.mail_store
                .upsert_attachment_meta(&meta)
                .await
                .map_err(map_storage_err)?;
            has_attachments = true;
        }
        Ok(has_attachments)
    }
}

#[async_trait]
impl MailDriver for LocalArchiveDriver {
    fn capabilities(&self) -> MailDriverCapabilities {
        MailDriverCapabilities {
            multi_mailbox_per_message: false,
            server_threading: false,
            supports_push: false,
            syncs_drafts_to_server: false,
            submission_auto_files_sent: false,
            supports_server_held_send: false,
            supports_server_search: true,
            quirks: ServerQuirkProfile {
                profile_name: "local_archive".to_owned(),
                max_concurrent_connections: 1,
                supports_move: true,
                supports_expunge: true,
                delegated_shared_mailbox: false,
                max_message_size_bytes: None,
                max_held_send_secs: None,
            },
        }
    }

    async fn sync_containers(&self, _ctx: &DriverCtx) -> DriverResult<Vec<Container>> {
        self.ensure_default_containers().await
    }

    async fn create_container(
        &self,
        _ctx: &DriverCtx,
        input: &ContainerCreateInput,
    ) -> DriverResult<Container> {
        let (parent_id, full_path) = match &input.parent_remote_id {
            Some(parent_remote) if !parent_remote.trim().is_empty() => {
                let pid = self.resolve_container_id(parent_remote).await?;
                let prefix = self
                    .mail_store
                    .get_container(pid)
                    .await
                    .map_err(map_storage_err)?
                    .map(|p| p.full_path)
                    .unwrap_or_else(|| parent_remote.clone());
                (Some(pid), format!("{prefix}/{}", input.name))
            }
            _ => (None, input.name.clone()),
        };

        let container = self.new_folder_container(
            parent_id,
            input.name.clone(),
            full_path.clone(),
            input.role,
            input.color.clone(),
        );
        self.mail_store
            .upsert_container(&container)
            .await
            .map_err(map_storage_err)?;
        self.save_locator(
            LocatorKind::Container,
            container.id.to_string(),
            full_path,
            None,
            None,
        )
        .await?;
        Ok(container)
    }

    async fn update_container(
        &self,
        _ctx: &DriverCtx,
        remote_id: &str,
        input: &ContainerUpdateInput,
    ) -> DriverResult<Container> {
        let cid = self.resolve_container_id(remote_id).await?;
        let mut container = self
            .mail_store
            .get_container(cid)
            .await
            .map_err(map_storage_err)?
            .ok_or_else(|| DriverError::NotFound {
                resource: "local_archive_container",
                id: remote_id.to_owned(),
            })?;

        if let Some(name) = &input.name {
            container.name = name.clone();
            container.full_path = match container.full_path.rsplit_once('/') {
                Some((prefix, _)) => format!("{prefix}/{name}"),
                None => name.clone(),
            };
        }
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

        self.mail_store
            .upsert_container(&container)
            .await
            .map_err(map_storage_err)?;
        self.save_locator(
            LocatorKind::Container,
            container.id.to_string(),
            container.full_path.clone(),
            None,
            None,
        )
        .await?;
        Ok(container)
    }

    async fn delete_container(&self, _ctx: &DriverCtx, remote_id: &str) -> DriverResult<()> {
        let cid = self.resolve_container_id(remote_id).await?;
        if !self
            .mail_store
            .delete_container(cid)
            .await
            .map_err(map_storage_err)?
        {
            return Err(DriverError::NotFound {
                resource: "local_archive_container",
                id: remote_id.to_owned(),
            });
        }
        let _ = self
            .mail_store
            .delete_locator(self.account_id, LocatorKind::Container, &cid.to_string())
            .await;
        Ok(())
    }

    async fn sync_delta(
        &self,
        _ctx: &DriverCtx,
        checkpoint: Option<&str>,
    ) -> DriverResult<SyncBatch> {
        let _ = self.ensure_default_containers().await?;
        let next = checkpoint
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| format!("local_archive:{}", Utc::now().timestamp()));
        Ok(SyncBatch {
            next_checkpoint: Some(next),
            has_more: false,
            upserted_count: 0,
            deleted_count: 0,
        })
    }

    async fn fetch_raw_message(&self, _ctx: &DriverCtx, remote_id: &str) -> DriverResult<Bytes> {
        let sha256 = if let Some(hash) = remote_id.strip_prefix("cas:") {
            hash.to_owned()
        } else {
            let mid = self.resolve_message_id(remote_id).await?;
            let loc = self
                .mail_store
                .get_locator_by_entity(self.account_id, LocatorKind::Message, &mid.to_string())
                .await
                .map_err(map_storage_err)?
                .ok_or_else(|| DriverError::NotFound {
                    resource: "local_archive_locator",
                    id: remote_id.to_owned(),
                })?;
            loc.secondary_key
                .or_else(|| loc.remote_id.strip_prefix("cas:").map(ToOwned::to_owned))
                .ok_or_else(|| DriverError::NotFound {
                    resource: "local_archive_blob_ref",
                    id: remote_id.to_owned(),
                })?
        };

        self.blob_store
            .get_bytes(&sha256)
            .await
            .map_err(map_storage_err)?
            .ok_or(DriverError::NotFound {
                resource: "blob",
                id: sha256,
            })
    }

    async fn fetch_attachment_stream(
        &self,
        _ctx: &DriverCtx,
        remote_message_id: &str,
        part_id: &str,
    ) -> DriverResult<BoxAsyncRead> {
        let mid = self.resolve_message_id(remote_message_id).await?;
        let attachments = self
            .mail_store
            .list_attachments_for_message(mid)
            .await
            .map_err(map_storage_err)?;
        let idx = part_id.parse::<usize>().ok().and_then(|n| n.checked_sub(1));

        let chosen = attachments
            .iter()
            .find(|a| {
                a.id.to_string() == part_id
                    || a.filename.as_deref() == Some(part_id)
                    || a.blob_sha256.as_deref() == Some(part_id)
            })
            .or_else(|| idx.and_then(|i| attachments.get(i)))
            .ok_or_else(|| DriverError::NotFound {
                resource: "attachment",
                id: format!("{remote_message_id}:{part_id}"),
            })?;

        let sha = chosen
            .blob_sha256
            .as_deref()
            .ok_or_else(|| DriverError::NotFound {
                resource: "attachment_blob",
                id: chosen.id.to_string(),
            })?;
        let data = self
            .blob_store
            .get_bytes(sha)
            .await
            .map_err(map_storage_err)?
            .ok_or_else(|| DriverError::NotFound {
                resource: "blob",
                id: sha.to_owned(),
            })?;
        Ok(Box::pin(Cursor::new(data)))
    }

    async fn mutate_message(
        &self,
        _ctx: &DriverCtx,
        remote_id: &str,
        mutation: &MessageMutation,
    ) -> DriverResult<()> {
        let mid = self.resolve_message_id(remote_id).await?;
        let mut msg = self
            .mail_store
            .get_message(mid)
            .await
            .map_err(map_storage_err)?
            .ok_or_else(|| DriverError::NotFound {
                resource: "local_archive_message",
                id: remote_id.to_owned(),
            })?;

        for kw in &mutation.add_keywords {
            if !msg.keywords.contains(kw) {
                msg.keywords.push(kw.clone());
            }
        }
        msg.keywords
            .retain(|k| !mutation.remove_keywords.contains(k));

        for add_remote in &mutation.add_remote_containers {
            let cid = self.resolve_container_id(add_remote).await?;
            if !msg.container_ids.contains(&cid) {
                msg.container_ids.push(cid);
            }
        }
        for rem_remote in &mutation.remove_remote_containers {
            if let Ok(cid) = self.resolve_container_id(rem_remote).await {
                msg.container_ids.retain(|id| *id != cid);
            }
        }

        msg.version = msg.version.saturating_add(1);
        self.mail_store
            .upsert_message(&msg)
            .await
            .map_err(map_storage_err)
    }

    async fn append_raw_message(
        &self,
        _ctx: &DriverCtx,
        remote_container_id: &str,
        raw_mime: Bytes,
        keywords: &[Keyword],
    ) -> DriverResult<String> {
        let _ = self.ensure_default_containers().await?;
        let container_id = self.resolve_container_id(remote_container_id).await?;
        let now = Utc::now();

        let blob_meta = self
            .blob_store
            .put_bytes(raw_mime.clone())
            .await
            .map_err(map_storage_err)?;
        let parsed = parse_raw_mime(&raw_mime).ok();
        let message_id = MessageId::new_v7();
        let thread_id = ThreadId::new_v7();

        let has_attachments = match &parsed {
            Some(p) => self.persist_attachments(message_id, p).await?,
            None => false,
        };

        let (thread, message, body) = build_archived_records(
            self.account_id,
            container_id,
            message_id,
            thread_id,
            &raw_mime,
            parsed.as_ref(),
            keywords,
            has_attachments,
            now,
        );
        self.mail_store
            .upsert_thread(&thread)
            .await
            .map_err(map_storage_err)?;
        self.mail_store
            .upsert_message(&message)
            .await
            .map_err(map_storage_err)?;
        self.mail_store
            .upsert_message_body(&body)
            .await
            .map_err(map_storage_err)?;

        let remote_id = format!("local:{message_id}");
        self.save_locator(
            LocatorKind::Message,
            message_id.to_string(),
            remote_id.clone(),
            Some(blob_meta.sha256),
            Some("1".to_owned()),
        )
        .await?;
        Ok(remote_id)
    }

    async fn purge_message(&self, _ctx: &DriverCtx, remote_id: &str) -> DriverResult<()> {
        let mid = self.resolve_message_id(remote_id).await?;
        let loc = self
            .mail_store
            .get_locator_by_entity(self.account_id, LocatorKind::Message, &mid.to_string())
            .await
            .map_err(map_storage_err)?;

        if !self
            .mail_store
            .delete_message(mid)
            .await
            .map_err(map_storage_err)?
        {
            return Err(DriverError::NotFound {
                resource: "local_archive_message",
                id: remote_id.to_owned(),
            });
        }
        let _ = self
            .mail_store
            .delete_locator(self.account_id, LocatorKind::Message, &mid.to_string())
            .await;
        if let Some(sha) = loc.and_then(|l| l.secondary_key) {
            let _ = self.blob_store.decrement_ref(&sha).await;
        }
        Ok(())
    }

    async fn upsert_draft(
        &self,
        _ctx: &DriverCtx,
        existing_remote_id: Option<&str>,
        raw_mime: Bytes,
    ) -> DriverResult<DraftUploadResult> {
        let now = Utc::now();
        let blob = self
            .blob_store
            .put_bytes(raw_mime.clone())
            .await
            .map_err(map_storage_err)?;
        let parsed = parse_raw_mime(&raw_mime).ok();

        let draft_id = existing_remote_id
            .and_then(|r| {
                r.strip_prefix("local-draft:")
                    .unwrap_or(r)
                    .parse::<DraftId>()
                    .ok()
            })
            .unwrap_or_else(DraftId::new_v7);

        let draft = Draft {
            id: draft_id,
            account_id: self.account_id,
            thread_id: None,
            in_reply_to_message_id: None,
            owner_principal: None,
            version: 1,
            from: parsed
                .as_ref()
                .and_then(|p| p.from.first())
                .map(convert_addr),
            to: parsed
                .as_ref()
                .map(|p| convert_addresses(&p.to))
                .unwrap_or_default(),
            cc: parsed
                .as_ref()
                .map(|p| convert_addresses(&p.cc))
                .unwrap_or_default(),
            bcc: parsed
                .as_ref()
                .map(|p| convert_addresses(&p.bcc))
                .unwrap_or_default(),
            subject: parsed
                .as_ref()
                .and_then(|p| p.subject.clone())
                .unwrap_or_default(),
            body_markdown: parsed
                .as_ref()
                .and_then(|p| p.text_body.clone())
                .unwrap_or_default(),
            body_html: parsed.as_ref().and_then(|p| p.html_body.clone()),
            attachment_ids: Vec::new(),
            created_at: now,
            updated_at: now,
        };
        self.mail_store
            .upsert_draft(&draft)
            .await
            .map_err(map_storage_err)?;

        let remote_id = format!("local-draft:{draft_id}");
        self.save_locator(
            LocatorKind::Draft,
            draft_id.to_string(),
            remote_id.clone(),
            Some(blob.sha256.clone()),
            Some(blob.sha256.clone()),
        )
        .await?;
        Ok(DraftUploadResult {
            remote_id,
            etag_or_modseq: Some(blob.sha256),
        })
    }

    async fn delete_draft(&self, _ctx: &DriverCtx, remote_id: &str) -> DriverResult<()> {
        let raw_id = remote_id.strip_prefix("local-draft:").unwrap_or(remote_id);
        let draft_id = raw_id
            .parse::<DraftId>()
            .map_err(|_| DriverError::InvalidInput {
                detail: format!("invalid local archive draft id '{remote_id}'"),
            })?;
        if !self
            .mail_store
            .delete_draft(draft_id)
            .await
            .map_err(map_storage_err)?
        {
            return Err(DriverError::NotFound {
                resource: "local_archive_draft",
                id: remote_id.to_owned(),
            });
        }
        let _ = self
            .mail_store
            .delete_locator(self.account_id, LocatorKind::Draft, &draft_id.to_string())
            .await;
        Ok(())
    }

    async fn send_raw(
        &self,
        _ctx: &DriverCtx,
        _outbound: VerifiedOutbound<RawMimePayload>,
    ) -> DriverResult<SendResult> {
        Err(DriverError::NotSupported {
            detail: "local archive accounts are offline and do not support outbound mail sending"
                .to_owned(),
        })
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
        query: &SearchQueryAst,
    ) -> DriverResult<Vec<String>> {
        let page = self
            .mail_store
            .list_messages(&MessageListFilter {
                account_ids: vec![self.account_id],
                limit: query.limit.max(50),
                ..MessageListFilter::default()
            })
            .await
            .map_err(map_storage_err)?;

        let limit = usize::try_from(query.limit).unwrap_or(50).max(1);
        let matches = page
            .items
            .into_iter()
            .filter(|msg| match &query.expr {
                Some(expr) => eval_local_search_expr(expr, msg),
                None if !query.raw_query.trim().is_empty() => {
                    message_contains_ci(msg, query.raw_query.trim())
                }
                None => true,
            })
            .take(limit)
            .map(|msg| format!("local:{}", msg.id))
            .collect();
        Ok(matches)
    }
}
