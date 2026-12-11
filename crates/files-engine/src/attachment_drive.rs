//! Read-only Mail Attachment Full-Text Virtual Drive (`FileSpaceKind::VirtualAttachments`).
//!
//! Projects every mail attachment visible under the caller's [`core_model::ResourceScope`]
//! (strict non-virtual container intersection!) into a virtual read-only directory tree:
//! - `/by-date/YYYY/MM/<att_id>_<filename>`
//! - `/by-sender/<domain>/<att_id>_<filename>`
//! - `/by-thread/<thread_id>/<att_id>_<filename>`
//! - `/by-type/<mime-group>/<att_id>_<filename>`
//!
//! Backed purely by `storage-core`'s [`storage_core::MailStore`], [`storage_core::BlobCasStore`],
//! and [`storage_core::SearchAndVectorStore`].

use std::collections::{BTreeMap, BTreeSet};
use std::io;

use bytes::Bytes;
use chrono::{DateTime, Datelike as _, Utc};
use core_model::{
    AccountId, AttachmentId, AttachmentMeta, Container, ContainerId, CorvusError, FileNode,
    FileNodeKind, FileSpace, FileSpaceId, FileSpaceKind, MessageId, Principal, SearchExpr,
    SearchMode, SearchQueryAst, ThreadId,
};
use engine::BoxAsyncRead;
use serde::{Deserialize, Serialize};
use storage_core::{MessageListFilter, StorageBundle};

use crate::attachment_virtual::{
    VisibleAttachment, build_snippet, collect_virtual_dirs, ensure_account_visible,
    format_participants, make_virtual_dir,
};
use crate::drivers::RemoteNodeStat;
use crate::path::{derive_space_id, normalize_relative_path};
use crate::text_extract::{TextExtractConfig, extract_attachment_text_with_config};

pub use crate::attachment_virtual::classify_mime_group;

/// Root virtual path for the Mail Attachments virtual file space.
pub const VIRTUAL_ATTACHMENTS_ROOT: &str = "/mail-attachments";

/// Top-level virtual taxonomy folders exposed under `/`.
pub const VIRTUAL_TOP_LEVEL_DIRS: [&str; 4] = ["by-date", "by-sender", "by-thread", "by-type"];

/// Search filter for [`MailAttachmentDrive::search_attachments`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AttachmentSearchRequest {
    /// Free-text query matched against filename, message subject, sender, and extracted full text.
    pub query: String,
    /// Optional MIME group filter (`documents`, `spreadsheets`, `images`, `text`, `email`, `archives`, `audio`, `video`, `other`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mime_group: Option<String>,
    /// Optional exact/prefix MIME type filter (e.g. `"text/csv"` or `"text/"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
    /// Optional sender domain filter (case-insensitive, e.g. `"acme.com"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sender_domain: Option<String>,
    /// Optional thread restriction.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub thread_id: Option<ThreadId>,
    /// Maximum hits returned (default `50`, capped at `200`).
    #[serde(default = "default_search_limit")]
    pub limit: u32,
}

const fn default_search_limit() -> u32 {
    50
}

/// Single hit returned by [`MailAttachmentDrive::search_attachments`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachmentSearchHit {
    pub attachment_id: AttachmentId,
    pub message_id: MessageId,
    pub thread_id: ThreadId,
    pub account_id: AccountId,
    pub filename: String,
    pub mime_type: String,
    pub mime_group: String,
    pub size_bytes: u64,
    pub sender_domain: String,
    pub received_at: DateTime<Utc>,
    pub virtual_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snippet: Option<String>,
    pub matched_full_text: bool,
    pub matched_lexical_index: bool,
}

/// Indexing summary returned by [`MailAttachmentDrive::index_visible_attachments`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct AttachmentIndexReport {
    pub messages_scanned: usize,
    pub attachments_indexed: usize,
    pub attachments_skipped: usize,
}

/// Read-only virtual drive projecting scope-visible mail attachments as a [`FileSpace`].
#[derive(Clone)]
pub struct MailAttachmentDrive {
    storage: StorageBundle,
    extract_config: TextExtractConfig,
}

impl MailAttachmentDrive {
    /// Creates a new [`MailAttachmentDrive`] with default extraction size & zip-bomb caps.
    #[must_use]
    pub fn new(storage: StorageBundle) -> Self {
        Self {
            storage,
            extract_config: TextExtractConfig::default(),
        }
    }

    /// Overrides the text extraction safety configuration.
    #[must_use]
    pub const fn with_extract_config(mut self, config: TextExtractConfig) -> Self {
        self.extract_config = config;
        self
    }

    /// Deterministically derives the virtual [`FileSpaceId`] for `account_id`.
    #[must_use]
    pub fn space_id(account_id: AccountId) -> FileSpaceId {
        derive_space_id(account_id, "virtual_attachments", VIRTUAL_ATTACHMENTS_ROOT)
    }

    /// Builds the read-only [`FileSpaceKind::VirtualAttachments`] descriptor for `account_id`.
    #[must_use]
    pub fn virtual_space(&self, account_id: AccountId) -> FileSpace {
        let now = Utc::now();
        FileSpace {
            id: Self::space_id(account_id),
            account_id,
            name: "Mail Attachments".to_owned(),
            kind: FileSpaceKind::VirtualAttachments,
            root_path: VIRTUAL_ATTACHMENTS_ROOT.to_owned(),
            quota_used_bytes: None,
            quota_total_bytes: None,
            read_only: true,
            created_at: now,
            updated_at: now,
        }
    }

    /// Lists virtual directories or attachment file nodes at `path` for `principal`.
    ///
    /// Strictly enforces `principal.scope` account & non-virtual container intersection so
    /// attachments belonging to hidden containers (e.g. Spam/Trash) never appear anywhere.
    pub async fn list_children(
        &self,
        principal: &Principal,
        account_id: AccountId,
        path: &str,
    ) -> Result<Vec<FileNode>, CorvusError> {
        ensure_account_visible(principal, account_id)?;
        let norm = normalize_relative_path(path)?;
        let space_id = Self::space_id(account_id);

        if norm == "/" {
            let now = Utc::now();
            return Ok(VIRTUAL_TOP_LEVEL_DIRS
                .iter()
                .map(|name| make_virtual_dir(account_id, space_id, "/", name, now))
                .collect());
        }

        let visible = self
            .collect_visible_attachments(principal, account_id)
            .await?;
        let segments: Vec<&str> = norm.split('/').filter(|s| !s.is_empty()).collect();
        let now = Utc::now();

        match segments.as_slice() {
            ["by-date"] => Ok(collect_virtual_dirs(
                account_id,
                space_id,
                "/by-date",
                visible
                    .iter()
                    .map(|v| format!("{:04}", v.message.received_at.year())),
                now,
            )),
            ["by-date", year] => {
                let target_year = year.parse::<i32>().ok();
                Ok(collect_virtual_dirs(
                    account_id,
                    space_id,
                    &format!("/by-date/{year}"),
                    visible
                        .iter()
                        .filter(|v| Some(v.message.received_at.year()) == target_year)
                        .map(|v| format!("{:02}", v.message.received_at.month())),
                    now,
                ))
            }
            ["by-date", year, month] => {
                let target_year = year.parse::<i32>().ok();
                let target_month = month.parse::<u32>().ok();
                let parent = format!("/by-date/{year}/{month}");
                Ok(visible
                    .iter()
                    .filter(|v| {
                        Some(v.message.received_at.year()) == target_year
                            && Some(v.message.received_at.month()) == target_month
                    })
                    .map(|v| v.to_file_node(space_id, &parent))
                    .collect())
            }
            ["by-sender"] => Ok(collect_virtual_dirs(
                account_id,
                space_id,
                "/by-sender",
                visible.iter().map(|v| v.sender_domain.clone()),
                now,
            )),
            ["by-sender", domain] => {
                let parent = format!("/by-sender/{domain}");
                let target = domain.to_ascii_lowercase();
                Ok(visible
                    .iter()
                    .filter(|v| v.sender_domain == target)
                    .map(|v| v.to_file_node(space_id, &parent))
                    .collect())
            }
            ["by-thread"] => Ok(collect_virtual_dirs(
                account_id,
                space_id,
                "/by-thread",
                visible.iter().map(|v| v.message.thread_id.to_string()),
                now,
            )),
            ["by-thread", thread_str] => {
                let parent = format!("/by-thread/{thread_str}");
                Ok(visible
                    .iter()
                    .filter(|v| v.message.thread_id.to_string() == *thread_str)
                    .map(|v| v.to_file_node(space_id, &parent))
                    .collect())
            }
            ["by-type"] => Ok(collect_virtual_dirs(
                account_id,
                space_id,
                "/by-type",
                visible.iter().map(|v| v.mime_group.to_owned()),
                now,
            )),
            ["by-type", group] => {
                let parent = format!("/by-type/{group}");
                let target = group.to_ascii_lowercase();
                Ok(visible
                    .iter()
                    .filter(|v| v.mime_group == target)
                    .map(|v| v.to_file_node(space_id, &parent))
                    .collect())
            }
            _ => Err(CorvusError::NotFound {
                resource: "virtual_directory",
                id: norm,
            }),
        }
    }

    /// Probes metadata for a virtual directory or attachment path under strict `ResourceScope`.
    pub async fn stat_path(
        &self,
        principal: &Principal,
        account_id: AccountId,
        path: &str,
    ) -> Result<Option<RemoteNodeStat>, CorvusError> {
        ensure_account_visible(principal, account_id)?;
        let norm = normalize_relative_path(path)?;
        if norm == "/"
            || VIRTUAL_TOP_LEVEL_DIRS
                .iter()
                .any(|d| norm == format!("/{d}"))
        {
            return Ok(Some(RemoteNodeStat {
                full_path: norm,
                kind: FileNodeKind::Directory,
                size_bytes: 0,
                etag: None,
                mime_type: None,
                modified_at: None,
                locked_by: None,
                lock_token: None,
                privileges: None,
            }));
        }
        let visible = self
            .collect_visible_attachments(principal, account_id)
            .await?;
        if let Some(matched) = visible.into_iter().find(|v| v.matches_virtual_path(&norm)) {
            return Ok(Some(RemoteNodeStat {
                full_path: norm,
                kind: FileNodeKind::File,
                size_bytes: matched.meta.size_bytes,
                etag: matched.meta.blob_sha256,
                mime_type: Some(matched.meta.mime_type),
                modified_at: Some(matched.message.received_at),
                locked_by: None,
                lock_token: None,
                privileges: None,
            }));
        }
        Ok(None)
    }

    /// Opens a streaming reader for a virtual attachment path (from `BlobCasStore`), enforcing
    /// strict `ResourceScope` visibility on the owning message.
    pub async fn open_stream_by_path(
        &self,
        principal: &Principal,
        account_id: AccountId,
        path: &str,
    ) -> Result<(AttachmentMeta, BoxAsyncRead), CorvusError> {
        ensure_account_visible(principal, account_id)?;
        let norm = normalize_relative_path(path)?;
        let visible = self
            .collect_visible_attachments(principal, account_id)
            .await?;

        let matched = visible
            .into_iter()
            .find(|v| v.matches_virtual_path(&norm))
            .ok_or_else(|| CorvusError::NotFound {
                resource: "attachment",
                id: norm.clone(),
            })?;

        let sha = matched
            .meta
            .blob_sha256
            .as_deref()
            .ok_or_else(|| CorvusError::NotFound {
                resource: "attachment_blob",
                id: matched.meta.id.to_string(),
            })?;
        let data: Bytes =
            self.storage
                .blobs
                .get_bytes(sha)
                .await?
                .ok_or_else(|| CorvusError::NotFound {
                    resource: "attachment_blob",
                    id: sha.to_owned(),
                })?;
        Ok((matched.meta, Box::pin(io::Cursor::new(data))))
    }

    /// Extracts full text from all scope-visible stored attachments and indexes them into
    /// [`storage_core::SearchAndVectorStore::index_message_lexical`] alongside each message's
    /// subject, body, and participants.
    pub async fn index_visible_attachments(
        &self,
        principal: &Principal,
        account_id: AccountId,
    ) -> Result<AttachmentIndexReport, CorvusError> {
        ensure_account_visible(principal, account_id)?;
        let visible = self
            .collect_visible_attachments(principal, account_id)
            .await?;

        let mut by_msg: BTreeMap<MessageId, Vec<VisibleAttachment>> = BTreeMap::new();
        for item in visible {
            by_msg.entry(item.message.id).or_default().push(item);
        }

        let mut report = AttachmentIndexReport {
            messages_scanned: by_msg.len(),
            ..AttachmentIndexReport::default()
        };

        for (msg_id, items) in by_msg {
            let Some(first) = items.first() else {
                continue;
            };
            let msg = &first.message;
            let mut combined = String::new();
            if let Ok(Some(body)) = self.storage.mail.get_message_body(msg_id).await
                && !body.latest_text.is_empty()
            {
                combined.push_str(&body.latest_text);
                combined.push('\n');
            }

            for item in &items {
                combined.push_str(&item.display_filename);
                combined.push(' ');
                let Some(sha) = item.meta.blob_sha256.as_deref() else {
                    report.attachments_skipped += 1;
                    continue;
                };
                let Some(bytes) = self.storage.blobs.get_bytes(sha).await? else {
                    report.attachments_skipped += 1;
                    continue;
                };
                match extract_attachment_text_with_config(
                    &item.meta.mime_type,
                    item.meta.filename.as_deref(),
                    &bytes,
                    &self.extract_config,
                ) {
                    Ok(extracted) if !extracted.text.is_empty() => {
                        combined.push_str(&extracted.text);
                        combined.push('\n');
                        report.attachments_indexed += 1;
                    }
                    _ => {
                        report.attachments_skipped += 1;
                    }
                }
            }

            let subject = msg.subject.as_deref().unwrap_or_default();
            let participants = format_participants(msg);
            self.storage
                .search
                .index_message_lexical(account_id, msg_id, subject, &combined, &participants)
                .await?;
        }

        Ok(report)
    }

    /// Searches all scope-visible mail attachments by full-text content + metadata, combining
    /// [`storage_core::SearchAndVectorStore::search_lexical`] hits with extracted CAS text
    /// snippets and enforcing strict `ResourceScope` isolation on every candidate.
    pub async fn search_attachments(
        &self,
        principal: &Principal,
        account_id: AccountId,
        req: &AttachmentSearchRequest,
    ) -> Result<Vec<AttachmentSearchHit>, CorvusError> {
        ensure_account_visible(principal, account_id)?;
        let limit = req.limit.clamp(1, 200) as usize;
        let query_trimmed = req.query.trim();
        let query_lower = query_trimmed.to_ascii_lowercase();
        let query_terms: Vec<&str> = query_lower.split_whitespace().collect();

        let expr = match query_terms.as_slice() {
            [] => None,
            [single] => Some(SearchExpr::Term {
                value: (*single).to_owned(),
            }),
            many => Some(SearchExpr::And {
                children: many
                    .iter()
                    .map(|t| SearchExpr::Term {
                        value: (*t).to_owned(),
                    })
                    .collect(),
            }),
        };
        let lexical_msg_ids: BTreeSet<MessageId> = if let Some(expr) = expr {
            let ast = SearchQueryAst {
                raw_query: query_trimmed.to_owned(),
                mode: SearchMode::Local,
                expr: Some(expr),
                account_ids: vec![account_id],
                profile_id: None,
                include_spam_trash: false,
                limit: 200,
                cursor: None,
            };
            self.storage
                .search
                .search_lexical(&ast, 200)
                .await
                .unwrap_or_default()
                .into_iter()
                .map(|h| h.message_id)
                .collect()
        } else {
            BTreeSet::new()
        };

        let visible = self
            .collect_visible_attachments(principal, account_id)
            .await?;
        let mut hits = Vec::new();

        for item in visible {
            if let Some(ref grp) = req.mime_group
                && !item.mime_group.eq_ignore_ascii_case(grp)
            {
                continue;
            }
            if let Some(ref mt) = req.mime_type {
                let mt_lower = mt.to_ascii_lowercase();
                let actual = item.meta.mime_type.to_ascii_lowercase();
                if mt_lower.ends_with('/') {
                    if !actual.starts_with(&mt_lower) {
                        continue;
                    }
                } else if actual != mt_lower {
                    continue;
                }
            }
            if let Some(ref dom) = req.sender_domain
                && !item.sender_domain.eq_ignore_ascii_case(dom)
            {
                continue;
            }
            if let Some(tid) = req.thread_id
                && item.message.thread_id != tid
            {
                continue;
            }

            let in_lexical = lexical_msg_ids.contains(&item.message.id);
            let mut matched_full_text = false;
            let mut snippet = None;

            if let Some(&first_term) = query_terms.first() {
                let meta_haystack = format!(
                    "{} {} {} {}",
                    item.display_filename,
                    item.meta.mime_type,
                    item.sender_domain,
                    item.message.subject.as_deref().unwrap_or_default()
                )
                .to_ascii_lowercase();
                let meta_match = query_terms.iter().all(|t| meta_haystack.contains(t));

                if let Some(sha) = item.meta.blob_sha256.as_deref()
                    && let Ok(Some(bytes)) = self.storage.blobs.get_bytes(sha).await
                    && let Ok(extracted) = extract_attachment_text_with_config(
                        &item.meta.mime_type,
                        item.meta.filename.as_deref(),
                        &bytes,
                        &self.extract_config,
                    )
                {
                    let body_lower = extracted.text.to_ascii_lowercase();
                    if query_terms.iter().all(|t| body_lower.contains(t)) {
                        matched_full_text = true;
                        snippet = Some(build_snippet(&extracted.text, first_term));
                    }
                }

                if !meta_match && !matched_full_text && !in_lexical {
                    continue;
                }
            }

            hits.push(AttachmentSearchHit {
                attachment_id: item.meta.id,
                message_id: item.message.id,
                thread_id: item.message.thread_id,
                account_id,
                filename: item.display_filename.clone(),
                mime_type: item.meta.mime_type.clone(),
                mime_group: item.mime_group.to_owned(),
                size_bytes: item.meta.size_bytes,
                sender_domain: item.sender_domain.clone(),
                received_at: item.message.received_at,
                virtual_path: item.by_date_path(),
                snippet,
                matched_full_text,
                matched_lexical_index: in_lexical,
            });
            if hits.len() >= limit {
                break;
            }
        }

        Ok(hits)
    }

    async fn collect_visible_attachments(
        &self,
        principal: &Principal,
        account_id: AccountId,
    ) -> Result<Vec<VisibleAttachment>, CorvusError> {
        let containers = self.storage.mail.list_containers(account_id).await?;
        let virtual_ids: BTreeSet<ContainerId> = containers
            .iter()
            .filter(|c| Container::is_virtual(c))
            .map(|c| c.id)
            .collect();

        let mut visible = Vec::new();
        let mut cursor = None;
        for _ in 0..100 {
            let filter = MessageListFilter {
                account_ids: vec![account_id],
                include_virtual: true,
                limit: 200,
                cursor: cursor.clone(),
                ..MessageListFilter::default()
            };
            let page = self.storage.mail.list_messages(&filter).await?;
            for msg in page.items {
                if msg.account_id != account_id
                    || !principal
                        .scope
                        .is_message_visible(&msg.container_ids, &virtual_ids)
                {
                    continue;
                }
                let atts = self
                    .storage
                    .mail
                    .list_attachments_for_message(msg.id)
                    .await?;
                for meta in atts {
                    if meta.account_id != account_id {
                        continue;
                    }
                    visible.push(VisibleAttachment::new(msg.clone(), meta));
                }
            }
            match page.next_cursor {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }
        Ok(visible)
    }
}
