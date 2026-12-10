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
    FileNodeKind, FileSpace, FileSpaceId, FileSpaceKind, Message, MessageId, PolicyLayerKind,
    Principal, SearchExpr, SearchMode, SearchQueryAst, ThreadId,
};
use engine::BoxAsyncRead;
use serde::{Deserialize, Serialize};
use storage_core::{MessageListFilter, StorageBundle};

use crate::drivers::RemoteNodeStat;
use crate::path::{derive_node_id, derive_space_id, normalize_relative_path};
use crate::text_extract::{TextExtractConfig, extract_attachment_text_with_config};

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
            ["by-date", year] => Ok(collect_virtual_dirs(
                account_id,
                space_id,
                &format!("/by-date/{year}"),
                visible
                    .iter()
                    .filter(|v| format!("{:04}", v.message.received_at.year()) == *year)
                    .map(|v| format!("{:02}", v.message.received_at.month())),
                now,
            )),
            ["by-date", year, month] => {
                let parent = format!("/by-date/{year}/{month}");
                Ok(visible
                    .iter()
                    .filter(|v| {
                        format!("{:04}", v.message.received_at.year()) == *year
                            && format!("{:02}", v.message.received_at.month()) == *month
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

        // Consult SearchAndVectorStore lexical index when a text query is supplied.
        let lexical_msg_ids: BTreeSet<MessageId> = if !query_trimmed.is_empty() {
            let expr = if query_terms.len() == 1 {
                Some(SearchExpr::Term {
                    value: query_terms[0].to_owned(),
                })
            } else {
                Some(SearchExpr::And {
                    children: query_terms
                        .iter()
                        .map(|t| SearchExpr::Term {
                            value: (*t).to_owned(),
                        })
                        .collect(),
                })
            };
            let ast = SearchQueryAst {
                raw_query: query_trimmed.to_owned(),
                mode: SearchMode::Local,
                expr,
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

            if !query_terms.is_empty() {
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
                        snippet = Some(build_snippet(&extracted.text, query_terms[0]));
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

struct VisibleAttachment {
    message: Message,
    meta: AttachmentMeta,
    display_filename: String,
    leaf_name: String,
    sender_domain: String,
    mime_group: &'static str,
}

impl VisibleAttachment {
    fn new(message: Message, meta: AttachmentMeta) -> Self {
        let raw_name = meta
            .filename
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("attachment.bin");
        let sanitized = sanitize_filename(raw_name);
        let leaf_name = format!("{}_{}", meta.id, sanitized);
        let sender_domain = extract_sender_domain(&message);
        let mime_group = classify_mime_group(&meta.mime_type);
        Self {
            message,
            meta,
            display_filename: sanitized,
            leaf_name,
            sender_domain,
            mime_group,
        }
    }

    fn by_date_path(&self) -> String {
        format!(
            "/by-date/{:04}/{:02}/{}",
            self.message.received_at.year(),
            self.message.received_at.month(),
            self.leaf_name
        )
    }

    fn matches_virtual_path(&self, canonical_path: &str) -> bool {
        canonical_path == self.by_date_path()
            || canonical_path == format!("/by-sender/{}/{}", self.sender_domain, self.leaf_name)
            || canonical_path == format!("/by-thread/{}/{}", self.message.thread_id, self.leaf_name)
            || canonical_path == format!("/by-type/{}/{}", self.mime_group, self.leaf_name)
    }

    fn to_file_node(&self, space_id: FileSpaceId, parent_path: &str) -> FileNode {
        let full_path = format!("{parent_path}/{}", self.leaf_name);
        let id = derive_node_id(self.meta.account_id, space_id, &full_path);
        let parent_id = Some(derive_node_id(self.meta.account_id, space_id, parent_path));
        FileNode {
            id,
            space_id,
            account_id: self.meta.account_id,
            parent_id,
            name: self.leaf_name.clone(),
            full_path,
            kind: FileNodeKind::File,
            mime_type: Some(self.meta.mime_type.clone()),
            size_bytes: self.meta.size_bytes,
            blob_sha256: self.meta.blob_sha256.clone(),
            etag: self.meta.blob_sha256.clone(),
            locked_by: None,
            lock_expires_at: None,
            modified_at: self.message.received_at,
            created_at: self.message.received_at,
        }
    }
}

fn ensure_account_visible(principal: &Principal, account_id: AccountId) -> Result<(), CorvusError> {
    if !principal.is_active(Utc::now()) {
        return Err(CorvusError::PolicyDenied {
            layer: PolicyLayerKind::Principal,
            code: "policy.principal_inactive".to_owned(),
            required_capability: None,
            detail: "caller principal is revoked or expired".to_owned(),
            remediation: Some("Authenticate with an active principal token.".to_owned()),
        });
    }
    if !principal.scope.is_account_visible(account_id) {
        return Err(CorvusError::NotFound {
            resource: "account",
            id: account_id.to_string(),
        });
    }
    Ok(())
}

fn collect_virtual_dirs(
    account_id: AccountId,
    space_id: FileSpaceId,
    parent_path: &str,
    names: impl IntoIterator<Item = String>,
    now: DateTime<Utc>,
) -> Vec<FileNode> {
    let unique: BTreeSet<String> = names.into_iter().collect();
    unique
        .into_iter()
        .map(|name| make_virtual_dir(account_id, space_id, parent_path, &name, now))
        .collect()
}

fn make_virtual_dir(
    account_id: AccountId,
    space_id: FileSpaceId,
    parent_path: &str,
    name: &str,
    now: DateTime<Utc>,
) -> FileNode {
    let full_path = if parent_path == "/" {
        format!("/{name}")
    } else {
        format!("{parent_path}/{name}")
    };
    let id = derive_node_id(account_id, space_id, &full_path);
    let parent_id = if parent_path == "/" {
        None
    } else {
        Some(derive_node_id(account_id, space_id, parent_path))
    };
    FileNode {
        id,
        space_id,
        account_id,
        parent_id,
        name: name.to_owned(),
        full_path,
        kind: FileNodeKind::Directory,
        mime_type: None,
        size_bytes: 0,
        blob_sha256: None,
        etag: None,
        locked_by: None,
        lock_expires_at: None,
        modified_at: now,
        created_at: now,
    }
}

fn extract_sender_domain(msg: &Message) -> String {
    let raw_addr = msg
        .from
        .first()
        .or(msg.sender.as_ref())
        .map(|a| a.address.as_str())
        .unwrap_or_default();
    raw_addr
        .rsplit_once('@')
        .map(|(_, dom)| sanitize_segment(&dom.to_ascii_lowercase()))
        .filter(|d| !d.is_empty())
        .unwrap_or_else(|| "unknown".to_owned())
}

fn sanitize_filename(name: &str) -> String {
    let clean: String = name
        .chars()
        .map(|c| {
            if matches!(c, '/' | '\\' | '\0' | '%') || c.is_control() {
                '_'
            } else {
                c
            }
        })
        .collect();
    let trimmed = clean.trim_matches('.');
    if trimmed.is_empty() {
        "attachment.bin".to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn sanitize_segment(raw: &str) -> String {
    let filtered: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        .collect();
    let trimmed = filtered.trim_matches('.');
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        String::new()
    } else {
        trimmed.to_owned()
    }
}

/// Maps a MIME type into a human-friendly virtual `/by-type/<mime-group>/` directory.
#[must_use]
pub fn classify_mime_group(mime_type: &str) -> &'static str {
    let base = mime_type
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    match base.as_str() {
        "application/pdf"
        | "application/msword"
        | "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
        | "application/vnd.oasis.opendocument.text"
        | "application/rtf" => "documents",
        "text/csv"
        | "text/tab-separated-values"
        | "application/vnd.ms-excel"
        | "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
        | "application/vnd.oasis.opendocument.spreadsheet" => "spreadsheets",
        "message/rfc822" => "email",
        "application/zip"
        | "application/gzip"
        | "application/x-tar"
        | "application/x-7z-compressed"
        | "application/x-rar-compressed" => "archives",
        "application/json" | "application/xml" | "text/xml" => "text",
        _ if base.starts_with("text/") => "text",
        _ if base.starts_with("image/") => "images",
        _ if base.starts_with("audio/") => "audio",
        _ if base.starts_with("video/") => "video",
        _ => "other",
    }
}

fn format_participants(msg: &Message) -> String {
    let mut parts = Vec::new();
    for addr in msg.from.iter().chain(&msg.to).chain(&msg.cc) {
        if let Some(ref name) = addr.name {
            parts.push(name.clone());
        }
        parts.push(addr.address.clone());
    }
    parts.join(" ")
}

fn build_snippet(text: &str, needle_lower: &str) -> String {
    let lower = text.to_ascii_lowercase();
    let byte_pos = lower.find(needle_lower).unwrap_or(0);
    let mut start = byte_pos.saturating_sub(40);
    while start > 0 && !text.is_char_boundary(start) {
        start -= 1;
    }
    let mut end = byte_pos
        .saturating_add(needle_lower.len())
        .saturating_add(80)
        .min(text.len());
    while end < text.len() && !text.is_char_boundary(end) {
        end += 1;
    }
    text[start..end].to_owned()
}
