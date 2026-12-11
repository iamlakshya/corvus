//! Pure virtual-tree projection, MIME group classification, and snippet helpers
//! for [`crate::attachment_drive::MailAttachmentDrive`].

use std::collections::BTreeSet;

use chrono::{DateTime, Datelike as _, Utc};
use core_model::{
    AccountId, AttachmentMeta, CorvusError, FileNode, FileNodeKind, FileSpaceId, Message,
    PolicyLayerKind, Principal,
};

use crate::path::derive_node_id;

pub(crate) struct VisibleAttachment {
    pub(crate) message: Message,
    pub(crate) meta: AttachmentMeta,
    pub(crate) display_filename: String,
    pub(crate) leaf_name: String,
    pub(crate) sender_domain: String,
    pub(crate) mime_group: &'static str,
}

impl VisibleAttachment {
    pub(crate) fn new(message: Message, meta: AttachmentMeta) -> Self {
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

    pub(crate) fn by_date_path(&self) -> String {
        format!(
            "/by-date/{:04}/{:02}/{}",
            self.message.received_at.year(),
            self.message.received_at.month(),
            self.leaf_name
        )
    }

    pub(crate) fn matches_virtual_path(&self, canonical_path: &str) -> bool {
        canonical_path == self.by_date_path()
            || canonical_path == format!("/by-sender/{}/{}", self.sender_domain, self.leaf_name)
            || canonical_path == format!("/by-thread/{}/{}", self.message.thread_id, self.leaf_name)
            || canonical_path == format!("/by-type/{}/{}", self.mime_group, self.leaf_name)
    }

    pub(crate) fn to_file_node(&self, space_id: FileSpaceId, parent_path: &str) -> FileNode {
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

pub(crate) fn ensure_account_visible(
    principal: &Principal,
    account_id: AccountId,
) -> Result<(), CorvusError> {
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

pub(crate) fn collect_virtual_dirs(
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

pub(crate) fn make_virtual_dir(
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
    filtered.trim_matches('.').to_owned()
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

pub(crate) fn format_participants(msg: &Message) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for addr in msg.from.iter().chain(&msg.to).chain(&msg.cc) {
        if let Some(ref name) = addr.name {
            parts.push(name.as_str());
        }
        parts.push(addr.address.as_str());
    }
    parts.join(" ")
}

pub(crate) fn build_snippet(text: &str, needle_lower: &str) -> String {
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
