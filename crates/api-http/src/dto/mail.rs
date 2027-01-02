//! Containers, Labels, Threads, Messages, Triage, Drafts, Preflight, and Outbound Send DTOs.

use chrono::{DateTime, Utc};
use core_model::{
    Container, ContainerKind, Draft, EmailAddress, Label, Message, MessageCategory,
    StandardContainerRole, Thread,
};
use engine::{
    MarkAllReadReceipt, SendMailOutcome, ThreadContext, ThreadContextTurn, TriageReceipt,
};
use mime_context::preflight::{PreflightReport, PreflightWarning};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::problem::ApiError;

/// Structured RFC 5322 email address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct EmailAddressDto {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub address: String,
}

impl From<EmailAddress> for EmailAddressDto {
    fn from(a: EmailAddress) -> Self {
        Self {
            name: a.name,
            address: a.address,
        }
    }
}

impl From<EmailAddressDto> for EmailAddress {
    fn from(a: EmailAddressDto) -> Self {
        Self {
            name: a.name,
            address: a.address,
        }
    }
}

/// Mail container (folder, provider label, or virtual view) wire representation.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ContainerDto {
    pub id: String,
    pub account_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<String>,
    pub name: String,
    /// Path from the top, such as `Work/Clients`.
    pub full_path: String,
    /// `folder`, `label`, or `virtual`. A virtual container shows mail that is stored elsewhere.
    pub kind: String,
    /// What the container is for: `inbox`, `archive`, `drafts`, `sent`, `trash`, `junk`, `important`,
    /// `flagged`, `all`, or a `category_...` tab. Absent for the user's own containers.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    /// A message can be in only one exclusive container. Labels are not exclusive.
    pub is_exclusive: bool,
    /// Can hold messages. Some folders only group others.
    pub is_selectable: bool,
    pub sync_enabled: bool,
    /// Show it in the sidebar.
    pub visible: bool,
    /// Show its oldest mail first.
    pub oldest_first: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub color: Option<String>,
    /// Messages stored in Corvus, which can be fewer than at the provider during an import.
    pub total_messages: u64,
    /// Unread messages among them.
    pub unread_messages: u64,
}

impl From<Container> for ContainerDto {
    fn from(c: Container) -> Self {
        let role = c.effective_role().map(|r| role_to_str(r).to_owned());
        Self {
            id: c.id.to_string(),
            account_id: c.account_id.to_string(),
            parent_id: c.parent_id.map(|p| p.to_string()),
            name: c.name,
            full_path: c.full_path,
            kind: match c.kind {
                ContainerKind::Folder => "folder",
                ContainerKind::Label => "label",
                ContainerKind::Virtual => "virtual",
            }
            .to_owned(),
            role,
            is_exclusive: c.is_exclusive,
            is_selectable: c.is_selectable,
            sync_enabled: c.sync_enabled,
            visible: c.visible,
            oldest_first: c.oldest_first,
            color: c.color,
            total_messages: c.total_messages,
            unread_messages: c.unread_messages,
        }
    }
}

/// Request payload for `POST /v1/accounts/{acc}/containers`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct CreateContainerRequest {
    pub name: String,
    /// Full path of the parent container.
    #[serde(default)]
    pub parent_remote_id: Option<String>,
    #[serde(default)]
    pub role: Option<String>,
    #[serde(default)]
    pub color: Option<String>,
}

/// Request payload for `PATCH /v1/accounts/{acc}/containers/{id}`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct UpdateContainerRequest {
    #[serde(default)]
    pub name: Option<String>,
    /// Treats the container as the inbox, archive, and so on, when the provider does not say.
    #[serde(default)]
    pub role: Option<String>,
    #[serde(default)]
    pub visible: Option<bool>,
    #[serde(default)]
    pub oldest_first: Option<bool>,
    #[serde(default)]
    pub color: Option<String>,
}

/// User label wire representation.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct LabelDto {
    pub id: String,
    pub account_id: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub color: Option<String>,
    /// The container this label stands for, if the mail provider has one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub container_id: Option<String>,
}

impl From<Label> for LabelDto {
    fn from(l: Label) -> Self {
        Self {
            id: l.id.to_string(),
            account_id: l.account_id.to_string(),
            name: l.name,
            color: l.color,
            container_id: l.container_id.map(|c| c.to_string()),
        }
    }
}

/// Request payload for `POST /v1/accounts/{acc}/labels`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct CreateLabelRequest {
    pub name: String,
    #[serde(default)]
    pub color: Option<String>,
    #[serde(default)]
    pub container_id: Option<String>,
}

/// Request payload for `PATCH /v1/accounts/{acc}/labels/{id}`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct UpdateLabelRequest {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub color: Option<String>,
}

/// Thread summary wire representation.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ThreadDto {
    pub id: String,
    pub account_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    /// Start of the newest message.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snippet: Option<String>,
    pub participants: Vec<EmailAddressDto>,
    /// Oldest first.
    pub message_ids: Vec<String>,
    /// Always empty for now. Match `thread_id` in the draft list instead.
    pub draft_ids: Vec<String>,
    /// Containers of any message in the thread.
    pub container_ids: Vec<String>,
    /// Keywords of any message in the thread. `$flagged` means it has a star.
    pub keywords: Vec<String>,
    pub message_count: u32,
    pub unread_count: u32,
    pub has_attachments: bool,
    pub first_message_at: DateTime<Utc>,
    pub last_message_at: DateTime<Utc>,
}

impl From<Thread> for ThreadDto {
    fn from(t: Thread) -> Self {
        Self {
            id: t.id.to_string(),
            account_id: t.account_id.to_string(),
            subject: t.subject,
            snippet: t.snippet,
            participants: t.participants.into_iter().map(Into::into).collect(),
            message_ids: t.message_ids.into_iter().map(|m| m.to_string()).collect(),
            draft_ids: t.draft_ids.into_iter().map(|d| d.to_string()).collect(),
            container_ids: t.container_ids.into_iter().map(|c| c.to_string()).collect(),
            keywords: t.keywords.iter().map(|k| k.as_str().to_owned()).collect(),
            message_count: t.message_count,
            unread_count: t.unread_count,
            has_attachments: t.has_attachments,
            first_message_at: t.first_message_at,
            last_message_at: t.last_message_at,
        }
    }
}

/// Paginated list of threads.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ThreadPageDto {
    pub items: Vec<ThreadDto>,
    /// Pass as `cursor` to get the next page. Absent on the last page.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
    /// Only known when everything fits on this page.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_estimate: Option<u64>,
}

/// Single chronological turn in a deduplicated [`ThreadContextDto`].
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ThreadContextTurnDto {
    pub message_id: String,
    pub from: Vec<EmailAddressDto>,
    pub to: Vec<EmailAddressDto>,
    pub cc: Vec<EmailAddressDto>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sent_at: Option<DateTime<Utc>>,
    pub received_at: DateTime<Utc>,
    pub keywords: Vec<String>,
    /// Only what this person wrote, without the quoted text below it.
    pub latest_markdown: String,
    pub attachment_count: usize,
}

impl From<ThreadContextTurn> for ThreadContextTurnDto {
    fn from(t: ThreadContextTurn) -> Self {
        Self {
            message_id: t.message_id.to_string(),
            from: t.from.into_iter().map(Into::into).collect(),
            to: t.to.into_iter().map(Into::into).collect(),
            cc: t.cc.into_iter().map(Into::into).collect(),
            sent_at: t.sent_at,
            received_at: t.received_at,
            keywords: t.keywords.iter().map(|k| k.as_str().to_owned()).collect(),
            latest_markdown: t.latest_markdown,
            attachment_count: t.attachments.len(),
        }
    }
}

/// Deduplicated, context-engineered conversation view (`GET .../threads/{id}/context`).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ThreadContextDto {
    pub thread_id: String,
    pub account_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    pub participants: Vec<EmailAddressDto>,
    pub turns: Vec<ThreadContextTurnDto>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latest_verification_code: Option<String>,
    pub message_count: usize,
    pub unread_count: usize,
}

impl From<ThreadContext> for ThreadContextDto {
    fn from(c: ThreadContext) -> Self {
        Self {
            thread_id: c.thread_id.to_string(),
            account_id: c.account_id.to_string(),
            subject: c.subject,
            participants: c.participants.into_iter().map(Into::into).collect(),
            turns: c.turns.into_iter().map(Into::into).collect(),
            latest_verification_code: c.latest_verification_code.map(|v| v.code),
            message_count: c.message_count,
            unread_count: c.unread_count,
        }
    }
}

/// Canonical mail message wire representation.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct MessageDto {
    pub id: String,
    pub account_id: String,
    pub thread_id: String,
    /// The `Message-ID` header, without angle brackets.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rfc_message_id: Option<String>,
    /// `Message-ID`s this message answers.
    pub in_reply_to: Vec<String>,
    pub from: Vec<EmailAddressDto>,
    /// Who sent the message, if that is not `from`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sender: Option<EmailAddressDto>,
    pub to: Vec<EmailAddressDto>,
    pub cc: Vec<EmailAddressDto>,
    /// Only known for mail the account sent.
    pub bcc: Vec<EmailAddressDto>,
    /// Where answers go, if not to `from`.
    pub reply_to: Vec<EmailAddressDto>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    /// Start of the text, for lists.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snippet: Option<String>,
    pub container_ids: Vec<String>,
    /// `$seen` means read, and `$flagged` means starred.
    pub keywords: Vec<String>,
    /// What kind of mail this is: `personal_or_direct`, `mailing_list`, `bulk_marketing`,
    /// `transactional_notification`, `auto_reply_vacation`, `bounce_dsn`, `read_receipt_mdn`, or
    /// `abuse_feedback_report`.
    pub category: String,
    pub size_bytes: u64,
    /// Has files other than images shown in its text.
    pub has_attachments: bool,
    /// The sender's clock. Absent if the message does not say.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sent_at: Option<DateTime<Utc>>,
    /// Lists are sorted by this.
    pub received_at: DateTime<Utc>,
    /// Goes up with every change.
    pub version: u64,
}

impl From<Message> for MessageDto {
    fn from(m: Message) -> Self {
        Self {
            id: m.id.to_string(),
            account_id: m.account_id.to_string(),
            thread_id: m.thread_id.to_string(),
            rfc_message_id: m.rfc_message_id,
            in_reply_to: m.in_reply_to,
            from: m.from.into_iter().map(Into::into).collect(),
            sender: m.sender.map(Into::into),
            to: m.to.into_iter().map(Into::into).collect(),
            cc: m.cc.into_iter().map(Into::into).collect(),
            bcc: m.bcc.into_iter().map(Into::into).collect(),
            reply_to: m.reply_to.into_iter().map(Into::into).collect(),
            subject: m.subject,
            snippet: m.snippet,
            container_ids: m.container_ids.into_iter().map(|c| c.to_string()).collect(),
            keywords: m.keywords.iter().map(|k| k.as_str().to_owned()).collect(),
            category: category_to_str(m.signals.category).to_owned(),
            size_bytes: m.size_bytes,
            has_attachments: m.has_attachments,
            sent_at: m.sent_at,
            received_at: m.received_at,
            version: m.version,
        }
    }
}

/// Paginated list of messages.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct MessagePageDto {
    pub items: Vec<MessageDto>,
    /// Pass as `cursor` to get the next page. Absent on the last page.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
    /// Only known when everything fits on this page.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_estimate: Option<u64>,
}

/// Request payload for `POST .../messages/{id}/read`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct MarkReadRequest {
    pub read: bool,
}

/// Request payload for `POST .../messages/{id}/star`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct StarRequest {
    pub starred: bool,
}

/// Request payload for `POST .../messages/{id}/labels`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct ModifyLabelsRequest {
    #[serde(default)]
    pub add: Vec<String>,
    #[serde(default)]
    pub remove: Vec<String>,
}

/// Request payload for `POST .../messages/{id}/containers`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct ModifyContainersRequest {
    #[serde(default)]
    pub add: Vec<String>,
    #[serde(default)]
    pub remove: Vec<String>,
}

/// Request payload for `POST .../messages/mark-all-read`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct MarkAllReadRequest {
    pub container_id: String,
    /// `whole` (default) or `part`.
    #[serde(default = "default_whole")]
    pub mode: String,
    /// Only used with `part`.
    #[serde(default)]
    pub message_ids: Vec<String>,
}

fn default_whole() -> String {
    "whole".to_owned()
}

/// Receipt returned by reversible triage mutations.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct TriageReceiptDto {
    /// Undoes the change with `POST /v1/audit/{id}/undo`, for 7 days.
    pub audit_id: String,
    pub message: MessageDto,
    pub undoable: bool,
}

impl From<TriageReceipt> for TriageReceiptDto {
    fn from(r: TriageReceipt) -> Self {
        Self {
            audit_id: r.audit_id.to_string(),
            message: r.message.into(),
            undoable: r.undoable,
        }
    }
}

/// Receipt returned by `mark-all-read`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct MarkAllReadReceiptDto {
    /// Undoes the change with `POST /v1/audit/{id}/undo`, for 7 days.
    pub audit_id: String,
    pub container_id: String,
    pub updated_count: usize,
    pub updated_message_ids: Vec<String>,
    /// More unread messages are left, because one call marks at most 1,000. Call again.
    pub has_more: bool,
}

impl From<MarkAllReadReceipt> for MarkAllReadReceiptDto {
    fn from(r: MarkAllReadReceipt) -> Self {
        Self {
            audit_id: r.audit_id.to_string(),
            container_id: r.container_id.to_string(),
            updated_count: r.updated_count,
            updated_message_ids: r
                .updated_message_ids
                .into_iter()
                .map(|m| m.to_string())
                .collect(),
            has_more: r.has_more,
        }
    }
}

/// Receipt returned by irreversible `DELETE .../messages/{id}/purge`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct PurgeReceiptDto {
    pub audit_id: String,
    pub message_id: String,
    pub purged: bool,
}

/// Draft wire representation.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct DraftDto {
    pub id: String,
    pub account_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub thread_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub in_reply_to_message_id: Option<String>,
    /// Who edited it last. Agents and people can hand drafts to each other.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner_principal: Option<String>,
    /// Goes up with every edit. Pass it as `expected_version` when saving.
    pub version: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub from: Option<EmailAddressDto>,
    pub to: Vec<EmailAddressDto>,
    pub cc: Vec<EmailAddressDto>,
    pub bcc: Vec<EmailAddressDto>,
    pub subject: String,
    /// Sent as the plain-text part exactly as written. Corvus does not turn Markdown into HTML.
    pub body_markdown: String,
    /// The formatted text. An agent may have written it, so treat it like mail from a stranger.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub body_html: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl From<Draft> for DraftDto {
    fn from(d: Draft) -> Self {
        Self {
            id: d.id.to_string(),
            account_id: d.account_id.to_string(),
            thread_id: d.thread_id.map(|t| t.to_string()),
            in_reply_to_message_id: d.in_reply_to_message_id.map(|m| m.to_string()),
            owner_principal: d.owner_principal.map(|p| p.to_string()),
            version: d.version,
            from: d.from.map(Into::into),
            to: d.to.into_iter().map(Into::into).collect(),
            cc: d.cc.into_iter().map(Into::into).collect(),
            bcc: d.bcc.into_iter().map(Into::into).collect(),
            subject: d.subject,
            body_markdown: d.body_markdown,
            body_html: d.body_html,
            created_at: d.created_at,
            updated_at: d.updated_at,
        }
    }
}

/// Request payload for `POST /v1/accounts/{acc}/drafts`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct CreateDraftRequest {
    /// The conversation the draft belongs to.
    #[serde(default)]
    pub thread_id: Option<String>,
    /// The message it answers, which keeps the conversation together at the recipient.
    #[serde(default)]
    pub in_reply_to_message_id: Option<String>,
    /// Leave it out to use the default sender.
    #[serde(default)]
    pub from: Option<EmailAddressDto>,
    #[serde(default)]
    pub to: Vec<EmailAddressDto>,
    #[serde(default)]
    pub cc: Vec<EmailAddressDto>,
    #[serde(default)]
    pub bcc: Vec<EmailAddressDto>,
    #[serde(default)]
    pub subject: String,
    /// Sent as the plain-text part exactly as written. Corvus does not turn Markdown into HTML.
    #[serde(default)]
    pub body_markdown: String,
    /// Sent as the HTML part. `data:` images in it are sent as inline images.
    #[serde(default)]
    pub body_html: Option<String>,
}

/// Request payload for `PATCH /v1/accounts/{acc}/drafts/{id}`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct PatchDraftRequest {
    /// The `version` the edit is based on. If the draft has changed since, the edit is refused
    /// with `draft.version_conflict`. Leave it out to overwrite.
    #[serde(default)]
    pub expected_version: Option<u64>,
    #[serde(default)]
    pub from: Option<EmailAddressDto>,
    #[serde(default)]
    pub to: Option<Vec<EmailAddressDto>>,
    #[serde(default)]
    pub cc: Option<Vec<EmailAddressDto>>,
    #[serde(default)]
    pub bcc: Option<Vec<EmailAddressDto>>,
    #[serde(default)]
    pub subject: Option<String>,
    /// Sent as the plain-text part exactly as written. Corvus does not turn Markdown into HTML.
    #[serde(default)]
    pub body_markdown: Option<String>,
    /// An empty string turns the draft into plain text.
    #[serde(default)]
    pub body_html: Option<String>,
}

/// Request payload for `POST /v1/accounts/{acc}/messages/preflight`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct PreflightRequest {
    pub subject: String,
    pub body_text: String,
    #[serde(default)]
    pub attachment_count: usize,
}

/// Single preflight warning item.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct PreflightWarningDto {
    /// `empty_subject`, `forgotten_attachment`, or `unfilled_placeholders`.
    pub kind: String,
    pub detail: String,
}

/// Preflight check report returned by `POST /v1/accounts/{acc}/messages/preflight`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct PreflightReportDto {
    /// There are no warnings. Warnings never block sending.
    pub ok: bool,
    pub warnings: Vec<PreflightWarningDto>,
}

impl From<PreflightReport> for PreflightReportDto {
    fn from(r: PreflightReport) -> Self {
        let warnings: Vec<PreflightWarningDto> = r
            .warnings
            .into_iter()
            .map(|w| match w {
                PreflightWarning::EmptySubject => PreflightWarningDto {
                    kind: "empty_subject".to_owned(),
                    detail: "Subject line is empty".to_owned(),
                },
                PreflightWarning::ForgottenAttachment { matched_phrase } => PreflightWarningDto {
                    kind: "forgotten_attachment".to_owned(),
                    detail: format!("Body mentions '{matched_phrase}' with zero attachments"),
                },
                PreflightWarning::UnfilledPlaceholders { placeholders } => PreflightWarningDto {
                    kind: "unfilled_placeholders".to_owned(),
                    detail: format!(
                        "Unfilled template placeholders: {}",
                        placeholders.join(", ")
                    ),
                },
            })
            .collect();
        Self {
            ok: warnings.is_empty(),
            warnings,
        }
    }
}

/// Request payload for `POST /v1/accounts/{acc}/messages/send`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct SendMessageRequest {
    /// Leave it out to use the default sender.
    #[serde(default)]
    pub from: Option<EmailAddressDto>,
    pub to: Vec<EmailAddressDto>,
    #[serde(default)]
    pub cc: Vec<EmailAddressDto>,
    #[serde(default)]
    pub bcc: Vec<EmailAddressDto>,
    #[serde(default)]
    pub reply_to: Vec<EmailAddressDto>,
    pub subject: String,
    /// Sent as the plain-text part exactly as written. Corvus does not turn Markdown into HTML.
    pub body_markdown: String,
    /// Sent as the HTML part. `data:` images in it are sent as inline images.
    #[serde(default)]
    pub body_html: Option<String>,
    /// Holds the message this many seconds, so that it can be taken back. Without it, the token's own
    /// `undo_send_secs` setting applies.
    #[serde(default)]
    pub undo_send_secs: Option<u32>,
    /// Sends the message at this time instead of now.
    #[serde(default)]
    pub send_at: Option<DateTime<Utc>>,
    /// Answers mail that loop protection blocks. Only agents and automations are blocked, and their
    /// token must allow the override.
    #[serde(default)]
    pub override_auto_reply_block: bool,
    /// When `true` and the send is scheduled on a thread, automatically cancel the pending send if a reply arrives before dispatch.
    #[serde(default)]
    pub cancel_if_replied: bool,
}

/// Request payload for `POST /v1/accounts/{acc}/messages/{id}/reply`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct ReplyMessageRequest {
    /// Also answers everyone in `To` and `Cc`.
    #[serde(default)]
    pub reply_all: bool,
    #[serde(default)]
    pub from: Option<EmailAddressDto>,
    #[serde(default)]
    pub extra_to: Vec<EmailAddressDto>,
    #[serde(default)]
    pub extra_cc: Vec<EmailAddressDto>,
    #[serde(default)]
    pub bcc: Vec<EmailAddressDto>,
    #[serde(default)]
    pub subject_override: Option<String>,
    /// Sent as the plain-text part exactly as written. Corvus does not turn Markdown into HTML.
    pub body_markdown: String,
    /// Sent as the HTML part. `data:` images in it are sent as inline images.
    #[serde(default)]
    pub body_html: Option<String>,
    /// Holds the message this many seconds, so that it can be taken back. Without it, the token's own
    /// `undo_send_secs` setting applies.
    #[serde(default)]
    pub undo_send_secs: Option<u32>,
    /// Sends the message at this time instead of now.
    #[serde(default)]
    pub send_at: Option<DateTime<Utc>>,
    /// Answers mail that loop protection blocks. Only agents and automations are blocked, and their
    /// token must allow the override.
    #[serde(default)]
    pub override_auto_reply_block: bool,
    /// When `true` and the reply is scheduled, automatically cancel the pending send if another reply arrives in the thread before dispatch.
    #[serde(default)]
    pub cancel_if_replied: bool,
}

/// Optional options for `POST /v1/accounts/{acc}/drafts/{id}/send`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct SendDraftRequest {
    /// Holds the message this many seconds, so that it can be taken back. Without it, the token's own
    /// `undo_send_secs` setting applies.
    #[serde(default)]
    pub undo_send_secs: Option<u32>,
    /// Sends the message at this time instead of now.
    #[serde(default)]
    pub send_at: Option<DateTime<Utc>>,
    /// Answers mail that loop protection blocks. Only agents and automations are blocked, and their
    /// token must allow the override.
    #[serde(default)]
    pub override_auto_reply_block: bool,
    /// When `true` and the draft send is scheduled on a thread, automatically cancel the pending send if a reply arrives before dispatch.
    #[serde(default)]
    pub cancel_if_replied: bool,
}

/// Unified outbound send outcome across immediate, server-held, scheduled, approval, and ambiguous states.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct SendOutcomeDto {
    /// `sent`, `scheduled` (waiting for `run_at`), `held_on_server`, `approval_required`, or `maybe_sent`
    /// (the connection broke, so check the Sent folder before sending it again).
    pub status: String,
    /// The `Message-ID` header of the sent message, not a Corvus ID.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote_message_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote_submission_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub audit_id: Option<String>,
    /// Takes the message back with `DELETE /v1/accounts/{acc}/scheduled-sends/{id}`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub automation_id: Option<String>,
    /// The request a person must approve first.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approval_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub held_until: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub run_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sent_copy_filed: Option<bool>,
    /// Why the result is uncertain.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl From<SendMailOutcome> for SendOutcomeDto {
    fn from(o: SendMailOutcome) -> Self {
        match o {
            SendMailOutcome::Sent {
                message_id,
                remote_message_id,
                remote_submission_id,
                audit_id,
                sent_copy_filed,
            } => Self {
                status: "sent".to_owned(),
                message_id: Some(message_id),
                remote_message_id,
                remote_submission_id,
                audit_id: Some(audit_id.to_string()),
                automation_id: None,
                approval_id: None,
                held_until: None,
                run_at: None,
                sent_copy_filed: Some(sent_copy_filed),
                reason: None,
            },
            SendMailOutcome::HeldOnServer {
                message_id,
                remote_submission_id,
                held_until,
                audit_id,
            } => Self {
                status: "held_on_server".to_owned(),
                message_id: Some(message_id),
                remote_message_id: None,
                remote_submission_id,
                audit_id: Some(audit_id.to_string()),
                automation_id: None,
                approval_id: None,
                held_until: Some(held_until),
                run_at: None,
                sent_copy_filed: None,
                reason: None,
            },
            SendMailOutcome::Scheduled {
                automation_id,
                message_id,
                run_at,
                audit_id,
            } => Self {
                status: "scheduled".to_owned(),
                message_id: Some(message_id),
                remote_message_id: None,
                remote_submission_id: None,
                audit_id: Some(audit_id.to_string()),
                automation_id: Some(automation_id),
                approval_id: None,
                held_until: None,
                run_at: Some(run_at),
                sent_copy_filed: None,
                reason: None,
            },
            SendMailOutcome::ApprovalRequired(approval) => Self {
                status: "approval_required".to_owned(),
                message_id: None,
                remote_message_id: None,
                remote_submission_id: None,
                audit_id: None,
                automation_id: None,
                approval_id: Some(approval.id.to_string()),
                held_until: None,
                run_at: None,
                sent_copy_filed: None,
                reason: None,
            },
            SendMailOutcome::MaybeSent {
                automation_id,
                message_id,
                reason,
                audit_id,
            } => Self {
                status: "maybe_sent".to_owned(),
                message_id: Some(message_id),
                remote_message_id: None,
                remote_submission_id: None,
                audit_id: Some(audit_id.to_string()),
                automation_id: Some(automation_id),
                approval_id: None,
                held_until: None,
                run_at: None,
                sent_copy_filed: None,
                reason: Some(reason),
            },
        }
    }
}

const fn category_to_str(category: MessageCategory) -> &'static str {
    match category {
        MessageCategory::PersonalOrDirect => "personal_or_direct",
        MessageCategory::MailingList => "mailing_list",
        MessageCategory::BulkMarketing => "bulk_marketing",
        MessageCategory::TransactionalNotification => "transactional_notification",
        MessageCategory::AutoReplyVacation => "auto_reply_vacation",
        MessageCategory::BounceDsn => "bounce_dsn",
        MessageCategory::ReadReceiptMdn => "read_receipt_mdn",
        MessageCategory::AbuseFeedbackReport => "abuse_feedback_report",
    }
}

#[must_use]
pub const fn role_to_str(role: StandardContainerRole) -> &'static str {
    match role {
        StandardContainerRole::Inbox => "inbox",
        StandardContainerRole::Archive => "archive",
        StandardContainerRole::Drafts => "drafts",
        StandardContainerRole::Sent => "sent",
        StandardContainerRole::Trash => "trash",
        StandardContainerRole::Junk => "junk",
        StandardContainerRole::Important => "important",
        StandardContainerRole::Flagged => "flagged",
        StandardContainerRole::All => "all",
        StandardContainerRole::CategoryPrimary => "category_primary",
        StandardContainerRole::CategorySocial => "category_social",
        StandardContainerRole::CategoryPromotions => "category_promotions",
        StandardContainerRole::CategoryUpdates => "category_updates",
        StandardContainerRole::CategoryForums => "category_forums",
    }
}

pub fn parse_container_role(raw: &str) -> Result<StandardContainerRole, ApiError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "inbox" => Ok(StandardContainerRole::Inbox),
        "archive" => Ok(StandardContainerRole::Archive),
        "drafts" => Ok(StandardContainerRole::Drafts),
        "sent" => Ok(StandardContainerRole::Sent),
        "trash" => Ok(StandardContainerRole::Trash),
        "junk" => Ok(StandardContainerRole::Junk),
        "important" => Ok(StandardContainerRole::Important),
        "flagged" => Ok(StandardContainerRole::Flagged),
        "all" => Ok(StandardContainerRole::All),
        "category_primary" => Ok(StandardContainerRole::CategoryPrimary),
        "category_social" => Ok(StandardContainerRole::CategorySocial),
        "category_promotions" => Ok(StandardContainerRole::CategoryPromotions),
        "category_updates" => Ok(StandardContainerRole::CategoryUpdates),
        "category_forums" => Ok(StandardContainerRole::CategoryForums),
        other => Err(ApiError::bad_request(
            "container.invalid_role",
            format!("unknown container role '{other}'"),
        )),
    }
}
