//! What a compose window uses: prefilled drafts, scheduled sends, sender identities, signatures,
//! templates, and recipient suggestions.

use chrono::{DateTime, Utc};
use contacts_engine::AutocompleteCandidate;
use core_model::{EmailTemplate, IdentityVerificationState, SenderIdentity, Signature};
use engine::{DraftKind, ScheduledSend, SenderIdentityInput, SignatureInput, TemplateInput};
use serde::{Deserialize, Serialize};
use storage_core::AutomationState;
use utoipa::ToSchema;

/// How a prefilled draft relates to its message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum DraftKindDto {
    Reply,
    ReplyAll,
    Forward,
}

impl From<DraftKindDto> for DraftKind {
    fn from(kind: DraftKindDto) -> Self {
        match kind {
            DraftKindDto::Reply => Self::Reply,
            DraftKindDto::ReplyAll => Self::ReplyAll,
            DraftKindDto::Forward => Self::Forward,
        }
    }
}

/// Request payload for `POST /v1/accounts/{acc}/messages/{id}/draft`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct DraftFromMessageRequest {
    pub kind: DraftKindDto,
}

/// What is happening to an outgoing message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ScheduledSendStateDto {
    /// Goes out at `run_at`.
    Waiting,
    Sending,
    Failed,
    /// The connection broke while sending. Check the Sent folder before sending it again.
    MaybeSent,
}

/// An outgoing message that has not been delivered yet.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ScheduledSendDto {
    /// The `automation_id` from the send response.
    pub id: String,
    pub state: ScheduledSendStateDto,
    pub run_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    pub recipients: Vec<String>,
    /// The draft being sent. It is kept until the message goes out.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub draft_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub thread_id: Option<String>,
    pub cancel_if_replied: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    pub created_at: DateTime<Utc>,
}

impl From<ScheduledSend> for ScheduledSendDto {
    fn from(send: ScheduledSend) -> Self {
        Self {
            id: send.id,
            state: match send.state {
                AutomationState::Claimed => ScheduledSendStateDto::Sending,
                AutomationState::Failed => ScheduledSendStateDto::Failed,
                AutomationState::MaybeSent => ScheduledSendStateDto::MaybeSent,
                AutomationState::Pending
                | AutomationState::Completed
                | AutomationState::Cancelled => ScheduledSendStateDto::Waiting,
            },
            run_at: send.run_at,
            subject: send.subject,
            recipients: send.recipients,
            draft_id: send.draft_id.map(|id| id.to_string()),
            thread_id: send.thread_id.map(|id| id.to_string()),
            cancel_if_replied: send.cancel_if_replied,
            last_error: send.last_error,
            created_at: send.created_at,
        }
    }
}

/// A reusable signature. Corvus stores it, and the app adds it to the text it sends.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct SignatureDto {
    pub id: String,
    pub name: String,
    pub text_body: String,
    /// Sanitized when it was saved.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub html_body: Option<String>,
    pub is_default_new: bool,
    pub is_default_reply: bool,
    pub updated_at: DateTime<Utc>,
}

impl From<Signature> for SignatureDto {
    fn from(s: Signature) -> Self {
        Self {
            id: s.id,
            name: s.name,
            text_body: s.text_body,
            html_body: s.html_body,
            is_default_new: s.is_default_new,
            is_default_reply: s.is_default_reply,
            updated_at: s.updated_at,
        }
    }
}

/// Request payload for creating or replacing a signature.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct SaveSignatureRequest {
    pub name: String,
    pub text_body: String,
    #[serde(default)]
    pub html_body: Option<String>,
    /// Use for new messages. The previous default loses that role.
    #[serde(default)]
    pub is_default_new: bool,
    /// Use for replies and forwards. The previous default loses that role.
    #[serde(default)]
    pub is_default_reply: bool,
}

impl From<SaveSignatureRequest> for SignatureInput {
    fn from(r: SaveSignatureRequest) -> Self {
        Self {
            name: r.name,
            text_body: r.text_body,
            html_body: r.html_body,
            is_default_new: r.is_default_new,
            is_default_reply: r.is_default_reply,
        }
    }
}

/// An address the account sends from.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct SenderIdentityDto {
    pub id: String,
    pub email: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reply_to: Option<String>,
    pub auto_cc: Vec<String>,
    pub auto_bcc: Vec<String>,
    pub is_default: bool,
    pub delivery_enabled: bool,
    /// `unverified`, `pending`, `verified`, or `failed`.
    pub verification_state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature_id: Option<String>,
}

impl From<SenderIdentity> for SenderIdentityDto {
    fn from(i: SenderIdentity) -> Self {
        Self {
            id: i.id,
            email: i.email,
            display_name: i.display_name,
            reply_to: i.reply_to,
            auto_cc: i.auto_cc,
            auto_bcc: i.auto_bcc,
            is_default: i.is_default,
            delivery_enabled: i.delivery_enabled,
            verification_state: match i.verification_state {
                IdentityVerificationState::Unverified => "unverified",
                IdentityVerificationState::Pending => "pending",
                IdentityVerificationState::Verified => "verified",
                IdentityVerificationState::Failed => "failed",
            }
            .to_owned(),
            signature_id: i.signature_id,
        }
    }
}

/// Request payload for creating or replacing a sender identity.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct SaveSenderIdentityRequest {
    /// An address your mail provider lets this account send from, or `*@example.com` to apply the
    /// settings to a whole domain.
    pub email: String,
    #[serde(default)]
    pub display_name: Option<String>,
    /// Where answers go, if not to `email`.
    #[serde(default)]
    pub reply_to: Option<String>,
    /// Added to every message sent from this address.
    #[serde(default)]
    pub auto_cc: Vec<String>,
    /// Added to every message sent from this address.
    #[serde(default)]
    pub auto_bcc: Vec<String>,
    /// Use when a message names no sender. The previous default loses that role.
    #[serde(default)]
    pub is_default: bool,
    /// Turns the identity off without deleting it.
    #[serde(default = "default_true")]
    pub delivery_enabled: bool,
    #[serde(default)]
    pub signature_id: Option<String>,
}

const fn default_true() -> bool {
    true
}

impl From<SaveSenderIdentityRequest> for SenderIdentityInput {
    fn from(r: SaveSenderIdentityRequest) -> Self {
        Self {
            email: r.email,
            display_name: r.display_name,
            reply_to: r.reply_to,
            auto_cc: r.auto_cc,
            auto_bcc: r.auto_bcc,
            is_default: r.is_default,
            delivery_enabled: r.delivery_enabled,
            signature_id: r.signature_id,
        }
    }
}

/// A reusable message. The app fills in its placeholders.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct TemplateDto {
    pub id: String,
    pub name: String,
    pub subject_template: String,
    pub body_markdown: String,
    /// Sanitized when it was saved.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub body_html: Option<String>,
    /// Placeholders found in the subject and text, such as `{{first_name}}`.
    pub placeholders: Vec<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl From<EmailTemplate> for TemplateDto {
    fn from(t: EmailTemplate) -> Self {
        Self {
            id: t.id,
            name: t.name,
            subject_template: t.subject_template,
            body_markdown: t.body_markdown,
            body_html: t.body_html,
            placeholders: t.placeholders,
            created_at: t.created_at,
            updated_at: t.updated_at,
        }
    }
}

/// Request payload for creating or replacing a template.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct SaveTemplateRequest {
    pub name: String,
    #[serde(default)]
    pub subject_template: String,
    #[serde(default)]
    pub body_markdown: String,
    #[serde(default)]
    pub body_html: Option<String>,
}

impl From<SaveTemplateRequest> for TemplateInput {
    fn from(r: SaveTemplateRequest) -> Self {
        Self {
            name: r.name,
            subject_template: r.subject_template,
            body_markdown: r.body_markdown,
            body_html: r.body_html,
        }
    }
}

/// A person to suggest while typing a recipient.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct RecipientSuggestionDto {
    pub email: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// Messages sent to this address.
    pub send_count: u64,
    /// Messages received from this address.
    pub recv_count: u64,
}

impl From<AutocompleteCandidate> for RecipientSuggestionDto {
    fn from(c: AutocompleteCandidate) -> Self {
        Self {
            email: c.email,
            display_name: c.display_name,
            send_count: c.send_count,
            recv_count: c.recv_count,
        }
    }
}
