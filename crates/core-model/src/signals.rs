use serde::{Deserialize, Serialize};

use crate::ids::MessageId;

/// Semantic role of a sliced Markdown segment inside [`MessageBody`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContentSegmentKind {
    Reply,
    InlineQuoteContext,
    TrailingQuote,
    Signature,
    Disclaimer,
}

/// Ordered slice of message content preserving interleaved inline replies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentSegment {
    pub kind: ContentSegmentKind,
    pub markdown: String,
}

/// Vertically partitioned, context-engineered message body projection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageBody {
    pub message_id: MessageId,
    pub latest_markdown: String,
    pub latest_text: String,
    pub segments: Vec<ContentSegment>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sanitized_html: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw_text: Option<String>,
    pub clean_fallback_used: bool,
    pub projection_version: u32,
}

/// Machine classification of an inbound or outbound message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MessageCategory {
    PersonalOrDirect,
    MailingList,
    BulkMarketing,
    TransactionalNotification,
    AutoReplyVacation,
    BounceDsn,
    ReadReceiptMdn,
    AbuseFeedbackReport,
}

/// RFC 3834 loop-prevention evaluation for automated replies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoReplySafety {
    pub allowed: bool,
    pub block_reasons: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recommended_reply_target: Option<String>,
}

impl Default for AutoReplySafety {
    fn default() -> Self {
        Self {
            allowed: true,
            block_reasons: Vec::new(),
            recommended_reply_target: None,
        }
    }
}

/// Parsed RFC 8058 / RFC 2369 unsubscribe targets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnsubscribeTargets {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rfc8058_one_click_https_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub https_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mailto_url: Option<String>,
    pub dkim_verified: bool,
}

/// Mailing-list metadata extracted from RFC 2919 / RFC 8058 headers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListSignals {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub list_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub list_post: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unsubscribe: Option<UnsubscribeTargets>,
}

/// Individual SPF/DKIM/DMARC/ARC evaluation result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthResultStatus {
    Pass,
    Fail,
    SoftFail,
    Neutral,
    None,
    TempError,
    PermError,
}

/// Aggregate authentication trust verdict for a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustVerdict {
    Trusted,
    Suspicious,
    Failed,
    Unknown,
}

/// Sender authentication signals derived from vouched `Authentication-Results`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustSignals {
    pub verdict: TrustVerdict,
    pub spf: AuthResultStatus,
    pub dkim: AuthResultStatus,
    pub dmarc: AuthResultStatus,
    pub arc: AuthResultStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vouched_server: Option<String>,
}

impl Default for TrustSignals {
    fn default() -> Self {
        Self {
            verdict: TrustVerdict::Unknown,
            spf: AuthResultStatus::None,
            dkim: AuthResultStatus::None,
            dmarc: AuthResultStatus::None,
            arc: AuthResultStatus::None,
            vouched_server: None,
        }
    }
}

/// Cryptographic signature verification state (OpenPGP / S-MIME).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CryptoSignatureStatus {
    Unsigned,
    Valid,
    Invalid,
    UnknownKey,
    Expired,
}

/// End-to-end encryption and cryptographic signature signals.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CryptoSignals {
    pub encrypted: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    pub signature_status: CryptoSignatureStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_unavailable_reason: Option<String>,
}

impl Default for CryptoSignals {
    fn default() -> Self {
        Self {
            encrypted: false,
            protocol: None,
            signature_status: CryptoSignatureStatus::Unsigned,
            content_unavailable_reason: None,
        }
    }
}

/// Structured RFC 3464 delivery status notification (bounce) report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BounceReport {
    pub action: String,
    pub status_code: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diagnostic_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failed_recipient: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub original_message_id: Option<String>,
}

/// Structured RFC 5965 Abuse Reporting Format (ARF) feedback report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeedbackReport {
    pub feedback_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub original_mail_from: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub original_rcpt_to: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_ip: Option<String>,
}

/// Extracted one-time verification code signal.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VerificationCode {
    pub code: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    pub confidence: f32,
}

/// Aggregated machine signals attached to a [`crate::Message`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MessageSignals {
    pub category: MessageCategory,
    pub auto_reply_safety: AutoReplySafety,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub list: Option<ListSignals>,
    pub trust: TrustSignals,
    pub crypto: CryptoSignals,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bounce_report: Option<BounceReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub feedback_report: Option<FeedbackReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verification_code: Option<VerificationCode>,
}

impl Default for MessageSignals {
    fn default() -> Self {
        Self {
            category: MessageCategory::PersonalOrDirect,
            auto_reply_safety: AutoReplySafety::default(),
            list: None,
            trust: TrustSignals::default(),
            crypto: CryptoSignals::default(),
            bounce_report: None,
            feedback_report: None,
            verification_code: None,
        }
    }
}
