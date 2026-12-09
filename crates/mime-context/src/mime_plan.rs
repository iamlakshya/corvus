//! Selective MIME section planning (RFC 3501 single-part vs multipart fetch plans).

use mail_parser::{Message, MessagePart};
use serde::{Deserialize, Serialize};

/// Default threshold above which standalone attachments are deferred for lazy hydration (5 MiB).
pub const DEFAULT_EAGER_ATTACHMENT_MAX_BYTES: u64 = 5 * 1024 * 1024;

/// Default header fields needed for envelope, threading, trust, and loop-safety analysis.
pub const DEFAULT_HEADER_FIELDS: &[&str] = &[
    "From",
    "Sender",
    "To",
    "Cc",
    "Bcc",
    "Reply-To",
    "Subject",
    "Date",
    "Message-ID",
    "In-Reply-To",
    "References",
    "Content-Type",
    "Content-Transfer-Encoding",
    "Content-Disposition",
    "Return-Path",
    "Authentication-Results",
    "ARC-Authentication-Results",
    "DKIM-Signature",
    "List-Id",
    "List-Unsubscribe",
    "List-Unsubscribe-Post",
    "Auto-Submitted",
    "X-Auto-Response-Suppress",
    "Precedence",
    "Disposition-Notification-To",
    "Importance",
    "X-Priority",
];

/// Semantic role of a planned MIME section.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SectionRole {
    TextPlain,
    TextHtml,
    Calendar,
    ReportStatus,
    CryptoSignature,
    CryptoEncrypted,
    InlineAsset,
    EmbeddedMessage,
    Attachment,
}

/// Protocol-agnostic MIME body structure node (mirrors IMAP `BODYSTRUCTURE` or parsed MIME).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BodyStructureNode {
    pub section_id: String,
    pub mime_type: String,
    pub disposition: Option<String>,
    pub content_id: Option<String>,
    pub filename: Option<String>,
    pub size_bytes: u64,
    pub children: Vec<BodyStructureNode>,
}

/// A planned section to fetch or defer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SectionPlan {
    pub section_id: String,
    /// `true` for multipart sub-sections (`<section>.MIME`), `false` for single-part `TEXT`.
    pub fetch_mime_header: bool,
    pub mime_type: String,
    pub size_bytes: u64,
    pub role: SectionRole,
}

/// Selective MIME fetch plan handling RFC 3501 single-part vs multipart semantics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MimePlan {
    /// `true` when the message is a single non-multipart MIME entity (RFC 3501 requires
    /// `HEADER.FIELDS` + `TEXT`, never `1.MIME`).
    pub whole_body: bool,
    pub header_fields: Vec<String>,
    pub fetch_sections: Vec<SectionPlan>,
    pub deferred_attachments: Vec<SectionPlan>,
}

impl MimePlan {
    /// Build a selective section plan from an IMAP `BODYSTRUCTURE` tree.
    #[must_use]
    pub fn from_body_structure(root: &BodyStructureNode, max_eager_attachment_bytes: u64) -> Self {
        let header_fields = DEFAULT_HEADER_FIELDS
            .iter()
            .map(|h| (*h).to_string())
            .collect();

        let is_multipart = root
            .mime_type
            .to_ascii_lowercase()
            .starts_with("multipart/");
        if !is_multipart && root.children.is_empty() {
            let role = classify_role(
                &root.mime_type,
                root.disposition.as_deref(),
                root.content_id.as_deref(),
            );
            let plan = SectionPlan {
                section_id: "TEXT".to_string(),
                fetch_mime_header: false,
                mime_type: root.mime_type.to_ascii_lowercase(),
                size_bytes: root.size_bytes,
                role,
            };
            return Self {
                whole_body: true,
                header_fields,
                fetch_sections: vec![plan],
                deferred_attachments: Vec::new(),
            };
        }

        let mut fetch_sections = Vec::new();
        let mut deferred_attachments = Vec::new();
        collect_structure_nodes(
            root,
            max_eager_attachment_bytes,
            &mut fetch_sections,
            &mut deferred_attachments,
        );

        Self {
            whole_body: false,
            header_fields,
            fetch_sections,
            deferred_attachments,
        }
    }

    /// Build a selective section plan from an already-parsed `mail_parser::Message`.
    #[must_use]
    pub fn from_parsed_message(message: &Message<'_>, max_eager_attachment_bytes: u64) -> Self {
        let root = build_structure_from_part(message.root_part(), "");
        Self::from_body_structure(&root, max_eager_attachment_bytes)
    }

    /// Generate RFC 3501 `BODY.PEEK[...]` fetch items corresponding to this plan.
    #[must_use]
    pub fn imap_fetch_items(&self) -> Vec<String> {
        let mut items = Vec::new();
        let header_list = self.header_fields.join(" ");
        items.push(format!("BODY.PEEK[HEADER.FIELDS ({header_list})]"));

        if self.whole_body {
            items.push("BODY.PEEK[TEXT]".to_string());
        } else {
            for sec in &self.fetch_sections {
                if sec.fetch_mime_header {
                    items.push(format!("BODY.PEEK[{}.MIME]", sec.section_id));
                }
                items.push(format!("BODY.PEEK[{}]", sec.section_id));
            }
        }

        items
    }
}

fn collect_structure_nodes(
    node: &BodyStructureNode,
    max_eager_bytes: u64,
    eager: &mut Vec<SectionPlan>,
    deferred: &mut Vec<SectionPlan>,
) {
    let lower_mime = node.mime_type.to_ascii_lowercase();
    if lower_mime.starts_with("multipart/") {
        for child in &node.children {
            collect_structure_nodes(child, max_eager_bytes, eager, deferred);
        }
        return;
    }

    let role = classify_role(
        &lower_mime,
        node.disposition.as_deref(),
        node.content_id.as_deref(),
    );
    let plan = SectionPlan {
        section_id: if node.section_id.is_empty() {
            "1".to_string()
        } else {
            node.section_id.clone()
        },
        fetch_mime_header: true,
        mime_type: lower_mime,
        size_bytes: node.size_bytes,
        role,
    };

    let always_eager = matches!(
        role,
        SectionRole::TextPlain
            | SectionRole::TextHtml
            | SectionRole::Calendar
            | SectionRole::ReportStatus
            | SectionRole::CryptoSignature
    );

    if always_eager || (node.size_bytes <= max_eager_bytes && role != SectionRole::Attachment) {
        eager.push(plan);
    } else {
        deferred.push(plan);
    }
}

fn classify_role(
    mime_type: &str,
    disposition: Option<&str>,
    content_id: Option<&str>,
) -> SectionRole {
    let lower = mime_type.to_ascii_lowercase();
    let is_explicit_attachment = disposition
        .map(|d| d.eq_ignore_ascii_case("attachment"))
        .unwrap_or(false);

    if is_explicit_attachment {
        if lower == "message/rfc822" || lower == "message/global" {
            return SectionRole::EmbeddedMessage;
        }
        if lower == "text/calendar" || lower == "application/ics" {
            return SectionRole::Calendar;
        }
        return SectionRole::Attachment;
    }

    match lower.as_str() {
        "text/plain" => SectionRole::TextPlain,
        "text/html" => SectionRole::TextHtml,
        "text/calendar" | "application/ics" => SectionRole::Calendar,
        "message/delivery-status"
        | "message/global-delivery-status"
        | "message/feedback-report"
        | "message/disposition-notification" => SectionRole::ReportStatus,
        "application/pgp-signature"
        | "application/pkcs7-signature"
        | "application/x-pkcs7-signature" => SectionRole::CryptoSignature,
        "application/pgp-encrypted" | "application/pkcs7-mime" | "application/x-pkcs7-mime" => {
            SectionRole::CryptoEncrypted
        }
        "message/rfc822" | "message/global" => SectionRole::EmbeddedMessage,
        _ if content_id.is_some()
            || disposition
                .map(|d| d.eq_ignore_ascii_case("inline"))
                .unwrap_or(false) =>
        {
            SectionRole::InlineAsset
        }
        _ => SectionRole::Attachment,
    }
}

fn build_structure_from_part(part: MessagePart<'_>, section_id: &str) -> BodyStructureNode {
    let mime_type = match part.content_type() {
        Some(ct) => match ct.subtype() {
            Some(sub) => format!("{}/{}", ct.ctype(), sub),
            None => ct.ctype().to_string(),
        },
        None => "text/plain".to_string(),
    };
    let disposition = part.content_disposition().map(|d| d.ctype().to_string());
    let content_id = part.content_id().map(ToString::to_string);
    let filename = part.attachment_name().map(ToString::to_string);
    let size_bytes = part.raw().len() as u64;

    let mut children = Vec::new();
    if part.is_multipart() {
        for (idx, child) in part.children().enumerate() {
            let child_sec = if section_id.is_empty() {
                (idx + 1).to_string()
            } else {
                format!("{section_id}.{}", idx + 1)
            };
            children.push(build_structure_from_part(child, &child_sec));
        }
    }

    BodyStructureNode {
        section_id: section_id.to_string(),
        mime_type,
        disposition,
        content_id,
        filename,
        size_bytes,
        children,
    }
}
