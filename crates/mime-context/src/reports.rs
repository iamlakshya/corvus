//! Structured machine report parsers: RFC 3464 DSN (`BounceReport`),
//! RFC 5965 ARF (`FeedbackReport`), RFC 8098 MDN (`ReadReceiptRequest` /
//! `DispositionReport`), and normalized `Importance`.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

/// Structured RFC 3464 Delivery Status Notification (`message/delivery-status`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BounceReport {
    pub reporting_mta: Option<String>,
    pub final_recipient: Option<String>,
    pub action: Option<String>,
    pub status: Option<String>,
    pub diagnostic_code: Option<String>,
    pub remote_mta: Option<String>,
    pub is_permanent: bool,
}

/// Structured RFC 5965 Abuse Reporting Format (`message/feedback-report`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeedbackReport {
    pub feedback_type: Option<String>,
    pub user_agent: Option<String>,
    pub version: Option<String>,
    pub original_mail_from: Option<String>,
    pub original_rcpt_to: Option<String>,
    pub source_ip: Option<String>,
    pub reported_domain: Option<String>,
}

/// RFC 8098 Read Receipt request (`Disposition-Notification-To`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadReceiptRequest {
    pub notify_to: String,
    pub return_path: Option<String>,
    /// `true` when `Disposition-Notification-To` does not match `Return-Path` (RFC 8098 §2.1).
    pub confirm_required: bool,
}

/// RFC 8098 MDN Disposition Report (`message/disposition-notification`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DispositionReport {
    pub reporting_ua: Option<String>,
    pub final_recipient: Option<String>,
    pub original_message_id: Option<String>,
    pub disposition: Option<String>,
}

/// Normalized message priority / importance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Importance {
    High,
    Normal,
    Low,
}

/// Parse an RFC 3464 `message/delivery-status` report body.
#[must_use]
pub fn parse_bounce_report(content: &str) -> BounceReport {
    let fields = parse_rfc_field_map(content);
    let status = fields.get("status").cloned();
    let action = fields.get("action").cloned();
    let is_permanent = status.as_deref().is_some_and(|s| s.trim().starts_with('5'))
        || action
            .as_deref()
            .is_some_and(|a| a.eq_ignore_ascii_case("failed"));

    BounceReport {
        reporting_mta: fields.get("reporting-mta").cloned(),
        final_recipient: fields
            .get("final-recipient")
            .map(|v| strip_addr_type_prefix(v)),
        action,
        status,
        diagnostic_code: fields.get("diagnostic-code").cloned(),
        remote_mta: fields.get("remote-mta").cloned(),
        is_permanent,
    }
}

/// Parse an RFC 5965 `message/feedback-report` (ARF) report body.
#[must_use]
pub fn parse_feedback_report(content: &str) -> FeedbackReport {
    let fields = parse_rfc_field_map(content);
    FeedbackReport {
        feedback_type: fields.get("feedback-type").cloned(),
        user_agent: fields.get("user-agent").cloned(),
        version: fields.get("version").cloned(),
        original_mail_from: fields.get("original-mail-from").cloned(),
        original_rcpt_to: fields.get("original-rcpt-to").cloned(),
        source_ip: fields.get("source-ip").cloned(),
        reported_domain: fields.get("reported-domain").cloned(),
    }
}

/// Extract an RFC 8098 Read Receipt request (`Disposition-Notification-To`) and flag
/// `confirm_required = true` whenever it mismatches `Return-Path`.
#[must_use]
pub fn extract_read_receipt_request(
    headers: &HashMap<String, Vec<String>>,
) -> Option<ReadReceiptRequest> {
    let raw_dnt = headers.get("disposition-notification-to")?.first()?.trim();
    let notify_to = extract_bare_email(raw_dnt)?;
    let return_path = headers
        .get("return-path")
        .and_then(|v| v.first())
        .and_then(|rp| extract_bare_email(rp));

    let confirm_required = match &return_path {
        Some(rp) => !rp.eq_ignore_ascii_case(&notify_to),
        None => true,
    };

    Some(ReadReceiptRequest {
        notify_to,
        return_path,
        confirm_required,
    })
}

/// Parse an RFC 8098 `message/disposition-notification` MDN report body.
#[must_use]
pub fn parse_disposition_report(content: &str) -> DispositionReport {
    let fields = parse_rfc_field_map(content);
    DispositionReport {
        reporting_ua: fields.get("reporting-ua").cloned(),
        final_recipient: fields
            .get("final-recipient")
            .map(|v| strip_addr_type_prefix(v)),
        original_message_id: fields.get("original-message-id").cloned(),
        disposition: fields.get("disposition").cloned(),
    }
}

/// Derive normalized `Importance` from `Importance`, `X-Priority`, and `Priority` headers.
#[must_use]
pub fn parse_importance(headers: &HashMap<String, Vec<String>>) -> Importance {
    if let Some(imp) = headers.get("importance").and_then(|v| v.first()) {
        let lower = imp.trim().to_ascii_lowercase();
        if lower == "high" {
            return Importance::High;
        }
        if lower == "low" {
            return Importance::Low;
        }
    }

    if let Some(xp) = headers.get("x-priority").and_then(|v| v.first()) {
        match xp.trim().chars().next() {
            Some('1' | '2') => return Importance::High,
            Some('4' | '5') => return Importance::Low,
            _ => {}
        }
    }

    if let Some(prio) = headers.get("priority").and_then(|v| v.first()) {
        let lower = prio.trim().to_ascii_lowercase();
        if lower == "urgent" {
            return Importance::High;
        }
        if lower == "non-urgent" {
            return Importance::Low;
        }
    }

    Importance::Normal
}

fn parse_rfc_field_map(content: &str) -> HashMap<String, String> {
    let mut map: HashMap<String, String> = HashMap::new();
    let mut current_key: Option<String> = None;

    for raw_line in content.replace("\r\n", "\n").lines() {
        if raw_line.trim().is_empty() {
            current_key = None;
            continue;
        }
        if (raw_line.starts_with(' ') || raw_line.starts_with('\t'))
            && let Some(ref key) = current_key
        {
            if let Some(existing) = map.get_mut(key) {
                existing.push(' ');
                existing.push_str(raw_line.trim());
            }
            continue;
        }
        if let Some((k, v)) = raw_line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            current_key = Some(key.clone());
            map.insert(key, val);
        }
    }

    map
}

fn strip_addr_type_prefix(v: &str) -> String {
    if let Some((_, rhs)) = v.split_once(';') {
        rhs.trim().to_string()
    } else {
        v.trim().to_string()
    }
}

fn extract_bare_email(raw: &str) -> Option<String> {
    if let Some(start) = raw.find('<')
        && let Some(end) = raw[start + 1..].find('>')
    {
        let inner = raw[start + 1..start + 1 + end].trim();
        if inner.contains('@') {
            return Some(inner.to_string());
        }
        return None;
    }
    let trimmed = raw.trim();
    if trimmed.contains('@') && !trimmed.contains(' ') {
        Some(trimmed.to_string())
    } else {
        None
    }
}
