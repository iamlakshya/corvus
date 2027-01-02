//! Turns the signals that `mime-context` reads from a raw message into the stored
//! [`MessageSignals`].

use core_model::{
    AuthResultStatus, AutoReplySafety, BounceReport, FeedbackReport, ListSignals, MessageCategory,
    MessageSignals, TrustSignals, TrustVerdict, UnsubscribeTargets, VerificationCode,
};
use mime_context::inbound::ParsedMimeMessage;
use mime_context::otp::extract_otp;
use mime_context::signals as mime;

/// Derives the stored signals of a received message: its category, unsubscribe links, sender
/// authentication, bounce details, and any verification code in `text`, its readable text.
#[must_use]
pub fn message_signals(parsed: &ParsedMimeMessage, text: &str) -> MessageSignals {
    // Zero turns off the per-sender reply limit, which depends on mail sent later.
    let signals = mime::extract_message_signals(parsed, 0, 0);
    MessageSignals {
        category: category(parsed, &signals),
        list: list_signals(parsed, &signals.unsubscribe),
        trust: trust_signals(&signals.trust),
        bounce_report: signals.bounce_report.map(|bounce| BounceReport {
            action: bounce.action.unwrap_or_default(),
            status_code: bounce.status.unwrap_or_default(),
            diagnostic_code: bounce.diagnostic_code,
            failed_recipient: bounce.final_recipient,
            original_message_id: None,
        }),
        feedback_report: signals.feedback_report.map(|report| FeedbackReport {
            feedback_type: report.feedback_type.unwrap_or_default(),
            original_mail_from: report.original_mail_from,
            original_rcpt_to: report.original_rcpt_to,
            source_ip: report.source_ip,
        }),
        verification_code: extract_otp(parsed.subject.as_deref(), text).map(|otp| {
            VerificationCode {
                code: otp.normalized,
                issuer: None,
                confidence: f32::from(otp.confidence) / 100.0,
            }
        }),
        auto_reply_safety: AutoReplySafety {
            allowed: signals.auto_reply_safety.allowed,
            block_reasons: signals.auto_reply_safety.block_reasons,
            recommended_reply_target: signals.auto_reply_safety.recommended_reply_target,
        },
        ..MessageSignals::default()
    }
}

fn category(parsed: &ParsedMimeMessage, signals: &mime::MessageSignals) -> MessageCategory {
    let has_header = |name: &str| parsed.headers.contains_key(name);
    let blocked_by = |reason: &str| {
        let reasons = &signals.auto_reply_safety.block_reasons;
        reasons.iter().any(|r| r == reason)
    };
    if signals.bounce_report.is_some() {
        MessageCategory::BounceDsn
    } else if signals.feedback_report.is_some() {
        MessageCategory::AbuseFeedbackReport
    } else if signals.disposition_report.is_some() {
        MessageCategory::ReadReceiptMdn
    } else if is_auto_reply(parsed) {
        MessageCategory::AutoReplyVacation
    } else if has_header("list-id") || has_header("list-post") {
        MessageCategory::MailingList
    } else if has_header("list-unsubscribe") || blocked_by("bulk_precedence") {
        MessageCategory::BulkMarketing
    } else if blocked_by("automated_sender") || blocked_by("auto_submitted") {
        MessageCategory::TransactionalNotification
    } else {
        MessageCategory::PersonalOrDirect
    }
}

/// RFC 3834 marks answers such as out-of-office replies with `Auto-Submitted: auto-replied`.
fn is_auto_reply(parsed: &ParsedMimeMessage) -> bool {
    parsed.headers.get("auto-submitted").is_some_and(|values| {
        values.iter().any(|value| {
            mime::strip_rfc5322_comments(value)
                .trim()
                .to_ascii_lowercase()
                .starts_with("auto-replied")
        })
    })
}

fn list_signals(
    parsed: &ParsedMimeMessage,
    unsubscribe: &mime::UnsubscribeSignals,
) -> Option<ListSignals> {
    let first_header = |name: &str| parsed.headers.get(name)?.first().cloned();
    let targets = UnsubscribeTargets {
        rfc8058_one_click_https_url: unsubscribe.rfc8058_one_click_https_url.clone(),
        https_url: unsubscribe.https_url.clone(),
        mailto_url: unsubscribe.mailto_url.clone(),
        dkim_verified: unsubscribe.dkim_covers_unsubscribe,
    };
    let list = ListSignals {
        list_id: first_header("list-id"),
        list_post: first_header("list-post"),
        unsubscribe: (targets.https_url.is_some() || targets.mailto_url.is_some())
            .then_some(targets),
    };
    (list.list_id.is_some() || list.list_post.is_some() || list.unsubscribe.is_some())
        .then_some(list)
}

fn trust_signals(trust: &mime::TrustSignals) -> TrustSignals {
    let [spf, dkim, dmarc, arc] = [trust.spf, trust.dkim, trust.dmarc, trust.arc].map(auth_status);
    let failed = |status| matches!(status, AuthResultStatus::Fail | AuthResultStatus::SoftFail);
    let verdict = match dmarc {
        AuthResultStatus::Pass => TrustVerdict::Trusted,
        AuthResultStatus::Fail => TrustVerdict::Failed,
        _ if failed(spf) || failed(dkim) => TrustVerdict::Suspicious,
        _ => TrustVerdict::Unknown,
    };
    TrustSignals {
        verdict,
        spf,
        dkim,
        dmarc,
        arc,
        vouched_server: trust.authserv_id.clone(),
    }
}

const fn auth_status(status: mime::AuthResultStatus) -> AuthResultStatus {
    match status {
        mime::AuthResultStatus::Pass => AuthResultStatus::Pass,
        mime::AuthResultStatus::Fail => AuthResultStatus::Fail,
        mime::AuthResultStatus::SoftFail => AuthResultStatus::SoftFail,
        mime::AuthResultStatus::Neutral => AuthResultStatus::Neutral,
        mime::AuthResultStatus::TempError => AuthResultStatus::TempError,
        mime::AuthResultStatus::PermError => AuthResultStatus::PermError,
        mime::AuthResultStatus::None | mime::AuthResultStatus::Unknown => AuthResultStatus::None,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::workflows::is_human_reply;
    use chrono::Utc;
    use core_model::{AccountId, Message, MessageId, ThreadId};
    use mime_context::inbound::parse_raw_mime;

    fn signals_of(headers: &str, body: &str) -> MessageSignals {
        let raw = format!("From: Sender <sender@shop.example>\r\n{headers}\r\n{body}");
        message_signals(&parse_raw_mime(raw.as_bytes()).unwrap(), body)
    }

    #[test]
    fn personal_mail_has_no_special_signals() {
        let signals = signals_of("Subject: Lunch?\r\n", "Tomorrow at noon?");
        assert_eq!(signals.category, MessageCategory::PersonalOrDirect);
        assert!(signals.auto_reply_safety.allowed);
        assert_eq!(signals.list, None);
        assert_eq!(signals.verification_code, None);
    }

    #[test]
    fn a_newsletter_keeps_its_unsubscribe_links() {
        let signals = signals_of(
            "Subject: Sale\r\nList-Unsubscribe: <https://shop.example/u/1>, <mailto:off@shop.example>\r\n",
            "Everything must go",
        );
        assert_eq!(signals.category, MessageCategory::BulkMarketing);
        assert!(!signals.auto_reply_safety.allowed);
        let unsubscribe = signals.list.unwrap().unsubscribe.unwrap();
        assert_eq!(
            unsubscribe.https_url.as_deref(),
            Some("https://shop.example/u/1")
        );
        assert!(unsubscribe.mailto_url.is_some());
        assert_eq!(unsubscribe.rfc8058_one_click_https_url, None);
    }

    #[test]
    fn automatic_answers_and_codes_are_recognized() {
        let away = signals_of(
            "Subject: Out of office\r\nAuto-Submitted: auto-replied (vacation)\r\n",
            "Back on Monday",
        );
        assert_eq!(away.category, MessageCategory::AutoReplyVacation);

        let code = signals_of(
            "Subject: Your verification code\r\n",
            "Your verification code is 482913. It expires in 10 minutes.",
        );
        assert_eq!(code.verification_code.unwrap().code, "482913");
    }

    #[test]
    fn a_person_answering_through_a_mailing_list_still_counts_as_a_reply() {
        let headers = "Subject: Re: Plan\r\nList-Id: <team.example.com>\r\nPrecedence: list\r\n";
        assert_eq!(
            signals_of(headers, "Fine with me").category,
            MessageCategory::MailingList
        );
        let automatic = format!("{headers}Auto-Submitted: auto-generated\r\n");
        for (headers, expected) in [(headers, true), (automatic.as_str(), false)] {
            let mut message = message_with(signals_of(headers, "Fine with me"));
            assert_eq!(is_human_reply(&message), expected, "{headers}");
            message.signals = signals_of("List-Unsubscribe: <https://a.example/u>\r\n", "Sale");
            assert!(!is_human_reply(&message));
        }
    }

    fn message_with(signals: MessageSignals) -> Message {
        let now = Utc::now();
        Message {
            id: MessageId::new_v7(),
            account_id: AccountId::new_v7(),
            thread_id: ThreadId::new_v7(),
            version: 1,
            container_ids: Vec::new(),
            keywords: Vec::new(),
            rfc_message_id: None,
            in_reply_to: Vec::new(),
            references: Vec::new(),
            subject: None,
            normalized_subject: String::new(),
            from: Vec::new(),
            sender: None,
            to: Vec::new(),
            cc: Vec::new(),
            bcc: Vec::new(),
            reply_to: Vec::new(),
            sent_at: Some(now),
            received_at: now,
            size_bytes: 0,
            snippet: None,
            has_attachments: false,
            signals,
        }
    }

    #[test]
    fn failed_sender_checks_are_reported() {
        let signals = signals_of(
            "Subject: Invoice\r\nAuthentication-Results: mx.example; spf=pass; dkim=pass; dmarc=fail\r\n",
            "Pay now",
        );
        assert_eq!(signals.trust.verdict, TrustVerdict::Failed);
    }
}
