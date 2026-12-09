//! Trust signals (`Authentication-Results`, server vouching, `via` alignment),
//! RFC 8058 One-Click Unsubscribe DKIM verification, and 8-check RFC 3834 `AutoReplySafety`.

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};
use url::Url;

use crate::inbound::ParsedMimeMessage;
pub use crate::reports::{
    BounceReport, DispositionReport, FeedbackReport, Importance, ReadReceiptRequest,
    extract_read_receipt_request, parse_bounce_report, parse_disposition_report,
    parse_feedback_report, parse_importance,
};

/// Authentication verdict for an individual mechanism (SPF, DKIM, DMARC, ARC).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthResultStatus {
    Pass,
    Fail,
    SoftFail,
    Neutral,
    TempError,
    PermError,
    None,
    Unknown,
}

/// Parsed topmost `Authentication-Results` trust summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustSignals {
    pub authserv_id: Option<String>,
    pub spf: AuthResultStatus,
    pub dkim: AuthResultStatus,
    pub dmarc: AuthResultStatus,
    pub arc: AuthResultStatus,
    pub dkim_passing_domains: Vec<String>,
    pub spf_domain: Option<String>,
    pub via_transmitter: Option<String>,
}

/// Parsed `List-Unsubscribe` + RFC 8058 One-Click validation result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnsubscribeSignals {
    /// Populated ONLY when single `List-Unsubscribe` + single `List-Unsubscribe-Post`
    /// (`List-Unsubscribe=One-Click`) are present, carry a valid `https://` URL, AND
    /// both headers are covered by a passing `DKIM-Signature` `h=` list.
    pub rfc8058_one_click_https_url: Option<String>,
    pub https_url: Option<String>,
    pub mailto_url: Option<String>,
    pub dkim_covers_unsubscribe: bool,
    pub rejection_reason: Option<String>,
}

/// Result of the 8-check RFC 3834 auto-reply & loop-safety gate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoReplySafety {
    pub allowed: bool,
    pub block_reasons: Vec<String>,
    pub recommended_reply_target: Option<String>,
}

/// Aggregated machine signals for a parsed inbound message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageSignals {
    pub trust: TrustSignals,
    pub unsubscribe: UnsubscribeSignals,
    pub bounce_report: Option<BounceReport>,
    pub feedback_report: Option<FeedbackReport>,
    pub read_receipt_request: Option<ReadReceiptRequest>,
    pub disposition_report: Option<DispositionReport>,
    pub importance: Importance,
    pub auto_reply_safety: AutoReplySafety,
}

/// Strip nested RFC 5322 comments `( ... )` while respecting quoted strings `"..."`
/// and backslash escapes so forged `(dmarc=pass)` comments can never spoof auth results.
#[must_use]
pub fn strip_rfc5322_comments(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    let mut comment_depth = 0usize;
    let mut in_quotes = false;

    while let Some(ch) = chars.next() {
        if ch == '\\' {
            if let Some(escaped) = chars.next()
                && comment_depth == 0
            {
                out.push('\\');
                out.push(escaped);
            }
            continue;
        }

        if comment_depth == 0 && ch == '"' {
            in_quotes = !in_quotes;
            out.push(ch);
            continue;
        }

        if !in_quotes {
            if ch == '(' {
                comment_depth += 1;
                out.push(' ');
                continue;
            }
            if ch == ')' && comment_depth > 0 {
                comment_depth -= 1;
                continue;
            }
        }

        if comment_depth == 0 {
            out.push(ch);
        }
    }

    out
}

/// Statistical server-vouching check: returns `true` iff at least 80% of messages
/// (`stamped * 5 >= total * 4`) are stamped by the receiving mail server.
#[must_use]
pub const fn is_server_vouched(stamped: usize, total: usize) -> bool {
    total > 0 && stamped.saturating_mul(5) >= total.saturating_mul(4)
}

/// Parse the topmost (first) `Authentication-Results` header value into `TrustSignals`.
#[must_use]
pub fn parse_topmost_auth_results(
    auth_results_headers: &[String],
    from_address: Option<&str>,
) -> TrustSignals {
    let Some(topmost) = auth_results_headers.first() else {
        return TrustSignals {
            authserv_id: None,
            spf: AuthResultStatus::None,
            dkim: AuthResultStatus::None,
            dmarc: AuthResultStatus::None,
            arc: AuthResultStatus::None,
            dkim_passing_domains: Vec::new(),
            spf_domain: None,
            via_transmitter: None,
        };
    };

    let stripped = strip_rfc5322_comments(topmost);
    let mut parts = stripped.split(';');
    let authserv_id = parts
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);

    let mut spf = AuthResultStatus::None;
    let mut dkim = AuthResultStatus::None;
    let mut dmarc = AuthResultStatus::None;
    let mut arc = AuthResultStatus::None;
    let mut dkim_passing_domains = Vec::new();
    let mut spf_domain: Option<String> = None;

    for raw_clause in parts {
        let clause = raw_clause.trim();
        if clause.is_empty() {
            continue;
        }
        let tokens: Vec<&str> = clause.split_whitespace().collect();
        let Some(first) = tokens.first() else {
            continue;
        };
        let Some((method_raw, status_raw)) = first.split_once('=') else {
            continue;
        };

        let method = method_raw.trim().to_ascii_lowercase();
        let status = parse_auth_status(status_raw.trim());

        match method.as_str() {
            "spf" => {
                spf = status;
                for tok in &tokens[1..] {
                    if let Some((k, v)) = tok.split_once('=') {
                        let kl = k.to_ascii_lowercase();
                        if kl == "smtp.mailfrom" || kl == "smtp.helo" {
                            spf_domain = extract_domain(v);
                        }
                    }
                }
            }
            "dkim" => {
                if status == AuthResultStatus::Pass || dkim == AuthResultStatus::None {
                    dkim = status;
                }
                if status == AuthResultStatus::Pass {
                    for tok in &tokens[1..] {
                        if let Some((k, v)) = tok.split_once('=') {
                            let kl = k.to_ascii_lowercase();
                            if (kl == "header.d" || kl == "header.i")
                                && let Some(dom) = extract_domain(v)
                                && !dkim_passing_domains.contains(&dom)
                            {
                                dkim_passing_domains.push(dom);
                            }
                        }
                    }
                }
            }
            "dmarc" => dmarc = status,
            "arc" => arc = status,
            _ => {}
        }
    }

    let via_transmitter = from_address.and_then(extract_domain).and_then(|from_dom| {
        resolve_via_transmitter(
            &from_dom,
            dkim_passing_domains.first().map(String::as_str),
            if spf == AuthResultStatus::Pass {
                spf_domain.as_deref()
            } else {
                None
            },
        )
    });

    TrustSignals {
        authserv_id,
        spf,
        dkim,
        dmarc,
        arc,
        dkim_passing_domains,
        spf_domain,
        via_transmitter,
    }
}

/// Resolve a misaligned `via` transmitter domain when `From:` does not align with the
/// passing DKIM `header.d=` (or SPF `smtp.mailfrom=`) domain.
#[must_use]
pub fn resolve_via_transmitter(
    from_domain: &str,
    passing_dkim_domain: Option<&str>,
    passing_spf_domain: Option<&str>,
) -> Option<String> {
    let from_org = organizational_domain(from_domain);
    let transmitter = passing_dkim_domain.or(passing_spf_domain)?;
    let tx_org = organizational_domain(transmitter);

    if !from_org.is_empty() && !tx_org.is_empty() && !from_org.eq_ignore_ascii_case(&tx_org) {
        Some(transmitter.to_ascii_lowercase())
    } else {
        None
    }
}

/// Validate RFC 8058 One-Click Unsubscribe headers against `DKIM-Signature` `h=` and
/// passing `dkim=pass` domains from the topmost `Authentication-Results`.
#[must_use]
pub fn evaluate_rfc8058_unsubscribe(
    headers: &HashMap<String, Vec<String>>,
    trust: &TrustSignals,
) -> UnsubscribeSignals {
    let list_unsub = headers
        .get("list-unsubscribe")
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let list_unsub_post = headers
        .get("list-unsubscribe-post")
        .map(Vec::as_slice)
        .unwrap_or(&[]);

    let mut https_url: Option<String> = None;
    let mut mailto_url: Option<String> = None;

    if let Some(first_unsub) = list_unsub.first() {
        for uri in extract_angle_bracket_uris(first_unsub) {
            if let Ok(parsed) = Url::parse(&uri) {
                match parsed.scheme() {
                    "https" if https_url.is_none() => https_url = Some(parsed.to_string()),
                    "mailto" if mailto_url.is_none() => mailto_url = Some(parsed.to_string()),
                    _ => {}
                }
            }
        }
    }

    if list_unsub.is_empty() || list_unsub_post.is_empty() {
        return UnsubscribeSignals {
            rfc8058_one_click_https_url: None,
            https_url,
            mailto_url,
            dkim_covers_unsubscribe: false,
            rejection_reason: None,
        };
    }

    if list_unsub.len() > 1 || list_unsub_post.len() > 1 {
        return UnsubscribeSignals {
            rfc8058_one_click_https_url: None,
            https_url,
            mailto_url,
            dkim_covers_unsubscribe: false,
            rejection_reason: Some("duplicate_unsubscribe_headers".to_string()),
        };
    }

    let post_val = list_unsub_post[0].trim();
    if !post_val
        .to_ascii_lowercase()
        .contains("list-unsubscribe=one-click")
    {
        return UnsubscribeSignals {
            rfc8058_one_click_https_url: None,
            https_url,
            mailto_url,
            dkim_covers_unsubscribe: false,
            rejection_reason: Some("missing_one_click_post_directive".to_string()),
        };
    }

    if https_url.is_none() {
        return UnsubscribeSignals {
            rfc8058_one_click_https_url: None,
            https_url,
            mailto_url,
            dkim_covers_unsubscribe: false,
            rejection_reason: Some("missing_https_unsubscribe_uri".to_string()),
        };
    }

    let dkim_sigs = headers
        .get("dkim-signature")
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let dkim_covers = trust.dkim == AuthResultStatus::Pass
        && dkim_sigs.iter().any(|sig| {
            dkim_signature_covers_headers(
                sig,
                &trust.dkim_passing_domains,
                &["list-unsubscribe", "list-unsubscribe-post"],
            )
        });

    if !dkim_covers {
        return UnsubscribeSignals {
            rfc8058_one_click_https_url: None,
            https_url,
            mailto_url,
            dkim_covers_unsubscribe: false,
            rejection_reason: Some("dkim_does_not_cover_unsubscribe_headers".to_string()),
        };
    }

    UnsubscribeSignals {
        rfc8058_one_click_https_url: https_url.clone(),
        https_url,
        mailto_url,
        dkim_covers_unsubscribe: true,
        rejection_reason: None,
    }
}

/// Evaluate the 8-check RFC 3834 & loop-prevention auto-reply safety gate.
#[must_use]
pub fn evaluate_auto_reply_safety(
    msg: &ParsedMimeMessage,
    recent_replies_to_sender: u32,
    max_recent_replies: u32,
) -> AutoReplySafety {
    let mut block_reasons = Vec::new();
    let headers = &msg.headers;

    // 1. Null `Return-Path: <>`
    if let Some(rp) = headers.get("return-path").and_then(|v| v.first()) {
        let trimmed = rp.trim();
        if trimmed == "<>" || trimmed.is_empty() {
            block_reasons.push("null_return_path".to_string());
        }
    }

    // 2. Automated/system sender address
    if let Some(addr) = msg.from.first().map(|a| a.address.as_str())
        && is_automated_sender(addr)
    {
        block_reasons.push("automated_sender".to_string());
    }

    // 3. RFC 3834 `Auto-Submitted` != "no"
    if let Some(auto_sub) = headers.get("auto-submitted").and_then(|v| v.first()) {
        let val = auto_sub.trim().to_ascii_lowercase();
        if !val.is_empty() && val != "no" {
            block_reasons.push("auto_submitted".to_string());
        }
    }

    // 4. `X-Auto-Response-Suppress`
    if let Some(suppress) = headers
        .get("x-auto-response-suppress")
        .and_then(|v| v.first())
    {
        let lower = suppress.to_ascii_lowercase();
        if lower.contains("all")
            || lower.contains("autoreply")
            || lower.contains("oof")
            || lower.contains("dr")
        {
            block_reasons.push("x_auto_response_suppress".to_string());
        }
    }

    // 5. `Precedence: bulk | list | junk | auto_reply`
    if let Some(prec) = headers.get("precedence").and_then(|v| v.first()) {
        let lower = prec.trim().to_ascii_lowercase();
        if matches!(lower.as_str(), "bulk" | "list" | "junk" | "auto_reply") {
            block_reasons.push("bulk_precedence".to_string());
        }
    }

    // 6. Mailing list headers
    if headers.contains_key("list-id")
        || headers.contains_key("list-unsubscribe")
        || headers.contains_key("list-post")
    {
        block_reasons.push("mailing_list_header".to_string());
    }

    // 7. Machine report / DSN / ARF / MDN message
    let has_report_part = !msg.report_parts.is_empty();
    let is_multipart_report = headers
        .get("content-type")
        .and_then(|v| v.first())
        .is_some_and(|ct| ct.to_ascii_lowercase().contains("multipart/report"));
    if has_report_part || is_multipart_report {
        block_reasons.push("report_message".to_string());
    }

    // 8. Per-sender auto-reply rate circuit breaker
    if max_recent_replies > 0 && recent_replies_to_sender >= max_recent_replies {
        block_reasons.push("sender_rate_limited".to_string());
    }

    let allowed = block_reasons.is_empty();
    let recommended_reply_target = if allowed {
        msg.reply_to
            .first()
            .or_else(|| msg.from.first())
            .map(|a| a.address.clone())
    } else {
        None
    };

    AutoReplySafety {
        allowed,
        block_reasons,
        recommended_reply_target,
    }
}

/// Extract all structured signals for a parsed inbound message in a single call.
#[must_use]
pub fn extract_message_signals(
    msg: &ParsedMimeMessage,
    recent_replies_to_sender: u32,
    max_recent_replies: u32,
) -> MessageSignals {
    let auth_headers = msg
        .headers
        .get("authentication-results")
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let from_addr = msg.from.first().map(|a| a.address.as_str());
    let trust = parse_topmost_auth_results(auth_headers, from_addr);
    let unsubscribe = evaluate_rfc8058_unsubscribe(&msg.headers, &trust);

    let bounce_report = msg
        .report_parts
        .iter()
        .find(|r| {
            r.mime_type == "message/delivery-status"
                || r.mime_type == "message/global-delivery-status"
        })
        .map(|r| parse_bounce_report(&r.content));

    let feedback_report = msg
        .report_parts
        .iter()
        .find(|r| r.mime_type == "message/feedback-report")
        .map(|r| parse_feedback_report(&r.content));

    let disposition_report = msg
        .report_parts
        .iter()
        .find(|r| r.mime_type == "message/disposition-notification")
        .map(|r| parse_disposition_report(&r.content));

    let read_receipt_request = extract_read_receipt_request(&msg.headers);
    let importance = parse_importance(&msg.headers);
    let auto_reply_safety =
        evaluate_auto_reply_safety(msg, recent_replies_to_sender, max_recent_replies);

    MessageSignals {
        trust,
        unsubscribe,
        bounce_report,
        feedback_report,
        read_receipt_request,
        disposition_report,
        importance,
        auto_reply_safety,
    }
}

fn parse_auth_status(s: &str) -> AuthResultStatus {
    match s.to_ascii_lowercase().as_str() {
        "pass" | "bestguesspass" => AuthResultStatus::Pass,
        "fail" | "hardfail" => AuthResultStatus::Fail,
        "softfail" => AuthResultStatus::SoftFail,
        "neutral" => AuthResultStatus::Neutral,
        "temperror" => AuthResultStatus::TempError,
        "permerror" => AuthResultStatus::PermError,
        "none" => AuthResultStatus::None,
        _ => AuthResultStatus::Unknown,
    }
}

fn dkim_signature_covers_headers(
    sig: &str,
    passing_domains: &[String],
    required_headers: &[&str],
) -> bool {
    let cleaned = strip_rfc5322_comments(sig);
    let mut sig_domain: Option<String> = None;
    let mut signed_headers: HashSet<String> = HashSet::new();

    for part in cleaned.split(';') {
        if let Some((k, v)) = part.split_once('=') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if key == "d" {
                sig_domain = Some(val.to_ascii_lowercase());
            } else if key == "h" {
                for h in val.split(':') {
                    let hn = h.trim().to_ascii_lowercase();
                    if !hn.is_empty() {
                        signed_headers.insert(hn);
                    }
                }
            }
        }
    }

    let domain_passed = match &sig_domain {
        Some(dom) => {
            passing_domains.is_empty()
                || passing_domains.iter().any(|p| p.eq_ignore_ascii_case(dom))
        }
        None => false,
    };

    domain_passed
        && required_headers
            .iter()
            .all(|req| signed_headers.contains(*req))
}

fn extract_angle_bracket_uris(header: &str) -> Vec<String> {
    let mut uris = Vec::new();
    let mut rest = header;
    while let Some(start) = rest.find('<') {
        let after = &rest[start + 1..];
        if let Some(end) = after.find('>') {
            let uri = after[..end].trim();
            if !uri.is_empty() {
                uris.push(uri.to_string());
            }
            rest = &after[end + 1..];
        } else {
            break;
        }
    }
    uris
}

fn extract_domain(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_matches(['<', '>', '"', '\'']);
    let domain = if let Some((_, rhs)) = trimmed.rsplit_once('@') {
        rhs
    } else {
        trimmed
    };
    let clean = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if clean.contains('.') {
        Some(clean)
    } else {
        None
    }
}

fn organizational_domain(domain: &str) -> String {
    let labels: Vec<&str> = domain.trim_end_matches('.').split('.').collect();
    if labels.len() <= 2 {
        return domain.to_ascii_lowercase();
    }
    let last2 = format!(
        "{}.{}",
        labels[labels.len() - 2].to_ascii_lowercase(),
        labels[labels.len() - 1].to_ascii_lowercase()
    );
    let take_n = if matches!(
        last2.as_str(),
        "co.uk" | "org.uk" | "ac.uk" | "com.au" | "co.jp" | "com.br" | "co.nz"
    ) && labels.len() >= 3
    {
        3
    } else {
        2
    };
    labels[labels.len() - take_n..]
        .join(".")
        .to_ascii_lowercase()
}

fn is_automated_sender(addr: &str) -> bool {
    let lower = addr.trim().to_ascii_lowercase();
    let local = lower.split('@').next().unwrap_or("");
    matches!(
        local,
        "noreply"
            | "no-reply"
            | "donotreply"
            | "do-not-reply"
            | "mailer-daemon"
            | "postmaster"
            | "bounces"
            | "bounce"
            | "auto-reply"
            | "autoreply"
            | "notifications"
            | "notification"
    ) || local.starts_with("noreply+")
        || local.starts_with("no-reply+")
        || local.starts_with("bounce-")
}
