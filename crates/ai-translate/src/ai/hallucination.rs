//! Hallucination link, email, and phone diffing against verified source threads.
//!
//! Extracts every URL, email address, and phone number from LLM-generated
//! summaries or draft replies and diffs them against the source thread's verified
//! entities, producing a [`HallucinationReport`] and optionally stripping
//! fabricated links, emails, or phone numbers before surfacing output to users.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

/// Diff report comparing generated URLs, emails, and phone numbers against the
/// verified source email thread.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct HallucinationReport {
    /// `true` iff zero fabricated URLs, phone numbers, or email addresses were detected.
    pub verified: bool,
    pub verified_urls: Vec<String>,
    pub verified_phones: Vec<String>,
    pub verified_emails: Vec<String>,
    pub fabricated_urls: Vec<String>,
    pub fabricated_phones: Vec<String>,
    pub fabricated_emails: Vec<String>,
}

/// Extracts all URLs, email addresses, and phone numbers from `generated_text` and
/// diffs them against the verified entities present in `source_thread_text`.
#[must_use]
pub fn check_hallucinations(source_thread_text: &str, generated_text: &str) -> HallucinationReport {
    let source_urls: BTreeSet<String> = extract_urls(source_thread_text)
        .into_iter()
        .map(|s| canonicalize_url(&s.raw))
        .collect();
    let source_emails: BTreeSet<String> = extract_emails(source_thread_text)
        .into_iter()
        .map(|s| s.raw.to_ascii_lowercase())
        .collect();
    let source_phones: BTreeSet<String> = extract_phones(source_thread_text)
        .into_iter()
        .map(|s| canonicalize_phone(&s.raw))
        .collect();

    let mut verified_urls = BTreeSet::new();
    let mut fabricated_urls = BTreeSet::new();
    for url in extract_urls(generated_text) {
        let canon = canonicalize_url(&url.raw);
        if source_urls.contains(&canon) {
            verified_urls.insert(url.raw);
        } else {
            fabricated_urls.insert(url.raw);
        }
    }

    let mut verified_emails = BTreeSet::new();
    let mut fabricated_emails = BTreeSet::new();
    for email in extract_emails(generated_text) {
        let canon = email.raw.to_ascii_lowercase();
        if source_emails.contains(&canon) {
            verified_emails.insert(email.raw);
        } else {
            fabricated_emails.insert(email.raw);
        }
    }

    let mut verified_phones = BTreeSet::new();
    let mut fabricated_phones = BTreeSet::new();
    for phone in extract_phones(generated_text) {
        let canon = canonicalize_phone(&phone.raw);
        if source_phones.contains(&canon) {
            verified_phones.insert(phone.raw);
        } else {
            fabricated_phones.insert(phone.raw);
        }
    }

    let verified =
        fabricated_urls.is_empty() && fabricated_phones.is_empty() && fabricated_emails.is_empty();

    HallucinationReport {
        verified,
        verified_urls: verified_urls.into_iter().collect(),
        verified_phones: verified_phones.into_iter().collect(),
        verified_emails: verified_emails.into_iter().collect(),
        fabricated_urls: fabricated_urls.into_iter().collect(),
        fabricated_phones: fabricated_phones.into_iter().collect(),
        fabricated_emails: fabricated_emails.into_iter().collect(),
    }
}

/// Replaces any fabricated URLs, emails, and phone numbers listed in `report`
/// with explicit redaction markers so hallucinated phishing links or bogus
/// support phone numbers are never presented as real thread data.
#[must_use]
pub fn strip_fabricated_entities(generated_text: &str, report: &HallucinationReport) -> String {
    let mut out = generated_text.to_owned();
    for url in &report.fabricated_urls {
        out = out.replace(url, "[REDACTED_UNVERIFIED_URL]");
    }
    for email in &report.fabricated_emails {
        out = out.replace(email, "[REDACTED_UNVERIFIED_EMAIL]");
    }
    for phone in &report.fabricated_phones {
        out = out.replace(phone, "[REDACTED_UNVERIFIED_PHONE]");
    }
    out
}

#[derive(Debug, Clone)]
struct ExtractedEntity {
    raw: String,
    start: usize,
    end: usize,
}

fn extract_urls(text: &str) -> Vec<ExtractedEntity> {
    let mut results = Vec::new();
    let bytes = text.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        if let Some(end) = match_url_span(text, i) {
            results.push(ExtractedEntity {
                raw: text[i..end].to_owned(),
                start: i,
                end,
            });
            i = end;
            continue;
        }
        let step = text[i..].chars().next().map_or(1, char::len_utf8);
        i += step;
    }
    results
}

fn match_url_span(text: &str, start: usize) -> Option<usize> {
    if start > 0 && text.as_bytes()[start - 1].is_ascii_alphanumeric() {
        return None;
    }
    let rest = &text[start..];
    let head = rest.get(..8).unwrap_or(rest).to_ascii_lowercase();
    let is_scheme =
        head.starts_with("https://") || head.starts_with("http://") || head.starts_with("www.");
    if !is_scheme {
        return None;
    }

    let mut end = start;
    for (rel, ch) in rest.char_indices() {
        if ch.is_whitespace() || matches!(ch, '<' | '>' | '"' | '\'') {
            break;
        }
        end = start + rel + ch.len_utf8();
    }
    while end > start
        && matches!(
            text.as_bytes()[end - 1],
            b'.' | b',' | b';' | b')' | b']' | b'!' | b'?' | b':'
        )
    {
        end -= 1;
    }
    let candidate = &text[start..end];
    if candidate.len() < 8 {
        return None;
    }
    if candidate.to_ascii_lowercase().starts_with("www.") && !candidate[4..].contains('.') {
        return None;
    }
    Some(end)
}

fn canonicalize_url(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('/');
    let with_scheme = if trimmed.to_ascii_lowercase().starts_with("www.") {
        format!("https://{trimmed}")
    } else {
        trimmed.to_owned()
    };
    if let Ok(mut parsed) = url::Url::parse(&with_scheme) {
        parsed.set_fragment(None);
        let mut normalized = parsed.to_string();
        while normalized.ends_with('/') {
            normalized.pop();
        }
        normalized
    } else {
        with_scheme.to_ascii_lowercase()
    }
}

fn extract_emails(text: &str) -> Vec<ExtractedEntity> {
    let mut results = Vec::new();
    let bytes = text.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        if let Some(end) = match_email_span(text, i) {
            results.push(ExtractedEntity {
                raw: text[i..end].to_owned(),
                start: i,
                end,
            });
            i = end;
            continue;
        }
        let step = text[i..].chars().next().map_or(1, char::len_utf8);
        i += step;
    }
    results
}

fn match_email_span(text: &str, start: usize) -> Option<usize> {
    if start > 0 {
        let prev = text.as_bytes()[start - 1];
        if is_email_local(prev) || prev == b'@' || prev == b'/' {
            return None;
        }
    }
    let bytes = text.as_bytes();
    if !is_email_local(bytes[start]) {
        return None;
    }
    let mut i = start;
    while i < bytes.len() && is_email_local(bytes[i]) {
        i += 1;
    }
    if i == start || i >= bytes.len() || bytes[i] != b'@' {
        return None;
    }
    let domain_start = i + 1;
    let mut j = domain_start;
    while j < bytes.len() && (bytes[j].is_ascii_alphanumeric() || matches!(bytes[j], b'.' | b'-')) {
        j += 1;
    }
    while j > domain_start && bytes[j - 1] == b'.' {
        j -= 1;
    }
    let domain = &text[domain_start..j];
    let has_dot = domain.contains('.');
    let valid_tld = domain
        .rsplit('.')
        .next()
        .is_some_and(|tld| tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_alphabetic()));
    (has_dot && valid_tld).then_some(j)
}

fn is_email_local(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'%' | b'+' | b'-')
}

fn extract_phones(text: &str) -> Vec<ExtractedEntity> {
    // Exclude spans already inside URLs so long numeric URL IDs are never flagged as phones.
    let url_spans = extract_urls(text);
    let mut results = Vec::new();
    let bytes = text.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        if url_spans.iter().any(|u| i >= u.start && i < u.end) {
            i += 1;
            continue;
        }
        if let Some(end) = match_phone_span(text, i) {
            let raw = text[i..end].trim().to_owned();
            if !looks_like_date(&raw) {
                results.push(ExtractedEntity { raw, start: i, end });
            }
            i = end;
            continue;
        }
        let step = text[i..].chars().next().map_or(1, char::len_utf8);
        i += step;
    }
    results
}

fn match_phone_span(text: &str, start: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let first = bytes[start];
    if !(first == b'+' || first == b'(' || first.is_ascii_digit()) {
        return None;
    }
    if start > 0 {
        let prev = bytes[start - 1];
        if prev.is_ascii_alphanumeric() || matches!(prev, b'#' | b'$' | b'/' | b'_') {
            return None;
        }
    }

    let mut i = start;
    let mut digit_count = 0usize;
    let mut has_separator_or_plus = first == b'+' || first == b'(';
    let mut open_parens = usize::from(first == b'(');

    if first == b'+' || first == b'(' {
        i += 1;
    }

    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_digit() {
            digit_count += 1;
            i += 1;
        } else if matches!(b, b'-' | b' ' | b'.') {
            // Stop before double whitespace or trailing punctuation without following digits.
            if bytes
                .get(i + 1)
                .is_some_and(|n| n.is_ascii_digit() || *n == b'(')
            {
                has_separator_or_plus = true;
                i += 1;
            } else {
                break;
            }
        } else if b == b'(' && open_parens == 0 {
            open_parens += 1;
            has_separator_or_plus = true;
            i += 1;
        } else if b == b')' && open_parens == 1 {
            open_parens = 0;
            has_separator_or_plus = true;
            i += 1;
        } else {
            break;
        }
    }

    if open_parens != 0 {
        return None;
    }
    while i > start && matches!(bytes[i - 1], b'-' | b' ' | b'.') {
        i -= 1;
    }
    if bytes.get(i).is_some_and(|b| b.is_ascii_alphabetic()) {
        return None;
    }

    // Require 7..=15 digits (ITU E.164) and at least one phone formatting cue (`+`, `-`, ` `, `.`, `()`).
    if !(7..=15).contains(&digit_count) || !has_separator_or_plus {
        return None;
    }
    Some(i)
}

fn looks_like_date(raw: &str) -> bool {
    // Reject ISO dates like `2026-12-10` or `2026.12.10`.
    let parts: Vec<&str> = raw.split(['-', '.', '/']).collect();
    if parts.len() == 3 {
        let is_ymd = parts[0].len() == 4
            && parts[1].len() == 2
            && parts[2].len() == 2
            && parts.iter().all(|p| p.bytes().all(|b| b.is_ascii_digit()));
        if is_ymd {
            return true;
        }
    }
    false
}

fn canonicalize_phone(raw: &str) -> String {
    let trimmed = raw.trim();
    let mut digits: String = trimmed.chars().filter(char::is_ascii_digit).collect();
    if digits.len() == 11 && digits.starts_with('1') {
        // Normalize North American `+1-555-0100` vs `555-0100` / `1-800-555-0100`.
        digits = digits[1..].to_owned();
    }
    digits
}
