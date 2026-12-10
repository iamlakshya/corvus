//! Hallucination link, email, and phone diffing against verified source threads.
//!
//! Extracts every URL, email address, and phone number from LLM-generated
//! summaries or draft replies and diffs them against the source thread's verified
//! entities, producing a [`HallucinationReport`] and optionally stripping
//! fabricated links, emails, or phone numbers before surfacing output to users.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::translate::dom_safe::starts_with_ignore_ascii_case;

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
    let source_scan = NormalizedScan::new(source_thread_text);
    let gen_scan = NormalizedScan::new(generated_text);

    let source_urls: BTreeSet<String> = extract_urls(&source_scan)
        .into_iter()
        .map(|s| canonicalize_url(&s.clean))
        .collect();
    let source_emails: BTreeSet<String> = extract_emails(&source_scan)
        .into_iter()
        .map(|s| canonicalize_email(&s.clean))
        .collect();
    let source_phones: BTreeSet<String> = extract_phones(&source_scan)
        .into_iter()
        .map(|s| canonicalize_phone(&s.clean))
        .collect();

    let mut verified_urls = BTreeSet::new();
    let mut fabricated_urls = BTreeSet::new();
    for url in extract_urls(&gen_scan) {
        let canon = canonicalize_url(&url.clean);
        let is_verified = if is_always_dangerous_scheme(&canon) {
            false
        } else if source_urls.contains(&canon) {
            true
        } else if let Some(addr) = canon.strip_prefix("mailto:") {
            source_emails.contains(&canonicalize_email(addr.split('?').next().unwrap_or(addr)))
        } else if let Some(num) = canon.strip_prefix("tel:") {
            source_phones.contains(&canonicalize_phone(num))
        } else {
            false
        };
        if is_verified {
            verified_urls.insert(url.raw);
        } else {
            fabricated_urls.insert(url.raw);
        }
    }

    let mut verified_emails = BTreeSet::new();
    let mut fabricated_emails = BTreeSet::new();
    for email in extract_emails(&gen_scan) {
        let canon = canonicalize_email(&email.clean);
        if source_emails.contains(&canon) {
            verified_emails.insert(email.raw);
        } else {
            fabricated_emails.insert(email.raw);
        }
    }

    let mut verified_phones = BTreeSet::new();
    let mut fabricated_phones = BTreeSet::new();
    for phone in extract_phones(&gen_scan) {
        let canon = canonicalize_phone(&phone.clean);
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
    // Replace longest matches first so shorter prefixes never leave trailing fragments.
    let mut urls: Vec<&str> = report.fabricated_urls.iter().map(String::as_str).collect();
    urls.sort_by_key(|s| std::cmp::Reverse(s.len()));
    for url in urls {
        out = out.replace(url, "[REDACTED_UNVERIFIED_URL]");
    }

    let mut emails: Vec<&str> = report
        .fabricated_emails
        .iter()
        .map(String::as_str)
        .collect();
    emails.sort_by_key(|s| std::cmp::Reverse(s.len()));
    for email in emails {
        out = out.replace(email, "[REDACTED_UNVERIFIED_EMAIL]");
    }

    let mut phones: Vec<&str> = report
        .fabricated_phones
        .iter()
        .map(String::as_str)
        .collect();
    phones.sort_by_key(|s| std::cmp::Reverse(s.len()));
    for phone in phones {
        out = out.replace(phone, "[REDACTED_UNVERIFIED_PHONE]");
    }
    out
}

/// Invisible-char-stripped view over `raw` preserving exact byte offsets back into `raw`
/// so zero-width obfuscated phishing links (`https://phish\u{200B}.evil`) are still caught
/// and redacted cleanly.
struct NormalizedScan<'a> {
    raw: &'a str,
    clean: String,
    /// Maps each byte offset in `clean` to its originating byte offset in `raw`.
    byte_map: Vec<usize>,
}

impl<'a> NormalizedScan<'a> {
    fn new(raw: &'a str) -> Self {
        let mut clean = String::with_capacity(raw.len());
        let mut byte_map = Vec::with_capacity(raw.len() + 1);
        for (orig_idx, ch) in raw.char_indices() {
            if is_obfuscation_invisible(ch) {
                continue;
            }
            let mut buf = [0u8; 4];
            let encoded = ch.encode_utf8(&mut buf);
            for _ in 0..encoded.len() {
                byte_map.push(orig_idx);
            }
            clean.push(ch);
        }
        byte_map.push(raw.len());
        Self {
            raw,
            clean,
            byte_map,
        }
    }

    fn raw_slice(&self, clean_start: usize, clean_end: usize) -> &str {
        let orig_start = self.byte_map.get(clean_start).copied().unwrap_or(0);
        let orig_end = if clean_end >= self.clean.len() {
            self.raw.len()
        } else {
            self.byte_map
                .get(clean_end)
                .copied()
                .unwrap_or(self.raw.len())
        };
        self.raw.get(orig_start..orig_end).unwrap_or("")
    }
}

fn is_obfuscation_invisible(ch: char) -> bool {
    matches!(
        ch,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2069}'
            | '\u{FEFF}'
    )
}

#[derive(Debug, Clone)]
struct ExtractedEntity {
    raw: String,
    clean: String,
    start: usize,
    end: usize,
}

fn extract_urls(scan: &NormalizedScan<'_>) -> Vec<ExtractedEntity> {
    let text = scan.clean.as_str();
    let mut results = Vec::new();
    let bytes = text.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        if let Some(end) = match_url_span(text, i) {
            results.push(ExtractedEntity {
                raw: scan.raw_slice(i, end).to_owned(),
                clean: text[i..end].to_owned(),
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

const URL_PREFIXES: &[&[u8]] = &[
    b"https://",
    b"http://",
    b"hxxps://",
    b"hxxp://",
    b"ftp://",
    b"ftps://",
    b"www.",
    b"javascript:",
    b"vbscript:",
    b"data:",
    b"mailto:",
    b"tel:",
];

fn match_url_span(text: &str, start: usize) -> Option<usize> {
    if start > 0 && text.as_bytes()[start - 1].is_ascii_alphanumeric() {
        return None;
    }
    let rest = &text[start..];
    let rest_bytes = rest.as_bytes();
    let matched_prefix = URL_PREFIXES
        .iter()
        .find(|p| starts_with_ignore_ascii_case(rest_bytes, p))?;

    let mut end = start;
    for (rel, ch) in rest.char_indices() {
        if ch.is_whitespace() || matches!(ch, '<' | '>' | '"' | '\'') {
            break;
        }
        end = start + rel + ch.len_utf8();
    }
    while end > start {
        let last = text.as_bytes()[end - 1];
        let strip = match last {
            b'.' | b',' | b';' | b'!' | b'?' | b':' => true,
            b')' => {
                let slice = &text[start..end];
                slice.bytes().filter(|&b| b == b')').count()
                    > slice.bytes().filter(|&b| b == b'(').count()
            }
            b']' => {
                let slice = &text[start..end];
                slice.bytes().filter(|&b| b == b']').count()
                    > slice.bytes().filter(|&b| b == b'[').count()
            }
            _ => false,
        };
        if strip {
            end -= 1;
        } else {
            break;
        }
    }

    let candidate = &text[start..end];
    if candidate.len() <= matched_prefix.len() {
        return None;
    }
    if matched_prefix.eq_ignore_ascii_case(b"www.")
        && (candidate.len() < 8 || !candidate[4..].contains('.'))
    {
        return None;
    }
    if matched_prefix.eq_ignore_ascii_case(b"mailto:") && !candidate.contains('@') {
        return None;
    }
    if matched_prefix.eq_ignore_ascii_case(b"tel:")
        && candidate[4..].chars().filter(char::is_ascii_digit).count() < 7
    {
        return None;
    }
    Some(end)
}

fn is_always_dangerous_scheme(canonical_url: &str) -> bool {
    canonical_url.starts_with("javascript:")
        || canonical_url.starts_with("vbscript:")
        || canonical_url.starts_with("data:")
}

fn canonicalize_url(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('/');
    let trimmed_bytes = trimmed.as_bytes();
    let normalized_scheme = if starts_with_ignore_ascii_case(trimmed_bytes, b"hxxps://") {
        format!("https://{}", &trimmed[8..])
    } else if starts_with_ignore_ascii_case(trimmed_bytes, b"hxxp://") {
        format!("http://{}", &trimmed[7..])
    } else if starts_with_ignore_ascii_case(trimmed_bytes, b"www.") {
        format!("https://{trimmed}")
    } else {
        trimmed.to_owned()
    };

    if let Ok(mut parsed) = url::Url::parse(&normalized_scheme) {
        parsed.set_fragment(None);
        // Normalize `http` and `https` together when comparing host+path so `www.` or
        // protocol-upgraded references don't trigger false positives, while keeping
        // non-HTTP schemes (`ftp`, `mailto`, `javascript`, `data`, etc.) distinct.
        if parsed.scheme() == "http" {
            let _ = parsed.set_scheme("https");
        }
        // `url::Url::parse` already lowercases scheme/host, converts IDN hosts to punycode,
        // and strips default ports (:80 / :443). Normalize percent-encoding on path & query.
        let norm_path = normalize_percent_encoding(parsed.path());
        parsed.set_path(&norm_path);
        if let Some(q) = parsed.query() {
            let norm_q = normalize_percent_encoding(q);
            parsed.set_query(Some(&norm_q));
        }
        let mut normalized = parsed.to_string();
        while normalized.ends_with('/') {
            normalized.pop();
        }
        normalized
    } else {
        normalize_percent_encoding(&normalized_scheme).to_ascii_lowercase()
    }
}

/// Decodes percent-encoded RFC 3986 unreserved characters (`ALPHA / DIGIT / - . _ ~`)
/// and normalizes remaining `%xx` hex digits to uppercase so `%64%6f%63` == `doc`
/// and `%2f` == `%2F`.
fn normalize_percent_encoding(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            let decoded = (hi << 4) | lo;
            if decoded.is_ascii_alphanumeric() || matches!(decoded, b'-' | b'.' | b'_' | b'~') {
                out.push(char::from(decoded));
            } else {
                out.push('%');
                out.push(char::from(bytes[i + 1].to_ascii_uppercase()));
                out.push(char::from(bytes[i + 2].to_ascii_uppercase()));
            }
            i += 3;
            continue;
        }
        if let Some(ch) = input[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn canonicalize_email(raw: &str) -> String {
    raw.trim().to_ascii_lowercase()
}

fn extract_emails(scan: &NormalizedScan<'_>) -> Vec<ExtractedEntity> {
    let text = scan.clean.as_str();
    let mut results = Vec::new();
    let bytes = text.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        if let Some(end) = match_email_span(text, i) {
            results.push(ExtractedEntity {
                raw: scan.raw_slice(i, end).to_owned(),
                clean: text[i..end].to_owned(),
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

fn extract_phones(scan: &NormalizedScan<'_>) -> Vec<ExtractedEntity> {
    // Exclude non-`tel:` URL spans so long numeric URL IDs are never flagged as phones.
    let url_spans: Vec<ExtractedEntity> = extract_urls(scan)
        .into_iter()
        .filter(|u| !starts_with_ignore_ascii_case(u.clean.as_bytes(), b"tel:"))
        .collect();
    let text = scan.clean.as_str();
    let mut results = Vec::new();
    let bytes = text.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        if url_spans.iter().any(|u| i >= u.start && i < u.end) {
            i += 1;
            continue;
        }
        if let Some(end) = match_phone_span(text, i) {
            let clean = text[i..end].trim().to_owned();
            if !looks_like_date(&clean) {
                results.push(ExtractedEntity {
                    raw: scan.raw_slice(i, end).trim().to_owned(),
                    clean,
                    start: i,
                    end,
                });
            }
            i = end;
            continue;
        }
        let step = text[i..].chars().next().map_or(1, char::len_utf8);
        i += step;
    }
    results
}

fn is_phone_separator(ch: char) -> bool {
    matches!(
        ch,
        '-' | ' ' | '.' | '\u{00A0}' | '\u{2010}'..='\u{2015}' | '\u{2212}'
    )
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
        let Some(ch) = text[i..].chars().next() else {
            break;
        };
        let ch_len = ch.len_utf8();
        if ch.is_ascii_digit() {
            digit_count += 1;
            i += ch_len;
        } else if is_phone_separator(ch) {
            let next_ch = text[i + ch_len..].chars().next();
            if next_ch.is_some_and(|n| n.is_ascii_digit() || n == '(') {
                has_separator_or_plus = true;
                i += ch_len;
            } else {
                break;
            }
        } else if ch == '(' && open_parens == 0 {
            open_parens += 1;
            has_separator_or_plus = true;
            i += ch_len;
        } else if ch == ')' && open_parens == 1 {
            open_parens = 0;
            has_separator_or_plus = true;
            i += ch_len;
        } else {
            break;
        }
    }

    if open_parens != 0 {
        return None;
    }
    while i > start {
        let Some(last) = text[start..i].chars().next_back() else {
            break;
        };
        if is_phone_separator(last) {
            i -= last.len_utf8();
        } else {
            break;
        }
    }
    if bytes.get(i).is_some_and(u8::is_ascii_alphabetic) {
        return None;
    }

    // Require 7..=15 digits (ITU E.164) and at least one phone formatting cue.
    if !(7..=15).contains(&digit_count) || !has_separator_or_plus {
        return None;
    }
    Some(i)
}

fn looks_like_date(raw: &str) -> bool {
    let parts: Vec<&str> = raw.split(['-', '.', '/']).collect();
    if parts.len() != 3
        || !parts
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
    {
        return false;
    }
    // Reject ISO dates like `2026-12-10` or `2026.12.10`.
    if parts[0].len() == 4 && parts[1].len() == 2 && parts[2].len() == 2 {
        return true;
    }
    // Reject `DD-MM-YYYY` / `MM-DD-YYYY` dates like `10-12-2026`.
    if parts[0].len() == 2 && parts[1].len() == 2 && parts[2].len() == 4 {
        let p0 = parts[0].parse::<u32>().unwrap_or(99);
        let p1 = parts[1].parse::<u32>().unwrap_or(99);
        if (1..=31).contains(&p0) && (1..=31).contains(&p1) && (p0 <= 12 || p1 <= 12) {
            return true;
        }
    }
    false
}

fn canonicalize_phone(raw: &str) -> String {
    // Strip optional UK/EU trunk `(0)` inserted after country code (e.g. `+44 (0) 20 7946 0958`).
    let without_trunk = raw.trim().replace("(0)", "");
    let mut digits: String = without_trunk.chars().filter(char::is_ascii_digit).collect();
    // Normalize `00` international dialing prefix (e.g. `0044 20 7946 0958` -> `442079460958`).
    if digits.len() > 10 && digits.starts_with("00") {
        digits = digits[2..].to_owned();
    }
    // Normalize North American `+1-415-555-0199` vs `(415) 555-0199`.
    if digits.len() == 11 && digits.starts_with('1') {
        digits = digits[1..].to_owned();
    }
    digits
}
