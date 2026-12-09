//! Zero-regex character/token scanner for 2FA / OTP verification codes.
//!
//! Extracts 4-10 character OTP/verification codes (`123456`, `G-123456`, `123-456`,
//! `AB12-CD34`) near verification keywords while rejecting years (`2025-2026`),
//! prices (`$1234`), masked cards (`****1234`), URL query strings, backup code lists,
//! and Zoom/Meet/Teams meeting passcodes.

use serde::{Deserialize, Serialize};

/// Extracted 2FA / OTP verification code with provenance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractedOtp {
    /// Code formatted as it appeared in the message (e.g. `G-123456` or `123-456`).
    pub code: String,
    /// Normalized alphanumeric code without hyphens/spaces (e.g. `123456` or `AB12CD34`).
    pub normalized: String,
    /// Confidence score in `0..=100`.
    pub confidence: u8,
}

const VERIFICATION_KEYWORDS: &[&str] = &[
    "verification code",
    "verify your",
    "security code",
    "one-time",
    "one time",
    "otp",
    "2fa",
    "two-factor",
    "mfa",
    "authentication code",
    "login code",
    "sign-in code",
    "sign in code",
    "confirmation code",
    "confirm your",
    "passcode",
    "your code is",
    "use code",
    "enter code",
    "enter the code",
    "access code",
    "código de verificación",
    "code de vérification",
    "bestätigungscode",
];

const MEETING_CONTEXT_KEYWORDS: &[&str] = &[
    "zoom.us",
    "join zoom",
    "zoom meeting",
    "meeting id",
    "meeting passcode",
    "webinar id",
    "meet.google.com",
    "google meet",
    "teams.microsoft.com",
    "microsoft teams",
    "webex",
    "conference id",
    "dial-in",
    "dial in",
    "phone conference",
];

const BACKUP_LIST_KEYWORDS: &[&str] = &[
    "backup codes",
    "recovery codes",
    "save these codes",
    "store these codes",
    "emergency codes",
    "print these codes",
];

const CARD_CONTEXT_KEYWORDS: &[&str] = &[
    "ending in",
    "card ending",
    "visa",
    "mastercard",
    "amex",
    "debit card",
    "credit card",
    "last 4",
    "last four",
];

/// Extract the best OTP / 2FA code from an email's subject and clean body text.
#[must_use]
pub fn extract_otp(subject: Option<&str>, body: &str) -> Option<ExtractedOtp> {
    let mut combined = String::with_capacity(subject.map_or(0, str::len) + body.len() + 2);
    if let Some(sub) = subject {
        combined.push_str(sub);
        combined.push('\n');
    }
    combined.push_str(body);

    let lower_all = combined.to_ascii_lowercase();

    // Reject backup / recovery code list emails outright.
    if BACKUP_LIST_KEYWORDS.iter().any(|kw| lower_all.contains(kw)) {
        return None;
    }

    // Must contain at least one verification/OTP keyword somewhere in subject/body.
    let has_global_keyword = VERIFICATION_KEYWORDS
        .iter()
        .any(|kw| lower_all.contains(kw));
    if !has_global_keyword {
        return None;
    }

    // Collect URL byte spans so any token inside a URL path or query string is ignored.
    let url_spans = find_url_spans(&combined);
    let tokens = tokenize_with_spans(&combined);

    let mut candidates: Vec<(usize, ExtractedOtp)> = Vec::new();
    let mut idx = 0usize;

    while idx < tokens.len() {
        let tok = &tokens[idx];

        // Skip anything inside a URL or query string (`?code=123456`, `&token=998877`).
        if is_inside_spans(tok.start, tok.end, &url_spans) || is_query_param(&combined, tok.start) {
            idx += 1;
            continue;
        }

        // Check for space-separated 2x3 or 2x4 numeric OTP like `123 456`.
        let (candidate_str, span_start, span_end, consumed) =
            if let Some((joined, end_pos)) = try_join_spaced_numeric(&combined, &tokens, idx) {
                (joined, tok.start, end_pos, 2usize)
            } else {
                (tok.text.to_string(), tok.start, tok.end, 1usize)
            };

        if let Some(otp) = evaluate_candidate(&combined, &candidate_str, span_start, span_end) {
            candidates.push((span_start, otp));
            idx += consumed;
        } else {
            idx += 1;
        }
    }

    // If `>= 4` distinct OTP-like codes appear in the same message, treat as a backup-code dump.
    let mut unique_codes: Vec<&str> = Vec::new();
    for (_, c) in &candidates {
        if !unique_codes.contains(&c.normalized.as_str()) {
            unique_codes.push(&c.normalized);
        }
    }
    if unique_codes.len() >= 4 {
        return None;
    }

    // Return highest-confidence candidate (breaking ties by earliest occurrence).
    candidates
        .into_iter()
        .max_by(|(pos_a, a), (pos_b, b)| a.confidence.cmp(&b.confidence).then(pos_b.cmp(pos_a)))
        .map(|(_, otp)| otp)
}

struct TokenSpan<'a> {
    text: &'a str,
    start: usize,
    end: usize,
}

fn tokenize_with_spans(text: &str) -> Vec<TokenSpan<'_>> {
    let mut out = Vec::new();
    let bytes = text.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        while i < bytes.len() && is_token_delimiter(bytes[i]) {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let start = i;
        while i < bytes.len() && !is_token_delimiter(bytes[i]) {
            i += 1;
        }
        let raw = &text[start..i];
        // Trim wrapping punctuation like `(` `)` `,` `.` `:` `;` `"` `'` `[` `]` `*` `_`
        let trimmed_start_bytes = raw
            .bytes()
            .take_while(|&b| matches!(b, b'(' | b'[' | b'"' | b'\'' | b':' | b'*' | b'_'))
            .count();
        let trimmed_end_bytes = raw
            .bytes()
            .rev()
            .take_while(|&b| {
                matches!(
                    b,
                    b')' | b']'
                        | b'"'
                        | b'\''
                        | b','
                        | b'.'
                        | b';'
                        | b':'
                        | b'!'
                        | b'?'
                        | b'*'
                        | b'_'
                )
            })
            .count();

        if start + trimmed_start_bytes < i.saturating_sub(trimmed_end_bytes) {
            let s = start + trimmed_start_bytes;
            let e = i - trimmed_end_bytes;
            out.push(TokenSpan {
                text: &text[s..e],
                start: s,
                end: e,
            });
        }
    }

    out
}

fn is_token_delimiter(b: u8) -> bool {
    b.is_ascii_whitespace() || matches!(b, b'<' | b'>' | b'|' | b'/' | b'\\')
}

fn try_join_spaced_numeric(
    text: &str,
    tokens: &[TokenSpan<'_>],
    idx: usize,
) -> Option<(String, usize)> {
    if idx + 1 >= tokens.len() {
        return None;
    }
    let a = &tokens[idx];
    let b = &tokens[idx + 1];
    // Must be separated only by a single space on the same line.
    if b.start != a.end + 1 || text.as_bytes().get(a.end) != Some(&b' ') {
        return None;
    }
    if (a.text.len() == 3 && b.text.len() == 3 || a.text.len() == 4 && b.text.len() == 4)
        && a.text.bytes().all(|c| c.is_ascii_digit())
        && b.text.bytes().all(|c| c.is_ascii_digit())
    {
        return Some((format!("{} {}", a.text, b.text), b.end));
    }
    None
}

fn evaluate_candidate(
    full_text: &str,
    raw_token: &str,
    start: usize,
    end: usize,
) -> Option<ExtractedOtp> {
    // Reject tokens prefixed with currency symbols or masking chars (`$1234`, `****1234`).
    if has_rejected_prefix_or_suffix(full_text, start, end, raw_token) {
        return None;
    }

    // Validate shape: 4..=10 meaningful characters.
    let shape = classify_code_shape(raw_token)?;

    // Reject standalone years (`1900..=2099`) and year ranges (`2025-2026`).
    if is_year_or_year_range(raw_token, &shape.normalized) {
        return None;
    }

    // Inspect local window (~140 bytes before and ~80 bytes after) for context signals.
    let win_start = floor_char_boundary(full_text, start.saturating_sub(140));
    let win_end = ceil_char_boundary(full_text, (end + 80).min(full_text.len()));
    let window_lower = full_text[win_start..win_end].to_ascii_lowercase();

    // Reject Zoom / Google Meet / Teams meeting passcodes & conference IDs.
    if MEETING_CONTEXT_KEYWORDS
        .iter()
        .any(|kw| window_lower.contains(kw))
    {
        return None;
    }

    // Reject masked card suffixes (`ending in 1234`, `card ending 4242`).
    let pre_start = floor_char_boundary(full_text, start.saturating_sub(40));
    let pre_lower = full_text[pre_start..start].to_ascii_lowercase();
    if CARD_CONTEXT_KEYWORDS
        .iter()
        .any(|kw| pre_lower.contains(kw))
    {
        return None;
    }

    // Require a verification keyword in the surrounding window (or high-signal prefix `G-123456`).
    let near_keyword = VERIFICATION_KEYWORDS
        .iter()
        .any(|kw| window_lower.contains(kw));
    if !near_keyword && !shape.is_prefixed_otp {
        return None;
    }

    let mut confidence: u8 = 70;
    if near_keyword {
        confidence = confidence.saturating_add(15);
    }
    if shape.is_prefixed_otp || shape.normalized.len() == 6 {
        confidence = confidence.saturating_add(10);
    }

    Some(ExtractedOtp {
        code: raw_token.to_string(),
        normalized: shape.normalized,
        confidence: confidence.min(99),
    })
}

struct CodeShape {
    normalized: String,
    is_prefixed_otp: bool,
}

fn classify_code_shape(token: &str) -> Option<CodeShape> {
    if token.is_empty() || token.len() > 14 {
        return None;
    }

    // Pattern 1: Prefixed OTP like `G-123456` or `FB-829104`.
    if let Some((prefix, digits)) = token.split_once('-')
        && (1..=2).contains(&prefix.len())
        && prefix.bytes().all(|b| b.is_ascii_uppercase())
        && (4..=8).contains(&digits.len())
        && digits.bytes().all(|b| b.is_ascii_digit())
    {
        return Some(CodeShape {
            normalized: format!("{prefix}{digits}"),
            is_prefixed_otp: true,
        });
    }

    // Pattern 2: Plain digits (`123456`, 4..=10 digits).
    if (4..=10).contains(&token.len()) && token.bytes().all(|b| b.is_ascii_digit()) {
        return Some(CodeShape {
            normalized: token.to_string(),
            is_prefixed_otp: false,
        });
    }

    // Pattern 3: Hyphenated/spaced digits (`123-456`, `123 456`, `1234-5678`).
    if token.contains('-') || token.contains(' ') {
        let sep = if token.contains('-') { '-' } else { ' ' };
        let parts: Vec<&str> = token.split(sep).collect();
        if parts.len() == 2 && parts.iter().all(|p| (3..=5).contains(&p.len())) {
            let joined: String = parts.concat();
            if (6..=10).contains(&joined.len()) {
                let all_digits = joined.bytes().all(|b| b.is_ascii_digit());
                let mixed_upper_alnum = joined
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
                    && joined.bytes().any(|b| b.is_ascii_digit())
                    && joined.bytes().any(|b| b.is_ascii_uppercase());
                if all_digits || mixed_upper_alnum {
                    return Some(CodeShape {
                        normalized: joined,
                        is_prefixed_otp: false,
                    });
                }
            }
        }
    }

    // Pattern 4: Uppercase alphanumeric OTP (6..=8 chars, must contain BOTH letters and digits).
    if (6..=8).contains(&token.len())
        && token
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        && token.bytes().any(|b| b.is_ascii_digit())
        && token.bytes().any(|b| b.is_ascii_uppercase())
    {
        return Some(CodeShape {
            normalized: token.to_string(),
            is_prefixed_otp: false,
        });
    }

    None
}

fn has_rejected_prefix_or_suffix(full_text: &str, start: usize, end: usize, token: &str) -> bool {
    // Reject currency prefixes right before token (`$1234`, `€1234`, `£1234`, `¥1234`).
    let before = &full_text[..start];
    if let Some(prev_ch) = before.chars().next_back() {
        if matches!(prev_ch, '$' | '€' | '£' | '¥' | '₹' | '#' | '•' | '·') {
            return true;
        }
        // Reject masked cards `****1234` or `xxxx1234`.
        if prev_ch == '*' && before.ends_with("**") {
            return true;
        }
    }

    let before_trimmed = before.trim_end();
    if before_trimmed.ends_with("****")
        || before_trimmed.ends_with("••••")
        || before_trimmed.ends_with("xxxx")
        || before_trimmed.ends_with("XXXX")
        || before_trimmed.ends_with('$')
        || before_trimmed.ends_with("USD")
        || before_trimmed.ends_with("EUR")
        || before_trimmed.ends_with("GBP")
    {
        return true;
    }

    // Reject decimal price amounts like `1234.56` or `1234.00`.
    let after = &full_text[end..];
    if let Some(rest) = after.strip_prefix('.')
        && rest.bytes().next().is_some_and(|b| b.is_ascii_digit())
    {
        return true;
    }
    if let Some(rest) = after.strip_prefix(',')
        && rest.len() >= 3
        && rest.as_bytes()[..3].iter().all(|b| b.is_ascii_digit())
    {
        return true;
    }

    // Reject hex-like tokens with leading `0x` or masking inside token.
    token.starts_with("0x") || token.starts_with("0X") || token.contains('*')
}

fn is_year_or_year_range(raw: &str, normalized: &str) -> bool {
    if normalized.len() == 4
        && let Ok(yr) = normalized.parse::<u16>()
        && (1900..=2099).contains(&yr)
    {
        return true;
    }

    if let Some((a, b)) = raw.split_once('-')
        && a.len() == 4
        && b.len() == 4
        && let (Ok(y1), Ok(y2)) = (a.parse::<u16>(), b.parse::<u16>())
        && (1900..=2099).contains(&y1)
        && (1900..=2099).contains(&y2)
    {
        return true;
    }

    false
}

fn find_url_spans(text: &str) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    let lower = text.to_ascii_lowercase();
    let mut offset = 0usize;

    while offset < lower.len() {
        let next_http = lower[offset..].find("http://").map(|p| offset + p);
        let next_https = lower[offset..].find("https://").map(|p| offset + p);
        let start = match (next_http, next_https) {
            (Some(a), Some(b)) => a.min(b),
            (Some(a), None) | (None, Some(a)) => a,
            (None, None) => break,
        };

        let mut end = start;
        let bytes = text.as_bytes();
        while end < bytes.len()
            && !bytes[end].is_ascii_whitespace()
            && !matches!(bytes[end], b'>' | b'"' | b'\'' | b')')
        {
            end += 1;
        }
        spans.push((start, end));
        offset = end.max(start + 1);
    }

    spans
}

fn is_inside_spans(start: usize, end: usize, spans: &[(usize, usize)]) -> bool {
    spans.iter().any(|&(s, e)| start >= s && end <= e)
}

fn is_query_param(text: &str, start: usize) -> bool {
    let before = &text[..start];
    if let Some(eq_pos) = before.rfind('=') {
        let between = &before[eq_pos + 1..];
        if between.is_empty() {
            // Look back for `?` or `&` before the key name (`?code=123456` or `&token=123456`).
            let key_prefix = &before[..eq_pos];
            let key_len = key_prefix
                .bytes()
                .rev()
                .take_while(|&b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                .count();
            if key_len > 0
                && let Some(delim_idx) = key_prefix.len().checked_sub(key_len + 1)
                && let Some(&delim) = key_prefix.as_bytes().get(delim_idx)
                && (delim == b'?' || delim == b'&')
            {
                return true;
            }
        }
    }
    false
}

fn floor_char_boundary(s: &str, mut idx: usize) -> usize {
    idx = idx.min(s.len());
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

fn ceil_char_boundary(s: &str, mut idx: usize) -> usize {
    idx = idx.min(s.len());
    while idx < s.len() && !s.is_char_boundary(idx) {
        idx += 1;
    }
    idx
}
