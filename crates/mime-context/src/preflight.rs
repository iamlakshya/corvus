//! Pre-send safeguards: empty subject detection, `{{placeholder}}` template expansion
//! & unfilled-variable check, and multilingual forgotten-attachment detector.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

/// Result of expanding `{{variable}}` / `{{variable | 'default'}}` template placeholders.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TemplateExpansionResult {
    pub rendered: String,
    pub unfilled_placeholders: Vec<String>,
}

/// Actionable warning surfaced prior to sending an outbound message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PreflightWarning {
    EmptySubject,
    UnfilledPlaceholders { placeholders: Vec<String> },
    ForgottenAttachment { matched_phrase: String },
}

/// Complete pre-send check report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreflightReport {
    pub warnings: Vec<PreflightWarning>,
    pub has_warnings: bool,
}

/// Multilingual phrases indicating the sender intended to attach a file.
const ATTACHMENT_PHRASES: &[&str] = &[
    // English
    "see attached",
    "please find attached",
    "find attached",
    "i have attached",
    "i've attached",
    "attached is",
    "attached are",
    "attached please find",
    "attached file",
    "attached document",
    "attached report",
    "attached invoice",
    "attached resume",
    "attached cv",
    "attachment",
    "enclosed file",
    "enclosed document",
    // Spanish
    "adjunto",
    "adjunta",
    "archivo adjunto",
    "te adjunto",
    "le adjunto",
    // French
    "pièce jointe",
    "piece jointe",
    "ci-joint",
    "vous trouverez ci-joint",
    "en pièce jointe",
    // German
    "im anhang",
    "anbei",
    "beigefügt",
    "angehängt",
    // Portuguese
    "em anexo",
    "segue em anexo",
    "arquivo anexo",
    // Italian
    "in allegato",
    "allego",
    // Dutch
    "in de bijlage",
    "bijgevoegd",
    // Polish
    "w załączniku",
    "załączam",
    // CJK
    "添付",
    "附件",
];

/// Expand `{{var}}` and `{{var | 'fallback'}}` / `{{var | "fallback"}}` template variables.
///
/// Any variable absent (or empty) in `vars` without a fallback stays verbatim in `rendered`
/// and is recorded in `unfilled_placeholders`.
#[must_use]
pub fn expand_template(template: &str, vars: &HashMap<String, String>) -> TemplateExpansionResult {
    let mut rendered = String::with_capacity(template.len());
    let mut unfilled_placeholders = Vec::new();
    let mut rest = template;

    while let Some(open) = rest.find("{{") {
        rendered.push_str(&rest[..open]);
        let after_open = &rest[open + 2..];
        let Some(close) = after_open.find("}}") else {
            rendered.push_str(&rest[open..]);
            return TemplateExpansionResult {
                rendered,
                unfilled_placeholders,
            };
        };

        let expr = after_open[..close].trim();
        let (key, fallback) = parse_placeholder_expr(expr);

        if let Some(val) = vars.get(key).filter(|v| !v.trim().is_empty()) {
            rendered.push_str(val);
        } else if let Some(default_val) = fallback {
            rendered.push_str(&default_val);
        } else {
            let raw_tag = format!("{{{{{expr}}}}}");
            if !unfilled_placeholders.contains(&raw_tag) {
                unfilled_placeholders.push(raw_tag.clone());
            }
            rendered.push_str(&raw_tag);
        }

        rest = &after_open[close + 2..];
    }

    rendered.push_str(rest);
    TemplateExpansionResult {
        rendered,
        unfilled_placeholders,
    }
}

/// Detect any remaining `{{...}}` template placeholders in text.
#[must_use]
pub fn find_unfilled_placeholders(text: &str) -> Vec<String> {
    let mut found = Vec::new();
    let mut rest = text;
    while let Some(open) = rest.find("{{") {
        let after = &rest[open + 2..];
        let Some(close) = after.find("}}") else {
            break;
        };
        let inner = after[..close].trim();
        if !inner.is_empty() && inner.len() <= 128 && !inner.contains('\n') {
            let tag = format!("{{{{{inner}}}}}");
            if !found.contains(&tag) {
                found.push(tag);
            }
        }
        rest = &after[close + 2..];
    }
    found
}

/// Detect whether the user's active reply text mentions an attachment while `attachment_count == 0`.
///
/// Explicitly ignores:
/// - Quoted lines (`>` prefix) and trailing reply chains (`On ... wrote:`, `-----Original Message-----`)
/// - Signature blocks following `-- ` or `--`
/// - URLs (`http://...`, `https://...`, `mailto:...`)
#[must_use]
pub fn detect_forgotten_attachment(body: &str, attachment_count: usize) -> Option<String> {
    if attachment_count > 0 {
        return None;
    }

    let active = strip_quotes_signatures_and_urls(body);
    let lower = active.to_ascii_lowercase();

    for &phrase in ATTACHMENT_PHRASES {
        if contains_phrase_with_boundaries(&lower, phrase) {
            return Some(phrase.to_string());
        }
    }

    // Also detect standalone English `"attached"` when not negated (`not attached`, `no attachment`).
    if contains_phrase_with_boundaries(&lower, "attached")
        && !lower.contains("not attached")
        && !lower.contains("no longer attached")
    {
        return Some("attached".to_string());
    }

    None
}

/// Run all pre-send checks (empty subject, unfilled placeholders, forgotten attachment).
#[must_use]
pub fn run_preflight_checks(
    subject: &str,
    body_text: &str,
    attachment_count: usize,
) -> PreflightReport {
    let mut warnings = Vec::new();

    if is_effectively_empty_subject(subject) {
        warnings.push(PreflightWarning::EmptySubject);
    }

    let mut placeholders = find_unfilled_placeholders(subject);
    for p in find_unfilled_placeholders(body_text) {
        if !placeholders.contains(&p) {
            placeholders.push(p);
        }
    }
    if !placeholders.is_empty() {
        warnings.push(PreflightWarning::UnfilledPlaceholders { placeholders });
    }

    if let Some(matched_phrase) = detect_forgotten_attachment(body_text, attachment_count) {
        warnings.push(PreflightWarning::ForgottenAttachment { matched_phrase });
    }

    let has_warnings = !warnings.is_empty();
    PreflightReport {
        warnings,
        has_warnings,
    }
}

fn is_effectively_empty_subject(subject: &str) -> bool {
    let trimmed = subject.trim();
    if trimmed.is_empty() {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    matches!(lower.as_str(), "re:" | "fwd:" | "fw:")
}

fn parse_placeholder_expr(expr: &str) -> (&str, Option<String>) {
    if let Some((lhs, rhs)) = expr.split_once('|') {
        let key = lhs.trim();
        let raw_default = rhs.trim();
        let unquoted = raw_default
            .strip_prefix('\'')
            .and_then(|s| s.strip_suffix('\''))
            .or_else(|| {
                raw_default
                    .strip_prefix('"')
                    .and_then(|s| s.strip_suffix('"'))
            })
            .unwrap_or(raw_default)
            .to_string();
        (key, Some(unquoted))
    } else {
        (expr, None)
    }
}

fn strip_quotes_signatures_and_urls(body: &str) -> String {
    let mut active_lines = Vec::new();

    for line in body.replace("\r\n", "\n").lines() {
        let trimmed = line.trim();

        // Stop at standard signature separator.
        if line == "-- " || trimmed == "--" {
            break;
        }

        // Stop at trailing reply attribution headers.
        let lower = trimmed.to_ascii_lowercase();
        if (lower.starts_with("on ") && lower.ends_with("wrote:"))
            || lower.starts_with("-----original message-----")
            || lower.starts_with("---------- forwarded message")
        {
            break;
        }

        // Skip quoted lines (`>`).
        if trimmed.starts_with('>') {
            continue;
        }

        active_lines.push(strip_urls_from_line(line));
    }

    active_lines.join("\n")
}

fn strip_urls_from_line(line: &str) -> String {
    line.split_whitespace()
        .filter(|tok| {
            let t = tok
                .trim_matches(['<', '>', '(', ')', '"', '\''])
                .to_ascii_lowercase();
            !(t.starts_with("http://") || t.starts_with("https://") || t.starts_with("mailto:"))
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn contains_phrase_with_boundaries(haystack: &str, phrase: &str) -> bool {
    let is_ascii_phrase = phrase.is_ascii();
    let mut offset = 0usize;

    while let Some(rel) = haystack[offset..].find(phrase) {
        let start = offset + rel;
        let end = start + phrase.len();
        if !is_ascii_phrase {
            return true;
        }
        let left_ok = start == 0
            || !haystack[..start]
                .chars()
                .next_back()
                .is_some_and(char::is_alphanumeric);
        let right_ok = end == haystack.len()
            || !haystack[end..]
                .chars()
                .next()
                .is_some_and(char::is_alphanumeric);
        if left_ok && right_ok {
            return true;
        }
        offset = end;
    }

    false
}
