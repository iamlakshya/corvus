//! Low-level vCard 2.1 / 3.0 / 4.0 physical-line folding, Quoted-Printable + charset
//! decoding, RFC 2426 / 6350 text escaping, Apple `ITEMn.X-ABLabel` resolution, and
//! `PHOTO` base64 / `data:` URI decoding helpers.

use std::collections::HashMap;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use core_model::{ContactValueKind, ContactValueLine};

use crate::error::ContactsError;
use crate::vcard::{RawVcardLine, VcardDocument, VcardParam, VcardParseLimits, VcardVersion};

/// Formats a [`ContactValueLine`] into a single logical vCard line for `version`.
#[must_use]
pub(crate) fn format_value_line(v: &ContactValueLine, version: VcardVersion) -> String {
    let prop = match v.kind {
        ContactValueKind::Email => "EMAIL",
        ContactValueKind::Phone => "TEL",
        ContactValueKind::Address => "ADR",
        ContactValueKind::Url => "URL",
        ContactValueKind::Im => "IMPP",
        ContactValueKind::Social => "X-SOCIALPROFILE",
        ContactValueKind::Custom => "X-CUSTOM",
    };

    let mut params = Vec::new();
    if let Some(label) = v.label.as_deref() {
        let sanitized = sanitize_param_value(label, version);
        if !sanitized.is_empty() {
            if version == VcardVersion::V2_1 {
                params.push(sanitized);
            } else {
                params.push(format!("TYPE={sanitized}"));
            }
        }
    }
    if v.is_primary {
        match version {
            VcardVersion::V4_0 => params.push("PREF=1".to_owned()),
            VcardVersion::V3_0 => params.push("TYPE=PREF".to_owned()),
            VcardVersion::V2_1 => params.push("PREF".to_owned()),
        }
    }

    let val = if v.kind == ContactValueKind::Address {
        format!(";;{};;;;", escape_vcard_value(&v.value, version))
    } else {
        escape_vcard_value(&v.value, version)
    };

    if params.is_empty() {
        format!("{prop}:{val}")
    } else {
        format!("{prop};{}:{val}", params.join(";"))
    }
}

/// Formats raw JPEG bytes into a `PHOTO` logical vCard line for `version`.
#[must_use]
pub(crate) fn format_photo_line(jpeg_bytes: &[u8], version: VcardVersion) -> String {
    let b64 = BASE64_STANDARD.encode(jpeg_bytes);
    match version {
        VcardVersion::V4_0 => format!("PHOTO;MEDIATYPE=image/jpeg:data:image/jpeg;base64,{b64}"),
        VcardVersion::V3_0 => format!("PHOTO;ENCODING=b;TYPE=JPEG:{b64}"),
        VcardVersion::V2_1 => format!("PHOTO;ENCODING=BASE64;JPEG:{b64}"),
    }
}

/// Folds a logical vCard line at 75 octets (RFC 6350 Section 3.2) without splitting UTF-8 codepoints.
///
/// Strips any raw CR/LF/NUL bytes as defense-in-depth against property/line injection.
#[must_use]
pub(crate) fn fold_vcard_line(line: &str, line_ending: &str) -> String {
    let mut out = String::with_capacity(line.len() + (line.len() / 74) * 3);
    let mut line_bytes = 0usize;
    let mut first = true;

    for ch in line.chars() {
        if matches!(ch, '\r' | '\n' | '\0') {
            continue;
        }
        let ch_len = ch.len_utf8();
        let max_bytes = if first { 75 } else { 74 };
        if line_bytes + ch_len > max_bytes && line_bytes > 0 {
            out.push_str(line_ending);
            out.push(' ');
            line_bytes = 0;
            first = false;
        }
        out.push(ch);
        line_bytes += ch_len;
    }
    out
}

/// Escapes special vCard characters for RFC 2426 / RFC 6350 text values and neutralizes raw CR/LF/NUL.
#[must_use]
pub(crate) fn escape_vcard_value(val: &str, version: VcardVersion) -> String {
    let mut out = String::with_capacity(val.len());
    let mut chars = val.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\0' => {}
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    let _ = chars.next();
                }
                out.push_str("\\n");
            }
            '\n' => out.push_str("\\n"),
            '\\' if version != VcardVersion::V2_1 => out.push_str("\\\\"),
            ';' if version != VcardVersion::V2_1 => out.push_str("\\;"),
            ',' if version != VcardVersion::V2_1 => out.push_str("\\,"),
            other => out.push(other),
        }
    }
    out
}

/// Sanitizes a vCard parameter value (e.g. `TYPE=...` or vCard 2.1 bare token) against
/// CR/LF/control-char injection and parameter delimiter smuggling.
fn sanitize_param_value(raw: &str, version: VcardVersion) -> String {
    let cleaned: String = raw
        .trim()
        .chars()
        .filter(|c| !c.is_control() && *c != '"')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if version == VcardVersion::V2_1 {
        return cleaned
            .chars()
            .filter(|c| !matches!(c, ':' | ';' | ',' | ' ' | '\t'))
            .collect();
    }
    if cleaned.is_empty() {
        return cleaned;
    }
    if cleaned.contains(':')
        || cleaned.contains(';')
        || cleaned.contains(',')
        || cleaned.contains(' ')
        || cleaned.contains('\t')
    {
        format!("\"{cleaned}\"")
    } else {
        cleaned
    }
}

pub(crate) fn split_physical_lines(input: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let bytes = input.as_bytes();
    let mut start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\r' && i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
            out.push((input[start..i].to_owned(), "\r\n".to_owned()));
            i += 2;
            start = i;
        } else if bytes[i] == b'\n' {
            out.push((input[start..i].to_owned(), "\n".to_owned()));
            i += 1;
            start = i;
        } else {
            i += 1;
        }
    }
    if start < bytes.len() {
        out.push((input[start..].to_owned(), String::new()));
    }
    out
}

pub(crate) fn parse_card_lines(
    physical: &[(String, String)],
    line_ending: &str,
    limits: &VcardParseLimits,
) -> Result<VcardDocument, ContactsError> {
    let mut version = VcardVersion::V3_0;
    for (body, _) in physical {
        let trimmed = body.trim();
        if let Some((k, v)) = trimmed.split_once(':')
            && k.trim().eq_ignore_ascii_case("VERSION")
        {
            version = VcardVersion::parse(v);
            break;
        }
    }

    let mut logical_groups: Vec<(String, String, bool)> = Vec::new();
    let mut idx = 0usize;

    while idx < physical.len() {
        let (first_body, first_term) = &physical[idx];
        if first_body.is_empty() {
            idx += 1;
            continue;
        }

        if first_body.len() > limits.max_property_bytes {
            return Err(ContactsError::LimitExceeded {
                kind: "vcard_property_bytes",
                limit: limits.max_property_bytes,
                actual: first_body.len(),
            });
        }

        let is_qp_line = line_declares_qp(first_body);
        let mut raw_text = first_body.clone();
        let mut unfolded = first_body.clone();
        let mut prev_term = first_term.as_str();
        idx += 1;

        while idx < physical.len() {
            let (next_body, next_term) = &physical[idx];

            // vCard 2.1 Quoted-Printable soft line break (`=` at end of line).
            // Never swallow an `END:VCARD` terminator into a malformed QP line.
            if is_qp_line
                && unfolded.ends_with('=')
                && !next_body.trim().eq_ignore_ascii_case("END:VCARD")
            {
                raw_text.push_str(prev_term);
                raw_text.push_str(next_body);
                unfolded.pop();
                unfolded.push_str(next_body);
                prev_term = next_term.as_str();
                idx += 1;
                if unfolded.len() > limits.max_property_bytes {
                    return Err(ContactsError::LimitExceeded {
                        kind: "vcard_property_bytes",
                        limit: limits.max_property_bytes,
                        actual: unfolded.len(),
                    });
                }
                continue;
            }

            // Standard RFC 2426 / 6350 folding (continuation line begins with SP or HTAB).
            if let Some(rest) = next_body
                .strip_prefix(' ')
                .or_else(|| next_body.strip_prefix('\t'))
            {
                raw_text.push_str(prev_term);
                raw_text.push_str(next_body);
                unfolded.push_str(rest);
                prev_term = next_term.as_str();
                idx += 1;
                if unfolded.len() > limits.max_property_bytes {
                    return Err(ContactsError::LimitExceeded {
                        kind: "vcard_property_bytes",
                        limit: limits.max_property_bytes,
                        actual: unfolded.len(),
                    });
                }
                continue;
            }

            break;
        }

        if logical_groups.len() >= limits.max_lines_per_card {
            return Err(ContactsError::LimitExceeded {
                kind: "vcard_lines_per_card",
                limit: limits.max_lines_per_card,
                actual: logical_groups.len() + 1,
            });
        }
        logical_groups.push((raw_text, unfolded, is_qp_line));
    }

    let mut lines = Vec::with_capacity(logical_groups.len());
    for (line_index, (raw_text, unfolded, _)) in logical_groups.into_iter().enumerate() {
        let parsed = parse_logical_line(line_index, raw_text, &unfolded, version)?;
        lines.push(parsed);
    }

    Ok(VcardDocument {
        version,
        line_ending: line_ending.to_owned(),
        lines,
    })
}

fn line_declares_qp(raw_header_line: &str) -> bool {
    let Some(colon_pos) = find_unquoted_colon(raw_header_line) else {
        return false;
    };
    let head = &raw_header_line[..colon_pos];
    head.split(';').skip(1).any(|part| {
        let t = part.trim().trim_matches('"');
        t.eq_ignore_ascii_case("QUOTED-PRINTABLE")
            || t.split_once('=').is_some_and(|(k, v)| {
                k.trim().eq_ignore_ascii_case("ENCODING")
                    && v.trim()
                        .trim_matches('"')
                        .eq_ignore_ascii_case("QUOTED-PRINTABLE")
            })
    })
}

fn find_unquoted_colon(s: &str) -> Option<usize> {
    let mut in_quotes = false;
    for (i, b) in s.bytes().enumerate() {
        match b {
            b'"' => in_quotes = !in_quotes,
            b':' if !in_quotes => return Some(i),
            _ => {}
        }
    }
    None
}

fn parse_logical_line(
    line_index: usize,
    raw_text: String,
    unfolded: &str,
    version: VcardVersion,
) -> Result<RawVcardLine, ContactsError> {
    let Some(colon_pos) = find_unquoted_colon(unfolded) else {
        return Err(ContactsError::InvalidVcard {
            detail: format!("malformed vCard line at index {line_index}: missing ':'"),
        });
    };

    let head = &unfolded[..colon_pos];
    let raw_value = unfolded[colon_pos + 1..].to_owned();

    let head_parts = split_unquoted(head, ';');
    let prop_token = head_parts
        .first()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ContactsError::InvalidVcard {
            detail: format!("empty property name at line {line_index}"),
        })?;

    let (group, name) = if let Some((g, n)) = prop_token.split_once('.') {
        (Some(g.trim().to_owned()), n.trim().to_ascii_uppercase())
    } else {
        (None, prop_token.to_ascii_uppercase())
    };

    let mut params = Vec::new();
    for part in head_parts.iter().skip(1) {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        if let Some((k, v)) = p.split_once('=') {
            let pname = k.trim().to_ascii_uppercase();
            let pvals = split_param_values(v);
            params.push(VcardParam {
                name: pname,
                values: pvals,
            });
        } else {
            let upper = p.trim_matches('"').to_ascii_uppercase();
            let pname = if matches!(upper.as_str(), "QUOTED-PRINTABLE" | "BASE64" | "B" | "8BIT") {
                "ENCODING"
            } else {
                "TYPE"
            };
            params.push(VcardParam {
                name: pname.to_owned(),
                values: vec![upper],
            });
        }
    }

    let decoded_qp = decode_qp_if_needed(&raw_value, &params);
    let decoded_value = if version == VcardVersion::V2_1 || name == "PHOTO" {
        decoded_qp
    } else {
        unescape_vcard_text(&decoded_qp)
    };

    Ok(RawVcardLine {
        line_index,
        raw_text,
        group,
        name,
        params,
        raw_value,
        decoded_value,
    })
}

fn split_unquoted(s: &str, delim: char) -> Vec<String> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    for ch in s.chars() {
        if ch == '"' {
            in_quotes = !in_quotes;
            cur.push(ch);
        } else if ch == delim && !in_quotes {
            parts.push(std::mem::take(&mut cur));
        } else {
            cur.push(ch);
        }
    }
    parts.push(cur);
    parts
}

fn split_param_values(raw: &str) -> Vec<String> {
    split_unquoted(raw, ',')
        .into_iter()
        .map(|s| s.trim().trim_matches('"').to_owned())
        .filter(|s| !s.is_empty())
        .collect()
}

pub(crate) fn decode_qp_only(line: &RawVcardLine) -> String {
    decode_qp_if_needed(&line.raw_value, &line.params)
}

fn decode_qp_if_needed(raw_value: &str, params: &[VcardParam]) -> String {
    let is_qp = params.iter().any(|p| {
        p.name.eq_ignore_ascii_case("ENCODING")
            && p.values
                .iter()
                .any(|v| v.eq_ignore_ascii_case("QUOTED-PRINTABLE"))
    });
    if !is_qp {
        return raw_value.to_owned();
    }

    let bytes = decode_quoted_printable_bytes(raw_value);
    let charset = params
        .iter()
        .find(|p| p.name.eq_ignore_ascii_case("CHARSET"))
        .and_then(|p| p.values.first())
        .map(String::as_str);

    if let Some(cs) = charset
        && let Some(enc) = encoding_rs::Encoding::for_label(cs.as_bytes())
    {
        let (cow, _, _) = enc.decode(&bytes);
        return cow.into_owned();
    }

    String::from_utf8(bytes).unwrap_or_else(|err| {
        encoding_rs::WINDOWS_1252
            .decode(err.as_bytes())
            .0
            .into_owned()
    })
}

fn decode_quoted_printable_bytes(input: &str) -> Vec<u8> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'=' {
            if i + 2 < bytes.len()
                && let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
            {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
            if i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                i += 2;
                continue;
            }
            if i + 2 < bytes.len() && bytes[i + 1] == b'\r' && bytes[i + 2] == b'\n' {
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    out
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn unescape_vcard_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n' | 'N') => out.push('\n'),
                Some(',') => out.push(','),
                Some(';') => out.push(';'),
                Some('\\') => out.push('\\'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

pub(crate) fn split_unescaped(input: &str, delim: char) -> Vec<String> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut chars = input.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n' | 'N') => cur.push('\n'),
                Some(',') => cur.push(','),
                Some(';') => cur.push(';'),
                Some('\\') => cur.push('\\'),
                Some(other) => {
                    cur.push('\\');
                    cur.push(other);
                }
                None => cur.push('\\'),
            }
        } else if c == delim {
            parts.push(std::mem::take(&mut cur));
        } else {
            cur.push(c);
        }
    }
    parts.push(cur);
    parts
}

pub(crate) fn collect_group_labels(lines: &[RawVcardLine]) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for line in lines {
        if line.name == "X-ABLABEL"
            && let Some(group) = &line.group
        {
            let cleaned = strip_apple_label_wrapper(line.decoded_value.trim());
            if !cleaned.is_empty() {
                map.insert(group.to_ascii_uppercase(), cleaned);
            }
        }
    }
    map
}

fn strip_apple_label_wrapper(raw: &str) -> String {
    raw.strip_prefix("_$!<")
        .and_then(|s| s.strip_suffix(">!$_"))
        .unwrap_or(raw)
        .trim()
        .to_owned()
}

pub(crate) fn resolve_value_label(
    line: &RawVcardLine,
    group_labels: &HashMap<String, String>,
) -> Option<String> {
    if let Some(group) = &line.group
        && let Some(label) = group_labels.get(&group.to_ascii_uppercase())
    {
        return Some(label.clone());
    }

    let types: Vec<String> = line
        .type_values()
        .into_iter()
        .filter(|t| !matches!(t.as_str(), "internet" | "pref" | "voice"))
        .collect();

    if types.is_empty() {
        None
    } else {
        Some(types.join(","))
    }
}

/// Projects a multi-valued vCard property line (`EMAIL`, `TEL`, `ADR`, `URL`, `IMPP`,
/// `X-SOCIALPROFILE`) into its canonical [`ContactValueLine`], returning `None` if the
/// line is a different property or has an empty semantic value.
pub(crate) fn raw_line_to_contact_value(
    line: &RawVcardLine,
    group_labels: &HashMap<String, String>,
) -> Option<ContactValueLine> {
    let (kind, value) = match line.name.as_str() {
        "EMAIL" => (
            ContactValueKind::Email,
            line.decoded_value.trim().to_owned(),
        ),
        "TEL" => {
            let raw = line.decoded_value.trim();
            let stripped = if raw.get(..4).is_some_and(|p| p.eq_ignore_ascii_case("tel:")) {
                raw[4..].trim()
            } else {
                raw
            };
            (ContactValueKind::Phone, stripped.to_owned())
        }
        "ADR" => {
            let parts = split_unescaped(&decode_qp_only(line), ';');
            let formatted: Vec<&str> = parts
                .iter()
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .collect();
            (ContactValueKind::Address, formatted.join(", "))
        }
        "URL" => (ContactValueKind::Url, line.decoded_value.trim().to_owned()),
        "IMPP" => (ContactValueKind::Im, line.decoded_value.trim().to_owned()),
        "X-SOCIALPROFILE" => (
            ContactValueKind::Social,
            line.decoded_value.trim().to_owned(),
        ),
        _ => return None,
    };

    if value.is_empty() {
        return None;
    }

    Some(ContactValueLine {
        kind,
        label: resolve_value_label(line, group_labels),
        value,
        is_primary: line.is_pref(),
    })
}

const MAX_DECODED_PHOTO_BYTES: usize = 16 * 1024 * 1024;

pub(crate) fn decode_photo_line(line: &RawVcardLine) -> Option<(Vec<u8>, Option<String>)> {
    let raw = line.raw_value.trim();
    if raw
        .get(..5)
        .is_some_and(|p| p.eq_ignore_ascii_case("data:"))
        && let Some((meta, data)) = raw[5..].split_once(',')
    {
        let media = meta
            .split(';')
            .next()
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        let compact: String = data.chars().filter(|c| !c.is_ascii_whitespace()).collect();
        if compact.len() / 4 * 3 <= MAX_DECODED_PHOTO_BYTES
            && let Ok(bytes) = BASE64_STANDARD.decode(compact.as_bytes())
            && bytes.len() <= MAX_DECODED_PHOTO_BYTES
        {
            return Some((bytes, media));
        }
    }

    let is_b64 = line.params.iter().any(|p| {
        p.name.eq_ignore_ascii_case("ENCODING")
            && p.values
                .iter()
                .any(|v| v.eq_ignore_ascii_case("b") || v.eq_ignore_ascii_case("base64"))
    });
    if is_b64 {
        let compact: String = raw.chars().filter(|c| !c.is_ascii_whitespace()).collect();
        if compact.len() / 4 * 3 <= MAX_DECODED_PHOTO_BYTES
            && let Ok(bytes) = BASE64_STANDARD.decode(compact.as_bytes())
            && bytes.len() <= MAX_DECODED_PHOTO_BYTES
        {
            let media = line.param("MEDIATYPE").map(ToOwned::to_owned).or_else(|| {
                line.type_values()
                    .first()
                    .map(|t| format!("image/{}", t.to_ascii_lowercase()))
            });
            return Some((bytes, media));
        }
    }

    None
}
