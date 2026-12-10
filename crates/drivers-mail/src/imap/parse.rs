//! Wire-level IMAP4rev2/rev1 response parsers (capabilities, `LIST`/`STATUS`,
//! `SELECT`/`QRESYNC`/`VANISHED`, `FETCH`, `APPENDUID`, `SEARCH`, and UID sets).

use std::collections::{BTreeMap, BTreeSet};

use bytes::Bytes;
use core_model::Keyword;
use engine::{DriverError, DriverResult};
use mime_context::mime_plan::BodyStructureNode;

use crate::imap::bodystructure::parse_bodystructure;

/// Maximum expanded UIDs per single `parse_uid_set` range to prevent memory exhaustion.
const MAX_UID_SET_EXPANSION: usize = 100_000;

/// Metadata for a single mailbox returned by `LIST` / `LIST-STATUS`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImapMailboxInfo {
    pub name: String,
    pub delimiter: Option<String>,
    pub attributes: Vec<String>,
    pub total_messages: u64,
    pub unread_messages: u64,
}

/// Mailbox state snapshot returned by `SELECT` / `EXAMINE` (including `QRESYNC` `VANISHED`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SelectedMailbox {
    pub name: String,
    pub uid_validity: u32,
    pub uid_next: u32,
    pub highest_modseq: Option<u64>,
    pub exists: u32,
    pub unseen: u32,
    pub vanished_earlier: Vec<u32>,
}

/// Parsed single-message item from an untagged `* <seq> FETCH (...)` response.
#[derive(Debug, Clone, Default)]
pub struct ImapFetchItem {
    pub seq: u32,
    pub uid: u32,
    pub flags: Vec<String>,
    pub modseq: Option<u64>,
    pub gm_msgid: Option<String>,
    pub gm_thrid: Option<String>,
    pub bodystructure: Option<BodyStructureNode>,
    pub sections: BTreeMap<String, Bytes>,
}

impl ImapFetchItem {
    /// Converts raw IMAP flags (e.g. `\Seen`, `\Flagged`, `$Forwarded`) into canonical Corvus [`Keyword`]s.
    #[must_use]
    pub fn normalized_keywords(&self) -> Vec<Keyword> {
        self.flags
            .iter()
            .filter(|f| !f.eq_ignore_ascii_case("\\Recent") && !f.eq_ignore_ascii_case("\\Deleted"))
            .map(|f| Keyword::parse_normalized(f))
            .collect()
    }
}

/// Formats a canonical Corvus [`Keyword`] into an IMAP flag atom/string.
#[must_use]
pub fn keyword_to_imap_flag(keyword: &Keyword) -> String {
    match keyword {
        Keyword::Seen => "\\Seen".to_owned(),
        Keyword::Flagged => "\\Flagged".to_owned(),
        Keyword::Answered => "\\Answered".to_owned(),
        Keyword::Draft => "\\Draft".to_owned(),
        Keyword::Forwarded => "$Forwarded".to_owned(),
        Keyword::Junk => "$Junk".to_owned(),
        Keyword::Custom(tag) => tag.clone(),
    }
}

/// Rejects CR, LF, or NUL bytes in IMAP protocol text arguments.
pub(crate) fn reject_crlf_nul(value: &str, label: &str) -> DriverResult<()> {
    if value.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
        return Err(DriverError::InvalidInput {
            detail: format!("{label} contains forbidden CR, LF, or NUL byte"),
        });
    }
    Ok(())
}

/// Safely quotes an IMAP string (`"..."`), rejecting embedded CR/LF/NUL control characters.
pub fn quote_imap_string(value: &str) -> DriverResult<String> {
    reject_crlf_nul(value, "IMAP string argument")?;
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        if ch == '"' || ch == '\\' {
            out.push('\\');
        }
        out.push(ch);
    }
    out.push('"');
    Ok(out)
}

/// Validates an IMAP flag/keyword token (`\Seen`, `$Forwarded`, custom RFC 9051 atom)
/// to prevent `UID STORE` / `APPEND` command injection.
pub fn validate_imap_flag(flag: &str) -> DriverResult<()> {
    let atom = flag.strip_prefix('\\').unwrap_or(flag);
    if atom.is_empty()
        || atom.bytes().any(|b| {
            b <= 0x20
                || b >= 0x7f
                || matches!(b, b'(' | b')' | b'{' | b'%' | b'*' | b'"' | b'\\' | b']')
        })
    {
        return Err(DriverError::InvalidInput {
            detail: format!("invalid IMAP flag/keyword '{flag}'"),
        });
    }
    Ok(())
}

/// Validates an IMAP UID sequence-set (`42`, `1:10`, `1,3:5,9:*`) against command injection.
pub fn validate_imap_uid_set(uid_set: &str) -> DriverResult<()> {
    if uid_set.is_empty() {
        return Err(DriverError::InvalidInput {
            detail: "IMAP UID set must not be empty".to_owned(),
        });
    }
    for segment in uid_set.split(',') {
        if segment.is_empty() {
            return Err(DriverError::InvalidInput {
                detail: format!("invalid IMAP UID set '{uid_set}'"),
            });
        }
        if let Some((start, end)) = segment.split_once(':') {
            if !is_valid_uid_bound(start) || !is_valid_uid_bound(end) {
                return Err(DriverError::InvalidInput {
                    detail: format!("invalid IMAP UID range in '{uid_set}'"),
                });
            }
        } else if !is_valid_uid_bound(segment) {
            return Err(DriverError::InvalidInput {
                detail: format!("invalid IMAP UID token in '{uid_set}'"),
            });
        }
    }
    Ok(())
}

fn is_valid_uid_bound(bound: &str) -> bool {
    bound == "*" || (!bound.is_empty() && bound.bytes().all(|b| b.is_ascii_digit()) && bound != "0")
}

/// Validates an IMAP `STORE` flag action (`FLAGS`, `+FLAGS`, `-FLAGS`, optionally `.SILENT`).
pub fn validate_imap_store_action(action: &str) -> DriverResult<()> {
    match action.to_ascii_uppercase().as_str() {
        "FLAGS" | "+FLAGS" | "-FLAGS" | "FLAGS.SILENT" | "+FLAGS.SILENT" | "-FLAGS.SILENT" => {
            Ok(())
        }
        _ => Err(DriverError::InvalidInput {
            detail: format!("invalid IMAP STORE action '{action}'"),
        }),
    }
}

/// Validates an IMAP MIME section part identifier (e.g. `1`, `1.2`, `2.1.MIME`, `1.HEADER`).
pub fn validate_imap_part_id(part_id: &str) -> DriverResult<()> {
    if part_id.is_empty() {
        return Err(DriverError::InvalidInput {
            detail: "IMAP MIME section part_id must not be empty".to_owned(),
        });
    }
    let segments: Vec<&str> = part_id.split('.').collect();
    for (idx, seg) in segments.iter().enumerate() {
        let is_last = idx + 1 == segments.len();
        let is_numeric = !seg.is_empty()
            && seg.bytes().all(|b| b.is_ascii_digit())
            && seg.parse::<u32>().is_ok_and(|n| n > 0);
        let is_trailing_spec = is_last
            && matches!(
                seg.to_ascii_uppercase().as_str(),
                "MIME" | "HEADER" | "TEXT"
            );
        if !is_numeric && !is_trailing_spec {
            return Err(DriverError::InvalidInput {
                detail: format!("invalid IMAP MIME section part_id '{part_id}'"),
            });
        }
    }
    Ok(())
}

/// Extracts `CAPABILITY ...` tokens from either `* CAPABILITY ...` or `[CAPABILITY ...]`.
pub fn extract_capabilities(line: &str, out: &mut BTreeSet<String>) {
    let upper = line.to_ascii_uppercase();
    if let Some(rest) = upper.strip_prefix("* CAPABILITY ") {
        out.extend(rest.split_ascii_whitespace().map(ToOwned::to_owned));
        return;
    }
    if let Some(start) = upper.find("[CAPABILITY ") {
        let after = &upper[start + "[CAPABILITY ".len()..];
        let body = after.split(']').next().unwrap_or(after);
        out.extend(body.split_ascii_whitespace().map(ToOwned::to_owned));
    }
}

/// Parses an untagged `* ID ("name" "Dovecot" "vendor" "...")` response into key-value pairs.
#[must_use]
pub fn parse_id_response(line: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let Some(lparen) = line.find('(') else {
        return map;
    };
    let Some(rparen) = line.rfind(')') else {
        return map;
    };
    if rparen <= lparen {
        return map;
    }
    let tokens = tokenize_quoted_or_atoms(&line[lparen + 1..rparen]);
    let mut i = 0usize;
    while i + 1 < tokens.len() {
        let key = tokens[i].to_ascii_lowercase();
        let val = &tokens[i + 1];
        if !val.eq_ignore_ascii_case("NIL") {
            map.insert(key, val.clone());
        }
        i += 2;
    }
    map
}

/// Parses `* LIST (\HasNoChildren \Sent) "/" "Sent"` into [`ImapMailboxInfo`].
#[must_use]
pub fn parse_list_line(line: &str) -> Option<ImapMailboxInfo> {
    let rest = strip_prefix_ci(line.trim(), "* LIST ")?;
    let attr_start = rest.find('(')?;
    let attr_end = rest[attr_start + 1..].find(')')? + attr_start + 1;
    let attributes: Vec<String> = rest[attr_start + 1..attr_end]
        .split_ascii_whitespace()
        .map(ToOwned::to_owned)
        .collect();

    let after_attrs = rest[attr_end + 1..].trim_start();
    let tokens = tokenize_quoted_or_atoms(after_attrs);
    let delimiter = tokens
        .first()
        .filter(|d| !d.eq_ignore_ascii_case("NIL"))
        .cloned();
    let name = tokens.get(1)?.clone();

    Some(ImapMailboxInfo {
        name,
        delimiter,
        attributes,
        total_messages: 0,
        unread_messages: 0,
    })
}

/// Parses `* STATUS "INBOX" (MESSAGES 12 UNSEEN 3)` into `(mailbox_name, messages, unseen)`.
#[must_use]
pub fn parse_status_line(line: &str) -> Option<(String, u64, u64)> {
    let rest = strip_prefix_ci(line.trim(), "* STATUS ")?;
    let lparen = rest.rfind('(')?;
    let rparen = rest.rfind(')')?;
    if rparen <= lparen {
        return None;
    }
    let name_part = rest[..lparen].trim();
    let name = unquote_imap_token(name_part);
    let inner = &rest[lparen + 1..rparen];
    let mut parts = inner.split_ascii_whitespace();
    let mut messages = 0u64;
    let mut unseen = 0u64;
    while let (Some(k), Some(v)) = (parts.next(), parts.next()) {
        if k.eq_ignore_ascii_case("MESSAGES") {
            messages = v.parse().unwrap_or(0);
        } else if k.eq_ignore_ascii_case("UNSEEN") {
            unseen = v.parse().unwrap_or(0);
        }
    }
    Some((name, messages, unseen))
}

/// Parses an IMAP UID set such as `"1,3:5,9"` into individual UIDs (bounded to prevent DoS).
#[must_use]
pub fn parse_uid_set(spec: &str) -> Vec<u32> {
    let mut out = Vec::new();
    for segment in spec.trim().split(',') {
        let seg = segment.trim();
        if seg.is_empty() {
            continue;
        }
        if let Some((a, b)) = seg.split_once(':') {
            if let (Ok(start), Ok(end)) = (a.trim().parse::<u32>(), b.trim().parse::<u32>()) {
                let (lo, hi) = if start <= end {
                    (start, end)
                } else {
                    (end, start)
                };
                for uid in lo..=hi {
                    if out.len() >= MAX_UID_SET_EXPANSION {
                        return out;
                    }
                    out.push(uid);
                }
            }
        } else if let Ok(uid) = seg.parse::<u32>() {
            if out.len() >= MAX_UID_SET_EXPANSION {
                return out;
            }
            out.push(uid);
        }
    }
    out
}

/// Extracts `APPENDUID <uidvalidity> <uid>` from a tagged `OK [APPENDUID ...]` line.
#[must_use]
pub fn parse_appenduid(line: &str) -> Option<(u32, u32)> {
    let upper = line.to_ascii_uppercase();
    let idx = upper.find("[APPENDUID ")?;
    let after = &upper[idx + "[APPENDUID ".len()..];
    let body = after.split(']').next()?;
    let mut parts = body.split_ascii_whitespace();
    let uidvalidity = parts.next()?.parse::<u32>().ok()?;
    let uid = parts.next()?.parse::<u32>().ok()?;
    Some((uidvalidity, uid))
}

/// Extracts `COPYUID <uidvalidity> <src_set> <dst_set>` destination UIDs from a tagged `OK`.
#[must_use]
pub fn parse_copyuid_first_dest(line: &str) -> Option<(u32, u32)> {
    let upper = line.to_ascii_uppercase();
    let idx = upper.find("[COPYUID ")?;
    let after = &upper[idx + "[COPYUID ".len()..];
    let body = after.split(']').next()?;
    let mut parts = body.split_ascii_whitespace();
    let uidvalidity = parts.next()?.parse::<u32>().ok()?;
    let _src = parts.next()?;
    let dst = parts.next()?;
    let first_uid = parse_uid_set(dst).into_iter().next()?;
    Some((uidvalidity, first_uid))
}

/// Applies untagged `SELECT` metadata lines (`EXISTS`, `UIDVALIDITY`, `UIDNEXT`, `HIGHESTMODSEQ`,
/// `VANISHED (EARLIER)`) onto `state`.
pub fn apply_select_untagged(line: &str, state: &mut SelectedMailbox) {
    let trimmed = line.trim();
    if let Some(rest) = trimmed.strip_prefix("* ") {
        let mut parts = rest.split_ascii_whitespace();
        if let (Some(first), Some(second)) = (parts.next(), parts.next()) {
            if second.eq_ignore_ascii_case("EXISTS")
                && let Ok(n) = first.parse::<u32>()
            {
                state.exists = n;
                return;
            }
            if first.eq_ignore_ascii_case("VANISHED") {
                let tail = rest[first.len()..].trim_start();
                let uid_spec = if let Some(after_earlier) = strip_prefix_ci(tail, "(EARLIER)") {
                    after_earlier.trim()
                } else {
                    tail
                };
                state.vanished_earlier.extend(parse_uid_set(uid_spec));
                return;
            }
        }
    }

    if let Some(val) = extract_bracketed_u64(trimmed, "UIDVALIDITY") {
        state.uid_validity = u32::try_from(val).unwrap_or(u32::MAX);
    }
    if let Some(val) = extract_bracketed_u64(trimmed, "UIDNEXT") {
        state.uid_next = u32::try_from(val).unwrap_or(u32::MAX);
    }
    if let Some(val) = extract_bracketed_u64(trimmed, "HIGHESTMODSEQ") {
        state.highest_modseq = Some(val);
    }
    if let Some(val) = extract_bracketed_u64(trimmed, "UNSEEN") {
        state.unseen = u32::try_from(val).unwrap_or(u32::MAX);
    }
}

/// Parses trailing literal byte length `{123}` at the end of a server response line.
#[must_use]
pub fn trailing_literal_len(line: &str) -> Option<usize> {
    let trimmed = line.trim_end();
    if !trimmed.ends_with('}') {
        return None;
    }
    let open = trimmed.rfind('{')?;
    let digits = &trimmed[open + 1..trimmed.len() - 1];
    digits.parse::<usize>().ok()
}

/// Parses an assembled `* <seq> FETCH (...)` response with its collected literal payloads.
#[must_use]
pub fn parse_fetch_response(header: &str, literals: Vec<(String, Bytes)>) -> Option<ImapFetchItem> {
    let trimmed = header.trim();
    let rest = trimmed.strip_prefix("* ")?;
    let mut head_parts = rest.split_ascii_whitespace();
    let seq = head_parts.next()?.parse::<u32>().ok()?;
    let keyword = head_parts.next()?;
    if !keyword.eq_ignore_ascii_case("FETCH") {
        return None;
    }

    let mut item = ImapFetchItem {
        seq,
        ..ImapFetchItem::default()
    };

    if let Some(uid) = extract_key_u64(trimmed, "UID") {
        item.uid = u32::try_from(uid).unwrap_or(0);
    }
    if let Some(gm_msg) = extract_key_token(trimmed, "X-GM-MSGID") {
        item.gm_msgid = Some(gm_msg);
    }
    if let Some(gm_thr) = extract_key_token(trimmed, "X-GM-THRID") {
        item.gm_thrid = Some(gm_thr);
    }
    if let Some(modseq_block) = extract_parenthesized_after(trimmed, "MODSEQ") {
        item.modseq = modseq_block.trim().parse::<u64>().ok();
    }
    if let Some(flags_block) = extract_parenthesized_after(trimmed, "FLAGS") {
        item.flags = flags_block
            .split_ascii_whitespace()
            .map(ToOwned::to_owned)
            .collect();
    }
    if let Some(bs_block) = extract_parenthesized_after(trimmed, "BODYSTRUCTURE") {
        let wrapped = format!("({bs_block})");
        item.bodystructure = parse_bodystructure(&wrapped);
    }

    for (sec_label, bytes) in literals {
        item.sections.insert(sec_label, bytes);
    }

    Some(item)
}

/// Extracts the section identifier preceding a `{N}` literal on a FETCH line,
/// e.g. `BODY[HEADER.FIELDS (FROM)] {42}` -> `"HEADER.FIELDS (FROM)"` or `BODY[]` -> `""`.
#[must_use]
pub fn extract_literal_section_key(line: &str) -> String {
    let upper = line.to_ascii_uppercase();
    if let Some(body_idx) = upper.rfind("BODY[") {
        let after = &line[body_idx + "BODY[".len()..];
        if let Some(close) = after.find(']') {
            return after[..close].to_ascii_uppercase();
        }
    }
    if upper.contains("RFC822") {
        return String::new();
    }
    "RAW".to_owned()
}

/// Parses untagged `* SEARCH 1 5 9` lines into UIDs.
#[must_use]
pub fn parse_search_line(line: &str) -> Vec<u32> {
    let Some(rest) = strip_prefix_ci(line.trim(), "* SEARCH") else {
        return Vec::new();
    };
    rest.split_ascii_whitespace()
        .filter_map(|t| t.parse::<u32>().ok())
        .collect()
}

pub(crate) fn strip_prefix_ci<'a>(input: &'a str, prefix: &str) -> Option<&'a str> {
    let bytes = prefix.as_bytes();
    if input
        .as_bytes()
        .get(..bytes.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(bytes))
    {
        Some(&input[bytes.len()..])
    } else {
        None
    }
}

fn extract_bracketed_u64(line: &str, key: &str) -> Option<u64> {
    let upper = line.to_ascii_uppercase();
    let needle = format!("[{key} ");
    let start = upper.find(&needle)?;
    let after = &upper[start + needle.len()..];
    let token = after
        .split(|c: char| c == ']' || c.is_ascii_whitespace())
        .next()?;
    token.parse::<u64>().ok()
}

fn extract_key_u64(line: &str, key: &str) -> Option<u64> {
    extract_key_token(line, key)?.parse::<u64>().ok()
}

fn extract_key_token(line: &str, key: &str) -> Option<String> {
    let upper = line.to_ascii_uppercase();
    let key_upper = key.to_ascii_uppercase();
    let mut search_from = 0usize;
    while let Some(rel) = upper[search_from..].find(&key_upper) {
        let idx = search_from + rel;
        let prev_ok = idx == 0 || matches!(upper.as_bytes()[idx - 1], b' ' | b'(' | b'\t');
        let after_idx = idx + key_upper.len();
        if prev_ok && upper.as_bytes().get(after_idx) == Some(&b' ') {
            let after = line[after_idx + 1..].trim_start();
            let token = after
                .split(|c: char| c.is_ascii_whitespace() || c == ')' || c == ']')
                .next()?;
            if !token.is_empty() {
                return Some(token.to_owned());
            }
        }
        search_from = after_idx;
    }
    None
}

fn extract_parenthesized_after(line: &str, key: &str) -> Option<String> {
    let upper = line.to_ascii_uppercase();
    let key_upper = key.to_ascii_uppercase();
    let mut search_from = 0usize;
    while let Some(rel) = upper[search_from..].find(&key_upper) {
        let idx = search_from + rel;
        let prev_ok = idx == 0 || matches!(upper.as_bytes()[idx - 1], b' ' | b'(' | b'\t');
        let after_idx = idx + key_upper.len();
        if prev_ok {
            let rest = &line[after_idx..];
            let trimmed = rest.trim_start();
            if trimmed.starts_with('(') {
                let offset = rest.len() - trimmed.len();
                let open_pos = after_idx + offset;
                return extract_balanced_parens(line, open_pos);
            }
        }
        search_from = after_idx;
    }
    None
}

fn extract_balanced_parens(line: &str, open_pos: usize) -> Option<String> {
    let bytes = line.as_bytes();
    if bytes.get(open_pos) != Some(&b'(') {
        return None;
    }
    let mut depth = 0usize;
    let mut in_quotes = false;
    let mut escaped = false;
    for (i, &b) in bytes.iter().enumerate().skip(open_pos) {
        if in_quotes {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_quotes = false;
            }
            continue;
        }
        match b {
            b'"' => in_quotes = true,
            b'(' => depth += 1,
            b')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(line[open_pos + 1..i].to_owned());
                }
            }
            _ => {}
        }
    }
    None
}

fn tokenize_quoted_or_atoms(input: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let bytes = input.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        if bytes[i] == b'"' {
            i += 1;
            let mut s = String::new();
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    if let Some(escaped_ch) = input[i + 1..].chars().next() {
                        s.push(escaped_ch);
                        i += 1 + escaped_ch.len_utf8();
                        continue;
                    }
                    break;
                }
                if bytes[i] == b'"' {
                    i += 1;
                    break;
                }
                if let Some(ch) = input[i..].chars().next() {
                    s.push(ch);
                    i += ch.len_utf8();
                } else {
                    break;
                }
            }
            tokens.push(s);
        } else {
            let start = i;
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            tokens.push(input[start..i].to_owned());
        }
    }
    tokens
}

fn unquote_imap_token(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(inner) = trimmed.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            if c == '\\'
                && let Some(next) = chars.next()
            {
                out.push(next);
            } else {
                out.push(c);
            }
        }
        out
    } else {
        trimmed.to_owned()
    }
}
