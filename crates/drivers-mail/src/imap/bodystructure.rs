//! Pure-Rust S-expression parser converting IMAP `BODYSTRUCTURE` responses into
//! [`mime_context::mime_plan::BodyStructureNode`] trees for selective `MimePlan` fetching.

use mime_context::mime_plan::BodyStructureNode;

/// Parsed S-expression token tree from an IMAP `BODYSTRUCTURE` payload.
#[derive(Debug, Clone, PartialEq, Eq)]
enum SExpr {
    Atom(String),
    Quoted(String),
    Nil,
    List(Vec<SExpr>),
}

/// Parses an IMAP `BODYSTRUCTURE` S-expression (e.g. `((...)(...) "ALTERNATIVE")`)
/// into a [`BodyStructureNode`] compatible with `mime_context::mime_plan::MimePlan`.
#[must_use]
pub fn parse_bodystructure(input: &str) -> Option<BodyStructureNode> {
    let trimmed = input.trim();
    let (expr, _) = parse_sexpr(trimmed, 0, 0)?;
    build_node(&expr, "", 0)
}

/// Maximum S-expression nesting depth to guard against malicious deeply nested messages.
const MAX_SEXPR_DEPTH: usize = 64;

fn parse_sexpr(input: &str, mut pos: usize, depth: usize) -> Option<(SExpr, usize)> {
    if depth > MAX_SEXPR_DEPTH {
        return None;
    }
    pos = skip_ws(input, pos);
    let bytes = input.as_bytes();
    let &ch = bytes.get(pos)?;

    match ch {
        b'(' => {
            pos += 1;
            let mut items = Vec::new();
            loop {
                pos = skip_ws(input, pos);
                let &next = bytes.get(pos)?;
                if next == b')' {
                    return Some((SExpr::List(items), pos + 1));
                }
                let (item, new_pos) = parse_sexpr(input, pos, depth + 1)?;
                items.push(item);
                pos = new_pos;
            }
        }
        b'"' => {
            pos += 1;
            let mut out = String::new();
            while pos < bytes.len() {
                let b = bytes[pos];
                if b == b'\\' && pos + 1 < bytes.len() {
                    if let Some(escaped_ch) = input[pos + 1..].chars().next() {
                        out.push(escaped_ch);
                        pos += 1 + escaped_ch.len_utf8();
                        continue;
                    }
                    break;
                }
                if b == b'"' {
                    return Some((SExpr::Quoted(out), pos + 1));
                }
                if let Some(ch_str) = input[pos..].chars().next() {
                    out.push(ch_str);
                    pos += ch_str.len_utf8();
                } else {
                    break;
                }
            }
            None
        }
        _ => {
            let start = pos;
            while pos < bytes.len()
                && !bytes[pos].is_ascii_whitespace()
                && bytes[pos] != b'('
                && bytes[pos] != b')'
            {
                pos += 1;
            }
            let token = &input[start..pos];
            if token.eq_ignore_ascii_case("NIL") {
                Some((SExpr::Nil, pos))
            } else {
                Some((SExpr::Atom(token.to_owned()), pos))
            }
        }
    }
}

fn skip_ws(input: &str, mut pos: usize) -> usize {
    let bytes = input.as_bytes();
    while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
        pos += 1;
    }
    pos
}

fn build_node(expr: &SExpr, section_id: &str, depth: usize) -> Option<BodyStructureNode> {
    if depth > MAX_SEXPR_DEPTH {
        return None;
    }
    let SExpr::List(items) = expr else {
        return None;
    };
    if items.is_empty() {
        return None;
    }

    // Multipart body structure starts with one or more nested parenthesized part lists,
    // immediately followed by the multipart subtype string (e.g. `"MIXED"`, `"ALTERNATIVE"`).
    if matches!(items.first(), Some(SExpr::List(_))) {
        let mut child_exprs = Vec::new();
        let mut idx = 0usize;
        while let Some(item @ SExpr::List(_)) = items.get(idx) {
            child_exprs.push(item);
            idx += 1;
        }
        let subtype = items
            .get(idx)
            .and_then(sexpr_as_str)
            .unwrap_or("mixed")
            .to_ascii_lowercase();

        let mut children = Vec::with_capacity(child_exprs.len());
        let mut total_size = 0u64;
        for (i, child_expr) in child_exprs.into_iter().enumerate() {
            let child_sec = if section_id.is_empty() {
                (i + 1).to_string()
            } else {
                format!("{section_id}.{}", i + 1)
            };
            if let Some(child_node) = build_node(child_expr, &child_sec, depth + 1) {
                total_size = total_size.saturating_add(child_node.size_bytes);
                children.push(child_node);
            }
        }

        return Some(BodyStructureNode {
            section_id: section_id.to_owned(),
            mime_type: format!("multipart/{subtype}"),
            disposition: None,
            content_id: None,
            filename: None,
            size_bytes: total_size,
            children,
        });
    }

    // Single-part body structure per RFC 3501/9051:
    // (type subtype params id description encoding octets [lines/envelope...] [md5 disposition ...])
    let media_type = items.first().and_then(sexpr_as_str)?.to_ascii_lowercase();
    let media_subtype = items.get(1).and_then(sexpr_as_str)?.to_ascii_lowercase();
    let mime_type = format!("{media_type}/{media_subtype}");
    let params = items.get(2).map(parse_kv_params).unwrap_or_default();
    let content_id = items.get(3).and_then(sexpr_as_str).map(ToOwned::to_owned);
    let size_bytes = items
        .get(6)
        .and_then(sexpr_as_str)
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);

    // Extension data offset depends on media type:
    // - text/* has an extra `body-fld-lines` at index 7 -> md5 at 8, disposition at 9
    // - message/rfc822 has envelope(7), body(8), lines(9) -> md5 at 10, disposition at 11
    // - other basic parts -> md5 at 7, disposition at 8
    let disp_index = if media_type == "text" {
        9
    } else if mime_type == "message/rfc822" || mime_type == "message/global" {
        11
    } else {
        8
    };

    let (disposition, disp_filename) = items
        .get(disp_index)
        .map(parse_disposition)
        .unwrap_or((None, None));
    let filename = disp_filename.or_else(|| find_param(&params, "name"));

    Some(BodyStructureNode {
        section_id: section_id.to_owned(),
        mime_type,
        disposition,
        content_id,
        filename,
        size_bytes,
        children: Vec::new(),
    })
}

fn sexpr_as_str(expr: &SExpr) -> Option<&str> {
    match expr {
        SExpr::Atom(s) | SExpr::Quoted(s) => Some(s.as_str()),
        SExpr::Nil | SExpr::List(_) => None,
    }
}

fn parse_kv_params(expr: &SExpr) -> Vec<(String, String)> {
    let SExpr::List(items) = expr else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut i = 0usize;
    while i + 1 < items.len() {
        if let (Some(k), Some(v)) = (sexpr_as_str(&items[i]), sexpr_as_str(&items[i + 1])) {
            out.push((k.to_ascii_lowercase(), v.to_owned()));
        }
        i += 2;
    }
    out
}

fn parse_disposition(expr: &SExpr) -> (Option<String>, Option<String>) {
    let SExpr::List(items) = expr else {
        return (None, None);
    };
    let disp = items
        .first()
        .and_then(sexpr_as_str)
        .map(|s| s.to_ascii_lowercase());
    let params = items.get(1).map(parse_kv_params).unwrap_or_default();
    let filename = find_param(&params, "filename").or_else(|| find_param(&params, "filename*"));
    (disp, filename)
}

fn find_param(params: &[(String, String)], key: &str) -> Option<String> {
    params
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, v)| v.clone())
}
