//! RFC 5322 `.eml` header & multipart MIME text extraction for attachment indexing.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;

use crate::text_extract::{
    MAX_EML_PARTS, MAX_NESTING_DEPTH, decode_utf_text, strip_markup_bounded,
};

/// Extracts headers (`Subject`, `From`, `To`, `Cc`, `Date`) and decoded text/HTML bodies
/// from an RFC 5322 `.eml` payload (supporting single-part and multipart MIME recursively).
pub(crate) fn extract_eml_text(bytes: &[u8], max_out: usize) -> String {
    let decoded = decode_utf_text(bytes);
    let mut out = String::new();
    let mut parts_seen = 0usize;
    extract_eml_str(&decoded, 0, max_out, &mut parts_seen, &mut out);
    out
}

fn extract_eml_str(
    text: &str,
    depth: usize,
    max_out: usize,
    parts_seen: &mut usize,
    out: &mut String,
) {
    if depth > MAX_NESTING_DEPTH || out.len() >= max_out || *parts_seen >= MAX_EML_PARTS {
        return;
    }
    *parts_seen += 1;
    let (header_block, body_block) = split_rfc5322_headers_and_body(text);

    let mut content_type = String::new();
    let mut transfer_encoding = String::new();

    for (name, value) in parse_unfolded_headers(header_block) {
        if out.len() >= max_out {
            return;
        }
        match name.to_ascii_lowercase().as_str() {
            "subject" | "from" | "to" | "cc" | "date" => {
                out.push_str(&name);
                out.push_str(": ");
                out.push_str(&value);
                out.push('\n');
            }
            "content-type" => content_type = value,
            "content-transfer-encoding" => transfer_encoding = value.to_ascii_lowercase(),
            _ => {}
        }
    }

    if let Some(boundary) = extract_mime_boundary(&content_type) {
        let marker = format!("--{boundary}");
        for part in body_block.split(&marker).skip(1) {
            if part.starts_with("--") || out.len() >= max_out || *parts_seen >= MAX_EML_PARTS {
                break;
            }
            let part_trimmed = part.trim_start_matches(['\r', '\n']);
            if part_trimmed.is_empty() {
                continue;
            }
            let before = out.len();
            extract_eml_str(part_trimmed, depth + 1, max_out, parts_seen, out);
            if out.len() > before {
                out.push('\n');
            }
        }
        return;
    }

    let decoded_body = decode_transfer_encoding(body_block, &transfer_encoding);
    let lower_ct = content_type.to_ascii_lowercase();
    if lower_ct.contains("text/html") {
        let remaining = max_out.saturating_sub(out.len());
        out.push_str(&strip_markup_bounded(&decoded_body, true, remaining));
    } else if lower_ct.is_empty()
        || lower_ct.contains("text/")
        || lower_ct.contains("message/rfc822")
    {
        out.push_str(&decoded_body);
    }
}

fn split_rfc5322_headers_and_body(raw: &str) -> (&str, &str) {
    let (header_end, sep_len) = core_model::find_rfc5322_header_body_split(raw.as_bytes());
    (&raw[..header_end], &raw[header_end + sep_len..])
}

fn parse_unfolded_headers(block: &str) -> Vec<(String, String)> {
    let mut headers: Vec<(String, String)> = Vec::new();
    for line in block.lines() {
        let line = line.trim_end_matches('\r');
        if (line.starts_with(' ') || line.starts_with('\t'))
            && let Some((_, val)) = headers.last_mut()
        {
            val.push(' ');
            val.push_str(line.trim());
        } else if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_owned(), value.trim().to_owned()));
        }
    }
    headers
}

fn extract_mime_boundary(content_type: &str) -> Option<String> {
    let lower = content_type.to_ascii_lowercase();
    if !lower.contains("multipart/") {
        return None;
    }
    for param in content_type.split(';').skip(1) {
        let trimmed = param.trim();
        if let Some((k, v)) = trimmed.split_once('=')
            && k.trim().eq_ignore_ascii_case("boundary")
        {
            let clean = v.trim().trim_matches('"').to_owned();
            if !clean.is_empty() {
                return Some(clean);
            }
        }
    }
    None
}

fn decode_transfer_encoding(body: &str, encoding: &str) -> String {
    match encoding.trim() {
        "base64" => {
            let compact: String = body.chars().filter(|c| !c.is_ascii_whitespace()).collect();
            BASE64_STANDARD
                .decode(compact.as_bytes())
                .map(|raw| decode_utf_text(&raw))
                .unwrap_or_else(|_| body.to_owned())
        }
        "quoted-printable" => decode_quoted_printable(body),
        _ => body.to_owned(),
    }
}

fn decode_quoted_printable(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'=' {
            if i + 2 < bytes.len() && bytes[i + 1] == b'\r' && bytes[i + 2] == b'\n' {
                i += 3;
                continue;
            }
            if i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                i += 2;
                continue;
            }
            if i + 2 < bytes.len()
                && let (Some(hi), Some(lo)) = (
                    core_model::hex_nibble(bytes[i + 1]),
                    core_model::hex_nibble(bytes[i + 2]),
                )
            {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_handles_lf_headers_with_crlf_in_body_mixed_and_leading_blank_line() {
        let lf_with_crlf_body = "Subject: Alpha\nFrom: a@example.com\n\nLine 1\r\n\r\nLine 2";
        let (h, b) = split_rfc5322_headers_and_body(lf_with_crlf_body);
        assert_eq!(h, "Subject: Alpha\nFrom: a@example.com");
        assert_eq!(b, "Line 1\r\n\r\nLine 2");

        let mixed = "Subject: Mixed\r\n\nBody text";
        let (h, b) = split_rfc5322_headers_and_body(mixed);
        assert_eq!(h, "Subject: Mixed");
        assert_eq!(b, "Body text");

        let leading_blank = "\r\nBody without headers";
        let (h, b) = split_rfc5322_headers_and_body(leading_blank);
        assert_eq!(h, "");
        assert_eq!(b, "Body without headers");

        let extracted = extract_eml_text(lf_with_crlf_body.as_bytes(), 4096);
        assert!(extracted.contains("Subject: Alpha\n"));
        assert!(extracted.contains("Line 1\r\n\r\nLine 2"));
    }
}
