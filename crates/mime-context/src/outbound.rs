//! RFC 5322 / MIME outbound composer enforcing 4-rule reply threading,
//! `X-Corvus-Submission-Id`, `data:image/*` -> `multipart/related` `cid:` extraction,
//! dual iMIP calendar invites, `Bcc` header stripping, non-human `Auto-Submitted`
//! stamping, and `Importance` + `X-Priority` headers.

use base64::Engine as _;
use chrono::Utc;
use mail_builder::MessageBuilder;
use mail_builder::headers::address::Address;
use mail_builder::headers::content_type::ContentType;
use mail_builder::headers::message_id::MessageId;
use mail_builder::headers::text::Text;
use mail_builder::mime::MimePart;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::flowed::encode_flowed;
use crate::inbound::EmailAddress;
use crate::signals::Importance;
use crate::{MimeContextError, find_ascii_ci, hex_encode, strip_prefix_ascii_ci};

/// Maximum number of Message-IDs retained in the `References` header (`[root, ..last19]`).
pub const MAX_REFERENCES_LEN: usize = 20;

/// Origin actor initiating the outbound message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActorType {
    #[default]
    Human,
    Automation,
    AiAgent,
}

/// Parent message metadata required to enforce all 4 RFC 5322 / Gmail reply-threading invariants.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplyContext {
    /// Parent's RFC 5322 `Message-ID` header value (e.g. `<abc@example.com>`).
    pub parent_message_id: String,
    /// Parent's existing `References` chain (oldest first).
    pub parent_references: Vec<String>,
    /// Parent's raw `Subject` header.
    pub parent_subject: String,
    /// Optional provider native `threadId` coordinate to pass alongside MIME.
    pub thread_id: Option<String>,
}

/// Outbound file attachment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboundAttachment {
    pub filename: String,
    pub mime_type: String,
    pub bytes: Vec<u8>,
}

/// Dual iMIP calendar invite payload (`text/calendar; method=...` + `invite.ics`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboundCalendarInvite {
    /// iMIP method (`REQUEST`, `REPLY`, `CANCEL`, etc.).
    pub method: String,
    /// Raw iCalendar (`BEGIN:VCALENDAR...END:VCALENDAR`) text.
    pub ics_content: String,
    /// Attachment filename (defaults to `invite.ics`).
    pub filename: Option<String>,
}

/// Input specification for building an outbound RFC 5322 MIME message.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutboundMessageRequest {
    pub from: EmailAddress,
    pub to: Vec<EmailAddress>,
    pub cc: Vec<EmailAddress>,
    pub bcc: Vec<EmailAddress>,
    pub reply_to: Vec<EmailAddress>,
    pub subject: String,
    pub text_body: Option<String>,
    pub html_body: Option<String>,
    pub attachments: Vec<OutboundAttachment>,
    pub calendar_invite: Option<OutboundCalendarInvite>,
    pub reply_context: Option<ReplyContext>,
    pub submission_id: Option<String>,
    pub message_id: Option<String>,
    pub actor_type: ActorType,
    pub importance: Importance,
    pub use_format_flowed: bool,
    /// When `true`, omits `Bcc` headers from the serialized wire MIME bytes (SMTP safe).
    pub strip_bcc_from_wire: bool,
}

/// Built outbound RFC 5322 MIME payload plus threading metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuiltOutboundMime {
    pub raw_mime: Vec<u8>,
    pub message_id: String,
    pub subject: String,
    pub in_reply_to: Option<String>,
    pub references: Vec<String>,
    pub thread_id: Option<String>,
    pub extracted_inline_cids: Vec<String>,
}

/// Normalize a reply subject by collapsing header line breaks, stripping redundant
/// `Re:` / `Fwd:` / localized reply prefixes, and prepending a single `Re: `.
#[must_use]
pub fn normalize_reply_subject(subject: &str) -> String {
    let collapsed = subject.replace(['\r', '\n', '\0'], " ");
    let mut s = collapsed.trim();
    loop {
        let lower = s.to_ascii_lowercase();
        let next = if let Some(rest) = strip_reply_prefix(s, &lower) {
            rest.trim_start()
        } else {
            break;
        };
        if next.len() == s.len() {
            break;
        }
        s = next;
    }

    if s.is_empty() {
        "Re:".to_string()
    } else {
        format!("Re: {s}")
    }
}

fn strip_reply_prefix<'a>(orig: &'a str, lower: &str) -> Option<&'a str> {
    for prefix in ["re:", "fwd:", "fw:", "aw:", "sv:", "antw:", "antwort:"] {
        if lower.starts_with(prefix) {
            return Some(&orig[prefix.len()..]);
        }
    }
    // Match `Re[2]:` / `Re(3):`
    if (lower.starts_with("re[") || lower.starts_with("re("))
        && let Some(colon) = orig.find(':')
        && colon <= 8
    {
        return Some(&orig[colon + 1..]);
    }
    None
}

/// Build the middle-truncated RFC 5322 `References` list (`[root, ..last19]`) by
/// appending `parent_message_id` and capping total entries at `MAX_REFERENCES_LEN` (20).
#[must_use]
pub fn build_references_chain(
    parent_references: &[String],
    parent_message_id: &str,
) -> Vec<String> {
    let mut chain: Vec<String> = Vec::with_capacity(parent_references.len() + 1);

    for raw in parent_references {
        let cleaned = strip_angle_brackets(raw);
        if !cleaned.is_empty() && !chain.iter().any(|x| x == cleaned) {
            chain.push(cleaned.to_string());
        }
    }

    let parent_clean = strip_angle_brackets(parent_message_id);
    if !parent_clean.is_empty() {
        // Ensure parent is always the final entry in `References`.
        chain.retain(|x| x != parent_clean);
        chain.push(parent_clean.to_string());
    }

    if chain.len() > MAX_REFERENCES_LEN {
        let root = chain[0].clone();
        let tail_start = chain.len() - (MAX_REFERENCES_LEN - 1);
        let mut truncated = Vec::with_capacity(MAX_REFERENCES_LEN);
        truncated.push(root);
        truncated.extend_from_slice(&chain[tail_start..]);
        return truncated;
    }

    chain
}

/// Strip all top-level `Bcc:` header lines (including folded continuation lines) from raw MIME.
#[must_use]
pub fn strip_bcc_headers(raw_mime: &[u8]) -> Vec<u8> {
    let (header_end, sep_len) = find_header_body_split(raw_mime);
    let header_bytes = &raw_mime[..header_end];
    let body_bytes = &raw_mime[header_end + sep_len..];

    let header_str = String::from_utf8_lossy(header_bytes);
    let line_ending = if header_str.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };

    let mut kept_lines: Vec<&str> = Vec::new();
    let mut skipping_bcc = false;

    for line in header_str.split(line_ending) {
        if line.starts_with(' ') || line.starts_with('\t') {
            if !skipping_bcc {
                kept_lines.push(line);
            }
            continue;
        }
        if strip_prefix_ascii_ci(line, "bcc:").is_some() {
            skipping_bcc = true;
            continue;
        }
        skipping_bcc = false;
        kept_lines.push(line);
    }

    let mut out = Vec::with_capacity(raw_mime.len());
    out.extend_from_slice(kept_lines.join(line_ending).as_bytes());
    if sep_len > 0 {
        out.extend_from_slice(&raw_mime[header_end..header_end + sep_len]);
        out.extend_from_slice(body_bytes);
    }
    out
}

/// Compose an RFC 5322 / MIME outbound message using `mail-builder`.
pub fn build_outbound_mime(
    req: &OutboundMessageRequest,
) -> Result<BuiltOutboundMime, MimeContextError> {
    validate_outbound_request(req)?;

    let mut builder = MessageBuilder::new();
    builder = builder.from(to_builder_address(&req.from));
    if !req.to.is_empty() {
        builder = builder.to(to_builder_address_list(&req.to));
    }
    if !req.cc.is_empty() {
        builder = builder.cc(to_builder_address_list(&req.cc));
    }
    if !req.bcc.is_empty() && !req.strip_bcc_from_wire {
        builder = builder.bcc(to_builder_address_list(&req.bcc));
    }
    if !req.reply_to.is_empty() {
        builder = builder.reply_to(to_builder_address_list(&req.reply_to));
    }

    // Message-ID and Date
    let domain = req
        .from
        .address
        .trim()
        .rsplit_once('@')
        .map(|(_, d)| d)
        .unwrap_or("corvus.local");
    let bare_msg_id = match req.message_id.as_deref() {
        Some(raw) if !raw.trim().is_empty() => validate_message_id("message_id", raw)?,
        _ => generate_message_id(domain),
    };
    builder = builder.message_id(bare_msg_id.clone());
    builder = builder.date(Utc::now().timestamp());

    // Enforce 4-rule reply threading invariants when replying.
    let (final_subject, in_reply_to, references, thread_id) =
        if let Some(reply) = &req.reply_context {
            let parent_id =
                validate_message_id("reply_context.parent_message_id", &reply.parent_message_id)?;
            let refs = build_references_chain(&reply.parent_references, &parent_id);
            let subj = if req.subject.trim().is_empty() {
                normalize_reply_subject(&reply.parent_subject)
            } else {
                normalize_reply_subject(&req.subject)
            };

            builder = builder.in_reply_to(MessageId::new(parent_id.clone()));
            builder = builder.references(MessageId::new_list(refs.iter().cloned()));

            (
                subj,
                Some(format!("<{parent_id}>")),
                refs,
                reply.thread_id.clone(),
            )
        } else {
            (req.subject.clone(), None, Vec::new(), None)
        };

    builder = builder.subject(final_subject.clone());

    // X-Corvus-Submission-Id
    if let Some(sub_id) = &req.submission_id {
        builder = builder.header("X-Corvus-Submission-Id", Text::new(sub_id.clone()));
    }

    // Automatic `Auto-Submitted` + `X-Auto-Response-Suppress` for non-human actors.
    if req.actor_type != ActorType::Human {
        let auto_val = if req.reply_context.is_some() {
            "auto-replied"
        } else {
            "auto-generated"
        };
        builder = builder.header("Auto-Submitted", Text::new(auto_val));
        builder = builder.header("X-Auto-Response-Suppress", Text::new("All"));
    }

    // Importance + X-Priority headers.
    match req.importance {
        Importance::High => {
            builder = builder.header("Importance", Text::new("high"));
            builder = builder.header("X-Priority", Text::new("1 (Highest)"));
        }
        Importance::Low => {
            builder = builder.header("Importance", Text::new("low"));
            builder = builder.header("X-Priority", Text::new("5 (Lowest)"));
        }
        Importance::Normal => {}
    }

    // Extract inline `data:image/*;base64,...` images from HTML into `multipart/related` `cid:`.
    let (rewritten_html, inline_images) = match &req.html_body {
        Some(html) => {
            let (new_html, imgs) = extract_data_uri_images(html);
            (Some(new_html), imgs)
        }
        None => (None, Vec::new()),
    };
    let extracted_inline_cids: Vec<String> = inline_images.iter().map(|i| i.cid.clone()).collect();

    // Assemble MIME body structure (`multipart/mixed` -> `multipart/alternative` -> `multipart/related`).
    let root_body = assemble_body_tree(
        req.text_body.as_deref(),
        rewritten_html.as_deref(),
        req.use_format_flowed,
        &inline_images,
        req.calendar_invite.as_ref(),
        &req.attachments,
    );
    builder = builder.body(root_body);

    let mut raw_mime = builder
        .write_to_vec()
        .map_err(|e| MimeContextError::Compose(format!("MIME serialization failed: {e}")))?;

    if req.strip_bcc_from_wire {
        raw_mime = strip_bcc_headers(&raw_mime);
    }

    Ok(BuiltOutboundMime {
        raw_mime,
        message_id: format!("<{bare_msg_id}>"),
        subject: final_subject,
        in_reply_to,
        references,
        thread_id,
        extracted_inline_cids,
    })
}

struct ExtractedInlineImage {
    cid: String,
    mime_type: String,
    bytes: Vec<u8>,
}

fn assemble_body_tree<'x>(
    text_body: Option<&str>,
    html_body: Option<&str>,
    use_format_flowed: bool,
    inline_images: &[ExtractedInlineImage],
    calendar_invite: Option<&OutboundCalendarInvite>,
    attachments: &[OutboundAttachment],
) -> MimePart<'x> {
    let mut alt_parts: Vec<MimePart<'x>> = Vec::new();

    if let Some(txt) = text_body {
        let (body_str, ct) = if use_format_flowed {
            let flowed = encode_flowed(txt);
            let ct = ContentType::new("text/plain")
                .attribute("charset", "utf-8")
                .attribute("format", "flowed")
                .attribute("delsp", "no");
            (flowed, ct)
        } else {
            let ct = ContentType::new("text/plain").attribute("charset", "utf-8");
            (txt.to_string(), ct)
        };
        alt_parts.push(MimePart::new(ct, body_str));
    }

    if let Some(html) = html_body {
        let html_part = MimePart::new(
            ContentType::new("text/html").attribute("charset", "utf-8"),
            html.to_string(),
        );
        if inline_images.is_empty() {
            alt_parts.push(html_part);
        } else {
            let mut rel_parts = Vec::with_capacity(1 + inline_images.len());
            rel_parts.push(html_part);
            for img in inline_images {
                rel_parts.push(
                    MimePart::new(img.mime_type.clone(), img.bytes.clone())
                        .inline()
                        .cid(img.cid.clone()),
                );
            }
            alt_parts.push(MimePart::new("multipart/related", rel_parts));
        }
    }

    // Dual iMIP part 1: inline `text/calendar; method=...` inside `multipart/alternative`.
    if let Some(cal) = calendar_invite {
        let method = cal.method.trim().to_ascii_uppercase();
        let cal_ct = ContentType::new("text/calendar")
            .attribute("charset", "utf-8")
            .attribute("method", method);
        alt_parts.push(MimePart::new(cal_ct, cal.ics_content.clone()));
    }

    let primary_body = match alt_parts.len() {
        0 => MimePart::new("text/plain", String::new()),
        1 => alt_parts.remove(0),
        _ => MimePart::new("multipart/alternative", alt_parts),
    };

    let has_cal_attachment = calendar_invite.is_some();
    if attachments.is_empty() && !has_cal_attachment {
        return primary_body;
    }

    let mut mixed_parts =
        Vec::with_capacity(1 + attachments.len() + usize::from(has_cal_attachment));
    mixed_parts.push(primary_body);

    // Dual iMIP part 2: downloadable `invite.ics` attachment in `multipart/mixed`.
    if let Some(cal) = calendar_invite {
        let fname = cal
            .filename
            .clone()
            .unwrap_or_else(|| "invite.ics".to_string());
        let att_ct = ContentType::new("application/ics").attribute("name", fname.clone());
        mixed_parts
            .push(MimePart::new(att_ct, cal.ics_content.as_bytes().to_vec()).attachment(fname));
    }

    for att in attachments {
        mixed_parts.push(
            MimePart::new(att.mime_type.clone(), att.bytes.clone())
                .attachment(att.filename.clone()),
        );
    }

    MimePart::new("multipart/mixed", mixed_parts)
}

/// Extract `data:image/*;base64,...` URLs in HTML `src` attributes, replacing them with
/// `cid:...` references and returning the decoded binary payloads.
fn extract_data_uri_images(html: &str) -> (String, Vec<ExtractedInlineImage>) {
    let mut out = String::with_capacity(html.len());
    let mut images = Vec::new();
    let mut rest = html;
    let mut counter = 0usize;

    while let Some(pos) = find_ascii_ci(rest, "data:image/") {
        out.push_str(&rest[..pos]);
        let after = &rest[pos..];

        // Find end of attribute value (quote, whitespace, or `>`).
        let end = after
            .find(['"', '\'', ' ', '\t', '\r', '\n', '>'])
            .unwrap_or(after.len());
        let uri = &after[..end];

        if let Some((meta, b64_data)) = uri.split_once(',') {
            let meta_lower = meta.to_ascii_lowercase();
            let raw_mime = meta_lower
                .trim_start_matches("data:")
                .split(';')
                .next()
                .unwrap_or("");
            if meta_lower.ends_with(";base64") && is_safe_mime_type(raw_mime) {
                let mime_type = raw_mime.to_string();
                let compact_b64: String = b64_data
                    .chars()
                    .filter(|c| !c.is_ascii_whitespace())
                    .collect();
                if let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(&compact_b64)
                {
                    counter += 1;
                    let hash = short_sha256_hex(&decoded);
                    let cid = format!("inline-img-{counter}-{hash}@corvus.local");
                    out.push_str("cid:");
                    out.push_str(&cid);
                    images.push(ExtractedInlineImage {
                        cid,
                        mime_type,
                        bytes: decoded,
                    });
                    rest = &after[end..];
                    continue;
                }
            }
        }

        // Not a valid base64 data URI; copy verbatim.
        out.push_str(uri);
        rest = &after[end..];
    }

    out.push_str(rest);
    (out, images)
}

fn to_builder_address(addr: &EmailAddress) -> Address<'static> {
    match &addr.name {
        Some(name) if !name.is_empty() => {
            Address::new_address(Some(name.clone()), addr.address.clone())
        }
        _ => Address::new_address(None::<String>, addr.address.clone()),
    }
}

fn to_builder_address_list(list: &[EmailAddress]) -> Address<'static> {
    let items: Vec<Address<'static>> = list.iter().map(to_builder_address).collect();
    Address::new_list(items)
}

fn strip_angle_brackets(s: &str) -> &str {
    s.trim()
        .trim_start_matches('<')
        .trim_end_matches('>')
        .trim()
}

fn validate_outbound_request(req: &OutboundMessageRequest) -> Result<(), MimeContextError> {
    if req.to.is_empty() && req.cc.is_empty() && req.bcc.is_empty() {
        return Err(MimeContextError::Compose(
            "at least one recipient (to, cc, or bcc) is required".into(),
        ));
    }

    validate_email_address("from", &req.from)?;
    for (field, list) in [
        ("to", &req.to),
        ("cc", &req.cc),
        ("bcc", &req.bcc),
        ("reply_to", &req.reply_to),
    ] {
        for addr in list {
            validate_email_address(field, addr)?;
        }
    }

    reject_header_crlf("subject", &req.subject)?;
    if let Some(sub_id) = &req.submission_id {
        reject_header_crlf("submission_id", sub_id)?;
    }

    if let Some(reply) = &req.reply_context {
        reject_header_crlf("reply_context.parent_subject", &reply.parent_subject)?;
        for r in &reply.parent_references {
            validate_message_id("reply_context.parent_references", r)?;
        }
    }

    for att in &req.attachments {
        reject_header_crlf("attachment.filename", &att.filename)?;
        if !is_safe_mime_type(&att.mime_type) {
            return Err(MimeContextError::Compose(format!(
                "invalid attachment.mime_type: '{}'",
                att.mime_type
            )));
        }
    }

    if let Some(cal) = &req.calendar_invite {
        reject_header_crlf("calendar_invite.method", &cal.method)?;
        if cal.method.trim().is_empty()
            || !cal
                .method
                .trim()
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(MimeContextError::Compose(
                "calendar_invite.method must be a valid ASCII token".into(),
            ));
        }
        if let Some(fname) = &cal.filename {
            reject_header_crlf("calendar_invite.filename", fname)?;
        }
    }

    Ok(())
}

fn reject_header_crlf(field: &str, value: &str) -> Result<(), MimeContextError> {
    if value.contains(['\r', '\n', '\0']) {
        return Err(MimeContextError::Compose(format!(
            "header injection rejected in {field}: CR/LF/NUL characters are forbidden"
        )));
    }
    Ok(())
}

fn validate_email_address(field: &str, addr: &EmailAddress) -> Result<(), MimeContextError> {
    if let Some(name) = &addr.name {
        reject_header_crlf(field, name)?;
    }
    reject_header_crlf(field, &addr.address)?;
    let trimmed = addr.address.trim();
    if trimmed.is_empty()
        || !trimmed.contains('@')
        || trimmed
            .chars()
            .any(|c| c.is_ascii_whitespace() || matches!(c, '<' | '>' | ',' | ';'))
    {
        return Err(MimeContextError::Compose(format!(
            "invalid email address in {field}"
        )));
    }
    Ok(())
}

fn validate_message_id(field: &str, raw: &str) -> Result<String, MimeContextError> {
    reject_header_crlf(field, raw)?;
    let clean = strip_angle_brackets(raw);
    if clean.is_empty()
        || !clean.contains('@')
        || clean
            .chars()
            .any(|c| c.is_ascii_whitespace() || matches!(c, '<' | '>'))
    {
        return Err(MimeContextError::Compose(format!(
            "{field} must be a valid RFC 5322 Message-ID containing '@'"
        )));
    }
    Ok(clean.to_string())
}

fn is_safe_mime_type(mime_type: &str) -> bool {
    let trimmed = mime_type.trim();
    let Some((main, sub)) = trimmed.split_once('/') else {
        return false;
    };
    !main.is_empty()
        && !sub.is_empty()
        && !sub.contains('/')
        && main.bytes().all(is_mime_token_byte)
        && sub.bytes().all(is_mime_token_byte)
}

fn is_mime_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'+' | b'_')
}

fn generate_message_id(domain: &str) -> String {
    use rand::RngCore as _;
    let mut buf = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut buf);
    let ts = Utc::now().timestamp_millis();
    format!("{ts}.{}@{domain}", hex_encode(&buf))
}

fn short_sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    let digest = h.finalize();
    hex_encode(&digest[..4])
}

fn find_header_body_split(bytes: &[u8]) -> (usize, usize) {
    if let Some(pos) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
        return (pos, 4);
    }
    if let Some(pos) = bytes.windows(2).position(|w| w == b"\n\n") {
        return (pos, 2);
    }
    (bytes.len(), 0)
}
