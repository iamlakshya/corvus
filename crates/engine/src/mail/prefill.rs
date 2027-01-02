//! Drafts that start from an existing message: replies with the right recipients and quoted text,
//! and forwards that carry the original files.

use std::fmt::Write as _;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use core_model::{AttachmentMeta, CorvusError, Draft, EmailAddress, Message, MessageId};
use mime_context::dom_scrub::escape_html;
use mime_context::outbound::{is_safe_mime_type, normalize_reply_subject};
use mime_context::sanitize_header_value;

use crate::mail::attachments::require_attachments_fit;
use crate::mail::{AttachmentFile, DraftInput, MessageContent, NewAttachment, ScopedMail};

/// Most image data put into the quoted HTML of one draft. Larger images are attached as files
/// when forwarding, and left out of replies.
const MAX_EMBEDDED_IMAGE_BYTES: u64 = 1024 * 1024;

const EMBEDDABLE_IMAGES: [&str; 4] = ["image/png", "image/jpeg", "image/gif", "image/webp"];

/// How a draft made by [`ScopedMail::draft_from_message`] relates to its message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DraftKind {
    Reply,
    ReplyAll,
    Forward,
}

/// The introduction above quoted text, as plain text and as HTML.
struct Intro {
    text: String,
    html: String,
}

impl ScopedMail {
    /// Creates a draft that answers or forwards a message, for the user to finish and send.
    pub async fn draft_from_message(
        &self,
        message_id: MessageId,
        kind: DraftKind,
    ) -> Result<Draft, CorvusError> {
        let message = self.get_message(message_id).await?;
        let mut content = self.content_of(&message).await?;
        let mut files = std::mem::take(&mut content.attachments);
        if let Some(html) = &mut content.html {
            self.embed_images(html, &mut files).await?;
        }

        if kind == DraftKind::Forward {
            require_attachments_fit(files.iter().map(|file| file.size_bytes).sum())?;
            let draft = self.create_draft(forward(&message, &content)).await?;
            for file in files {
                let file = self.load_attachment(file).await?;
                self.store_draft_attachment(draft.id, sendable(file))
                    .await?;
            }
            return Ok(draft);
        }

        let (to, cc) = self
            .reply_recipients(&message, kind == DraftKind::ReplyAll)
            .await?;
        self.create_draft(DraftInput {
            to,
            cc,
            ..reply(&message, &content)
        })
        .await
    }

    /// Puts the images that `html` shows into it, and takes them out of `files`.
    async fn embed_images(
        &self,
        html: &mut String,
        files: &mut Vec<AttachmentMeta>,
    ) -> Result<(), CorvusError> {
        let mut embedded_bytes = 0;
        let mut rest = Vec::with_capacity(files.len());
        for file in files.drain(..) {
            // The quotes keep `cid:logo` from matching inside `cid:logo2`.
            let reference = file.content_id.as_deref().map(|id| {
                let id = id.trim_matches(['<', '>']);
                format!("\"cid:{id}\"")
            });
            let Some(reference) = reference.filter(|reference| {
                // The sender chose this type, so only known ones may go into the HTML.
                EMBEDDABLE_IMAGES.contains(&file.mime_type.as_str())
                    && html.contains(reference.as_str())
                    && embedded_bytes + file.size_bytes <= MAX_EMBEDDED_IMAGE_BYTES
            }) else {
                rest.push(file);
                continue;
            };
            embedded_bytes += file.size_bytes;
            let AttachmentFile { meta, data } = self.load_attachment(file).await?;
            let url = format!(
                "\"data:{};base64,{}\"",
                meta.mime_type,
                STANDARD.encode(data)
            );
            *html = html.replace(&reference, &url);
        }
        *files = rest;
        Ok(())
    }
}

/// Prepares a received file for sending. Its sender chose the name and type, and may have broken
/// the rules for either.
fn sendable(file: AttachmentFile) -> NewAttachment {
    let AttachmentFile { meta, data } = file;
    let filename = sanitize_header_value(meta.filename.as_deref().unwrap_or_default());
    let filename = filename.trim();
    NewAttachment {
        filename: if filename.is_empty() {
            meta.id.to_string()
        } else {
            filename.to_owned()
        },
        mime_type: if is_safe_mime_type(&meta.mime_type) {
            meta.mime_type
        } else {
            "application/octet-stream".to_owned()
        },
        data,
    }
}

fn reply(message: &Message, content: &MessageContent) -> DraftInput {
    let line = format!(
        "On {}, {} wrote:",
        sent_time(message),
        address_list(&message.from)
    );
    let quoted = content.text.lines().fold(String::new(), |mut out, text| {
        let _ = write!(out, "\n> {text}");
        out
    });
    DraftInput {
        thread_id: Some(message.thread_id),
        in_reply_to_message_id: Some(message.id),
        subject: normalize_reply_subject(message.subject.as_deref().unwrap_or_default()),
        body_markdown: format!("\n\n{line}{quoted}"),
        body_html: content.html.as_ref().map(|html| {
            format!(
                "<br><br><div>{}</div><blockquote>{html}</blockquote>",
                escape_html(&line)
            )
        }),
        ..DraftInput::default()
    }
}

fn forward(message: &Message, content: &MessageContent) -> DraftInput {
    let intro = forward_intro(message);
    let subject = sanitize_header_value(message.subject.as_deref().unwrap_or_default());
    let subject = subject.trim();
    let is_forward = subject.to_ascii_lowercase().starts_with("fwd:");
    DraftInput {
        subject: if is_forward {
            subject.to_owned()
        } else {
            format!("Fwd: {subject}")
        },
        body_markdown: format!("\n\n{}\n{}", intro.text, content.text),
        body_html: content
            .html
            .as_ref()
            .map(|html| format!("<br><br><div>{}</div><br>{html}", intro.html)),
        ..DraftInput::default()
    }
}

fn forward_intro(message: &Message) -> Intro {
    let fields = [
        ("From", address_list(&message.from)),
        ("Date", sent_time(message)),
        ("Subject", message.subject.clone().unwrap_or_default()),
        ("To", address_list(&message.to)),
        ("Cc", address_list(&message.cc)),
    ];
    let heading = "---------- Forwarded message ----------";
    let mut intro = Intro {
        text: format!("{heading}\n"),
        html: heading.to_owned(),
    };
    for (name, value) in fields.iter().filter(|(_, value)| !value.is_empty()) {
        let _ = writeln!(intro.text, "{name}: {value}");
        let _ = write!(intro.html, "<br>{name}: {}", escape_html(value));
    }
    intro
}

fn sent_time(message: &Message) -> String {
    message
        .sent_at
        .unwrap_or(message.received_at)
        .format("%a, %-d %b %Y at %H:%M UTC")
        .to_string()
}

fn address_list(addresses: &[EmailAddress]) -> String {
    addresses
        .iter()
        .map(|a| match a.name.as_deref().map(str::trim) {
            Some(name) if !name.is_empty() => format!("{name} <{}>", a.address),
            _ => a.address.clone(),
        })
        .collect::<Vec<_>>()
        .join(", ")
}
