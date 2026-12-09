//! 4-Stage HTML DOM Quote/Table Partitioner & Context Slicer.
//!
//! Coordinates `dom_scrub` (Stage 0 DoS Guard, Stage 1 MSO/Preheader Scrubber,
//! 0DIN Hidden-CSS pruning, `ammonia` HTML Sanitizer) with single-pass DOM
//! quote/table partitioning, `htmd` GFM Markdown rendering, and plain-text fallback.

use htmd::HtmlToMarkdown;
use scraper::node::{Element, Node};
use scraper::{ElementRef, Html};
use serde::{Deserialize, Serialize};

pub use crate::dom_scrub::{
    CidRewriter, MAX_HTML_BYTES, MAX_HTML_NESTING_DEPTH, exceeds_html_nesting_limit,
    sanitize_email_html, scrub_mso_and_preheaders,
};
use crate::dom_scrub::{
    escape_html, escape_html_attr, is_void_html_tag, linear_strip_html_tags,
    normalize_markdown_whitespace, should_drop_hidden_element, strip_preheader_floods,
};

/// Semantic kind of an extracted email content segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SegmentKind {
    Reply,
    InlineQuoteContext,
    TrailingQuote,
    Signature,
    Disclaimer,
}

/// Ordered conversational content segment rendered to GFM Markdown.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentSegment {
    pub kind: SegmentKind,
    pub markdown: String,
}

/// Output of the 4-stage context slicer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlicedContext {
    pub latest_markdown: String,
    pub latest_text: String,
    pub sanitized_html: Option<String>,
    pub segments: Vec<ContentSegment>,
    pub clean_fallback_used: bool,
    pub dos_fallback_used: bool,
    pub hidden_elements_dropped: usize,
}

/// Slice an email message's HTML and/or plain-text body into clean conversational context.
#[must_use]
pub fn slice_email_context(
    html: Option<&str>,
    plain_text: Option<&str>,
    cid_rewriter: &CidRewriter,
) -> SlicedContext {
    if let Some(raw_html) = html
        && !raw_html.trim().is_empty()
    {
        return slice_html_context(raw_html, plain_text, cid_rewriter);
    }

    if let Some(text) = plain_text {
        return slice_plain_text_context(text, false);
    }

    SlicedContext {
        latest_markdown: String::new(),
        latest_text: String::new(),
        sanitized_html: None,
        segments: Vec::new(),
        clean_fallback_used: false,
        dos_fallback_used: false,
        hidden_elements_dropped: 0,
    }
}

fn slice_html_context(
    raw_html: &str,
    plain_text_fallback: Option<&str>,
    cid_rewriter: &CidRewriter,
) -> SlicedContext {
    if raw_html.len() > MAX_HTML_BYTES
        || exceeds_html_nesting_limit(raw_html, MAX_HTML_NESTING_DEPTH)
    {
        let fallback_text = plain_text_fallback
            .filter(|t| !t.trim().is_empty())
            .map(ToString::to_string)
            .unwrap_or_else(|| linear_strip_html_tags(raw_html));
        return slice_plain_text_context(&fallback_text, true);
    }

    let scrubbed = scrub_mso_and_preheaders(raw_html);
    let document = Html::parse_document(&scrubbed);
    let mut state = WalkState::default();
    let root_node = document
        .root_element()
        .child_elements()
        .find(|el| el.value().name().eq_ignore_ascii_case("body"))
        .unwrap_or_else(|| document.root_element());

    collect_blocks_from_element(root_node, &mut state, false);

    let cleaned_full_html = state
        .blocks
        .iter()
        .map(|b| b.html.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    let sanitized_html = Some(sanitize_email_html(&cleaned_full_html, cid_rewriter));

    let converter = HtmlToMarkdown::new();
    let mut raw_segments: Vec<(RawBlockKind, String)> = Vec::new();
    for block in state.blocks {
        let safe_chunk = sanitize_email_html(&block.html, cid_rewriter);
        let md = converter
            .convert(&safe_chunk)
            .unwrap_or_else(|_| linear_strip_html_tags(&safe_chunk));
        let trimmed = normalize_markdown_whitespace(&md);
        if !trimmed.is_empty() {
            raw_segments.push((block.kind, trimmed));
        }
    }

    let merged = merge_adjacent_raw_segments(raw_segments);
    let mut segments = classify_segments(merged);
    segments = split_reply_signatures_and_disclaimers(segments);

    let (latest_markdown, clean_fallback_used) = compose_latest_markdown(&segments);
    let latest_text = markdown_to_plain_text(&latest_markdown);

    SlicedContext {
        latest_markdown,
        latest_text,
        sanitized_html,
        segments,
        clean_fallback_used,
        dos_fallback_used: false,
        hidden_elements_dropped: state.hidden_dropped,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RawBlockKind {
    Reply,
    Quote,
    Signature,
    Disclaimer,
}

#[derive(Debug)]
struct RawBlock {
    kind: RawBlockKind,
    html: String,
}

#[derive(Default)]
struct WalkState {
    blocks: Vec<RawBlock>,
    hidden_dropped: usize,
    reply_buf: String,
    saw_outlook_divider: bool,
}

impl WalkState {
    fn flush_reply(&mut self) {
        if !self.reply_buf.trim().is_empty() {
            self.blocks.push(RawBlock {
                kind: RawBlockKind::Reply,
                html: std::mem::take(&mut self.reply_buf),
            });
        } else {
            self.reply_buf.clear();
        }
    }
}

fn collect_blocks_from_element(el: ElementRef<'_>, state: &mut WalkState, in_quote_context: bool) {
    for child in el.children() {
        match child.value() {
            Node::Text(text) => {
                let s = text.text.as_ref();
                if !s.trim().is_empty() {
                    if state.saw_outlook_divider || in_quote_context {
                        state.blocks.push(RawBlock {
                            kind: RawBlockKind::Quote,
                            html: escape_html(s),
                        });
                    } else {
                        state.reply_buf.push_str(&escape_html(s));
                    }
                }
            }
            Node::Element(elem) => {
                let Some(child_ref) = ElementRef::wrap(child) else {
                    continue;
                };
                if should_drop_hidden_element(elem) {
                    state.hidden_dropped += 1;
                    continue;
                }

                if is_outlook_divider(elem) {
                    state.flush_reply();
                    state.saw_outlook_divider = true;
                    let rendered = render_clean_subtree(child_ref, &mut state.hidden_dropped);
                    if !rendered.trim().is_empty() {
                        state.blocks.push(RawBlock {
                            kind: RawBlockKind::Quote,
                            html: rendered,
                        });
                    }
                    continue;
                }

                if state.saw_outlook_divider {
                    let rendered = render_clean_subtree(child_ref, &mut state.hidden_dropped);
                    if !rendered.trim().is_empty() {
                        state.blocks.push(RawBlock {
                            kind: RawBlockKind::Quote,
                            html: rendered,
                        });
                    }
                    continue;
                }

                if is_signature_element(elem) {
                    state.flush_reply();
                    let rendered = render_clean_subtree(child_ref, &mut state.hidden_dropped);
                    if !rendered.trim().is_empty() {
                        state.blocks.push(RawBlock {
                            kind: RawBlockKind::Signature,
                            html: rendered,
                        });
                    }
                    continue;
                }

                if is_quote_wrapper(elem) {
                    state.flush_reply();
                    handle_quote_wrapper(child_ref, state);
                    continue;
                }

                let tag = elem.name().to_ascii_lowercase();
                if tag == "table" && is_layout_table(child_ref, elem) {
                    unwrap_layout_table_into_walk(child_ref, state, in_quote_context);
                    continue;
                }

                if matches!(
                    tag.as_str(),
                    "div" | "section" | "article" | "main" | "body"
                ) && subtree_has_quote_or_signature(child_ref)
                {
                    collect_blocks_from_element(child_ref, state, in_quote_context);
                    continue;
                }

                let rendered = render_clean_subtree(child_ref, &mut state.hidden_dropped);
                if !rendered.trim().is_empty() {
                    if in_quote_context {
                        state.blocks.push(RawBlock {
                            kind: RawBlockKind::Quote,
                            html: rendered,
                        });
                    } else {
                        state.reply_buf.push_str(&rendered);
                    }
                }
            }
            _ => {}
        }
    }
    state.flush_reply();
}

fn handle_quote_wrapper(wrapper: ElementRef<'_>, state: &mut WalkState) {
    let tag = wrapper.value().name().to_ascii_lowercase();
    let has_interleaved = tag != "blockquote" && wrapper_has_interleaved_inline_replies(wrapper);

    if !has_interleaved {
        let rendered = render_clean_subtree(wrapper, &mut state.hidden_dropped);
        if !rendered.trim().is_empty() {
            state.blocks.push(RawBlock {
                kind: RawBlockKind::Quote,
                html: rendered,
            });
        }
        return;
    }

    for child in wrapper.children() {
        match child.value() {
            Node::Text(text) if !text.text.trim().is_empty() => {
                state.blocks.push(RawBlock {
                    kind: RawBlockKind::Reply,
                    html: format!("<p>{}</p>", escape_html(text.text.trim())),
                });
            }
            Node::Element(elem) => {
                let Some(child_ref) = ElementRef::wrap(child) else {
                    continue;
                };
                if should_drop_hidden_element(elem) {
                    state.hidden_dropped += 1;
                    continue;
                }
                if is_quote_attribution(elem) {
                    continue;
                }
                let child_tag = elem.name().to_ascii_lowercase();
                let kind = if child_tag == "blockquote" || is_quote_wrapper(elem) {
                    RawBlockKind::Quote
                } else {
                    RawBlockKind::Reply
                };
                let rendered = render_clean_subtree(child_ref, &mut state.hidden_dropped);
                if !rendered.trim().is_empty() {
                    state.blocks.push(RawBlock {
                        kind,
                        html: rendered,
                    });
                }
            }
            _ => {}
        }
    }
}

fn wrapper_has_interleaved_inline_replies(wrapper: ElementRef<'_>) -> bool {
    let mut has_nested_blockquote = false;
    let mut has_unquoted_reply_child = false;

    for child in wrapper.children() {
        match child.value() {
            Node::Text(t) if !t.text.trim().is_empty() => has_unquoted_reply_child = true,
            Node::Element(elem) => {
                let Some(child_ref) = ElementRef::wrap(child) else {
                    continue;
                };
                if should_drop_hidden_element(elem) || is_quote_attribution(elem) {
                    continue;
                }
                if elem.name().eq_ignore_ascii_case("blockquote") {
                    has_nested_blockquote = true;
                } else if !elem.name().eq_ignore_ascii_case("br")
                    && !child_ref.text().collect::<String>().trim().is_empty()
                {
                    has_unquoted_reply_child = true;
                }
            }
            _ => {}
        }
    }

    has_nested_blockquote && has_unquoted_reply_child
}

fn unwrap_layout_table_into_walk(
    table: ElementRef<'_>,
    state: &mut WalkState,
    in_quote_context: bool,
) {
    for child in table.child_elements() {
        let tag = child.value().name().to_ascii_lowercase();
        if matches!(tag.as_str(), "tbody" | "thead" | "tfoot" | "tr") {
            unwrap_layout_table_into_walk(child, state, in_quote_context);
        } else if tag == "td" || tag == "th" {
            collect_blocks_from_element(child, state, in_quote_context);
        }
    }
}

fn subtree_has_quote_or_signature(el: ElementRef<'_>) -> bool {
    for child in el.child_elements() {
        let elem = child.value();
        if is_quote_wrapper(elem)
            || is_outlook_divider(elem)
            || is_signature_element(elem)
            || (elem.name().eq_ignore_ascii_case("table") && is_layout_table(child, elem))
            || subtree_has_quote_or_signature(child)
        {
            return true;
        }
    }
    false
}

fn render_clean_subtree(el: ElementRef<'_>, hidden_dropped: &mut usize) -> String {
    let elem = el.value();
    if should_drop_hidden_element(elem) {
        *hidden_dropped += 1;
        return String::new();
    }

    let tag = elem.name().to_ascii_lowercase();
    if tag == "table" && is_layout_table(el, elem) {
        return unwrap_layout_table_html(el, hidden_dropped);
    }

    if is_void_html_tag(&tag) {
        let mut out = format!("<{tag}");
        for (k, v) in elem.attrs() {
            if is_preserved_attr(&tag, k) {
                out.push_str(&format!(" {k}=\"{}\"", escape_html_attr(v)));
            }
        }
        out.push('>');
        return out;
    }

    let mut inner = String::new();
    for child in el.children() {
        match child.value() {
            Node::Text(t) => inner.push_str(&escape_html(t.text.as_ref())),
            Node::Element(_) => {
                if let Some(child_ref) = ElementRef::wrap(child) {
                    inner.push_str(&render_clean_subtree(child_ref, hidden_dropped));
                }
            }
            _ => {}
        }
    }

    let mut out = format!("<{tag}");
    for (k, v) in elem.attrs() {
        if is_preserved_attr(&tag, k) {
            out.push_str(&format!(" {k}=\"{}\"", escape_html_attr(v)));
        }
    }
    out.push('>');
    out.push_str(&inner);
    out.push_str(&format!("</{tag}>"));
    out
}

fn unwrap_layout_table_html(table: ElementRef<'_>, hidden_dropped: &mut usize) -> String {
    let mut out = String::new();
    for child in table.child_elements() {
        let tag = child.value().name().to_ascii_lowercase();
        if should_drop_hidden_element(child.value()) {
            *hidden_dropped += 1;
            continue;
        }
        if matches!(tag.as_str(), "tbody" | "thead" | "tfoot" | "tr") {
            out.push_str(&unwrap_layout_table_html(child, hidden_dropped));
        } else if tag == "td" || tag == "th" {
            let mut cell_inner = String::new();
            for gc in child.children() {
                match gc.value() {
                    Node::Text(t) => cell_inner.push_str(&escape_html(t.text.as_ref())),
                    Node::Element(_) => {
                        if let Some(gc_ref) = ElementRef::wrap(gc) {
                            cell_inner.push_str(&render_clean_subtree(gc_ref, hidden_dropped));
                        }
                    }
                    _ => {}
                }
            }
            if !cell_inner.trim().is_empty() {
                out.push_str("<div>");
                out.push_str(&cell_inner);
                out.push_str("</div>\n");
            }
        }
    }
    out
}

fn is_preserved_attr(tag: &str, attr: &str) -> bool {
    matches!(
        (tag, attr),
        ("a", "href" | "title")
            | ("img", "src" | "alt" | "title")
            | ("td" | "th", "colspan" | "rowspan")
    )
}

fn is_layout_table(table: ElementRef<'_>, elem: &Element) -> bool {
    if let Some(role) = elem.attr("role") {
        if role.eq_ignore_ascii_case("presentation") || role.eq_ignore_ascii_case("none") {
            return true;
        }
        if role.eq_ignore_ascii_case("grid") || role.eq_ignore_ascii_case("table") {
            return false;
        }
    }
    !subtree_contains_tag(table, "th") && !subtree_contains_tag(table, "caption")
}

fn subtree_contains_tag(el: ElementRef<'_>, target: &str) -> bool {
    for child in el.child_elements() {
        if child.value().name().eq_ignore_ascii_case(target) {
            return true;
        }
        if !child.value().name().eq_ignore_ascii_case("table")
            && subtree_contains_tag(child, target)
        {
            return true;
        }
    }
    false
}

fn is_quote_wrapper(elem: &Element) -> bool {
    if elem.name().eq_ignore_ascii_case("blockquote") {
        return true;
    }
    elem.attr("class").is_some_and(|classes| {
        classes.split_whitespace().any(|cls| {
            matches!(
                cls,
                "gmail_quote"
                    | "gmail_extra"
                    | "OutlookMessageHeader"
                    | "yahoo_quoted"
                    | "protonmail_quote"
                    | "moz-cite-prefix"
            )
        })
    })
}

fn is_quote_attribution(elem: &Element) -> bool {
    elem.attr("class").is_some_and(|classes| {
        classes
            .split_whitespace()
            .any(|c| c == "gmail_attr" || c == "moz-cite-prefix")
    })
}

fn is_outlook_divider(elem: &Element) -> bool {
    if let Some(id) = elem.attr("id")
        && (id.eq_ignore_ascii_case("divRplyFwdMsg") || id.eq_ignore_ascii_case("appendonsend"))
    {
        return true;
    }
    elem.attr("class").is_some_and(|c| {
        c.split_whitespace()
            .any(|cls| cls == "OutlookMessageHeader")
    })
}

fn is_signature_element(elem: &Element) -> bool {
    if let Some(id) = elem.attr("id")
        && id.eq_ignore_ascii_case("Signature")
    {
        return true;
    }
    elem.attr("class").is_some_and(|classes| {
        classes.split_whitespace().any(|c| {
            matches!(
                c,
                "gmail_signature" | "moz-signature" | "protonmail_signature_block"
            )
        })
    })
}

fn merge_adjacent_raw_segments(raw: Vec<(RawBlockKind, String)>) -> Vec<(RawBlockKind, String)> {
    let mut merged: Vec<(RawBlockKind, String)> = Vec::new();
    for (kind, text) in raw {
        if let Some((last_kind, last_text)) = merged.last_mut()
            && *last_kind == kind
        {
            last_text.push_str("\n\n");
            last_text.push_str(&text);
            continue;
        }
        merged.push((kind, text));
    }
    merged
}

fn classify_segments(merged: Vec<(RawBlockKind, String)>) -> Vec<ContentSegment> {
    let last_reply_idx = merged.iter().rposition(|(k, _)| *k == RawBlockKind::Reply);
    merged
        .into_iter()
        .enumerate()
        .map(|(idx, (kind, markdown))| {
            let seg_kind = match kind {
                RawBlockKind::Reply => SegmentKind::Reply,
                RawBlockKind::Signature => SegmentKind::Signature,
                RawBlockKind::Disclaimer => SegmentKind::Disclaimer,
                RawBlockKind::Quote => {
                    if last_reply_idx.is_some_and(|last| idx < last) {
                        SegmentKind::InlineQuoteContext
                    } else {
                        SegmentKind::TrailingQuote
                    }
                }
            };
            ContentSegment {
                kind: seg_kind,
                markdown,
            }
        })
        .collect()
}

fn split_reply_signatures_and_disclaimers(segments: Vec<ContentSegment>) -> Vec<ContentSegment> {
    let mut out = Vec::with_capacity(segments.len());
    for seg in segments {
        if seg.kind != SegmentKind::Reply {
            out.push(seg);
            continue;
        }
        let lines: Vec<&str> = seg.markdown.lines().collect();
        let sig_pos = lines.iter().position(|l| l.trim() == "--" || *l == "-- ");
        let disc_pos = lines.iter().position(|l| is_disclaimer_line(l));

        let split_at = match (sig_pos, disc_pos) {
            (Some(s), Some(d)) => Some((
                s.min(d),
                if s <= d {
                    SegmentKind::Signature
                } else {
                    SegmentKind::Disclaimer
                },
            )),
            (Some(s), None) => Some((s, SegmentKind::Signature)),
            (None, Some(d)) => Some((d, SegmentKind::Disclaimer)),
            (None, None) => None,
        };

        if let Some((idx, tail_kind)) = split_at {
            let head = lines[..idx].join("\n").trim().to_string();
            let tail = lines[idx..].join("\n").trim().to_string();
            if !head.is_empty() {
                out.push(ContentSegment {
                    kind: SegmentKind::Reply,
                    markdown: head,
                });
            }
            if !tail.is_empty() {
                out.push(ContentSegment {
                    kind: tail_kind,
                    markdown: tail,
                });
            }
        } else {
            out.push(seg);
        }
    }
    out
}

fn compose_latest_markdown(segments: &[ContentSegment]) -> (String, bool) {
    let has_reply = segments.iter().any(|s| s.kind == SegmentKind::Reply);
    if !has_reply {
        let full = segments
            .iter()
            .map(|s| s.markdown.as_str())
            .collect::<Vec<_>>()
            .join("\n\n");
        return (full, !segments.is_empty());
    }

    let mut parts = Vec::new();
    for seg in segments {
        match seg.kind {
            SegmentKind::Reply => parts.push(seg.markdown.clone()),
            SegmentKind::InlineQuoteContext => {
                let quoted = seg
                    .markdown
                    .lines()
                    .map(|l| {
                        if l.trim_start().starts_with('>') {
                            l.to_string()
                        } else {
                            format!("> {l}")
                        }
                    })
                    .collect::<Vec<_>>()
                    .join("\n");
                parts.push(quoted);
            }
            SegmentKind::TrailingQuote | SegmentKind::Signature | SegmentKind::Disclaimer => {}
        }
    }
    (parts.join("\n\n"), false)
}

/// Plain-text state-machine fallback for text-only emails and DoS-fallback HTML.
#[must_use]
pub fn slice_plain_text_context(text: &str, dos_fallback_used: bool) -> SlicedContext {
    let cleaned = strip_preheader_floods(&text.replace("\r\n", "\n"));
    let mut raw: Vec<(RawBlockKind, String)> = Vec::new();
    let mut current_kind = RawBlockKind::Reply;
    let mut buf: Vec<String> = Vec::new();
    let mut in_trailing_header_quote = false;

    for line in cleaned.lines() {
        let trimmed = line.trim();
        let next_kind = if in_trailing_header_quote {
            RawBlockKind::Quote
        } else if line == "-- " || trimmed == "--" {
            RawBlockKind::Signature
        } else if is_disclaimer_line(trimmed) {
            RawBlockKind::Disclaimer
        } else if is_plain_quote_header(trimmed) {
            in_trailing_header_quote = true;
            RawBlockKind::Quote
        } else if trimmed.starts_with('>') {
            RawBlockKind::Quote
        } else if current_kind == RawBlockKind::Signature
            || current_kind == RawBlockKind::Disclaimer
        {
            current_kind
        } else {
            RawBlockKind::Reply
        };

        if next_kind != current_kind {
            let chunk = buf.join("\n").trim().to_string();
            if !chunk.is_empty() {
                raw.push((current_kind, chunk));
            }
            buf.clear();
            current_kind = next_kind;
        }
        buf.push(line.to_string());
    }

    let tail = buf.join("\n").trim().to_string();
    if !tail.is_empty() {
        raw.push((current_kind, tail));
    }

    let segments = classify_segments(merge_adjacent_raw_segments(raw));
    let (latest_markdown, clean_fallback_used) = compose_latest_markdown(&segments);
    let latest_text = markdown_to_plain_text(&latest_markdown);

    SlicedContext {
        latest_markdown,
        latest_text,
        sanitized_html: None,
        segments,
        clean_fallback_used,
        dos_fallback_used,
        hidden_elements_dropped: 0,
    }
}

fn is_plain_quote_header(trimmed: &str) -> bool {
    let lower = trimmed.to_ascii_lowercase();
    (lower.starts_with("on ") && lower.ends_with("wrote:"))
        || lower.starts_with("-----original message-----")
        || lower.starts_with("---------- forwarded message")
        || lower.starts_with("begin forwarded message:")
        || (lower.starts_with("le ") && lower.ends_with("écrit :"))
        || (lower.starts_with("am ") && lower.contains("schrieb ") && lower.ends_with(':'))
}

fn is_disclaimer_line(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    lower.contains("confidentiality notice")
        || lower.contains("this email and any attachments are confidential")
        || lower.contains("this message is intended solely for the addressee")
        || lower.contains("privileged and confidential")
}

fn markdown_to_plain_text(md: &str) -> String {
    md.replace("**", "")
        .replace("__", "")
        .replace('`', "")
        .trim()
        .to_string()
}
