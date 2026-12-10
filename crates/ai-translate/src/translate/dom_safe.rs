//! DOM-safe HTML & Markdown AST extractor/reconstructor for email translation.
//!
//! Walks HTML (`scraper`) and Markdown trees extracting **only** translatable text
//! nodes while keeping `<a href>`, `<code>`, `<pre>`, `<script>`, `<style>`, inline
//! styles, URLs, email addresses, and HTML/Markdown structure 100% intact.
//! Translated text is HTML-escaped upon re-injection so a compromised translation
//! provider can never inject XSS or corrupt the DOM.

use scraper::node::Node;
use scraper::{ElementRef, Html};
use serde::{Deserialize, Serialize};

use crate::AiTranslateError;

/// Content representation passed into [`DomSafePlan::build`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContentKind {
    #[default]
    PlainText,
    Html,
    Markdown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EscapeMode {
    None,
    HtmlText,
    MarkdownText,
    MarkdownLinkLabel,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum OutputPiece {
    Literal(String),
    Segment { index: usize, escape: EscapeMode },
}

/// Compiled DOM-safe translation plan holding exact structural literals and
/// indexed translatable text segments.
#[derive(Debug, Clone)]
pub struct DomSafePlan {
    kind: ContentKind,
    pieces: Vec<OutputPiece>,
    segments: Vec<String>,
}

impl DomSafePlan {
    /// Builds a DOM-safe translation plan for `content` according to `kind`.
    #[must_use]
    pub fn build(kind: ContentKind, content: &str) -> Self {
        let mut builder = PlanBuilder {
            pieces: Vec::new(),
            segments: Vec::new(),
        };

        match kind {
            ContentKind::PlainText => {
                builder.push_text_preserving_entities(content, EscapeMode::None)
            }
            ContentKind::Html => build_html_plan(content, &mut builder),
            ContentKind::Markdown => build_markdown_plan(content, &mut builder),
        }

        Self {
            kind,
            pieces: builder.pieces,
            segments: builder.segments,
        }
    }

    #[must_use]
    pub const fn kind(&self) -> ContentKind {
        self.kind
    }

    /// Returns the ordered list of translatable text segments to send to a provider.
    #[must_use]
    pub fn segments(&self) -> &[String] {
        &self.segments
    }

    /// Reconstructs the original HTML/Markdown/PlainText structure using `translated`,
    /// HTML-escaping translated nodes when `kind == ContentKind::Html`.
    pub fn apply(&self, translated: &[String]) -> Result<String, AiTranslateError> {
        if translated.len() != self.segments.len() {
            return Err(AiTranslateError::InvalidResponse(format!(
                "translation provider returned {} segments, expected {}",
                translated.len(),
                self.segments.len()
            )));
        }

        let mut out = String::new();
        for piece in &self.pieces {
            match piece {
                OutputPiece::Literal(lit) => out.push_str(lit),
                OutputPiece::Segment { index, escape } => {
                    let seg = translated.get(*index).ok_or_else(|| {
                        AiTranslateError::InvalidResponse(format!(
                            "missing translated segment at index {index}"
                        ))
                    })?;
                    match escape {
                        EscapeMode::None => out.push_str(seg),
                        EscapeMode::HtmlText => out.push_str(&escape_html_text(seg)),
                        EscapeMode::MarkdownText => out.push_str(&escape_markdown_text(seg)),
                        EscapeMode::MarkdownLinkLabel => {
                            out.push_str(&escape_markdown_link_label(seg));
                        }
                    }
                }
            }
        }
        Ok(out)
    }
}

struct PlanBuilder {
    pieces: Vec<OutputPiece>,
    segments: Vec<String>,
}

impl PlanBuilder {
    fn push_literal(&mut self, text: &str) {
        if text.is_empty() {
            return;
        }
        if let Some(OutputPiece::Literal(last)) = self.pieces.last_mut() {
            last.push_str(text);
        } else {
            self.pieces.push(OutputPiece::Literal(text.to_owned()));
        }
    }

    fn push_segment(&mut self, text: &str, escape: EscapeMode) {
        if text.is_empty() {
            return;
        }
        let escape_literal = matches!(escape, EscapeMode::HtmlText);
        if !has_translatable_chars(text) {
            if escape_literal {
                self.push_literal(&escape_html_text(text));
            } else {
                self.push_literal(text);
            }
            return;
        }

        // Preserve leading and trailing whitespace outside the translated payload so
        // inline spacing around `<a href>`, `<b>`, and `<code>` never collapses.
        let trimmed_start = text.trim_start();
        let leading_len = text.len() - trimmed_start.len();
        let trimmed = trimmed_start.trim_end();
        let trailing_start = leading_len + trimmed.len();

        if leading_len > 0 {
            let lead = &text[..leading_len];
            if escape_literal {
                self.push_literal(&escape_html_text(lead));
            } else {
                self.push_literal(lead);
            }
        }

        let idx = self.segments.len();
        self.segments.push(trimmed.to_owned());
        self.pieces
            .push(OutputPiece::Segment { index: idx, escape });

        if trailing_start < text.len() {
            let trail = &text[trailing_start..];
            if escape_literal {
                self.push_literal(&escape_html_text(trail));
            } else {
                self.push_literal(trail);
            }
        }
    }

    /// Splits a plain text run around URLs and email addresses so links/addresses
    /// are never mutated by translation engines.
    fn push_text_preserving_entities(&mut self, text: &str, escape: EscapeMode) {
        let protected = find_protected_entity_spans(text);
        if protected.is_empty() {
            self.push_segment(text, escape);
            return;
        }

        let escape_literal = matches!(escape, EscapeMode::HtmlText);
        let mut cursor = 0usize;
        for (start, end) in protected {
            if start > cursor {
                self.push_segment(&text[cursor..start], escape);
            }
            let literal = &text[start..end];
            if escape_literal {
                self.push_literal(&escape_html_text(literal));
            } else {
                self.push_literal(literal);
            }
            cursor = end;
        }
        if cursor < text.len() {
            self.push_segment(&text[cursor..], escape);
        }
    }
}

fn has_translatable_chars(text: &str) -> bool {
    text.chars().any(char::is_alphabetic)
}

fn is_non_translatable_tag(tag: &str) -> bool {
    matches!(
        tag.to_ascii_lowercase().as_str(),
        "code" | "pre" | "script" | "style" | "kbd" | "samp" | "var" | "svg" | "math" | "noscript"
    )
}

fn is_void_html_tag(tag: &str) -> bool {
    matches!(
        tag.to_ascii_lowercase().as_str(),
        "area"
            | "base"
            | "br"
            | "col"
            | "embed"
            | "hr"
            | "img"
            | "input"
            | "link"
            | "meta"
            | "param"
            | "source"
            | "track"
            | "wbr"
    )
}

fn build_html_plan(html: &str, builder: &mut PlanBuilder) {
    let fragment = Html::parse_fragment(html);
    walk_html_children(fragment.root_element(), false, builder);
}

fn walk_html_children(
    parent: ElementRef<'_>,
    inside_protected_tag: bool,
    builder: &mut PlanBuilder,
) {
    for child in parent.children() {
        match child.value() {
            Node::Text(text) => {
                let raw: &str = text;
                if inside_protected_tag {
                    builder.push_literal(&escape_html_text(raw));
                } else {
                    builder.push_text_preserving_entities(raw, EscapeMode::HtmlText);
                }
            }
            Node::Element(el) => {
                let tag = el.name();
                let protected_here = inside_protected_tag || is_non_translatable_tag(tag);

                // Emit verbatim start tag with escaped attribute values.
                builder.push_literal("<");
                builder.push_literal(tag);
                for (attr_name, attr_val) in el.attrs() {
                    builder.push_literal(" ");
                    builder.push_literal(attr_name);
                    builder.push_literal("=\"");
                    builder.push_literal(&escape_html_attr(attr_val));
                    builder.push_literal("\"");
                }
                builder.push_literal(">");

                if is_void_html_tag(tag) {
                    continue;
                }

                if let Some(el_ref) = ElementRef::wrap(child) {
                    if tag.eq_ignore_ascii_case("script") || tag.eq_ignore_ascii_case("style") {
                        for raw_child in el_ref.children() {
                            if let Node::Text(t) = raw_child.value() {
                                builder.push_literal(t);
                            }
                        }
                    } else {
                        walk_html_children(el_ref, protected_here, builder);
                    }
                }

                builder.push_literal("</");
                builder.push_literal(tag);
                builder.push_literal(">");
            }
            Node::Comment(comment) => {
                builder.push_literal("<!--");
                builder.push_literal(comment);
                builder.push_literal("-->");
            }
            Node::Document | Node::Fragment | Node::Doctype(_) | Node::ProcessingInstruction(_) => {
            }
        }
    }
}

fn build_markdown_plan(markdown: &str, builder: &mut PlanBuilder) {
    let mut in_fence: Option<char> = None;
    let mut fence_len = 0usize;

    for chunk in markdown.split_inclusive('\n') {
        let trimmed = chunk.trim_start();
        if let Some(fence_ch) = in_fence {
            builder.push_literal(chunk);
            let run = trimmed.chars().take_while(|&c| c == fence_ch).count();
            if run >= fence_len && trimmed[run..].trim().is_empty() {
                in_fence = None;
                fence_len = 0;
            }
            continue;
        }

        if let Some(first) = trimmed.chars().next()
            && (first == '`' || first == '~')
        {
            let run = trimmed.chars().take_while(|&c| c == first).count();
            if run >= 3 {
                in_fence = Some(first);
                fence_len = run;
                builder.push_literal(chunk);
                continue;
            }
        }

        // Preserve leading Markdown structural markers (headings, quotes, list bullets).
        let prefix_len = markdown_line_prefix_len(chunk);
        builder.push_literal(&chunk[..prefix_len]);
        let rest = &chunk[prefix_len..];
        let (body, newline) = match rest.strip_suffix("\r\n") {
            Some(b) => (b, "\r\n"),
            None => match rest.strip_suffix('\n') {
                Some(b) => (b, "\n"),
                None => (rest, ""),
            },
        };
        process_markdown_inline(body, builder);
        builder.push_literal(newline);
    }
}

fn markdown_line_prefix_len(line: &str) -> usize {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t') {
        i += 1;
    }
    // Blockquotes `> `
    while i < bytes.len() && bytes[i] == b'>' {
        i += 1;
        if i < bytes.len() && bytes[i] == b' ' {
            i += 1;
        }
    }
    // Headings `### `
    let hash_start = i;
    while i < bytes.len() && bytes[i] == b'#' {
        i += 1;
    }
    if i > hash_start && i < bytes.len() && bytes[i] == b' ' {
        return i + 1;
    }
    i = hash_start;

    // Unordered list `- `, `* `, `+ `
    if i + 1 < bytes.len() && matches!(bytes[i], b'-' | b'*' | b'+') && bytes[i + 1] == b' ' {
        return i + 2;
    }
    // Ordered list `1. `
    let num_start = i;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    if i > num_start && i + 1 < bytes.len() && bytes[i] == b'.' && bytes[i + 1] == b' ' {
        return i + 2;
    }
    num_start
}

fn process_markdown_inline(line: &str, builder: &mut PlanBuilder) {
    let bytes = line.as_bytes();
    let mut cursor = 0usize;
    let mut plain_start = 0usize;

    while cursor < bytes.len() {
        // Inline code span: `` `...` ``
        if bytes[cursor] == b'`' {
            let mut ticks = 0usize;
            while cursor + ticks < bytes.len() && bytes[cursor + ticks] == b'`' {
                ticks += 1;
            }
            if let Some(close_rel) = find_closing_backticks(&line[cursor + ticks..], ticks) {
                if cursor > plain_start {
                    builder.push_text_preserving_entities(
                        &line[plain_start..cursor],
                        EscapeMode::MarkdownText,
                    );
                }
                let end = cursor + ticks + close_rel + ticks;
                builder.push_literal(&line[cursor..end]);
                cursor = end;
                plain_start = cursor;
                continue;
            }
        }

        // Markdown link `[label](url)` — translate `label`, keep `(url)` verbatim!
        if bytes[cursor] == b'['
            && let Some((label_end, link_end)) = parse_markdown_link(line, cursor)
        {
            if cursor > plain_start {
                builder.push_text_preserving_entities(
                    &line[plain_start..cursor],
                    EscapeMode::MarkdownText,
                );
            }
            builder.push_literal("[");
            builder.push_text_preserving_entities(
                &line[cursor + 1..label_end],
                EscapeMode::MarkdownLinkLabel,
            );
            builder.push_literal(&line[label_end..link_end]);
            cursor = link_end;
            plain_start = cursor;
            continue;
        }

        let ch_len = line[cursor..].chars().next().map_or(1, char::len_utf8);
        cursor += ch_len;
    }

    if plain_start < bytes.len() {
        builder.push_text_preserving_entities(&line[plain_start..], EscapeMode::MarkdownText);
    }
}

fn find_closing_backticks(haystack: &str, ticks: usize) -> Option<usize> {
    let bytes = haystack.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'`' {
            let start = i;
            while i < bytes.len() && bytes[i] == b'`' {
                i += 1;
            }
            if i - start == ticks {
                return Some(start);
            }
        } else {
            i += 1;
        }
    }
    None
}

fn parse_markdown_link(line: &str, open_bracket: usize) -> Option<(usize, usize)> {
    let bytes = line.as_bytes();
    let mut i = open_bracket + 1;
    let mut bracket_depth = 1usize;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            i += 2;
            continue;
        }
        if bytes[i] == b'[' {
            bracket_depth += 1;
        } else if bytes[i] == b']' {
            bracket_depth -= 1;
            if bracket_depth == 0 {
                break;
            }
        }
        i += 1;
    }
    if bracket_depth != 0 {
        return None;
    }
    let close_bracket = i;
    if bytes.get(close_bracket + 1) != Some(&b'(') {
        return None;
    }

    // Track balanced parentheses inside `(url)` so Wikipedia-style URLs work cleanly.
    let mut j = close_bracket + 2;
    let mut paren_depth = 1usize;
    while j < bytes.len() {
        if bytes[j] == b'\\' && j + 1 < bytes.len() {
            j += 2;
            continue;
        }
        if bytes[j] == b'(' {
            paren_depth += 1;
        } else if bytes[j] == b')' {
            paren_depth -= 1;
            if paren_depth == 0 {
                return Some((close_bracket, j + 1));
            }
        }
        j += 1;
    }
    None
}

/// Finds non-overlapping byte spans `(start, end)` of URLs and email addresses
/// inside plain text so translation never corrupts them.
pub(crate) fn find_protected_entity_spans(text: &str) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    let bytes = text.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        if let Some(end) = match_url_at(text, i) {
            spans.push((i, end));
            i = end;
            continue;
        }
        if let Some(end) = match_email_at(text, i) {
            spans.push((i, end));
            i = end;
            continue;
        }
        let step = text[i..].chars().next().map_or(1, char::len_utf8);
        i += step;
    }
    spans
}

fn match_url_at(text: &str, start: usize) -> Option<usize> {
    if start > 0 {
        let prev = text.as_bytes()[start - 1];
        if prev.is_ascii_alphanumeric() {
            return None;
        }
    }
    let rest = &text[start..];
    let rest_bytes = rest.as_bytes();
    let has_scheme = starts_with_ignore_ascii_case(rest_bytes, b"https://")
        || starts_with_ignore_ascii_case(rest_bytes, b"http://")
        || starts_with_ignore_ascii_case(rest_bytes, b"mailto:");
    if !has_scheme {
        return None;
    }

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
            b'.' | b',' | b';' | b'!' | b'?' => true,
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
    (end > start + 7).then_some(end)
}

pub(crate) fn starts_with_ignore_ascii_case(haystack: &[u8], prefix: &[u8]) -> bool {
    haystack.len() >= prefix.len() && haystack[..prefix.len()].eq_ignore_ascii_case(prefix)
}

fn match_email_at(text: &str, start: usize) -> Option<usize> {
    if start > 0 {
        let prev = text.as_bytes()[start - 1];
        if is_email_local_byte(prev) || prev == b'@' {
            return None;
        }
    }
    let bytes = text.as_bytes();
    if !is_email_local_byte(bytes[start]) {
        return None;
    }
    let mut i = start;
    while i < bytes.len() && is_email_local_byte(bytes[i]) {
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

fn is_email_local_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'%' | b'+' | b'-')
}

/// Escapes HTML text content to guarantee zero XSS injection on re-assembly.
#[must_use]
pub(crate) fn escape_html_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(ch),
        }
    }
    out
}

fn escape_html_attr(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Escapes raw HTML tag delimiters inside translated Markdown text so a
/// compromised translation provider cannot inject `<script>` or HTML XSS.
fn escape_markdown_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Escapes brackets, HTML tags, and newlines inside translated Markdown `[label](url)`
/// segments so a provider cannot break out of the link syntax to inject `javascript:`.
fn escape_markdown_link_label(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '[' => out.push_str("\\["),
            ']' => out.push_str("\\]"),
            '\r' | '\n' => out.push(' '),
            _ => out.push(ch),
        }
    }
    out
}
