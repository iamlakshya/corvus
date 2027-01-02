//! Stage 0 HTML DoS guard, Stage 1 MSO/VML & preheader flood scrubber,
//! 0DIN hidden-CSS/tracking-pixel detector, and `ammonia` HTML sanitizer.

use std::borrow::Cow;
use std::collections::HashSet;
use std::sync::Arc;

use ammonia::Builder as AmmoniaBuilder;
use scraper::node::Element;

use crate::{find_ascii_ci, strip_prefix_ascii_ci};

/// Maximum HTML input size processed through DOM parsing (8 MiB).
pub const MAX_HTML_BYTES: usize = 8 * 1024 * 1024;

/// Maximum open HTML element nesting depth before DoS plain-text fallback.
pub const MAX_HTML_NESTING_DEPTH: usize = 256;

/// Strategy for rewriting `cid:` image URLs during HTML sanitization.
#[derive(Clone, Default)]
pub enum CidRewriter {
    /// Keep `cid:` URLs unchanged.
    #[default]
    Keep,
    /// Rewrite `cid:<id>` using a template containing `{cid}` (e.g. `"/v1/assets/{cid}"`).
    Template(String),
    /// Rewrite `cid:<id>` using a caller-supplied callback receiving the bare `cid` value.
    Callback(Arc<dyn Fn(&str) -> String + Send + Sync>),
}

impl CidRewriter {
    pub(crate) fn rewrite(&self, cid: &str) -> String {
        match self {
            Self::Keep => format!("cid:{cid}"),
            Self::Template(tpl) => tpl.replace("{cid}", cid),
            Self::Callback(cb) => cb(cid),
        }
    }
}

/// Inline CSS kept for display. Leaves out anything that can move content over the page around
/// the email, such as `position` and `z-index`.
const DISPLAY_CSS_PROPERTIES: [&str; 46] = [
    "background",
    "background-color",
    "border",
    "border-bottom",
    "border-collapse",
    "border-color",
    "border-left",
    "border-radius",
    "border-right",
    "border-spacing",
    "border-style",
    "border-top",
    "border-width",
    "clear",
    "color",
    "direction",
    "display",
    "float",
    "font",
    "font-family",
    "font-size",
    "font-style",
    "font-weight",
    "height",
    "letter-spacing",
    "line-height",
    "list-style-type",
    "margin",
    "margin-bottom",
    "margin-left",
    "margin-right",
    "margin-top",
    "max-width",
    "min-width",
    "padding",
    "padding-bottom",
    "padding-left",
    "padding-right",
    "padding-top",
    "table-layout",
    "text-align",
    "text-decoration",
    "text-transform",
    "vertical-align",
    "white-space",
    "width",
];

/// Build a reusable `ammonia` HTML sanitizer configured for untrusted email HTML.
pub(crate) fn build_html_sanitizer(cid_rewriter: &CidRewriter) -> AmmoniaBuilder<'static> {
    let rewriter = cid_rewriter.clone();
    let schemes = HashSet::from(["http", "https", "mailto", "cid", "data"]);

    let mut builder = AmmoniaBuilder::default();
    builder
        .url_schemes(schemes)
        .add_tags(["font"])
        .add_tag_attributes("font", ["color", "face", "size"])
        .add_tag_attributes(
            "table",
            ["bgcolor", "border", "cellpadding", "cellspacing", "width"],
        )
        .add_tag_attributes("tr", ["bgcolor", "valign"])
        .add_tag_attributes("td", ["bgcolor", "height", "valign", "width"])
        .add_tag_attributes("th", ["bgcolor", "height", "valign", "width"])
        .add_generic_attributes(["style"])
        .filter_style_properties(HashSet::from(DISPLAY_CSS_PROPERTIES))
        .link_rel(Some("noopener noreferrer nofollow"))
        .attribute_filter(move |element, attribute, value| {
            let trimmed = value.trim();
            let lower = trimmed.to_ascii_lowercase();

            if attribute == "href" {
                if lower.starts_with("data:")
                    || lower.starts_with("cid:")
                    || lower.starts_with("javascript:")
                    || lower.starts_with("vbscript:")
                {
                    return None;
                }
                return Some(Cow::Borrowed(value));
            }

            if element == "img" && attribute == "src" {
                if let Some(cid_raw) = strip_prefix_ascii_ci(trimmed, "cid:") {
                    let clean_cid = cid_raw.trim().trim_matches(['<', '>']);
                    return Some(Cow::Owned(rewriter.rewrite(clean_cid)));
                }
                if lower.starts_with("data:") {
                    let allowed = [
                        "data:image/png;",
                        "data:image/jpeg;",
                        "data:image/jpg;",
                        "data:image/gif;",
                        "data:image/webp;",
                    ]
                    .iter()
                    .any(|p| lower.starts_with(p));
                    return allowed.then_some(Cow::Borrowed(value));
                }
                if lower.starts_with("http://") || lower.starts_with("https://") {
                    return Some(Cow::Borrowed(value));
                }
                return None;
            }

            Some(Cow::Borrowed(value))
        });

    builder
}

/// Sanitize untrusted email HTML using `ammonia`, blocking `<a href="data:...">` while
/// allowing `cid:` and safe `data:image/*` URLs on `<img>` and applying `cid_rewriter`.
#[must_use]
pub fn sanitize_email_html(html: &str, cid_rewriter: &CidRewriter) -> String {
    build_html_sanitizer(cid_rewriter).clean(html).to_string()
}

/// Stage 0: Fast O(n) open-element nesting depth check (returns early once limit is exceeded).
#[must_use]
pub fn exceeds_html_nesting_limit(html: &str, max_depth: usize) -> bool {
    let bytes = html.as_bytes();
    let mut i = 0usize;
    let mut depth = 0usize;

    while i < bytes.len() {
        if bytes[i] != b'<' {
            i += 1;
            continue;
        }
        if html[i..].starts_with("<!--") {
            if let Some(end) = html[i + 4..].find("-->") {
                i = i + 4 + end + 3;
                continue;
            }
            break;
        }
        if i + 1 < bytes.len() && (bytes[i + 1] == b'!' || bytes[i + 1] == b'?') {
            if let Some(end) = html[i + 2..].find('>') {
                i = i + 2 + end + 1;
                continue;
            }
            break;
        }

        let is_closing = i + 1 < bytes.len() && bytes[i + 1] == b'/';
        let name_start = if is_closing { i + 2 } else { i + 1 };
        let mut name_end = name_start;
        while name_end < bytes.len()
            && (bytes[name_end].is_ascii_alphanumeric()
                || bytes[name_end] == b':'
                || bytes[name_end] == b'-')
        {
            name_end += 1;
        }

        let mut j = name_end;
        let mut quote: Option<u8> = None;
        while j < bytes.len() {
            let b = bytes[j];
            if let Some(q) = quote {
                if b == q {
                    quote = None;
                }
            } else if b == b'"' || b == b'\'' {
                quote = Some(b);
            } else if b == b'>' {
                break;
            }
            j += 1;
        }

        if name_end > name_start {
            let tag = &html[name_start..name_end];
            let self_closing = j > name_end && bytes[j.saturating_sub(1)] == b'/';
            if is_closing {
                depth = depth.saturating_sub(1);
            } else if !self_closing && !is_void_html_tag(tag) {
                depth += 1;
                if depth > max_depth {
                    return true;
                }
            }
        }

        i = (j + 1).min(bytes.len());
    }

    false
}

/// Stage 1: Scrub MSO conditional comments, `<o:*>`/`<v:*>` VML tags, and preheader floods.
#[must_use]
pub fn scrub_mso_and_preheaders(html: &str) -> String {
    let without_mso = strip_mso_conditional_comments(html);
    let without_vml = strip_namespaced_vml_tags(&without_mso);
    strip_preheader_floods(&without_vml)
}

/// 0DIN hidden-CSS and tracking-pixel detector.
pub(crate) fn should_drop_hidden_element(elem: &Element) -> bool {
    let tag = elem.name().to_ascii_lowercase();
    if matches!(
        tag.as_str(),
        "script" | "style" | "noscript" | "template" | "head" | "title" | "meta" | "link" | "xml"
    ) {
        return true;
    }

    if elem.attr("hidden").is_some() {
        return true;
    }
    if elem
        .attr("aria-hidden")
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"))
    {
        return true;
    }
    if tag == "img" && is_tracking_pixel(elem) {
        return true;
    }
    elem.attr("style").is_some_and(style_is_hidden)
}

fn is_tracking_pixel(elem: &Element) -> bool {
    let w_attr = elem.attr("width").and_then(parse_css_px);
    let h_attr = elem.attr("height").and_then(parse_css_px);
    if let (Some(w), Some(h)) = (w_attr, h_attr)
        && w <= 1.0
        && h <= 1.0
    {
        return true;
    }

    if let Some(style) = elem.attr("style") {
        let mut sw = None;
        let mut sh = None;
        for (prop, val) in parse_inline_css(style) {
            if prop == "width" {
                sw = parse_css_px(val);
            } else if prop == "height" {
                sh = parse_css_px(val);
            }
        }
        if let (Some(w), Some(h)) = (sw, sh)
            && w <= 1.0
            && h <= 1.0
        {
            return true;
        }
    }

    false
}

fn style_is_hidden(style: &str) -> bool {
    let mut overflow_hidden = false;
    let mut tiny_dimension = false;

    for (prop, val) in parse_inline_css(style) {
        let v = val.to_ascii_lowercase();
        match prop.as_str() {
            "display" if v == "none" => return true,
            "visibility" if v == "hidden" || v == "collapse" => return true,
            "mso-hide" if v == "all" => return true,
            "opacity" => {
                if let Ok(op) = v.parse::<f32>()
                    && op <= 0.01
                {
                    return true;
                }
            }
            "font-size" => {
                if let Some(px) = parse_css_px(&v)
                    && px < 2.0
                {
                    return true;
                }
            }
            "color" if is_transparent_color(&v) => return true,
            "left" | "top" | "text-indent" => {
                if let Some(px) = parse_css_px(&v)
                    && px <= -500.0
                {
                    return true;
                }
            }
            "overflow" | "overflow-x" | "overflow-y" if v == "hidden" => {
                overflow_hidden = true;
            }
            "max-height" | "height" | "max-width" | "width" => {
                if let Some(px) = parse_css_px(&v)
                    && px < 2.0
                {
                    tiny_dimension = true;
                }
            }
            _ => {}
        }
    }

    overflow_hidden && tiny_dimension
}

fn parse_inline_css(style: &str) -> Vec<(String, &str)> {
    let mut out = Vec::new();
    for decl in style.split(';') {
        let Some((k, v)) = decl.split_once(':') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let without_important = find_ascii_ci(v, "!important").map_or(v, |pos| &v[..pos]);
        let val = without_important.trim();
        if !key.is_empty() && !val.is_empty() {
            out.push((key, val));
        }
    }
    out
}

fn parse_css_px(raw: &str) -> Option<f32> {
    let s = raw.trim().to_ascii_lowercase();
    if let Some(num) = s.strip_suffix("px") {
        num.trim().parse::<f32>().ok()
    } else if let Some(num) = s.strip_suffix("pt") {
        num.trim().parse::<f32>().ok().map(|v| v * 1.333)
    } else if let Some(num) = s.strip_suffix("em") {
        num.trim().parse::<f32>().ok().map(|v| v * 16.0)
    } else if let Some(num) = s.strip_suffix("rem") {
        num.trim().parse::<f32>().ok().map(|v| v * 16.0)
    } else {
        s.parse::<f32>().ok()
    }
}

fn is_transparent_color(val: &str) -> bool {
    if val == "transparent" {
        return true;
    }
    if (val.starts_with("rgba(") || val.starts_with("hsla(")) && val.ends_with(')') {
        let inner = &val[5..val.len() - 1];
        if let Some(alpha_str) = inner.rsplit(',').next()
            && let Ok(alpha) = alpha_str.trim().parse::<f32>()
        {
            return alpha <= 0.01;
        }
    }
    val.starts_with('#') && val.len() == 9 && val.ends_with("00")
}

fn strip_mso_conditional_comments(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;

    while let Some(pos) = find_ascii_ci(rest, "<!--[if") {
        out.push_str(&rest[..pos]);
        let after = &rest[pos..];
        if let Some(end) = find_ascii_ci(after, "<![endif]-->") {
            rest = &after[end + "<![endif]-->".len()..];
        } else if let Some(end) = after.find("-->") {
            rest = &after[end + 3..];
        } else {
            return out;
        }
    }
    out.push_str(rest);
    out
}

fn strip_namespaced_vml_tags(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        let is_vml_open = bytes[i] == b'<'
            && i + 3 < bytes.len()
            && ((bytes[i + 1].eq_ignore_ascii_case(&b'o')
                || bytes[i + 1].eq_ignore_ascii_case(&b'v'))
                && bytes[i + 2] == b':'
                || (bytes[i + 1] == b'/'
                    && (bytes[i + 2].eq_ignore_ascii_case(&b'o')
                        || bytes[i + 2].eq_ignore_ascii_case(&b'v'))
                    && bytes[i + 3] == b':'));

        if is_vml_open && let Some(end) = input[i..].find('>') {
            i += end + 1;
            continue;
        }
        let Some(ch) = input[i..].chars().next() else {
            break;
        };
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

pub(crate) fn strip_preheader_floods(input: &str) -> String {
    let mut s = input
        .replace("&zwnj;", "")
        .replace("&ZWNJ;", "")
        .replace("&#847;", "")
        .replace("&#x34f;", "")
        .replace("&#x034f;", "")
        .replace("&shy;", "")
        .replace("&#173;", "")
        .replace(
            [
                '\u{200C}', '\u{034F}', '\u{00AD}', '\u{FEFF}', '\u{200B}', '\u{200D}',
            ],
            "",
        );

    while s.contains("&nbsp;&nbsp;&nbsp;") {
        s = s.replace("&nbsp;&nbsp;&nbsp;", " ");
    }
    while s.contains("&nbsp; &nbsp; ") {
        s = s.replace("&nbsp; &nbsp; ", " ");
    }
    s
}

pub(crate) fn linear_strip_html_tags(html: &str) -> String {
    let mut out = String::with_capacity(html.len().min(65_536));
    let mut in_tag = false;
    for ch in html.chars() {
        match ch {
            '<' => in_tag = true,
            '>' => {
                in_tag = false;
                out.push(' ');
            }
            _ if !in_tag => out.push(ch),
            _ => {}
        }
    }
    normalize_markdown_whitespace(&out)
}

pub(crate) fn normalize_markdown_whitespace(s: &str) -> String {
    let mut lines: Vec<&str> = Vec::new();
    let mut blank_run = 0usize;
    for line in s.lines() {
        let trimmed_end = line.trim_end();
        if trimmed_end.is_empty() {
            blank_run += 1;
            if blank_run <= 1 && !lines.is_empty() {
                lines.push("");
            }
        } else {
            blank_run = 0;
            lines.push(trimmed_end);
        }
    }
    lines.join("\n").trim().to_string()
}

pub(crate) fn is_void_html_tag(tag: &str) -> bool {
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

/// Escapes text for use between HTML tags.
#[must_use]
pub fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

pub(crate) fn escape_html_attr(s: &str) -> String {
    escape_html(s).replace('"', "&quot;")
}
