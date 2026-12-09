//! RFC 3676 `format=flowed` decoder and 72-column CJK-aware encoder.

use unicode_width::UnicodeWidthChar;

/// Default RFC 3676 wrap column width.
pub const DEFAULT_WRAP_WIDTH: usize = 72;

/// Minimum wrap width even under deep quote nesting.
pub const MIN_WRAP_WIDTH: usize = 20;

/// Decode RFC 3676 `format=flowed` text into unwrapped paragraphs.
///
/// - Tracks leading `>` quote depth strictly at column 0.
/// - Applies RFC 3676 space-unstuffing, while preserving the leading space on
///   unquoted lines such as `" >2"` so they are not misparsed as quoted text.
/// - Preserves the `"-- "` signature separator as non-flowed (fixed).
/// - Honors `delsp=yes` (`delsp == true`) by deleting the soft-break trailing space.
#[must_use]
pub fn decode_flowed(text: &str, delsp: bool) -> String {
    let normalized = text.replace("\r\n", "\n");
    let raw_lines: Vec<&str> = normalized.split('\n').collect();

    let mut out_lines: Vec<String> = Vec::with_capacity(raw_lines.len());
    let mut current_quote: Option<usize> = None;
    let mut current_buf = String::new();
    let mut in_flowed = false;

    for raw_line in raw_lines {
        let quote_depth = raw_line.bytes().take_while(|&b| b == b'>').count();
        let after_quotes = &raw_line[quote_depth..];

        // RFC 3676 §4.4 space-unstuffing, preserving leading space on unquoted " >..." lines.
        let unstuffed = if let Some(rest) = after_quotes.strip_prefix(' ') {
            if quote_depth == 0 && rest.starts_with('>') {
                after_quotes
            } else {
                rest
            }
        } else {
            after_quotes
        };

        let is_sig_sep = unstuffed == "-- ";
        let is_flowed_line = !is_sig_sep && unstuffed.ends_with(' ');

        let line_body = if is_flowed_line && delsp {
            &unstuffed[..unstuffed.len() - 1]
        } else {
            unstuffed
        };

        if in_flowed && current_quote == Some(quote_depth) {
            current_buf.push_str(line_body);
            if !is_flowed_line {
                out_lines.push(format_quoted_line(quote_depth, &current_buf));
                current_buf.clear();
                current_quote = None;
                in_flowed = false;
            }
        } else {
            if in_flowed {
                if let Some(prev_q) = current_quote.take() {
                    out_lines.push(format_quoted_line(prev_q, &current_buf));
                }
                current_buf.clear();
                in_flowed = false;
            }

            if is_flowed_line {
                current_quote = Some(quote_depth);
                current_buf.push_str(line_body);
                in_flowed = true;
            } else {
                out_lines.push(format_quoted_line(quote_depth, line_body));
            }
        }
    }

    if in_flowed && let Some(prev_q) = current_quote {
        out_lines.push(format_quoted_line(prev_q, &current_buf));
    }

    out_lines.join("\n")
}

/// Encode plain text into RFC 3676 `format=flowed` (default 72-column CJK-aware width).
#[must_use]
pub fn encode_flowed(text: &str) -> String {
    encode_flowed_with_width(text, DEFAULT_WRAP_WIDTH)
}

/// Encode plain text into RFC 3676 `format=flowed` with a custom wrap column.
///
/// - Uses `unicode-width` so CJK double-width glyphs never overflow `max_width`.
/// - Normalizes spaced quote prefixes (e.g. `> > foo` -> `>>foo` / `>> foo`).
/// - Space-stuffs lines starting with `' '`, `'>'`, or `"From "`.
/// - Never wraps or strands the `"-- "` signature separator.
#[must_use]
pub fn encode_flowed_with_width(text: &str, max_width: usize) -> String {
    let normalized = text.replace("\r\n", "\n");
    let mut output_lines: Vec<String> = Vec::new();

    for raw_line in normalized.split('\n') {
        let (quote_depth, content) = parse_and_normalize_quote_prefix(raw_line);
        let quote_prefix = ">".repeat(quote_depth);

        // Preserve signature separator exactly as fixed (never flowed, never stripped).
        if content == "-- " {
            if quote_depth == 0 {
                output_lines.push("-- ".to_string());
            } else {
                output_lines.push(format!("{quote_prefix} -- "));
            }
            continue;
        }

        // Empty line at this quote depth.
        if content.is_empty() {
            output_lines.push(quote_prefix);
            continue;
        }

        // Strip trailing spaces on hard-ended input paragraphs (except "-- " handled above)
        // so fixed lines are not accidentally treated as flowed by receivers.
        let trimmed_content = content.trim_end_matches(' ');
        if trimmed_content.is_empty() {
            output_lines.push(quote_prefix);
            continue;
        }

        // Reserve space for quote prefix, potential space-stuffing (1), and soft-break space (1).
        let overhead = quote_depth + 2;
        let wrap_limit = max_width.saturating_sub(overhead).max(MIN_WRAP_WIDTH);

        let wrapped_segments = wrap_paragraph_cjk(trimmed_content, wrap_limit);
        let last_idx = wrapped_segments.len().saturating_sub(1);

        for (idx, seg) in wrapped_segments.into_iter().enumerate() {
            let is_last = idx == last_idx;
            let stuffed = space_stuff_segment(quote_depth, &seg);
            if is_last {
                output_lines.push(format!("{quote_prefix}{stuffed}"));
            } else {
                // Soft-wrapped flowed line ends with a single trailing space.
                let mut flowed = format!("{quote_prefix}{stuffed}");
                if !flowed.ends_with(' ') {
                    flowed.push(' ');
                }
                output_lines.push(flowed);
            }
        }
    }

    output_lines.join("\r\n")
}

fn format_quoted_line(quote_depth: usize, body: &str) -> String {
    if quote_depth == 0 {
        body.to_string()
    } else if body.is_empty() {
        ">".repeat(quote_depth)
    } else {
        format!("{} {body}", ">".repeat(quote_depth))
    }
}

/// Normalize quote prefixes such as `> > text` or `>> text` into `(depth, content)`.
fn parse_and_normalize_quote_prefix(line: &str) -> (usize, &str) {
    let bytes = line.as_bytes();
    let mut idx = 0usize;
    let mut depth = 0usize;

    while idx < bytes.len() {
        if bytes[idx] == b'>' {
            depth += 1;
            idx += 1;
            // Allow a single space separating nested quote markers (`> > foo`).
            if idx + 1 < bytes.len() && bytes[idx] == b' ' && bytes[idx + 1] == b'>' {
                idx += 1;
            }
        } else {
            break;
        }
    }

    if depth == 0 {
        return (0, line);
    }

    let rest = &line[idx..];
    // Strip one standard delimiter space immediately following the quote prefix.
    let content = rest.strip_prefix(' ').unwrap_or(rest);
    (depth, content)
}

fn space_stuff_segment(quote_depth: usize, segment: &str) -> String {
    let needs_stuffing =
        segment.starts_with(' ') || segment.starts_with('>') || segment.starts_with("From ");

    if quote_depth > 0 {
        // Always include the RFC 3676 space after `>` for readability & unstuffing safety.
        format!(" {segment}")
    } else if needs_stuffing {
        format!(" {segment}")
    } else {
        segment.to_string()
    }
}

/// Wrap a single paragraph according to Unicode display width without breaking words unnecessarily
/// and never stranding `"-- "` as a standalone wrapped line.
fn wrap_paragraph_cjk(text: &str, max_cols: usize) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut current_width = 0usize;

    // Tokenize preserving spaces so leading spaces on the first line are kept intact.
    let mut tokens: Vec<String> = Vec::new();
    let mut chars = text.chars().peekable();
    while let Some(&ch) = chars.peek() {
        if ch == ' ' {
            let mut sp = String::new();
            while let Some(&c) = chars.peek() {
                if c == ' ' {
                    sp.push(c);
                    chars.next();
                } else {
                    break;
                }
            }
            tokens.push(sp);
        } else {
            let mut word = String::new();
            while let Some(&c) = chars.peek() {
                if c == ' ' {
                    break;
                }
                let w = UnicodeWidthChar::width(c).unwrap_or(0);
                // Allow break opportunities after CJK wide characters (width == 2).
                if w == 2 {
                    if !word.is_empty() {
                        tokens.push(std::mem::take(&mut word));
                    }
                    word.push(c);
                    chars.next();
                    tokens.push(std::mem::take(&mut word));
                } else {
                    word.push(c);
                    chars.next();
                }
            }
            if !word.is_empty() {
                tokens.push(word);
            }
        }
    }

    for token in tokens {
        let token_width: usize = token
            .chars()
            .map(|c| UnicodeWidthChar::width(c).unwrap_or(0))
            .sum();

        if current.is_empty() {
            current.push_str(&token);
            current_width = token_width;
            continue;
        }

        if current_width + token_width <= max_cols {
            current.push_str(&token);
            current_width += token_width;
            continue;
        }

        // If the overflowing token is whitespace, finish the current line cleanly.
        if token.chars().all(|c| c == ' ') {
            if current.trim_end_matches(' ') == "--" {
                // Never strand "-- " alone; keep going on this line.
                current.push_str(&token);
                current_width += token_width;
            } else {
                lines.push(current.trim_end_matches(' ').to_string());
                current.clear();
                current_width = 0;
            }
            continue;
        }

        // Avoid emitting a wrapped line that would become the `"-- "` signature marker.
        if current.trim_end_matches(' ') == "--" {
            current.push_str(&token);
            current_width += token_width;
            continue;
        }

        let finished = current.trim_end_matches(' ').to_string();
        if !finished.is_empty() {
            lines.push(finished);
        }
        current = token;
        current_width = token_width;
    }

    if !current.is_empty() {
        lines.push(current);
    }

    if lines.is_empty() {
        lines.push(String::new());
    }

    lines
}
