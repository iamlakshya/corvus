//! RFC 5804 ManageSieve wire framing, bounded line/literal reading,
//! capability parsing, and SASL `PLAIN`/`XOAUTH2` payload builders.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use engine::{DriverError, DriverResult};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt};

use crate::drivers::managesieve::ManageSieveCapabilities;

/// Maximum permitted length of a single ManageSieve protocol line (16 KiB).
pub const MAX_LINE_BYTES: usize = 16 * 1024;
/// Maximum permitted byte length of a ManageSieve literal `{N}\r\n...` (1 MiB).
pub const MAX_LITERAL_BYTES: usize = 1024 * 1024;
/// Maximum permitted data lines in a single ManageSieve response block.
pub const MAX_RESPONSE_LINES: usize = 4_096;
/// Maximum total accumulated payload bytes in a single ManageSieve response block (2 MiB).
pub const MAX_RESPONSE_TOTAL_BYTES: usize = 2 * 1024 * 1024;

/// Parsed RFC 5804 response status (`OK`, `NO`, `BYE`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResponseStatus {
    Ok,
    No,
    Bye,
}

/// Complete ManageSieve command response including intermediate data lines/literals.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManageSieveResponse {
    pub status: ResponseStatus,
    pub code: Option<String>,
    pub message: String,
    pub data_lines: Vec<String>,
}

/// Reads a single CRLF/LF-terminated line bounded strictly to `MAX_LINE_BYTES`.
pub async fn read_bounded_line<R: AsyncBufRead + Unpin>(reader: &mut R) -> DriverResult<String> {
    let mut buf = Vec::new();
    loop {
        let available = reader
            .fill_buf()
            .await
            .map_err(|err| DriverError::Transport {
                detail: format!("ManageSieve read error: {err}"),
            })?;
        if available.is_empty() {
            if buf.is_empty() {
                return Err(DriverError::Transport {
                    detail: "ManageSieve connection closed unexpectedly".to_owned(),
                });
            }
            break;
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if buf.len() + take > MAX_LINE_BYTES {
                return Err(DriverError::Transport {
                    detail: format!("ManageSieve line exceeded {MAX_LINE_BYTES} byte limit"),
                });
            }
            buf.extend_from_slice(&available[..take]);
            reader.consume(take);
            break;
        }
        let len = available.len();
        if buf.len() + len > MAX_LINE_BYTES {
            return Err(DriverError::Transport {
                detail: format!("ManageSieve line exceeded {MAX_LINE_BYTES} byte limit"),
            });
        }
        buf.extend_from_slice(available);
        reader.consume(len);
    }

    let line = String::from_utf8(buf).map_err(|err| DriverError::Transport {
        detail: format!("ManageSieve invalid UTF-8 line: {err}"),
    })?;
    Ok(line.trim_end_matches(['\r', '\n']).to_owned())
}

/// Reads a complete ManageSieve response block terminating with `OK`, `NO`, or `BYE`,
/// resolving any `{N}` literal payloads inline within `MAX_LITERAL_BYTES`,
/// `MAX_RESPONSE_LINES`, and `MAX_RESPONSE_TOTAL_BYTES`.
pub async fn read_response<R: AsyncBufRead + Unpin>(
    reader: &mut R,
) -> DriverResult<ManageSieveResponse> {
    let mut data_lines = Vec::new();
    let mut total_bytes = 0usize;

    loop {
        let line = read_bounded_line(reader).await?;
        if let Some((status, code, message)) = parse_status_line(&line) {
            return Ok(ManageSieveResponse {
                status,
                code,
                message,
                data_lines,
            });
        }
        if data_lines.len() >= MAX_RESPONSE_LINES {
            return Err(DriverError::Transport {
                detail: format!("ManageSieve response exceeded {MAX_RESPONSE_LINES} line limit"),
            });
        }
        if let Some(lit_len) = parse_literal_length(&line)? {
            if lit_len > MAX_LITERAL_BYTES {
                return Err(DriverError::Transport {
                    detail: format!(
                        "ManageSieve literal ({lit_len} bytes) exceeds {MAX_LITERAL_BYTES} byte limit"
                    ),
                });
            }
            if total_bytes.saturating_add(lit_len) > MAX_RESPONSE_TOTAL_BYTES {
                return Err(DriverError::Transport {
                    detail: format!(
                        "ManageSieve response exceeded {MAX_RESPONSE_TOTAL_BYTES} total byte limit"
                    ),
                });
            }
            let mut bytes = vec![0u8; lit_len];
            reader
                .read_exact(&mut bytes)
                .await
                .map_err(|err| DriverError::Transport {
                    detail: format!("ManageSieve failed reading literal payload: {err}"),
                })?;
            // Consume trailing CRLF after literal per RFC 5804 §4.
            let trailing = read_bounded_line(reader).await?;
            if !trailing.is_empty() {
                return Err(DriverError::Transport {
                    detail: "ManageSieve unexpected trailing data after literal payload".to_owned(),
                });
            }
            let text = String::from_utf8(bytes).map_err(|err| DriverError::Transport {
                detail: format!("ManageSieve literal is not valid UTF-8: {err}"),
            })?;
            total_bytes = total_bytes.saturating_add(text.len());
            data_lines.push(text);
        } else {
            total_bytes = total_bytes.saturating_add(line.len());
            if total_bytes > MAX_RESPONSE_TOTAL_BYTES {
                return Err(DriverError::Transport {
                    detail: format!(
                        "ManageSieve response exceeded {MAX_RESPONSE_TOTAL_BYTES} total byte limit"
                    ),
                });
            }
            data_lines.push(line);
        }
    }
}

/// Parses server capability lines from an RFC 5804 greeting or post-STARTTLS response.
#[must_use]
pub fn parse_capabilities(lines: &[String]) -> ManageSieveCapabilities {
    let mut caps = ManageSieveCapabilities::default();
    for line in lines {
        let parts = parse_quoted_tokens(line);
        let Some(key) = parts.first() else {
            continue;
        };
        let value = parts.get(1).cloned().unwrap_or_default();
        match key.to_ascii_uppercase().as_str() {
            "IMPLEMENTATION" => caps.implementation = Some(value),
            "SASL" => {
                caps.sasl_mechanisms = value
                    .split_whitespace()
                    .map(|m| m.to_ascii_uppercase())
                    .collect();
            }
            "SIEVE" => {
                caps.sieve_extensions = value.split_whitespace().map(ToOwned::to_owned).collect();
            }
            "STARTTLS" => caps.starttls = true,
            "VERSION" => caps.version = Some(value),
            "MAXREDIRECTS" => caps.max_redirects = value.parse().ok(),
            _ => {}
        }
    }
    caps
}

/// Parses a quoted ManageSieve token list (e.g. `"corvus-managed" ACTIVE`).
#[must_use]
pub fn parse_quoted_tokens(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut chars = line.chars().peekable();
    while let Some(&ch) = chars.peek() {
        if ch.is_ascii_whitespace() {
            chars.next();
            continue;
        }
        if ch == '"' {
            chars.next();
            let mut s = String::new();
            while let Some(c) = chars.next() {
                if c == '"' {
                    break;
                }
                if c == '\\'
                    && let Some(esc) = chars.next()
                {
                    s.push(esc);
                } else {
                    s.push(c);
                }
            }
            out.push(s);
        } else {
            let mut word = String::new();
            while let Some(&c) = chars.peek() {
                if c.is_ascii_whitespace() {
                    break;
                }
                word.push(c);
                chars.next();
            }
            out.push(word);
        }
    }
    out
}

/// Quotes a non-empty ManageSieve script-name argument, rejecting empty names and
/// NUL/CR/LF/ASCII control characters per RFC 5804 §1.6.
pub fn quote_ms_string(raw: &str) -> DriverResult<String> {
    if raw.is_empty() {
        return Err(DriverError::InvalidInput {
            detail: "ManageSieve script name must not be empty".to_owned(),
        });
    }
    if raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(DriverError::InvalidInput {
            detail: "ManageSieve string argument contains forbidden control characters".to_owned(),
        });
    }
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('"');
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            c => out.push(c),
        }
    }
    out.push('"');
    Ok(out)
}

/// Builds RFC 4616 SASL `PLAIN` base64 initial response (`\0user\0pass`).
pub fn encode_sasl_plain(username: &str, password: &str) -> DriverResult<String> {
    if username.is_empty()
        || username.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n')
        || password.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n')
    {
        return Err(DriverError::InvalidInput {
            detail: "SASL PLAIN credentials are empty or contain forbidden control characters"
                .to_owned(),
        });
    }
    let mut payload = Vec::with_capacity(username.len() + password.len() + 2);
    payload.push(0);
    payload.extend_from_slice(username.as_bytes());
    payload.push(0);
    payload.extend_from_slice(password.as_bytes());
    Ok(BASE64_STANDARD.encode(payload))
}

/// Builds Google/Microsoft SASL `XOAUTH2` base64 initial response.
pub fn encode_sasl_xoauth2(username: &str, access_token: &str) -> DriverResult<String> {
    if username.is_empty()
        || access_token.is_empty()
        || username
            .bytes()
            .any(|b| b == 0 || b == 1 || b == b'\r' || b == b'\n')
        || access_token
            .bytes()
            .any(|b| b == 0 || b == 1 || b == b'\r' || b == b'\n')
    {
        return Err(DriverError::InvalidInput {
            detail: "SASL XOAUTH2 inputs are empty or contain forbidden control characters"
                .to_owned(),
        });
    }
    let raw = format!("user={username}\x01auth=Bearer {access_token}\x01\x01");
    Ok(BASE64_STANDARD.encode(raw.as_bytes()))
}

fn parse_status_line(line: &str) -> Option<(ResponseStatus, Option<String>, String)> {
    let (status, rest) = if let Some(r) = line.strip_prefix("OK") {
        (ResponseStatus::Ok, r)
    } else if let Some(r) = line.strip_prefix("NO") {
        (ResponseStatus::No, r)
    } else {
        let r = line.strip_prefix("BYE")?;
        (ResponseStatus::Bye, r)
    };

    if !rest.is_empty() && !rest.starts_with(' ') && !rest.starts_with('\t') {
        return None;
    }

    let trimmed = rest.trim_start();
    if let Some(after_open) = trimmed.strip_prefix('(')
        && let Some(close_idx) = after_open.find(')')
    {
        let code = after_open[..close_idx].trim().to_owned();
        let msg = unquote_opt(after_open[close_idx + 1..].trim());
        return Some((status, Some(code), msg));
    }
    Some((status, None, unquote_opt(trimmed)))
}

fn unquote_opt(raw: &str) -> String {
    if raw.len() >= 2 && raw.starts_with('"') && raw.ends_with('"') {
        parse_quoted_tokens(raw)
            .into_iter()
            .next()
            .unwrap_or_default()
    } else {
        raw.to_owned()
    }
}

fn parse_literal_length(line: &str) -> DriverResult<Option<usize>> {
    let trimmed = line.trim();
    let Some(inner) = trimmed.strip_prefix('{').and_then(|s| s.strip_suffix('}')) else {
        return Ok(None);
    };
    let digits = inner.strip_suffix('+').unwrap_or(inner);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Ok(None);
    }
    let len = digits
        .parse::<usize>()
        .map_err(|_| DriverError::Transport {
            detail: format!(
                "ManageSieve literal length '{digits}' overflows and exceeds {MAX_LITERAL_BYTES} byte limit"
            ),
        })?;
    Ok(Some(len))
}
