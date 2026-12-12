//! Shared bounded line reader for `text/event-stream` HTTP responses used by both
//! `CorvusClient::stream_sse` and the `mailctl mcp` stdio-to-Streamable-HTTP bridge.

/// Errors returned while reading bounded lines from an SSE response stream.
#[derive(Debug)]
pub(crate) enum SseLineError {
    Transport(String),
    LineTooLong { max_bytes: usize },
}

/// Incremental, line-bounded reader over a streaming `reqwest::Response`.
///
/// Strips trailing `\r` from CRLF frames, flushes any non-empty trailing line at EOF,
/// and enforces `max_line_bytes` on both newline-delimited and unterminated chunks.
pub(crate) struct SseLineReader {
    resp: reqwest::Response,
    max_line_bytes: usize,
    pending: Vec<u8>,
    pos: usize,
    line_buf: Vec<u8>,
    eof: bool,
}

impl SseLineReader {
    /// Creates a new line reader enforcing `max_line_bytes` per SSE line.
    pub(crate) fn new(resp: reqwest::Response, max_line_bytes: usize) -> Self {
        Self {
            resp,
            max_line_bytes,
            pending: Vec::new(),
            pos: 0,
            line_buf: Vec::new(),
            eof: false,
        }
    }

    /// Reads the next line (without trailing `\r`/`\n`), returning `Ok(None)` at clean EOF.
    pub(crate) async fn next_line(&mut self) -> Result<Option<String>, SseLineError> {
        loop {
            if let Some(rel_nl) = self.pending[self.pos..].iter().position(|&b| b == b'\n') {
                let piece = &self.pending[self.pos..self.pos + rel_nl];
                push_bounded(&mut self.line_buf, piece, self.max_line_bytes)?;
                self.pos += rel_nl + 1;
                return Ok(Some(take_trimmed_line(&mut self.line_buf)));
            }

            if self.pos < self.pending.len() {
                let rem = &self.pending[self.pos..];
                push_bounded(&mut self.line_buf, rem, self.max_line_bytes)?;
                self.pending.clear();
                self.pos = 0;
            }

            if self.eof {
                if self.line_buf.is_empty() {
                    return Ok(None);
                }
                return Ok(Some(take_trimmed_line(&mut self.line_buf)));
            }

            match self.resp.chunk().await {
                Ok(Some(chunk)) => {
                    self.pending.clear();
                    self.pending.extend_from_slice(chunk.as_ref());
                    self.pos = 0;
                }
                Ok(None) => self.eof = true,
                Err(err) => return Err(SseLineError::Transport(err.without_url().to_string())),
            }
        }
    }
}

fn push_bounded(buf: &mut Vec<u8>, piece: &[u8], max_bytes: usize) -> Result<(), SseLineError> {
    if buf.len().saturating_add(piece.len()) > max_bytes {
        buf.clear();
        return Err(SseLineError::LineTooLong { max_bytes });
    }
    buf.extend_from_slice(piece);
    Ok(())
}

fn take_trimmed_line(buf: &mut Vec<u8>) -> String {
    let bytes = buf.strip_suffix(b"\r").unwrap_or(buf);
    let line = String::from_utf8_lossy(bytes).into_owned();
    buf.clear();
    line
}
