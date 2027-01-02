//! Page cursors as they travel in URLs.
//!
//! Storage cursors contain JSON, which breaks a URL unless the client escapes it. Encoding them
//! here lets a client append `next_cursor` to a URL as it is.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use core_model::PageCursor;

use crate::problem::ApiError;

pub(crate) fn encode_cursor(cursor: Option<PageCursor>) -> Option<String> {
    cursor.map(|cursor| URL_SAFE_NO_PAD.encode(cursor.0))
}

pub(crate) fn decode_cursor(raw: Option<&str>) -> Result<Option<PageCursor>, ApiError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    URL_SAFE_NO_PAD
        .decode(raw)
        .ok()
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .map(|cursor| Some(PageCursor::new(cursor)))
        .ok_or_else(|| {
            ApiError::bad_request(
                "request.invalid_cursor",
                "cursor must be the next_cursor of a previous response",
            )
        })
}
