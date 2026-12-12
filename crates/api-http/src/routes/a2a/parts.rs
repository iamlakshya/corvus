//! Bidirectional Google A2A v1.0 <-> Corvus Agent Mail content part translation
//! with isolated `agent_blobs` registry checks and cumulative inline byte budgeting.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use core_model::AgentMessagePart;
use engine::A2aMessagePartInput;
use serde_json::json;

use crate::dto::A2aPartDto;
use crate::problem::ApiError;
use crate::state::AppState;

const MAX_INLINE_A2A_BLOB_BYTES: usize = 1024 * 1024;
pub(super) const MAX_TOTAL_INLINE_A2A_BYTES: usize = 4 * 1024 * 1024;

/// Validates wire A2A parts and decodes any base64 `raw` payloads into [`A2aMessagePartInput`]
/// without performing any storage or CAS writes.
pub(super) fn decode_a2a_parts(parts: &[A2aPartDto]) -> Result<Vec<A2aMessagePartInput>, ApiError> {
    let mut out = Vec::with_capacity(parts.len());
    for part in parts {
        let translated = match (&part.text, &part.data, &part.raw, &part.url) {
            (Some(text), None, None, None) => A2aMessagePartInput::Native(AgentMessagePart::Text {
                text: text.clone(),
                media_type: part.media_type.clone(),
            }),
            (None, Some(data), None, None) => A2aMessagePartInput::Native(AgentMessagePart::Data {
                data: data.clone(),
                media_type: part.media_type.clone(),
            }),
            (None, None, Some(raw_b64), None) => {
                let bytes = STANDARD.decode(raw_b64.trim()).map_err(|err| {
                    ApiError::bad_request(
                        "a2a.invalid_base64",
                        format!("invalid base64 payload in A2A raw part: {err}"),
                    )
                })?;
                A2aMessagePartInput::RawBlob {
                    bytes,
                    filename: part.filename.clone(),
                    media_type: part
                        .media_type
                        .clone()
                        .unwrap_or_else(|| "application/octet-stream".to_owned()),
                }
            }
            (None, None, None, Some(url)) => A2aMessagePartInput::Native(AgentMessagePart::Url {
                url: url.clone(),
                filename: part.filename.clone(),
                media_type: part.media_type.clone(),
            }),
            _ => {
                return Err(ApiError::bad_request(
                    "a2a.invalid_part",
                    "each A2A part must specify exactly one of 'text', 'data', 'raw', or 'url'",
                ));
            }
        };
        out.push(translated);
    }
    Ok(out)
}

pub(super) async fn translate_native_part_to_a2a(
    state: &AppState,
    part: &AgentMessagePart,
    remaining_inline_budget: &mut usize,
) -> A2aPartDto {
    match part {
        AgentMessagePart::Text { text, media_type } => A2aPartDto {
            text: Some(text.clone()),
            media_type: media_type.clone(),
            ..A2aPartDto::default()
        },
        AgentMessagePart::Data { data, media_type } => A2aPartDto {
            data: Some(data.clone()),
            media_type: media_type.clone(),
            ..A2aPartDto::default()
        },
        AgentMessagePart::Url {
            url,
            filename,
            media_type,
        } => A2aPartDto {
            url: Some(url.clone()),
            filename: filename.clone(),
            media_type: media_type.clone(),
            ..A2aPartDto::default()
        },
        AgentMessagePart::BlobRef {
            blob_sha256,
            filename,
            media_type,
            size_bytes,
        } => {
            translate_blob_ref_part(
                state,
                blob_sha256,
                filename.clone(),
                media_type.clone(),
                *size_bytes,
                remaining_inline_budget,
            )
            .await
        }
        AgentMessagePart::CodeRef {
            repo,
            branch,
            commit,
            path,
            start_line,
            end_line,
        } => A2aPartDto {
            data: Some(json!({
                "type": "code_ref",
                "repo": repo,
                "branch": branch,
                "commit": commit,
                "path": path,
                "start_line": start_line,
                "end_line": end_line,
            })),
            media_type: Some("application/json".to_owned()),
            ..A2aPartDto::default()
        },
    }
}

async fn translate_blob_ref_part(
    state: &AppState,
    blob_sha256: &str,
    filename: Option<String>,
    media_type: String,
    fallback_size_bytes: u64,
    remaining_inline_budget: &mut usize,
) -> A2aPartDto {
    let meta_part = |size_bytes: u64| A2aPartDto {
        data: Some(json!({
            "blob_sha256": blob_sha256,
            "size_bytes": size_bytes,
        })),
        filename: filename.clone(),
        media_type: Some(media_type.clone()),
        ..A2aPartDto::default()
    };

    // Strictly consult the isolated `agent_blobs` registry; never trust caller-supplied
    // `size_bytes` or read human-plane blobs from shared CAS.
    let Some(record) = state
        .engine
        .storage()
        .agent_mail
        .get_agent_blob(blob_sha256, None)
        .await
        .ok()
        .flatten()
    else {
        return meta_part(fallback_size_bytes);
    };

    let authoritative_size = record.size_bytes;
    let within_limits = usize::try_from(authoritative_size)
        .is_ok_and(|n| n <= MAX_INLINE_A2A_BLOB_BYTES && n <= *remaining_inline_budget);
    if !within_limits {
        return meta_part(authoritative_size);
    }

    let Some(bytes) = state
        .engine
        .storage()
        .blobs
        .get_bytes(blob_sha256)
        .await
        .ok()
        .flatten()
        .filter(|b| b.len() <= MAX_INLINE_A2A_BLOB_BYTES && b.len() <= *remaining_inline_budget)
    else {
        return meta_part(authoritative_size);
    };

    *remaining_inline_budget = remaining_inline_budget.saturating_sub(bytes.len());
    A2aPartDto {
        raw: Some(STANDARD.encode(bytes)),
        filename,
        media_type: Some(media_type),
        metadata: Some(json!({
            "blob_sha256": blob_sha256,
            "size_bytes": authoritative_size,
        })),
        ..A2aPartDto::default()
    }
}
