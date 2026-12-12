//! CSPRNG prompt-injection spotlighting re-exports for untrusted email, Agent Mail,
//! and remote A2A content returned by MCP tools.
//!
//! Every untrusted string returned over MCP is enclosed in per-response 128-bit OS CSPRNG
//! random-nonce delimiters (`<<<UNTRUSTED_EMAIL_DATA_<hex>>>>` ...
//! `<<<END_UNTRUSTED_EMAIL_DATA_<hex>>>>`) via [`core_model::spotlighting`].

use core_model::spotlighting::SPOOFED_DELIMITER_REPLACEMENT;

pub use core_model::spotlighting::{
    ANTI_INJECTION_BOUNDARY_NOTICE, MAX_SPOTLIGHT_JSON_DEPTH, SPOTLIGHT_CLOSE_PREFIX,
    SPOTLIGHT_OPEN_PREFIX, SpotlightingMetadata, spotlight_json_value,
};

/// Per-response 128-bit CSPRNG spotlighter shared across all untrusted fields in one
/// MCP tool response.
pub type ResponseSpotlighter = core_model::spotlighting::NonceSpotlighter;

/// Strips zero-width, BiDi-override, and control characters, then neutralizes
/// case-insensitive occurrences of opening/closing spotlighting delimiter markers
/// to a fixed point so untrusted text cannot forge or re-assemble a boundary close.
#[must_use]
pub fn neutralize_spoofed_delimiters(raw: &str) -> (String, usize) {
    core_model::spotlighting::neutralize_spoofed_delimiters(raw, SPOOFED_DELIMITER_REPLACEMENT)
}
