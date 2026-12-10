//! RFC 8620 JMAP Session discovery, capability parsing, and RFC 6570 URI template expansion.

use std::collections::BTreeMap;

use engine::{DriverError, DriverResult, MailDriverCapabilities, ServerQuirkProfile};
use percent_encoding::{AsciiSet, CONTROLS, utf8_percent_encode};
use serde::{Deserialize, Serialize};
use url::Url;

/// RFC 8620 Core capability URN.
pub const CAPABILITY_CORE: &str = "urn:ietf:params:jmap:core";

/// RFC 8621 Mail capability URN.
pub const CAPABILITY_MAIL: &str = "urn:ietf:params:jmap:mail";

/// RFC 8621 Submission capability URN.
pub const CAPABILITY_SUBMISSION: &str = "urn:ietf:params:jmap:submission";

/// RFC 9404 Blob management capability URN.
pub const CAPABILITY_BLOB: &str = "urn:ietf:params:jmap:blob";

/// RFC 8621 Vacation response capability URN.
pub const CAPABILITY_VACATION: &str = "urn:ietf:params:jmap:vacationresponse";

/// Default conservative batch size when `maxObjectsInGet` is omitted or zero.
pub const DEFAULT_MAX_OBJECTS_IN_GET: usize = 500;

/// Default conservative calls-per-request cap when `maxCallsInRequest` is omitted or zero.
pub const DEFAULT_MAX_CALLS_IN_REQUEST: usize = 16;

/// Default conservative upload size cap (50 MiB) when `maxSizeUpload` is omitted.
pub const DEFAULT_MAX_SIZE_UPLOAD: u64 = 50 * 1024 * 1024;

/// RFC 6570 unreserved characters are ALPHA / DIGIT / `-` / `.` / `_` / `~`.
/// Everything else is percent-encoded during simple `{var}` expansion.
const RFC6570_ENCODE_SET: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'!')
    .add(b'"')
    .add(b'#')
    .add(b'$')
    .add(b'%')
    .add(b'&')
    .add(b'\'')
    .add(b'(')
    .add(b')')
    .add(b'*')
    .add(b'+')
    .add(b',')
    .add(b'/')
    .add(b':')
    .add(b';')
    .add(b'<')
    .add(b'=')
    .add(b'>')
    .add(b'?')
    .add(b'@')
    .add(b'[')
    .add(b'\\')
    .add(b']')
    .add(b'^')
    .add(b'`')
    .add(b'{')
    .add(b'|')
    .add(b'}');

/// RFC 8620 Section 2 Session resource returned by `/.well-known/jmap` or a configured session URL.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JmapSession {
    #[serde(default)]
    pub capabilities: BTreeMap<String, serde_json::Value>,
    #[serde(default)]
    pub accounts: BTreeMap<String, JmapAccountInfo>,
    #[serde(default)]
    pub primary_accounts: BTreeMap<String, String>,
    #[serde(default)]
    pub username: String,
    pub api_url: String,
    pub download_url: String,
    pub upload_url: String,
    #[serde(default)]
    pub event_source_url: String,
    #[serde(default)]
    pub state: String,
}

/// Per-account metadata inside [`JmapSession::accounts`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JmapAccountInfo {
    pub name: String,
    #[serde(default)]
    pub is_personal: bool,
    #[serde(default)]
    pub is_read_only: bool,
    #[serde(default)]
    pub account_capabilities: BTreeMap<String, serde_json::Value>,
}

/// Typed `urn:ietf:params:jmap:core` capability limits (RFC 8620 Section 2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CoreCapabilities {
    #[serde(default = "default_max_size_upload")]
    pub max_size_upload: u64,
    #[serde(default = "default_max_concurrent_upload")]
    pub max_concurrent_upload: u64,
    #[serde(default = "default_max_size_request")]
    pub max_size_request: u64,
    #[serde(default = "default_max_concurrent_requests")]
    pub max_concurrent_requests: u64,
    #[serde(default = "default_max_calls_in_request")]
    pub max_calls_in_request: u64,
    #[serde(default = "default_max_objects_in_get")]
    pub max_objects_in_get: u64,
    #[serde(default = "default_max_objects_in_set")]
    pub max_objects_in_set: u64,
    #[serde(default)]
    pub collation_algorithms: Vec<String>,
}

impl Default for CoreCapabilities {
    fn default() -> Self {
        Self {
            max_size_upload: default_max_size_upload(),
            max_concurrent_upload: default_max_concurrent_upload(),
            max_size_request: default_max_size_request(),
            max_concurrent_requests: default_max_concurrent_requests(),
            max_calls_in_request: default_max_calls_in_request(),
            max_objects_in_get: default_max_objects_in_get(),
            max_objects_in_set: default_max_objects_in_set(),
            collation_algorithms: Vec::new(),
        }
    }
}

/// Typed `urn:ietf:params:jmap:mail` account capability (RFC 8621 Section 1.3.1).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MailCapabilities {
    #[serde(default)]
    pub max_mailboxes_per_email: Option<u64>,
    #[serde(default)]
    pub max_mailbox_depth: Option<u64>,
    #[serde(default)]
    pub max_size_mailbox_name: u64,
    #[serde(default)]
    pub max_size_attachments_per_email: u64,
    #[serde(default)]
    pub email_query_sort_options: Vec<String>,
    #[serde(default = "default_true")]
    pub may_create_top_level_mailbox: bool,
}

/// Typed `urn:ietf:params:jmap:submission` account capability (RFC 8621 Section 1.3.2).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubmissionCapabilities {
    #[serde(default)]
    pub max_delayed_send: u64,
    #[serde(default)]
    pub submission_extensions: BTreeMap<String, Vec<String>>,
}

/// Typed `urn:ietf:params:jmap:blob` capability (RFC 9404).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BlobCapabilities {
    #[serde(default)]
    pub max_size_blob_set: Option<u64>,
    #[serde(default)]
    pub max_data_sources: Option<u64>,
    #[serde(default)]
    pub supported_type_names: Vec<String>,
    #[serde(default)]
    pub supported_digest_algorithms: Vec<String>,
}

const fn default_max_size_upload() -> u64 {
    DEFAULT_MAX_SIZE_UPLOAD
}

const fn default_max_concurrent_upload() -> u64 {
    4
}

const fn default_max_size_request() -> u64 {
    10 * 1024 * 1024
}

const fn default_max_concurrent_requests() -> u64 {
    4
}

const fn default_max_calls_in_request() -> u64 {
    DEFAULT_MAX_CALLS_IN_REQUEST as u64
}

const fn default_max_objects_in_get() -> u64 {
    DEFAULT_MAX_OBJECTS_IN_GET as u64
}

const fn default_max_objects_in_set() -> u64 {
    500
}

const fn default_true() -> bool {
    true
}

/// Resolves a configured JMAP base origin or explicit session URL to the RFC 8620
/// discovery URL.
///
/// If the URL has an empty or root (`/`) path, appends `/.well-known/jmap` per
/// RFC 8620 Section 2.2. Otherwise preserves the explicit session URL path.
pub fn resolve_session_url(raw_url: &str) -> DriverResult<Url> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return Err(DriverError::InvalidInput {
            detail: "JMAP session URL must not be empty".to_owned(),
        });
    }
    let mut parsed = Url::parse(trimmed).map_err(|err| DriverError::InvalidInput {
        detail: format!("invalid JMAP session URL '{trimmed}': {err}"),
    })?;
    if parsed.path().is_empty() || parsed.path() == "/" {
        parsed.set_path("/.well-known/jmap");
    }
    Ok(parsed)
}

impl JmapSession {
    /// Returns `true` if the server advertises capability `urn` at session level.
    #[must_use]
    pub fn has_capability(&self, urn: &str) -> bool {
        self.capabilities.contains_key(urn)
    }

    /// Returns `true` if either the session or the given account advertises `urn`.
    #[must_use]
    pub fn account_has_capability(&self, account_id: &str, urn: &str) -> bool {
        self.accounts
            .get(account_id)
            .is_some_and(|acc| acc.account_capabilities.contains_key(urn))
            || self.has_capability(urn)
    }

    /// Parses the RFC 8620 core capability object, falling back to safe defaults.
    #[must_use]
    pub fn core_capabilities(&self) -> CoreCapabilities {
        self.capabilities
            .get(CAPABILITY_CORE)
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default()
    }

    /// Parses the RFC 8621 mail capability for `account_id` (falling back to session capability).
    #[must_use]
    pub fn mail_capabilities(&self, account_id: Option<&str>) -> MailCapabilities {
        let account_val = account_id
            .and_then(|id| self.accounts.get(id))
            .and_then(|acc| acc.account_capabilities.get(CAPABILITY_MAIL));
        account_val
            .or_else(|| self.capabilities.get(CAPABILITY_MAIL))
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default()
    }

    /// Parses the RFC 8621 submission capability for `account_id` (falling back to session capability).
    #[must_use]
    pub fn submission_capabilities(&self, account_id: Option<&str>) -> SubmissionCapabilities {
        let account_val = account_id
            .and_then(|id| self.accounts.get(id))
            .and_then(|acc| acc.account_capabilities.get(CAPABILITY_SUBMISSION));
        account_val
            .or_else(|| self.capabilities.get(CAPABILITY_SUBMISSION))
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default()
    }

    /// Parses the RFC 9404 blob capability if advertised by the server or account.
    #[must_use]
    pub fn blob_capabilities(&self, account_id: Option<&str>) -> Option<BlobCapabilities> {
        let account_val = account_id
            .and_then(|id| self.accounts.get(id))
            .and_then(|acc| acc.account_capabilities.get(CAPABILITY_BLOB));
        account_val
            .or_else(|| self.capabilities.get(CAPABILITY_BLOB))
            .and_then(|v| serde_json::from_value(v.clone()).ok())
    }

    /// Resolves the primary JMAP account ID for `urn:ietf:params:jmap:mail`,
    /// or uses `override_account_id` if explicitly configured.
    pub fn resolve_mail_account_id(
        &self,
        override_account_id: Option<&str>,
    ) -> DriverResult<String> {
        if let Some(explicit) = override_account_id
            && !explicit.is_empty()
        {
            if self.accounts.contains_key(explicit) {
                return Ok(explicit.to_owned());
            }
            return Err(DriverError::NotFound {
                resource: "jmap_account",
                id: explicit.to_owned(),
            });
        }
        if let Some(primary) = self.primary_accounts.get(CAPABILITY_MAIL) {
            return Ok(primary.clone());
        }
        if let Some((id, _)) = self
            .accounts
            .iter()
            .find(|(_, info)| info.account_capabilities.contains_key(CAPABILITY_MAIL))
        {
            return Ok(id.clone());
        }
        Err(DriverError::NotSupported {
            detail: "JMAP session does not advertise a mail-capable account".to_owned(),
        })
    }

    /// Resolves the primary JMAP account ID for `urn:ietf:params:jmap:submission`.
    pub fn resolve_submission_account_id(
        &self,
        override_account_id: Option<&str>,
    ) -> DriverResult<String> {
        if let Some(explicit) = override_account_id
            && !explicit.is_empty()
        {
            if self.accounts.contains_key(explicit) {
                return Ok(explicit.to_owned());
            }
            return Err(DriverError::NotFound {
                resource: "jmap_account",
                id: explicit.to_owned(),
            });
        }
        if let Some(primary) = self.primary_accounts.get(CAPABILITY_SUBMISSION) {
            return Ok(primary.clone());
        }
        if let Some((id, _)) = self.accounts.iter().find(|(_, info)| {
            info.account_capabilities
                .contains_key(CAPABILITY_SUBMISSION)
        }) {
            return Ok(id.clone());
        }
        self.resolve_mail_account_id(None)
    }

    /// Maximum objects permitted per `*/get` call (`>= 1`).
    #[must_use]
    pub fn max_objects_in_get(&self) -> usize {
        let raw = self.core_capabilities().max_objects_in_get;
        if raw == 0 {
            DEFAULT_MAX_OBJECTS_IN_GET
        } else {
            usize::try_from(raw)
                .unwrap_or(DEFAULT_MAX_OBJECTS_IN_GET)
                .max(1)
        }
    }

    /// Maximum method calls permitted in a single JMAP request (`>= 1`).
    #[must_use]
    pub fn max_calls_in_request(&self) -> usize {
        let raw = self.core_capabilities().max_calls_in_request;
        if raw == 0 {
            DEFAULT_MAX_CALLS_IN_REQUEST
        } else {
            usize::try_from(raw)
                .unwrap_or(DEFAULT_MAX_CALLS_IN_REQUEST)
                .max(1)
        }
    }

    /// Maximum delayed send hold window (`maxDelayedSend`, in seconds) for the account.
    #[must_use]
    pub fn max_delayed_send(&self, account_id: Option<&str>) -> u32 {
        let raw = self.submission_capabilities(account_id).max_delayed_send;
        u32::try_from(raw).unwrap_or(u32::MAX)
    }

    /// Parses [`Self::api_url`] as a validated [`Url`].
    pub fn parsed_api_url(&self) -> DriverResult<Url> {
        Url::parse(&self.api_url).map_err(|err| DriverError::InvalidInput {
            detail: format!("invalid JMAP apiUrl '{}': {err}", self.api_url),
        })
    }

    /// Expands the RFC 8620 `downloadUrl` URI template (`{accountId}`, `{blobId}`, `{name}`, `{type}`).
    pub fn expand_download_url(
        &self,
        account_id: &str,
        blob_id: &str,
        name: &str,
        content_type: &str,
    ) -> DriverResult<Url> {
        let vars = [
            ("accountId", account_id),
            ("blobId", blob_id),
            ("name", name),
            ("type", content_type),
        ];
        expand_uri_template(&self.download_url, &vars)
    }

    /// Expands the RFC 8620 `uploadUrl` URI template (`{accountId}`).
    pub fn expand_upload_url(&self, account_id: &str) -> DriverResult<Url> {
        let vars = [("accountId", account_id)];
        expand_uri_template(&self.upload_url, &vars)
    }

    /// Expands the RFC 8620 Section 7.3 `eventSourceUrl` URI template
    /// (`{types}`, `{closeafter}`, `{ping}`).
    pub fn expand_event_source_url(
        &self,
        types: &str,
        close_after: &str,
        ping_secs: u32,
    ) -> DriverResult<Url> {
        if self.event_source_url.trim().is_empty() {
            return Err(DriverError::NotSupported {
                detail: "JMAP session does not advertise an eventSourceUrl for SSE push".to_owned(),
            });
        }
        let ping_str = ping_secs.to_string();
        let vars = [
            ("types", types),
            ("closeafter", close_after),
            ("ping", ping_str.as_str()),
        ];
        expand_uri_template(&self.event_source_url, &vars)
    }

    /// Builds declarative [`MailDriverCapabilities`] from this discovered session.
    #[must_use]
    pub fn to_mail_capabilities(&self, account_id: Option<&str>) -> MailDriverCapabilities {
        let core = self.core_capabilities();
        let mail = self.mail_capabilities(account_id);
        let max_delayed = self.max_delayed_send(account_id);
        let max_conns = u16::try_from(core.max_concurrent_requests.clamp(1, 16)).unwrap_or(4);

        MailDriverCapabilities {
            multi_mailbox_per_message: mail.max_mailboxes_per_email != Some(1),
            server_threading: true,
            supports_push: !self.event_source_url.trim().is_empty(),
            syncs_drafts_to_server: true,
            submission_auto_files_sent: true,
            supports_server_held_send: max_delayed > 0,
            supports_server_search: true,
            quirks: ServerQuirkProfile {
                profile_name: "jmap".to_owned(),
                max_concurrent_connections: max_conns,
                supports_move: true,
                supports_expunge: true,
                delegated_shared_mailbox: false,
                max_message_size_bytes: Some(core.max_size_upload),
                max_held_send_secs: (max_delayed > 0).then_some(max_delayed),
            },
        }
    }
}

/// Expands RFC 6570 Level 1 `{var}` as well as query `{?a,b}` / `{&a,b}` URI templates
/// with strict RFC 6570 unreserved percent-encoding.
pub fn expand_uri_template(template: &str, vars: &[(&str, &str)]) -> DriverResult<Url> {
    let mut output = String::with_capacity(template.len() + 64);
    let mut rest = template;

    while let Some(open) = rest.find('{') {
        output.push_str(&rest[..open]);
        let after_open = &rest[open + 1..];
        let Some(close) = after_open.find('}') else {
            return Err(DriverError::InvalidInput {
                detail: format!("unclosed '{{' in JMAP URI template '{template}'"),
            });
        };
        let expr = &after_open[..close];
        rest = &after_open[close + 1..];

        if let Some(query_vars) = expr.strip_prefix('?').or_else(|| expr.strip_prefix('&')) {
            let first_prefix = if expr.starts_with('?') { '?' } else { '&' };
            let mut emitted = false;
            for name in query_vars.split(',') {
                let key = name.trim();
                if let Some((_, val)) = vars.iter().find(|(k, _)| *k == key) {
                    output.push(if emitted { '&' } else { first_prefix });
                    output.push_str(key);
                    output.push('=');
                    output.push_str(&utf8_percent_encode(val, RFC6570_ENCODE_SET).to_string());
                    emitted = true;
                }
            }
        } else {
            let mut first = true;
            for name in expr.split(',') {
                let key = name.trim();
                let Some((_, val)) = vars.iter().find(|(k, _)| *k == key) else {
                    return Err(DriverError::InvalidInput {
                        detail: format!(
                            "unknown variable '{{{key}}}' in JMAP URI template '{template}'"
                        ),
                    });
                };
                if !first {
                    output.push(',');
                }
                output.push_str(&utf8_percent_encode(val, RFC6570_ENCODE_SET).to_string());
                first = false;
            }
        }
    }
    output.push_str(rest);

    Url::parse(&output).map_err(|err| DriverError::InvalidInput {
        detail: format!("expanded JMAP URI '{output}' is invalid: {err}"),
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn resolve_session_url_appends_well_known_only_for_root() {
        let root = resolve_session_url("https://api.fastmail.com").unwrap();
        assert_eq!(root.as_str(), "https://api.fastmail.com/.well-known/jmap");

        let slash = resolve_session_url("https://jmap.example.org/").unwrap();
        assert_eq!(slash.as_str(), "https://jmap.example.org/.well-known/jmap");

        let explicit = resolve_session_url("https://jmap.example.org/jmap/session").unwrap();
        assert_eq!(explicit.as_str(), "https://jmap.example.org/jmap/session");
    }

    #[test]
    fn expands_download_upload_and_event_source_templates() {
        let session = JmapSession {
            capabilities: BTreeMap::new(),
            accounts: BTreeMap::new(),
            primary_accounts: BTreeMap::new(),
            username: "alice@example.com".to_owned(),
            api_url: "https://jmap.example.com/api/".to_owned(),
            download_url:
                "https://jmap.example.com/download/{accountId}/{blobId}/{name}?accept={type}"
                    .to_owned(),
            upload_url: "https://jmap.example.com/upload/{accountId}/".to_owned(),
            event_source_url:
                "https://jmap.example.com/events/?types={types}&closeafter={closeafter}&ping={ping}"
                    .to_owned(),
            state: "s1".to_owned(),
        };

        let dl = session
            .expand_download_url("u123", "B-42", "my report.pdf", "application/pdf")
            .unwrap();
        assert_eq!(
            dl.as_str(),
            "https://jmap.example.com/download/u123/B-42/my%20report.pdf?accept=application%2Fpdf"
        );

        let ul = session.expand_upload_url("u123").unwrap();
        assert_eq!(ul.as_str(), "https://jmap.example.com/upload/u123/");

        let sse = session
            .expand_event_source_url("Email,Mailbox,EmailSubmission", "no", 60)
            .unwrap();
        assert_eq!(
            sse.as_str(),
            "https://jmap.example.com/events/?types=Email%2CMailbox%2CEmailSubmission&closeafter=no&ping=60"
        );
    }

    #[test]
    fn expands_rfc6570_query_operator_template() {
        let expanded = expand_uri_template(
            "https://jmap.example.com/events{?types,closeafter,ping}",
            &[
                ("types", "Email,Mailbox"),
                ("closeafter", "no"),
                ("ping", "60"),
            ],
        )
        .unwrap();
        assert_eq!(
            expanded.as_str(),
            "https://jmap.example.com/events?types=Email%2CMailbox&closeafter=no&ping=60"
        );
    }
}
