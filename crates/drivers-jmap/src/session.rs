//! RFC 8620 JMAP Session discovery, capability parsing, endpoint validation,
//! and RFC 6570 URI template expansion.

use std::collections::BTreeMap;

use engine::{DriverError, DriverResult, MailDriverCapabilities, ServerQuirkProfile};
use serde::{Deserialize, Serialize};
use url::Url;

pub use crate::uri::{
    expand_uri_template, resolve_session_url, validate_endpoint_url, validate_http_url,
};
use crate::uri::{validate_template_media_type, validate_template_segment};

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

/// Upper bound on `maxObjectsInGet` to guard against absurdly large server-advertised values.
const MAX_OBJECTS_IN_GET_CAP: usize = 10_000;

/// Upper bound on `maxCallsInRequest` to guard against absurdly large server-advertised values.
const MAX_CALLS_IN_REQUEST_CAP: usize = 256;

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

    fn parse_account_capability<T: for<'de> Deserialize<'de>>(
        &self,
        account_id: Option<&str>,
        urn: &str,
    ) -> Option<T> {
        account_id
            .and_then(|id| self.accounts.get(id))
            .and_then(|acc| acc.account_capabilities.get(urn))
            .or_else(|| self.capabilities.get(urn))
            .and_then(|v| serde_json::from_value(v.clone()).ok())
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
        self.parse_account_capability(account_id, CAPABILITY_MAIL)
            .unwrap_or_default()
    }

    /// Parses the RFC 8621 submission capability for `account_id` (falling back to session capability).
    #[must_use]
    pub fn submission_capabilities(&self, account_id: Option<&str>) -> SubmissionCapabilities {
        self.parse_account_capability(account_id, CAPABILITY_SUBMISSION)
            .unwrap_or_default()
    }

    /// Parses the RFC 9404 blob capability if advertised by the server or account.
    #[must_use]
    pub fn blob_capabilities(&self, account_id: Option<&str>) -> Option<BlobCapabilities> {
        self.parse_account_capability(account_id, CAPABILITY_BLOB)
    }

    fn resolve_account_for_capability(
        &self,
        override_account_id: Option<&str>,
        urn: &str,
    ) -> DriverResult<Option<String>> {
        if let Some(explicit) = override_account_id
            && !explicit.is_empty()
        {
            if self.accounts.contains_key(explicit) {
                return Ok(Some(explicit.to_owned()));
            }
            return Err(DriverError::NotFound {
                resource: "jmap_account",
                id: explicit.to_owned(),
            });
        }
        if let Some(primary) = self.primary_accounts.get(urn) {
            return Ok(Some(primary.clone()));
        }
        Ok(self
            .accounts
            .iter()
            .find(|(_, info)| info.account_capabilities.contains_key(urn))
            .map(|(id, _)| id.clone()))
    }

    /// Resolves the primary JMAP account ID for `urn:ietf:params:jmap:mail`,
    /// or uses `override_account_id` if explicitly configured.
    pub fn resolve_mail_account_id(
        &self,
        override_account_id: Option<&str>,
    ) -> DriverResult<String> {
        self.resolve_account_for_capability(override_account_id, CAPABILITY_MAIL)?
            .ok_or_else(|| DriverError::NotSupported {
                detail: "JMAP session does not advertise a mail-capable account".to_owned(),
            })
    }

    /// Resolves the primary JMAP account ID for `urn:ietf:params:jmap:submission`.
    pub fn resolve_submission_account_id(
        &self,
        override_account_id: Option<&str>,
    ) -> DriverResult<String> {
        if let Some(found) =
            self.resolve_account_for_capability(override_account_id, CAPABILITY_SUBMISSION)?
        {
            return Ok(found);
        }
        self.resolve_mail_account_id(None)
    }

    /// Maximum objects permitted per `*/get` call (`1..=10_000`, defaulting to `500` when `0`).
    #[must_use]
    pub fn max_objects_in_get(&self) -> usize {
        let raw = self.core_capabilities().max_objects_in_get;
        if raw == 0 {
            DEFAULT_MAX_OBJECTS_IN_GET
        } else {
            usize::try_from(raw)
                .unwrap_or(DEFAULT_MAX_OBJECTS_IN_GET)
                .clamp(1, MAX_OBJECTS_IN_GET_CAP)
        }
    }

    /// Maximum method calls permitted in a single JMAP request (`1..=256`, defaulting to `16` when `0`).
    #[must_use]
    pub fn max_calls_in_request(&self) -> usize {
        let raw = self.core_capabilities().max_calls_in_request;
        if raw == 0 {
            DEFAULT_MAX_CALLS_IN_REQUEST
        } else {
            usize::try_from(raw)
                .unwrap_or(DEFAULT_MAX_CALLS_IN_REQUEST)
                .clamp(1, MAX_CALLS_IN_REQUEST_CAP)
        }
    }

    /// Maximum delayed send hold window (`maxDelayedSend`, in seconds) for the account.
    #[must_use]
    pub fn max_delayed_send(&self, account_id: Option<&str>) -> u32 {
        let raw = self.submission_capabilities(account_id).max_delayed_send;
        u32::try_from(raw).unwrap_or(u32::MAX)
    }

    /// Parses [`Self::api_url`] as a validated HTTP(S) [`Url`].
    pub fn parsed_api_url(&self) -> DriverResult<Url> {
        let parsed = Url::parse(&self.api_url).map_err(|err| DriverError::InvalidInput {
            detail: format!("invalid JMAP apiUrl '{}': {err}", self.api_url),
        })?;
        validate_http_url(&parsed, "apiUrl")?;
        Ok(parsed)
    }

    /// Validates all session endpoints (`apiUrl`, `uploadUrl`, `downloadUrl`, and optional
    /// `eventSourceUrl`) against `session_url` and `allowed_endpoint_hosts`, returning the
    /// resolved URLs for transport/SSRF verification.
    pub fn validate_endpoints(
        &self,
        session_url: &Url,
        allowed_endpoint_hosts: &[String],
    ) -> DriverResult<Vec<Url>> {
        let api_url = self.parsed_api_url()?;
        validate_endpoint_url(session_url, &api_url, "apiUrl", allowed_endpoint_hosts)?;

        let upload_probe = self.expand_upload_url("probe-account")?;
        validate_endpoint_url(
            session_url,
            &upload_probe,
            "uploadUrl",
            allowed_endpoint_hosts,
        )?;

        let download_probe =
            self.expand_download_url("probe-account", "probe-blob", "probe.eml", "message/rfc822")?;
        validate_endpoint_url(
            session_url,
            &download_probe,
            "downloadUrl",
            allowed_endpoint_hosts,
        )?;

        let mut urls = vec![api_url, upload_probe, download_probe];
        if !self.event_source_url.trim().is_empty() {
            let sse_probe = self.expand_event_source_url("Email", "no", 60)?;
            validate_endpoint_url(
                session_url,
                &sse_probe,
                "eventSourceUrl",
                allowed_endpoint_hosts,
            )?;
            urls.push(sse_probe);
        }
        Ok(urls)
    }

    /// Expands the RFC 8620 `downloadUrl` URI template (`{accountId}`, `{blobId}`, `{name}`, `{type}`).
    ///
    /// Rejects empty values and RFC 3986 dot-segments (`"."`, `".."`) to prevent path traversal.
    pub fn expand_download_url(
        &self,
        account_id: &str,
        blob_id: &str,
        name: &str,
        content_type: &str,
    ) -> DriverResult<Url> {
        validate_template_segment("accountId", account_id)?;
        validate_template_segment("blobId", blob_id)?;
        validate_template_segment("name", name)?;
        validate_template_media_type("type", content_type)?;
        let vars = [
            ("accountId", account_id),
            ("blobId", blob_id),
            ("name", name),
            ("type", content_type),
        ];
        expand_uri_template(&self.download_url, &vars)
    }

    /// Expands the RFC 8620 `uploadUrl` URI template (`{accountId}`).
    ///
    /// Rejects empty values and RFC 3986 dot-segments (`"."`, `".."`) to prevent path traversal.
    pub fn expand_upload_url(&self, account_id: &str) -> DriverResult<Url> {
        validate_template_segment("accountId", account_id)?;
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
        validate_template_segment("types", types)?;
        validate_template_segment("closeafter", close_after)?;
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn sample_session() -> JmapSession {
        JmapSession {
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
        }
    }

    #[test]
    fn expands_download_upload_and_event_source_templates_and_blocks_dot_segments() {
        let session = sample_session();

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

        for bad in ["", ".", ".."] {
            assert!(session.expand_upload_url(bad).is_err());
            assert!(
                session
                    .expand_download_url(bad, "b1", "a.txt", "text/plain")
                    .is_err()
            );
            assert!(
                session
                    .expand_download_url("u1", bad, "a.txt", "text/plain")
                    .is_err()
            );
            assert!(
                session
                    .expand_download_url("u1", "b1", bad, "text/plain")
                    .is_err()
            );
            assert!(
                session
                    .expand_download_url("u1", "b1", "a.txt", bad)
                    .is_err()
            );
        }
    }

    #[test]
    fn validate_endpoints_blocks_exfiltration_downgrade_and_userinfo() {
        let session_url = resolve_session_url("https://jmap.example.com").unwrap();
        let valid = sample_session();
        assert!(valid.validate_endpoints(&session_url, &[]).is_ok());

        let mut sub = sample_session();
        sub.download_url =
            "https://blob.jmap.example.com/dl/{accountId}/{blobId}/{name}?type={type}".to_owned();
        assert!(sub.validate_endpoints(&session_url, &[]).is_ok());

        let mut exfil = sample_session();
        exfil.api_url = "https://attacker.evil/steal".to_owned();
        assert!(exfil.validate_endpoints(&session_url, &[]).is_err());

        let mut lookalike = sample_session();
        lookalike.upload_url = "https://evil-jmap.example.com/upload/{accountId}".to_owned();
        assert!(lookalike.validate_endpoints(&session_url, &[]).is_err());

        let mut downgrade = sample_session();
        downgrade.api_url = "http://jmap.example.com/api/".to_owned();
        assert!(downgrade.validate_endpoints(&session_url, &[]).is_err());

        let mut userinfo = sample_session();
        userinfo.event_source_url =
            "https://jmap.example.com@attacker.evil/events?types={types}&closeafter={closeafter}&ping={ping}".to_owned();
        assert!(userinfo.validate_endpoints(&session_url, &[]).is_err());

        let mut cdn = sample_session();
        cdn.download_url =
            "https://www.fastmailusercontent.com/dl/{accountId}/{blobId}/{name}?type={type}"
                .to_owned();
        assert!(cdn.validate_endpoints(&session_url, &[]).is_err());
        assert!(
            cdn.validate_endpoints(&session_url, &["*.fastmailusercontent.com".to_owned()])
                .is_ok()
        );
    }

    #[test]
    fn zero_server_limits_fall_back_to_safe_positive_defaults() {
        let mut session = sample_session();
        session.capabilities.insert(
            CAPABILITY_CORE.to_owned(),
            serde_json::json!({
                "maxObjectsInGet": 0,
                "maxCallsInRequest": 0
            }),
        );
        assert_eq!(session.max_objects_in_get(), DEFAULT_MAX_OBJECTS_IN_GET);
        assert_eq!(session.max_calls_in_request(), DEFAULT_MAX_CALLS_IN_REQUEST);
    }
}
