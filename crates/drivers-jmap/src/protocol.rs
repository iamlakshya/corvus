//! RFC 8620 wire protocol primitives: [`Invocation`], [`ResultReference`] (`#resultOf`),
//! [`JmapBatchBuilder`], [`JmapRequest`], [`JmapResponse`], [`JmapMethodError`], [`SetError`],
//! [`BlobUploadResponse`], and canonical error mappers.

use std::collections::BTreeMap;

use engine::{DriverError, DriverResult};
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};

/// RFC 8620 Section 3.2 JMAP method invocation tuple `[name, arguments, methodCallId]`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Invocation(pub String, pub serde_json::Value, pub String);

impl Invocation {
    /// Creates a new JMAP invocation `[name, args, call_id]`.
    #[must_use]
    pub fn new(
        name: impl Into<String>,
        args: serde_json::Value,
        call_id: impl Into<String>,
    ) -> Self {
        Self(name.into(), args, call_id.into())
    }

    /// Returns the JMAP method name (e.g. `"Email/get"` or `"error"`).
    #[must_use]
    pub fn name(&self) -> &str {
        &self.0
    }

    /// Returns the JSON arguments/response object.
    #[must_use]
    pub const fn args(&self) -> &serde_json::Value {
        &self.1
    }

    /// Returns the call correlation ID.
    #[must_use]
    pub fn call_id(&self) -> &str {
        &self.2
    }
}

/// RFC 8620 Section 3.7 back-reference object (`#property: { resultOf, name, path }`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResultReference {
    pub result_of: String,
    pub name: String,
    pub path: String,
}

impl ResultReference {
    /// Constructs a `#resultOf` reference pointing at JSON Pointer `path` of an earlier call.
    #[must_use]
    pub fn new(
        result_of: impl Into<String>,
        name: impl Into<String>,
        path: impl Into<String>,
    ) -> Self {
        Self {
            result_of: result_of.into(),
            name: name.into(),
            path: path.into(),
        }
    }

    /// Serializes this back-reference into a `serde_json::Value` for embedding under `#<field>`.
    pub fn to_value(&self) -> DriverResult<serde_json::Value> {
        serde_json::to_value(self).map_err(|err| DriverError::InvalidInput {
            detail: format!("failed to serialize JMAP ResultReference: {err}"),
        })
    }
}

/// Builder for batched RFC 8620 requests supporting `#resultOf` chained calls.
#[derive(Debug, Default)]
pub struct JmapBatchBuilder {
    using: Vec<String>,
    calls: Vec<Invocation>,
}

impl JmapBatchBuilder {
    /// Creates an empty batch builder initialized with capability URNs in `using`.
    #[must_use]
    pub fn new(using: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self {
            using: using.into_iter().map(Into::into).collect(),
            calls: Vec::new(),
        }
    }

    /// Appends a method call and returns its call ID.
    pub fn push(
        &mut self,
        method: impl Into<String>,
        args: serde_json::Value,
        call_id: impl Into<String>,
    ) -> String {
        let id = call_id.into();
        self.calls.push(Invocation::new(method, args, id.clone()));
        id
    }

    /// Appends a method call with a `#<param>` [`ResultReference`] injected into `args`.
    pub fn push_with_ref(
        &mut self,
        method: impl Into<String>,
        mut args: serde_json::Map<String, serde_json::Value>,
        ref_param: &str,
        reference: &ResultReference,
        call_id: impl Into<String>,
    ) -> DriverResult<String> {
        let key = if ref_param.starts_with('#') {
            ref_param.to_owned()
        } else {
            format!("#{ref_param}")
        };
        args.insert(key, reference.to_value()?);
        Ok(self.push(method, serde_json::Value::Object(args), call_id))
    }

    /// Consumes the builder into `(using, method_calls)`.
    #[must_use]
    pub fn build(self) -> (Vec<String>, Vec<Invocation>) {
        (self.using, self.calls)
    }
}

/// RFC 8620 Section 3.3 JMAP API request envelope.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JmapRequest {
    pub using: Vec<String>,
    pub method_calls: Vec<Invocation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_ids: Option<BTreeMap<String, String>>,
}

/// RFC 8620 Section 3.4 JMAP API response envelope.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JmapResponse {
    pub method_responses: Vec<Invocation>,
    #[serde(default)]
    pub created_ids: Option<BTreeMap<String, String>>,
    #[serde(default)]
    pub session_state: String,
}

impl JmapResponse {
    /// Finds the response invocation matching `call_id`.
    #[must_use]
    pub fn find_call(&self, call_id: &str) -> Option<&Invocation> {
        self.method_responses
            .iter()
            .find(|inv| inv.call_id() == call_id)
    }

    /// Parses the response for `call_id`, returning an explicit [`DriverError`] if the server
    /// returned a JMAP `"error"` invocation or omitted the call.
    pub fn take_method_response<T: for<'de> Deserialize<'de>>(
        &self,
        expected_method: &str,
        call_id: &str,
    ) -> DriverResult<T> {
        let Some(inv) = self.find_call(call_id) else {
            return Err(DriverError::Transient {
                detail: format!(
                    "JMAP response omitted expected call '{call_id}' ({expected_method})"
                ),
            });
        };
        if inv.name() == "error" {
            let err: JmapMethodError =
                serde_json::from_value(inv.args().clone()).unwrap_or(JmapMethodError {
                    error_type: "unknown".to_owned(),
                    description: Some(inv.args().to_string()),
                    limit: None,
                });
            return Err(map_method_error(expected_method, &err));
        }
        if inv.name() != expected_method {
            return Err(DriverError::Transient {
                detail: format!(
                    "unexpected JMAP method '{}' for call '{call_id}' (expected '{expected_method}')",
                    inv.name()
                ),
            });
        }
        serde_json::from_value(inv.args().clone()).map_err(|err| DriverError::Transient {
            detail: format!("failed to parse JMAP {expected_method} response: {err}"),
        })
    }
}

/// RFC 8620 Section 3.6.2 method-level error payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JmapMethodError {
    #[serde(rename = "type")]
    pub error_type: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub limit: Option<String>,
}

/// RFC 8620 Section 5.3 `SetError` payload inside `notCreated` / `notUpdated` / `notDestroyed`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetError {
    #[serde(rename = "type")]
    pub error_type: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub properties: Option<Vec<String>>,
}

/// RFC 8620 Section 6.1 response returned by `POST uploadUrl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BlobUploadResponse {
    pub account_id: String,
    pub blob_id: String,
    #[serde(rename = "type")]
    pub content_type: String,
    pub size: u64,
}

#[derive(Debug, Deserialize)]
struct ProblemDetails {
    #[serde(rename = "type")]
    problem_type: Option<String>,
    detail: Option<String>,
    limit: Option<String>,
}

/// Maps an HTTP error status and optional RFC 8620 Problem Details JSON body into [`DriverError`].
#[must_use]
pub fn map_http_error(status: StatusCode, body: &[u8]) -> DriverError {
    let problem = serde_json::from_slice::<ProblemDetails>(body).ok();
    let detail = problem
        .as_ref()
        .and_then(|p| p.detail.clone().or_else(|| p.problem_type.clone()))
        .unwrap_or_else(|| {
            let text = String::from_utf8_lossy(body);
            let snippet: String = text.chars().take(240).collect();
            if snippet.is_empty() {
                format!("JMAP server returned HTTP {}", status.as_u16())
            } else {
                format!("HTTP {}: {snippet}", status.as_u16())
            }
        });

    if let Some(ref p) = problem
        && let Some(ref ptype) = p.problem_type
        && ptype.ends_with("limit")
    {
        return DriverError::RateLimited {
            detail: format!(
                "JMAP limit '{}' exceeded: {detail}",
                p.limit.as_deref().unwrap_or("unknown")
            ),
            retry_after_secs: Some(60),
        };
    }

    match status {
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => DriverError::AuthRequired { detail },
        StatusCode::NOT_FOUND => DriverError::NotFound {
            resource: "jmap_resource",
            id: detail,
        },
        StatusCode::CONFLICT => DriverError::Conflict { detail },
        StatusCode::PRECONDITION_FAILED => DriverError::PreconditionFailed { detail },
        StatusCode::BAD_REQUEST | StatusCode::PAYLOAD_TOO_LARGE => {
            DriverError::InvalidInput { detail }
        }
        s if s.is_server_error() => DriverError::Transient { detail },
        _ => DriverError::Transport { detail },
    }
}

/// Maps an RFC 8620 method-level `"error"` response into [`DriverError`].
#[must_use]
pub fn map_method_error(method: &str, err: &JmapMethodError) -> DriverError {
    let desc = err
        .description
        .as_deref()
        .unwrap_or("no description provided");
    match err.error_type.as_str() {
        "accountNotFound" | "notFound" => DriverError::NotFound {
            resource: "jmap_account",
            id: format!("{method}: {desc}"),
        },
        "cannotCalculateChanges" => DriverError::CursorExpired {
            detail: format!("{method} cannot calculate changes: {desc}"),
        },
        "accountReadOnly" => DriverError::AuthRequired {
            detail: format!("{method} read-only ({}): {desc}", err.error_type),
        },
        "forbidden" | "invalidArguments" | "requestTooLarge" | "tooLarge" | "maxRecipients"
        | "invalidEmail" => DriverError::Rejected {
            detail: format!("{method} rejected ({}): {desc}", err.error_type),
        },
        "accountNotSupportedByMethod" | "unknownMethod" | "unknownCapability" => {
            DriverError::NotSupported {
                detail: format!("{method} unsupported ({}): {desc}", err.error_type),
            }
        }
        "stateMismatch" => DriverError::PreconditionFailed {
            detail: format!("{method} state mismatch: {desc}"),
        },
        "invalidResultReference" => DriverError::InvalidInput {
            detail: format!("{method} invalid ({}): {desc}", err.error_type),
        },
        "rateLimit" => DriverError::RateLimited {
            detail: format!("{method} rate limited: {desc}"),
            retry_after_secs: Some(60),
        },
        _ => DriverError::Transient {
            detail: format!("{method} error ({}): {desc}", err.error_type),
        },
    }
}

/// Maps an RFC 8620 `SetError` (`notCreated` / `notUpdated` / `notDestroyed`) into [`DriverError`].
#[must_use]
pub fn map_set_error(resource: &'static str, id: &str, err: &SetError) -> DriverError {
    let desc = err.description.as_deref().unwrap_or(&err.error_type);
    match err.error_type.as_str() {
        "notFound" => DriverError::NotFound {
            resource,
            id: id.to_owned(),
        },
        "accountReadOnly" => DriverError::AuthRequired {
            detail: format!("{resource} '{id}' read-only ({}): {desc}", err.error_type),
        },
        "forbidden" | "forbiddenFrom" | "forbiddenMailFrom" | "forbiddenToSend"
        | "invalidArguments" | "invalidEmail" | "invalidRecipients" | "maxRecipients"
        | "tooLarge" | "overQuota" => DriverError::Rejected {
            detail: format!("{resource} '{id}' rejected ({}): {desc}", err.error_type),
        },
        "alreadyExists" | "mailboxHasChild" | "mailboxHasEmail" => DriverError::Conflict {
            detail: format!("{resource} '{id}' conflict ({}): {desc}", err.error_type),
        },
        "stateMismatch" => DriverError::PreconditionFailed {
            detail: format!("{resource} '{id}' state mismatch: {desc}"),
        },
        "rateLimit" => DriverError::RateLimited {
            detail: format!("{resource} '{id}' rate limited: {desc}"),
            retry_after_secs: Some(60),
        },
        "invalidProperties" | "blobNotFound" => DriverError::InvalidInput {
            detail: format!("{resource} '{id}' invalid ({}): {desc}", err.error_type),
        },
        _ => DriverError::Transient {
            detail: format!("{resource} '{id}' set error ({}): {desc}", err.error_type),
        },
    }
}

/// Escapes a key segment for RFC 6901 JSON Pointer patch paths (`~` -> `~0`, `/` -> `~1`).
#[must_use]
pub fn escape_json_pointer_segment(segment: &str) -> String {
    segment.replace('~', "~0").replace('/', "~1")
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn invocation_and_result_reference_serialize_as_rfc8620_wire_json() {
        let mut builder = JmapBatchBuilder::new(["urn:ietf:params:jmap:core"]);
        let c0 = builder.push(
            "Email/changes",
            serde_json::json!({ "accountId": "u1", "sinceState": "s1" }),
            "c0",
        );
        let mut get_args = serde_json::Map::new();
        get_args.insert("accountId".to_owned(), serde_json::json!("u1"));
        let ref_obj = ResultReference::new(c0, "Email/changes", "/created");
        let c1 = builder
            .push_with_ref("Email/get", get_args, "ids", &ref_obj, "c1")
            .unwrap();
        assert_eq!(c1, "c1");

        let (using, calls) = builder.build();
        let req = JmapRequest {
            using,
            method_calls: calls,
            created_ids: None,
        };
        let encoded = serde_json::to_value(&req).unwrap();
        assert_eq!(encoded["methodCalls"][0][0], "Email/changes");
        assert_eq!(encoded["methodCalls"][1][0], "Email/get");
        assert_eq!(encoded["methodCalls"][1][1]["#ids"]["resultOf"], "c0");
        assert_eq!(
            encoded["methodCalls"][1][1]["#ids"]["name"],
            "Email/changes"
        );
        assert_eq!(encoded["methodCalls"][1][1]["#ids"]["path"], "/created");
    }

    #[test]
    fn json_pointer_escaping_handles_tilde_and_slash() {
        assert_eq!(escape_json_pointer_segment("a/b~c"), "a~1b~0c");
        assert_eq!(escape_json_pointer_segment("$seen"), "$seen");
    }

    #[test]
    fn maps_cursor_expired_and_permanent_jmap_rejections() {
        let expired = map_method_error(
            "Email/changes",
            &JmapMethodError {
                error_type: "cannotCalculateChanges".to_owned(),
                description: Some("state too old".to_owned()),
                limit: None,
            },
        );
        assert!(matches!(expired, DriverError::CursorExpired { .. }));
        assert!(!expired.is_retryable());

        for err_type in [
            "forbidden",
            "invalidArguments",
            "tooLarge",
            "maxRecipients",
            "invalidEmail",
        ] {
            let method_err = map_method_error(
                "EmailSubmission/set",
                &JmapMethodError {
                    error_type: err_type.to_owned(),
                    description: Some("permanent refusal".to_owned()),
                    limit: None,
                },
            );
            assert!(
                matches!(method_err, DriverError::Rejected { .. }),
                "expected Rejected for method error {err_type}, got {method_err:?}"
            );
            assert!(!method_err.is_retryable());

            let set_err = map_set_error(
                "email_submission",
                "sub0",
                &SetError {
                    error_type: err_type.to_owned(),
                    description: Some("permanent refusal".to_owned()),
                    properties: None,
                },
            );
            assert!(
                matches!(set_err, DriverError::Rejected { .. }),
                "expected Rejected for set error {err_type}, got {set_err:?}"
            );
            assert!(!set_err.is_retryable());
        }
    }
}
