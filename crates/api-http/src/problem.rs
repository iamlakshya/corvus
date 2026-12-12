//! RFC 9457 `application/problem+json` error model, deterministic mappings from
//! [`CorvusError`] and [`StorageError`], and request-id/instance enrichment middleware.

use axum::Json;
use axum::body::{Body, to_bytes};
use axum::extract::Request;
use axum::http::header::{CONTENT_LENGTH, CONTENT_TYPE, RETRY_AFTER};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use core_model::{CorvusError, PolicyLayerKind};
use serde::{Deserialize, Serialize};
use storage_core::StorageError;
use utoipa::ToSchema;

/// Canonical media type for RFC 9457 Problem Details payloads.
pub const PROBLEM_JSON_CONTENT_TYPE: &str = "application/problem+json";

/// Base URI prefix for Corvus problem type identifiers.
pub const PROBLEM_TYPE_PREFIX: &str = "https://corvus.dev/problems/";

/// Maximum problem response body size inspected by the enrichment middleware.
const MAX_ENRICH_PROBLEM_BYTES: usize = 64 * 1024;

/// Maximum accepted length in bytes for an `Idempotency-Key` header.
const MAX_IDEMPOTENCY_KEY_LEN: usize = 128;

/// RFC 9457 Problem Details object returned for every non-2xx HTTP response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ProblemDetails {
    /// URI reference identifying the problem type.
    pub r#type: String,
    /// Short, human-readable summary of the problem type.
    pub title: String,
    /// HTTP status code generated for this occurrence.
    pub status: u16,
    /// Human-readable explanation specific to this occurrence.
    pub detail: String,
    /// URI reference identifying the specific occurrence (typically the request path).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub instance: Option<String>,
    /// Stable machine-readable Corvus error code (e.g. `resource.not_found`, `policy.denied`).
    pub error_code: String,
    /// Server-assigned correlation identifier matching the `x-request-id` header.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    /// Whether the caller may safely retry the request after backoff.
    pub retryable: bool,
    /// Optional suggested wait interval in seconds (also mirrored in `Retry-After`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retry_after_secs: Option<u64>,
    /// Policy layer that rejected the request, when applicable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub violated_layer: Option<String>,
    /// Capability required to complete the rejected operation, when applicable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub required_capability: Option<String>,
    /// Actionable remediation hint for operators or clients.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
}

/// Canonical HTTP API error returning RFC 9457 `application/problem+json`.
#[derive(Debug, Clone)]
pub struct ApiError {
    pub problem: Box<ProblemDetails>,
}

impl ApiError {
    /// Builds an [`ApiError`] directly from a [`ProblemDetails`] payload.
    #[must_use]
    pub fn new(problem: ProblemDetails) -> Self {
        Self {
            problem: Box::new(problem),
        }
    }

    /// Attaches `request_id` and `instance` metadata if not already populated.
    #[must_use]
    pub fn with_context(mut self, request_id: Option<String>, instance: Option<String>) -> Self {
        if self.problem.request_id.is_none() {
            self.problem.request_id = request_id;
        }
        if self.problem.instance.is_none() {
            self.problem.instance = instance;
        }
        self
    }

    /// `400 Bad Request` error for malformed parameters or bodies.
    #[must_use]
    pub fn bad_request(error_code: impl Into<String>, detail: impl Into<String>) -> Self {
        let code = error_code.into();
        Self::new(ProblemDetails {
            r#type: format!("{PROBLEM_TYPE_PREFIX}{code}"),
            title: "Bad Request".to_owned(),
            status: StatusCode::BAD_REQUEST.as_u16(),
            detail: detail.into(),
            instance: None,
            error_code: code,
            request_id: None,
            retryable: false,
            retry_after_secs: None,
            violated_layer: None,
            required_capability: None,
            remediation: None,
        })
    }

    /// `401 Unauthorized` error for missing, invalid, revoked, or expired Bearer tokens.
    #[must_use]
    pub fn unauthorized(error_code: impl Into<String>, detail: impl Into<String>) -> Self {
        let code = error_code.into();
        Self::new(ProblemDetails {
            r#type: format!("{PROBLEM_TYPE_PREFIX}{code}"),
            title: "Unauthorized".to_owned(),
            status: StatusCode::UNAUTHORIZED.as_u16(),
            detail: detail.into(),
            instance: None,
            error_code: code,
            request_id: None,
            retryable: false,
            retry_after_secs: None,
            violated_layer: Some("principal".to_owned()),
            required_capability: None,
            remediation: Some(
                "Supply a valid active Bearer token in the Authorization header.".to_owned(),
            ),
        })
    }

    /// `403 Forbidden` error for policy/capability denials.
    #[must_use]
    pub fn forbidden(
        error_code: impl Into<String>,
        detail: impl Into<String>,
        layer: Option<PolicyLayerKind>,
        required_capability: Option<String>,
    ) -> Self {
        let code = error_code.into();
        Self::new(ProblemDetails {
            r#type: format!("{PROBLEM_TYPE_PREFIX}{code}"),
            title: "Policy Capability Denied".to_owned(),
            status: StatusCode::FORBIDDEN.as_u16(),
            detail: detail.into(),
            instance: None,
            error_code: code,
            request_id: None,
            retryable: false,
            retry_after_secs: None,
            violated_layer: layer.map(|l| policy_layer_name(l).to_owned()),
            required_capability,
            remediation: None,
        })
    }

    /// `404 Not Found` error.
    #[must_use]
    pub fn not_found(resource: &str, id: impl Into<String>) -> Self {
        let id_str = id.into();
        let code = "resource.not_found".to_owned();
        Self::new(ProblemDetails {
            r#type: format!("{PROBLEM_TYPE_PREFIX}{code}"),
            title: "Resource Not Found".to_owned(),
            status: StatusCode::NOT_FOUND.as_u16(),
            detail: format!("{resource} '{id_str}' was not found or is outside caller scope"),
            instance: None,
            error_code: code,
            request_id: None,
            retryable: false,
            retry_after_secs: None,
            violated_layer: None,
            required_capability: None,
            remediation: Some(
                "Verify the resource identifier and caller account scope.".to_owned(),
            ),
        })
    }

    /// `502 Bad Gateway` error for failed or invalid remote upstream responses.
    #[must_use]
    pub fn bad_gateway(
        error_code: impl Into<String>,
        detail: impl Into<String>,
        retryable: bool,
    ) -> Self {
        let code = error_code.into();
        Self::new(ProblemDetails {
            r#type: format!("{PROBLEM_TYPE_PREFIX}{code}"),
            title: "Bad Gateway".to_owned(),
            status: StatusCode::BAD_GATEWAY.as_u16(),
            detail: detail.into(),
            instance: None,
            error_code: code,
            request_id: None,
            retryable,
            retry_after_secs: None,
            violated_layer: None,
            required_capability: None,
            remediation: None,
        })
    }

    /// `503 Service Unavailable` error (retryable).
    #[must_use]
    pub fn service_unavailable(
        error_code: impl Into<String>,
        detail: impl Into<String>,
        retry_after_secs: Option<u64>,
    ) -> Self {
        let code = error_code.into();
        Self::new(ProblemDetails {
            r#type: format!("{PROBLEM_TYPE_PREFIX}{code}"),
            title: "Service Unavailable".to_owned(),
            status: StatusCode::SERVICE_UNAVAILABLE.as_u16(),
            detail: detail.into(),
            instance: None,
            error_code: code,
            request_id: None,
            retryable: true,
            retry_after_secs,
            violated_layer: None,
            required_capability: None,
            remediation: Some("Retry once backing dependencies become healthy.".to_owned()),
        })
    }
}

impl From<CorvusError> for ApiError {
    fn from(err: CorvusError) -> Self {
        let retry_after_secs = match &err {
            CorvusError::RateLimited {
                retry_after_secs, ..
            } => *retry_after_secs,
            _ => None,
        };
        let retryable = match &err {
            CorvusError::RateLimited { .. } | CorvusError::Internal { .. } => true,
            CorvusError::BadGateway { retryable, .. } => *retryable,
            _ => false,
        };
        let spec = err.to_problem_detail();
        let code = spec.code;
        Self::new(ProblemDetails {
            r#type: format!("{PROBLEM_TYPE_PREFIX}{code}"),
            title: spec.title,
            status: spec.status,
            detail: spec.detail,
            instance: None,
            error_code: code,
            request_id: None,
            retryable,
            retry_after_secs,
            violated_layer: spec.violated_layer.map(|l| policy_layer_name(l).to_owned()),
            required_capability: spec.required_capability,
            remediation: spec.remediation,
        })
    }
}

impl From<StorageError> for ApiError {
    fn from(err: StorageError) -> Self {
        match err {
            StorageError::Unavailable { detail } => {
                Self::service_unavailable("storage.unavailable", detail, Some(2))
            }
            other => Self::from(CorvusError::from(other)),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let status =
            StatusCode::from_u16(self.problem.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        let retry_after = self.problem.retry_after_secs;
        let mut resp = (status, Json(self.problem)).into_response();
        resp.headers_mut().insert(
            CONTENT_TYPE,
            HeaderValue::from_static(PROBLEM_JSON_CONTENT_TYPE),
        );
        if let Some(secs) = retry_after
            && let Ok(val) = HeaderValue::from_str(&secs.to_string())
        {
            resp.headers_mut().insert(RETRY_AFTER, val);
        }
        resp
    }
}

/// Middleware enriching any `application/problem+json` response with the correlation
/// `request_id` (from `x-request-id`) and `instance` (request URI path) if unset.
pub async fn enrich_problem_details_middleware(req: Request, next: Next) -> Response {
    let instance_path = req.uri().path().to_owned();
    let req_id_from_req = req
        .headers()
        .get(crate::REQUEST_ID_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned);

    let response = next.run(req).await;
    let is_problem = response
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.starts_with(PROBLEM_JSON_CONTENT_TYPE));
    if !is_problem {
        return response;
    }

    let req_id = response
        .headers()
        .get(crate::REQUEST_ID_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned)
        .or(req_id_from_req);

    let (mut parts, body) = response.into_parts();
    let Ok(bytes) = to_bytes(body, MAX_ENRICH_PROBLEM_BYTES).await else {
        return Response::from_parts(parts, Body::empty());
    };
    let Ok(mut problem) = serde_json::from_slice::<ProblemDetails>(&bytes) else {
        return Response::from_parts(parts, Body::from(bytes));
    };

    if problem.request_id.is_none() {
        problem.request_id = req_id;
    }
    if problem.instance.is_none() {
        problem.instance = Some(instance_path);
    }

    match serde_json::to_vec(&problem) {
        Ok(encoded) => {
            parts.headers.remove(CONTENT_LENGTH);
            Response::from_parts(parts, Body::from(encoded))
        }
        Err(_) => Response::from_parts(parts, Body::from(bytes)),
    }
}

/// Parses a prefixed domain identifier from a path/query string into `T` or `400 Bad Request`.
pub fn parse_id<T>(raw: &str) -> Result<T, ApiError>
where
    T: std::str::FromStr<Err = core_model::IdParseError>,
{
    raw.parse::<T>()
        .map_err(|err| ApiError::from(CorvusError::from(err)))
}

/// Trims an optional string slice and returns `None` when absent or whitespace-only.
#[must_use]
pub(crate) fn trim_non_empty(raw: Option<&str>) -> Option<&str> {
    raw.map(str::trim).filter(|s| !s.is_empty())
}

/// Extracts and validates the optional `Idempotency-Key` header (`1..=128` bytes,
/// ASCII `[A-Za-z0-9._-:]`). Rejects malformed headers with `400 Bad Request`.
pub(crate) fn extract_idempotency_key(headers: &HeaderMap) -> Result<Option<String>, ApiError> {
    let Some(raw_val) = headers.get("idempotency-key") else {
        return Ok(None);
    };
    let text = raw_val.to_str().map_err(|_| {
        ApiError::bad_request(
            "request.invalid_idempotency_key",
            "Idempotency-Key header must be valid ASCII/UTF-8",
        )
    })?;
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_IDEMPOTENCY_KEY_LEN {
        return Err(ApiError::bad_request(
            "request.invalid_idempotency_key",
            format!("Idempotency-Key must be between 1 and {MAX_IDEMPOTENCY_KEY_LEN} characters"),
        ));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
    {
        return Err(ApiError::bad_request(
            "request.invalid_idempotency_key",
            "Idempotency-Key may contain only ASCII letters, digits, '-', '_', '.', and ':'",
        ));
    }
    Ok(Some(trimmed.to_owned()))
}

pub(crate) fn parse_optional_id<T>(raw: Option<&str>) -> Result<Option<T>, ApiError>
where
    T: std::str::FromStr<Err = core_model::IdParseError>,
{
    trim_non_empty(raw).map(parse_id).transpose()
}

pub(crate) const fn policy_layer_name(layer: PolicyLayerKind) -> &'static str {
    match layer {
        PolicyLayerKind::Instance => "instance",
        PolicyLayerKind::Account => "account",
        PolicyLayerKind::ProviderGrant => "provider_grant",
        PolicyLayerKind::Principal => "principal",
        PolicyLayerKind::Guardrail => "guardrail",
    }
}
