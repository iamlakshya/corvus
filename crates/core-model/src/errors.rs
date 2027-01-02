use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::guardrails::GuardrailViolation;
use crate::ids::IdParseError;
use crate::rules::RuleCanonicalizeError;

/// Identifies which layer in the defense-in-depth policy stack denied an action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyLayerKind {
    Instance,
    Account,
    ProviderGrant,
    Principal,
    Guardrail,
}

/// Transport-neutral specification of an RFC 9457 `application/problem+json` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProblemDetailSpec {
    pub status: u16,
    pub code: String,
    pub title: String,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub violated_layer: Option<PolicyLayerKind>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub required_capability: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
}

/// Canonical domain error type for Corvus.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CorvusError {
    #[error("{resource} '{id}' not found")]
    NotFound { resource: &'static str, id: String },

    #[error("policy denied at {layer:?} ({code}): {detail}")]
    PolicyDenied {
        layer: PolicyLayerKind,
        code: String,
        required_capability: Option<String>,
        detail: String,
        remediation: Option<String>,
    },

    #[error(transparent)]
    GuardrailDenied(#[from] GuardrailViolation),

    #[error("conflict ({code}): {detail}")]
    Conflict { code: String, detail: String },

    #[error("resource gone ({code}): {detail}")]
    Gone { code: String, detail: String },

    #[error("validation error ({code}): {detail}")]
    Validation { code: String, detail: String },

    #[error("rate limited: {detail}")]
    RateLimited {
        detail: String,
        retry_after_secs: Option<u64>,
    },

    #[error(transparent)]
    InvalidId(#[from] IdParseError),

    #[error(transparent)]
    RuleInvalid(#[from] RuleCanonicalizeError),

    /// The mail provider no longer accepts an account's login.
    #[error("login expired: {detail}")]
    ReauthorizationRequired { detail: String },

    #[error("bad gateway ({code}): {detail}")]
    BadGateway {
        code: String,
        detail: String,
        retryable: bool,
    },

    #[error("internal error: {detail}")]
    Internal { detail: String },
}

impl CorvusError {
    /// Projects this domain error into an RFC 9457 [`ProblemDetailSpec`].
    #[must_use]
    pub fn to_problem_detail(&self) -> ProblemDetailSpec {
        match self {
            Self::NotFound { resource, id } => ProblemDetailSpec {
                status: 404,
                code: "resource.not_found".to_owned(),
                title: "Resource Not Found".to_owned(),
                detail: format!("{resource} '{id}' was not found or is outside caller scope"),
                violated_layer: None,
                required_capability: None,
                remediation: Some(
                    "Verify the resource identifier and caller account scope.".to_owned(),
                ),
            },
            Self::PolicyDenied {
                layer,
                code,
                required_capability,
                detail,
                remediation,
            } => ProblemDetailSpec {
                status: 403,
                code: code.clone(),
                title: "Policy Capability Denied".to_owned(),
                detail: detail.clone(),
                violated_layer: Some(*layer),
                required_capability: required_capability.clone(),
                remediation: remediation.clone(),
            },
            Self::GuardrailDenied(violation) => violation.to_problem_detail(),
            Self::Conflict { code, detail } => ProblemDetailSpec {
                status: 409,
                code: code.clone(),
                title: "Resource Conflict".to_owned(),
                detail: detail.clone(),
                violated_layer: None,
                required_capability: None,
                remediation: Some("Reload the latest state and retry the operation.".to_owned()),
            },
            Self::Gone { code, detail } => ProblemDetailSpec {
                status: 410,
                code: code.clone(),
                title: "Resource Gone".to_owned(),
                detail: detail.clone(),
                violated_layer: None,
                required_capability: None,
                remediation: Some(
                    "The target resource is permanently archived and no longer accepts operations."
                        .to_owned(),
                ),
            },
            Self::Validation { code, detail } => ProblemDetailSpec {
                status: 422,
                code: code.clone(),
                title: "Validation Failed".to_owned(),
                detail: detail.clone(),
                violated_layer: None,
                required_capability: None,
                remediation: None,
            },
            Self::RateLimited {
                detail,
                retry_after_secs,
            } => ProblemDetailSpec {
                status: 429,
                code: "rate_limit.exceeded".to_owned(),
                title: "Too Many Requests".to_owned(),
                detail: detail.clone(),
                violated_layer: None,
                required_capability: None,
                remediation: retry_after_secs.map(|secs| format!("Retry after {secs} seconds.")),
            },
            Self::InvalidId(err) => ProblemDetailSpec {
                status: 400,
                code: "request.invalid_id".to_owned(),
                title: "Invalid Identifier".to_owned(),
                detail: err.to_string(),
                violated_layer: None,
                required_capability: None,
                remediation: Some("Provide a valid prefixed UUIDv7 identifier.".to_owned()),
            },
            Self::RuleInvalid(err) => ProblemDetailSpec {
                status: 422,
                code: "rule.invalid_actions".to_owned(),
                title: "Invalid Rule Configuration".to_owned(),
                detail: err.to_string(),
                violated_layer: None,
                required_capability: None,
                remediation: Some(
                    "Ensure the rule contains at most one terminal move/disposition action."
                        .to_owned(),
                ),
            },
            Self::ReauthorizationRequired { detail } => ProblemDetailSpec {
                status: 409,
                code: "account.reauthorization_required".to_owned(),
                title: "Account Login Expired".to_owned(),
                detail: detail.clone(),
                violated_layer: None,
                required_capability: None,
                remediation: Some("Connect the account to its mail provider again.".to_owned()),
            },
            Self::BadGateway { code, detail, .. } => ProblemDetailSpec {
                status: 502,
                code: code.clone(),
                title: "Bad Gateway".to_owned(),
                detail: detail.clone(),
                violated_layer: None,
                required_capability: None,
                remediation: None,
            },
            Self::Internal { detail } => ProblemDetailSpec {
                status: 500,
                code: "internal.error".to_owned(),
                title: "Internal Server Error".to_owned(),
                detail: detail.clone(),
                violated_layer: None,
                required_capability: None,
                remediation: None,
            },
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::ids::AccountId;

    #[test]
    fn corvus_error_projects_to_rfc9457_problem_details() {
        let not_found = CorvusError::NotFound {
            resource: "message",
            id: "msg_123".to_owned(),
        }
        .to_problem_detail();
        assert_eq!(not_found.status, 404);
        assert_eq!(not_found.code, "resource.not_found");

        let denied = CorvusError::PolicyDenied {
            layer: PolicyLayerKind::Account,
            code: "policy.account_capability_disabled".to_owned(),
            required_capability: Some("mail:send".to_owned()),
            detail: "account policy forbids sending".to_owned(),
            remediation: Some("Enable mail:send in account policy.".to_owned()),
        }
        .to_problem_detail();
        assert_eq!(denied.status, 403);
        assert_eq!(denied.violated_layer, Some(PolicyLayerKind::Account));
        assert_eq!(denied.required_capability.as_deref(), Some("mail:send"));

        let bad_id: CorvusError = "msg_0193".parse::<AccountId>().unwrap_err().into();
        let bad_id_problem = bad_id.to_problem_detail();
        assert_eq!(bad_id_problem.status, 400);
        assert_eq!(bad_id_problem.code, "request.invalid_id");

        let limited = CorvusError::RateLimited {
            detail: "quota exhausted".to_owned(),
            retry_after_secs: Some(30),
        }
        .to_problem_detail();
        assert_eq!(limited.status, 429);
        assert_eq!(
            limited.remediation.as_deref(),
            Some("Retry after 30 seconds.")
        );

        let gone = CorvusError::Gone {
            code: "agent_mailbox.archived".to_owned(),
            detail: "mailbox 'worker-1' is permanently archived".to_owned(),
        }
        .to_problem_detail();
        assert_eq!(gone.status, 410);
        assert_eq!(gone.code, "agent_mailbox.archived");
        assert_eq!(gone.title, "Resource Gone");
    }
}
