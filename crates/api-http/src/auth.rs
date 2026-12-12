//! Bearer token hashing/generation and Axum [`AuthContext`] extractor constructing a
//! policy-enforcing [`ScopedWorkspace`] for every authenticated HTTP/SSE/WS handler.

use axum::extract::FromRequestParts;
use axum::http::header::AUTHORIZATION;
use axum::http::request::Parts;
use chrono::Utc;
use core_model::{PermissionSet, PolicyLayerKind, Principal};
use engine::ScopedWorkspace;
use rand::RngCore;

use crate::problem::ApiError;
use crate::state::AppState;

/// Public token prefix minted for Corvus API bearer tokens.
pub const BEARER_TOKEN_PREFIX: &str = "cvk_";

pub use engine::hash_bearer_token;

/// Generates a fresh 256-bit CSPRNG Bearer token (`cvk_<hex>`) alongside its stored `token_hash`.
#[must_use]
pub fn generate_bearer_token() -> (String, String) {
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    let raw = format!("{BEARER_TOKEN_PREFIX}{}", core_model::hex_encode(&bytes));
    let hash = hash_bearer_token(&raw);
    (raw, hash)
}

/// Authenticated caller context extracted from every protected HTTP, SSE, and WebSocket request.
#[derive(Clone)]
pub struct AuthContext {
    pub principal: Principal,
    pub workspace: ScopedWorkspace,
    pub request_id: Option<String>,
}

impl AuthContext {
    /// Returns the caller's two-layer workspace effective permissions (`L1 Instance ∩ L4 Principal`).
    #[must_use]
    pub fn workspace_capabilities(&self) -> PermissionSet {
        self.workspace.engine().instance_policy().resolve() & self.principal.policy.resolve()
    }

    /// Returns `true` iff both L1 (instance policy) and L4 (principal policy) permit all bits in `required`.
    #[must_use]
    pub fn has_workspace_capability(&self, required: PermissionSet) -> bool {
        self.workspace_capabilities().contains(required)
    }

    /// Returns `true` iff `L1 Instance ∩ L4 Principal` permits at least one bit in `any_of`.
    #[must_use]
    pub fn has_any_workspace_capability(&self, any_of: PermissionSet) -> bool {
        self.workspace_capabilities().intersects(any_of)
    }

    /// Verifies that both L1 (instance policy) and L4 (principal policy) permit `required`.
    pub fn require_workspace_capability(&self, required: PermissionSet) -> Result<(), ApiError> {
        let cap_name = required
            .single_capability_name()
            .map(ToOwned::to_owned)
            .or_else(|| required.capability_names().first().map(|s| (*s).to_owned()));

        let l1 = self.workspace.engine().instance_policy().resolve();
        if !l1.contains(required) {
            return Err(ApiError::forbidden(
                "policy.instance_capability_disabled",
                format!(
                    "capability '{}' is disabled at the instance policy layer",
                    cap_name.as_deref().unwrap_or("unknown")
                ),
                Some(PolicyLayerKind::Instance),
                cap_name,
            ));
        }

        let l4 = self.principal.policy.resolve();
        if !l4.contains(required) {
            return Err(ApiError::forbidden(
                "policy.principal_capability_denied",
                format!(
                    "principal '{}' lacks required capability '{}'",
                    self.principal.id,
                    cap_name.as_deref().unwrap_or("unknown")
                ),
                Some(PolicyLayerKind::Principal),
                cap_name,
            ));
        }

        Ok(())
    }

    /// Verifies that both L1 (instance policy) and `L1 ∩ L4` permit at least one capability
    /// bit in `any_of`, reporting `primary` as the required capability on denial.
    pub fn require_any_workspace_capability(
        &self,
        any_of: PermissionSet,
        primary: PermissionSet,
    ) -> Result<(), ApiError> {
        let cap_name = primary
            .single_capability_name()
            .map(ToOwned::to_owned)
            .or_else(|| any_of.capability_names().first().map(|s| (*s).to_owned()));

        let l1 = self.workspace.engine().instance_policy().resolve();
        if !l1.intersects(any_of) {
            return Err(ApiError::forbidden(
                "policy.instance_capability_disabled",
                format!(
                    "capability '{}' is disabled at the instance policy layer",
                    cap_name.as_deref().unwrap_or("unknown")
                ),
                Some(PolicyLayerKind::Instance),
                cap_name,
            ));
        }

        let eff = l1 & self.principal.policy.resolve();
        if !eff.intersects(any_of) {
            return Err(ApiError::forbidden(
                "policy.principal_capability_denied",
                format!(
                    "principal '{}' lacks required capability '{}'",
                    self.principal.id,
                    cap_name.as_deref().unwrap_or("unknown")
                ),
                Some(PolicyLayerKind::Principal),
                cap_name,
            ));
        }

        Ok(())
    }

    /// Verifies that the caller holds effective `admin` capability across L1 and L4.
    pub fn require_admin(&self) -> Result<(), ApiError> {
        self.require_workspace_capability(PermissionSet::ADMIN)
    }
}

impl FromRequestParts<AppState> for AuthContext {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let request_id = parts
            .headers
            .get(crate::REQUEST_ID_HEADER)
            .and_then(|v| v.to_str().ok())
            .map(ToOwned::to_owned);
        let instance = Some(parts.uri.path().to_owned());

        let token = extract_bearer_token(parts).ok_or_else(|| {
            ApiError::unauthorized(
                "auth.missing_token",
                "missing or malformed Authorization Bearer token",
            )
            .with_context(request_id.clone(), instance.clone())
        })?;

        let token_hash = hash_bearer_token(&token);
        let principal = state
            .engine
            .storage()
            .accounts
            .get_principal_by_token_hash(&token_hash)
            .await
            .map_err(|err| ApiError::from(err).with_context(request_id.clone(), instance.clone()))?
            .ok_or_else(|| {
                ApiError::unauthorized("auth.invalid_token", "bearer token is not recognized")
                    .with_context(request_id.clone(), instance.clone())
            })?;

        let now = Utc::now();
        if principal.revoked {
            return Err(ApiError::unauthorized(
                "auth.principal_revoked",
                format!("principal '{}' has been revoked", principal.id),
            )
            .with_context(request_id, instance));
        }
        if !principal.is_active(now) {
            return Err(ApiError::unauthorized(
                "auth.principal_expired",
                format!("principal '{}' has expired", principal.id),
            )
            .with_context(request_id, instance));
        }

        let workspace = state.engine.scope(&principal);
        Ok(Self {
            principal,
            workspace,
            request_id,
        })
    }
}

/// Maximum accepted length in bytes for a raw Bearer token.
const MAX_BEARER_TOKEN_LEN: usize = 512;

fn is_valid_bearer_token(candidate: &str) -> bool {
    !candidate.is_empty()
        && candidate.len() <= MAX_BEARER_TOKEN_LEN
        && candidate.bytes().all(|b| b.is_ascii_graphic())
}

fn extract_bearer_token(parts: &Parts) -> Option<String> {
    let mut auth_headers = parts.headers.get_all(AUTHORIZATION).iter();
    if let Some(header_val) = auth_headers.next() {
        if auth_headers.next().is_some() {
            return None;
        }
        let text = header_val.to_str().ok()?;
        let mut split = text.splitn(2, char::is_whitespace);
        let scheme = split.next()?;
        let creds = split.next()?.trim();
        if scheme.eq_ignore_ascii_case("bearer") && is_valid_bearer_token(creds) {
            return Some(creds.to_owned());
        }
        return None;
    }

    // Browser SSE (`EventSource`) and WebSocket clients cannot attach custom Authorization
    // headers; allow a single `?access_token=<token>` strictly on streaming endpoints.
    let path = parts.uri.path();
    if matches!(path, "/v1/events/stream" | "/v1/ws")
        && let Some(query) = parts.uri.query()
    {
        let mut found: Option<&str> = None;
        for pair in query.split('&') {
            if let Some((k, v)) = pair.split_once('=')
                && k == "access_token"
            {
                if found.is_some() {
                    return None;
                }
                found = Some(v);
            }
        }
        return found.and_then(|v| is_valid_bearer_token(v).then(|| v.to_owned()));
    }

    None
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod auth_extract_tests {
    use axum::http::Request;

    use super::extract_bearer_token;

    #[test]
    fn rejects_duplicate_authorization_headers_and_duplicate_query_tokens() {
        let req = Request::builder()
            .uri("/v1/messages")
            .header("authorization", "Bearer cvk_first")
            .header("authorization", "Bearer cvk_second")
            .body(())
            .unwrap();
        let (parts, ()) = req.into_parts();
        assert_eq!(extract_bearer_token(&parts), None);

        let dup_query = Request::builder()
            .uri("/v1/events/stream?access_token=cvk_first&access_token=cvk_second")
            .body(())
            .unwrap();
        let (parts, ()) = dup_query.into_parts();
        assert_eq!(extract_bearer_token(&parts), None);

        let single_query = Request::builder()
            .uri("/v1/events/stream?access_token=cvk_only")
            .body(())
            .unwrap();
        let (parts, ()) = single_query.into_parts();
        assert_eq!(extract_bearer_token(&parts).as_deref(), Some("cvk_only"));
    }
}
