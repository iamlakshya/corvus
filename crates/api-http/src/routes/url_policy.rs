//! Canonical outbound HTTP/HTTPS URL and SSRF validation helpers shared across
//! webhook, Gmail OAuth/REST, and outbound gateway HTTP routes.

use runtime_net::{IpPolicy, NetError, OutboundUrlError, parse_http_base_url};
use url::Url;

use crate::problem::ApiError;

/// Parses and validates an `http://` or `https://` URL with a host and no embedded credentials.
pub(crate) fn parse_http_url(raw: &str, domain: &str, field: &str) -> Result<Url, ApiError> {
    parse_http_base_url(raw.trim()).map_err(|err| {
        ApiError::bad_request(
            format!("{domain}.invalid_url"),
            format!("invalid {field}: {err}"),
        )
    })
}

/// Validates an outbound target URL using [`IpPolicy::verify_https_or_allowlisted`],
/// requiring `https://` unless the host is explicitly allowlisted with `allow_http_scheme`,
/// and maps failures into domain-prefixed `400 Bad Request` [`ApiError`] responses.
pub(crate) fn validate_outbound_https_or_allowlisted(
    raw: &str,
    policy: &IpPolicy,
    domain: &str,
    field: &str,
) -> Result<Url, ApiError> {
    let parsed = Url::parse(raw.trim()).map_err(|err| {
        ApiError::bad_request(
            format!("{domain}.invalid_url"),
            format!("invalid {field}: {err}"),
        )
    })?;
    policy
        .verify_https_or_allowlisted(&parsed)
        .map_err(|err| map_outbound_url_error(err, domain, field))?;
    Ok(parsed)
}

/// Validates a strict `https://` endpoint whose normalized host must appear in `allowed_hosts`
/// and satisfy [`IpPolicy::verify_url`] (blocking embedded credentials, IP literals, and SSRF).
pub(crate) fn validate_pinned_https_endpoint(
    raw: &str,
    allowed_hosts: &[&str],
    policy: &IpPolicy,
    domain: &str,
    field: &str,
) -> Result<Url, ApiError> {
    let parsed = parse_http_url(raw, domain, field)?;
    if parsed.scheme() != "https" {
        return Err(ApiError::bad_request(
            format!("{domain}.https_required"),
            format!("{field} must use https:// scheme"),
        ));
    }
    let host = parsed
        .host_str()
        .map(|h| h.trim_end_matches('.').to_ascii_lowercase())
        .ok_or_else(|| {
            ApiError::bad_request(
                format!("{domain}.invalid_url"),
                format!("{field} must specify a host"),
            )
        })?;
    if !allowed_hosts.iter().any(|&allowed| host == allowed) {
        return Err(ApiError::bad_request(
            format!("{domain}.disallowed_endpoint_host"),
            format!(
                "{field} host '{host}' is not an allowed endpoint (expected one of: {})",
                allowed_hosts.join(", ")
            ),
        ));
    }
    policy.verify_url(&parsed).map_err(|err| {
        ApiError::bad_request(
            format!("{domain}.ssrf_blocked"),
            format!("{field} rejected by SSRF policy: {err}"),
        )
    })?;
    Ok(parsed)
}

fn map_outbound_url_error(err: OutboundUrlError, domain: &str, field: &str) -> ApiError {
    match err {
        OutboundUrlError::UnsupportedScheme { scheme } => ApiError::bad_request(
            format!("{domain}.invalid_scheme"),
            format!("unsupported {field} scheme '{scheme}'; expected https://"),
        ),
        OutboundUrlError::HttpsRequired { .. } => ApiError::bad_request(
            format!("{domain}.https_required"),
            format!("{field} must use https:// unless host is explicitly allowlisted"),
        ),
        OutboundUrlError::SsrfBlocked(NetError::InvalidUrl(reason)) => ApiError::bad_request(
            format!("{domain}.invalid_url"),
            format!("invalid {field}: {reason}"),
        ),
        OutboundUrlError::SsrfBlocked(net_err) => ApiError::bad_request(
            format!("{domain}.ssrf_blocked"),
            format!("{field} rejected by SSRF policy: {net_err}"),
        ),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn outbound_https_or_allowlisted_handles_trailing_dots_and_ssrf() {
        let strict = IpPolicy::strict();
        assert!(
            validate_outbound_https_or_allowlisted(
                "https://hooks.example.com/events",
                &strict,
                "webhook",
                "webhook URL",
            )
            .is_ok()
        );

        let err = validate_outbound_https_or_allowlisted(
            "http://hooks.example.com/events",
            &strict,
            "webhook",
            "webhook URL",
        )
        .unwrap_err();
        assert_eq!(err.problem.status, 400);
        assert_eq!(err.problem.error_code, "webhook.https_required");

        let ssrf = validate_outbound_https_or_allowlisted(
            "http://127.0.0.1:8080/hook",
            &strict,
            "webhook",
            "webhook URL",
        )
        .unwrap_err();
        assert_eq!(ssrf.problem.status, 400);
        assert_eq!(ssrf.problem.error_code, "webhook.ssrf_blocked");

        let allowlisted = IpPolicy::strict().with_allowed_host("internal.peer.local.");
        assert!(
            validate_outbound_https_or_allowlisted(
                "http://INTERNAL.PEER.LOCAL./hook",
                &allowlisted,
                "webhook",
                "webhook URL",
            )
            .is_ok()
        );

        let https_only = IpPolicy::strict()
            .https_only()
            .with_allowed_host("internal.peer.local");
        let denied = validate_outbound_https_or_allowlisted(
            "http://internal.peer.local/hook",
            &https_only,
            "webhook",
            "webhook URL",
        )
        .unwrap_err();
        assert_eq!(denied.problem.error_code, "webhook.https_required");
    }

    #[test]
    fn pinned_https_endpoint_enforces_scheme_host_and_credentials() {
        let policy = IpPolicy::strict();
        assert!(
            validate_pinned_https_endpoint(
                "https://accounts.google.com./o/oauth2/v2/auth",
                &["accounts.google.com"],
                &policy,
                "gmail",
                "authorization_endpoint",
            )
            .is_ok()
        );

        let bad_host = validate_pinned_https_endpoint(
            "https://evil.example/oauth",
            &["accounts.google.com"],
            &policy,
            "gmail",
            "authorization_endpoint",
        )
        .unwrap_err();
        assert_eq!(
            bad_host.problem.error_code,
            "gmail.disallowed_endpoint_host"
        );

        let plain_http = validate_pinned_https_endpoint(
            "http://accounts.google.com/oauth",
            &["accounts.google.com"],
            &policy,
            "gmail",
            "authorization_endpoint",
        )
        .unwrap_err();
        assert_eq!(plain_http.problem.error_code, "gmail.https_required");

        let creds = validate_pinned_https_endpoint(
            "https://user:pass@accounts.google.com/oauth",
            &["accounts.google.com"],
            &policy,
            "gmail",
            "authorization_endpoint",
        )
        .unwrap_err();
        assert_eq!(creds.problem.error_code, "gmail.invalid_url");
    }
}
