//! RFC 8621 `Identity/get` discovery and strict wildcard identity resolution
//! (exact-match precedence with strict domain-boundary enforcement for `*@domain`).

use core_model::{AccountId, IdentityVerificationState, SenderIdentity};
use engine::{DriverCtx, DriverResult};
use serde::{Deserialize, Serialize};

use crate::client::{Invocation, JmapClient};
use crate::session::{CAPABILITY_CORE, CAPABILITY_SUBMISSION};
use crate::sync::JmapEmailAddress;

/// RFC 8621 Section 6 Identity object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JmapIdentity {
    pub id: String,
    #[serde(default)]
    pub name: String,
    pub email: String,
    #[serde(default)]
    pub reply_to: Option<Vec<JmapEmailAddress>>,
    #[serde(default)]
    pub bcc: Option<Vec<JmapEmailAddress>>,
    #[serde(default)]
    pub text_signature: Option<String>,
    #[serde(default)]
    pub html_signature: Option<String>,
    #[serde(default)]
    pub may_delete: bool,
}

impl JmapIdentity {
    /// Returns `true` when this identity represents a domain wildcard (`*@example.com`).
    #[must_use]
    pub fn is_wildcard(&self) -> bool {
        wildcard_domain(&self.email).is_some()
    }

    /// Converts this JMAP identity into a canonical [`SenderIdentity`].
    #[must_use]
    pub fn to_sender_identity(&self, account_id: AccountId, is_default: bool) -> SenderIdentity {
        SenderIdentity {
            id: self.id.clone(),
            account_id,
            email: self.email.clone(),
            display_name: (!self.name.trim().is_empty()).then(|| self.name.clone()),
            reply_to: self
                .reply_to
                .as_ref()
                .and_then(|v| v.first())
                .map(|a| a.email.clone()),
            auto_cc: Vec::new(),
            auto_bcc: self
                .bcc
                .as_ref()
                .map(|list| list.iter().map(|a| a.email.clone()).collect())
                .unwrap_or_default(),
            is_wildcard: self.is_wildcard(),
            is_default,
            verification_state: IdentityVerificationState::Verified,
            delivery_enabled: true,
            signature_id: None,
        }
    }
}

/// How a requested `From` address matched a discovered [`JmapIdentity`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentityMatchKind {
    /// Exact case-insensitive email match (always takes precedence over wildcard).
    Exact,
    /// Domain wildcard match (`*@example.com` -> `alias@example.com`) with strict domain boundary.
    Wildcard,
}

/// Outcome of matching a requested sender address against discovered JMAP identities.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedIdentity {
    pub identity: JmapIdentity,
    pub match_kind: IdentityMatchKind,
    pub normalized_from: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct IdentityGetResponse {
    list: Vec<JmapIdentity>,
}

/// Discovers all sender identities for the submission account via RFC 8621 `Identity/get`.
pub async fn list_identities(
    client: &JmapClient,
    ctx: &DriverCtx,
) -> DriverResult<Vec<JmapIdentity>> {
    let (_session, account_id) = client.submission_session_and_account(ctx).await?;
    let call = Invocation::new(
        "Identity/get",
        serde_json::json!({
            "accountId": account_id,
            "ids": serde_json::Value::Null
        }),
        "id0",
    );
    let resp = client
        .call_batch(
            ctx,
            vec![CAPABILITY_CORE.to_owned(), CAPABILITY_SUBMISSION.to_owned()],
            vec![call],
        )
        .await?;
    let parsed: IdentityGetResponse = resp.take_method_response("Identity/get", "id0")?;
    Ok(parsed.list)
}

/// Resolves `requested_from` against `identities` with:
/// 1. Exact case-insensitive match precedence (`alice@example.com` beats `*@example.com`),
/// 2. Strict domain-boundary wildcard matching (`*@example.com` matches `alias@example.com`,
///    and rejects `alias@evil-example.com`, `alias@sub.example.com`, and `alias@example.com.evil`).
#[must_use]
pub fn match_identity(
    identities: &[JmapIdentity],
    requested_from: &str,
) -> Option<ResolvedIdentity> {
    let (req_local, req_domain) = parse_concrete_address(requested_from)?;
    let normalized_from = format!("{req_local}@{req_domain}");

    // Pass 1: exact match precedence.
    for identity in identities {
        if let Some((id_local, id_domain)) = parse_concrete_address(&identity.email)
            && id_local == req_local
            && id_domain == req_domain
        {
            return Some(ResolvedIdentity {
                identity: identity.clone(),
                match_kind: IdentityMatchKind::Exact,
                normalized_from,
            });
        }
    }

    // Pass 2: strict domain-boundary wildcard match (*@domain).
    for identity in identities {
        if let Some(id_domain) = wildcard_domain(&identity.email)
            && id_domain == req_domain
        {
            return Some(ResolvedIdentity {
                identity: identity.clone(),
                match_kind: IdentityMatchKind::Wildcard,
                normalized_from,
            });
        }
    }

    None
}

fn strip_angle_brackets(raw: &str) -> Option<&str> {
    if raw.is_empty() || raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return None;
    }
    let unwrapped = raw
        .strip_prefix('<')
        .and_then(|s| s.strip_suffix('>'))
        .unwrap_or(raw);
    if unwrapped.is_empty()
        || unwrapped
            .bytes()
            .any(|b| matches!(b, b'<' | b'>' | b',' | b';' | b'"' | b'\\'))
    {
        return None;
    }
    Some(unwrapped)
}

fn normalize_valid_domain(raw_domain: &str) -> Option<String> {
    let without_trailing_dot = raw_domain.strip_suffix('.').unwrap_or(raw_domain);
    if without_trailing_dot.is_empty()
        || without_trailing_dot.contains('@')
        || without_trailing_dot.contains('*')
        || without_trailing_dot.starts_with('.')
        || without_trailing_dot.ends_with('.')
        || without_trailing_dot.split('.').any(str::is_empty)
    {
        return None;
    }
    Some(without_trailing_dot.to_ascii_lowercase())
}

fn parse_concrete_address(raw: &str) -> Option<(String, String)> {
    let cleaned = strip_angle_brackets(raw)?;
    let (local, domain) = cleaned.split_once('@')?;
    if local.is_empty() || local.contains('*') {
        return None;
    }
    let normalized_domain = normalize_valid_domain(domain)?;
    Some((local.to_ascii_lowercase(), normalized_domain))
}

fn wildcard_domain(raw: &str) -> Option<String> {
    let cleaned = strip_angle_brackets(raw)?;
    let domain = cleaned.strip_prefix("*@")?;
    normalize_valid_domain(domain)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn mk_identity(id: &str, email: &str) -> JmapIdentity {
        JmapIdentity {
            id: id.to_owned(),
            name: id.to_owned(),
            email: email.to_owned(),
            reply_to: None,
            bcc: None,
            text_signature: None,
            html_signature: None,
            may_delete: true,
        }
    }

    #[test]
    fn exact_match_takes_precedence_over_wildcard() {
        let identities = vec![
            mk_identity("id-wild", "*@example.com"),
            mk_identity("id-exact", "alice@example.com"),
        ];

        let exact = match_identity(&identities, "Alice@Example.COM").unwrap();
        assert_eq!(exact.identity.id, "id-exact");
        assert_eq!(exact.match_kind, IdentityMatchKind::Exact);

        let wild = match_identity(&identities, "billing+2026@example.com").unwrap();
        assert_eq!(wild.identity.id, "id-wild");
        assert_eq!(wild.match_kind, IdentityMatchKind::Wildcard);
    }

    #[test]
    fn wildcard_enforces_strict_domain_boundary() {
        let identities = vec![mk_identity("id-wild", "*@example.com")];

        assert!(match_identity(&identities, "alias@example.com").is_some());
        assert!(match_identity(&identities, "alias@EXAMPLE.COM").is_some());
        assert!(match_identity(&identities, "<alias@example.com>").is_some());
        assert!(match_identity(&identities, "alias@evil-example.com").is_none());
        assert!(match_identity(&identities, "alias@sub.example.com").is_none());
        assert!(match_identity(&identities, "alias@example.com.evil.org").is_none());
        assert!(match_identity(&identities, "@example.com").is_none());
        assert!(match_identity(&identities, "*@example.com").is_none());
        assert!(match_identity(&identities, "user@a@example.com").is_none());
        // Whitespace, CR/LF, empty local parts, and malformed domains must be rejected.
        assert!(match_identity(&identities, " alias@example.com").is_none());
        assert!(match_identity(&identities, "alias@example.com ").is_none());
        assert!(match_identity(&identities, "alias@example.com\r\n").is_none());
        assert!(match_identity(&identities, "\nalias@example.com").is_none());
        assert!(match_identity(&identities, "al ias@example.com").is_none());
        assert!(match_identity(&identities, "alias@.example.com").is_none());
        assert!(match_identity(&identities, "alias@example..com").is_none());
    }
}
