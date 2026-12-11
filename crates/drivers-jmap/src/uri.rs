//! RFC 8620 URL validation, credential-exfiltration origin/downgrade defense,
//! and RFC 6570 URI template expansion with dot-segment traversal protection.

use engine::{DriverError, DriverResult};
use percent_encoding::{AsciiSet, CONTROLS, utf8_percent_encode};
use url::{Host, Url};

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

/// Validates that `url` uses `http`/`https`, contains no embedded userinfo credentials,
/// and specifies a non-empty host.
pub fn validate_http_url(url: &Url, label: &str) -> DriverResult<()> {
    match url.scheme() {
        "http" | "https" => {}
        other => {
            return Err(DriverError::InvalidInput {
                detail: format!("disallowed scheme '{other}' in JMAP {label} URL"),
            });
        }
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(DriverError::InvalidInput {
            detail: format!("embedded userinfo credentials are forbidden in JMAP {label} URL"),
        });
    }
    let Some(host) = url.host() else {
        return Err(DriverError::InvalidInput {
            detail: format!("JMAP {label} URL is missing a host"),
        });
    };
    if let Host::Domain(d) = host
        && normalize_host(d).is_empty()
    {
        return Err(DriverError::InvalidInput {
            detail: format!("JMAP {label} URL has an empty host"),
        });
    }
    Ok(())
}

/// Validates a discovered JMAP endpoint URL (`apiUrl`, `uploadUrl`, `downloadUrl`,
/// `eventSourceUrl`) against the trusted `session_url` to prevent:
/// - non-HTTP(S) schemes and embedded userinfo spoofing,
/// - HTTPS -> HTTP credential downgrade,
/// - Bearer / Basic credential exfiltration to untrusted external hosts.
///
/// Permits exact same host, strict subdomains of `session_url`'s domain host, or hosts
/// explicitly allowlisted in `allowed_endpoint_hosts` (exact host or `*.domain`).
pub fn validate_endpoint_url(
    session_url: &Url,
    target: &Url,
    label: &str,
    allowed_endpoint_hosts: &[String],
) -> DriverResult<()> {
    validate_http_url(target, label)?;

    if session_url.scheme() == "https" && target.scheme() != "https" {
        return Err(DriverError::InvalidInput {
            detail: format!(
                "refusing HTTPS->HTTP downgrade for JMAP {label} endpoint '{}'",
                target.origin().ascii_serialization()
            ),
        });
    }

    if !is_trusted_endpoint_host(session_url, target, allowed_endpoint_hosts) {
        return Err(DriverError::InvalidInput {
            detail: format!(
                "JMAP {label} host '{}' is not trusted for session origin '{}' (credential exfiltration blocked)",
                target.host_str().unwrap_or("<none>"),
                session_url.host_str().unwrap_or("<none>")
            ),
        });
    }

    Ok(())
}

/// Validates a URI template path-segment variable via canonical `runtime_net::http_util::validate_path_segment`
/// (blocking empty strings, `.`/`..`, separators, control chars, drive prefixes, and nested `%2e%2e`).
pub(crate) fn validate_template_segment(var_name: &'static str, value: &str) -> DriverResult<()> {
    runtime_net::http_util::validate_path_segment(var_name, value).map_err(|err| {
        DriverError::InvalidInput {
            detail: format!("JMAP URI template variable: {err}"),
        }
    })
}

/// Validates a URI template MIME media-type variable (which legitimately contains `/`, e.g.
/// `application/pdf`) against empty values, dot-segments, and control characters.
pub(crate) fn validate_template_media_type(
    var_name: &'static str,
    value: &str,
) -> DriverResult<()> {
    runtime_net::http_util::validate_header_value(var_name, value).map_err(|err| {
        DriverError::InvalidInput {
            detail: format!("JMAP URI template variable: {err}"),
        }
    })?;
    if value == "." || value == ".." {
        return Err(DriverError::InvalidInput {
            detail: format!(
                "JMAP URI template variable '{var_name}' must not be a dot-segment ('{value}')"
            ),
        });
    }
    Ok(())
}

/// Resolves a configured JMAP base origin or explicit session URL to the RFC 8620
/// discovery URL.
///
/// Enforces `http`/`https` scheme, rejects embedded userinfo credentials, and appends
/// `/.well-known/jmap` per RFC 8620 Section 2.2 when the path is empty or `/`.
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
    validate_http_url(&parsed, "session")?;
    if parsed.path().is_empty() || parsed.path() == "/" {
        parsed.set_path("/.well-known/jmap");
    }
    Ok(parsed)
}

/// Expands RFC 6570 Level 1 `{var}` as well as query `{?a,b}` / `{&a,b}` URI templates
/// with strict RFC 6570 unreserved percent-encoding and HTTP(S) URL validation.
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
                    output.extend(utf8_percent_encode(val, RFC6570_ENCODE_SET));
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
                output.extend(utf8_percent_encode(val, RFC6570_ENCODE_SET));
                first = false;
            }
        }
    }
    output.push_str(rest);

    let parsed = Url::parse(&output).map_err(|err| DriverError::InvalidInput {
        detail: format!("expanded JMAP URI '{output}' is invalid: {err}"),
    })?;
    validate_http_url(&parsed, "template")?;
    Ok(parsed)
}

fn normalize_host(host: &str) -> String {
    host.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn is_trusted_endpoint_host(
    session_url: &Url,
    target: &Url,
    allowed_endpoint_hosts: &[String],
) -> bool {
    let (Some(sess_host), Some(target_host)) = (session_url.host(), target.host()) else {
        return false;
    };

    match (sess_host, target_host) {
        (Host::Ipv4(a), Host::Ipv4(b)) => a == b,
        (Host::Ipv6(a), Host::Ipv6(b)) => a == b,
        (Host::Domain(s), Host::Domain(t)) => {
            let s_norm = normalize_host(s);
            let t_norm = normalize_host(t);
            if t_norm == s_norm {
                return true;
            }
            if s_norm.contains('.') && is_strict_subdomain(&t_norm, &s_norm) {
                return true;
            }
            matches_allowed_host(&t_norm, allowed_endpoint_hosts)
        }
        (_, Host::Domain(t)) => matches_allowed_host(&normalize_host(t), allowed_endpoint_hosts),
        _ => false,
    }
}

fn is_strict_subdomain(candidate: &str, parent: &str) -> bool {
    candidate
        .strip_suffix(parent)
        .is_some_and(|prefix| prefix.ends_with('.') && prefix.len() > 1)
}

fn matches_allowed_host(target_norm: &str, allowed_endpoint_hosts: &[String]) -> bool {
    allowed_endpoint_hosts.iter().any(|entry| {
        let trimmed = entry.trim();
        if let Some(rest) = trimmed.strip_prefix("*.") {
            let suffix = normalize_host(rest);
            !suffix.is_empty()
                && (target_norm == suffix || is_strict_subdomain(target_norm, &suffix))
        } else {
            let norm = normalize_host(trimmed);
            !norm.is_empty() && target_norm == norm
        }
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn resolve_session_url_appends_well_known_and_rejects_bad_schemes_or_userinfo() {
        let root = resolve_session_url("https://api.fastmail.com").unwrap();
        assert_eq!(root.as_str(), "https://api.fastmail.com/.well-known/jmap");

        let slash = resolve_session_url("https://jmap.example.org/").unwrap();
        assert_eq!(slash.as_str(), "https://jmap.example.org/.well-known/jmap");

        let explicit = resolve_session_url("https://jmap.example.org/jmap/session").unwrap();
        assert_eq!(explicit.as_str(), "https://jmap.example.org/jmap/session");

        assert!(resolve_session_url("file:///etc/passwd").is_err());
        assert!(resolve_session_url("ftp://jmap.example.org/session").is_err());
        assert!(resolve_session_url("https://user:pass@jmap.example.org/").is_err());
        assert!(resolve_session_url("https://spoof@jmap.example.org/").is_err());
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
