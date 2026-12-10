//! Strict path normalization, traversal defense, same-origin `Destination` URL
//! validation, percent-encoding, and deterministic entity ID derivation.

use std::fmt::Write as _;

use core_model::{AccountId, FileNodeId, FileSpaceId};
use engine::{DriverError, DriverResult};
use percent_encoding::{AsciiSet, CONTROLS, percent_decode_str, utf8_percent_encode};
use sha2::{Digest, Sha256};
use url::Url;
use uuid::Uuid;

/// RFC 3986 path-segment encoding set preserving unreserved characters and common filename punctuation.
const PATH_SEGMENT_ENCODE_SET: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'%')
    .add(b'/')
    .add(b'<')
    .add(b'>')
    .add(b'?')
    .add(b'\\')
    .add(b'^')
    .add(b'`')
    .add(b'{')
    .add(b'|')
    .add(b'}');

/// Maximum permitted normalized path byte length.
pub const MAX_PATH_BYTES: usize = 4096;

/// Maximum iterative percent-decoding rounds checked for multi-encoded traversal smuggling.
const MAX_PERCENT_DECODE_ROUNDS: usize = 8;

/// Normalizes a [`core_model::FileSpace::root_path`] into canonical form (`"/"` or `"/a/b"`).
///
/// Rejects NUL bytes, control characters, backslashes, `..`/`.` segments, and
/// percent-encoded traversal tokens.
pub fn normalize_space_root(raw: &str) -> DriverResult<String> {
    normalize_path_inner(raw, "file space root_path")
}

/// Normalizes a space-relative path into canonical form (`"/"` or `"/docs/report.pdf"`).
///
/// Rejects NUL bytes, control characters, backslashes, `..`/`.` segments, and
/// percent-encoded traversal tokens (`%2e`, `%2f`, `%5c`, `%00`).
pub fn normalize_relative_path(raw: &str) -> DriverResult<String> {
    normalize_path_inner(raw, "file path")
}

fn normalize_path_inner(raw: &str, label: &str) -> DriverResult<String> {
    if raw.len() > MAX_PATH_BYTES {
        return Err(DriverError::InvalidInput {
            detail: format!("{label} exceeds maximum length of {MAX_PATH_BYTES} bytes"),
        });
    }
    reject_forbidden_raw_chars(raw, label)?;
    reject_encoded_traversal(raw, label)?;

    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "/" {
        return Ok("/".to_owned());
    }

    let mut clean_segments: Vec<&str> = Vec::new();
    for segment in trimmed.split('/') {
        if segment.is_empty() {
            continue;
        }
        if segment == "." || segment == ".." {
            return Err(DriverError::InvalidInput {
                detail: format!("{label} contains forbidden traversal segment '{segment}'"),
            });
        }
        if clean_segments.is_empty() && is_windows_drive_prefix(segment) {
            return Err(DriverError::InvalidInput {
                detail: format!("{label} contains forbidden Windows drive prefix '{segment}'"),
            });
        }
        clean_segments.push(segment);
    }

    if clean_segments.is_empty() {
        return Ok("/".to_owned());
    }

    let mut out = String::with_capacity(trimmed.len() + 1);
    for seg in clean_segments {
        out.push('/');
        out.push_str(seg);
    }
    Ok(out)
}

fn reject_forbidden_raw_chars(raw: &str, label: &str) -> DriverResult<()> {
    for b in raw.bytes() {
        if b == 0 {
            return Err(DriverError::InvalidInput {
                detail: format!("{label} contains forbidden NUL byte"),
            });
        }
        if b < 0x20 || b == 0x7f {
            return Err(DriverError::InvalidInput {
                detail: format!("{label} contains forbidden control character 0x{b:02x}"),
            });
        }
        if b == b'\\' {
            return Err(DriverError::InvalidInput {
                detail: format!("{label} contains forbidden backslash separator"),
            });
        }
    }
    Ok(())
}

fn is_windows_drive_prefix(segment: &str) -> bool {
    let bytes = segment.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

fn reject_encoded_traversal(raw: &str, label: &str) -> DriverResult<()> {
    if !raw.contains('%') {
        return Ok(());
    }
    let mut current = raw.to_owned();
    for _ in 0..MAX_PERCENT_DECODE_ROUNDS {
        let lower = current.to_ascii_lowercase();
        for forbidden in ["%00", "%2f", "%5c", "%2e"] {
            if lower.contains(forbidden) {
                return Err(DriverError::InvalidInput {
                    detail: format!(
                        "{label} contains forbidden percent-encoded token '{forbidden}'"
                    ),
                });
            }
        }
        if !current.contains('%') {
            return Ok(());
        }
        let decoded = percent_decode_str(&current)
            .decode_utf8()
            .map_err(|err| DriverError::InvalidInput {
                detail: format!("{label} contains invalid UTF-8 percent-encoding: {err}"),
            })?
            .into_owned();
        reject_forbidden_raw_chars(&decoded, label)?;
        let mut first_non_empty = true;
        for seg in decoded.split('/') {
            if seg.is_empty() {
                continue;
            }
            if seg == "." || seg == ".." {
                return Err(DriverError::InvalidInput {
                    detail: format!("{label} decodes to forbidden traversal segment '{seg}'"),
                });
            }
            if first_non_empty && is_windows_drive_prefix(seg) {
                return Err(DriverError::InvalidInput {
                    detail: format!("{label} decodes to forbidden Windows drive prefix '{seg}'"),
                });
            }
            first_non_empty = false;
        }
        if decoded == current {
            return Ok(());
        }
        current = decoded;
    }
    Err(DriverError::InvalidInput {
        detail: format!("{label} contains excessive nested percent-encoding"),
    })
}

/// Joins a normalized `root_path` and `relative_path`, guaranteeing the resolved
/// path cannot escape `root_path`.
pub fn resolve_under_root(root_path: &str, relative_path: &str) -> DriverResult<String> {
    let root = normalize_space_root(root_path)?;
    let rel = normalize_relative_path(relative_path)?;

    let joined = if root == "/" {
        rel
    } else if rel == "/" {
        root.clone()
    } else {
        format!("{root}{rel}")
    };

    if !is_contained_in_root(&root, &joined) {
        return Err(DriverError::InvalidInput {
            detail: format!("resolved path '{joined}' escapes file space root '{root}'"),
        });
    }
    Ok(joined)
}

/// Returns `true` iff `candidate` is equal to `root` or strictly nested beneath `root`
/// on a `/` path-segment boundary.
#[must_use]
pub fn is_contained_in_root(root: &str, candidate: &str) -> bool {
    if root == "/" {
        return candidate.starts_with('/');
    }
    candidate == root
        || candidate
            .strip_prefix(root)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Strips `root_path` from an upstream server path (e.g. decoded WebDAV `href`)
/// to produce a canonical space-relative path (`"/"` or `"/a/b"`).
pub fn strip_root_prefix(root_path: &str, server_path: &str) -> DriverResult<String> {
    let root = normalize_space_root(root_path)?;
    let decoded = percent_decode_str(server_path)
        .decode_utf8()
        .map_err(|err| DriverError::InvalidInput {
            detail: format!("invalid UTF-8 in server path '{server_path}': {err}"),
        })?;
    let trimmed = decoded.trim_end_matches('/');
    let normalized_server = if trimmed.is_empty() {
        "/".to_owned()
    } else {
        normalize_path_inner(trimmed, "server href path")?
    };

    if !is_contained_in_root(&root, &normalized_server) {
        return Err(DriverError::InvalidInput {
            detail: format!("server path '{normalized_server}' lies outside root '{root}'"),
        });
    }

    if root == "/" {
        return Ok(normalized_server);
    }
    let suffix = normalized_server
        .strip_prefix(root.as_str())
        .unwrap_or_default();
    if suffix.is_empty() {
        Ok("/".to_owned())
    } else {
        normalize_relative_path(suffix)
    }
}

/// Encodes each path segment for safe HTTP URL construction while keeping `/` separators.
#[must_use]
pub fn encode_url_path(canonical_path: &str) -> String {
    if canonical_path == "/" || canonical_path.is_empty() {
        return "/".to_owned();
    }
    let mut encoded = String::with_capacity(canonical_path.len() + 8);
    for seg in canonical_path.split('/').filter(|s| !s.is_empty()) {
        encoded.push('/');
        encoded.push_str(&utf8_percent_encode(seg, PATH_SEGMENT_ENCODE_SET).to_string());
    }
    if encoded.is_empty() {
        "/".to_owned()
    } else {
        encoded
    }
}

/// Builds a target HTTP(S) URL by placing `canonical_server_path` onto `base_url`'s origin.
pub fn build_origin_url(base_url: &Url, canonical_server_path: &str) -> DriverResult<Url> {
    match base_url.scheme() {
        "http" | "https" => {}
        other => {
            return Err(DriverError::InvalidInput {
                detail: format!("base URL uses disallowed scheme '{other}'"),
            });
        }
    }
    if !base_url.username().is_empty() || base_url.password().is_some() {
        return Err(DriverError::InvalidInput {
            detail: "base URL must not contain embedded credentials".to_owned(),
        });
    }
    let mut out = base_url.clone();
    out.set_query(None);
    out.set_fragment(None);
    out.set_path(&encode_url_path(canonical_server_path));
    Ok(out)
}

/// Validates a WebDAV `Destination` URL against `base_url` and `root_path`:
/// - Exact same scheme (`http`/`https`), host (case-insensitive), and effective port
/// - Zero embedded userinfo (`user:pass@`)
/// - Zero query/fragment smuggling
/// - Path contains no traversal segments and stays strictly inside `root_path`
pub fn validate_same_origin_destination(
    base_url: &Url,
    dest_url: &Url,
    root_path: &str,
) -> DriverResult<Url> {
    match dest_url.scheme() {
        "http" | "https" => {}
        other => {
            return Err(DriverError::InvalidInput {
                detail: format!("Destination URL uses disallowed scheme '{other}'"),
            });
        }
    }
    if !dest_url.username().is_empty() || dest_url.password().is_some() {
        return Err(DriverError::InvalidInput {
            detail: "Destination URL must not contain embedded credentials".to_owned(),
        });
    }
    if dest_url.scheme() != base_url.scheme() {
        return Err(DriverError::InvalidInput {
            detail: format!(
                "Destination scheme '{}' does not match base scheme '{}'",
                dest_url.scheme(),
                base_url.scheme()
            ),
        });
    }
    let base_host = base_url
        .host_str()
        .map(str::to_ascii_lowercase)
        .ok_or_else(|| DriverError::InvalidInput {
            detail: "base URL is missing a host".to_owned(),
        })?;
    let dest_host = dest_url
        .host_str()
        .map(str::to_ascii_lowercase)
        .ok_or_else(|| DriverError::InvalidInput {
            detail: "Destination URL is missing a host".to_owned(),
        })?;
    if base_host != dest_host {
        return Err(DriverError::InvalidInput {
            detail: format!(
                "Destination host '{dest_host}' violates same-origin policy (expected '{base_host}')"
            ),
        });
    }
    if base_url.port_or_known_default() != dest_url.port_or_known_default() {
        return Err(DriverError::InvalidInput {
            detail: "Destination port violates same-origin policy".to_owned(),
        });
    }
    if dest_url.query().is_some() || dest_url.fragment().is_some() {
        return Err(DriverError::InvalidInput {
            detail: "Destination URL must not carry query or fragment components".to_owned(),
        });
    }

    // Verify decoded destination path stays strictly inside `root_path`.
    let _ = strip_root_prefix(root_path, dest_url.path())?;
    Ok(dest_url.clone())
}

/// Extracts the parent canonical path and leaf filename for a non-root canonical path.
///
/// For `"/docs/report.pdf"`, returns `("/docs", "report.pdf")`.
/// For `"/report.pdf"`, returns `("/", "report.pdf")`.
pub fn split_parent_and_name(canonical_path: &str) -> DriverResult<(String, String)> {
    let norm = normalize_relative_path(canonical_path)?;
    if norm == "/" {
        return Err(DriverError::InvalidInput {
            detail: "root path '/' has no parent directory or file name".to_owned(),
        });
    }
    match norm.rsplit_once('/') {
        Some(("", name)) => Ok(("/".to_owned(), name.to_owned())),
        Some((parent, name)) => Ok((parent.to_owned(), name.to_owned())),
        None => Ok(("/".to_owned(), norm)),
    }
}

/// Returns the leaf name for a canonical path (`"/"` yields `""`).
#[must_use]
pub fn basename(canonical_path: &str) -> &str {
    let trimmed = canonical_path.trim_end_matches('/');
    if trimmed.is_empty() {
        return "";
    }
    trimmed.rsplit_once('/').map_or(trimmed, |(_, name)| name)
}

/// Computes lowercase hexadecimal SHA-256 of `data`.
#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    hex_encode(&digest)
}

/// Encodes raw bytes as lowercase hexadecimal.
#[must_use]
pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Deterministically derives a stable [`FileSpaceId`] from `(account_id, namespace, key)`.
#[must_use]
pub fn derive_space_id(account_id: AccountId, namespace: &str, key: &str) -> FileSpaceId {
    FileSpaceId::from_uuid(derive_deterministic_uuid(
        account_id, "space", namespace, key,
    ))
}

/// Deterministically derives a stable [`FileNodeId`] from `(account_id, space_id, key)`.
#[must_use]
pub fn derive_node_id(account_id: AccountId, space_id: FileSpaceId, key: &str) -> FileNodeId {
    let ns = space_id.to_string();
    FileNodeId::from_uuid(derive_deterministic_uuid(account_id, "node", &ns, key))
}

fn derive_deterministic_uuid(
    account_id: AccountId,
    kind: &str,
    namespace: &str,
    key: &str,
) -> Uuid {
    let mut hasher = Sha256::new();
    hasher.update(b"corvus.files.v1:");
    hasher.update(kind.as_bytes());
    hasher.update(b":");
    hasher.update(account_id.as_uuid().as_bytes());
    hasher.update(b":");
    hasher.update(namespace.as_bytes());
    hasher.update(b":");
    hasher.update(key.as_bytes());
    let digest = hasher.finalize();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    // Stamp RFC 4122 version 5 + variant 1 bits.
    bytes[6] = (bytes[6] & 0x0f) | 0x50;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Uuid::from_bytes(bytes)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn path_normalization_rejects_traversal_and_control_bytes() {
        assert_eq!(normalize_relative_path("").unwrap(), "/");
        assert_eq!(normalize_relative_path("/").unwrap(), "/");
        assert_eq!(
            normalize_relative_path("docs/a.txt").unwrap(),
            "/docs/a.txt"
        );
        assert_eq!(
            normalize_relative_path("/docs//nested/file.txt/").unwrap(),
            "/docs/nested/file.txt"
        );

        for bad in [
            "/../etc/passwd",
            "/docs/../../secret",
            "/docs/./hidden",
            "/docs/%2e%2e/secret",
            "/docs/%2E%2e/secret",
            "/docs/%252e%252e/secret",
            "/docs/%25252e%25252e/secret",
            "/docs/%252fsecret",
            "/docs/%255csecret",
            "/docs/%2500secret",
            "/docs/foo%2fbar",
            "/docs/foo\\bar",
            "/docs/nul\0byte",
            "/docs/ctrl\r\nheader",
            "C:/Windows/System32",
            "/C:/Windows/System32",
            "c:secret.txt",
            "/%43%3a/Windows",
        ] {
            assert!(
                normalize_relative_path(bad).is_err(),
                "expected rejection for '{bad}'"
            );
        }
    }

    #[test]
    fn resolve_and_strip_enforce_root_containment() {
        assert_eq!(
            resolve_under_root("/dav/alice", "/reports/q4.pdf").unwrap(),
            "/dav/alice/reports/q4.pdf"
        );
        assert_eq!(resolve_under_root("/dav/alice", "/").unwrap(), "/dav/alice");
        assert_eq!(
            strip_root_prefix("/dav/alice", "/dav/alice/reports/q4%20final.pdf").unwrap(),
            "/reports/q4 final.pdf"
        );
        assert!(strip_root_prefix("/dav/alice", "/dav/alice2/other.txt").is_err());
        assert!(strip_root_prefix("/dav/alice", "/dav/bob/secret.txt").is_err());
    }

    #[test]
    fn same_origin_destination_blocks_cross_origin_and_root_escape() {
        let base = Url::parse("https://cloud.example.com/dav/alice").unwrap();
        let ok = Url::parse("https://cloud.example.com/dav/alice/archive/doc.txt").unwrap();
        assert!(validate_same_origin_destination(&base, &ok, "/dav/alice").is_ok());

        let cross_host = Url::parse("https://evil.example.com/dav/alice/doc.txt").unwrap();
        assert!(validate_same_origin_destination(&base, &cross_host, "/dav/alice").is_err());

        let downgrade = Url::parse("http://cloud.example.com/dav/alice/doc.txt").unwrap();
        assert!(validate_same_origin_destination(&base, &downgrade, "/dav/alice").is_err());

        let cross_port = Url::parse("https://cloud.example.com:8443/dav/alice/doc.txt").unwrap();
        assert!(validate_same_origin_destination(&base, &cross_port, "/dav/alice").is_err());

        let escape_root = Url::parse("https://cloud.example.com/dav/bob/doc.txt").unwrap();
        assert!(validate_same_origin_destination(&base, &escape_root, "/dav/alice").is_err());

        let userinfo = Url::parse("https://user:pass@cloud.example.com/dav/alice/doc.txt").unwrap();
        assert!(validate_same_origin_destination(&base, &userinfo, "/dav/alice").is_err());

        let double_encoded =
            Url::parse("https://cloud.example.com/dav/alice/%252e%252e/bob/doc.txt").unwrap();
        assert!(validate_same_origin_destination(&base, &double_encoded, "/dav/alice").is_err());

        let triple_encoded =
            Url::parse("https://cloud.example.com/dav/alice/%25252e%25252e/bob/doc.txt").unwrap();
        assert!(validate_same_origin_destination(&base, &triple_encoded, "/dav/alice").is_err());
    }
}
