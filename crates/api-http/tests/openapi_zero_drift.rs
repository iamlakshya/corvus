//! Zero-drift contract test asserting live `api_http::openapi_spec()` matches
//! committed `openapi/openapi.v1.json` byte-for-byte.
//!
//! To regenerate `openapi/openapi.v1.json` after intentional route or schema changes:
//! `UPDATE_OPENAPI=1 cargo test -p api-http --test openapi_zero_drift`

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;

use api_http::{openapi_json_pretty, openapi_spec};

fn committed_openapi_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates/")
        .parent()
        .expect("repo root")
        .join("openapi")
        .join("openapi.v1.json")
}

#[test]
fn openapi_v1_json_has_zero_drift_against_live_spec() {
    let live_json = openapi_json_pretty().expect("serialize live OpenAPI 3.1 spec");
    let spec_path = committed_openapi_path();

    if std::env::var("UPDATE_OPENAPI").ok().as_deref() == Some("1") {
        if let Some(parent) = spec_path.parent() {
            std::fs::create_dir_all(parent).expect("create openapi directory");
        }
        std::fs::write(&spec_path, &live_json).expect("write openapi/openapi.v1.json");
    }

    let committed = std::fs::read_to_string(&spec_path).unwrap_or_else(|err| {
        panic!(
            "failed to read {}: {err}\nRegenerate with:\n  UPDATE_OPENAPI=1 cargo test -p api-http --test openapi_zero_drift",
            spec_path.display()
        )
    });

    assert_eq!(
        committed, live_json,
        "openapi/openapi.v1.json has drifted from live api_http::openapi_spec()!\n\
         Regenerate with:\n  UPDATE_OPENAPI=1 cargo test -p api-http --test openapi_zero_drift"
    );
}

#[test]
fn openapi_spec_covers_all_required_v1_paths_and_security_scheme() {
    let spec = openapi_spec();
    let json: serde_json::Value =
        serde_json::to_value(&spec).expect("convert OpenAPI spec to serde_json::Value");

    assert_eq!(json["openapi"], "3.1.0");
    assert!(json["components"]["securitySchemes"]["bearer_auth"].is_object());
    assert!(json["components"]["schemas"]["ProblemDetails"].is_object());

    let paths = json["paths"].as_object().expect("paths object");
    let required_paths = [
        "/healthz",
        "/readyz",
        "/llms.txt",
        "/v1/capabilities",
        "/v1/policy",
        "/v1/accounts",
        "/v1/accounts/{id}",
        "/v1/providers/discover",
        "/v1/profiles",
        "/v1/principals",
        "/v1/principals/{id}/revoke",
        "/v1/accounts/{acc}/containers",
        "/v1/accounts/{acc}/labels",
        "/v1/accounts/{acc}/labels/{id}",
        "/v1/accounts/{acc}/threads",
        "/v1/accounts/{acc}/threads/{id}",
        "/v1/accounts/{acc}/threads/{id}/context",
        "/v1/accounts/{acc}/messages",
        "/v1/accounts/{acc}/messages/{id}",
        "/v1/accounts/{acc}/messages/{id}/content",
        "/v1/accounts/{acc}/attachments/{id}",
        "/v1/search",
        "/v1/accounts/{acc}/messages/{id}/read",
        "/v1/accounts/{acc}/messages/{id}/star",
        "/v1/accounts/{acc}/messages/{id}/archive",
        "/v1/accounts/{acc}/messages/{id}/trash",
        "/v1/accounts/{acc}/messages/{id}/spam",
        "/v1/accounts/{acc}/messages/{id}/labels",
        "/v1/accounts/{acc}/messages/{id}/containers",
        "/v1/accounts/{acc}/messages/mark-all-read",
        "/v1/accounts/{acc}/messages/{id}/purge",
        "/v1/accounts/{acc}/drafts",
        "/v1/accounts/{acc}/drafts/{id}",
        "/v1/accounts/{acc}/drafts/{id}/attachments",
        "/v1/accounts/{acc}/drafts/{id}/attachments/{attachment_id}",
        "/v1/accounts/{acc}/messages/preflight",
        "/v1/accounts/{acc}/messages/send",
        "/v1/accounts/{acc}/messages/{id}/reply",
        "/v1/accounts/{acc}/drafts/{id}/send",
        "/v1/accounts/{acc}/threads/{id}/snooze",
        "/v1/accounts/{acc}/messages/{id}/reminder",
        "/v1/accounts/{acc}/blocked-senders",
        "/v1/accounts/{acc}/blocked-senders/{address}",
        "/v1/approvals",
        "/v1/approvals/{id}/approve",
        "/v1/approvals/{id}/reject",
        "/v1/audit",
        "/v1/audit/{id}/undo",
        "/v1/webhooks",
        "/v1/webhooks/{id}",
        "/v1/webhooks/{id}/rotate-secret",
        "/v1/events/stream",
        "/v1/ws",
    ];

    for p in required_paths {
        assert!(
            paths.contains_key(p),
            "expected OpenAPI path '{p}' to be registered"
        );
    }
}

#[test]
fn axum_router_registers_all_routes_without_conflict() {
    let _router = api_http::routes::api_routes();
}

fn collect_schema_refs(val: &serde_json::Value, out: &mut Vec<String>) {
    match val {
        serde_json::Value::Object(map) => {
            if let Some(r) = map.get("$ref").and_then(serde_json::Value::as_str) {
                out.push(r.to_owned());
            }
            for v in map.values() {
                collect_schema_refs(v, out);
            }
        }
        serde_json::Value::Array(items) => {
            for v in items {
                collect_schema_refs(v, out);
            }
        }
        _ => {}
    }
}

#[test]
fn every_schema_reference_resolves() {
    let spec = serde_json::to_value(openapi_spec()).expect("serialize OpenAPI spec");
    let schemas = spec["components"]["schemas"]
        .as_object()
        .expect("schemas object");
    let mut refs = Vec::new();
    collect_schema_refs(&spec, &mut refs);
    assert!(!refs.is_empty());
    for r in refs {
        let name = r
            .strip_prefix("#/components/schemas/")
            .unwrap_or_else(|| panic!("unexpected $ref format: {r}"));
        assert!(schemas.contains_key(name), "dangling $ref '{r}'");
    }
}
