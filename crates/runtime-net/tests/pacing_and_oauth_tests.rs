#![allow(clippy::expect_used, clippy::unwrap_used)]
#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant as StdInstant};

use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use chrono::{Duration as ChronoDuration, TimeZone, Utc};
use tokio::time::Instant as TokioInstant;

use runtime_net::{
    AuthorizationUrlParams, CircuitBreaker, CircuitBreakerConfig, CircuitState, NetError,
    OAuthEndpointPolicy, OAuthTokenGrant, QuotaBucket, QuotaBucketConfig, RetryWaitSource,
    TokenBroker, TokenRefreshBackend, build_authorization_url, build_authorization_url_with_policy,
    build_xoauth2_initial_response, compute_pkce_s256_challenge,
    compute_rate_limit_backoff_with_jitter_unit, generate_oauth_state, generate_oidc_nonce,
    generate_pkce_s256, parse_callback_url, parse_granted_scopes,
    parse_retry_after_with_jitter_unit,
};

#[tokio::test]
async fn quota_bucket_enforces_foreground_background_reserve() {
    let bucket = QuotaBucket::new(QuotaBucketConfig {
        capacity: 100.0,
        refill_per_sec: 100.0,
        background_reserve: 40.0,
    })
    .expect("valid bucket");

    // Background can acquire 60 (leaving 40 == background_reserve)
    assert!(bucket.try_acquire(60.0, true).await.expect("valid"));
    // Background cannot acquire even 1 more unit while at reserve
    assert!(!bucket.try_acquire(1.0, true).await.expect("valid"));
    // Foreground CAN consume the reserved 40 units immediately
    assert!(bucket.try_acquire(40.0, false).await.expect("valid"));
    assert!(!bucket.try_acquire(1.0, false).await.expect("valid"));

    // Impossible request exceeds capacity
    let err = bucket.acquire(101.0, false).await.expect_err("exceeds cap");
    assert!(matches!(err, NetError::QuotaExhausted(_)));

    // Background request exceeding capacity - background_reserve fails fast
    let bg_err = bucket
        .acquire(61.0, true)
        .await
        .expect_err("exceeds bg max");
    assert!(matches!(bg_err, NetError::QuotaExhausted(_)));
}

#[tokio::test]
async fn quota_bucket_async_acquire_waits_for_refill() {
    let bucket = QuotaBucket::new(QuotaBucketConfig {
        capacity: 20.0,
        refill_per_sec: 200.0,
        background_reserve: 5.0,
    })
    .expect("valid bucket");

    assert!(bucket.try_acquire(20.0, false).await.expect("drain"));
    let started = StdInstant::now();
    bucket
        .acquire(10.0, false)
        .await
        .expect("refills and acquires");
    assert!(started.elapsed() >= Duration::from_millis(35));
}

#[test]
fn retry_after_parses_delta_seconds_http_date_clamps_24h_and_applies_jitter() {
    let now = Utc.with_ymd_and_hms(2026, 12, 9, 12, 0, 0).unwrap();

    // Delta-seconds with 10% max jitter (jitter_unit = 1.0)
    let delta = parse_retry_after_with_jitter_unit("120", now, 1.0).expect("parsed");
    assert_eq!(delta.source, RetryWaitSource::ServerNamed);
    assert_eq!(delta.base_delay, Duration::from_secs(120));
    assert_eq!(delta.delay_with_jitter, Duration::from_secs(132));

    // RFC 2822 HTTP-date (+300s from now) with 5% jitter (jitter_unit = 0.5)
    let http_date = parse_retry_after_with_jitter_unit("Wed, 09 Dec 2026 12:05:00 GMT", now, 0.5)
        .expect("parsed");
    assert_eq!(http_date.source, RetryWaitSource::ServerNamed);
    assert_eq!(http_date.base_delay, Duration::from_secs(300));
    assert_eq!(http_date.delay_with_jitter, Duration::from_secs(315));

    // Past HTTP-date clamps to 0s
    let past = parse_retry_after_with_jitter_unit("Wed, 09 Dec 2026 11:00:00 GMT", now, 1.0)
        .expect("parsed");
    assert_eq!(past.base_delay, Duration::from_secs(0));

    // >24h clamped to 86_400s
    let huge = parse_retry_after_with_jitter_unit("9999999", now, 0.0).expect("parsed");
    assert_eq!(huge.base_delay, Duration::from_secs(86_400));

    assert!(parse_retry_after_with_jitter_unit("not-a-date", now, 0.0).is_none());
}

#[test]
fn dual_backoff_distinguishes_server_named_from_unnamed_rate_limits() {
    let now = Utc.with_ymd_and_hms(2026, 12, 9, 12, 0, 0).unwrap();

    let named = compute_rate_limit_backoff_with_jitter_unit(Some("45"), 5, now, 0.0);
    assert_eq!(named.source, RetryWaitSource::ServerNamed);
    assert_eq!(named.base_delay, Duration::from_secs(45));

    // Unnamed rate limit: 60s -> 120s -> 240s -> ... -> capped at 3600s (1h)
    let u0 = compute_rate_limit_backoff_with_jitter_unit(None, 0, now, 0.0);
    let u1 = compute_rate_limit_backoff_with_jitter_unit(None, 1, now, 0.0);
    let u2 = compute_rate_limit_backoff_with_jitter_unit(None, 2, now, 0.0);
    let u_cap = compute_rate_limit_backoff_with_jitter_unit(None, 8, now, 1.0);

    assert_eq!(u0.source, RetryWaitSource::UnnamedRateLimit);
    assert_eq!(u0.base_delay, Duration::from_secs(60));
    assert_eq!(u1.base_delay, Duration::from_secs(120));
    assert_eq!(u2.base_delay, Duration::from_secs(240));
    assert_eq!(u_cap.base_delay, Duration::from_secs(3600));
    assert_eq!(u_cap.delay_with_jitter, Duration::from_secs(3960));
}

#[test]
fn circuit_breaker_transitions_closed_open_half_open_and_auth_lockout() {
    let t0 = TokioInstant::now();
    let breaker = CircuitBreaker::new(
        "imap.example.com",
        CircuitBreakerConfig {
            failure_threshold: 2,
            open_duration: Duration::from_secs(30),
            half_open_max_probes: 1,
        },
    );

    assert_eq!(breaker.state_at(t0), CircuitState::Closed);
    assert!(breaker.check_allowed_at(t0).is_ok());

    breaker.record_failure_at(t0);
    assert_eq!(breaker.state_at(t0), CircuitState::Closed);

    breaker.record_failure_at(t0);
    assert_eq!(breaker.state_at(t0), CircuitState::Open);
    assert!(matches!(
        breaker.check_allowed_at(t0 + Duration::from_secs(10)),
        Err(NetError::CircuitOpen { .. })
    ));

    // After 30s cooldown, transitions to HalfOpen and permits 1 probe
    let t_probe = t0 + Duration::from_secs(31);
    assert_eq!(breaker.state_at(t_probe), CircuitState::HalfOpen);
    assert!(breaker.check_allowed_at(t_probe).is_ok());
    // Concurrent second probe while first is in-flight is rejected
    assert!(matches!(
        breaker.check_allowed_at(t_probe),
        Err(NetError::CircuitOpen { .. })
    ));

    breaker.record_success();
    assert_eq!(breaker.state_at(t_probe), CircuitState::Closed);

    // Auth-refusal lockout escalates 5m -> 10m -> 20m -> ... -> 5h (18000s)
    let expected = [300u64, 600, 1200, 2400, 4800, 9600, 18000, 18000];
    for exp_secs in expected {
        let lockout = breaker.record_auth_refusal_at(t_probe);
        assert_eq!(lockout, Duration::from_secs(exp_secs));
    }
    assert!(matches!(
        breaker.check_allowed_at(t_probe + Duration::from_secs(100)),
        Err(NetError::AuthLockedOut { .. })
    ));
    breaker.record_success();
    assert!(
        breaker
            .check_allowed_at(t_probe + Duration::from_secs(100))
            .is_ok()
    );
}

#[test]
fn pkce_s256_and_authorization_url_builder() {
    let pkce = generate_pkce_s256();
    assert_eq!(pkce.method, "S256");
    assert_eq!(pkce.verifier.len(), 43);
    assert_eq!(pkce.challenge, compute_pkce_s256_challenge(&pkce.verifier));

    let state = generate_oauth_state();
    let nonce = generate_oidc_nonce();
    assert_ne!(state, nonce);
    assert!(state.len() >= 43);

    let url = build_authorization_url(&AuthorizationUrlParams {
        authorization_endpoint: "https://accounts.google.com/o/oauth2/v2/auth",
        client_id: "client-123",
        redirect_uri: "http://127.0.0.1:8765/callback",
        scopes: &[
            "openid",
            "email",
            "https://www.googleapis.com/auth/gmail.readonly",
        ],
        state: &state,
        nonce: Some(&nonce),
        pkce_challenge: &pkce.challenge,
        login_hint: Some("alice@example.com"),
        prompt: Some("consent"),
        include_granted_scopes: Some(true),
        access_type: Some("offline"),
    })
    .expect("valid URL");

    let pairs: HashMap<String, String> = url.query_pairs().into_owned().collect();
    assert_eq!(
        pairs.get("code_challenge_method").map(String::as_str),
        Some("S256")
    );
    assert_eq!(pairs.get("code_challenge"), Some(&pkce.challenge));
    assert_eq!(
        pairs.get("include_granted_scopes").map(String::as_str),
        Some("true")
    );

    // Non-HTTPS authorization endpoints MUST be rejected by default.
    for bad_endpoint in [
        "http://accounts.google.com/o/oauth2/v2/auth",
        "http://127.0.0.1:8080/oauth/authorize",
        "javascript:alert(1)",
        "file:///etc/passwd",
        "ftp://example.com/auth",
    ] {
        let err = build_authorization_url(&AuthorizationUrlParams {
            authorization_endpoint: bad_endpoint,
            client_id: "client-123",
            redirect_uri: "http://127.0.0.1:8765/callback",
            scopes: &["openid"],
            state: &state,
            nonce: None,
            pkce_challenge: &pkce.challenge,
            login_hint: None,
            prompt: None,
            include_granted_scopes: None,
            access_type: None,
        })
        .expect_err("non-HTTPS authorization endpoint must be rejected");
        assert!(matches!(err, NetError::InvalidUrl(_)));
    }

    // AllowLoopbackHttp permits http:// strictly for loopback hosts (127.0.0.0/8, ::1, localhost).
    for ok_loopback in [
        "http://127.0.0.1:8080/oauth/authorize",
        "http://127.2.3.4:9000/auth",
        "http://[::1]:8080/oauth/authorize",
        "http://localhost:8080/oauth/authorize",
        "http://LOCALHOST.:8080/oauth/authorize",
    ] {
        let loopback = build_authorization_url_with_policy(
            &AuthorizationUrlParams {
                authorization_endpoint: ok_loopback,
                client_id: "client-123",
                redirect_uri: "http://127.0.0.1:8765/callback",
                scopes: &["openid"],
                state: &state,
                nonce: None,
                pkce_challenge: &pkce.challenge,
                login_hint: None,
                prompt: None,
                include_granted_scopes: None,
                access_type: None,
            },
            OAuthEndpointPolicy::AllowLoopbackHttp,
        )
        .expect("loopback http allowed when explicitly opted in");
        assert_eq!(loopback.scheme(), "http");
    }

    // AllowLoopbackHttp MUST still reject non-loopback plaintext http:// and non-HTTP schemes.
    for rejected in [
        "http://accounts.google.com/o/oauth2/v2/auth",
        "http://192.168.1.10/oauth/authorize",
        "http://169.254.169.254/latest/meta-data",
        "javascript:alert(1)",
        "file:///etc/passwd",
    ] {
        let err = build_authorization_url_with_policy(
            &AuthorizationUrlParams {
                authorization_endpoint: rejected,
                client_id: "client-123",
                redirect_uri: "http://127.0.0.1:8765/callback",
                scopes: &["openid"],
                state: &state,
                nonce: None,
                pkce_challenge: &pkce.challenge,
                login_hint: None,
                prompt: None,
                include_granted_scopes: None,
                access_type: None,
            },
            OAuthEndpointPolicy::AllowLoopbackHttp,
        )
        .expect_err("non-loopback http or non-HTTP scheme must be rejected");
        assert!(matches!(err, NetError::InvalidUrl(_)));
    }
}

#[test]
fn parse_callback_url_supports_headless_ssh_paste_back_and_rejects_state_mismatch() {
    let expected_state = "state_abc_123";
    let pasted = "  'http://127.0.0.1:49152/callback?code=4%2F0AQlEd&state=state_abc_123&scope=email%20https%3A%2F%2Fwww.googleapis.com%2Fauth%2Fgmail.readonly' \n";

    let parsed = parse_callback_url(pasted, expected_state).expect("valid paste-back");
    assert_eq!(parsed.code, "4/0AQlEd");
    assert_eq!(parsed.state, expected_state);
    assert!(parsed.granted_scopes.contains("email"));
    assert!(
        parsed
            .granted_scopes
            .contains("https://www.googleapis.com/auth/gmail.readonly")
    );

    let mismatch = parse_callback_url(pasted, "wrong_state").expect_err("CSRF mismatch");
    assert!(matches!(mismatch, NetError::OAuthError(_)));

    let provider_err = parse_callback_url(
        "https://homelab.ts.net/callback?error=access_denied&error_description=User+cancelled",
        expected_state,
    )
    .expect_err("access_denied");
    assert!(matches!(provider_err, NetError::OAuthError(_)));
}

#[test]
fn build_xoauth2_initial_response_formats_properly_and_blocks_injection() {
    let encoded =
        build_xoauth2_initial_response("alice@example.com", "ya29.token123").expect("valid");
    let decoded = BASE64_STANDARD.decode(&encoded).expect("valid base64");
    assert_eq!(
        decoded,
        b"user=alice@example.com\x01auth=Bearer ya29.token123\x01\x01"
    );

    for (u, t) in [
        ("alice\r\n@example.com", "tok"),
        ("alice@example.com", "tok\r\nLOGOUT"),
        ("alice\x01@example.com", "tok"),
        ("alice@example.com", "tok\x01extra"),
        ("", "tok"),
        ("alice@example.com", ""),
    ] {
        let err = build_xoauth2_initial_response(u, t).expect_err("must reject");
        assert!(matches!(err, NetError::InvalidXoauth2Input(_)));
    }
}

struct CountingRefreshBackend {
    calls: AtomicUsize,
    delay: Duration,
}

#[async_trait]
impl TokenRefreshBackend for CountingRefreshBackend {
    async fn refresh_token(
        &self,
        account_key: &str,
        audience_key: &str,
    ) -> Result<OAuthTokenGrant, NetError> {
        let n = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
        tokio::time::sleep(self.delay).await;
        let scope = if audience_key == "outlook.office.com" {
            "https://outlook.office.com/IMAP.AccessAsUser.All https://outlook.office.com/SMTP.Send"
        } else {
            "https://graph.microsoft.com/Mail.Read"
        };
        Ok(OAuthTokenGrant::from_raw(
            format!("tok-{account_key}-{audience_key}-v{n}"),
            Utc::now() + ChronoDuration::hours(1),
            Some(scope),
            Some(format!("rt-v{n}")),
        ))
    }
}

#[tokio::test]
async fn token_broker_10_concurrent_callers_trigger_exactly_one_single_flight_refresh() {
    let backend = Arc::new(CountingRefreshBackend {
        calls: AtomicUsize::new(0),
        delay: Duration::from_millis(40),
    });
    let broker = Arc::new(TokenBroker::new(Arc::clone(&backend)));

    // Seed an almost-expired token (expires in 60s, within the 120s proactive refresh skew)
    broker
        .seed_token(
            "acc_01",
            "outlook.office.com",
            OAuthTokenGrant::from_raw(
                "expiring-soon",
                Utc::now() + ChronoDuration::seconds(60),
                Some("https://outlook.office.com/IMAP.AccessAsUser.All"),
                None,
            ),
        )
        .await;

    let mut handles = Vec::new();
    for _ in 0..10 {
        let b = Arc::clone(&broker);
        handles.push(tokio::spawn(async move {
            b.get_token("acc_01", "outlook.office.com")
                .await
                .expect("token")
        }));
    }

    let mut tokens = Vec::new();
    for h in handles {
        tokens.push(h.await.expect("task joined"));
    }

    assert_eq!(backend.calls.load(Ordering::SeqCst), 1);
    for grant in &tokens {
        assert_eq!(grant.access_token, "tok-acc_01-outlook.office.com-v1");
        assert!(grant.has_scope("https://outlook.office.com/IMAP.AccessAsUser.All"));
        assert!(grant.has_scope("https://outlook.office.com/SMTP.Send"));
    }
}

#[tokio::test]
async fn token_broker_isolates_entra_audiences_and_coalesces_401_invalidation() {
    let backend = Arc::new(CountingRefreshBackend {
        calls: AtomicUsize::new(0),
        delay: Duration::from_millis(25),
    });
    let broker = Arc::new(TokenBroker::new(Arc::clone(&backend)));

    let imap_tok = broker
        .get_token("acc_entra", "outlook.office.com")
        .await
        .expect("outlook audience");
    let graph_tok = broker
        .get_token("acc_entra", "graph.microsoft.com")
        .await
        .expect("graph audience");

    assert_ne!(imap_tok.access_token, graph_tok.access_token);
    assert!(imap_tok.has_scope("https://outlook.office.com/IMAP.AccessAsUser.All"));
    assert!(!imap_tok.has_scope("https://graph.microsoft.com/Mail.Read"));
    assert!(graph_tok.has_scope("https://graph.microsoft.com/Mail.Read"));
    assert_eq!(backend.calls.load(Ordering::SeqCst), 2);

    // Stale token rejection does NOT evict current token
    assert!(
        !broker
            .invalidate_if_matches("acc_entra", "outlook.office.com", "unrelated-old-token")
            .await
    );
    let still_cached = broker
        .get_token("acc_entra", "outlook.office.com")
        .await
        .expect("cached");
    assert_eq!(still_cached.access_token, imap_tok.access_token);
    assert_eq!(backend.calls.load(Ordering::SeqCst), 2);

    // 10 concurrent callers hitting 401 trigger a single refresh.
    let rejected = imap_tok.access_token.clone();
    let mut handles = Vec::new();
    for _ in 0..10 {
        let b = Arc::clone(&broker);
        let r = rejected.clone();
        handles.push(tokio::spawn(async move {
            b.refresh_after_rejection("acc_entra", "outlook.office.com", &r)
                .await
                .expect("refreshed")
        }));
    }
    for h in handles {
        let g = h.await.expect("join");
        assert_eq!(g.access_token, "tok-acc_entra-outlook.office.com-v3");
    }
    assert_eq!(backend.calls.load(Ordering::SeqCst), 3);
}

#[test]
fn oauth_token_response_json_parses_granular_granted_scopes() {
    let now = Utc.with_ymd_and_hms(2026, 12, 9, 12, 0, 0).unwrap();
    let json = r#"{
        "access_token": "ya29.abc",
        "expires_in": 3599,
        "scope": "openid email https://www.googleapis.com/auth/gmail.readonly",
        "token_type": "Bearer"
    }"#;
    let grant = OAuthTokenGrant::from_token_response_json(json, now).expect("parse");
    assert_eq!(grant.access_token, "ya29.abc");
    assert!(grant.has_scope("https://www.googleapis.com/auth/gmail.readonly"));
    assert!(!grant.has_scope("https://www.googleapis.com/auth/gmail.modify"));
    assert_eq!(parse_granted_scopes("a  b\tc").len(), 3);
}
