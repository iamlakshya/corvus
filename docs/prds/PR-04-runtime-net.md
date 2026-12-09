# PR-04 PRD: `runtime-net` — Hardened Networking, SSRF Defense, Multi-Audience OAuth Broker & Mail Autoconfig

**Crate:** `crates/runtime-net` (`edition = "2024"`, `license = "MIT OR Apache-2.0"`)  
**Status:** Implemented & Verified  
**Safety Policy:** `#![forbid(unsafe_code)]`, `#![deny(clippy::unwrap_used)]` (non-test), permissive dependencies only (`MIT OR Apache-2.0`).

---

## 1. Problem Statement & Goals

A self-hosted unified mail engine speaks simultaneously to high-throughput cloud REST APIs (Gmail, Microsoft Graph), legacy stateful TCP mail protocols (IMAP4rev2, POP3, SMTP, ManageSieve, Proton Mail Bridge), operator-supplied webhook targets, and untrusted autodiscovery endpoints. Naive HTTP/TCP stacks fail catastrophically across six real-world security and reliability vectors:

1. **Multi-Vector `reqwest` SSRF & `TTL=0` DNS Rebinding:** Pre-flight URL checks alone fail against DNS rebinding; conversely, a custom `reqwest::dns::Resolve` alone is **completely bypassed** by raw IP literals (`http://127.0.0.1/`, `http://[::ffff:169.254.169.254]/`), redirects, or ambient `HTTP_PROXY` variables.
2. **Coalesced Banner Loss on Proxy Tunnels:** Mail protocols (IMAP `* OK`, POP3 `+OK`, SMTP `220`) are *server-speaks-first*. Wrapping proxy handshake reads in a `BufReader` swallows initial greeting bytes coalesced into the same TCP segment as `HTTP/1.1 200 OK\r\n\r\n`, permanently deadlocking the mail session.
3. **CVE-2021-3618 (Pre-STARTTLS Command Injection):** An active MITM can pipeline cleartext commands immediately after the server's STARTTLS `OK`/`+OK`/`220` line. Upgrading to TLS while unread plaintext bytes sit in the application buffer executes attacker commands as if authenticated under TLS.
4. **OAuth Multi-Audience Collisions & Refresh Thundering Herds:** Microsoft Entra tokens are single-audience (`outlook.office.com` for IMAP/SMTP vs `graph.microsoft.com` for Graph REST). Concurrent sync workers hitting token expiry or a `401` simultaneously trigger stampeding refresh calls and race to invalidate fresh tokens.
5. **Untrusted Autoconfig & Proxy DNS Leaks:** Mail autodiscovery parses attacker-controlled XML (XXE / billion-laughs / deep nesting / cleartext downgrade) and performs DNS MX/SRV queries that leak target domains when a proxy is configured.
6. **Quota Exhaustion, Auth Lockouts & Runtime Stalls:** Unpaced background backfills starve interactive requests; repeated invalid-credential retries trigger provider account lockouts; blocking operations on Tokio workers silently wedge sync loops.

---

## 2. Security & Reliability Invariants

| Domain | Invariant | Enforcing Primitive |
| :--- | :--- | :--- |
| **SSRF Vector #1** | Raw IP literals (including IPv4-mapped IPv6, decimal/hex IPv4), embedded credentials, and non-HTTP(S) schemes are rejected **before** `reqwest` dispatch. | `IpPolicy::verify_url` + `SsrfSafeHttpClient` |
| **SSRF Vector #2** | Canonicalizes IPv4-mapped IPv6 (`to_canonical`), NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), 6to4 (`2002::/16`), Teredo (`2001::/32`), and IPv4-compatible IPv6. Unconditionally blocks loopback, link-local/IMDS (`169.254.0.0/16`, `fe80::/10`, `fd00:ec2::254`), unspecified, broadcast, and multicast — **never** overridable by allowlists. Blocks RFC 1918, ULA, and CGNAT unless matched by `allowed_internal_cidrs` or `allowed_hosts`. | `IpPolicy::verify_ip_for_host` |
| **SSRF Vector #3** | Every resolved `SocketAddr` is validated at socket connect time via `hickory-resolver`; mixed-record responses fail closed if *any* IP violates policy. | `SsrfSafeResolver` (`reqwest::dns::Resolve`) |
| **SSRF Vector #4** | Redirects are disabled (`Policy::none()`) and ambient environment proxies are disabled (`.no_proxy()`). | `build_ssrf_safe_http_client` |
| **Greeting-Safe Proxy** | `http_connect_tunnel` reads proxy response headers **strictly 1 byte at a time** up to `\r\n\r\n` (`<= 16 KiB`), and `socks5h_tunnel` reads exact protocol lengths using ATYP `0x03` (remote DNS). Zero bytes after the tunnel reply are over-read. | `http_connect_tunnel`, `socks5h_tunnel` |
| **CVE-2021-3618 Guard** | Any non-empty unread receive buffer prior to TLS upgrade fails closed with `NetError::PreTlsInjectionDetected`. | `ensure_pre_tls_buffer_empty`, `upgrade_starttls` |
| **TLS & Local Bridges** | Pure-Rust `rustls` (`ring` provider) + `webpki-roots` + optional custom PEM CAs + constant-time SHA-256 leaf fingerprint pinning (with full handshake signature verification) for self-signed local bridges like Proton Mail Bridge. | `build_rustls_client_config`, `TlsOptions` |
| **OAuth Single-Flight** | Cache keyed by `(account_key, audience_key)` with per-key `tokio::sync::Mutex`. Ten concurrent callers hitting `expires_at - 120s` or `401` on the same token trigger **exactly one** refresh; `invalidate_if_matches` prevents stale 401s from evicting fresh tokens. Actually-granted `scope` strings are parsed into `BTreeSet<String>`. | `TokenBroker<B>`, `OAuthTokenGrant` |
| **XOAUTH2 Hygiene** | SASL XOAUTH2 rejects `\r`, `\n`, `\x01` (SOH), and empty inputs before Base64 encoding. | `build_xoauth2_initial_response` |
| **Autoconfig & RFC 8314** | `quick-xml` enforces `<= 256 KiB`, depth `<= 16`, rejects `<!DOCTYPE>` XXE, prefers `Tls` over `Starttls`, drops cleartext, uses `psl` for MX registrable domains, marks HTTP/MX/cross-domain SRV `trusted: false`, and skips DNS MX/SRV when `proxy_configured == true`. | `parse_autoconfig_xml`, `AutoconfigDiscoverer` |
| **Pacing & Watchdogs** | Foreground-reserved `QuotaBucket`, RFC 9110 `Retry-After` (clamped 24h, `+0..10%` jitter) vs unnamed `60s..1h` backoff, `Closed -> Open -> HalfOpen` `CircuitBreaker` + `5m..5h` auth-refusal lockout, two-tier `GlobalSyncSemaphore`/`AccountSyncSemaphore`, `SyncStalenessTracker`, and OS-thread `HeartbeatWatchdog`. | `pacing.rs`, `watchdogs.rs`, `runtime.rs` |

---

## 3. Architecture Diagrams

### 3.1 Zero-Bypass 4-Vector SSRF Enforcement

```mermaid
sequenceDiagram
    autonumber
    participant Caller
    participant Client as SsrfSafeHttpClient
    participant Policy as IpPolicy
    participant Resolver as SsrfSafeResolver (Hickory)
    participant Net as Remote Socket

    Caller->>Client: get(url)
    Client->>Policy: verify_url(url)
    alt Disallowed scheme, embedded creds, or blocked IP literal
        Policy-->>Caller: Err(NetError::SsrfBlocked)
    else Allowed HTTP(S) host
        Policy-->>Client: Ok(())
        Client->>Resolver: reqwest::dns::Resolve::resolve(host)
        Resolver->>Resolver: lookup_ip(host) via Hickory
        loop Every resolved IP
            Resolver->>Policy: verify_ip_for_host(ip, Some(host))
            Note right of Policy: Canonicalize ::ffff, NAT64, 6to4, Teredo.<br/>Unconditional block: loopback, IMDS, link-local, multicast.<br/>Internal RFC1918/ULA/CGNAT requires CIDR or host allowlist.
        end
        alt Any IP violates policy
            Policy-->>Caller: Err(NetError::SsrfBlocked) [Fail-Closed]
        else All IPs permitted
            Resolver-->>Client: Verified SocketAddrs
            Client->>Net: Connect (Policy::none redirects, no_proxy)
            Net-->>Caller: HTTP Response
        end
    end
```

### 3.2 Multi-Audience Single-Flight `TokenBroker`

```mermaid
sequenceDiagram
    autonumber
    participant T1 as Worker Task 1..10 (acc_1, outlook.office.com)
    participant Broker as TokenBroker
    participant Slot as Per-Key AsyncMutex
    participant Backend as TokenRefreshBackend

    par 10 Concurrent Callers Hit Expiry (now >= expires_at - 120s)
        T1->>Broker: get_token("acc_1", "outlook.office.com")
    end
    Broker->>Slot: Acquire Mutex for ("acc_1", "outlook.office.com")
    Note over Slot: Task 1 enters first; Tasks 2..10 queue on same key.<br/>("acc_1", "graph.microsoft.com") uses an independent slot!
    Slot->>Backend: refresh_token("acc_1", "outlook.office.com") [EXACTLY 1 CALL]
    Backend-->>Slot: OAuthTokenGrant { access_token, expires_at, granted_scopes }
    Slot-->>T1: Task 1 returns fresh grant & releases Mutex
    Note over Slot: Tasks 2..10 acquire Mutex sequentially,<br/>re-check is_fresh_at(now, 120s) == true, and return cached grant!
```

### 3.3 Concurrent Autoconfig Discovery & Trust Classification

```mermaid
sequenceDiagram
    autonumber
    participant Caller
    participant Disc as AutoconfigDiscoverer
    participant HTTP as SsrfSafeHttpClient
    participant DNS as HickoryAutoconfigDns
    participant XML as Bounded quick-xml (<=256KiB, depth<=16)

    Caller->>Disc: discover("alice@acme.org", proxy_configured)
    par Concurrent Discovery Probes
        Disc->>HTTP: GET https://acme.org/.well-known/autoconfig/mail/config-v1.1.xml
        Disc->>HTTP: GET https://autoconfig.acme.org/mail/config-v1.1.xml
        Disc->>HTTP: GET https://autoconfig.thunderbird.net/v1.1/acme.org
        Disc->>HTTP: GET http://autoconfig.acme.org/mail/config-v1.1.xml
        opt proxy_configured == false (Zero DNS leak when proxied)
            Disc->>DNS: MX lookup(acme.org) -> psl::domain_str -> ISPDB
            Disc->>DNS: RFC 6764 SRV (_imaps, _imap, _submissions, _submission, _pop3s, _jmap)
        end
    end
    HTTP-->>XML: XML bytes (reject DOCTYPE XXE, enforce RFC 8314 TLS > STARTTLS, drop plain)
    XML-->>Disc: Sorted DiscoveredServer[]
    Disc-->>Caller: Highest-precedence AutoconfigResult { source, trusted, servers }
```

---

## 4. Module Inventory

- `crates/runtime-net/src/error.rs` — Unified `NetError` enum (`thiserror`).
- `crates/runtime-net/src/ssrf.rs` — `IpPolicy`, `SsrfSafeResolver`, `build_ssrf_safe_http_client`, `SsrfSafeHttpClient`.
- `crates/runtime-net/src/tls.rs` — `TlsOptions`, `build_rustls_client_config`, `build_tls_connector`, custom PEM CA & SHA-256 cert fingerprint verifier.
- `crates/runtime-net/src/proxy_tunnel.rs` — `interleave_v6_v4`, `happy_eyeballs_connect`, greeting-safe `http_connect_tunnel`, `socks5h_tunnel`, `ensure_pre_tls_buffer_empty` (CVE-2021-3618), `upgrade_starttls`.
- `crates/runtime-net/src/pacing.rs` — `QuotaBucket`, `parse_retry_after`, `compute_rate_limit_backoff`, `CircuitBreaker`, `CircuitBreakerRegistry`.
- `crates/runtime-net/src/oauth_broker.rs` — PKCE `S256`, `build_authorization_url`, `parse_callback_url`, `build_xoauth2_initial_response`, `TokenBroker<B>`, `OAuthTokenGrant`.
- `crates/runtime-net/src/autoconfig/` (`mod.rs`, `xml.rs`, `discovery.rs`) — `parse_autoconfig_xml`, `extract_registrable_domain`, `AutoconfigDiscoverer`.
- `crates/runtime-net/src/watchdogs.rs` — `GlobalSyncSemaphore`, `AccountSyncSemaphore`, `SyncConcurrencyLimiter`, `SyncStalenessTracker`, `HeartbeatWatchdog`.
- `crates/runtime-net/src/runtime.rs` — Unified `EndpointRuntime` facade.
