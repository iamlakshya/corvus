# Mail Autoconfig, Proxy Tunneling & Network Security Guide

This guide documents how `crates/runtime-net` discovers mail endpoints, secures outbound HTTP and TCP connections, pins local bridge TLS certificates, and paces upstream provider traffic.

---

## 1. Concurrent Mail Autoconfig Discovery (`autoconfig.rs`)

When connecting an IMAP, POP3, SMTP, or JMAP account, `AutoconfigDiscoverer::discover(email, proxy_configured)` queries discovery sources concurrently and selects the highest-precedence encrypted configuration:

| Precedence | Source | Endpoint / Record | `trusted` | Notes |
| :---: | :--- | :--- | :---: | :--- |
| 1 | `WellKnownHttps` | `https://{domain}/.well-known/autoconfig/mail/config-v1.1.xml` | `true` | Authenticated by domain HTTPS certificate. |
| 2 | `AutoconfigSubdomainHttps` | `https://autoconfig.{domain}/mail/config-v1.1.xml` | `true` | Authenticated by subdomain HTTPS certificate. |
| 3 | `MozillaIspdbDirect` | `https://autoconfig.thunderbird.net/v1.1/{domain}` | `true` | Served over HTTPS from Mozilla ISPDB. |
| 4 | `DnsSrvSameDomain` | RFC 6764 `_imaps`, `_imap`, `_submissions`, `_submission`, `_pop3s`, `_jmap` | `true` | Trusted **only** when every target shares the email's PSL registrable domain. |
| 5 | `MxDerivedIspdb` | DNS MX → `psl` registrable domain → Mozilla ISPDB | `false` | Skipped if `proxy_configured == true`; requires explicit operator confirmation. |
| 6 | `DnsSrvCrossDomain` | RFC 6764 SRV targeting an external registrable domain | `false` | Skipped if `proxy_configured == true`; requires explicit operator confirmation. |
| 7 | `AutoconfigHttpFallback` | `http://autoconfig.{domain}/mail/config-v1.1.xml` | `false` | Unencrypted fetch; requires explicit operator confirmation. |

### Security & RFC 8314 Guarantees

- **Bounded XML Parsing:** `parse_autoconfig_xml` rejects documents exceeding **256 KiB**, nesting depth exceeding **16**, and any `<!DOCTYPE ...>` declaration (blocking XXE and entity-expansion attacks).
- **RFC 8314 Encryption Enforcement:** Plaintext (`plain` / `none`) entries are unconditionally discarded. Implicit TLS (`SSL`/`TLS`, e.g., ports `993`, `465`, `995`, `443`) is always sorted ahead of `STARTTLS` (`143`, `587`, `110`).
- **Placeholder Expansion:** `%EMAILADDRESS%`, `%EMAILLOCALPART%`, and `%EMAILDOMAIN%` are expanded cleanly in `<username>` and `<hostname>`.
- **Proxy DNS-Leak Prevention:** Whenever an outbound proxy is configured (`proxy_configured == true`), DNS MX and RFC 6764 SRV queries are **skipped completely** so target domains never leak to local DNS resolvers.
- **Public Suffix List (`psl`):** MX hostnames such as `mx1.mail.co.uk.` resolve accurately to their registrable domain (`mail.co.uk`) rather than naively taking the last two labels.

---

## 2. Homelab SSRF Policy & LAN/Tailscale Allowlisting (`ssrf.rs`)

`IpPolicy` enforces zero-bypass socket-level SSRF protection across all four `reqwest` vectors:

1. **Pre-dispatch URL validation (`IpPolicy::verify_url`)** catches raw IP literals (including IPv4-mapped IPv6 and decimal/hex IPv4 forms), embedded credentials (`https://user:pass@...`), and non-HTTP(S) schemes before `reqwest` touches the network.
2. **Transition-mechanism canonicalization** unwraps IPv4-mapped IPv6 (`::ffff:0:0/96`), NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), 6to4 (`2002::/16`), Teredo (`2001::/32`), and deprecated IPv4-compatible IPv6 addresses.
3. **Connect-time DNS validation (`SsrfSafeResolver`)** validates every resolved IP via `hickory-resolver` on socket connect, defeating `TTL=0` DNS rebinding and mixed-record fallback attacks.
4. **Hardened `reqwest::Client`** disables redirects (`Policy::none()`) and ambient proxies (`.no_proxy()`).

### Unconditionally Blocked vs. Allowlistable Ranges

- **Never Allowlistable (Always Blocked):** Loopback (`127.0.0.0/8`, `::1/128`), Link-Local & Cloud IMDS (`169.254.0.0/16`, `fe80::/10`, `fd00:ec2::254/128`), Unspecified (`0.0.0.0/8`, `::/128`), Broadcast (`255.255.255.255`), Multicast (`224.0.0.0/4`, `ff00::/8`), Reserved (`240.0.0.0/4`).
- **Allowlistable via `allowed_internal_cidrs` or `allowed_hosts`:** RFC 1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), IPv6 ULA (`fc00::/7`, excluding `fd00:ec2::254`), and Tailscale/CGNAT (`100.64.0.0/10`).

---

## 3. Happy Eyeballs, Greeting-Safe Proxy Tunnels & Pre-STARTTLS Guard (`proxy_tunnel.rs`)

- **Happy Eyeballs v2 (`happy_eyeballs_connect`):** Interleaves IPv6 and IPv4 candidates (`interleave_v6_v4`), staggers attempts by `250ms` with immediate fast-failover on errors, sets `TCP_NODELAY`, and cancels losing attempts.
- **Greeting-Safe `http_connect_tunnel`:** Reads proxy `CONNECT` headers **1 byte at a time** up to `\r\n\r\n` (capped at `16 KiB`). Server-speaks-first IMAP/POP3/SMTP banners coalesced into the same TCP segment as `HTTP/1.1 200 OK\r\n\r\n` remain completely intact in the stream.
- **Zero-DNS-Leak `socks5h_tunnel`:** Sends RFC 1928 ATYP `0x03` (`DOMAINNAME`) for hostnames so DNS resolves remotely on the proxy, supports RFC 1929 username/password auth, and reads exact protocol lengths without over-reading coalesced banners.
- **CVE-2021-3618 Guard (`ensure_pre_tls_buffer_empty` / `upgrade_starttls`):** Fails closed with `NetError::PreTlsInjectionDetected` if any unread cleartext bytes remain buffered after `OK`/`+OK`/`220` before the TLS handshake begins.

---

## 4. Custom PEM CAs & Local Bridge SHA-256 Pinning (`tls.rs`)

`TlsOptions` configures `rustls` (`ring` provider + `webpki-roots`) for three deployment topologies:

1. **Public Mail Providers (Default):** Trusts `webpki-roots` with safe TLS 1.2/1.3 defaults.
2. **Private Corporate / Homelab CA:** Pass PEM bundles via `TlsOptions::with_custom_ca_pem(pem_bytes)` to trust internal root CAs alongside `webpki-roots`.
3. **Self-Signed Local Bridges (e.g., Proton Mail Bridge on `127.0.0.1:1143`):** Pass the exported leaf certificate's SHA-256 hex digest via `TlsOptions::with_pinned_sha256("AA:BB:...")`. The verifier checks the leaf digest in constant time while still verifying TLS 1.2/1.3 handshake signatures cryptographically.

---

## 5. Pacing, Multi-Audience OAuth & Watchdogs (`pacing.rs`, `oauth_broker.rs`, `watchdogs.rs`)

- **Quota Pacing (`QuotaBucket`):** Smooth continuous token refill with `background_reserve` protecting interactive foreground calls from background backfill starvation.
- **Dual Rate-Limit Backoff:** `compute_rate_limit_backoff` honors RFC 9110 `Retry-After` (delta-seconds or RFC 2822 HTTP-date, clamped to `24h` + `0..10%` jitter) as `ServerNamed`, and falls back to `60s..1h` exponential backoff + jitter for `UnnamedRateLimit` responses.
- **Circuit Breaker & Auth Lockout:** Per-endpoint `Closed -> Open -> HalfOpen` breaker paired with an exponential authentication-refusal lockout (`5m` → `10m` → `20m` → … → `5h`) to prevent credential lockout loops.
- **Multi-Audience Single-Flight `TokenBroker`:** Keys tokens by `(account_key, audience_key)` (cleanly separating Microsoft Entra's `outlook.office.com` and `graph.microsoft.com` audiences), serializes concurrent expiry/401 refreshes per key so N simultaneous callers trigger **1** refresh, parses actually granted scopes into `BTreeSet<String>`, and supports all 3 homelab OAuth completion paths (Direct HTTPS, Localhost Relay, and Headless SSH Paste-Back via `parse_callback_url`).
- **Two-Tier Sync Concurrency & OS-Thread Heartbeat:** `SyncConcurrencyLimiter` enforces both per-account (`AccountSyncSemaphore`) and global (`GlobalSyncSemaphore`) caps; `SyncStalenessTracker` detects wedged accounts; `HeartbeatWatchdog` probes the Tokio runtime from a dedicated OS thread to catch event-loop stalls.
