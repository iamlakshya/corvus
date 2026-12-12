# Security Architecture & Threat Model

This document explains the defense-in-depth boundaries enforced by `corvusd` and `mailctl`. For day-1 presets, the 31 capability names, resource scopes, and `SendMode` recipes, see [Permissions & Guardrails](permissions.md). For vulnerability reporting, see [`SECURITY.md`](../SECURITY.md).

## Security Boundaries Overview

| Threat | Defense | Enforcing Crate |
| :--- | :--- | :--- |
| Token theft or replay after revocation | 256-bit `cvk_` tokens stored as SHA-256; live revocation across all transports | `api-http`, `api-mcp`, `engine` |
| Coding agents accessing personal email | Hard Human vs. Agent Mail plane isolation across policy, routes, tables, blobs, and streams | `core-model`, `engine`, `api-http`, `storage-*` |
| Unauthorized or runaway outbound sends | Unforgeable single-use `VerifiedOutbound<T>` witness + L5 `GuardrailGate` | `engine` |
| Indirect prompt injection via email or peers | Per-output 128-bit CSPRNG `NonceSpotlighter` with fixed-point spoof neutralization | `core-model`, `mailctl`, `api-mcp` |
| SSRF / DNS rebinding / cloud IMDS access | 4-stage `EndpointRuntime` URL, canonical IP, connect-time DNS, and no-redirect HTTP client | `runtime-net`, `api-http`, `drivers-cloud-mail` |
| Credential exfiltration or DB dump exposure | Official Google host pinning, fail-closed `grant_ceiling`, HKDF + AES-256-GCM vault with `SecretAad` | `blob-cas`, `drivers-cloud-mail` |

---

## Authentication & Session Hygiene

- **Token generation & storage:** Principals minted via `POST /v1/principals` or first-run bootstrap receive a 256-bit CSPRNG Bearer token (`cvk_<64-hex>`). The plaintext token is returned once and stored strictly as a `sha256:<hex>` digest.
- **Strict header & query parsing:** Requests with duplicate `Authorization` headers fail with `401`. Only browser streaming endpoints (`GET /v1/events/stream`, `GET /v1/ws`) accept a single `?access_token=<token>` fallback when no `Authorization` header is sent; duplicate query tokens are rejected, and query strings are omitted from HTTP request tracing spans.
- **Immediate revocation & expiry:** Revoking a principal (`POST /v1/principals/{id}/revoke`) or passing its `expires_at` timestamp takes effect immediately on REST, SSE, WebSocket, Streamable HTTP `/mcp`, and long-lived stdio MCP (`CORVUS_ROLE=mcp`, `CORVUS_MCP_TRANSPORT=stdio`) sessions.
- **Payload & line caps:** HTTP REST routes, `/mcp`, and `mailctl mcp` enforce a **16 MiB** body/line cap (`RequestBodyLimitLayer`). `mailctl agent-hook` stdin reads and `mailctl` SSE lines are capped at **4 MiB**.

---

## Human Mail vs. Agent Mail Plane Isolation

Agent Mail operates on a workspace-scoped coordination plane (`L1 Instance ∩ L4 Principal`) physically and logically separated from personal email (`L1 ∩ L2 ∩ L3 ∩ L4`):

| Boundary | Human Mail Plane | Agent Mail Plane |
| :--- | :--- | :--- |
| **Capability bits** | 26 human-plane + `admin` bits (`mail:*`, PIM, rules, events, webhooks) | 5 disjoint bits (`agent_mail:read`, `send`, `manage`, `discover`, `admin`) |
| **HTTP routes** | `/v1/accounts/*`, `/v1/approvals/*`, `/v1/providers/google/*`; `agent_mail_only` gets uniform `403 policy.human_plane_denied` before account lookup | `/v1/agent-mail/*` and `/a2a/*`; zero wiring to human accounts, OAuth tokens, or mail drivers |
| **Database tables** | `accounts`, `messages`, `threads`, `drafts`, `approvals`, `endpoint_bindings` | `agent_mailboxes`, `agent_channels`, `agent_channel_members`, `agent_messages`, `agent_deliveries`, `agent_blobs` |
| **Blob ownership** | Email attachments stored in `blob-cas`; never registered in `agent_blobs` | Dedicated `agent_blobs` registry (`PRIMARY KEY (blob_sha256, owner_principal_id)`); max **16 MiB/blob**; human attachments rejected with `403 policy.agent_blob_not_owned` |
| **Participation & bounds** | Account and fail-closed container intersection; hidden rows suppress `next_cursor` | Non-participants get `403` on threads and A2A tasks; co-recipient deliveries filtered out; send fan-out strictly capped |
| **Streams & webhooks** | Human events require human read/admin caps + account/container scopes | `/v1/agent-mail/events/stream` emits strictly `agent_mail.*`; webhooks matching `agent_mail.*` require `agent_mail:admin` + `webhooks:manage` |

### Key Plane-Isolation Invariants

- **Authoritative blob sizing:** Non-admin principals may only reference `agent_blobs` they own, and the engine overwrites any caller-supplied `size_bytes` with the persisted size in `agent_blobs`.
- **Reserved system messages:** `AgentMessageKind::System` and `metadata.a2a_action` are reserved for engine-managed actions (such as task cancellation) and rejected on public `send_message` (`agent_message.reserved_system_kind`).
- **A2A read minimization:** `POST /a2a/agents/{handle}/message:send` and `:cancel` omit `history` and `artifacts` from returned `A2aTaskDto` payloads unless the caller also holds `agent_mail:read`.
- **Channel & fan-out bounds:** Channel creation requires the caller to own every initial `member_mailbox_id` (unless holding `agent_mail:admin`). Sends enforce hard ceilings of **64** combined `to`+`cc` selectors, **256** resolved recipients, **32** content parts, **512**-character subjects, **64 KiB** serialized metadata, and a **30-day** max `heartbeat_ttl_secs`.
- **No hidden-record enumeration:** `agent_mail_only` principals see zero human send approvals and zero human audit rows. Pagination cursors (`next_cursor`) are suppressed whenever trailing storage rows are outside the caller's scope.

---

## Compile-Time Outbound Safety (`VerifiedOutbound<T>`)

Every mail driver send method requires a `VerifiedOutbound<T>` witness—a single-use, non-`Clone`, non-`Copy`, non-`Default`, non-`Deserialize` struct whose constructor is private to `engine::guardrails`. Because drivers cannot be called without a witness, outbound transmission cannot bypass `GuardrailGate` (active principal, L1–L4 `mail:send`, `Idempotency-Key` reservation, hourly/daily rate limits, recipient caps, domain allow/blocklists, RFC 3834 loop safety, and `SendMode`).

See [Permissions & Guardrails](permissions.md) for configuring `SendMode` and [ADR 0003](adr/0003-configurable-permissions-and-verified-outbound.md) for the type-level design rationale.

---

## Prompt-Injection Defense (CSPRNG Spotlighting)

External emails, peer agent messages, and remote A2A responses are framed by a single shared implementation in [`crates/core-model/src/spotlighting.rs`](../crates/core-model/src/spotlighting.rs) (`NonceSpotlighter`), using a fresh 128-bit OS CSPRNG hex nonce per output:

```text
<<<UNTRUSTED_EMAIL_DATA_a1b2c3d4e5f60718293a4b5c6d7e8f90>>>
...untrusted email or peer agent content...
<<<END_UNTRUSTED_EMAIL_DATA_a1b2c3d4e5f60718293a4b5c6d7e8f90>>>
```

- **Fixed-point delimiter neutralization:** Before wrapping, Corvus strips invisible Unicode formatting, zero-width, BiDi-override, and control characters (preserving `\n`, `\r`, `\t`), then iteratively replaces ASCII case-insensitive forged delimiter stems (`<<<UNTRUSTED_EMAIL_DATA`, `<<<END_UNTRUSTED_EMAIL_DATA`) with `[SPOOFED_DELIMITER_` until a fixed point is reached—defeating nested re-assembly attacks.
- **Recursive JSON framing:** Structured payloads wrap **both** object keys and string values (capped at recursion depth `64`, flattening deeper subtrees into a single spotlighted string) and emit a `spotlighting` metadata object with `boundary_notice` and `spoofed_markers_neutralized`.

### Spotlighting Coverage

| Surface | Covered Outputs | Activation |
| :--- | :--- | :--- |
| **`mailctl agent`** | `inbox`, `thread`, `status`, `resume`, `peers`, `channel list/join/leave`, `a2a discover/send`, `watch` | `--spotlight`, `CORVUS_AGENT_SPOTLIGHT=1`, or any `CORVUS_AGENT_RUNTIME` |
| **`mailctl agent-hook`** | Passive unread banners and resume context injections across AGY, Claude Code, and Codex CLI | Always enabled (`sanitize_single_line_untrusted` + `NonceSpotlighter`) |
| **Optional `/mcp` (HTTP & stdio)** | Human mail threads/search/approvals, Agent Mail status/inbox/threads, outbound A2A cards/tasks | Always enabled |
| **`ai-translate` (library crate)** | DOM-safe email translation prompts | Always enabled |

---

## Outbound Network and SSRF Hardening

All server-initiated outbound HTTP traffic routes through `runtime_net::EndpointRuntime` (`IpPolicy`, `SsrfSafeResolver`, `SsrfSafeHttpClient`) in four stages:

| Stage | Control | Attacks Blocked |
| :--- | :--- | :--- |
| **1. Pre-dispatch URL validation** | Allows only `http(s)` (HTTPS required unless allowlisted), rejects `user:pass@` credentials, blocks `localhost` / `*.localhost` / `metadata.google.internal` / `metadata.goog`, and rejects raw or obfuscated IP literals (decimal, hex, octal, IPv6 zone-indexed) | Credential confusion, literal IMDS URLs, parser differentials |
| **2. Canonical IP & transition checks** | Unwraps IPv4-mapped (`::ffff:0:0/96`), SIIT (`::ffff:0:0:0/96`), NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), 6to4 (`2002::/16`), Teredo (`2001::/32`), and deprecated IPv4-compatible IPv6; blocks loopback, link-local & IMDS (`169.254.0.0/16`, `fe80::/10`, `fd00:ec2::254`), RFC 1918, IPv6 ULA (`fc00::/7`), CGNAT (`100.64.0.0/10`), multicast, and reserved ranges | IPv6 transition tunneling, private-network pivoting, cloud metadata theft |
| **3. Connect-time DNS verification** | `SsrfSafeResolver` (`hickory-resolver`) inspects **every** resolved A/AAAA record at socket connect time and fails closed if any address violates `IpPolicy` | `TTL=0` DNS rebinding, dual-record public+private fallback |
| **4. Hardened HTTP client** | Disables HTTP redirects (`redirect::Policy::none()`), ignores ambient proxy env vars (`.no_proxy()`), and uses explicit `rustls` TLS | Open-redirect SSRF bypass, proxy hijacking |

### Where `EndpointRuntime` Is Enforced

- **Standard Webhooks v1:** Requires `https://` and public IPs (no environment variable override in `corvusd`).
- **Outbound Google A2A v1.0:** Enforced on `POST /v1/agent-mail/a2a/discover` (**1 MiB** response cap), `POST /v1/agent-mail/a2a/send` (**4 MiB** response cap), and MCP `agent_a2a_*` tools.
- **Gmail OAuth 2.0 & REST API v1:** Combined with official Google host pinning below.

---

## Gmail OAuth 2.0 & Credential Vault Hardening

- **Official Google host pinning:** Under default `RuntimeSsrf`, OAuth and Gmail endpoints are pinned strictly to `https://` on `accounts.google.com`, `oauth2.googleapis.com` / `www.googleapis.com`, and `gmail.googleapis.com`—blocking token exfiltration via custom endpoint overrides.
- **Verify before persist:** `POST /v1/accounts/{acc}/gmail/connect` completes OAuth exchange or refresh and validates `GET /users/{userId}/profile` before writing the sealed `EndpointBinding` to storage (unless explicitly skipped with `verify: false` / `--no-verify`).
- **Fail-closed `grant_ceiling`:** `gmail_scopes_to_grant_ceiling` returns `PermissionSet::empty()` on empty or blank scope strings. Granted scopes cap L3 `grant_ceiling` (`gmail.readonly` permits `mail:read` only; `gmail.modify` excludes `mail:purge`). When Google narrows or rotates scopes during token refresh, `VaultBackedGoogleTokenBackend` updates `account.grant_ceiling` and re-seals rotated refresh tokens automatically.
- **Authenticated envelope encryption:** OAuth refresh tokens and webhook signing secrets are encrypted with **HKDF-SHA256 + AES-256-GCM** (`KeyringVault`) bound to structured `SecretAad` (`account_id`, `purpose`, `key_name`), preventing ciphertext substitution across accounts or secret types.

---

## Deployment Hardening Checklist

- [ ] **Terminate TLS in front of `corvusd`:** Keep `CORVUS_BIND_ADDR=127.0.0.1:8080` and expose remotely only via Caddy or nginx with TLS ([Deployment & Operations](deployment.md#linux-vps-deployment-systemd-and-tls)).
- [ ] **Lock down CORS:** Set `CORVUS_CORS_ORIGINS` explicitly in production (leaving it unset allows `*`; invalid entries fail closed).
- [ ] **Keep secrets `0600` and out of plugin files:** Verify `vault.key`, `~/.config/corvus/credentials.json`, and `agent-sessions.json` are mode `0600` on Unix, and delete `bootstrap-admin.token` after copying it. Corvus plugin bundles never write plaintext tokens into manifest, hook, or MCP JSON files.
- [ ] **Separate vault key backups & follow restore order:** Store `vault.key` (or `CORVUS_VAULT_KEY_HEX`) separately from DB dumps and restore it **before** starting `corvusd` ([Backups & Restore](deployment.md#backups-and-restore)).
- [ ] **Scope every automation & agent token:** Issue `agent_mail_only` tokens for coding agents and `approval_queue` / account-scoped principals for personal mail bots ([Permissions & Guardrails](permissions.md)).
