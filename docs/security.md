# Security Architecture and Hardening

This document describes the authorization boundaries, plane isolation, prompt-injection defenses, SSRF controls, and credential handling enforced by `corvusd` and `mailctl`. For vulnerability disclosure procedures, see [`SECURITY.md`](../SECURITY.md).

## Authentication and principal lifecycle

- **Bearer tokens:** Principals created via `POST /v1/principals` (or first-run bootstrap) receive a 256-bit CSPRNG Bearer token (`cvk_<64-hex>`). The plaintext token is returned once and persisted only as a `sha256:<hex>` digest.
- **Header and query handling:** Duplicate `Authorization` headers are rejected with `401`. Browser streaming endpoints (`GET /v1/events/stream` and `GET /v1/ws`) accept a single `?access_token=<token>` parameter when no `Authorization` header is present; duplicate query tokens are rejected, and query strings are omitted from HTTP request tracing spans.
- **Live revocation and expiry:** Revoking a principal (`POST /v1/principals/{id}/revoke`) or passing its `expires_at` timestamp takes effect immediately across REST, SSE, WebSocket, Streamable HTTP `/mcp`, and long-lived stdio MCP (`CORVUS_ROLE=mcp`, `CORVUS_MCP_TRANSPORT=stdio`) requests.
- **Request body limits:** HTTP REST routes and `/mcp` enforce a 16 MiB request body cap (`RequestBodyLimitLayer`). `mailctl mcp` caps stdin JSON-RPC lines and SSE lines at 16 MiB, and `mailctl agent-hook` caps stdin reads at 4 MiB.

## Four-layer permission model and outbound guardrails

Human-plane operations evaluate capabilities across four layers before executing:

```text
EffectivePermissions = L1 (Instance) ∩ L2 (Account) ∩ L3 (Provider Grant Ceiling) ∩ L4 (Principal)
```

- Each layer resolves `(Preset | allow_extra) & !forbid`. Denials return RFC 9457 `application/problem+json` identifying `violated_layer`, `required_capability`, and `remediation`.
- **Resource scopes:** Principals may be restricted via `scope.allowed_accounts`, `scope.denied_accounts`, `scope.allowed_containers`, and `scope.denied_containers`. Accounts outside a principal's scope return `404` for human-plane callers. Before account scope or storage lookup runs, `ScopedWorkspace` checks that the caller holds at least one human-plane capability (`HUMAN_PLANE_ALL | ADMIN`), returning a uniform `403 policy.human_plane_denied` for `agent_mail_only` principals whether the target `AccountId` exists or not.
- **L5 outbound guardrails (`GuardrailGate`):** Every driver send method consumes an unforgeable, single-use `VerifiedOutbound<T>` witness whose fields and constructor are private to `engine::guardrails` (and which does not implement `Clone`, `Copy`, `Default`, or `Deserialize`). Before minting a witness, `GuardrailGate` enforces active principal status, account scope, `mail:send`, `Idempotency-Key` reservation/replay, sliding hourly/daily send limits, recipient count caps, domain allow/blocklists, RFC 3834 `Auto-Submitted` loop safety, and `SendMode` (`disabled`, `approval_queue`, or `autonomous`).
- **Approval queue and audit isolation:** `agent_mail_only` principals see zero human send approvals and zero human audit rows. Pagination cursors (`next_cursor`) are suppressed whenever trailing storage rows are invisible to the caller so hidden records cannot be enumerated.

## Human-mail vs. Agent-Mail plane isolation

Agent Mail operates on a workspace-scoped coordination plane (`L1 Instance ∩ L4 Principal`) separated from human email at the policy, route, database, blob, stream, and webhook layers:

- **Capability and route separation:** Agent Mail uses five dedicated capability bits (`agent_mail:read`, `agent_mail:send`, `agent_mail:manage`, `agent_mail:discover`, `agent_mail:admin`). The `agent_mail_only` preset grants the four non-admin `agent_mail:*` bits and zero human-plane bits; every human mail, account, OAuth, calendar, contacts, files, and admin route returns `403`.
- **Separate tables:** Agent Mail state is stored in `agent_mailboxes`, `agent_channels`, `agent_channel_members`, `agent_messages`, `agent_deliveries`, and `agent_blobs` on both SQLite and PostgreSQL, with no wiring to human accounts, vault OAuth tokens, or mail drivers.
- **Isolated `agent_blobs` ownership registry:** Although human email attachments and agent-plane artifacts share the underlying content-addressed blob store (`blob-cas`), agent-plane ownership is tracked in a dedicated `agent_blobs` table (`PRIMARY KEY (blob_sha256, owner_principal_id)`).
  - Human email attachments are never registered in `agent_blobs` and cannot be referenced via `BlobRef` or returned inline via A2A (`403 policy.agent_blob_not_owned`).
  - Non-admin principals may only reference agent blobs they own (max 16 MiB per blob).
  - On send, the engine overwrites any caller-supplied `size_bytes` with the authoritative persisted byte size from `agent_blobs`.
- **Strict thread and task participation:**
  - Sending with an explicit `thread_id` or `in_reply_to`, reading a thread (`GET /v1/agent-mail/threads/{id}`), appending to an existing `task_id`, reading or subscribing to an A2A task, and canceling an A2A task all verify that the caller owns at least one participating mailbox (or holds `agent_mail:admin`). Non-participants receive `403` (`policy.agent_thread_not_participant` or `policy.agent_task_not_participant`).
  - `GET /v1/agent-mail/threads/{id}` filters returned `deliveries` for non-admin callers to deliveries addressed to their own mailboxes or belonging to messages they sent, preventing co-recipient receipt leaks.
  - `AgentMessageKind::System` and `metadata.a2a_action` are reserved for engine-managed operations and rejected on public `send_message` (`agent_message.reserved_system_kind`).
  - On A2A `POST /a2a/agents/{handle}/message:send` and `POST /a2a/agents/{handle}/tasks/{task_id}:cancel`, `history` and `artifacts` are omitted from the returned `A2aTaskDto` unless the caller also holds `agent_mail:read`.
  - Channel creation (`POST /v1/agent-mail/channels`) verifies that the caller owns every initial `member_mailbox_id` unless holding `agent_mail:admin`.
  - Send bounds prevent fan-out and payload abuse: max 64 combined `to`+`cc` selectors, 256 resolved recipients, 32 content parts, 512-character subjects, 64 KiB serialized metadata, and 30-day max `heartbeat_ttl_secs`.
- **Real-time stream and webhook boundaries:**
  - `GET /v1/agent-mail/events/stream` emits only `agent_mail.*` events and requires `agent_mail:read` (restricted to caller-owned mailboxes) or `agent_mail:admin`.
  - `GET /v1/events/stream` and `GET /v1/ws` enforce strict per-plane visibility: `agent_mail.*` events require `agent_mail:read` (owned mailbox) or `agent_mail:admin`, while human-plane events require human-plane read/admin capabilities plus account and fail-closed container scope checks.
  - Standard Webhooks v1 subscriptions (`POST /v1/webhooks`, `PATCH /v1/webhooks/{id}`) that match `agent_mail.*` events require `agent_mail:admin` in addition to `webhooks:manage`. Container-scoped principals cannot manage account-wide webhooks, and account-scoped principals must list explicit visible `account_ids`.

## Prompt-injection defense (CSPRNG spotlighting)

Untrusted content from external emails, peer agent messages, and remote A2A agents is framed with per-output 128-bit CSPRNG spotlighting implemented once in `crates/core-model/src/spotlighting.rs` (`NonceSpotlighter`):

```text
<<<UNTRUSTED_EMAIL_DATA_<128bit_hex>>>>
...untrusted content...
<<<END_UNTRUSTED_EMAIL_DATA_<128bit_hex>>>>
```

- **Fixed-point delimiter neutralization:** Before wrapping, Corvus strips invisible Unicode formatting, zero-width, BiDi-override, and control characters (preserving `\n`, `\r`, `\t`), then iteratively replaces case-insensitive forged delimiter stems (`<<<UNTRUSTED_EMAIL_DATA`, `<<<END_UNTRUSTED_EMAIL_DATA`) with `[SPOOFED_DELIMITER_` until a fixed point is reached so nested re-assembly attacks fail.
- **Recursive JSON framing:** Structured payloads wrap both object keys and string values (capped at recursion depth 64).
- **Consistent enforcement across surfaces:**
  - `mailctl agent` CLI outputs (`--spotlight`)
  - Native runtime lifecycle hook unread and resume context injections (`mailctl agent-hook`)
  - Streamable HTTP and stdio `/mcp` responses (human mail threads/search/approvals, Agent Mail status/inbox/threads, and outbound A2A card/task responses)

## SSRF protection and outbound network hardening

All server-initiated outbound HTTP requests pass through `runtime_net::EndpointRuntime` (`IpPolicy`, `SsrfSafeResolver`, `SsrfSafeHttpClient`), closing four common SSRF bypass vectors:

1. **Pre-dispatch URL validation:** Rejects non-HTTP(S) schemes, embedded `user:pass@` credentials, unconditionally blocked hostnames (`localhost`, `*.localhost`, `metadata.google.internal`, `metadata.goog`), and raw or obfuscated IP literals (decimal, hex, octal, bracketed IPv6, zone-indexed IPv6).
2. **Canonical IP and transition-mechanism checks:** Canonicalizes IPv4-mapped IPv6 (`::ffff:0:0/96`), SIIT (`::ffff:0:0:0/96`), NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), 6to4 (`2002::/16`), Teredo (`2001::/32`), and deprecated IPv4-compatible IPv6. Unconditionally blocks loopback (`127.0.0.0/8`, `::1`), link-local and cloud IMDS (`169.254.0.0/16`, `fe80::/10`, `fd00:ec2::254`), unspecified, broadcast, multicast, site-local, and reserved ranges. Blocks RFC 1918, IPv6 ULA (`fc00::/7`), and RFC 6598 CGNAT (`100.64.0.0/10`) by default.
3. **Connect-time DNS verification:** `SsrfSafeResolver` (`hickory-resolver`) validates every resolved A/AAAA record at connect time and fails closed if any address violates `IpPolicy`, defeating `TTL=0` DNS rebinding and mixed-record fallback.
4. **Hardened HTTP client:** Disables HTTP redirects (`redirect::Policy::none()`), ignores ambient proxy environment variables (`.no_proxy()`), and uses an explicit `rustls` TLS configuration.

This policy applies to Standard Webhooks v1 (`https://` required unless allowlisted), outbound A2A discovery/send (`POST /v1/agent-mail/a2a/discover`, `POST /v1/agent-mail/a2a/send`, and MCP `agent_a2a_*` with hard 1–4 MiB response caps), and Gmail OAuth / REST API calls.

## Gmail OAuth 2.0 and credential vault hardening

- **Official Google host pinning:** Under `RuntimeSsrf`, Google OAuth and Gmail REST endpoints are pinned to `https://` and official Google hosts (`accounts.google.com`, `oauth2.googleapis.com`, `gmail.googleapis.com`), preventing token exfiltration or SSRF via custom endpoint overrides.
- **Verify before binding persistence:** `POST /v1/accounts/{acc}/gmail/connect` completes OAuth code exchange or token refresh and verifies `users/me/profile` connectivity before persisting the sealed `EndpointBinding` and updating account state (unless verification is explicitly disabled with `verify: false` / `--no-verify`).
- **Fail-closed `grant_ceiling`:** `gmail_scopes_to_grant_ceiling` returns `PermissionSet::empty()` on empty or whitespace-only scope lists. Granted Google scopes strictly cap L3 `grant_ceiling` (for example, `gmail.readonly` permits `mail:read` without `mail:send` or `mail:purge`, and `gmail.modify` excludes `mail:purge`). When Google rotates or narrows scopes during token refresh, `VaultBackedGoogleTokenBackend` automatically updates `account.grant_ceiling` and re-seals rotated refresh tokens.
- **Vault envelope encryption:** Stored OAuth refresh tokens and webhook signing secrets are encrypted with HKDF-SHA256 + AES-256-GCM (`KeyringVault`) bound to structured `SecretAad` (`account_id`, `purpose`, `key_name`).

## Deployment and local credential hygiene

- **TLS and bind address:** `corvusd` binds `127.0.0.1:8080` over plain HTTP by default. Always place a TLS-terminating reverse proxy in front of `corvusd` before exposing it beyond loopback (see [Operations](operations.md#reverse-proxy-and-network-exposure)).
- **CORS:** Leaving `CORVUS_CORS_ORIGINS` unset permits `*` for local development. Set an explicit comma-separated origin list in production; malformed entries are ignored and fail closed rather than falling back to `*`.
- **File modes and zero secrets in plugins:** On Unix, Corvus creates `vault.key`, `bootstrap-admin.token`, `~/.config/corvus/credentials.json`, and `~/.config/corvus/agent-sessions.json` with mode `0600`. Pre-provisioned key files are read without changing permissions and must be secured by the operator. Zero-MCP and `--with-legacy-mcp` plugin bundles never write plaintext tokens into manifest, hook, or MCP JSON files.
- **Vault key backups:** Back up `vault.key` (or `CORVUS_VAULT_KEY_HEX` / `CORVUS_VAULT_KEY_BASE64`) separately from database dumps, and restore it before booting `corvusd` (see [Operations](operations.md#backups-and-restore)).
