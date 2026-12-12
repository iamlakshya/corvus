# Security Policy

## Supported Versions

Corvus is currently pre-alpha (`0.1.0`) with no tagged releases. Security fixes are applied directly to `main`.

## Reporting a Vulnerability

Please do not disclose security vulnerabilities in public issues or pull requests.

When this repository is public, use GitHub's Private Vulnerability Reporting (`Security` -> `Advisories` -> `Report a vulnerability`). While the repository is private (or if Private Vulnerability Reporting is disabled), report vulnerabilities directly to the repository owner rather than posting details in a public issue.

Include:

- A description of the issue and affected crate(s) or endpoint(s)
- Minimal reproduction steps or a proof of concept
- Any suggested mitigation or patch

We aim to acknowledge reports within 72 hours and coordinate a fix before public disclosure.

## Deployment Security Guidance

For the full threat model — including Human vs. Agent plane isolation, `VerifiedOutbound<T>`, CSPRNG spotlighting mechanics, 4-stage SSRF hardening, and Gmail host pinning — see [Security Architecture](docs/security.md). For least-privilege presets and guardrails, see [Permissions & Guardrails](docs/permissions.md).

- **Bind address and TLS:** `corvusd` serves plain HTTP and defaults to `127.0.0.1:8080`. Always place a TLS-terminating reverse proxy (Caddy, nginx, Envoy, etc.) in front of it before exposing it beyond loopback (see [Deployment & Operations](docs/deployment.md)).
- **CORS:** Leaving `CORVUS_CORS_ORIGINS` unset allows `*` for local development. Set an explicit comma-separated origin list in production; invalid entries fail closed rather than widening to `*`.
- **Vault master key (`vault.key`):** Stored credentials and webhook secrets are encrypted with HKDF-SHA256 + AES-256-GCM using the master key from `CORVUS_VAULT_KEY_HEX`, `CORVUS_VAULT_KEY_BASE64`, or `CORVUS_VAULT_KEY_FILE` (default `<CORVUS_DATA_DIR>/vault.key`). Back it up separately from database dumps, and restore it before starting `corvusd`.
- **File permissions:** On Unix, Corvus creates `vault.key`, `bootstrap-admin.token`, `~/.config/corvus/credentials.json`, and `~/.config/corvus/agent-sessions.json` with mode `0600`. Pre-provisioned key files are read as-is without modifying permissions, so operators must secure them manually.
- **Bearer tokens:** Principal tokens are shown once on creation and stored only as SHA-256 hashes. Revoke compromised principals immediately via `POST /v1/principals/{id}/revoke` (takes effect live across REST, SSE, WebSocket, HTTP `/mcp`, and stdio MCP).
- **LLM and automation hardening:** Use least-privilege principal policies (`read_only`, `triage_and_draft`, or `agent_mail_only`), explicit `scope.allowed_accounts`, and `send_mode: "approval_queue"` or `"disabled"`. Per-output 128-bit CSPRNG spotlighting (`NonceSpotlighter` in `core-model`) is wired into `mailctl agent` (`--spotlight`, auto-enabled under `CORVUS_AGENT_RUNTIME`), `mailctl agent-hook` unread/resume injections, and `/mcp` responses; principals created via `POST /v1/principals` default `content_framing` to `structured_json` for raw HTTP REST callers.
