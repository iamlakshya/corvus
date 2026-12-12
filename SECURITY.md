# Security Policy

## Supported versions

Corvus is currently pre-alpha (`0.1.0`) with no tagged releases. Security fixes are applied directly to `main`.

## Reporting a vulnerability

Please do not disclose security vulnerabilities in public issues or pull requests.

When this repository is public, use GitHub's Private Vulnerability Reporting (`Security` -> `Advisories` -> `Report a vulnerability`). While the repository is private (or if Private Vulnerability Reporting is disabled), report vulnerabilities directly to the repository owner rather than posting details in a public issue.

Include:

- A description of the issue and affected crate(s) or endpoint(s)
- Minimal reproduction steps or a proof of concept
- Any suggested mitigation or patch

We aim to acknowledge reports within 72 hours and coordinate a fix before public disclosure.

## Deployment security guidance

- **Bind address and TLS:** `corvusd` serves plain HTTP and defaults to `127.0.0.1:8080`. Always place a TLS-terminating reverse proxy (Caddy, nginx, Envoy, etc.) in front of it before exposing it beyond loopback.
- **CORS:** Leaving `CORVUS_CORS_ORIGINS` unset allows `*` for local development. Set an explicit comma-separated origin list in production (invalid entries fail closed rather than widening to `*`).
- **Vault master key (`vault.key`):** Stored credentials are encrypted with HKDF-SHA256 + AES-256-GCM using the master key loaded from `CORVUS_VAULT_KEY_HEX`, `CORVUS_VAULT_KEY_BASE64`, or `CORVUS_VAULT_KEY_FILE` (default `<CORVUS_DATA_DIR>/vault.key`). Losing this key makes sealed credentials unrecoverable; exposing it compromises them. Back it up separately from database dumps.
- **File permissions:** When Corvus creates `vault.key`, `bootstrap-admin.token`, or `mailctl`'s `credentials.json` on Unix, it sets `0600` permissions. Existing pre-provisioned files are read as-is without altering their mode, so operators must secure pre-provisioned key files themselves.
- **Bearer tokens:** Principal tokens are shown once on creation and stored as SHA-256 hashes. Revoke compromised principals immediately via `POST /v1/principals/{id}/revoke`.
- **LLM / automation hardening:** For untrusted automation or AI agents, use least-privilege principal policies, explicit `scope.allowed_accounts`, and `send_mode: "approval_queue"`. Note that CSPRNG spotlighting (`api-mcp`, `ai-translate`) currently lives in library crates that are not yet wired into `corvusd`, and principals created via HTTP default `content_framing` to `structured_json`.
