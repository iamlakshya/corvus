<p align="center">
  <img src="docs/assets/corvus-header.png" alt="Corvus: headless communications engine in Rust" width="100%" />
</p>

<p align="center">
  <a href="https://github.com/iamlakshya/corvus/actions/workflows/ci.yml"><img src="https://github.com/iamlakshya/corvus/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="LICENSE-APACHE"><img src="https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-18181b?style=flat-square" alt="MIT OR Apache-2.0" /></a>
</p>

Corvus is a self-hosted Rust workspace for mail automation and communications backends. It includes an HTTP daemon (`corvusd`), an operator CLI (`mailctl`), storage adapters for SQLite and PostgreSQL, and standalone library crates for mail protocols, calendars, contacts, files, filtering rules, translation, and MCP.

## Status

Pre-alpha (`0.1.0`). There are no prebuilt binaries, container releases, or crates.io publications yet, and APIs may change.

- **Works in `corvusd` today:** The HTTP/SSE/WebSocket server, OpenAPI 3.1 schema (`/openapi.json`), Scalar UI (`/docs`), machine discovery (`GET /llms.txt`, scoped `GET /v1/agent-mail/openapi.json`), Bearer token principals, live permission policy, Google OAuth 2.0 PKCE + Gmail REST API v1 enrollment/sync/send/Pub/Sub watch (`POST /v1/accounts/{acc}/gmail/connect`, `POST /v1/accounts/{acc}/sync`), accounts/profiles/containers/labels/threads/messages/drafts/workflows/approvals/audit/webhooks routes, isolated Agent Mail (`/v1/agent-mail/*`, including `/mailboxes/{id}/status` and dedicated SSE `/v1/agent-mail/events/stream`), full Google A2A v1.0 HTTP+JSON and SSE interoperability (inbound `/.well-known/agent-card.json` and `/a2a/agents/{handle}/*`; outbound SSRF-protected `/v1/agent-mail/a2a/discover` and `/v1/agent-mail/a2a/send`), zero-MCP coding-agent plugins (`plugins/`) for Antigravity, Claude Code, and Codex CLI (`SKILL.md` + `mailctl agent` + native lifecycle hooks), optional legacy Streamable HTTP `/mcp` and `CORVUS_ROLE=mcp` (`http` / `stdio`), encrypted credential vault, content-addressed blob store with isolated `agent_blobs` ownership, SQLite and PostgreSQL storage adapters, and `mailctl`.
- **Library crates not yet wired into `corvusd`:** IMAP, SMTP, POP3, JMAP, and Microsoft Graph drivers (`drivers-mail`, `drivers-jmap`, `drivers-cloud-mail`'s Graph driver), and the calendar, contacts, files, rules, AI/translation, and import/snapshot crates. Connecting those providers currently requires a custom Rust host that registers drivers on `CorvusEngine` (see [docs/architecture.md](docs/architecture.md#embedding-drivers-in-a-custom-host)).
- **Known daemon limitations:** Instance permission updates (`PUT /v1/policy`) are held in memory and reset on restart. `WorkerLoop` does not yet dispatch scheduled sends (`dispatch_scheduled_send`).

## Quickstart

Requires Rust 1.95 or newer (`Cargo.toml` sets `rust-version = "1.95"`). Unix is recommended for `0600` file permissions on keys and stored tokens.

### 1. Start the daemon

```bash
cargo run -p corvusd
```

When started against an empty database, `corvusd` creates `./data/corvus.db` (SQLite), initializes `./data/blobs` and `./data/vault.key`, creates an initial admin principal, and prints its persistent Bearer token once to stderr:

```text
CORVUS_BOOTSTRAP_TOKEN=cvk_...
```

Interactive OpenAPI docs are available at `http://127.0.0.1:8080/docs`, the raw schema is at `/openapi.json`, and agent/Code Mode discovery endpoints are at `/llms.txt` and `/v1/agent-mail/openapi.json`.

### 2. Authenticate and run your first commands

Export the bootstrap token (read automatically by `mailctl`):

```bash
export CORVUS_TOKEN="cvk_..."
cargo run -p mailctl -- status --output table
```

The default `standard` instance preset leaves `admin` disabled until opted in, so admin routes (creating profiles, accounts, or new principals) return `403` until you enable `admin` on the instance policy:

```bash
cargo run -p mailctl -- policy set --preset standard --allow-extra admin
cargo run -p mailctl -- accounts list --output table
```

To save the token locally (`~/.config/corvus/credentials.json` with `0600` permissions) from `CORVUS_TOKEN` without passing secrets on the command line:

```bash
cargo run -p mailctl -- auth set-token
```

### 3. Build binaries or run with Docker Compose

Build release binaries (`target/release/corvusd` and `target/release/mailctl`):

```bash
cargo build --release -p corvusd -p mailctl
```

Run with Docker Compose (requires Compose v2.24+; builds locally from `deploy/Dockerfile`):

```bash
cp deploy/.env.example deploy/.env
docker compose -f deploy/compose.yaml --profile sqlite up -d --build

# Copy the bootstrap admin token written by deploy/.env.example, then delete the file
docker compose -f deploy/compose.yaml exec corvus-sqlite cat /data/bootstrap-admin.token
docker compose -f deploy/compose.yaml exec corvus-sqlite rm -f /data/bootstrap-admin.token
```

For PostgreSQL 17 (`pgvector`), set a URL-safe `POSTGRES_PASSWORD`, `CORVUS_VAULT_KEY_HEX` (`openssl rand -hex 32`), and `CORVUS_BOOTSTRAP_TOKEN` in `deploy/.env` before starting `--profile postgres`, or pass `DATABASE_URL="postgres://..."` directly to `corvusd`.

## What is in the workspace

**Shipped binaries**

- `corvusd`: Daemon binary wiring SQLite or PostgreSQL, local or S3 blob storage, the encrypted vault, the HTTP/SSE/WebSocket API, Agent Mail and A2A v1.0 routes, machine discovery (`/llms.txt`, `/v1/agent-mail/openapi.json`), optional Streamable HTTP/stdio MCP (`api-mcp`), and the background worker loop.
- `mailctl`: Operator and agent CLI for health checks, policy, accounts, mail, approvals, webhooks, SSE tailing, zero-MCP Agent Mail (`mailctl agent`, lifecycle hooks, plugin installation with optional `--with-legacy-mcp` / `mailctl mcp` bridge, session reconciliation), `--spotlight`, `--jq` filtering, and shell completions.

**Library crates**

- Core, API, and storage: `core-model`, `storage-core`, `storage-sqlite`, `storage-postgres`, `storage-conformance`, `blob-cas`, `runtime-net`, `mime-context`, `engine`, `api-http`, `api-mcp`.
- Mail protocol drivers: `drivers-mail` (IMAP, SMTP, HTTP MTA relays, POP3, local archive), `drivers-jmap`, `drivers-cloud-mail` (Gmail REST, Microsoft Graph).
- Domain and integration crates: `calendar-engine`, `contacts-engine`, `files-engine`, `rules-engine`, `ai-translate`, `migration-snapshots`.

## Documentation

- [Getting started & troubleshooting](docs/getting-started.md)
- [Configuration reference](docs/configuration.md)
- [HTTP API, webhooks & CLI guide](docs/api.md)
- [Agent Mail, A2A v1.0 & zero-MCP plugins](docs/agent-mail.md)
- [Security architecture & hardening](docs/security.md)
- [Operations & deployment](docs/operations.md)
- [Architecture & workspace map](docs/architecture.md)
- [OpenAPI 3.1 schema](openapi/openapi.v1.json)
- [Full docs index](docs/README.md) (including ADRs and glossary)

## Contributing and security

- See [CONTRIBUTING.md](CONTRIBUTING.md) for local build, test, PostgreSQL conformance, and OpenAPI regeneration instructions.
- See [SECURITY.md](SECURITY.md) for vulnerability reporting and deployment hardening notes.
- See [CHANGELOG.md](CHANGELOG.md) for unreleased changes.

## License

Dual-licensed under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this repository, as defined in the Apache-2.0 license, shall be dual-licensed as above, without any additional terms or conditions.
