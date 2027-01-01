# Configuration Reference

All runtime configuration for `corvusd` and `mailctl` is supplied through environment variables. For permission presets, the 31 capability names, resource scopes, and outbound `SendMode` settings, see [Permissions & Guardrails](permissions.md).

## Loading Rules

- **Native `corvusd`:** Does **not** load `.env` files automatically. Export variables in your shell or pass an `EnvironmentFile=` in your `systemd` unit (see [Deployment & Operations](deployment.md)).
- **Docker Compose:** `deploy/compose.yaml` reads `deploy/.env` (copy from [`deploy/.env.example`](../deploy/.env.example)). Container-level `environment:` entries in `deploy/compose.yaml` override `CORVUS_BIND_ADDR`, `CORVUS_DATA_DIR`, `DATABASE_URL`, and `CORVUS_CAS_DIR` inside containers so services always bind `0.0.0.0:8080` and write to `/data`.
- **Boolean parsing:** Boolean environment variables (`CORVUS_PRINT_BOOTSTRAP_TOKEN`, `CORVUS_S3_ALLOW_HTTP`, `CORVUS_S3_VIRTUAL_HOSTED`) treat `1`, `true`, and `yes` (case-insensitive) as `true`, and all other non-empty values as `false`.

---

## `corvusd` Environment Variables

### Server, Role, and Logging

| Variable | Default | Description |
| :--- | :--- | :--- |
| `CORVUS_BIND_ADDR` | `127.0.0.1:8080` | TCP bind address (`<ip>:<port>`) for the HTTP/SSE/WebSocket/MCP server |
| `CORVUS_DATA_DIR` | `./data` | Base directory for default SQLite DB, local blob CAS, and `vault.key` |
| `CORVUS_ROLE` | `all` | Process role: `all` (HTTP + `/mcp` + worker), `server` (HTTP + `/mcp` only), `worker` (background loop only), or `mcp` (dedicated MCP server over `http` or `stdio`) |
| `CORVUS_CORS_ORIGINS` | unset (`*`) | Comma-separated allowed CORS origins; malformed entries are rejected (fail closed) rather than widening to `*` |
| `RUST_LOG` | `info` | `tracing_subscriber` filter directive (e.g., `info,corvusd=debug`) |

### Database

| Variable | Default | Description |
| :--- | :--- | :--- |
| `DATABASE_URL` | `sqlite://<CORVUS_DATA_DIR>/corvus.db` | Selects storage backend at runtime: `postgres://` or `postgresql://` selects PostgreSQL 17; anything else selects SQLite |

### Policy and First-Run Bootstrap

| Variable | Default | Description |
| :--- | :--- | :--- |
| `CORVUS_INITIAL_PRESET` | `standard` | Initial in-memory L1 instance policy preset: `full`, `standard`, `triage_and_draft`, `triage_only`, `read_only`, `agent_mail_only`, or `custom` ([details](permissions.md)) |
| `CORVUS_BOOTSTRAP_TOKEN` | unset | Deterministic Bearer token for first-run admin bootstrap (ignored once any principal exists in storage) |
| `CORVUS_BOOTSTRAP_TOKEN_FILE` | unset | Path to write the first-run bootstrap admin token (`0600` on Unix) whenever bootstrap runs—including when `CORVUS_BOOTSTRAP_TOKEN` is set; suppresses stderr printing |
| `CORVUS_PRINT_BOOTSTRAP_TOKEN` | `true` when token and token-file are unset, else `false` | Emit an auto-generated bootstrap token once to `stderr` (`CORVUS_BOOTSTRAP_TOKEN=...`) when `CORVUS_BOOTSTRAP_TOKEN_FILE` is not set |

### Blob Storage (CAS)

| Variable | Default | Description |
| :--- | :--- | :--- |
| `CORVUS_CAS_BACKEND` | `local` | Content-addressed blob backend: `local` (POSIX directory) or `s3` (S3-compatible object store) |
| `CORVUS_CAS_DIR` | `<CORVUS_DATA_DIR>/blobs` | Local CAS root directory when `CORVUS_CAS_BACKEND=local` |
| `CORVUS_S3_BUCKET` | *required when `s3`* | Target S3 bucket name |
| `CORVUS_S3_REGION` | `us-east-1` | S3 region |
| `CORVUS_S3_ENDPOINT` | unset | Custom S3 endpoint URL (MinIO, Cloudflare R2, Garage, etc.) |
| `CORVUS_S3_ACCESS_KEY_ID` | unset | S3 access key ID (ambient `AWS_*` env vars and shared profiles are **not** read; set explicitly unless relying on cloud instance metadata) |
| `CORVUS_S3_SECRET_ACCESS_KEY` | unset | S3 secret access key |
| `CORVUS_S3_PREFIX` | `blobs` | Object key prefix inside the bucket |
| `CORVUS_S3_ALLOW_HTTP` | `false` | Permit plain `http://` for local or private-network S3 endpoints |
| `CORVUS_S3_VIRTUAL_HOSTED` | `false` | Use virtual-hosted-style bucket URLs (`<bucket>.<endpoint>`) |

### Credential Vault

Master key lookup precedence: `CORVUS_VAULT_KEY_HEX` > `CORVUS_VAULT_KEY_BASE64` > `CORVUS_VAULT_KEY_FILE` (defaults to `<CORVUS_DATA_DIR>/vault.key`, auto-generated atomically with mode `0600` on first boot unless running `sqlite::memory:` without an explicit `CORVUS_VAULT_KEY_FILE`).

| Variable | Default | Description |
| :--- | :--- | :--- |
| `CORVUS_VAULT_KEY_ID` | `k1` | Active key identifier stamped on HKDF + AES-256-GCM sealed envelopes |
| `CORVUS_VAULT_KEY_HEX` | unset | 64-character hex (32-byte) vault master key (`openssl rand -hex 32`) |
| `CORVUS_VAULT_KEY_BASE64` | unset | Base64-encoded 32-byte vault master key |
| `CORVUS_VAULT_KEY_FILE` | `<CORVUS_DATA_DIR>/vault.key` | Path to a file containing a 64-character hex master key |

> [!IMPORTANT]
> Back up the vault master key separately from database dumps, and always restore it before starting `corvusd`. Losing it makes all sealed OAuth tokens and webhook secrets unrecoverable.

### Background Worker

| Variable | Default | Description |
| :--- | :--- | :--- |
| `CORVUS_WORKER_ID` | `corvusd-<uuidv7>` | Worker identifier used for fenced sync and webhook delivery leases |
| `CORVUS_WORKER_INTERVAL_MS` | `2000` (min `100`) | Poll interval in milliseconds for snoozes, reminders, Agent Mail heartbeat/delivery expiry sweeps, webhook dispatch, and checking which mail accounts are due to sync (unparseable values fall back to `2000`) |
| `CORVUS_MAIL_SYNC_INTERVAL_SECS` | `60` (min `5`, max `86400`) | Seconds between scheduled syncs of a mail account that is up to date. Imports run without a break, and a wakeup such as a Gmail push notification syncs the account sooner (unparseable values fall back to `60`) |

### Dedicated MCP Server (`CORVUS_ROLE=mcp`)

When `CORVUS_ROLE=all` or `server`, Streamable HTTP MCP is automatically mounted at `/mcp` using per-request Bearer auth. These variables configure dedicated `CORVUS_ROLE=mcp` processes:

| Variable | Default | Description |
| :--- | :--- | :--- |
| `CORVUS_MCP_TRANSPORT` | `http` | Transport for `CORVUS_ROLE=mcp`: `http` (serves Streamable HTTP `/mcp` on `CORVUS_BIND_ADDR`) or `stdio` (serves MCP over `stdin`/`stdout`) |
| `CORVUS_MCP_TOKEN` | unset | Bearer token identifying the active principal for `CORVUS_MCP_TRANSPORT=stdio` (takes precedence over `CORVUS_MCP_TOKEN_FILE`) |
| `CORVUS_MCP_TOKEN_FILE` | unset | Path to a file containing a Bearer token for `CORVUS_MCP_TRANSPORT=stdio` when `CORVUS_MCP_TOKEN` is unset |

---

## `mailctl` Environment Variables

### Credential & URL Precedence

- **Server URL:** `--url` > `CORVUS_URL` > saved `credentials.json` (`server_url`) > `http://127.0.0.1:8080`
- **Bearer token:** `--token` > `--token-file` > `CORVUS_TOKEN` > saved `credentials.json` (`bearer_token`)
- **Spotlighting:** `--no-spotlight` > `--spotlight` > `CORVUS_AGENT_SPOTLIGHT` > `CORVUS_AGENT_RUNTIME` being non-empty

### Variables

| Variable | Default | Description |
| :--- | :--- | :--- |
| `CORVUS_URL` | `http://127.0.0.1:8080` | Base URL of the `corvusd` HTTP API (`--url`) |
| `CORVUS_TOKEN` | unset | Bearer token (`--token` or `--token-file`) |
| `CORVUS_CONFIG_DIR` | `$XDG_CONFIG_HOME/corvus` or `$HOME/.config/corvus` | Directory storing `credentials.json` and `agent-sessions.json` (`0600` on Unix) |
| `CORVUS_AGENT_SPOTLIGHT` | unset | Explicit toggle (`1`/`true`/`yes`/`on` or `0`/`false`/`no`/`off`) for CSPRNG prompt-injection framing on `mailctl agent` read outputs |
| `CORVUS_AGENT_RUNTIME` | unset | Default coding-agent runtime (`agy`, `claude`, `codex`, `a2a_remote`, `custom`); when set, also auto-enables spotlighting unless overridden |
| `CORVUS_AGENT_SESSION_ID` | unset | Default `--session-id` for `mailctl agent enable` and active-mailbox resolution |
| `CORVUS_AGENT_MAILBOX` | unset | Default `amx_...` mailbox ID when omitted on `mailctl agent` commands |
| `CORVUS_AGENT_TRANSCRIPT_PATH` | unset | Default `--transcript-path` recorded by `mailctl agent enable` |

---

## Docker Compose Template Variables

In addition to the `corvusd` variables above, [`deploy/compose.yaml`](../deploy/compose.yaml) interpolates:

| Variable | Default | Description |
| :--- | :--- | :--- |
| `CORVUS_HOST_BIND` | `127.0.0.1` | Host interface for published port mapping |
| `CORVUS_HOST_PORT` | `8080` | Host TCP port mapped to container port `8080` |
| `POSTGRES_DB` | `corvus` | PostgreSQL database name (`--profile postgres`) |
| `POSTGRES_USER` | `corvus` | PostgreSQL role name (`--profile postgres`) |
| `POSTGRES_PASSWORD` | *required for `postgres`* | PostgreSQL password; **must be URL-safe** (avoid `@`, `:`, `/`, `#`, `%`, `?` because Compose interpolates it into `DATABASE_URL`) |

---

## Minimal Configuration Profiles

### 1. Local Development (SQLite)

Zero external dependencies; runs HTTP, `/mcp`, and background worker in one process:

```bash
export CORVUS_BIND_ADDR=127.0.0.1:8080
export CORVUS_DATA_DIR=./data
export CORVUS_INITIAL_PRESET=standard
export RUST_LOG=info
corvusd
```

### 2. Dedicated Agent Mail Hub (No Human Mail Plane)

Disables every human-plane capability at L1 so the daemon serves strictly Agent Mail and Google A2A v1.0:

```bash
export CORVUS_BIND_ADDR=127.0.0.1:8080
export CORVUS_DATA_DIR=/var/lib/corvus
export CORVUS_INITIAL_PRESET=agent_mail_only
export CORVUS_VAULT_KEY_FILE=/etc/corvus/vault.key
export CORVUS_BOOTSTRAP_TOKEN_FILE=/var/lib/corvus/bootstrap-admin.token
export CORVUS_PRINT_BOOTSTRAP_TOKEN=false
export RUST_LOG=info
corvusd
```

### 3. Production Multi-Process (PostgreSQL 17 + S3 CAS)

Shared configuration for `CORVUS_ROLE=server` and `CORVUS_ROLE=worker` nodes:

```bash
# Set CORVUS_ROLE=server on API nodes, CORVUS_ROLE=worker on worker nodes
export CORVUS_ROLE=server
export CORVUS_BIND_ADDR=127.0.0.1:8080
export CORVUS_CORS_ORIGINS=https://mail-ui.example.com
export DATABASE_URL=postgres://corvus:STRONG_URLSAFE_PASS@pg.internal:5432/corvus
export CORVUS_INITIAL_PRESET=standard

export CORVUS_CAS_BACKEND=s3
export CORVUS_S3_BUCKET=corvus-blobs
export CORVUS_S3_REGION=us-east-1
export CORVUS_S3_ENDPOINT=https://s3.internal.example.com
export CORVUS_S3_ACCESS_KEY_ID=replace-me
export CORVUS_S3_SECRET_ACCESS_KEY=replace-me

export CORVUS_VAULT_KEY_ID=k1
export CORVUS_VAULT_KEY_HEX=replace-with-64-hex-chars-from-openssl-rand-hex-32
export CORVUS_BOOTSTRAP_TOKEN_FILE=/var/lib/corvus/bootstrap-admin.token
export CORVUS_PRINT_BOOTSTRAP_TOKEN=false
export RUST_LOG=info
```
