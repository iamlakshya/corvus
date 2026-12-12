# Configuration

All runtime configuration is supplied through environment variables. Native `corvusd` does not load `.env` files automatically; export variables in your shell or service unit, or use `deploy/.env` with Docker Compose.

## `corvusd` environment variables

### Server, role, and logging

| Variable | Default | Description |
| --- | --- | --- |
| `CORVUS_BIND_ADDR` | `127.0.0.1:8080` | TCP bind address for the HTTP/SSE/WebSocket server |
| `CORVUS_DATA_DIR` | `./data` | Base directory for default SQLite DB, local blob CAS, and `vault.key` |
| `CORVUS_ROLE` | `all` | Process role: `all` (HTTP + worker), `server` (HTTP only), `worker` (background loop only), or `mcp` (standby stub awaiting shutdown) |
| `CORVUS_CORS_ORIGINS` | unset (`*`) | Comma-separated allowed CORS origins; invalid entries fail closed rather than widening to `*` |
| `RUST_LOG` | `info` | `tracing_subscriber` filter directive (for example `info,corvusd=debug`) |

### Database

| Variable | Default | Description |
| --- | --- | --- |
| `DATABASE_URL` | `sqlite://<CORVUS_DATA_DIR>/corvus.db` | Selects storage backend at runtime: `postgres://` or `postgresql://` uses PostgreSQL; anything else uses SQLite |

### Policy and bootstrap admin

| Variable | Default | Description |
| --- | --- | --- |
| `CORVUS_INITIAL_PRESET` | `standard` | Initial in-memory instance preset: `full`, `standard`, `triage_and_draft`, `triage_only`, `read_only`, or `custom` |
| `CORVUS_BOOTSTRAP_TOKEN` | unset | Deterministic Bearer token for first-run admin bootstrap (ignored once any principal exists) |
| `CORVUS_BOOTSTRAP_TOKEN_FILE` | unset | Path to write the first-run bootstrap admin token (`0600` on Unix) whenever bootstrap runs—including when `CORVUS_BOOTSTRAP_TOKEN` is set; setting this suppresses stderr printing |
| `CORVUS_PRINT_BOOTSTRAP_TOKEN` | `true` when token and token-file are unset, else `false` | Emit auto-generated bootstrap token once to stderr (`1`, `true`, or `yes`) when `CORVUS_BOOTSTRAP_TOKEN_FILE` is not set |

### Blob storage (CAS)

| Variable | Default | Description |
| --- | --- | --- |
| `CORVUS_CAS_BACKEND` | `local` | `local` (POSIX directory) or `s3` (S3-compatible object store) |
| `CORVUS_CAS_DIR` | `<CORVUS_DATA_DIR>/blobs` | Local CAS root directory when `CORVUS_CAS_BACKEND=local` |
| `CORVUS_S3_BUCKET` | required when `s3` | Target S3 bucket name |
| `CORVUS_S3_REGION` | `us-east-1` | S3 region |
| `CORVUS_S3_ENDPOINT` | unset | Custom S3 endpoint URL (MinIO, Cloudflare R2, Garage, etc.) |
| `CORVUS_S3_ACCESS_KEY_ID` | unset | S3 access key ID (ambient `AWS_*` env vars and profiles are **not** read; set explicitly unless using cloud instance metadata) |
| `CORVUS_S3_SECRET_ACCESS_KEY` | unset | S3 secret access key |
| `CORVUS_S3_PREFIX` | `blobs` | Object key prefix inside the bucket |
| `CORVUS_S3_ALLOW_HTTP` | `false` | Permit plain HTTP for local/internal S3 endpoints |
| `CORVUS_S3_VIRTUAL_HOSTED` | `false` | Use virtual-hosted-style bucket URLs |

### Credential vault

Master key lookup precedence: `CORVUS_VAULT_KEY_HEX` > `CORVUS_VAULT_KEY_BASE64` > `CORVUS_VAULT_KEY_FILE` (defaults to `<CORVUS_DATA_DIR>/vault.key`, auto-generated atomically on first boot unless using `sqlite::memory:` without an explicit `CORVUS_VAULT_KEY_FILE`).

| Variable | Default | Description |
| --- | --- | --- |
| `CORVUS_VAULT_KEY_ID` | `k1` | Active key identifier stamped on sealed envelopes |
| `CORVUS_VAULT_KEY_HEX` | unset | 64-character hex (32-byte) vault master key |
| `CORVUS_VAULT_KEY_BASE64` | unset | Base64-encoded 32-byte vault master key |
| `CORVUS_VAULT_KEY_FILE` | `<CORVUS_DATA_DIR>/vault.key` | Path to a file containing a 64-char hex master key (`0600` when created by Corvus) |

> Back up the vault master key separately from database backups. Losing it makes all sealed credentials unrecoverable.

### Background worker

| Variable | Default | Description |
| --- | --- | --- |
| `CORVUS_WORKER_ID` | `corvusd-<uuidv7>` | Worker identifier used for fenced lease claims |
| `CORVUS_WORKER_INTERVAL_MS` | `2000` (min `100`) | Poll interval in milliseconds for snoozes, reminders, sync ticks, and webhook dispatch (unparseable values fall back to `2000`) |

## `mailctl` environment variables

Precedence:

- **Server URL:** `--url` > `CORVUS_URL` > saved `credentials.json` (`server_url`) > `http://127.0.0.1:8080`
- **Bearer token:** `--token` > `--token-file` > `CORVUS_TOKEN` > saved `credentials.json` (`bearer_token`)

| Variable | Default | Description |
| --- | --- | --- |
| `CORVUS_URL` | `http://127.0.0.1:8080` | Base URL of the `corvusd` HTTP API (`--url`) |
| `CORVUS_TOKEN` | unset | Bearer token (`--token` or `--token-file`) |
| `CORVUS_CONFIG_DIR` | `$XDG_CONFIG_HOME/corvus` or `$HOME/.config/corvus` | Directory storing `credentials.json` (`0600`) |

## Docker Compose template variables

In addition to the `corvusd` variables above, `deploy/compose.yaml` interpolates:

- `CORVUS_HOST_BIND` (default `127.0.0.1`) and `CORVUS_HOST_PORT` (default `8080`) for port mapping.
- `POSTGRES_DB` (default `corvus`), `POSTGRES_USER` (default `corvus`), and `POSTGRES_PASSWORD` (required for `--profile postgres`; must be URL-safe).

Note that `deploy/compose.yaml` sets `CORVUS_BIND_ADDR=0.0.0.0:8080`, `CORVUS_DATA_DIR=/data`, `DATABASE_URL`, and `CORVUS_CAS_DIR=/data/blobs` directly in each container's `environment:` block, overriding values in `deploy/.env`.

## Permission presets and capabilities

Effective permissions are evaluated across four layers (instance, account, provider grant ceiling, and principal) as `(Preset | AllowExtra) & !Forbid`, intersected with per-principal account and container scopes:

| Preset | Included capabilities | Notable exclusions |
| --- | --- | --- |
| `full` | All 26 capabilities | None |
| `standard` (default) | All except `mail:purge`, `sieve:raw`, `admin` | `mail:purge`, `sieve:raw`, `admin` |
| `triage_and_draft` | All read + `mail:mark`, `mail:move`, `mail:label`, `mail:trash`, `mail:draft:own`, `workflows:write` | `mail:send`, `mail:purge`, `mail:draft:any`, `admin`, PIM/Files/Rules writes |
| `triage_only` | All read + `mail:mark`, `mail:move`, `mail:label` | `mail:trash`, drafts, `mail:send`, workflows, `admin` |
| `read_only` | `mail:read`, `calendar:read`, `contacts:read`, `files:read`, `rules:read`, `events:read` | All write, send, and admin capabilities |
| `custom` | Empty baseline (specify everything via `allow_extra`) | All unless listed in `allow_extra` |

Valid capability names for `--allow-extra`, `--forbid`, and `PolicyLayerDto`:

- **Mail:** `mail:read`, `mail:mark`, `mail:move`, `mail:label`, `mail:trash`, `mail:purge`, `mail:draft:own`, `mail:draft:any`, `mail:send`, `mail:containers:write`
- **Calendar, contacts, files:** `calendar:read`, `calendar:write`, `contacts:read`, `contacts:write`, `files:read`, `files:write`, `files:share`
- **Rules, workflows, AI:** `rules:read`, `rules:write`, `sieve:raw`, `workflows:write`, `ai:use`
- **Events, webhooks, admin:** `events:read`, `webhooks:manage`, `webhooks:write:context`, `admin`

`SendMode` is configured per principal (`autonomous`, `approval_queue`, or `disabled`) and applies when the caller also has `mail:send`:

- `disabled`: rejects send operations with `403`.
- `approval_queue`: stores the payload in CAS and returns `200` with `status: "approval_required"` until a distinct human or admin principal approves it via `POST /v1/approvals/{id}/approve`.
- `autonomous`: runs `Idempotency-Key` checks, sliding send rate limits, domain rules, and RFC 3834 loop protection before dispatching to a registered driver.
