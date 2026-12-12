# Getting started

This guide walks through building Corvus from source (or with Docker Compose), retrieving the bootstrap token, enabling admin permissions, and making your first API and CLI calls.

## Prerequisites

- Rust 1.95 or newer (`Cargo.toml` sets `rust-version = "1.95"`).
- Optional: Docker Compose v2.24+ for containerized SQLite or PostgreSQL 17 (`pgvector`) runs.
- Unix (Linux or macOS) is recommended because `0600` file permissions on newly written `vault.key`, `bootstrap-admin.token`, and `mailctl`'s `credentials.json` rely on Unix file modes.

## Build and run from source

Start the daemon with its default embedded SQLite configuration:

```bash
cargo run -p corvusd
```

On first boot with zero principals in the database, `corvusd`:

1. Creates `./data/corvus.db` and runs SQLite migrations.
2. Initializes `./data/blobs/` (local content-addressed blob storage) and `./data/vault.key` (`0600`).
3. Creates a bootstrap admin principal and prints its persistent Bearer token once to stderr:

```text
CORVUS_BOOTSTRAP_TOKEN=cvk_...
```

4. Binds the HTTP server to `127.0.0.1:8080` (interactive Scalar docs at `http://127.0.0.1:8080/docs`, OpenAPI JSON at `/openapi.json`).

To build release binaries or install `mailctl` onto your `PATH`:

```bash
cargo build --release -p corvusd -p mailctl
cargo install --path crates/mailctl
```

## Authenticate and enable admin routes

Export the bootstrap token in another terminal:

```bash
export CORVUS_TOKEN="cvk_..."
```

Check daemon health and caller identity:

```bash
cargo run -p mailctl -- status --output table
cargo run -p mailctl -- auth whoami
```

The default `standard` instance preset leaves `admin` disabled until explicitly enabled. Because instance policy is checked before principal permissions, creating accounts or principals returns `403` until you add `admin` (or switch to `full`) on the instance policy:

```bash
cargo run -p mailctl -- policy set --preset standard --allow-extra admin
```

> Instance policy updates via `PUT /v1/policy` are held in memory and reset to `CORVUS_INITIAL_PRESET` when `corvusd` restarts. If you want `admin` available across restarts, start `corvusd` with `CORVUS_INITIAL_PRESET=full`.

Now create an account record and a scoped AI agent principal (restricted to that account, limited to `triage_and_draft` plus `mail:send` routed through `approval_queue`):

```bash
ACCOUNT_ID=$(curl -s -X POST http://127.0.0.1:8080/v1/accounts \
  -H "Authorization: Bearer $CORVUS_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"display_name":"Work","primary_email":"alice@example.com","provider_hint":"imap"}' \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')

curl -s -X POST http://127.0.0.1:8080/v1/principals \
  -H "Authorization: Bearer $CORVUS_TOKEN" \
  -H "Content-Type: application/json" \
  -d "{
    \"name\": \"triage-agent\",
    \"actor_kind\": \"ai_agent\",
    \"policy\": {\"preset\": \"triage_and_draft\", \"allow_extra\": [\"mail:send\"]},
    \"scope\": {\"allowed_accounts\": [\"$ACCOUNT_ID\"]},
    \"send_mode\": \"approval_queue\"
  }"
```

`POST /v1/principals` returns the plaintext `bearer_token` (`cvk_...`) once. Note that omitting `policy` and `scope` defaults to the `standard` preset across all accounts; pass both explicitly for least-privilege principals.

To save `CORVUS_TOKEN` into `mailctl` (`~/.config/corvus/credentials.json`, `0600`) without exposing the secret in shell history or process arguments:

```bash
cargo run -p mailctl -- auth set-token
```

## Run with Docker Compose

There are no prebuilt GHCR images yet, so Compose builds the image locally from `deploy/Dockerfile`.

### SQLite profile

```bash
cp deploy/.env.example deploy/.env
docker compose -f deploy/compose.yaml --profile sqlite up -d --build
```

`deploy/.env.example` sets `CORVUS_PRINT_BOOTSTRAP_TOKEN=false` and writes the bootstrap admin token to `/data/bootstrap-admin.token`. Copy it into your secret store and remove the file (the token itself remains valid until revoked via `POST /v1/principals/{id}/revoke`):

```bash
docker compose -f deploy/compose.yaml exec corvus-sqlite cat /data/bootstrap-admin.token
docker compose -f deploy/compose.yaml exec corvus-sqlite rm -f /data/bootstrap-admin.token
```

### PostgreSQL 17 (`pgvector`) profile

Edit `deploy/.env` before starting the stack:

1. Set a URL-safe `POSTGRES_PASSWORD` (avoid `@`, `:`, `/`, `#`, `%`, and `?` because Compose interpolates it directly into `DATABASE_URL`).
2. Generate and set `CORVUS_VAULT_KEY_HEX=$(openssl rand -hex 32)` so `corvus-server` and `corvus-worker` share an explicit vault master key.
3. Optionally set `CORVUS_BOOTSTRAP_TOKEN` and unset/comment out `CORVUS_BOOTSTRAP_TOKEN_FILE` (note that if `CORVUS_BOOTSTRAP_TOKEN_FILE` remains set, `corvusd` still writes the token to `/data/bootstrap-admin.token` on first boot).

Then start the stack:

```bash
docker compose -f deploy/compose.yaml --profile postgres up -d --build
# Copy and delete the token file written by deploy/.env.example (if CORVUS_BOOTSTRAP_TOKEN_FILE is set):
docker compose -f deploy/compose.yaml exec corvus-server cat /data/bootstrap-admin.token
docker compose -f deploy/compose.yaml exec corvus-server rm -f /data/bootstrap-admin.token
```

## Troubleshooting

**`403 policy.instance_capability_disabled` when creating an account or principal**
The default `standard` instance preset omits `admin`. Run `mailctl policy set --preset standard --allow-extra admin`, or restart `corvusd` with `CORVUS_INITIAL_PRESET=full`.

**Account list is empty / sending returns `mail_driver` not found**
`corvusd` currently initializes an empty `DriverRegistry` and has no mail import or credential enrollment HTTP routes yet. External mailbox sync and send dispatch require a custom Rust host that registers drivers from `drivers-mail`, `drivers-jmap`, or `drivers-cloud-mail` on `CorvusEngine` (see [docs/architecture.md](architecture.md#embedding-drivers-in-a-custom-host)).

**Bootstrap token was not printed on restart**
Bootstrap only runs when the `principals` table is empty. Setting `CORVUS_BOOTSTRAP_TOKEN` or `CORVUS_PRINT_BOOTSTRAP_TOKEN=true` after principals already exist does not reset credentials. Mint a new principal using an existing admin token, or reset the local database in development.

**Bind address already in use**
Change `CORVUS_BIND_ADDR` (for example `CORVUS_BIND_ADDR=127.0.0.1:8090`), and point `mailctl` at it via `--url http://127.0.0.1:8090` or `CORVUS_URL`.
