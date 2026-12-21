# Deployment & Operations

This guide covers running `corvusd` beyond localhost: choosing a topology, deploying with Docker Compose or a Linux VPS (`systemd` + Caddy/nginx), managing backups and restores, upgrading safely, and scaling across processes. For exhaustive environment variable definitions, see [Configuration Reference](configuration.md).

## Deployment Topologies

| Topology | Storage & Blobs | Best For | Scaling Profile |
| :--- | :--- | :--- | :--- |
| **Single-binary SQLite** | Embedded SQLite (WAL) + local POSIX `blobs/` | Laptop, Mac mini, single-user homelab or small VPS | Single `corvusd` (`CORVUS_ROLE=all`) |
| **Docker Compose (`--profile sqlite`)** | Containerized SQLite + Docker volume (`/data`) | Isolated single-host homelab with read-only rootfs | Single `corvus-sqlite` container |
| **PostgreSQL 17 + S3 (or Compose `--profile postgres`)** | PostgreSQL 17 (`pgvector`) + S3-compatible CAS | Multi-process VPS/cloud, high concurrency, native vector search | Stateless `server` + dedicated `worker` (+ optional `mcp`) |

---

## Docker Compose Deployment

Requires Docker Compose v2.24+. Copy [`deploy/.env.example`](../deploy/.env.example) to `deploy/.env` before starting:

```bash
cp deploy/.env.example deploy/.env
chmod 600 deploy/.env
```

### Option A — Single-Container SQLite (`--profile sqlite`)

Pull and start the prebuilt multi-arch image (`ghcr.io/iamlakshya/corvus:0.1`; append `--build` to build from local source):

```bash
docker compose -f deploy/compose.yaml --profile sqlite up -d
```

Capture the one-time bootstrap admin token, store it in your secret manager, and remove the file from `/data`:

```bash
docker compose -f deploy/compose.yaml --profile sqlite exec corvus-sqlite \
  cat /data/bootstrap-admin.token
docker compose -f deploy/compose.yaml --profile sqlite exec corvus-sqlite \
  rm -f /data/bootstrap-admin.token
```

### Option B — PostgreSQL 17 + `pgvector` (`--profile postgres`)

Edit `deploy/.env` first:

1. Set `POSTGRES_PASSWORD` to a strong **URL-safe** secret (avoid `@`, `:`, `/`, `#`, `%`, `?` because [`deploy/compose.yaml`](../deploy/compose.yaml) interpolates it directly into `DATABASE_URL`).
2. Generate and set a shared vault key: `CORVUS_VAULT_KEY_HEX=$(openssl rand -hex 32)`.

Start PostgreSQL 17, `corvus-server`, and `corvus-worker` (append `--build` to build from local source instead of pulling `ghcr.io/iamlakshya/corvus:0.1`):

```bash
docker compose -f deploy/compose.yaml --profile postgres up -d
```

Capture and delete the bootstrap token from `corvus-server`:

```bash
docker compose -f deploy/compose.yaml --profile postgres exec corvus-server \
  cat /data/bootstrap-admin.token
docker compose -f deploy/compose.yaml --profile postgres exec corvus-server \
  rm -f /data/bootstrap-admin.token
```

Deleting `bootstrap-admin.token` only removes the file from disk; the admin principal stays active until revoked via `POST /v1/principals/{id}/revoke`.

---

## Linux VPS Deployment (systemd and TLS)

`corvusd` binds `127.0.0.1:8080` over plain HTTP by default. On a VPS, run `corvusd` under a dedicated system user and terminate TLS in Caddy or nginx.

### 1. System User, Directories, and Environment File

```bash
sudo useradd --system --home /var/lib/corvus --shell /usr/sbin/nologin corvus
sudo install -d -o corvus -g corvus -m 0750 /var/lib/corvus /etc/corvus
sudo install -m 0755 target/release/corvusd /usr/local/bin/corvusd
```

Create `/etc/corvus/corvus.env` (`0600`, owned by `corvus:corvus`):

```bash
CORVUS_BIND_ADDR=127.0.0.1:8080
CORVUS_DATA_DIR=/var/lib/corvus
CORVUS_ROLE=all
CORVUS_INITIAL_PRESET=standard
CORVUS_CORS_ORIGINS=https://mail-api.example.com
CORVUS_BOOTSTRAP_TOKEN_FILE=/var/lib/corvus/bootstrap-admin.token
CORVUS_PRINT_BOOTSTRAP_TOKEN=false
CORVUS_VAULT_KEY_FILE=/etc/corvus/vault.key
RUST_LOG=info
```

### 2. Minimal `systemd` Unit

Save to `/etc/systemd/system/corvusd.service`:

```ini
[Unit]
Description=Corvus Mail & Agent Mail Daemon
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=corvus
Group=corvus
EnvironmentFile=/etc/corvus/corvus.env
ExecStart=/usr/local/bin/corvusd
Restart=on-failure
RestartSec=5
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ReadWritePaths=/var/lib/corvus /etc/corvus

[Install]
WantedBy=multi-user.target
```

Enable, start, and capture the bootstrap token:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now corvusd
sudo cat /var/lib/corvus/bootstrap-admin.token
sudo rm -f /var/lib/corvus/bootstrap-admin.token
```

### 3. Reverse Proxy with Unbuffered SSE & WebSocket Streaming

Corvus serves long-lived SSE streams (`/v1/events/stream`, `/v1/agent-mail/events/stream`, `/a2a/agents/{handle}/message:stream`, `/a2a/agents/{handle}/tasks/{task_id}:subscribe`, and `/mcp`) plus WebSockets (`/v1/ws`). Disable proxy response buffering and use long read timeouts.

**Caddy (`/etc/caddy/Caddyfile`):**

```caddyfile
mail-api.example.com {
    reverse_proxy 127.0.0.1:8080 {
        flush_interval -1
    }
}
```

**nginx (`/etc/nginx/sites-available/corvus`):**

```nginx
server {
    listen 443 ssl http2;
    server_name mail-api.example.com;

    # ssl_certificate / ssl_certificate_key managed by certbot or your PKI
    client_max_body_size 16m;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";

        proxy_buffering off;
        proxy_cache off;
        proxy_read_timeout 3600s;
        proxy_send_timeout 3600s;
    }
}
```

Set `CORVUS_CORS_ORIGINS` explicitly to your allowed browser origins (leaving it unset permits `*`).

### 4. Connect Remote `mailctl`

From your workstation, save the remote URL and token into `~/.config/corvus/credentials.json` (`0600`) without exposing the token in shell history or `ps`:

```bash
printf '%s\n' 'cvk_...' > /tmp/corvus.tok && chmod 600 /tmp/corvus.tok
mailctl --url https://mail-api.example.com auth set-token --token-file /tmp/corvus.tok
rm -f /tmp/corvus.tok

mailctl status -o table
mailctl auth whoami
```

---

## Data Directory Layout, Probes & Logging

When running with local SQLite and local blob CAS (`CORVUS_DATA_DIR=/data`):

```text
/data/
├── corvus.db              # SQLite database (WAL mode)
├── corvus.db-wal / -shm   # SQLite WAL sidecar files
├── blobs/                 # Content-addressed SHA-256 blobs (ab/cd/<sha256>)
├── vault.key              # 0600 64-char hex master key (HKDF + AES-256-GCM)
└── bootstrap-admin.token  # Optional 0600 file when CORVUS_BOOTSTRAP_TOKEN_FILE is set
```

- **Liveness:** `GET /healthz` returns `200` with `status`, `service`, `version`, and `uptime_secs`.
- **Readiness:** `GET /readyz` verifies active database connectivity (`200` healthy, `503` unhealthy) and reports backend capabilities.
- **Logging:** Controlled by `RUST_LOG` (default `info`), written to `stderr` via `tracing_subscriber`. Query strings (such as `?access_token=`) are omitted from HTTP spans and secrets are redacted in debug output. There is no `/metrics` endpoint yet.

---

## Backups and Restore

A complete backup consists of **three** pieces:

1. The relational database (SQLite `corvus.db` or PostgreSQL dump).
2. The blob store (`blobs/` directory or S3 bucket).
3. The vault master key (`vault.key` or your `CORVUS_VAULT_KEY_HEX` / `CORVUS_VAULT_KEY_BASE64` secret), stored **separately** from database backups.

> [!IMPORTANT]
> **Restore order matters:** Always restore `vault.key` (mode `0600`) or inject the original `CORVUS_VAULT_KEY_HEX` **before** starting `corvusd`. If the key file is missing on startup, `corvusd` generates a brand-new key automatically, making every previously sealed OAuth token and webhook signing secret permanently unreadable.

### SQLite Backup & Restore

Use SQLite's online `VACUUM INTO` rather than copying `corvus.db` directly while `corvusd` is writing:

```bash
sqlite3 /var/lib/corvus/corvus.db \
  "VACUUM INTO '/backups/corvus-$(date +%Y%m%d).db';"
rsync -a /var/lib/corvus/blobs/ /backups/blobs/
```

For Docker Compose SQLite (`corvus_corvus_sqlite_data`), stop the container to capture a clean snapshot:

```bash
docker compose -f deploy/compose.yaml --profile sqlite stop corvus-sqlite
docker run --rm -v corvus_corvus_sqlite_data:/data:ro -v "$PWD/backups:/backups" \
  alpine tar -czf "/backups/corvus-data-$(date +%Y%m%d).tar.gz" -C /data .
docker compose -f deploy/compose.yaml --profile sqlite start corvus-sqlite
```

**Restore (SQLite):** Stop `corvusd`, restore `vault.key` (`0600`), replace `corvus.db`, delete any stale `corvus.db-wal` and `corvus.db-shm` files, restore `blobs/`, and start `corvusd`.

### PostgreSQL Backup & Restore

Native `pg_dump`:

```bash
pg_dump --format=custom --file="/backups/corvus-$(date +%Y%m%d).dump" "$DATABASE_URL"
```

Docker Compose (`--profile postgres`):

```bash
docker compose -f deploy/compose.yaml --profile postgres exec -T postgres \
  pg_dump -U "${POSTGRES_USER:-corvus}" --format=custom "${POSTGRES_DB:-corvus}" \
  > "corvus-$(date +%Y%m%d).dump"
```

**Restore (PostgreSQL):** Stop `corvus-server` and `corvus-worker`, restore `vault.key` (or `CORVUS_VAULT_KEY_HEX`) and your blob store first, run `pg_restore`, then start the services:

```bash
pg_restore --clean --if-exists --dbname="$DATABASE_URL" corvus-YYYYMMDD.dump
```

> [!NOTE]
> `crates/migration-snapshots` provides a Rust library API for portable account/mail JSONL+CAS snapshots, but it is not wired into `corvusd` or `mailctl` and does not cover workflows, approvals, audit logs, webhooks, Agent Mail, or search indexes. Always use `sqlite3 VACUUM INTO` or `pg_dump` for full operational backups.

---

## Upgrades and Schema Migrations

Both `storage-sqlite` and `storage-postgres` execute embedded forward-only SQL migrations automatically on startup.

1. Back up the database, blobs, and `vault.key` before upgrading.
2. Stop the running `corvusd` processes (`server`, `worker`, and any `mcp` instances).
3. Deploy the new `corvusd` binary or rebuild Docker images (`docker compose ... up -d --build`).
4. Start the service and verify `GET /readyz`.

Automatic downgrade migrations are not provided.

---

## Multi-Process Scaling and Operational Caveats

When running separate `CORVUS_ROLE=server`, `CORVUS_ROLE=worker`, and optional `CORVUS_ROLE=mcp` processes against PostgreSQL 17:

- **Pre-provision vault key and bootstrap token:** Although `corvusd` writes `vault.key` atomically without overwriting existing files, multi-node deployments should inject `CORVUS_VAULT_KEY_HEX` (or mount a pre-generated `CORVUS_VAULT_KEY_FILE`) and `CORVUS_BOOTSTRAP_TOKEN` consistently across all nodes.
- **Shared blob storage:** Configure `CORVUS_CAS_BACKEND=s3` (or a shared network volume) so API servers, workers, and MCP nodes access identical blobs.
- **Dedicated MCP role (`CORVUS_ROLE=mcp`):** Hosts a standalone MCP server without starting the full REST API or worker loop:
  - `CORVUS_MCP_TRANSPORT=http` (default): binds `CORVUS_BIND_ADDR` and serves Streamable HTTP MCP at `/mcp` with per-request Bearer auth.
  - `CORVUS_MCP_TRANSPORT=stdio`: serves MCP over `stdin`/`stdout` authenticated as the single active principal from `CORVUS_MCP_TOKEN` or `CORVUS_MCP_TOKEN_FILE` (with live revocation checks).
  - Note: `CORVUS_ROLE=all` and `CORVUS_ROLE=server` also co-host `/mcp` automatically.
- **In-memory L1 instance policy:** `PUT /v1/policy` updates only the receiving process and resets to `CORVUS_INITIAL_PRESET` on restart. Set `CORVUS_INITIAL_PRESET` identically across all nodes.
- **Webhook worker cursor resets on restart:** `WorkerLoop` initializes its webhook outbox cursor to `0` on startup. Restarting a worker or running multiple workers can re-enqueue past outbox events under fresh `webhook-id` delivery UUIDs; consumers must deduplicate on the JSON payload's stable event `id` (or `seq`).
- **Scheduled sends:** `WorkerLoop` claims and dispatches due scheduled sends (`process_due_scheduled_sends`, including reply-aware `cancel_if_replied` cancellation) using fenced storage leases so multiple PostgreSQL workers will not double-dispatch the same job.
