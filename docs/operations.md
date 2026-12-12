# Operations and deployment

## Data directory layout

When running with local SQLite and local blob CAS (`CORVUS_DATA_DIR=/data`):

```text
/data/
├── corvus.db              # SQLite database (WAL mode)
├── corvus.db-wal / -shm   # SQLite WAL sidecar files
├── blobs/                 # Content-addressed SHA-256 blobs (ab/cd/<sha256>)
├── vault.key              # 0600 hex master key for HKDF + AES-256-GCM credential sealing
└── bootstrap-admin.token  # Optional 0600 file created when CORVUS_BOOTSTRAP_TOKEN_FILE is set
```

Delete `bootstrap-admin.token` after copying the token into your secret manager; the token itself stays active until revoked via `POST /v1/principals/{id}/revoke`.

## Reverse proxy and network exposure

`corvusd` serves plain HTTP on `127.0.0.1:8080` by default and should sit behind a TLS-terminating reverse proxy if accessed over a network:

- Set `CORVUS_CORS_ORIGINS` to your explicit origin list (leaving it unset permits `*`).
- For SSE (`GET /v1/events/stream`) and WebSockets (`GET /v1/ws`), disable response buffering and configure long read timeouts on the proxy.

Example Caddyfile snippet:

```caddyfile
mail-api.example.com {
    reverse_proxy 127.0.0.1:8080 {
        flush_interval -1
    }
}
```

## Logging and monitoring

`corvusd` writes structured logs via `tracing_subscriber` controlled by `RUST_LOG` (default `info`). Query strings (such as `?access_token=` on streaming routes) are excluded from HTTP request spans, and secret fields are redacted in debug formatting.

Use `GET /healthz` for liveness probes and `GET /readyz` for readiness probes. There is currently no Prometheus `/metrics` endpoint.

## Backups and restore

A complete backup requires three pieces: the database, the blob store (`blobs/` or your S3 bucket), and the vault master key (`vault.key` or your injected `CORVUS_VAULT_KEY_HEX` / `CORVUS_VAULT_KEY_BASE64` secret). Store the vault key separately from database backups.

> **Restore order matters:** Always restore `vault.key` (with `0600` permissions) or inject the original `CORVUS_VAULT_KEY_HEX` **before** starting `corvusd`. If `vault.key` is missing when `corvusd` boots, it generates a new key automatically, which makes previously sealed credentials and webhook secrets unreadable.

### SQLite backup (host or Docker volume)

Use SQLite's online backup command rather than copying `corvus.db` directly while `corvusd` is writing:

```bash
sqlite3 /data/corvus.db "VACUUM INTO '/backups/corvus-$(date +%Y%m%d).db';"
rsync -a /data/blobs/ /backups/blobs/
```

For Docker Compose SQLite volumes (`corvus_corvus_sqlite_data`), stop the container or snapshot the volume cleanly:

```bash
docker compose -f deploy/compose.yaml --profile sqlite stop corvus-sqlite
docker run --rm -v corvus_corvus_sqlite_data:/data:ro -v "$(pwd)/backups:/backups" \
  alpine tar -czf "/backups/corvus-data-$(date +%Y%m%d).tar.gz" -C /data .
docker compose -f deploy/compose.yaml --profile sqlite start corvus-sqlite
```

To restore, stop `corvusd`, replace `/data/corvus.db`, remove stale `-wal`/`-shm` files, restore `/data/blobs/` and `vault.key` (`0600`), and then start `corvusd`.

### PostgreSQL backup

```bash
pg_dump --format=custom --file="/backups/corvus-$(date +%Y%m%d).dump" "$DATABASE_URL"
```

With Docker Compose (`--profile postgres`), dump via the `postgres` service:

```bash
docker compose -f deploy/compose.yaml exec -T postgres \
  pg_dump -U "${POSTGRES_USER:-corvus}" --format=custom "${POSTGRES_DB:-corvus}" \
  > "corvus-$(date +%Y%m%d).dump"
```

Restore `vault.key` and your blob store first, run `pg_restore --clean --if-exists --dbname="$DATABASE_URL" corvus-YYYYMMDD.dump`, and then start `corvus-server` and `corvus-worker`.

> Note: `crates/migration-snapshots` provides a Rust library API for portable account/mail JSONL+CAS snapshots, but it covers only selected account and mail records (not workflows, approvals, audit logs, webhooks, or search indexes) and is not wired into `corvusd` or `mailctl`. Use `sqlite3 VACUUM INTO` or `pg_dump` for full backups.

## Upgrades

Both `storage-sqlite` and `storage-postgres` run embedded forward schema migrations automatically on startup. Back up the database before upgrading; automatic downgrade migrations are not provided.

## Multi-process and scaling caveats

When running `corvus-server` (`CORVUS_ROLE=server`) and `corvus-worker` (`CORVUS_ROLE=worker`) against PostgreSQL 17:

- **Pre-provision the vault key and bootstrap token:** Although `corvusd` creates `vault.key` atomically without overwriting existing files and `deploy/compose.yaml` waits for `corvus-server` to become healthy before starting `corvus-worker`, production multi-node deployments should still inject `CORVUS_VAULT_KEY_HEX` (or mount a pre-generated `CORVUS_VAULT_KEY_FILE`) and `CORVUS_BOOTSTRAP_TOKEN` explicitly across all nodes.
- **Shared blob storage:** Use `CORVUS_CAS_BACKEND=s3` (or a shared volume) so `corvus-server` and `corvus-worker` read the same blobs.
- **In-memory instance policy:** `PUT /v1/policy` updates only the process that handles the request and resets to `CORVUS_INITIAL_PRESET` on restart. Set `CORVUS_INITIAL_PRESET` consistently across processes.
- **Webhook delivery cursor:** `WorkerLoop` starts its webhook delivery cursor at `0` on process boot, so restarting a worker or running multiple workers can re-enqueue and re-deliver past outbox events with a new delivery UUID (`webhook-id`). Consumers must deduplicate on the JSON payload's stable event `id` (or `seq`), not on the `webhook-id` header.
- **Scheduled sends:** `WorkerLoop` does not currently invoke `dispatch_scheduled_send`, so delayed/scheduled sends stored via the send API remain queued until dispatched by a custom host.
- **`CORVUS_ROLE=mcp`:** Currently runs in standby mode awaiting shutdown; `corvusd` does not host an MCP server yet.
