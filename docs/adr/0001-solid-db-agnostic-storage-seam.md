# SOLID Database-Agnostic Storage Seam

Corvus isolates all domain orchestration in `crates/engine` behind segregated persistence traits in `crates/storage-core` (`StorageBundle`), with zero SQL dialect or database-driver imports in business logic. Both an embedded zero-daemon adapter (`crates/storage-sqlite`) and a scalable multi-worker adapter (`crates/storage-postgres`) implement the identical traits and are verified against a shared Liskov conformance suite (`crates/storage-conformance`), selected at daemon boot via `DATABASE_URL`.

## Considered Options

- **PostgreSQL-only persistence:** Maximizes single-backend SQL expressiveness (`pgvector`, `SKIP LOCKED`, `LISTEN/NOTIFY`) but forces every local developer, homelab operator, and CI unit test to run a Postgres server or Docker container.
- **Split multi-file SQLite (`mail.db`, `calendar.db`, `files.db`):** Keeps local deployment zero-ops, but breaks cross-domain foreign keys (such as `Message` to `CalendarEvent` invitations), introduces single-writer lock contention under multi-worker deployments, and leaks SQLite quirks into engine code.
- **Segregated `storage-core` traits + unified SQLite & PostgreSQL 17 adapters (chosen):** Preserves zero-daemon local execution and fast native CI (`storage-sqlite` with WAL, FTS5, and SIMD vector RRF) while enabling horizontally scaled cloud/Neon deployments (`storage-postgres` with `pgvector` HNSW, `SKIP LOCKED`, and `LISTEN/NOTIFY`) without touching `engine`, `drivers-*`, `api-http`, or `api-mcp`.

## Consequences

- Every repository method must be expressible cleanly across both SQLite and PostgreSQL without exposing driver-specific row or transaction types across `storage-core`.
- Cross-backend behavioral parity is enforced continuously by `storage-conformance` rather than by manual testing; any new persistence port requires conformance tests before merging.
- Content-addressed blobs (`crates/blob-cas`) remain decoupled from relational storage so both SQLite and PostgreSQL share identical POSIX and S3-compatible object storage paths.
