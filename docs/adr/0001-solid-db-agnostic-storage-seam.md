# Database-Agnostic Storage Boundary

- **Status:** Accepted
- **Date:** 2026-12-09

## Context

Corvus needs to run locally with minimal setup (single binary, embedded database) while also supporting multi-process cloud deployments on PostgreSQL 17 (`pgvector`). Putting SQL dialect queries or `sqlx` driver types inside business logic would tie the engine and HTTP layer to a single database.

## Decision

Isolate domain logic in `crates/engine` behind ten async persistence traits grouped into `storage_core::StorageBundle`, with no SQL dialect or database-driver dependencies in domain crates. Provide two adapters implementing those traits—`crates/storage-sqlite` and `crates/storage-postgres`—selected at startup from `DATABASE_URL` and checked against a shared conformance test suite (`crates/storage-conformance`).

> [!NOTE]
> **Evolution:** `StorageBundle` later grew from 10 to **11** async persistence traits with the addition of `AgentMailboxStore` for the isolated Agent Mail plane.

## Considered Options

- **PostgreSQL-only persistence:** Maximizes single-backend SQL expressiveness (`pgvector`, `SKIP LOCKED`, `LISTEN/NOTIFY`), but forces every local developer, homelab operator, and unit test run to manage a PostgreSQL server.
- **Split multi-file SQLite (`mail.db`, `calendar.db`, `files.db`):** Keeps local deployment embedded, but breaks cross-domain foreign keys (such as linking a `Message` to a `CalendarEvent`), increases write-lock contention across files, and leaks SQLite details into engine code.
- **Segregated `storage-core` traits with SQLite and PostgreSQL 17 adapters (chosen):** Keeps local runs embedded (`storage-sqlite` using WAL mode, FTS5, chunked cosine similarity, and Reciprocal Rank Fusion in `storage-core`) while supporting PostgreSQL 17 (`storage-postgres` using `pgvector`, `SKIP LOCKED`, and `LISTEN/NOTIFY`) without changing `engine`, `drivers-*`, `api-http`, or `api-mcp`.

## Consequences

- Every repository method must be expressible across both SQLite and PostgreSQL without leaking driver-specific row or transaction types across `storage-core`.
- Cross-backend behavioral parity is verified by `storage-conformance`; new persistence methods require conformance coverage.
- Content-addressed blobs (`crates/blob-cas`) remain decoupled from relational storage so both SQLite and PostgreSQL share identical POSIX and S3-compatible object storage paths.
