# PR-03b — PostgreSQL 17 / Neon Serverless SOLID Storage Adapter (`storage-postgres`)

**Status:** Implemented (`crates/storage-postgres`)  
**Branch:** `feat/pr-03b-storage-postgres`  
**License:** `MIT OR Apache-2.0`  
**Related Specs:** [SPEC.md](../../SPEC.md) (§5), [IMPLEMENTATION_PLAN.md](../../IMPLEMENTATION_PLAN.md) (Phase 2), [PR-02-core-model-and-storage-traits.md](./PR-02-core-model-and-storage-traits.md), [PR-03-blob-cas-and-vault.md](./PR-03-blob-cas-and-vault.md)

---

## 1. Problem Statement & Goals

Multi-worker deployments, cloud clusters, and Neon Serverless branches require a full MVCC PostgreSQL adapter implementing all 10 segregated ports in `storage-core` without leaking SQL dialect details into `crates/engine`.

`crates/storage-postgres` delivers:

1. **Zero-`unsafe`, Runtime-Compiled SQLx Adapter:** Uses runtime `sqlx::query` / `sqlx::QueryBuilder` with `tls-rustls-ring-webpki` so `cargo clippy` and `cargo build` succeed cleanly without requiring a live PostgreSQL daemon at compile time.
2. **Embedded Forward-Only Schema (`migrations/0001_initial_schema.sql`):**
   - Enables `pg_trgm` and (when available on PostgreSQL 17 / Neon) `vector` (`pgvector`) with partial `halfvec` HNSW cosine indexes (`dimensions IN (384, 768, 1536)`) plus transparent `REAL[]` fallback if `pgvector` is not installed.
   - Uses PostgreSQL 17 TOAST `COMPRESSION lz4` on vertically partitioned `message_bodies`, `drafts`, and `message_search_index.body_text`.
   - Uses native `UUID`, `UUID[]`, `TEXT[]`, and `JSONB` columns with GIN indexes for O(log N) container membership and keyword containment (`@>`, `&&`).
   - Maintains weighted `TSVECTOR` generated columns (`A`: subject, `B`: participants/snippet, `C`: body) paired with `gin_trgm_ops` trigram indexes for full-text + substring search.
   - Allocates monotonic `events.seq BIGSERIAL` and fires an `AFTER INSERT` trigger calling `pg_notify('corvus_events', ...)` for `<2 ms` cross-process SSE/WebSocket wakeup.
3. **Lock-Free Multi-Worker Concurrency & Fencing:**
   - `claim_due_automations` and `claim_due_webhook_deliveries` use PostgreSQL `FOR UPDATE SKIP LOCKED` CTEs honoring `claim_token` and `claim_expires_at` lease fencing (automatically reclaiming crashed workers whose leases expired).
   - `SyncLease` uses atomic `INSERT ... ON CONFLICT DO UPDATE ... WHERE expires_at <= $now` and expires leases in-place on `release_sync_lease` so `pending_wakeup_seq` and `processed_wakeup_seq` are never dropped across handoffs.
4. **Hybrid Search Fusion & Shared CAS/Vault Composition:**
   - Combines weighted `tsvector` (`ts_rank_cd`) + `pg_trgm` (`similarity`) + `pgvector` cosine distance (`<=>` / `halfvec_cosine_ops`) + learned contact affinity/recency/unread boosts through `storage_core::compute_rrf_fusion`.
   - Adapts `blob_cas::{KeyringVault, CasBackend}` + PostgreSQL `blobs` ref-count/pin table into `SecretVaultStore` and `BlobCasStore`, wired via `PostgresStorage::connect(database_url, vault, cas_backend) -> StorageResult<StorageBundle>`.

---

## 2. Architecture & Concurrency Flows

### 2.1 Module Split (All Files `< 850` Lines)

| Module | Segregated Port / Responsibility |
| --- | --- |
| `src/lib.rs` | `PostgresStorage`, `PostgresConfig`, pool connection, embedded `MIGRATOR`, extension probing (`pgvector`/`halfvec`/`pg_trgm`), SQLSTATE -> `StorageError` mapping, keyset cursors |
| `src/accounts.rs` + `src/accounts_audit.rs` | `AccountAndPrincipalStore` (profiles, accounts, bindings, MTA relays, principals, atomic idempotency, audit + undo ops, CAS approvals, send rate accounting) |
| `src/mail.rs` + `src/mail_messages.rs` + `src/mail_aux.rs` | `MailStore` (containers, labels, identities, signatures, templates, blocked senders, threads, messages, LZ4 `message_bodies`, CAS draft ownership, attachments, transfers, receipts, locators) |
| `src/search.rs` + `src/search_sql.rs` | `SearchAndVectorStore` (AST SQL compiler for `tsvector` + `pg_trgm`, `pgvector` `halfvec` HNSW `<=>` cosine search + fallback, `compute_rrf_fusion` hybrid search, saved searches) |
| `src/calendar.rs` | `CalendarStore` (calendars, overlap-indexed events with `EditedFields` bitmask, occurrence overrides, iTIP invitations, due reminders) |
| `src/contacts.rs` | `ContactsStore` (address books, trigram-indexed saved contacts, transactional ETag conflicts, atomic `learned_contacts` upsert) |
| `src/files.rs` | `FilesStore` (file spaces, keyset-paginated child nodes, trigram search, file operations, cloud share links) |
| `src/workflows.rs` + `src/workflows_leases.rs` | `WorkflowAndLeaseStore` (rules, mirrors, `saved_at` CAS auto-replies, snoozes, reply reminders, checkpoints, fenced `SyncLease`, `FOR UPDATE SKIP LOCKED` automations) |
| `src/outbox.rs` | `EventOutboxStore` (`BIGSERIAL seq`, `trg_events_notify` -> `NOTIFY corvus_events`, `PgListener` `OutboxNotificationStream`, `FOR UPDATE SKIP LOCKED` webhook deliveries) |
| `src/cas_vault.rs` | `VaultStoreAdapter` (`SecretVaultStore`) & `PostgresBlobCasStore` (`BlobCasStore` over `blobs` table + `SKIP LOCKED` GC sweep) |

### 2.2 Multi-Worker Claiming, `LISTEN/NOTIFY` & Hybrid RRF Sequence

```mermaid
sequenceDiagram
    autonumber
    participant SyncW as "Sync Worker A"
    participant API as "API / SSE Node B"
    participant PG as "PostgreSQL 17 / Neon"
    participant HookW as "Webhook Worker C"

    API->>PG: LISTEN corvus_events (PgListener)
    SyncW->>PG: acquire_sync_lease(acc, mail, holder=A, ttl=60s)
    PG-->>SyncW: SyncLease(lease_epoch=1, pending_wakeup_seq=0)

    SyncW->>PG: upsert_message + upsert_message_body (TOAST COMPRESSION lz4)
    SyncW->>PG: index_message_lexical (tsvector + pg_trgm) & upsert_message_embedding (vector/halfvec HNSW)
    SyncW->>PG: append_event(NewOutboxEvent) -> INSERT INTO events RETURNING seq
    PG-->>API: NOTIFY corvus_events {seq, id, event_type, account_id} (<2 ms)
    API->>PG: list_events_after(last_seq, limit)
    API-->>API: Push SSE / WebSocket frames to subscribers

    SyncW->>PG: enqueue_webhook_delivery(Pending)
    HookW->>PG: claim_due_webhook_deliveries (WITH due ... FOR UPDATE SKIP LOCKED)
    PG-->>HookW: WebhookDelivery(state=InFlight, claim_token, claim_expires_at)
    HookW->>PG: record_webhook_delivery_result(id, claim_token, Succeeded)
    SyncW->>PG: release_sync_lease(acc, mail, holder=A, lease_epoch=1)
    Note over PG: Lease expires in-place (expires_at = EPOCH);<br/>pending_wakeup_seq preserved for next worker
```

---

## 3. Verification & Live Integration Testing

- **Offline Unit Suite:** Validates embedded migration SQL invariants, PostgreSQL SQLSTATE -> `StorageError` mapping (`23505`/`40001`/`40P01` -> `Conflict`, `23503`/`22P02` -> `InvalidInput`, `57P01` -> `Unavailable`), `BackendCapabilities` flags, keyset cursor roundtrips, `SearchQueryAst` SQL compilation, `pgvector` literal validation, cosine fallback, `SKIP LOCKED` SQL structure, `NOTIFY` JSON parsing, and `VaultStoreAdapter` AAD/rotation invariants.
- **Live PostgreSQL 17 / Neon Suite (`tests/postgres_live.rs`):** Marked `#[ignore]` and gated on `TEST_POSTGRES_URL` so CI or developers with a local PG17 container or Neon branch can run:
  ```bash
  TEST_POSTGRES_URL=postgres://postgres:postgres@localhost:5432/corvus_test \
    cargo nextest run -p storage-postgres -- --ignored
  ```
- **Shared Conformance Compatibility:** Designed to plug directly into `crates/storage-conformance` once PR-03a and PR-03b are merged.
