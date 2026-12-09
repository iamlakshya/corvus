# PR-03a — Embedded SQLite SOLID Storage Adapter (`storage-sqlite`) & Shared Conformance Suite (`storage-conformance`)

**Status:** Implemented (`crates/storage-conformance`, `crates/storage-sqlite`)  
**Branch:** `feat/pr-03a-storage-sqlite-and-conformance`  
**License:** `MIT OR Apache-2.0`  
**Related Specs:** [SPEC.md](../../SPEC.md), [IMPLEMENTATION_PLAN.md](../../IMPLEMENTATION_PLAN.md), [ADR-0001](../adr/0001-solid-db-agnostic-storage-seam.md)

---

## 1. Problem Statement & Goals

Corvus isolates all domain orchestration in `crates/engine` behind 10 segregated persistence traits in `crates/storage-core` (`StorageBundle`). To guarantee true **Liskov Substitution (`LSP`)** across both zero-daemon local/homelab deployments and horizontally scaled cloud deployments, Corvus requires:

1. **Shared Liskov Conformance Harness (`crates/storage-conformance`):**
   - Exports `run_full_conformance_suite(&StorageBundle)` plus 6 modular sub-suites (`accounts_suite`, `mail_suite`, `search_suite`, `pim_files_suite`, `workflows_outbox_suite`, `cas_vault_suite`).
   - Exercises every `storage-core` method and critical concurrency/correctness invariant against **any** `StorageBundle` implementation (`storage-sqlite` today, `storage-postgres` next).
2. **Zero-Daemon Embedded SQLite Adapter (`crates/storage-sqlite`):**
   - Implements all 10 segregated `storage-core` ports over a **single unified SQLite database** (eliminating multi-DB transaction splits) with forward-only embedded migrations (`sqlx::migrate!("./migrations")`).
   - Runs natively in milliseconds with zero external services (`sqlite::memory:` for tests, file-backed WAL for single-node homelab/desktop deployments).

### Non-Goals
- PostgreSQL 17 / `pgvector` HNSW / `LISTEN/NOTIFY` implementation (delivered in `PR-03b` against the identical `storage-conformance` suite).
- HTTP/MCP route wiring and background sync daemon orchestration (delivered in `crates/engine` & `crates/corvusd`).

---

## 2. Core Invariants

### 2.1 Unified WAL Configuration & Referential Integrity
- File-backed databases open with `PRAGMA journal_mode = WAL`, `PRAGMA foreign_keys = ON`, `PRAGMA synchronous = NORMAL`, and `PRAGMA busy_timeout = 10000` (10 s write contention tolerance) over a pooled `sqlx::SqlitePool`.
- In-memory targets (`sqlite::memory:` / `:memory:`) automatically pin `max_connections = 1` so every query shares the single migrated in-memory database without empty-connection surprises.
- All UTC timestamps persist as fixed-width nanosecond RFC 3339 strings (`YYYY-MM-DDTHH:MM:SS.nnnnnnnnnZ`), guaranteeing exact sub-second round-trip equality and monotonic lexicographical SQL ordering (`<`, `<=`, `>`, `>=`, `ORDER BY`).

### 2.2 Full-Text Search (`FTS5`) & Cosine Vector RRF (`K = 60`)
- `messages_fts` (`unicode61`) indexes `(subject, body_text, participants_text)` and `attachments_fts` indexes attachment `filename`s.
- All user-supplied terms and phrases compiled from `SearchQueryAst` are escaped and quoted (`"..."`) so punctuation (`C++`, `-`, `:`, `"`) never causes FTS5 syntax errors.
- `message_embeddings` stores compact little-endian `f32` vector blobs paired with precomputed `l2_norm` per `(message_id, model_id)`. `search_vector` computes cosine similarity in tight 4-wide chunks (auto-vectorizable with `#![forbid(unsafe_code)]`), and `search_hybrid` fuses lexical and semantic ranks via `storage_core::compute_rrf_fusion` (`K = 60`) with optional `AffinityBoost` signals from `messages` + `learned_contacts`.

### 2.3 Atomic CAS, Fenced Leases, and Wake-Up Coalescing
- **Idempotency (`reserve_idempotency`):** Transactional expiry cleanup (`expires_at <= now`) + `INSERT OR IGNORE`, returning `Acquired` vs `Existing(record)` race-free.
- **Draft Ownership (`compare_and_swap_draft_owner`):** Single-statement atomic `UPDATE drafts SET owner_principal = ?2 WHERE id = ?1 AND owner_principal IS ?3`.
- **Auto-Reply CAS (`compare_and_swap_auto_reply`):** Enforces `saved_at` compare-and-swap (`INSERT OR IGNORE` for `None`, `WHERE saved_at = ?` for `Some`) to reject stale overwrites.
- **Fenced `SyncLease`:** `release_sync_lease` expires the lease (`expires_at = 1970-01-01T00:00:00.000000000Z`, `holder_id = ''`) instead of deleting the row, preserving `pending_wakeup_seq` and `processed_wakeup_seq` so concurrent push wake-ups are never lost across worker handoffs. `bump_wakeup_seq` also broadcasts `(AccountId, ResourceDomain)` on an in-process `tokio::sync::broadcast` channel.
- **Scheduled Automations & Webhook Deliveries:** Transactional `UPDATE ... RETURNING` claims due `Pending` rows or expired `Claimed`/`InFlight` leases with unique `claim_token` fencing. `AutomationState::MaybeSent` is terminal to automatic reclaim, preventing duplicate outbound emails after ambiguous transport timeouts.
- **Monotonic Event Outbox:** `outbox_events.seq` uses `INTEGER PRIMARY KEY AUTOINCREMENT` so sequence numbers strictly increase and are never reused.

### 2.4 Vault & Content-Addressed Blob Integration
- `VaultAdapter` wraps `blob_cas::KeyringVault` with collision-free `(account_ctx, purpose_tag:key_name)` AAD encoding (`"global"` vs `acc_<uuid>`) and supports zero-downtime `k1 -> k2` rotation.
- `SqliteBlobCasStore` pairs `blob_cas::CasBackend` (`LocalPosixCas` or `ObjectStoreCas`) with SQLite `blobs` ref-count/pin tracking: deduplicated `put_bytes` atomically increments `ref_count` (rescuing `ref_count = 0` blobs from concurrent GC), `decrement_ref` saturates at `0`, `pinned = 1` shields blobs from GC, and `sweep_unreferenced` re-verifies `ref_count = 0 AND pinned = 0` inside `DELETE` before unlinking from CAS.

---

## 3. Architecture & Data Flow

```mermaid
flowchart TB
    subgraph Callers["Consumers & Verification"]
        ENG["crates/engine (Zero SQL / Driver Imports)"]
        CONF["crates/storage-conformance (Shared LSP Suite)"]
    end

    subgraph Ports["crates/storage-core (10 Segregated Traits)"]
        BUNDLE["StorageBundle"]
    end

    subgraph Adapter["crates/storage-sqlite (Unified WAL SQLite)"]
        SQL["accounts / mail / calendar / contacts / files"]
        WF["workflows (Fenced Leases + Automations) & outbox (AUTOINCREMENT seq)"]
        SRCH["search (FTS5 BM25 + f32 Cosine Scan + RRF K=60)"]
        VAULT["VaultAdapter -> blob-cas::KeyringVault"]
        BLOB["SqliteBlobCasStore -> blobs table + blob-cas::CasBackend"]
    end

    subgraph Storage["Zero-Daemon Local Persistence"]
        DB[("Unified SQLite DB\nWAL + FK=ON + FTS5 + Embeddings")]
        CAS[("LocalPosixCas / ObjectStoreCas\nab/cd/<sha256>")]
    end

    ENG --> BUNDLE
    CONF --> BUNDLE
    BUNDLE --> SQL
    BUNDLE --> WF
    BUNDLE --> SRCH
    BUNDLE --> VAULT
    BUNDLE --> BLOB

    SQL --> DB
    WF --> DB
    SRCH --> DB
    BLOB --> DB
    BLOB --> CAS
```

---

## 4. Verification & Acceptance Criteria

| Requirement | Verification Coverage |
| --- | --- |
| `#![forbid(unsafe_code)]`, zero `.unwrap()`/`.expect()` in `src/` | Enforced via `[lints] workspace = true` + `cargo clippy --workspace --all-targets -- -D warnings`. |
| Every `.rs` file `< 850` lines (repo ceiling `<= 999`) | Verified via `./scripts/check_file_lengths.sh --max-lines 999`. |
| Permissive license & advisory compliance | Verified via `cargo deny check`. |
| Full Liskov conformance against in-memory SQLite | `full_conformance_suite_passes_against_in_memory_sqlite` (`storage-sqlite/tests/conformance.rs`). |
| Full Liskov conformance against file-backed WAL SQLite + `LocalPosixCas` | `full_conformance_suite_passes_against_tempdir_wal_sqlite` (asserts `journal_mode=wal`, `foreign_keys=1`). |
| Zero-downtime vault rotation (`k1 -> k2`) | `vault_adapter_rotates_retired_k1_envelope_to_active_k2`. |
| In-process wakeup/outbox broadcasts & FTS5 punctuation safety | `sqlite_emits_in_process_wakeup_and_outbox_notifications_and_handles_special_fts_chars`. |
| Empty-profile tenant isolation, NUL safety & negated filters | `search_enforces_empty_profile_isolation_nul_safety_and_negated_filters`. |
| SQL `LIKE` wildcard escaping (`\`, `%`, `_`) | `like_searches_escape_sql_wildcards_literally`. |
| WAL concurrent automation claims & pre-lease wakeups | `wal_concurrent_automation_claims_and_pre_lease_wakeups_are_race_free`. |
