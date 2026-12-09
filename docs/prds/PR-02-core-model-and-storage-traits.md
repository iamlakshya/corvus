# PRD: PR-02 — Pure `core-model` & SOLID `storage-core` Traits

**PR Branch:** `feat/pr-02-core-and-storage-traits`  
**Crates:** `crates/core-model`, `crates/storage-core`  
**Status:** Foundation (Wave 0)

---

## 1. Objective & Scope

Establish the zero-I/O domain foundation and database-agnostic persistence seam for **Corvus** (`corvusd` / `mailctl`):

1. **`crates/core-model`** — Canonical entities across all 5 communication & PIM domains (**Mail**, **Calendar & Invitations**, **Contacts**, **Files**, **Rules & Workflows**), 25 prefixed UUIDv7 newtypes, 4-layer `u128` bitmask permissions defaulting to `PermissionPreset::Standard`, strict container intersection (`ResourceScope`), pure L5 outbound guardrails (`evaluate_outbound_guardrails`), and RFC 9457 `ProblemDetailSpec`.
2. **`crates/storage-core`** — Ten segregated `#[async_trait]` persistence & coordination ports composed into `StorageBundle`, plus pure Reciprocal Rank Fusion (`compute_rrf_fusion`, `K = 60`).

---

## 2. Non-Negotiable Architecture & SOLID Seam Invariants

- **Dependency Inversion (`DIP`):** `crates/core-model` has **zero** I/O, networking, or database dependencies. `crates/storage-core` depends only on `core-model` + `async-trait`/`bytes`/`serde`/`chrono`/`thiserror` — **zero** `sqlx`, `rusqlite`, `tokio::net`, or `reqwest` imports.
- **Interface Segregation (`ISP`):** Persistence is partitioned into 10 focused traits (`AccountAndPrincipalStore`, `MailStore`, `SearchAndVectorStore`, `CalendarStore`, `ContactsStore`, `FilesStore`, `WorkflowAndLeaseStore`, `EventOutboxStore`, `SecretVaultStore`, `BlobCasStore`) so consumers depend only on the slices they touch.
- **Liskov Substitution (`LSP`):** `storage-sqlite` (embedded WAL + FTS5 + SIMD vector) and `storage-postgres` (Postgres 17 / Neon + `pgvector` HNSW + `SKIP LOCKED` + `LISTEN/NOTIFY`) implement identical `storage-core` traits verified by `storage-conformance`.
- **Open/Closed (`OCP`):** Swapping or adding a storage backend or blob store touches **zero** lines of `core-model`, `storage-core`, `engine`, drivers, or HTTP/MCP/CLI surfaces.
- **Safety & Hygiene:** `#![forbid(unsafe_code)]`, `unwrap_used = "deny"`, `expect_used = "deny"` in library code, and every `.rs` source file strictly `< 800` lines.

---

## 3. Domain & Storage Seam Topology

```mermaid
classDiagram
    class StorageBundle {
        +BackendCapabilities capabilities
        +Arc~AccountAndPrincipalStore~ accounts
        +Arc~MailStore~ mail
        +Arc~SearchAndVectorStore~ search
        +Arc~CalendarStore~ calendar
        +Arc~ContactsStore~ contacts
        +Arc~FilesStore~ files
        +Arc~WorkflowAndLeaseStore~ workflows
        +Arc~EventOutboxStore~ outbox
        +Arc~SecretVaultStore~ vault
        +Arc~BlobCasStore~ blobs
    }

    class PolicyLayer {
        +PermissionPreset preset
        +PermissionSet allow_extra
        +PermissionSet forbid
        +resolve() PermissionSet
    }

    class EffectivePermissions {
        +intersect(L1, L2, L3, L4) EffectivePermissions
        +allows(PermissionSet) bool
        +blocking_layer(PermissionSet) Option~PolicyLayerKind~
        +require(PermissionSet) Result
    }

    class ResourceScope {
        +Option~BTreeSet~AccountId~~ allowed_accounts
        +BTreeSet~AccountId~ denied_accounts
        +Option~BTreeSet~ContainerId~~ allowed_containers
        +BTreeSet~ContainerId~ denied_containers
        +is_account_visible(AccountId) bool
        +is_container_visible(ContainerId) bool
        +is_message_visible(msg_containers, virtual_containers) bool
    }

    class MailRule {
        +RuleId id
        +Vec~RuleCondition~ conditions
        +Vec~RuleAction~ actions
        +stops_processing() bool
        +canonicalize() Result
    }

    StorageBundle ..> PolicyLayer : persists ConnectedAccount & Principal
    EffectivePermissions --> PolicyLayer : intersects 4 layers
    Principal --> PolicyLayer
    Principal --> ResourceScope
    Principal --> GuardrailConfig
```

---

## 4. Policy, Guardrail & RRF Data Flow

```mermaid
flowchart LR
    Req["Caller Request (Principal tok_...)"] --> L14["EffectivePermissions::intersect(L1, L2, L3, L4)"]
    L14 -->|Denied| Err403["CorvusError::PolicyDenied -> RFC 9457 ProblemDetailSpec"]
    L14 -->|Allowed| Scope["ResourceScope::is_account_visible & is_message_visible"]
    Scope -->|Hidden| Err404["CorvusError::NotFound (404)"]
    Scope -->|Visible| Out{"Outbound Send?"}
    Out -->|No| Port["Segregated storage-core Port"]
    Out -->|Yes| L5["evaluate_outbound_guardrails(GuardrailConfig, OutboundCheckInput)"]
    L5 -->|Violation| ErrL5["GuardrailViolation -> RFC 9457 (400/403/422/429)"]
    L5 -->|RequireApproval| Apr["AccountAndPrincipalStore::create_approval (apr_...)"]
    L5 -->|Allowed| Auto["WorkflowAndLeaseStore::enqueue_automation"]
```

---

## 5. Key Domain Invariants

1. **Prefixed UUIDv7 IDs (`core_model::ids`):** All 25 entity families use distinct, macro-generated prefixes (`acc_`, `bnd_`, `prf_`, `mta_`, `mbx_`, `lbl_`, `thd_`, `msg_`, `dft_`, `att_`, `xfr_`, `cal_`, `cev_`, `inv_`, `abk_`, `ctc_`, `lct_`, `spc_`, `fil_`, `rul_`, `tok_`, `apr_`, `whk_`, `evt_`, `aud_`). `FromStr` and JSON deserialization strictly reject mismatched prefixes.
2. **Default `standard` Preset:** `PermissionPreset::default()` is `Standard` (all read/triage/draft/send/PIM/files/rules/workflows/AI enabled; `mail:purge`, `sieve:raw`, `admin` require explicit opt-in). `PolicyLayer::resolve()` guarantees explicit `forbid` always wins over `preset` and `allow_extra`.
3. **Strict Container Intersection:** `ResourceScope::is_message_visible` ignores virtual containers (e.g., `[Gmail]/All Mail`) and returns `true` iff the remaining non-virtual set is non-empty and **every** container is permitted and not denied.
4. **3-Phase Canonical Rule Actions:** `canonicalize_actions()` validates at most one terminal move/disposition (Phase 2) and stably sorts actions into Phase 0 (metadata) → Phase 1 (copy) → Phase 2 (terminal move) → Phase 3 (`StopProcessing`).
5. **CAS & Fenced Concurrency Primitives:** `MailStore::compare_and_swap_draft_owner`, `WorkflowAndLeaseStore::compare_and_swap_auto_reply` (`saved_at`), fenced `SyncLease` (`lease_epoch`, `pending_wakeup_seq`, `processed_wakeup_seq`), and `ScheduledAutomation::MaybeSent` prevent lost wake-ups, stale overwrites, and duplicate sends across multi-worker topologies.
6. **Pure Hybrid RRF (`K = 60`):** `storage_core::compute_rrf_fusion` blends lexical BM25 rank, semantic vector rank, `LearnedContact` affinity (`send_count * 3 + recv_count`), and recency into deterministic total-ordered scores.

---

## 6. Acceptance Criteria

- [x] `cargo fmt --all -- --check` passes cleanly.
- [x] `cargo clippy --workspace --all-targets -- -D warnings` passes with zero warnings.
- [x] `cargo test --workspace` passes with `>= 25` unit tests across `core-model` and `storage-core`.
- [x] Every `.rs` file is `< 800` lines, `#![forbid(unsafe_code)]`, with zero DB-driver or network dependencies.
