# PRD — PR-16: `files-engine` (WebDAV `LOCK`/`If`/ACL, JMAP `FileNode`, Crash-Safe `uncertain` Recovery & Mail Attachment Full-Text Virtual Drive)

**Status:** Implemented (`crates/files-engine`)  
**Crate License:** `MIT OR Apache-2.0` (permissive dependency tree only; zero SQL/DB imports)  
**Safety Invariants:** `#![forbid(unsafe_code)]`, `[lints] workspace = true` (zero `.unwrap()`/`.expect()` in `src/`), every `.rs` file strictly `< 1,000` lines

---

## 1. Objective & Scope

`crates/files-engine` delivers Corvus's unified, DB-agnostic Files & Attachments domain engine. It pairs two production protocol drivers (`WebDavFilesDriver` and `JmapFilesDriver`) with a crash-safe write-ahead-logged `uncertain` recovery coordinator and a read-only Mail Attachment Full-Text Virtual Drive (`FileSpaceKind::VirtualAttachments`) behind the policy-enforcing `ScopedFiles` orchestrator.

### Deliverables

| Module | Responsibilities |
| --- | --- |
| `src/path.rs` | Canonical path normalization (`normalize_space_root`, `normalize_relative_path`, `resolve_under_root`, `strip_root_prefix`), strict rejection of `..`, `.`, `%2e`/`%2f`/`%5c`/`%00`, NUL/control bytes, and backslashes; same-origin + root-containment validation for WebDAV `Destination` URLs; deterministic SHA-256 UUIDv5-style `FileSpaceId` / `FileNodeId` derivation. |
| `src/drivers/mod.rs` | `FilesAuth` (`None`, `Bearer`, `Basic`, `runtime-net` OAuth `TokenBroker`), SSRF-hardened `FilesHttpTransport` (`RuntimeNetFilesTransport` delegating to `EndpointRuntime::http_client()`, plus `DirectReqwestFilesTransport` for loopback test servers), and the protocol-neutral `ExtendedFilesDriver: FilesDriver` trait (`stat_node`, `mkdir`, `upload_bytes_conditional`, `move_node`, `copy_node`, `delete_node_conditional`, `download_range_capped`, `lock_node`, `unlock_node`). |
| `src/drivers/webdav_xml.rs` | XXE-safe (`<!DOCTYPE>`-rejecting), size- and depth-bounded `quick-xml` parser for RFC 4918 `207 Multi-Status` (`displayname`, `getcontentlength`, `getcontenttype`, `getetag`, `getlastmodified`, `resourcetype`, RFC 4331 `quota-used-bytes` / `quota-available-bytes`, `lockdiscovery`, and RFC 3744 `current-user-privilege-set` ACLs) plus `PROPFIND` / `LOCK` XML builders. |
| `src/drivers/webdav.rs` | `WebDavFilesDriver` implementing `engine::FilesDriver` + `ExtendedFilesDriver`: `PROPFIND` (`Depth: 0|1`), `MKCOL`, streaming + `Range` + byte-capped `GET`, conditional `PUT` (`If-Match` + RFC 4918 `If: (<lock-token>)`), same-origin `MOVE`/`COPY` (`Overwrite: F|T`), conditional `DELETE`, `LOCK` (`exclusive`/`write`), `UNLOCK`, circuit-breaker integration, and `VerifiedOutbound`-guarded share links. |
| `src/drivers/jmap_files.rs` | `JmapFilesDriver` (`urn:ietf:params:jmap:filenode` / `urn:ietf:params:jmap:blob`) built atop `drivers-jmap`'s `JmapClient`: `FileNode/changes` (with `cannotCalculateChanges` graceful fallback), chunked `FileNode/get`, `FileNode/query`, `FileNode/set` (mkdir, upload, move/rename, zero-reupload `blobId`-dedup copy, destroy), `uploadUrl`, streaming `downloadUrl`, and `VerifiedOutbound`-guarded `FileNodeShare/set`. |
| `src/recovery.rs` | Crash-safe WAL state machine (`Pending -> Dispatched -> Uncertain -> Reconciled | Failed`) for non-idempotent `Upload`, `Move`, `Copy`, and `Delete` operations backed by `WorkflowAndLeaseStore` (`ScheduledAutomation` + `AutomationState::MaybeSent`), `FilesStore` (`FileOpRecord`), and `BlobCasStore` (pre-staged upload payloads), plus `reconcile_uncertain_operations`. |
| `src/text_extract.rs` | Bounded, zip-bomb-hardened full-text extractor (`extract_attachment_text`) supporting UTF-8 / UTF-16 LE / UTF-16 BE plain text, Markdown, CSV/TSV, JSON, HTML/XML (tag + `<script>`/`<style>` stripped + entity decoded), and RFC 5322 `.eml` (headers + multipart + `base64`/`quoted-printable` decoding). |
| `src/attachment_drive.rs` | `MailAttachmentDrive`: exposes all `ResourceScope`-visible mail attachments as a read-only `FileSpaceKind::VirtualAttachments` tree (`/by-date/YYYY/MM/`, `/by-sender/<domain>/`, `/by-thread/<thread_id>/`, `/by-type/<mime-group>/`) backed by `MailStore` + `BlobCasStore`, with `SearchAndVectorStore` full-text indexing and scoped search. |
| `src/service.rs` | `ScopedFiles` orchestrator enforcing four-layer `EffectivePermissions` (`FILES_READ`, `FILES_WRITE`, `FILES_SHARE`, plus `MAIL_READ` for attachments), strict `ResourceScope` isolation (`NotFound` on out-of-scope accounts/containers), read-only space guards, path-traversal guards, WebDAV lock lifecycle, `GuardrailGate::verify_share_link_outbound` witness minting, crash-safe WAL mutations, and append-only audit logging. |

---

## 2. Crash-Safe `uncertain` Upload / Move / Delete WAL State Machine

When a non-idempotent file mutation suffers a mid-wire TCP reset, timeout, or upstream 5xx response after bytes leave the host, Corvus **never blindly retries**. Instead, it parks the WAL entry in `Uncertain` (`FileOpState::Uncertain` + `AutomationState::MaybeSent`) until `reconcile_uncertain_operations` deterministically probes the remote server (`PROPFIND Depth: 0` / `FileNode/get` + ETag/size/SHA-256 verification).

```mermaid
stateDiagram-v2
    [*] --> Pending: Stage payload in BlobCasStore\nCapture pre_op ETag\nPersist FileOpWalEntry
    Pending --> Dispatched: Claim automation fence token\nBefore wire I/O

    Dispatched --> Reconciled: 2xx upstream response\nUpdate FileNode + Completed
    Dispatched --> Failed: Definite rejection\n(400 / 403 / 404 / 409 / 412 / 423)
    Dispatched --> Uncertain: Mid-wire Transport / Timeout / 5xx\nPark AutomationState::MaybeSent\nEmit file_op.uncertain event

    Uncertain --> Probing: reconcile_uncertain_operations()
    Probing --> Reconciled: AlreadyApplied\n(Upload SHA-256 matches / Move landed / Delete gone)
    Probing --> SafeRetry: Absent or unchanged pre_op ETag\n(allow_safe_retry = true)
    Probing --> Uncertain: Probe transport error OR allow_safe_retry = false
    Probing --> Failed: ConflictDetected\n(Concurrent writer ETag/SHA-256 mismatch or Move split-brain)

    SafeRetry --> Reconciled: Conditional retry succeeds\n(If-Match / If-None-Match: * from BlobCasStore)
    SafeRetry --> Uncertain: Wire drops again on retry
    SafeRetry --> Failed: Server returns 412 / 409 conflict

    Reconciled --> [*]
    Failed --> [*]
```

---

## 3. Mail Attachment Full-Text Virtual Drive & Strict `ResourceScope` Isolation

Every mail attachment stored in `BlobCasStore` is projected read-only under four virtual directory taxonomies. Before any directory listing, stream read, full-text indexing pass, or search query touches an attachment, `MailAttachmentDrive` intersects the owning message's non-virtual containers against `Principal.scope` (ignoring virtual aggregate containers such as `[Gmail]/All Mail`), guaranteeing zero cross-container leakage (e.g. `Spam` or `Trash`).

```mermaid
flowchart TD
    Caller["ScopedFiles Caller\n(Principal + ResourceScope + EffectivePermissions)"] --> PermCheck{"FILES_READ &\nMAIL_READ?"}
    PermCheck -- "No" --> Deny["403 PolicyDenied\n+ Denied AuditEntry"]
    PermCheck -- "Yes" --> ScopeCheck{"Account visible &\nAll non-virtual containers\npermitted?"}
    ScopeCheck -- "No (Spam/Trash/Denied)" --> Hide["Invisible / 404 NotFound\n(Zero metadata or snippet leak)"]
    ScopeCheck -- "Yes" --> Tree["Virtual FileSpace\nFileSpaceKind::VirtualAttachments (read_only=true)"]

    Tree --> ByDate["/by-date/YYYY/MM/<att_id>_<name>"]
    Tree --> BySender["/by-sender/<domain>/<att_id>_<name>"]
    Tree --> ByThread["/by-thread/<thread_id>/<att_id>_<name>"]
    Tree --> ByType["/by-type/<mime-group>/<att_id>_<name>"]

    ByDate & BySender & ByThread & ByType --> CAS["BlobCasStore::get_bytes(sha256)"]
    CAS --> Stream["Streaming Read (BoxAsyncRead)"]
    CAS --> Extract["extract_attachment_text()\nUTF-8/16 · MD · CSV · JSON · HTML/XML · .eml\n(+ byte & zip-bomb caps)"]
    Extract --> Index["SearchAndVectorStore::index_message_lexical()"]
    Index --> Search["search_attachments()\nLexical + Metadata + Full-Text Snippets"]
```

---

## 4. Security & Protocol Guarantees

1. **Zero SSRF Bypass:** Both `WebDavFilesDriver::new` and `JmapFilesDriver::new` route all HTTP traffic through `runtime-net`'s `EndpointRuntime::http_client()` (blocking loopback, link-local/IMDS, private ranges unless explicitly allowlisted, embedded URL credentials, and open redirects).
2. **Strict Path Containment & Same-Origin `Destination`:** Every path passes `normalize_relative_path` + `resolve_under_root` before leaving the host, iteratively rejecting multi-encoded traversal (`%2e`/`%252e`/`%2f`/`%5c`/`%00`), `..`, `.`, Windows drive prefixes (`C:`), NUL, control characters, and backslashes. WebDAV `MOVE`/`COPY` and `PROPFIND` absolute `href`s additionally verify exact scheme, host, effective port, and root-path containment, while `If:`/`Lock-Token`/`If-Match` headers and XML `LOCK` owners are strictly sanitized against injection.
3. **Compile-Time Outbound Share Guardrails:** `FilesDriver::create_share_link` accepts only `VerifiedOutbound<ShareLinkRequest>`, minted exclusively by `engine::GuardrailGate::verify_share_link_outbound` after verifying `FILES_SHARE` across all 4 policy layers and writing an append-only `AuditEntry`. External share links are rejected for `FileSpaceKind::VirtualAttachments`, and JMAP `FileNode/set` / `FileNodeShare/set` mutations execute with zero-retry `SubmissionOnce` semantics so ambiguous drops transition directly to `Uncertain`.
4. **Zip-Bomb, OOM & XXE Hardening:** `webdav_xml` rejects all XML `<!DOCTYPE>` declarations and enforces 16 MiB / 32-level nesting caps with streaming body caps on HTTP reads. `text_extract` inspects both ZIP local (`PK\x03\x04`) and Central Directory (`PK\x01\x02`) headers for ZIP64 sentinels, file-count bombs, declared uncompressed size overflow, and >100:1 expansion ratios, while bounding HTML/XML nesting depth and running entity decoding in strictly linear O(n) time.
5. **Zero DB Driver Coupling:** `crates/files-engine` has zero `sqlx` or `rusqlite` imports; every persistence operation flows strictly through `storage-core` traits.
