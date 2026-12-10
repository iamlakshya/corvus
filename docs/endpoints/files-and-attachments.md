# Files & Mail Attachment Virtual Drive — Engine & Protocol Reference

This document describes the domain operations, protocol mappings, security invariants, and error contracts provided by `crates/files-engine` (`ScopedFiles`, `WebDavFilesDriver`, `JmapFilesDriver`, crash-safe `uncertain` WAL recovery, and `MailAttachmentDrive`).

---

## 1. Capability & Permission Matrix

All operations flow through `ScopedFiles::open(&workspace, account_id)`, which validates active principal status, checks `Principal.scope.is_account_visible(account_id)` (returning `404 resource.not_found` on out-of-scope accounts), and intersects `Instance ∩ Account ∩ ProviderGrant ∩ Principal`.

| Operation (`ScopedFiles`) | Required Capabilities | Read-Only Space Behavior | Audit Operation |
| --- | --- | --- | --- |
| `list_spaces` | `files:read` | Allowed (includes `VirtualAttachments` if `mail:read` granted) | `files.spaces.list` |
| `list_children`, `stat_node` | `files:read` (+ `mail:read` for virtual attachments) | Allowed | `files.nodes.list`, `files.attachments.browse` |
| `download_stream` | `files:read` (+ `mail:read` for virtual attachments) | Allowed | `files.nodes.download`, `files.attachments.download` |
| `mkdir`, `upload_safe`, `move_safe`, `copy_safe` | `files:write` | Rejected (`403 files.space_read_only`) | `files.mkdir`, `files.upload`, `files.move`, `files.copy` |
| `delete_safe` | `files:write` | Rejected (`403 files.space_read_only`) | `files.delete` |
| `lock_node`, `unlock_node` | `files:write` | Rejected (`403 files.space_read_only`) | `files.lock`, `files.unlock` |
| `reconcile_uncertain` | `files:write` | Probes & reconciles WAL entries | `files.recovery.reconcile` |
| `create_share_link` | `files:share` (via `VerifiedOutbound<ShareLinkRequest>`) | Allowed on WebDAV/JMAP spaces when driver supports share links; rejected on `VirtualAttachments` (`422 files.virtual_space_not_shareable`) | `files.share_link.create` |
| `revoke_share_link` | `files:share` | Allowed | `files.share_link.revoke` |
| `index_attachments`, `search_attachments`, `open_attachment` | `files:read` + `mail:read` | Allowed (strict `ResourceScope` container filter) | `files.attachments.{index,search,read}` |

---

## 2. WebDAV Driver (`WebDavFilesDriver`)

### Supported Methods & Headers

| Operation | HTTP Method | Key Headers & Behavior |
| --- | --- | --- |
| Discover space & quota | `PROPFIND` | `Depth: 0`; parses `quota-used-bytes`, `quota-available-bytes`, and RFC 3744 `current-user-privilege-set` (`read_only = !privileges.can_write()`). |
| List directory | `PROPFIND` | `Depth: 1`; excludes parent self-href; ignores non-2xx `<propstat>` blocks; decodes `lockdiscovery` and RFC 3744 ACLs. |
| Create directory | `MKCOL` | Rejects root `"/"` and traversal segments. |
| Stream download | `GET` | Optional `Range: bytes=start-end`; enforces both `Content-Length` pre-check and streaming `CappedAsyncRead` ceiling (`max_download_bytes`). |
| Conditional upload | `PUT` | Supports `If-Match: <etag>`, `If-None-Match: *`, and RFC 4918 `If: (<lock-token>)`. Maps `412` -> `PreconditionFailed`, `423` -> `Conflict`. |
| Move / Copy | `MOVE` / `COPY` | Validates `Destination` URL for exact same scheme/host/port, zero userinfo/query/fragment, and strict containment under `FileSpace::root_path`; sends `Overwrite: F|T` and optional `If: (<lock-token>)`. |
| Delete | `DELETE` | Rejects `"/"`; supports `If-Match` and `If: (<lock-token>)`. |
| Lock / Unlock | `LOCK` / `UNLOCK` | `LOCK` sends `<d:lockinfo>` (`exclusive`/`shared`, `write`), `Depth: 0`, `Timeout: Second-N`, and parses `Lock-Token` header + `<d:activelock>`. `UNLOCK` sends `Lock-Token: <token>`. |

---

## 3. JMAP `FileNode` Driver (`JmapFilesDriver`)

Operates over RFC 8620 session discovery (`/.well-known/jmap`) requesting `urn:ietf:params:jmap:core`, `urn:ietf:params:jmap:filenode`, `urn:ietf:params:jmap:blob`, and (when advertised) `urn:ietf:params:jmap:filenode:share`.

| Operation | JMAP Wire Flow |
| --- | --- |
| Incremental sync | `FileNode/changes` (`sinceState`, `maxChanges`) -> chunked `FileNode/get` (respecting `maxObjectsInGet`). Automatically falls back to full `FileNode/query` + `FileNode/get` on `cannotCalculateChanges`. |
| Query | `FileNode/query` filtering by `parentId`, `name`, `type`, and `blobId`. |
| Upload | `POST uploadUrl` -> `FileNode/set` `create` (or `update` when replacing an existing path with optional ETag CAS check). |
| Download | `GET downloadUrl` (RFC 6570 expanded & SSRF-validated) streamed as capped `BoxAsyncRead`. |
| Copy (dedup) | `FileNode/set` `create` reusing existing `blobId` with zero binary re-upload. |
| Move / Rename / Destroy | `FileNode/set` `update` (`parentId`, `name`) and `destroy`. |
| External Share Link | `FileNodeShare/set` guarded by `VerifiedOutbound<ShareLinkRequest>`. |

---

## 4. Crash-Safe `uncertain` WAL Reconciliation

Every `upload_safe`, `move_safe`, `copy_safe`, and `delete_safe` records a durable `FileOpWalEntry` in `WorkflowAndLeaseStore` (`ScheduledAutomation`) mirrored to `FilesStore` (`FileOpRecord`), with upload bytes pre-staged in `BlobCasStore`.

| Operation | Remote Probe Result | `ReconcileResolution` | Final `WalOpState` |
| --- | --- | --- | --- |
| `Upload` | Target exists, size & remote SHA-256 match staged CAS blob | `AlreadyApplied` | `Reconciled` |
| `Upload` | Target absent or unchanged `pre_op_target_etag` (`allow_safe_retry=true`) | `RetriedAndCompleted` | `Reconciled` |
| `Upload` | Target absent or unchanged (`allow_safe_retry=false`) | `SafeToRetry` | `Uncertain` |
| `Upload` | Target exists with differing SHA-256 / changed ETag | `ConflictDetected` | `Failed` |
| `Move` | Source absent & destination present | `AlreadyApplied` | `Reconciled` |
| `Move` | Source present & destination absent (`allow_safe_retry=true`) | `RetriedAndCompleted` | `Reconciled` |
| `Move` | Both source & destination present (split-brain) | `ConflictDetected` | `Failed` |
| `Delete` | Target absent | `AlreadyApplied` | `Reconciled` |
| `Delete` | Target still present with unchanged ETag (`allow_safe_retry=true`) | `RetriedAndCompleted` | `Reconciled` |
| `Delete` | Target present with newer ETag (concurrently re-created) | `ConflictDetected` | `Failed` |

---

## 5. Mail Attachment Virtual Drive & Full-Text Search

### Virtual Directory Layout (`root_path = "/mail-attachments"`, `read_only = true`)

- `/by-date/{YYYY}/{MM}/{att_id}_{filename}`
- `/by-sender/{sender_domain}/{att_id}_{filename}`
- `/by-thread/{thread_id}/{att_id}_{filename}`
- `/by-type/{mime_group}/{att_id}_{filename}` (`documents`, `spreadsheets`, `images`, `text`, `email`, `archives`, `audio`, `video`, `other`)

### Supported Full-Text Extraction Formats & Caps

| Format | Detection | Safety Controls |
| --- | --- | --- |
| Plain Text / Logs | `text/plain`, `.txt`, `.log`, `.yaml`, `.toml` | UTF-8 + UTF-16 LE/BE BOM & heuristic decoding |
| Markdown | `text/markdown`, `.md` | Normalized whitespace + UTF-8/UTF-16 decoding |
| CSV / TSV | `text/csv`, `text/tab-separated-values`, `.csv`, `.tsv` | Delimiter tokenization & quote stripping |
| JSON | `application/json`, `+json`, `.json` | Depth-capped (`<= 32`) key + scalar extraction |
| HTML / XML | `text/html`, `application/xml`, `+xml`, `.html`, `.xml` | Tag stripping, `<script>`/`<style>` removal, entity decoding |
| RFC 5322 `.eml` | `message/rfc822`, `.eml` | Unfolded header extraction + recursive multipart (`<= 32`) + `base64`/`quoted-printable` decoding |
| All formats | `TextExtractConfig` | `max_input_bytes = 10 MiB`, `max_output_bytes = 1 MiB`, ZIP header zip-bomb rejection (`> 100:1` ratio or `> 64 MiB` declared uncompressed) |

---

## 6. Canonical RFC 9457 Error Codes

| HTTP Status | Code | Trigger |
| --- | --- | --- |
| `403` | `policy.files_*_denied` / `files.space_read_only` | Missing `files:read`/`files:write`/`files:share`/`mail:read` or write attempted on a read-only space |
| `404` | `resource.not_found` | Unknown or out-of-scope account, hidden container attachment, or missing remote path |
| `409` | `driver.conflict` / `driver.precondition_failed` | WebDAV `423 Locked`, `412 Precondition Failed` (`If-Match` / `Overwrite: F`), or JMAP `alreadyExists`/`stateMismatch` |
| `422` | `driver.unsupported_or_invalid` / `attachment.zip_bomb_detected` / `attachment.extract_size_limit` | Path traversal (`..`, NUL, `%2e`), cross-origin `Destination`, SSRF block, size cap overflow, or zip bomb |
| `429` | `rate_limit.exceeded` | Upstream WebDAV/JMAP HTTP `429` |
