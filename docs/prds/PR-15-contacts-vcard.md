# PRD — PR-15: `contacts-engine` (Contacts Drivers, Surgical vCard Patching, 3-Way ETag Merge, Learned Contacts & Import/Merge)

**Status:** Implemented (`crates/contacts-engine`)  
**Crate License:** `MIT OR Apache-2.0` (strictly permissive dependency tree; zero SQL/DB imports)  
**Safety Invariants:** `#![forbid(unsafe_code)]`, `[lints] workspace = true` (zero `.unwrap()`/`.expect()` in `src/`), all `.rs` files `< 999` lines (`src/` modules `<= 750` lines)

---

## 1. Objective & Scope

`crates/contacts-engine` delivers Corvus's complete provider-agnostic, DB-agnostic Contacts & Directory domain layer:

| Capability | Module | Key Invariants |
| --- | --- | --- |
| **vCard 2.1 / 3.0 / 4.0 Codec** | `src/vcard.rs` | Clean-room line-indexed parser supporting vCard 2.1 (`ENCODING=QUOTED-PRINTABLE`, `CHARSET=...` via `encoding_rs`, QP soft line breaks, bare type/encoding tokens), vCard 3.0 (RFC 2426 folding, `TYPE=WORK,VOICE`, Apple/Google `ITEMn.EMAIL` + `ITEMn.X-ABLabel`), and vCard 4.0 (RFC 6350 `PREF=1`, `KIND=group`, `MEMBER`, `PHOTO;MEDIATYPE=...`, `ANNIVERSARY`, `IMPP`), bounded by `VcardParseLimits` against DoS. |
| **Surgical Line-Indexed vCard Patcher** | `src/vcard_patch.rs` | Operates over `Vec<RawVcardLine>` spans, editing **only** semantically changed properties (`FN`, `N`, `NICKNAME`, `ORG`, `TITLE`, `NOTE`, `CATEGORIES`, `EMAIL`, `TEL`, `ADR`, `URL`, `IMPP`, `PHOTO`). Preserves ALL untouched lines (`X-*`, `ITEMn.X-ABLabel`, Apple/Nextcloud extensions, custom params, original folding) **byte-for-byte**. Replacement `PHOTO` payloads are automatically shrunk to `<= 1600px` EXIF-stripped JPEG via `mime_context::shrink_contact_photo`. |
| **4 Upstream `ContactsDriver`s** | `src/drivers/{carddav,google_people,graph_contacts,jmap_contacts}.rs` | Full implementations of `engine::ContactsDriver` backed by `runtime-net` SSRF-safe HTTP (`SsrfSafeHttpClient`, circuit breakers, single-flight OAuth `401` refresh, same-origin pagination guards): CardDAV RFC 6352/6578 (`quick-xml`), Google People API v1 (`syncToken` + `410 Gone` recovery + `updatePersonFields`), Microsoft Graph Contacts (`delta` + `@removed` + `410 Gone` + `photo/$value`), and JMAP Contacts RFC 9610 (JSContact RFC 9553 bidirectional mapping). |
| **3-Way ETag Conflict Resolution** | `src/conflicts.rs` | On `412 Precondition Failed`, runs field-level & set-level three-way merge (`base` vs `local` vs `remote`). Disjoint edits auto-merge cleanly; divergent same-field edits set `has_conflict = true` and persist `ContactConflict` with structured `FieldConflict` diffs (`LocalWins \| RemoteWins \| ManualMerge`). |
| **Prospective Learned Mail Contacts** | `src/learned.rs` | Ingests send/receive `EmailAddress` traffic (filtering `noreply@`, `mailer-daemon@`, VERP/SRS bounces, `postmaster@`, `notifications@`), scores via `send_count * 3 + recv_count` with 30-day half-life exponential recency decay, ranks unified Saved + Learned autocomplete (with Saved priority boost), and promotes learned entries to `SavedContact`. |
| **vCard 2.1–4.0 Bulk Import & Merge** | `src/import_merge.rs` | Parses multi-card `.vcf` streams, deduplicates by canonical `UID` / email / phone (`>= 7` digits), supports `Preview \| Skip \| Overwrite \| MergeValues \| Duplicate`, normalizes embedded photos into `BlobCasStore` via `mime_context::shrink_contact_photo`, and returns `ImportReport`. |
| **Policy-Enforcing Orchestrator** | `src/service.rs` | `ScopedContacts` enforces 4-layer `CONTACTS_READ` / `CONTACTS_WRITE`, strict `ResourceScope` isolation (`NotFound` on out-of-scope accounts), append-only `AuditEntry` logging, and `EventOutboxStore` event emission. |

---

## 2. Surgical Line-Indexed vCard Patch & 3-Way ETag `412` Merge Flow

```mermaid
flowchart TD
    Edit["Caller Edit\n(SavedContact + optional raw PHOTO)"] --> Fetch["Load Baseline VcardDocument\n(Vec<RawVcardLine> with raw_text spans)"]
    Fetch --> Diff["Compare Semantic Properties\n(FN, N, EMAIL, TEL, ORG, TITLE, NOTE, CATEGORIES, PHOTO)"]

    Diff --> Untouched["Untouched Standard Lines +\nALL X-* / ITEMn.X-ABLabel / Custom Lines"]
    Untouched --> Verbatim["Emit raw_text BYTE-FOR-BYTE"]

    Diff --> Changed["Changed Properties Only"]
    Changed --> PhotoCheck{"Replacement PHOTO?"}
    PhotoCheck -- Yes --> Shrink["mime_context::shrink_contact_photo()\n<= 1600px EXIF-stripped JPEG"]
    Shrink --> ReplaceSlot["Replace Indexed Slot In-Place\n(or insert before END:VCARD)"]
    PhotoCheck -- No --> ReplaceSlot

    Verbatim --> Assemble["Assemble Patched vCard"]
    ReplaceSlot --> Assemble
    Assemble --> Put["Upstream PUT / PATCH\nwith If-Match: <etag>"]

    Put -- "200 / 204 OK" --> Commit["Persist Updated Contact + New ETag"]
    Put -- "412 Precondition Failed" --> ThreeWay["three_way_merge(base, local, remote)"]

    ThreeWay -- "Disjoint Field Edits" --> AutoMerge["CleanMerge\n(has_conflict = false, adopt remote ETag)"]
    AutoMerge --> RetryPut["Retry Upstream CAS Push"]
    ThreeWay -- "Same-Field Divergence" --> FlagConflict["Record ContactConflict + FieldConflict[]\n(has_conflict = true, emit contact.conflict_detected)"]
    FlagConflict --> Resolve["Operator/Caller Resolution\nLocalWins | RemoteWins | ManualMerge"]
    Resolve --> Commit
```

---

## 3. Prospective Learned Mail Contacts & Unified Autocomplete Pipeline

```mermaid
sequenceDiagram
    autonumber
    participant Mail as Mail Sync / Outbound Send
    participant Filter as Automated Address Filter
    participant Store as ContactsStore (DB-Agnostic)
    participant Rank as Autocomplete Ranker
    participant Dir as Caller (/v1/contacts/directory)

    Mail->>Filter: ingest_mail_interactions(addresses, is_outbound_send)
    Filter->>Filter: Reject noreply@, mailer-daemon@, VERP/SRS bounces, postmaster@
    Filter->>Store: record_learned_interaction(account_id, norm_email, display_name, send/recv)
    Note over Store: Authoritative AddressBooks are NEVER mutated by mail traffic

    Dir->>Rank: autocomplete(query, include_learned=true, limit)
    Rank->>Store: search_contacts(visible_accounts, query)
    Rank->>Store: search_learned_contacts(visible_accounts, query)
    Rank->>Rank: Compute decayed affinity = (send*3 + recv) * 0.5^(age_days / 30)
    Rank->>Rank: Deduplicate by canonical email (Saved wins + inherits interaction bonus)
    Rank->>Rank: Score = SavedBoost(100) + LexicalMatch(exact/prefix/word/substr) + Affinity
    Rank-->>Dir: Ranked Vec<AutocompleteCandidate>
```

---

## 4. Security & Protocol Guarantees

- **SSRF & Same-Origin Enforcement:** All four production drivers default to `RuntimeNetContactsTransport` (`ctx.runtime.http_client()`), blocking loopback/IMDS/private ranges and redirects. Every server-supplied href, `@odata.nextLink`, `@odata.deltaLink`, and JMAP `apiUrl` is validated against the driver's origin (`scheme` + `host` + `port`, rejecting userinfo) before attaching credentials.
- **DoS-Bounded `.vcf` Parsing:** `VcardParseLimits` caps total stream bytes (`32 MiB`), card count (`50,000`), lines per card (`10,000`), and single property length (`8 MiB`).
- **Privacy-Safe Contact Photos:** Every photo uploaded via surgical vCard patching, Graph `photo/$value`, `.vcf` import, or `ScopedContacts::set_contact_photo` is decoded and re-encoded as fresh RGB8 JPEG (`<= 1600px`) via `mime_context::shrink_contact_photo`, stripping all APP1 EXIF/GPS and APP13 IPTC segments.
- **Zero Silent Data Loss:** ETag `412` / `stateMismatch` preconditions never blindly overwrite upstream changes; divergent edits always capture both snapshots in `ContactConflict` until explicitly resolved.
