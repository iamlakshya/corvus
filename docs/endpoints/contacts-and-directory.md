# Contacts & Directory (`crates/contacts-engine`) Reference

This reference documents the domain orchestrator (`ScopedContacts`), vCard 2.1–4.0 codec & surgical patcher, four upstream `engine::ContactsDriver` adapters, ETag conflict resolution, prospective learned mail contacts, and REST/MCP surface mapping for Corvus's Contacts & Directory domain.

---

## 1. Policy Capabilities & Scoping

All operations route through `ScopedContacts::open(&workspace, account_id)`, enforcing the four-layer policy intersection (`Instance ∩ Account ∩ ProviderGrant ∩ Principal`) and strict `ResourceScope` isolation:

| Capability | Operations | Behavior on Denial / Out-of-Scope |
| --- | --- | --- |
| `contacts:read` | `list_address_books`, `list_contacts`, `get_contact`, `get_contact_photo`, `get_conflict`, `autocomplete`, `export_vcf`, `import_vcf(Preview)`, `sync_*` | Denied -> `403 CorvusError::PolicyDenied` + append-only denied `AuditEntry`. Out-of-scope account or cross-account ID -> `404 CorvusError::NotFound`. |
| `contacts:write` | `create_address_book`, `delete_address_book`, `create_contact`, `update_contact`, `delete_contact`, `set_contact_photo`, `handle_etag_conflict`, `resolve_conflict`, `ingest_mail_interactions`, `promote_learned_contact`, `import_vcf(Skip\|Overwrite\|MergeValues\|Duplicate)` | Denied -> `403 CorvusError::PolicyDenied` + denied `AuditEntry`. Read-only address book writes -> `409 contacts.address_book_read_only`. |

---

## 2. REST API Mapping (`/v1/contacts/...`)

| Endpoint | Backing `ScopedContacts` / `contacts-engine` Operation | Notes |
| --- | --- | --- |
| `GET /v1/address-books` | `ScopedContacts::list_address_books` | Returns all address books owned by the scoped account. |
| `POST /v1/address-books` | `ScopedContacts::create_address_book` | Validates non-empty name; audits creation. |
| `DELETE /v1/address-books/:id` | `ScopedContacts::delete_address_book` | Enforces account ownership before deletion. |
| `GET /v1/contacts` | `ScopedContacts::list_contacts` | Keyset-paginated list per address book. |
| `POST /v1/contacts` | `ScopedContacts::create_contact` | Persists locally + optional upstream driver `upsert_contact`, emits `contact.created`. |
| `GET /v1/contacts/:id` | `ScopedContacts::get_contact` | Strict account ownership check. |
| `PATCH /v1/contacts/:id` | `ScopedContacts::update_contact` + `patch_vcard` | Surgical line-indexed vCard patch when CardDAV; surfaces `412` as `409 contacts.etag_precondition_failed`. |
| `DELETE /v1/contacts/:id` | `ScopedContacts::delete_contact` | Deletes upstream (when driver bound) & locally, emits `contact.deleted`. |
| `GET /v1/contacts/:id/photo` | `ScopedContacts::get_contact_photo` | Streams EXIF-stripped JPEG bytes from `BlobCasStore`. |
| `PUT /v1/contacts/:id/photo` | `ScopedContacts::set_contact_photo` | Shrinks via `mime_context::shrink_contact_photo` (`<= 1600px` JPEG, EXIF stripped) into CAS. |
| `POST /v1/contacts/:id/resolve-conflict` | `ScopedContacts::resolve_conflict` | Accepts `local_wins`, `remote_wins`, or `manual_merge`; clears `has_conflict`, adopts remote ETag, pushes upstream, emits `contact.conflict_resolved`. |
| `GET /v1/contacts/directory` | `ScopedContacts::autocomplete` | `?q=...&include_learned=true&limit=...`; merges saved contacts (priority boost) + decayed learned contacts. |
| `POST /v1/contacts/import` | `ScopedContacts::import_vcf` | Supports `preview`, `skip`, `overwrite`, `merge_values`, `duplicate`; returns `ImportReport`. |
| `GET /v1/contacts/export.vcf` | `ScopedContacts::export_vcf` | Exports vCard `2.1`, `3.0`, or `4.0` `.vcf` stream. |

---

## 3. Upstream `ContactsDriver` Protocol Matrix

| Driver | Discovery / Books | Incremental Sync | Create / Update / Delete | Conflict / Expiry Handling |
| --- | --- | --- | --- | --- |
| **`CardDavDriver`** (RFC 6352 / 6578) | `PROPFIND` `current-user-principal` -> `card:addressbook-home-set` -> `Depth: 1` collections | `REPORT DAV:sync-collection` (`sync-token`) + chunked `REPORT card:addressbook-multiget` | `PUT` (`If-None-Match: *` / `If-Match: <etag>`) with surgical `patch_vcard`, `DELETE` | `412 Precondition Failed` -> `CardDavPutOutcome::Conflict { remote_etag, remote_vcard }` / `DriverError::PreconditionFailed`; expired sync-token triggers transparent full resync. |
| **`GooglePeopleDriver`** (People API v1) | `GET /v1/contactGroups` + primary `people/me` + `GET /v1/otherContacts` | `GET /v1/people/me/connections` (`requestSyncToken=true`, `syncToken`, `pageToken`) | `POST /v1/people:createContact`, `PATCH /v1/{resourceName}:updateContact` (`etag` + surgical `updatePersonFields`), `DELETE :deleteContact` | `410 Gone` / `EXPIRED_SYNC_TOKEN` triggers automatic full resync; etag mismatch -> `DriverError::PreconditionFailed`. |
| **`GraphContactsDriver`** (Microsoft Graph) | `GET /v1.0/me/contactFolders` + default `/me/contacts` | `GET /v1.0/me/contacts/delta` (same-origin `@odata.nextLink`, `@odata.deltaLink`, `@removed`) | `POST /me/contacts`, `PATCH /me/contacts/{id}` (`If-Match`), `DELETE`, `GET`/`PUT photo/$value` (auto-shrunk JPEG) | `410 Gone` / `syncStateNotFound` resets delta sync cleanly; `412` -> `DriverError::PreconditionFailed`. |
| **`JmapContactsDriver`** (RFC 9610 + RFC 9553) | `GET /.well-known/jmap` + `AddressBook/get` | `ContactCard/changes` + `ContactCard/get` (JSContact RFC 9553 <-> `SavedContact`) | `ContactCard/set` (`create`, `update` with `ifInState`, `destroy`) | `cannotCalculateChanges` falls back to full `ContactCard/get`; `stateMismatch` -> `DriverError::PreconditionFailed`. |

---

## 4. vCard 2.1–4.0 & Surgical Patching Notes

- **vCard 2.1:** Decodes `ENCODING=QUOTED-PRINTABLE` (and bare `;QUOTED-PRINTABLE`), honors `CHARSET=...` via `encoding_rs` (ISO-8859-1, Windows-1252, UTF-8), joins QP soft line breaks (`=\r\n`), and parses bare type/encoding tokens (`TEL;WORK;VOICE;PREF:...`).
- **vCard 3.0:** Unfolds CRLF/LF continuation lines, unescapes `\n`/`\,`/`\;`/`\\`, expands multi-value `TYPE=WORK,VOICE`, and resolves Apple/Google `ITEMn.*` + `ITEMn.X-ABLabel` (stripping `_$!<...>!$_` wrappers for UI display while retaining verbatim lines on patch).
- **vCard 4.0:** Recognizes `PREF=1..100`, `KIND=group` + `MEMBER`, `ANNIVERSARY`, `IMPP`, and `PHOTO;MEDIATYPE=...:data:...;base64,...`.
- **Surgical Patching (`patch_vcard`):** Tracks exact `RawVcardLine.raw_text` spans so unmodified standard lines and **all** `X-*` / `ITEMn.X-ABLabel` / vendor extensions are emitted byte-for-byte.
