#![forbid(unsafe_code)]

//! `crates/contacts-engine` — Provider-agnostic, DB-agnostic Contacts Engine for Corvus.
//!
//! Provides:
//! - Clean-room vCard 2.1 / 3.0 / 4.0 codec (`vcard`) with Quoted-Printable + `CHARSET`,
//!   RFC folding, Apple/Google `ITEMn.EMAIL` + `ITEMn.X-ABLabel` grouping, `PREF=1`,
//!   `KIND=group`, `PHOTO;MEDIATYPE=...`, `ANNIVERSARY`, and `IMPP`.
//! - Surgical line-indexed vCard patcher (`vcard_patch`) preserving untouched `X-*`,
//!   `ITEMn.X-ABLabel`, and custom lines byte-for-byte while shrinking replacement
//!   `PHOTO` payloads via `mime_context::shrink_contact_photo` (`<= 1600px` EXIF-stripped JPEG).
//! - Four upstream [`engine::ContactsDriver`] implementations (`drivers`):
//!   CardDAV RFC 6352/6578, Google People API v1, Microsoft Graph Contacts, and
//!   JMAP Contacts RFC 9610 (with RFC 9553 JSContact bidirectional mapping).
//! - Three-way ETag `412 Precondition Failed` conflict resolution (`conflicts`).
//! - Prospective learned mail contacts with automated-address filtering, recency-decayed
//!   autocomplete ranking, and promotion (`learned`).
//! - DoS-bounded vCard 2.1–4.0 bulk import & deduplicating merge (`import_merge`).
//! - Policy-enforcing [`ScopedContacts`] orchestrator (`service`).

pub mod conflicts;
pub mod drivers;
pub mod error;
pub mod import_merge;
pub mod learned;
pub mod service;
mod service_ops;
pub mod suggest;
pub mod vcard;
mod vcard_decode;
pub mod vcard_patch;

pub use conflicts::{
    ConflictResolutionStrategy, FieldConflict, ThreeWayMergeOutcome, apply_resolution,
    three_way_merge,
};
pub use drivers::{
    CardDavConfig, CardDavDriver, CardDavPutOutcome, CardDavSyncItem, CardDavSyncResult,
    ContactsAuth, ContactsHttpTransport, ContactsTokenProvider, DirectReqwestContactsTransport,
    DiscoveredAddressBook, GoogleContactGroup, GooglePeopleConfig, GooglePeopleDriver,
    GooglePeopleSyncResult, GraphContactFolder, GraphContactsConfig, GraphContactsDriver,
    GraphContactsSyncResult, JmapAddressBook, JmapContactsConfig, JmapContactsDriver,
    JmapContactsSession, JmapContactsSyncResult, JsContactCard, RuntimeNetContactsTransport,
};
pub use error::ContactsError;
pub use import_merge::{
    ImportItemOutcome, ImportMergeStrategy, ImportReport, VcfImportRequest, canonicalize_phone,
    export_contacts_vcf, import_vcf_stream, merge_contact_values,
};
pub use learned::{
    AutocompleteCandidate, AutocompleteSource, DEFAULT_AFFINITY_HALF_LIFE_DAYS,
    compute_decayed_affinity, ingest_mail_interactions, is_ignored_automated_address,
    normalize_email, promote_learned_to_saved, rank_autocomplete_candidates,
};
pub use service::{CreateAddressBookInput, ScopedContacts};
pub use suggest::suggest_recipients;
pub use vcard::{
    ParsedContact, RawVcardLine, VcardDocument, VcardParam, VcardParseLimits, VcardVersion,
};
pub use vcard_patch::{VcardPatchResult, patch_vcard};
