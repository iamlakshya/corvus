#![forbid(unsafe_code)]

//! `crates/files-engine` — Unified Files Engine for Corvus.
//!
//! Provides:
//! - RFC 4918 / RFC 3744 / RFC 4331 WebDAV [`engine::FilesDriver`] (`PROPFIND` multistatus +
//!   quota + `lockdiscovery` + ACLs, `MKCOL`, streaming/capped `GET`, conditional `PUT` with
//!   `If-Match` & `If: (<lock-token>)`, same-origin-validated `MOVE`/`COPY`, `DELETE`, `LOCK`,
//!   `UNLOCK`) built on `runtime-net`'s SSRF-safe HTTP client + `quick-xml`.
//! - JMAP `FileNode` (`urn:ietf:params:jmap:filenode` / `urn:ietf:params:jmap:blob`)
//!   [`engine::FilesDriver`] (`FileNode/changes`, `FileNode/get`, `FileNode/query`,
//!   `FileNode/set`, `uploadUrl`, `downloadUrl`, and `VerifiedOutbound`-guarded share links).
//! - Crash-safe `uncertain` file operation WAL recovery (`Pending -> Dispatched -> Uncertain ->
//!   Reconciled | Failed`) persisted via `WorkflowAndLeaseStore`, `FilesStore`, and `BlobCasStore`.
//! - Read-only Mail Attachment Full-Text Virtual Drive (`FileSpaceKind::VirtualAttachments`)
//!   with UTF-8/UTF-16/Markdown/CSV/JSON/XML/HTML/`.eml` full-text extraction, zip-bomb defense,
//!   `SearchAndVectorStore` indexing, and strict `ResourceScope` container isolation.
//! - [`ScopedFiles`] policy-enforcing orchestrator with append-only audit logging.

pub mod attachment_drive;
mod attachment_virtual;
pub mod drivers;
pub mod path;
pub mod recovery;
mod recovery_reconcile;
pub mod service;
mod service_policy;
pub mod text_extract;
mod text_extract_eml;

pub use attachment_drive::{
    AttachmentIndexReport, AttachmentSearchHit, AttachmentSearchRequest, MailAttachmentDrive,
    VIRTUAL_ATTACHMENTS_ROOT, VIRTUAL_TOP_LEVEL_DIRS, classify_mime_group,
};
pub use drivers::{
    CAPABILITY_FILENODE, ConditionalUpload, DirectReqwestFilesTransport, ExtendedFilesDriver,
    FilesAuth, FilesHttpTransport, FilesTokenProvider, JmapFileNode, JmapFileNodeChanges,
    JmapFileNodeQuery, JmapFilesConfig, JmapFilesDriver, LockRequest, OverwritePolicy,
    RemoteNodeStat, RuntimeNetFilesTransport, WebDavActiveLock, WebDavConfig, WebDavDepth,
    WebDavEntry, WebDavFilesDriver, WebDavLockGrant, WebDavPrivileges,
};
pub use path::{
    MAX_PATH_BYTES, basename, build_origin_url, derive_node_id, derive_space_id, encode_url_path,
    is_contained_in_root, normalize_relative_path, normalize_space_root, resolve_under_root,
    sha256_hex, split_parent_and_name, strip_root_prefix, validate_same_origin_destination,
};
pub use recovery::{
    FILE_OP_WAL_TYPE, FileOpWalEntry, MAX_RECONCILE_PROBE_BYTES, ReconcileOutcome,
    ReconcileResolution, SafeOpContext, SafeOpOutcome, SafeTransferRequest, WalOpKind, WalOpState,
    execute_safe_delete, execute_safe_move_or_copy, execute_safe_upload, is_ambiguous_wire_error,
    load_wal_entry, reconcile_uncertain_operations,
};
pub use service::ScopedFiles;
pub use text_extract::{
    DEFAULT_MAX_EXTRACT_INPUT_BYTES, DEFAULT_MAX_EXTRACT_OUTPUT_BYTES, ExtractedAttachmentText,
    ExtractedFormat, MAX_ZIP_DECLARED_UNCOMPRESSED_BYTES, MAX_ZIP_EXPANSION_RATIO,
    TextExtractConfig, decode_utf_text, detect_format, extract_attachment_text,
    extract_attachment_text_with_config, strip_markup_to_text,
};
