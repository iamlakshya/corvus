#![forbid(unsafe_code)]

//! `crates/drivers-mail` — Classic & local mail protocol drivers for Corvus:
//!
//! - **Server Quirk Profiles (`quirks`):** `QuirkDetector` for Exchange Online / M365,
//!   Gmail IMAP, Proton Mail Bridge, Dovecot, Fastmail/Cyrus, and Generic servers, plus
//!   Microsoft 365 Delegated Shared Mailbox SASL `XOAUTH2` formatting.
//! - **IMAP4rev2 / rev1 (`imap`):** Capability negotiation, CVE-2021-3618 pre-STARTTLS
//!   guard, `SPECIAL-USE` + localized role resolution, `QRESYNC`/`VANISHED` & UID-watermark
//!   sync, selective `BODYSTRUCTURE` -> `mime_context::MimePlan` fetching, RFC 2177 `IDLE`
//!   push-wakeup loop with 14-min renewal, and `ImapSmtpMailDriver`.
//! - **SMTP & Standalone MTA Relays (`smtp`, `mta_relay`):** Async SMTP submission with
//!   `PIPELINING`, `DSN`, `SMTPUTF8`, `8BITMIME`, dot-stuffing, crash-safe `data_dot_sent`
//!   fence (`DriverError::AmbiguousSend`), `SmtpMtaRelay`, and `HttpMtaRelay`
//!   (Resend / Postmark / Mailgun / SES-compatible via `EndpointRuntime` SSRF-safe HTTP).
//! - **POP3 (`pop3`):** `STLS`/TLS, `USER`/`PASS`/`XOAUTH2`, `UIDL` incremental sync,
//!   `TOP`/`RETR`, crash-safe pre-`QUIT` commit fence, and optional paired SMTP send.
//! - **Local Archive (`local_archive`):** Offline server-local archive `MailDriver` backed
//!   purely by `storage-core` (`MailStore` + `BlobCasStore`).
//!
//! Zero SQL/database-driver imports (`sqlx`/`rusqlite` forbidden).

pub mod discover;
pub mod imap;
pub mod local_archive;
mod local_archive_helpers;
pub mod mta_relay;
pub mod pop3;
pub mod quirks;
pub mod smtp;
pub mod transport;

pub use discover::{
    AuthMethodHint, DefaultDiscoveryTransport, DiscoveredEndpoint, DiscoverySource,
    DiscoveryTransport, MAX_DISCOVERY_RESPONSE_BYTES, ProviderDiscovery, RecommendedProtocol,
    StaticDiscoveryTransport, TlsMode, discover_provider, discover_well_known,
    parse_discovery_email, parse_ispdb_xml,
};
pub use imap::ImapSmtpMailDriver;
pub use imap::idle::{DEFAULT_IDLE_RENEWAL_SECS, IdleConfig, IdleEvent, run_idle_loop};
pub use imap::protocol::{AppendResult, ImapAuth, ImapEndpointConfig, ImapSession};
pub use imap::search::{CompiledImapSearch, compile_imap_search};
pub use imap::sync::{
    ImapMessageLocator, ImapMessageSink, ImapSyncCheckpoint, MailboxSyncState, NoopImapSink,
    SyncedImapMessage, resolve_container_role,
};
pub use local_archive::LocalArchiveDriver;
pub use mta_relay::{
    DirectHttpTransport, HttpMtaConfig, HttpMtaProvider, HttpMtaRelay, HttpRelayRequest,
    HttpRelayResponse, HttpRelayTransport, RuntimeNetHttpTransport, SmtpMtaRelay,
};
pub use pop3::{
    NoopPop3Sink, Pop3Auth, Pop3Checkpoint, Pop3Config, Pop3FetchedMessage, Pop3MailDriver,
    Pop3MessageSink,
};
pub use quirks::{
    DelegatedMailboxAuthMode, DetectedQuirkProfile, QuirkDetector, ServerSentCopyPolicy,
    ServerVendor, build_delegated_xoauth2_initial_response,
};
pub use smtp::{
    SmtpAuth, SmtpCapabilities, SmtpClient, SmtpConfig, SmtpReply, dot_stuff_rfc5322,
    parse_ehlo_capabilities,
};
pub use transport::{
    DEFAULT_MAX_LINE_BYTES, DEFAULT_MAX_LITERAL_BYTES, DirectTcpConnector, LineStream,
    MailConnector, MailStream, RuntimeNetConnector, TransportSecurity, default_connector,
};
