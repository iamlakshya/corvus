//! Declarative server quirk detection (`QuirkDetector`) and M365 Delegated Shared
//! Mailbox SASL `XOAUTH2` formatting.
//!
//! Captures wire-level nuances across Exchange Online / Microsoft 365, Gmail IMAP,
//! Proton Mail Bridge, Dovecot, Fastmail / Cyrus, and generic RFC 9051/3501 servers
//! without leaking `match provider` conditionals into `crates/engine`.

use std::collections::{BTreeMap, BTreeSet};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use engine::{DriverError, DriverResult, SentCopyPolicy, ServerQuirkProfile};
use runtime_net::build_xoauth2_initial_response;
use serde::{Deserialize, Serialize};

use crate::transport::map_net_error;

/// Recognized upstream IMAP/SMTP server vendor family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServerVendor {
    ExchangeOnline,
    Gmail,
    ProtonMailBridge,
    Dovecot,
    FastmailCyrus,
    #[default]
    Generic,
}

impl ServerVendor {
    /// Canonical lowercase profile identifier exposed in [`engine::ServerQuirkProfile`].
    #[must_use]
    pub const fn profile_name(self) -> &'static str {
        match self {
            Self::ExchangeOnline => "exchange_online",
            Self::Gmail => "gmail_imap",
            Self::ProtonMailBridge => "proton_mail_bridge",
            Self::Dovecot => "dovecot",
            Self::FastmailCyrus => "fastmail_cyrus",
            Self::Generic => "generic",
        }
    }
}

/// Server-level policy describing whether SMTP submission automatically files a copy
/// into the `Sent` mailbox or requires the client to `IMAP APPEND` after sending.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServerSentCopyPolicy {
    /// Server automatically saves a copy in Sent upon SMTP submission (e.g. Gmail, Exchange Online, Proton Bridge).
    ImplicitServerCopy,
    /// Client must explicitly `APPEND` the transmitted RFC 5322 message into `Sent` (e.g. Dovecot, generic SMTP).
    #[default]
    ClientAppend,
}

impl ServerSentCopyPolicy {
    /// Maps into [`engine::SentCopyPolicy`] for cross-crate orchestration.
    #[must_use]
    pub const fn to_engine_policy(self) -> SentCopyPolicy {
        match self {
            Self::ImplicitServerCopy => SentCopyPolicy::AutoFiledByServer,
            Self::ClientAppend => SentCopyPolicy::AppendToSent,
        }
    }
}

/// SASL `XOAUTH2` wire format used when authenticating to a delegated shared mailbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DelegatedMailboxAuthMode {
    /// Microsoft 365 / Exchange Online format: `user=<shared@org.com>\x01auth=Bearer <delegate_token>\x01\x01`.
    #[default]
    ExchangeSharedUser,
    /// Explicit authorization identity (`authzid`) format for proxy/master-user servers:
    /// `user=<delegate@org.com>\x01authzid=<shared@org.com>\x01auth=Bearer <delegate_token>\x01\x01`.
    AuthzidDelegation,
}

/// Rich wire-level capability & quirk profile derived from server greeting, RFC 2971 `ID`,
/// and `CAPABILITY` responses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectedQuirkProfile {
    pub vendor: ServerVendor,
    pub sent_copy_policy: ServerSentCopyPolicy,
    pub supports_imap4rev2: bool,
    pub supports_gmail_extensions: bool,
    pub supports_move: bool,
    pub supports_condstore: bool,
    pub supports_qresync: bool,
    pub supports_list_status: bool,
    pub supports_uidplus: bool,
    pub supports_idle: bool,
    pub supports_special_use: bool,
    pub supports_literal_minus: bool,
    pub supports_utf8_accept: bool,
    pub supports_sasl_ir: bool,
    pub supports_xoauth2: bool,
    pub delegated_auth_mode: DelegatedMailboxAuthMode,
    pub max_concurrent_connections: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_message_size_bytes: Option<u64>,
}

impl Default for DetectedQuirkProfile {
    fn default() -> Self {
        Self::for_vendor(ServerVendor::Generic)
    }
}

impl DetectedQuirkProfile {
    /// Constructs baseline defaults for a known [`ServerVendor`].
    #[must_use]
    pub fn for_vendor(vendor: ServerVendor) -> Self {
        match vendor {
            ServerVendor::ExchangeOnline => Self {
                vendor,
                sent_copy_policy: ServerSentCopyPolicy::ImplicitServerCopy,
                supports_imap4rev2: false,
                supports_gmail_extensions: false,
                supports_move: true,
                supports_condstore: false,
                supports_qresync: false,
                supports_list_status: false,
                supports_uidplus: true,
                supports_idle: true,
                supports_special_use: false,
                supports_literal_minus: false,
                supports_utf8_accept: false,
                supports_sasl_ir: true,
                supports_xoauth2: true,
                delegated_auth_mode: DelegatedMailboxAuthMode::ExchangeSharedUser,
                max_concurrent_connections: 3,
                max_message_size_bytes: Some(35 * 1024 * 1024),
            },
            ServerVendor::Gmail => Self {
                vendor,
                sent_copy_policy: ServerSentCopyPolicy::ImplicitServerCopy,
                supports_imap4rev2: false,
                supports_gmail_extensions: true,
                supports_move: true,
                supports_condstore: true,
                supports_qresync: false,
                supports_list_status: false,
                supports_uidplus: true,
                supports_idle: true,
                supports_special_use: true,
                supports_literal_minus: false,
                supports_utf8_accept: true,
                supports_sasl_ir: true,
                supports_xoauth2: true,
                delegated_auth_mode: DelegatedMailboxAuthMode::AuthzidDelegation,
                max_concurrent_connections: 8,
                max_message_size_bytes: Some(25 * 1024 * 1024),
            },
            ServerVendor::ProtonMailBridge => Self {
                vendor,
                sent_copy_policy: ServerSentCopyPolicy::ImplicitServerCopy,
                supports_imap4rev2: false,
                supports_gmail_extensions: false,
                supports_move: true,
                supports_condstore: false,
                supports_qresync: false,
                supports_list_status: false,
                supports_uidplus: true,
                supports_idle: true,
                supports_special_use: true,
                supports_literal_minus: true,
                supports_utf8_accept: false,
                supports_sasl_ir: false,
                supports_xoauth2: false,
                delegated_auth_mode: DelegatedMailboxAuthMode::AuthzidDelegation,
                max_concurrent_connections: 2,
                max_message_size_bytes: Some(25 * 1024 * 1024),
            },
            ServerVendor::Dovecot => Self {
                vendor,
                sent_copy_policy: ServerSentCopyPolicy::ClientAppend,
                supports_imap4rev2: true,
                supports_gmail_extensions: false,
                supports_move: true,
                supports_condstore: true,
                supports_qresync: true,
                supports_list_status: true,
                supports_uidplus: true,
                supports_idle: true,
                supports_special_use: true,
                supports_literal_minus: true,
                supports_utf8_accept: true,
                supports_sasl_ir: true,
                supports_xoauth2: true,
                delegated_auth_mode: DelegatedMailboxAuthMode::AuthzidDelegation,
                max_concurrent_connections: 6,
                max_message_size_bytes: Some(50 * 1024 * 1024),
            },
            ServerVendor::FastmailCyrus => Self {
                vendor,
                sent_copy_policy: ServerSentCopyPolicy::ClientAppend,
                supports_imap4rev2: true,
                supports_gmail_extensions: false,
                supports_move: true,
                supports_condstore: true,
                supports_qresync: true,
                supports_list_status: true,
                supports_uidplus: true,
                supports_idle: true,
                supports_special_use: true,
                supports_literal_minus: true,
                supports_utf8_accept: true,
                supports_sasl_ir: true,
                supports_xoauth2: true,
                delegated_auth_mode: DelegatedMailboxAuthMode::AuthzidDelegation,
                max_concurrent_connections: 8,
                max_message_size_bytes: Some(50 * 1024 * 1024),
            },
            ServerVendor::Generic => Self {
                vendor,
                sent_copy_policy: ServerSentCopyPolicy::ClientAppend,
                supports_imap4rev2: false,
                supports_gmail_extensions: false,
                supports_move: false,
                supports_condstore: false,
                supports_qresync: false,
                supports_list_status: false,
                supports_uidplus: false,
                supports_idle: false,
                supports_special_use: false,
                supports_literal_minus: false,
                supports_utf8_accept: false,
                supports_sasl_ir: false,
                supports_xoauth2: false,
                delegated_auth_mode: DelegatedMailboxAuthMode::AuthzidDelegation,
                max_concurrent_connections: 4,
                max_message_size_bytes: None,
            },
        }
    }

    /// Projects this profile into the engine-level [`engine::ServerQuirkProfile`].
    #[must_use]
    pub fn to_engine_profile(&self, delegated_shared_mailbox: bool) -> ServerQuirkProfile {
        ServerQuirkProfile {
            profile_name: self.vendor.profile_name().to_owned(),
            max_concurrent_connections: self.max_concurrent_connections,
            supports_move: self.supports_move,
            supports_expunge: true,
            delegated_shared_mailbox,
            max_message_size_bytes: self.max_message_size_bytes,
            max_held_send_secs: None,
        }
    }
}

/// Heuristic detector mapping IMAP greeting banners, RFC 2971 `ID` key-value pairs,
/// advertised `CAPABILITY` tokens, and hostnames into a [`DetectedQuirkProfile`].
#[derive(Debug, Default, Clone, Copy)]
pub struct QuirkDetector;

impl QuirkDetector {
    /// Detects the server vendor and reconciles advertised wire capabilities with vendor quirks.
    #[must_use]
    pub fn detect(
        greeting: &str,
        id_response: &BTreeMap<String, String>,
        capabilities: &BTreeSet<String>,
        host_hint: Option<&str>,
    ) -> DetectedQuirkProfile {
        let caps_upper: BTreeSet<String> = capabilities
            .iter()
            .map(|c| c.trim().to_ascii_uppercase())
            .collect();

        let vendor = Self::detect_vendor(greeting, id_response, &caps_upper, host_hint);
        let mut profile = DetectedQuirkProfile::for_vendor(vendor);

        if !caps_upper.is_empty() {
            let rev2 = caps_upper.contains("IMAP4REV2");
            profile.supports_imap4rev2 = rev2;
            profile.supports_gmail_extensions = caps_upper.contains("X-GM-EXT-1");
            profile.supports_move = rev2 || caps_upper.contains("MOVE");
            profile.supports_condstore = caps_upper.contains("CONDSTORE");
            profile.supports_qresync = caps_upper.contains("QRESYNC");
            profile.supports_list_status = rev2 || caps_upper.contains("LIST-STATUS");
            profile.supports_uidplus = rev2 || caps_upper.contains("UIDPLUS");
            profile.supports_idle = rev2 || caps_upper.contains("IDLE");
            profile.supports_special_use = rev2 || caps_upper.contains("SPECIAL-USE");
            profile.supports_literal_minus =
                rev2 || caps_upper.contains("LITERAL-") || caps_upper.contains("LITERAL+");
            profile.supports_utf8_accept =
                rev2 || caps_upper.contains("UTF8=ACCEPT") || caps_upper.contains("UTF8=ONLY");
            profile.supports_sasl_ir = rev2 || caps_upper.contains("SASL-IR");
            profile.supports_xoauth2 = caps_upper.contains("AUTH=XOAUTH2");
        }

        // Vendor-specific safety overrides: Exchange Online advertises QRESYNC/CONDSTORE
        // inconsistently across shards and Proton Bridge does not support QRESYNC.
        if matches!(
            vendor,
            ServerVendor::ProtonMailBridge | ServerVendor::ExchangeOnline
        ) {
            profile.supports_qresync = false;
            profile.supports_condstore = false;
        }

        profile
    }

    fn detect_vendor(
        greeting: &str,
        id_response: &BTreeMap<String, String>,
        caps_upper: &BTreeSet<String>,
        host_hint: Option<&str>,
    ) -> ServerVendor {
        let g = greeting.to_ascii_lowercase();
        let h = host_hint.unwrap_or_default().to_ascii_lowercase();
        let id_name = id_response
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("name"))
            .map(|(_, v)| v.to_ascii_lowercase())
            .unwrap_or_default();
        let id_vendor = id_response
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("vendor"))
            .map(|(_, v)| v.to_ascii_lowercase())
            .unwrap_or_default();

        if caps_upper.contains("X-GM-EXT-1")
            || g.contains("gimap")
            || id_name.contains("gimap")
            || h.contains("imap.gmail.com")
            || h.contains("imap.googlemail.com")
        {
            return ServerVendor::Gmail;
        }

        if g.contains("microsoft exchange")
            || g.contains("outlook.office365.com")
            || id_vendor.contains("microsoft")
            || id_name.contains("exchange")
            || h.contains("outlook.office365.com")
            || h.contains("outlook.office.com")
            || h.contains("smtp.office365.com")
        {
            return ServerVendor::ExchangeOnline;
        }

        if g.contains("protonmail")
            || g.contains("proton bridge")
            || g.contains("gluon")
            || id_name.contains("proton")
            || id_vendor.contains("proton")
        {
            return ServerVendor::ProtonMailBridge;
        }

        if g.contains("dovecot") || id_name.contains("dovecot") || id_vendor.contains("dovecot") {
            return ServerVendor::Dovecot;
        }

        if g.contains("cyrus")
            || g.contains("fastmail")
            || id_name.contains("cyrus")
            || id_name.contains("fastmail")
            || h.contains("imap.fastmail.com")
            || h.contains("messagingengine.com")
        {
            return ServerVendor::FastmailCyrus;
        }

        ServerVendor::Generic
    }
}

/// Builds a Base64-encoded SASL `XOAUTH2` initial response supporting both normal mailbox
/// logins and delegated shared mailboxes (Exchange Online `user=shared@org.com` vs
/// `authzid=shared@org.com` delegation).
///
/// Rejects `\r`, `\n`, `\0`, and `\x01` (SOH) in all fields BEFORE trimming to prevent
/// SASL/IMAP/SMTP injection.
pub fn build_delegated_xoauth2_initial_response(
    delegate_user: &str,
    shared_mailbox: Option<&str>,
    access_token: &str,
    mode: DelegatedMailboxAuthMode,
) -> DriverResult<String> {
    validate_sasl_field(delegate_user, "delegate user")?;
    validate_sasl_field(access_token, "access token")?;

    let shared = match shared_mailbox {
        Some(raw) => {
            reject_forbidden_sasl_bytes(raw, "shared mailbox")?;
            let trimmed = raw.trim();
            (!trimmed.is_empty()).then_some(trimmed)
        }
        None => None,
    };

    let Some(shared) = shared else {
        return build_xoauth2_initial_response(delegate_user, access_token).map_err(map_net_error);
    };

    match mode {
        DelegatedMailboxAuthMode::ExchangeSharedUser => {
            // Exchange Online / M365 shared mailbox IMAP/SMTP OAuth2:
            // Authenticate using the delegate's access token while setting `user=<shared@org.com>`.
            build_xoauth2_initial_response(shared, access_token).map_err(map_net_error)
        }
        DelegatedMailboxAuthMode::AuthzidDelegation => {
            let mut raw =
                Vec::with_capacity(delegate_user.len() + shared.len() + access_token.len() + 32);
            raw.extend_from_slice(b"user=");
            raw.extend_from_slice(delegate_user.as_bytes());
            raw.push(0x01);
            raw.extend_from_slice(b"authzid=");
            raw.extend_from_slice(shared.as_bytes());
            raw.push(0x01);
            raw.extend_from_slice(b"auth=Bearer ");
            raw.extend_from_slice(access_token.as_bytes());
            raw.push(0x01);
            raw.push(0x01);
            Ok(BASE64_STANDARD.encode(&raw))
        }
    }
}

pub(crate) fn validate_sasl_field(value: &str, label: &str) -> DriverResult<()> {
    if value.is_empty() {
        return Err(DriverError::AuthRequired {
            detail: format!("XOAUTH2 {label} must not be empty"),
        });
    }
    reject_forbidden_sasl_bytes(value, label)
}

pub(crate) fn reject_forbidden_sasl_bytes(value: &str, label: &str) -> DriverResult<()> {
    if value
        .bytes()
        .any(|b| b == b'\r' || b == b'\n' || b == 0 || b == 0x01)
    {
        return Err(DriverError::AuthRequired {
            detail: format!("XOAUTH2 {label} contains forbidden CR, LF, NUL, or SOH byte"),
        });
    }
    Ok(())
}
