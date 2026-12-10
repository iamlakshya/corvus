//! Four upstream [`engine::ServerRulesDriver`] implementations:
//!
//! - [`managesieve::ManageSieveDriver`] (RFC 5804 + RFC 5230 vacation + CVE-2021-3618 guard)
//! - [`jmap_sieve::JmapSieveDriver`] (RFC 9661 SieveScript + RFC 8621 VacationResponse)
//! - [`gmail_filters::GmailFiltersDriver`] (`users/me/settings/filters` & `vacation`)
//! - [`graph_rules::GraphRulesDriver`] (`/me/mailFolders/inbox/messageRules` & `mailboxSettings`)

pub mod gmail_filters;
pub mod graph_rules;
pub mod jmap_sieve;
pub mod managesieve;
mod managesieve_proto;
mod managesieve_vacation;

pub use gmail_filters::{GmailFiltersConfig, GmailFiltersDriver};
pub use graph_rules::{GraphRulesConfig, GraphRulesDriver};
pub use jmap_sieve::{
    JmapSieveConfig, JmapSieveDriver, JmapSieveScriptInfo, JmapSieveValidateResult,
};
pub use managesieve::{
    ManageSieveAuth, ManageSieveCapabilities, ManageSieveConfig, ManageSieveDriver,
    ManageSieveTlsMode, ManageSieveTransport, SieveScriptInfo, SieveValidationResult,
};
pub use managesieve_vacation::{parse_vacation_metadata, synthesize_vacation_sieve};
