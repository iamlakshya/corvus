//! Wire-level DTOs for clean-room mail provider autodiscovery (`POST /v1/providers/discover`).

use drivers_mail::{
    AuthMethodHint, DiscoveredEndpoint, DiscoverySource, ProviderDiscovery, RecommendedProtocol,
    TlsMode,
};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

/// Request payload for `POST /v1/providers/discover`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ProviderDiscoverRequest {
    /// Email address to discover mail provider settings for (e.g. `alice@gmail.com`).
    pub email: String,
    /// When `true`, consult only the built-in offline well-known provider table (zero DNS or HTTP probes).
    #[serde(default)]
    pub offline_only: bool,
}

/// Single discovered mail protocol endpoint returned inside [`ProviderDiscoveryDto`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct DiscoveredEndpointDto {
    /// Wire protocol identifier (`"gmail_rest"`, `"graph_rest"`, `"jmap"`, `"imap"`, `"smtp"`, `"pop3"`).
    pub protocol: String,
    /// Server hostname.
    pub host: String,
    /// Server port number.
    pub port: u16,
    /// Transport security mode (`"implicit_tls"` or `"start_tls"`).
    pub tls: String,
    /// Optional HTTPS base or session discovery URL (for REST/JMAP endpoints).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Optional username template or normalized email hint.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username_hint: Option<String>,
    /// Recommended authentication methods (`"oauth2"`, `"password"`, `"app_password"`, `"bridge_password"`).
    pub auth_methods: Vec<String>,
}

impl From<DiscoveredEndpoint> for DiscoveredEndpointDto {
    fn from(ep: DiscoveredEndpoint) -> Self {
        Self {
            protocol: ep.protocol,
            host: ep.host,
            port: ep.port,
            tls: tls_mode_to_str(ep.tls).to_owned(),
            url: ep.url,
            username_hint: ep.username_hint,
            auth_methods: ep
                .auth_methods
                .into_iter()
                .map(|m| auth_method_hint_to_str(m).to_owned())
                .collect(),
        }
    }
}

/// Complete clean-room provider autodiscovery output returned by `POST /v1/providers/discover`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ProviderDiscoveryDto {
    /// Normalized email address (`local@lowercase-domain`).
    pub email: String,
    /// Normalized DNS domain extracted from `email`.
    pub domain: String,
    /// Stable provider identifier (e.g. `"gmail"`, `"google_workspace"`, `"microsoft_365"`, `"fastmail"`).
    pub provider_id: String,
    /// Human-readable provider display name.
    pub display_name: String,
    /// Recommended primary protocol (`"gmail_rest"`, `"graph_rest"`, `"jmap"`, or `"imap_smtp"`).
    pub recommended_protocol: String,
    /// All supported protocols discovered for this provider.
    pub supported_protocols: Vec<String>,
    /// Concrete TLS/STARTTLS mail endpoints (RFC 8314 compliant).
    pub endpoints: Vec<DiscoveredEndpointDto>,
    /// Recommended authentication methods (`"oauth2"`, `"password"`, `"app_password"`, `"bridge_password"`).
    pub auth_methods: Vec<String>,
    /// Discovery stage that matched (`"well_known_table"`, `"mx_record"`, `"jmap_well_known"`, `"domain_autoconfig"`, `"mozilla_ispdb"`).
    pub source: String,
    /// Optional operator onboarding hint (for example Proton Mail Bridge instructions).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub setup_hint: Option<String>,
}

impl From<ProviderDiscovery> for ProviderDiscoveryDto {
    fn from(d: ProviderDiscovery) -> Self {
        Self {
            email: d.email,
            domain: d.domain,
            provider_id: d.provider_id,
            display_name: d.display_name,
            recommended_protocol: recommended_protocol_to_str(d.recommended_protocol).to_owned(),
            supported_protocols: d
                .supported_protocols
                .into_iter()
                .map(|p| recommended_protocol_to_str(p).to_owned())
                .collect(),
            endpoints: d
                .endpoints
                .into_iter()
                .map(DiscoveredEndpointDto::from)
                .collect(),
            auth_methods: d
                .auth_methods
                .into_iter()
                .map(|m| auth_method_hint_to_str(m).to_owned())
                .collect(),
            source: discovery_source_to_str(d.source).to_owned(),
            setup_hint: d.setup_hint,
        }
    }
}

/// Converts a [`RecommendedProtocol`] into its canonical snake_case wire string.
#[must_use]
pub const fn recommended_protocol_to_str(protocol: RecommendedProtocol) -> &'static str {
    match protocol {
        RecommendedProtocol::GmailRest => "gmail_rest",
        RecommendedProtocol::GraphRest => "graph_rest",
        RecommendedProtocol::Jmap => "jmap",
        RecommendedProtocol::ImapSmtp => "imap_smtp",
    }
}

/// Converts a [`TlsMode`] into its canonical snake_case wire string.
#[must_use]
pub const fn tls_mode_to_str(mode: TlsMode) -> &'static str {
    match mode {
        TlsMode::ImplicitTls => "implicit_tls",
        TlsMode::StartTls => "start_tls",
    }
}

/// Converts an [`AuthMethodHint`] into its canonical snake_case wire string.
#[must_use]
pub const fn auth_method_hint_to_str(hint: AuthMethodHint) -> &'static str {
    match hint {
        AuthMethodHint::OAuth2 => "oauth2",
        AuthMethodHint::Password => "password",
        AuthMethodHint::AppPassword => "app_password",
        AuthMethodHint::BridgePassword => "bridge_password",
    }
}

/// Converts a [`DiscoverySource`] into its canonical snake_case wire string.
#[must_use]
pub const fn discovery_source_to_str(source: DiscoverySource) -> &'static str {
    match source {
        DiscoverySource::WellKnownTable => "well_known_table",
        DiscoverySource::MxRecord => "mx_record",
        DiscoverySource::JmapWellKnown => "jmap_well_known",
        DiscoverySource::DomainAutoconfig => "domain_autoconfig",
        DiscoverySource::MozillaIspdb => "mozilla_ispdb",
    }
}
