//! Deterministic OpenAPI 3.1.0 specification generator (`utoipa 5`) backing `/openapi.json`,
//! `/v1/agent-mail/openapi.json`, interactive Scalar UI (`/docs`), and the committed
//! `openapi/openapi.v1.json` zero-drift contract.

use std::sync::OnceLock;

use axum::body::Bytes;
use utoipa::openapi::security::{HttpAuthScheme, HttpBuilder, SecurityScheme};
use utoipa::{Modify, OpenApi};

use crate::dto::{
    A2aAgentCapabilitiesDto, A2aAgentCardDto, A2aAgentExtensionDto, A2aAgentInterfaceDto,
    A2aAgentSkillDto, A2aArtifactDto, A2aDiscoverRequest, A2aListTasksResponse, A2aMessageDto,
    A2aOutboundSendRequest, A2aPartDto, A2aSecuritySchemeDto, A2aSendMessageConfigurationDto,
    A2aSendMessageRequest, A2aStreamResponseDto, A2aTaskDto, A2aTaskStatusDto,
    A2aTaskStatusUpdateEventDto, AccountCapabilityDto, AccountDto, AddChannelMemberRequest,
    AgentChannelDto, AgentDeliveryDto, AgentInboxItemDto, AgentMailboxDto, AgentMessageDto,
    AgentMessagePartDto, AgentResumeDigestDto, AgentThreadDetailDto, ApprovalDto, ApprovalPageDto,
    ApprovalReviewRequest, ApprovedSendResponse, ArmReminderRequest, AttachmentDto, AuditEntryDto,
    AuditPageDto, BackendCapabilitiesDto, BlockSenderRequest, BlockSenderResponse,
    CapabilitiesResponse, ContainerDto, CreateAccountRequest, CreateAgentChannelRequest,
    CreateContainerRequest, CreateDraftRequest, CreateLabelRequest, CreatePrincipalRequest,
    CreatePrincipalResponse, CreateProfileRequest, CreateWebhookRequest, DeleteResponse,
    DiscoveredEndpointDto, DraftDto, EmailAddressDto, EnableMailboxRequest, GmailConnectRequest,
    GmailConnectResponse, GmailDisconnectResponse, GmailPubSubAckResponse, GmailPubSubMessageDto,
    GmailPubSubPushRequest, GmailWatchApiRequest, GmailWatchApiResponse, GoogleOAuthStartRequest,
    GoogleOAuthStartResponse, GuardrailConfigDto, HealthzResponse, HeartbeatMailboxRequest,
    HeartbeatResultDto, LabelDto, MarkAllReadReceiptDto, MarkAllReadRequest, MarkReadRequest,
    MessageContentDto, MessageDto, MessagePageDto, ModifyContainersRequest, ModifyLabelsRequest,
    NackDeliveryRequest, OutboxEventDto, PatchDraftRequest, PatchWebhookRequest, PolicyLayerDto,
    PreflightReportDto, PreflightRequest, PreflightWarningDto, PrincipalDto, ProfileDto,
    ProviderDiscoverRequest, ProviderDiscoveryDto, PurgeReceiptDto, ReadyzResponse,
    ReplyMessageRequest, ReplyReminderDto, ResourceScopeDto, SearchHitDto, SearchResultsDto,
    SendAgentMessageRequest, SendAgentMessageResponseDto, SendDraftRequest, SendMessageRequest,
    SendOutcomeDto, SenderContextSnapshotDto, SnoozeDto, SnoozeThreadRequest, StarRequest,
    SyncOutcomeDto, ThreadContextDto, ThreadContextTurnDto, ThreadDto, ThreadPageDto,
    TriageReceiptDto, UpdatePolicyRequest, WebhookDto, WebhookWithSecretResponse,
};
use crate::problem::ProblemDetails;

static CACHED_OPENAPI_JSON: OnceLock<Bytes> = OnceLock::new();
static CACHED_AGENT_MAIL_OPENAPI_JSON: OnceLock<Bytes> = OnceLock::new();

struct BearerSecurityAddon;

impl Modify for BearerSecurityAddon {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        let components = openapi.components.get_or_insert_with(Default::default);
        components.add_security_scheme(
            "bearer_auth",
            SecurityScheme::Http(
                HttpBuilder::new()
                    .scheme(HttpAuthScheme::Bearer)
                    .bearer_format("cvk_<hex>")
                    .description(Some(
                        "Scoped Corvus Principal Bearer token (`Authorization: Bearer cvk_...`).",
                    ))
                    .build(),
            ),
        );
    }
}

/// Core OpenAPI 3.1.0 contract for Corvus HTTP API v1 (merged with [`AgentMailApiDoc`]
/// by [`openapi_spec`] so Agent Mail and A2A routes/schemas are registered in one place).
#[derive(OpenApi)]
#[openapi(
    info(
        title = "Corvus HTTP API",
        version = "0.1.4",
        description = include_str!("openapi_intro.md"),
        license(name = "MIT OR Apache-2.0")
    ),
    modifiers(&BearerSecurityAddon),
    tags(
        (name = "System", description = "Liveness, readiness, caller capabilities, and live L1 instance policy"),
        (name = "Accounts", description = "Connected account management and on-demand sync"),
        (name = "Providers", description = "Clean-room mail provider autodiscovery across well-known providers, DNS MX, JMAP, and ISPDB"),
        (name = "Gmail", description = "Google OAuth 2.0 PKCE, Gmail REST API v1 enrollment, watch channels, and Pub/Sub wakeups"),
        (name = "Profiles", description = "Named account profile groupings"),
        (name = "Principals", description = "Scoped Bearer token principals and revocation"),
        (name = "Containers & Labels", description = "Mail folders, provider labels, and user labels"),
        (name = "Mail", description = "Threads, messages, search, and changes that can be undone for 7 days"),
        (name = "Drafts & Send", description = "Drafts, attachments, sending now or later, taking mail back, and recipient suggestions"),
        (name = "Compose Settings", description = "Sender identities, signatures, and templates"),
        (name = "Workflows", description = "Thread snooze, reply reminders, and blocked senders"),
        (name = "Approvals & Audit", description = "Headless send approval queue and 7-day reversible audit undo"),
        (name = "Webhooks", description = "Standard Webhooks v1 subscriptions and dual-secret rotation"),
        (name = "Events", description = "Real-time SSE (`Last-Event-ID`) and authenticated WebSocket event streams")
    ),
    paths(
        crate::routes::system::healthz,
        crate::routes::system::readyz,
        crate::routes::system::llms_txt,
        crate::routes::system::get_capabilities,
        crate::routes::system::get_policy,
        crate::routes::system::update_policy,
        crate::routes::accounts::list_accounts,
        crate::routes::accounts::create_account,
        crate::routes::accounts::get_account,
        crate::routes::accounts::update_account,
        crate::routes::accounts::delete_account,
        crate::routes::accounts::get_sync_status,
        crate::routes::gmail::sync_account_mail,
        crate::routes::providers::discover_mail_provider,
        crate::routes::gmail::google_oauth_start,
        crate::routes::gmail::gmail_connect,
        crate::routes::gmail::gmail_disconnect,
        crate::routes::gmail::gmail_watch,
        crate::routes::gmail::gmail_pubsub_push,
        crate::routes::accounts::list_profiles,
        crate::routes::accounts::create_profile,
        crate::routes::accounts::list_principals,
        crate::routes::accounts::create_principal,
        crate::routes::accounts::revoke_principal,
        crate::routes::containers::list_containers,
        crate::routes::containers::create_container,
        crate::routes::containers::update_container,
        crate::routes::containers::delete_container,
        crate::routes::containers::list_labels,
        crate::routes::containers::create_label,
        crate::routes::containers::update_label,
        crate::routes::containers::delete_label,
        crate::routes::mail::list_all_threads,
        crate::routes::mail::list_threads,
        crate::routes::mail::get_thread,
        crate::routes::mail::get_thread_context,
        crate::routes::content::get_thread_messages,
        crate::routes::mail::list_messages,
        crate::routes::mail::get_message,
        crate::routes::content::get_message_content,
        crate::routes::content::get_message_source,
        crate::routes::content::download_attachment,
        crate::routes::content::list_draft_attachments,
        crate::routes::content::add_draft_attachment,
        crate::routes::content::remove_draft_attachment,
        crate::routes::search::search_mail,
        crate::routes::search::list_saved_searches,
        crate::routes::search::create_saved_search,
        crate::routes::search::delete_saved_search,
        crate::routes::search::run_saved_search,
        crate::routes::bulk::bulk_triage,
        crate::routes::mail::mark_message_read,
        crate::routes::mail::star_message,
        crate::routes::mail::archive_message,
        crate::routes::mail::trash_message,
        crate::routes::mail::spam_message,
        crate::routes::mail::move_message_to_inbox,
        crate::routes::mail::modify_message_labels,
        crate::routes::mail::modify_message_containers,
        crate::routes::mail::mark_all_read,
        crate::routes::mail::purge_message,
        crate::routes::drafts_send::list_drafts,
        crate::routes::drafts_send::create_draft,
        crate::routes::drafts_send::get_draft,
        crate::routes::drafts_send::patch_draft,
        crate::routes::drafts_send::delete_draft,
        crate::routes::drafts_send::preflight_message,
        crate::routes::drafts_send::send_message,
        crate::routes::drafts_send::reply_to_message,
        crate::routes::drafts_send::send_draft,
        crate::routes::compose::create_draft_from_message,
        crate::routes::compose::list_scheduled_sends,
        crate::routes::compose::cancel_scheduled_send,
        crate::routes::compose::suggest_contacts,
        crate::routes::compose::list_signatures,
        crate::routes::compose::create_signature,
        crate::routes::compose::replace_signature,
        crate::routes::compose::delete_signature,
        crate::routes::compose::list_identities,
        crate::routes::compose::create_identity,
        crate::routes::compose::replace_identity,
        crate::routes::compose::delete_identity,
        crate::routes::compose::list_templates,
        crate::routes::compose::create_template,
        crate::routes::compose::replace_template,
        crate::routes::compose::delete_template,
        crate::routes::workflows::snooze_thread,
        crate::routes::workflows::unsnooze_thread,
        crate::routes::workflows::list_snoozes,
        crate::routes::workflows::arm_reminder,
        crate::routes::workflows::cancel_reminder,
        crate::routes::workflows::list_reminders,
        crate::routes::workflows::list_blocked_senders,
        crate::routes::workflows::block_sender,
        crate::routes::workflows::unblock_sender,
        crate::routes::workflows::list_approvals,
        crate::routes::workflows::approve_send,
        crate::routes::workflows::reject_send,
        crate::routes::workflows::list_audit,
        crate::routes::workflows::undo_audit,
        crate::routes::bulk::bulk_undo,
        crate::routes::webhooks_routes::list_webhooks,
        crate::routes::webhooks_routes::create_webhook,
        crate::routes::webhooks_routes::patch_webhook,
        crate::routes::webhooks_routes::delete_webhook,
        crate::routes::webhooks_routes::rotate_webhook_secret,
        crate::sse_ws::events_cursor,
        crate::sse_ws::events_sse,
        crate::sse_ws::events_ws,
        crate::routes::system::agent_mail_openapi_json
    ),
    components(schemas(
        ProblemDetails,
        PolicyLayerDto,
        DeleteResponse,
        HealthzResponse,
        ReadyzResponse,
        BackendCapabilitiesDto,
        AccountCapabilityDto,
        CapabilitiesResponse,
        UpdatePolicyRequest,
        AccountDto,
        CreateAccountRequest,
        ProfileDto,
        CreateProfileRequest,
        ResourceScopeDto,
        GuardrailConfigDto,
        PrincipalDto,
        CreatePrincipalRequest,
        CreatePrincipalResponse,
        EmailAddressDto,
        ContainerDto,
        CreateContainerRequest,
        LabelDto,
        CreateLabelRequest,
        ThreadDto,
        ThreadPageDto,
        ThreadContextTurnDto,
        ThreadContextDto,
        MessageDto,
        MessagePageDto,
        MessageContentDto,
        AttachmentDto,
        SearchHitDto,
        SearchResultsDto,
        MarkReadRequest,
        StarRequest,
        ModifyLabelsRequest,
        ModifyContainersRequest,
        MarkAllReadRequest,
        TriageReceiptDto,
        MarkAllReadReceiptDto,
        PurgeReceiptDto,
        DraftDto,
        CreateDraftRequest,
        PatchDraftRequest,
        PreflightRequest,
        PreflightWarningDto,
        PreflightReportDto,
        SendMessageRequest,
        ReplyMessageRequest,
        SendDraftRequest,
        SendOutcomeDto,
        SnoozeThreadRequest,
        SnoozeDto,
        ArmReminderRequest,
        ReplyReminderDto,
        BlockSenderRequest,
        BlockSenderResponse,
        ApprovalDto,
        ApprovalPageDto,
        ApprovalReviewRequest,
        ApprovedSendResponse,
        AuditEntryDto,
        AuditPageDto,
        OutboxEventDto,
        WebhookDto,
        CreateWebhookRequest,
        PatchWebhookRequest,
        WebhookWithSecretResponse,
        GoogleOAuthStartRequest,
        GoogleOAuthStartResponse,
        GmailConnectRequest,
        GmailConnectResponse,
        GmailDisconnectResponse,
        SyncOutcomeDto,
        GmailWatchApiRequest,
        GmailWatchApiResponse,
        GmailPubSubMessageDto,
        GmailPubSubPushRequest,
        GmailPubSubAckResponse,
        ProviderDiscoverRequest,
        DiscoveredEndpointDto,
        ProviderDiscoveryDto
    ))
)]
pub struct ApiDoc;

/// Scoped OpenAPI 3.1.0 contract containing ONLY Corvus Agent Mail (`/v1/agent-mail/*`)
/// and Google A2A v1.0 (`/.well-known/agent-card.json`, `/a2a/*`) paths and schemas for
/// compact Code Mode / UTCP `OpenApiConverter` discovery (strictly excluding human-mail endpoints).
#[derive(OpenApi)]
#[openapi(
    info(
        title = "Corvus Agent Mail & A2A API",
        version = "0.1.4",
        description = "Scoped OpenAPI 3.1 contract for Corvus Agent Mail and Google A2A v1.0 interoperability (Code Mode / UTCP ready; strictly isolated from human email endpoints).",
        license(name = "MIT OR Apache-2.0")
    ),
    modifiers(&BearerSecurityAddon),
    tags(
        (name = "Agent Mail", description = "Isolated agent-to-agent mailboxes, channels, threads, and delivery receipts"),
        (name = "A2A", description = "Google Agent2Agent (A2A) v1.0 HTTP+JSON interoperability gateway")
    ),
    paths(
        crate::routes::agent_mail::enable_mailbox,
        crate::routes::agent_mail::list_mailboxes,
        crate::routes::agent_mail::get_mailbox,
        crate::routes::agent_mail::get_agent_mailbox_status,
        crate::routes::agent_mail::resume_mailbox,
        crate::routes::agent_mail::deactivate_mailbox,
        crate::routes::agent_mail::archive_mailbox,
        crate::routes::agent_mail::heartbeat_mailbox,
        crate::routes::agent_mail::poll_inbox,
        crate::routes::agent_mail::create_channel,
        crate::routes::agent_mail::list_channels,
        crate::routes::agent_mail::add_channel_member,
        crate::routes::agent_mail::remove_channel_member,
        crate::routes::agent_mail::send_message,
        crate::routes::agent_mail::read_thread,
        crate::routes::agent_mail::mark_delivery_read,
        crate::routes::agent_mail::ack_delivery,
        crate::routes::agent_mail::nack_delivery,
        crate::routes::agent_mail_stream::agent_mail_events_sse,
        crate::routes::a2a::outbound::discover_a2a_agent,
        crate::routes::a2a::outbound::send_outbound_a2a,
        crate::routes::a2a::card::hub_agent_card,
        crate::routes::a2a::card::agent_card,
        crate::routes::a2a::send_a2a_message,
        crate::routes::a2a::stream::stream_a2a_message,
        crate::routes::a2a::list_a2a_tasks,
        crate::routes::a2a::get_a2a_task,
        crate::routes::a2a::cancel_a2a_task,
        crate::routes::a2a::stream::subscribe_a2a_task
    ),
    components(schemas(
        ProblemDetails,
        EnableMailboxRequest,
        AgentMailboxDto,
        HeartbeatMailboxRequest,
        HeartbeatResultDto,
        AgentResumeDigestDto,
        CreateAgentChannelRequest,
        AddChannelMemberRequest,
        AgentChannelDto,
        AgentMessagePartDto,
        SenderContextSnapshotDto,
        SendAgentMessageRequest,
        AgentMessageDto,
        AgentDeliveryDto,
        SendAgentMessageResponseDto,
        AgentInboxItemDto,
        AgentThreadDetailDto,
        NackDeliveryRequest,
        A2aAgentInterfaceDto,
        A2aAgentExtensionDto,
        A2aAgentCapabilitiesDto,
        A2aSecuritySchemeDto,
        A2aAgentSkillDto,
        A2aAgentCardDto,
        A2aPartDto,
        A2aMessageDto,
        A2aSendMessageConfigurationDto,
        A2aSendMessageRequest,
        A2aTaskStatusDto,
        A2aArtifactDto,
        A2aTaskDto,
        A2aListTasksResponse,
        A2aTaskStatusUpdateEventDto,
        A2aStreamResponseDto,
        A2aDiscoverRequest,
        A2aOutboundSendRequest
    ))
)]
pub struct AgentMailApiDoc;

/// Builds the complete live OpenAPI 3.1.0 specification by merging [`AgentMailApiDoc`] into [`ApiDoc`].
#[must_use]
pub fn openapi_spec() -> utoipa::openapi::OpenApi {
    let mut doc = ApiDoc::openapi();
    doc.merge(AgentMailApiDoc::openapi());
    doc
}

/// Builds the scoped OpenAPI 3.1.0 specification containing strictly Agent Mail and A2A v1.0 routes.
#[must_use]
pub fn agent_mail_openapi_spec() -> utoipa::openapi::OpenApi {
    AgentMailApiDoc::openapi()
}

/// Returns pre-serialized JSON bytes for `/openapi.json`, computed once per process.
pub(crate) fn cached_openapi_json() -> Bytes {
    CACHED_OPENAPI_JSON
        .get_or_init(|| Bytes::from(serde_json::to_vec(&openapi_spec()).unwrap_or_default()))
        .clone()
}

/// Returns pre-serialized JSON bytes for `/v1/agent-mail/openapi.json`, computed once per process.
pub(crate) fn cached_agent_mail_openapi_json() -> Bytes {
    CACHED_AGENT_MAIL_OPENAPI_JSON
        .get_or_init(|| {
            Bytes::from(serde_json::to_vec(&agent_mail_openapi_spec()).unwrap_or_default())
        })
        .clone()
}

/// Serializes the live OpenAPI 3.1.0 specification into deterministic pretty-printed JSON
/// (trailing newline included) for zero-drift comparison with `openapi/openapi.v1.json`.
pub fn openapi_json_pretty() -> Result<String, serde_json::Error> {
    let mut rendered = serde_json::to_string_pretty(&openapi_spec())?;
    rendered.push('\n');
    Ok(rendered)
}
