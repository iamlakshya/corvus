//! Route composition wiring all v1 REST, SSE, and WebSocket endpoints onto an Axum [`Router`].

pub mod a2a;
pub mod accounts;
pub mod agent_mail;
pub mod agent_mail_stream;
pub mod bulk;
pub mod compose;
pub mod containers;
pub mod content;
pub mod drafts_send;
pub mod gmail;
pub mod mail;
pub mod providers;
pub mod search;
pub mod system;
mod url_policy;
pub mod webhooks_routes;
pub mod workflows;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::routing::{delete, get, patch, post, put};
use engine::MAX_DRAFT_ATTACHMENT_BYTES;

use crate::sse_ws::{events_cursor, events_sse, events_ws};
use crate::state::AppState;

/// Builds the complete v1 API router (without OpenAPI UI / middleware layers).
pub fn api_routes() -> Router<AppState> {
    Router::new()
        // Health, meta, agent discovery & live L1 policy
        .route("/healthz", get(system::healthz))
        .route("/readyz", get(system::readyz))
        .route("/llms.txt", get(system::llms_txt))
        .route("/v1/capabilities", get(system::get_capabilities))
        .route(
            "/v1/policy",
            get(system::get_policy).put(system::update_policy),
        )
        // Accounts, profiles & principals
        .route(
            "/v1/accounts",
            get(accounts::list_accounts).post(accounts::create_account),
        )
        .route(
            "/v1/accounts/{id}",
            get(accounts::get_account)
                .patch(accounts::update_account)
                .delete(accounts::delete_account),
        )
        .route(
            "/v1/accounts/{acc}/sync",
            get(accounts::get_sync_status).post(gmail::sync_account_mail),
        )
        // Provider autodiscovery, Google OAuth 2.0 & Gmail REST API v1
        .route(
            "/v1/providers/discover",
            post(providers::discover_mail_provider),
        )
        .route(
            "/v1/providers/google/oauth/start",
            post(gmail::google_oauth_start),
        )
        .route(
            "/v1/accounts/{acc}/gmail/connect",
            post(gmail::gmail_connect),
        )
        .route(
            "/v1/accounts/{acc}/gmail/disconnect",
            delete(gmail::gmail_disconnect),
        )
        .route("/v1/accounts/{acc}/gmail/watch", post(gmail::gmail_watch))
        .route(
            "/v1/accounts/{acc}/gmail/pubsub",
            post(gmail::gmail_pubsub_push),
        )
        .route(
            "/v1/profiles",
            get(accounts::list_profiles).post(accounts::create_profile),
        )
        .route(
            "/v1/principals",
            get(accounts::list_principals).post(accounts::create_principal),
        )
        .route(
            "/v1/principals/{id}/revoke",
            post(accounts::revoke_principal),
        )
        // Containers & labels
        .route(
            "/v1/accounts/{acc}/containers",
            get(containers::list_containers).post(containers::create_container),
        )
        .route(
            "/v1/accounts/{acc}/containers/{id}",
            patch(containers::update_container).delete(containers::delete_container),
        )
        .route(
            "/v1/accounts/{acc}/labels",
            get(containers::list_labels).post(containers::create_label),
        )
        .route(
            "/v1/accounts/{acc}/labels/{id}",
            patch(containers::update_label).delete(containers::delete_label),
        )
        // Threads, messages & triage
        .route("/v1/threads", get(mail::list_all_threads))
        .route("/v1/accounts/{acc}/threads", get(mail::list_threads))
        .route("/v1/accounts/{acc}/threads/{id}", get(mail::get_thread))
        .route(
            "/v1/accounts/{acc}/threads/{id}/context",
            get(mail::get_thread_context),
        )
        .route(
            "/v1/accounts/{acc}/threads/{id}/messages",
            get(content::get_thread_messages),
        )
        .route("/v1/accounts/{acc}/messages", get(mail::list_messages))
        .route("/v1/accounts/{acc}/messages/{id}", get(mail::get_message))
        .route(
            "/v1/accounts/{acc}/messages/{id}/content",
            get(content::get_message_content),
        )
        .route(
            "/v1/accounts/{acc}/messages/{id}/source",
            get(content::get_message_source),
        )
        .route(
            "/v1/accounts/{acc}/attachments/{id}",
            get(content::download_attachment),
        )
        .route("/v1/search", get(search::search_mail))
        .route(
            "/v1/saved-searches",
            get(search::list_saved_searches).post(search::create_saved_search),
        )
        .route(
            "/v1/saved-searches/{id}",
            delete(search::delete_saved_search),
        )
        .route(
            "/v1/saved-searches/{id}/results",
            get(search::run_saved_search),
        )
        .route("/v1/accounts/{acc}/messages/bulk", post(bulk::bulk_triage))
        .route(
            "/v1/accounts/{acc}/messages/{id}/read",
            post(mail::mark_message_read),
        )
        .route(
            "/v1/accounts/{acc}/messages/{id}/star",
            post(mail::star_message),
        )
        .route(
            "/v1/accounts/{acc}/messages/{id}/archive",
            post(mail::archive_message),
        )
        .route(
            "/v1/accounts/{acc}/messages/{id}/trash",
            post(mail::trash_message),
        )
        .route(
            "/v1/accounts/{acc}/messages/{id}/spam",
            post(mail::spam_message),
        )
        .route(
            "/v1/accounts/{acc}/messages/{id}/inbox",
            post(mail::move_message_to_inbox),
        )
        .route(
            "/v1/accounts/{acc}/messages/{id}/labels",
            post(mail::modify_message_labels),
        )
        .route(
            "/v1/accounts/{acc}/messages/{id}/containers",
            post(mail::modify_message_containers),
        )
        .route(
            "/v1/accounts/{acc}/messages/mark-all-read",
            post(mail::mark_all_read),
        )
        .route(
            "/v1/accounts/{acc}/messages/{id}/purge",
            delete(mail::purge_message),
        )
        // Drafts, preflight & outbound send
        .route(
            "/v1/accounts/{acc}/drafts",
            get(drafts_send::list_drafts).post(drafts_send::create_draft),
        )
        .route(
            "/v1/accounts/{acc}/drafts/{id}",
            get(drafts_send::get_draft)
                .patch(drafts_send::patch_draft)
                .delete(drafts_send::delete_draft),
        )
        .route(
            "/v1/accounts/{acc}/drafts/{id}/attachments",
            get(content::list_draft_attachments)
                .post(content::add_draft_attachment)
                .layer(DefaultBodyLimit::max(MAX_DRAFT_ATTACHMENT_BYTES)),
        )
        .route(
            "/v1/accounts/{acc}/drafts/{id}/attachments/{attachment_id}",
            delete(content::remove_draft_attachment),
        )
        .route(
            "/v1/accounts/{acc}/messages/preflight",
            post(drafts_send::preflight_message),
        )
        .route(
            "/v1/accounts/{acc}/messages/send",
            post(drafts_send::send_message),
        )
        .route(
            "/v1/accounts/{acc}/messages/{id}/reply",
            post(drafts_send::reply_to_message),
        )
        .route(
            "/v1/accounts/{acc}/drafts/{id}/send",
            post(drafts_send::send_draft),
        )
        .route(
            "/v1/accounts/{acc}/messages/{id}/draft",
            post(compose::create_draft_from_message),
        )
        .route(
            "/v1/accounts/{acc}/scheduled-sends",
            get(compose::list_scheduled_sends),
        )
        .route(
            "/v1/accounts/{acc}/scheduled-sends/{id}",
            delete(compose::cancel_scheduled_send),
        )
        // Compose settings & recipient suggestions
        .route("/v1/contacts/suggest", get(compose::suggest_contacts))
        .route(
            "/v1/accounts/{acc}/signatures",
            get(compose::list_signatures).post(compose::create_signature),
        )
        .route(
            "/v1/accounts/{acc}/signatures/{id}",
            put(compose::replace_signature).delete(compose::delete_signature),
        )
        .route(
            "/v1/accounts/{acc}/identities",
            get(compose::list_identities).post(compose::create_identity),
        )
        .route(
            "/v1/accounts/{acc}/identities/{id}",
            put(compose::replace_identity).delete(compose::delete_identity),
        )
        .route(
            "/v1/accounts/{acc}/templates",
            get(compose::list_templates).post(compose::create_template),
        )
        .route(
            "/v1/accounts/{acc}/templates/{id}",
            put(compose::replace_template).delete(compose::delete_template),
        )
        // Workflows, approvals & audit undo
        .route(
            "/v1/accounts/{acc}/threads/{id}/snooze",
            post(workflows::snooze_thread).delete(workflows::unsnooze_thread),
        )
        .route("/v1/accounts/{acc}/snoozes", get(workflows::list_snoozes))
        .route(
            "/v1/accounts/{acc}/reminders",
            get(workflows::list_reminders),
        )
        .route(
            "/v1/accounts/{acc}/messages/{id}/reminder",
            post(workflows::arm_reminder).delete(workflows::cancel_reminder),
        )
        .route(
            "/v1/accounts/{acc}/blocked-senders",
            get(workflows::list_blocked_senders).post(workflows::block_sender),
        )
        .route(
            "/v1/accounts/{acc}/blocked-senders/{address}",
            delete(workflows::unblock_sender),
        )
        .route("/v1/approvals", get(workflows::list_approvals))
        .route("/v1/approvals/{id}/approve", post(workflows::approve_send))
        .route("/v1/approvals/{id}/reject", post(workflows::reject_send))
        .route("/v1/audit", get(workflows::list_audit))
        .route("/v1/audit/undo", post(bulk::bulk_undo))
        .route("/v1/audit/{id}/undo", post(workflows::undo_audit))
        // Standard Webhooks v1 CRUD & rotation
        .route(
            "/v1/webhooks",
            get(webhooks_routes::list_webhooks).post(webhooks_routes::create_webhook),
        )
        .route(
            "/v1/webhooks/{id}",
            patch(webhooks_routes::patch_webhook).delete(webhooks_routes::delete_webhook),
        )
        .route(
            "/v1/webhooks/{id}/rotate-secret",
            post(webhooks_routes::rotate_webhook_secret),
        )
        // Real-time streams (SSE + WebSocket)
        .route("/v1/events/cursor", get(events_cursor))
        .route("/v1/events/stream", get(events_sse))
        .route("/v1/ws", get(events_ws))
        // Native Corvus Agent Mail REST API
        .route(
            "/v1/agent-mail/openapi.json",
            get(system::agent_mail_openapi_json),
        )
        .route(
            "/v1/agent-mail/mailboxes",
            get(agent_mail::list_mailboxes).post(agent_mail::enable_mailbox),
        )
        .route(
            "/v1/agent-mail/mailboxes/{id}",
            get(agent_mail::get_mailbox),
        )
        .route(
            "/v1/agent-mail/mailboxes/{id}/status",
            get(agent_mail::get_agent_mailbox_status),
        )
        .route(
            "/v1/agent-mail/mailboxes/{id}/resume",
            post(agent_mail::resume_mailbox),
        )
        .route(
            "/v1/agent-mail/mailboxes/{id}/deactivate",
            post(agent_mail::deactivate_mailbox),
        )
        .route(
            "/v1/agent-mail/mailboxes/{id}/archive",
            post(agent_mail::archive_mailbox),
        )
        .route(
            "/v1/agent-mail/mailboxes/{id}/heartbeat",
            post(agent_mail::heartbeat_mailbox),
        )
        .route(
            "/v1/agent-mail/mailboxes/{id}/inbox",
            get(agent_mail::poll_inbox),
        )
        .route(
            "/v1/agent-mail/channels",
            get(agent_mail::list_channels).post(agent_mail::create_channel),
        )
        .route(
            "/v1/agent-mail/channels/{id}/members",
            post(agent_mail::add_channel_member),
        )
        .route(
            "/v1/agent-mail/channels/{id}/members/{mailbox_id}",
            delete(agent_mail::remove_channel_member),
        )
        .route("/v1/agent-mail/messages", post(agent_mail::send_message))
        .route("/v1/agent-mail/threads/{id}", get(agent_mail::read_thread))
        .route(
            "/v1/agent-mail/deliveries/{id}/read",
            post(agent_mail::mark_delivery_read),
        )
        .route(
            "/v1/agent-mail/deliveries/{id}/ack",
            post(agent_mail::ack_delivery),
        )
        .route(
            "/v1/agent-mail/deliveries/{id}/nack",
            post(agent_mail::nack_delivery),
        )
        .route(
            "/v1/agent-mail/events/stream",
            get(agent_mail_stream::agent_mail_events_sse),
        )
        .route(
            "/v1/agent-mail/a2a/discover",
            post(a2a::outbound::discover_a2a_agent),
        )
        .route(
            "/v1/agent-mail/a2a/send",
            post(a2a::outbound::send_outbound_a2a),
        )
        // Google A2A v1.0 Interoperability Gateway
        .route("/.well-known/agent-card.json", get(a2a::hub_agent_card))
        .route(
            "/a2a/agents/{handle}/.well-known/agent-card.json",
            get(a2a::agent_card),
        )
        .route(
            "/a2a/agents/{handle}/message:send",
            post(a2a::send_a2a_message),
        )
        .route(
            "/a2a/agents/{handle}/message:stream",
            post(a2a::stream::stream_a2a_message),
        )
        .route("/a2a/agents/{handle}/tasks", get(a2a::list_a2a_tasks))
        .route(
            "/a2a/agents/{handle}/tasks/{task_id}",
            get(a2a::get_a2a_task).post(a2a::stream::dispatch_a2a_task_action),
        )
}
