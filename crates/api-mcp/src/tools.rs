//! Dynamic permission-filtered MCP tool catalog and execution handlers over [`ScopedWorkspace`].
//!
//! Every tool advertised by `tools/list` is dynamically gated by the caller's
//! resolved [`core_model::EffectivePermissions`] and [`SendMode`], and every tool returning
//! untrusted email, Agent Mail, or external A2A data wraps it in per-response CSPRNG
//! spotlighting delimiters.

use core_model::{
    AccountId, ActorKind, ApprovalId, ApprovalStatus, CorvusError, EmailAddress, MessageId,
    PermissionSet, SendMode, ThreadId,
};
use engine::{
    DraftInput, ScopedWorkspace, SearchMode, SearchRequest, SendMailRequest, SendOptions,
};
use rmcp::ErrorData as McpError;
use rmcp::model::{CallToolResult, ContentBlock, JsonObject, Tool};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use storage_core::ThreadListFilter;

use crate::agent_tools::{allows_agent_tool, invoke_agent_tool};
use crate::schemas::all_tool_definitions;
use crate::spotlighting::{ResponseSpotlighter, SpotlightingMetadata};

/// Canonical MCP tool names exposed by Corvus.
pub const TOOL_WORKSPACE_CAPABILITIES: &str = "workspace_capabilities";
pub const TOOL_MAIL_LIST_THREADS: &str = "mail_list_threads";
pub const TOOL_MAIL_READ_THREAD_CONTEXT: &str = "mail_read_thread_context";
pub const TOOL_MAIL_SEARCH: &str = "mail_search";
pub const TOOL_MAIL_DRAFT_CREATE: &str = "mail_draft_create";
pub const TOOL_MAIL_TRIAGE: &str = "mail_triage";
pub const TOOL_MAIL_SEND: &str = "mail_send";
pub const TOOL_APPROVALS_LIST: &str = "approvals_list";
pub const TOOL_APPROVALS_DECIDE: &str = "approvals_decide";

/// Aggregated effective capability summary split strictly between workspace-plane
/// permissions (`L1 Instance ∩ L4 Principal`, used for Agent Mail and outbound A2A tools)
/// and human-plane permissions (four-layer union across visible connected accounts).
#[derive(Debug, Clone, Copy)]
pub struct CallerEffectiveSummary {
    pub workspace_permissions: PermissionSet,
    pub account_union_permissions: PermissionSet,
    pub actor_kind: ActorKind,
    pub send_mode: SendMode,
}

impl CallerEffectiveSummary {
    /// Resolves the caller's workspace permissions (`L1 ∩ L4`) and, only when permitted
    /// on the human plane (`HUMAN_PLANE_ALL | ADMIN`), its effective permission union
    /// across all visible connected accounts.
    pub async fn resolve(workspace: &ScopedWorkspace) -> Result<Self, CorvusError> {
        let principal = workspace.principal();
        let workspace_permissions = workspace
            .engine()
            .instance_policy()
            .resolve()
            .intersection(principal.policy.resolve());

        // P1-13: Check HUMAN_PLANE_ALL | ADMIN (not only HUMAN_PLANE_READ | ADMIN) so custom
        // write-only human principals (e.g. MAIL_SEND or MAIL_DRAFT_OWN without MAIL_READ)
        // still resolve their four-layer account permissions.
        let has_human_plane_access =
            workspace_permissions.intersects(PermissionSet::HUMAN_PLANE_ALL | PermissionSet::ADMIN);

        let all_accounts = if has_human_plane_access {
            workspace
                .engine()
                .storage()
                .accounts
                .list_accounts(None)
                .await
                .map_err(|err| CorvusError::Internal {
                    detail: err.to_string(),
                })?
        } else {
            Vec::new()
        };
        let visible_accounts: Vec<_> = all_accounts
            .iter()
            .filter(|acc| principal.scope.is_account_visible(acc.id))
            .collect();

        let account_union_permissions = if !has_human_plane_access {
            PermissionSet::empty()
        } else if visible_accounts.is_empty() {
            // Only fall back to `L1 ∩ L4` when the instance genuinely has zero accounts
            // enrolled AND the principal is not restricted to a disallowed/empty scope.
            if !all_accounts.is_empty() || principal.scope.allowed_accounts.is_some() {
                PermissionSet::empty()
            } else {
                workspace_permissions
            }
        } else {
            let mut acc_union = PermissionSet::empty();
            for acc in visible_accounts {
                if let Ok((_, eff)) = workspace.resolve_account_permissions(acc.id).await {
                    acc_union |= eff.bits();
                }
            }
            acc_union
        };

        Ok(Self {
            workspace_permissions,
            account_union_permissions,
            actor_kind: principal.actor_kind,
            send_mode: principal.send_mode,
        })
    }

    /// Returns `true` iff `tool_name` is permitted to be advertised and invoked by this caller.
    #[must_use]
    pub fn allows_tool(&self, tool_name: &str) -> bool {
        let acct = self.account_union_permissions;
        match tool_name {
            TOOL_WORKSPACE_CAPABILITIES => true,
            TOOL_MAIL_LIST_THREADS | TOOL_MAIL_READ_THREAD_CONTEXT | TOOL_MAIL_SEARCH => {
                acct.contains(PermissionSet::MAIL_READ)
            }
            TOOL_MAIL_DRAFT_CREATE => {
                acct.contains(PermissionSet::MAIL_DRAFT_OWN)
                    || acct.contains(PermissionSet::MAIL_DRAFT_ANY)
            }
            TOOL_MAIL_TRIAGE => acct.intersects(PermissionSet::MAIL_TRIAGE),
            TOOL_MAIL_SEND => {
                acct.contains(PermissionSet::MAIL_SEND) && self.send_mode != SendMode::Disabled
            }
            TOOL_APPROVALS_LIST => {
                let has_human_cap =
                    acct.intersects(PermissionSet::HUMAN_PLANE_READ | PermissionSet::ADMIN);
                (self.actor_kind == ActorKind::Human && has_human_cap)
                    || acct.contains(PermissionSet::ADMIN)
                    || (self.send_mode == SendMode::ApprovalQueue
                        && acct.contains(PermissionSet::MAIL_SEND))
            }
            TOOL_APPROVALS_DECIDE => {
                let is_reviewer =
                    self.actor_kind == ActorKind::Human || acct.contains(PermissionSet::ADMIN);
                let has_cap =
                    acct.contains(PermissionSet::MAIL_SEND) || acct.contains(PermissionSet::ADMIN);
                is_reviewer && has_cap
            }
            other => allows_agent_tool(self.workspace_permissions, other),
        }
    }
}

/// Dynamically computes the list of MCP [`Tool`] definitions visible to `workspace`.
pub async fn list_permitted_tools(workspace: &ScopedWorkspace) -> Result<Vec<Tool>, CorvusError> {
    let summary = CallerEffectiveSummary::resolve(workspace).await?;
    Ok(permitted_tool_definitions(&summary))
}

fn permitted_tool_definitions(summary: &CallerEffectiveSummary) -> Vec<Tool> {
    all_tool_definitions()
        .into_iter()
        .filter(|tool| summary.allows_tool(tool.name.as_ref()))
        .collect()
}

/// Executes a named MCP tool after verifying dynamic permission visibility and
/// enforcing all `ScopedWorkspace` & `GuardrailGate` invariants.
pub async fn invoke_tool(
    workspace: &ScopedWorkspace,
    tool_name: &str,
    arguments: Option<JsonObject>,
) -> Result<CallToolResult, McpError> {
    let summary = CallerEffectiveSummary::resolve(workspace)
        .await
        .map_err(corvus_err_to_mcp)?;
    if !summary.allows_tool(tool_name) {
        return Err(McpError::invalid_request(
            format!("tool '{tool_name}' is not permitted for this principal"),
            Some(json!({
                "code": "policy.tool_not_permitted",
                "status": 403,
            })),
        ));
    }

    let args_value = Value::Object(arguments.unwrap_or_default());

    match tool_name {
        TOOL_WORKSPACE_CAPABILITIES => handle_workspace_capabilities(workspace, &summary).await,
        TOOL_MAIL_LIST_THREADS => handle_mail_list_threads(workspace, args_value).await,
        TOOL_MAIL_READ_THREAD_CONTEXT => {
            handle_mail_read_thread_context(workspace, args_value).await
        }
        TOOL_MAIL_SEARCH => handle_mail_search(workspace, args_value).await,
        TOOL_MAIL_DRAFT_CREATE => handle_mail_draft_create(workspace, args_value).await,
        TOOL_MAIL_TRIAGE => handle_mail_triage(workspace, args_value).await,
        TOOL_MAIL_SEND => handle_mail_send(workspace, args_value).await,
        TOOL_APPROVALS_LIST => handle_approvals_list(workspace, args_value).await,
        TOOL_APPROVALS_DECIDE => handle_approvals_decide(workspace, args_value).await,
        other if allows_agent_tool(summary.workspace_permissions, other) => {
            invoke_agent_tool(workspace, other, args_value).await
        }
        other => Err(McpError::invalid_params(
            format!("unknown MCP tool '{other}'"),
            None,
        )),
    }
}

async fn handle_workspace_capabilities(
    workspace: &ScopedWorkspace,
    summary: &CallerEffectiveSummary,
) -> Result<CallToolResult, McpError> {
    let principal = workspace.principal();
    let has_human_plane_access = summary
        .workspace_permissions
        .intersects(PermissionSet::HUMAN_PLANE_READ | PermissionSet::ADMIN);

    let mut account_caps = Vec::new();
    if has_human_plane_access {
        let accounts = workspace
            .accounts()
            .list_accounts(None)
            .await
            .map_err(corvus_err_to_mcp)?;
        account_caps.reserve(accounts.len());
        for acc in accounts {
            let cap = workspace
                .effective_capabilities(acc.id)
                .await
                .map_err(corvus_err_to_mcp)?;
            account_caps.push(cap);
        }
    }

    let permitted_tools: Vec<String> = permitted_tool_definitions(summary)
        .into_iter()
        .map(|t| t.name.into_owned())
        .collect();
    let workspace_capabilities: Vec<&'static str> =
        summary.workspace_permissions.capability_names();

    json_tool_result(&json!({
        "principal_id": principal.id,
        "principal_name": principal.name,
        "actor_kind": principal.actor_kind,
        "send_mode": principal.send_mode,
        "content_framing": principal.content_framing,
        "workspace_capabilities": workspace_capabilities,
        "permitted_tools": permitted_tools,
        "accounts": account_caps,
    }))
}

#[derive(Debug, Deserialize)]
struct ListThreadsArgs {
    account_id: String,
    #[serde(default)]
    unread_only: bool,
    #[serde(default = "default_limit")]
    limit: u32,
}

const fn default_limit() -> u32 {
    25
}

async fn handle_mail_list_threads(
    workspace: &ScopedWorkspace,
    args: Value,
) -> Result<CallToolResult, McpError> {
    let req: ListThreadsArgs = parse_args(args)?;
    let account_id: AccountId = parse_prefixed_id("account_id", &req.account_id)?;
    let mail = workspace
        .mail(account_id)
        .await
        .map_err(corvus_err_to_mcp)?;

    let page = mail
        .list_threads(ThreadListFilter {
            account_ids: vec![account_id],
            unread_only: req.unread_only,
            limit: req.limit.clamp(1, 100),
            ..ThreadListFilter::default()
        })
        .await
        .map_err(corvus_err_to_mcp)?;

    let mut spotlight = ResponseSpotlighter::new();
    let threads: Vec<Value> = page
        .items
        .into_iter()
        .map(|t| {
            json!({
                "thread_id": t.id,
                "account_id": t.account_id,
                "subject": spotlight.wrap_opt(t.subject.as_deref()),
                "snippet": spotlight.wrap_opt(t.snippet.as_deref()),
                "participants": spotlight_addresses(&mut spotlight, &t.participants),
                "message_count": t.message_count,
                "unread_count": t.unread_count,
                "has_attachments": t.has_attachments,
                "last_message_at": t.last_message_at,
            })
        })
        .collect();

    spotlighted_tool_result(
        json!({
            "account_id": account_id,
            "threads": threads,
            "total": page.total_estimate,
        }),
        spotlight.metadata(),
    )
}

#[derive(Debug, Deserialize)]
struct ReadThreadContextArgs {
    account_id: String,
    thread_id: String,
}

async fn handle_mail_read_thread_context(
    workspace: &ScopedWorkspace,
    args: Value,
) -> Result<CallToolResult, McpError> {
    let req: ReadThreadContextArgs = parse_args(args)?;
    let account_id: AccountId = parse_prefixed_id("account_id", &req.account_id)?;
    let thread_id: ThreadId = parse_prefixed_id("thread_id", &req.thread_id)?;

    let mail = workspace
        .mail(account_id)
        .await
        .map_err(corvus_err_to_mcp)?;
    let ctx = mail
        .build_thread_context(thread_id)
        .await
        .map_err(corvus_err_to_mcp)?;

    let mut spotlight = ResponseSpotlighter::new();
    let subject = spotlight.wrap_opt(ctx.subject.as_deref());
    let turns: Vec<Value> = ctx
        .turns
        .into_iter()
        .map(|turn| {
            let attachments: Vec<Value> = turn
                .attachments
                .into_iter()
                .map(|att| {
                    json!({
                        "attachment_id": att.id,
                        "filename": spotlight.wrap_opt(att.filename.as_deref()),
                        "mime_type": att.mime_type,
                        "size_bytes": att.size_bytes,
                    })
                })
                .collect();
            json!({
                "message_id": turn.message_id,
                "from": spotlight_addresses(&mut spotlight, &turn.from),
                "to": spotlight_addresses(&mut spotlight, &turn.to),
                "cc": spotlight_addresses(&mut spotlight, &turn.cc),
                "sent_at": turn.sent_at,
                "received_at": turn.received_at,
                "keywords": turn.keywords,
                "body_markdown": spotlight.wrap(&turn.latest_markdown),
                "attachments": attachments,
            })
        })
        .collect();

    spotlighted_tool_result(
        json!({
            "thread_id": ctx.thread_id,
            "account_id": ctx.account_id,
            "subject": subject,
            "participants": spotlight_addresses(&mut spotlight, &ctx.participants),
            "message_count": ctx.message_count,
            "unread_count": ctx.unread_count,
            "latest_verification_code": ctx.latest_verification_code,
            "turns": turns,
        }),
        spotlight.metadata(),
    )
}

#[derive(Debug, Deserialize)]
struct MailSearchArgs {
    query: String,
    #[serde(default)]
    account_ids: Vec<String>,
    #[serde(default)]
    mode: Option<SearchMode>,
    #[serde(default = "default_limit")]
    limit: u32,
}

async fn handle_mail_search(
    workspace: &ScopedWorkspace,
    args: Value,
) -> Result<CallToolResult, McpError> {
    let req: MailSearchArgs = parse_args(args)?;
    let mut account_ids = Vec::with_capacity(req.account_ids.len());
    for raw in &req.account_ids {
        account_ids.push(parse_prefixed_id("account_ids", raw)?);
    }

    let search_resp = workspace
        .search()
        .search(SearchRequest {
            query: req.query,
            mode: req.mode.unwrap_or(SearchMode::Hybrid),
            account_ids,
            limit: req.limit.clamp(1, 100),
            ..SearchRequest::default()
        })
        .await
        .map_err(corvus_err_to_mcp)?;

    let mut spotlight = ResponseSpotlighter::new();
    let hits: Vec<Value> = search_resp
        .hits
        .into_iter()
        .map(|h| {
            json!({
                "message_id": h.message_id,
                "account_id": h.account_id,
                "thread_id": h.thread_id,
                "subject": spotlight.wrap_opt(h.subject.as_deref()),
                "snippet": spotlight.wrap(&h.snippet),
                "from": spotlight_addresses(&mut spotlight, &h.from),
                "received_at": h.received_at,
                "score": h.score,
            })
        })
        .collect();

    spotlighted_tool_result(
        json!({
            "mode_executed": search_resp.mode_executed,
            "degraded_to_lexical": search_resp.degraded_to_lexical,
            "has_more": search_resp.has_more,
            "hits": hits,
        }),
        spotlight.metadata(),
    )
}

#[derive(Debug, Deserialize)]
struct DraftCreateArgs {
    account_id: String,
    #[serde(default)]
    to: Vec<String>,
    #[serde(default)]
    cc: Vec<String>,
    subject: String,
    body_markdown: String,
    #[serde(default)]
    thread_id: Option<String>,
    #[serde(default)]
    in_reply_to_message_id: Option<String>,
}

async fn handle_mail_draft_create(
    workspace: &ScopedWorkspace,
    args: Value,
) -> Result<CallToolResult, McpError> {
    let req: DraftCreateArgs = parse_args(args)?;
    let account_id: AccountId = parse_prefixed_id("account_id", &req.account_id)?;
    let thread_id = req
        .thread_id
        .as_deref()
        .map(|s| parse_prefixed_id("thread_id", s))
        .transpose()?;
    let in_reply_to_message_id = req
        .in_reply_to_message_id
        .as_deref()
        .map(|s| parse_prefixed_id("in_reply_to_message_id", s))
        .transpose()?;

    let mail = workspace
        .mail(account_id)
        .await
        .map_err(corvus_err_to_mcp)?;
    let draft = mail
        .create_draft(DraftInput {
            thread_id,
            in_reply_to_message_id,
            to: req.to.into_iter().map(EmailAddress::new).collect(),
            cc: req.cc.into_iter().map(EmailAddress::new).collect(),
            subject: req.subject,
            body_markdown: req.body_markdown,
            ..DraftInput::default()
        })
        .await
        .map_err(corvus_err_to_mcp)?;

    json_tool_result(&draft)
}

#[derive(Debug, Deserialize)]
struct MailTriageArgs {
    account_id: String,
    message_id: String,
    action: String,
}

async fn handle_mail_triage(
    workspace: &ScopedWorkspace,
    args: Value,
) -> Result<CallToolResult, McpError> {
    let req: MailTriageArgs = parse_args(args)?;
    let account_id: AccountId = parse_prefixed_id("account_id", &req.account_id)?;
    let message_id: MessageId = parse_prefixed_id("message_id", &req.message_id)?;
    let mail = workspace
        .mail(account_id)
        .await
        .map_err(corvus_err_to_mcp)?;

    let receipt = match req.action.trim().to_ascii_lowercase().as_str() {
        "mark_read" => mail.mark_read(message_id, true).await,
        "mark_unread" => mail.mark_read(message_id, false).await,
        "star" => mail.star(message_id, true).await,
        "unstar" => mail.star(message_id, false).await,
        "archive" => mail.archive(message_id).await,
        "trash" => mail.trash(message_id).await,
        "mark_spam" => mail.mark_spam(message_id).await,
        other => {
            return Err(McpError::invalid_params(
                format!(
                    "unsupported triage action '{other}'; expected mark_read, mark_unread, star, unstar, archive, trash, or mark_spam"
                ),
                None,
            ));
        }
    }
    .map_err(corvus_err_to_mcp)?;

    json_tool_result(&receipt)
}

#[derive(Debug, Deserialize)]
struct MailSendArgs {
    account_id: String,
    to: Vec<String>,
    #[serde(default)]
    cc: Vec<String>,
    subject: String,
    body_markdown: String,
    #[serde(default)]
    idempotency_key: Option<String>,
}

async fn handle_mail_send(
    workspace: &ScopedWorkspace,
    args: Value,
) -> Result<CallToolResult, McpError> {
    let req: MailSendArgs = parse_args(args)?;
    let account_id: AccountId = parse_prefixed_id("account_id", &req.account_id)?;
    let mail = workspace
        .mail(account_id)
        .await
        .map_err(corvus_err_to_mcp)?;

    let outcome = mail
        .send_message(SendMailRequest {
            to: req.to.into_iter().map(EmailAddress::new).collect(),
            cc: req.cc.into_iter().map(EmailAddress::new).collect(),
            subject: req.subject,
            body_markdown: req.body_markdown,
            options: SendOptions {
                idempotency_key: req.idempotency_key,
                ..SendOptions::default()
            },
            ..SendMailRequest::default()
        })
        .await
        .map_err(corvus_err_to_mcp)?;

    match outcome {
        engine::SendMailOutcome::ApprovalRequired(approval) => json_tool_result(&json!({
            "outcome": "approval_required",
            "approval": approval,
        })),
        other => json_tool_result(&json!({
            "outcome": "dispatched_or_scheduled",
            "result": other,
        })),
    }
}

#[derive(Debug, Deserialize)]
struct ApprovalsListArgs {
    #[serde(default)]
    status: Option<ApprovalStatus>,
    #[serde(default)]
    account_id: Option<String>,
    #[serde(default = "default_limit")]
    limit: u32,
}

async fn handle_approvals_list(
    workspace: &ScopedWorkspace,
    args: Value,
) -> Result<CallToolResult, McpError> {
    let req: ApprovalsListArgs = parse_args(args)?;
    let account_id = req
        .account_id
        .as_deref()
        .map(|s| parse_prefixed_id("account_id", s))
        .transpose()?;

    let page = workspace
        .approvals()
        .list_approvals(req.status, account_id, req.limit.clamp(1, 100), None)
        .await
        .map_err(corvus_err_to_mcp)?;

    let mut spotlight = ResponseSpotlighter::new();
    let approvals: Vec<Value> = page
        .items
        .into_iter()
        .map(|a| {
            json!({
                "approval_id": a.id,
                "account_id": a.account_id,
                "requested_by": a.requested_by,
                "recipients": a.recipients,
                "subject": spotlight.wrap(&a.subject),
                "status": a.status,
                "created_at": a.created_at,
                "expires_at": a.expires_at,
            })
        })
        .collect();

    spotlighted_tool_result(
        json!({
            "approvals": approvals,
            "total": page.total_estimate,
        }),
        spotlight.metadata(),
    )
}

#[derive(Debug, Deserialize)]
struct ApprovalsDecideArgs {
    approval_id: String,
    decision: String,
    #[serde(default)]
    review_note: Option<String>,
}

async fn handle_approvals_decide(
    workspace: &ScopedWorkspace,
    args: Value,
) -> Result<CallToolResult, McpError> {
    let req: ApprovalsDecideArgs = parse_args(args)?;
    let approval_id: ApprovalId = parse_prefixed_id("approval_id", &req.approval_id)?;

    match req.decision.trim().to_ascii_lowercase().as_str() {
        "approve" => {
            let outcome = workspace
                .approvals()
                .approve_send(approval_id, req.review_note.as_deref())
                .await
                .map_err(corvus_err_to_mcp)?;
            json_tool_result(&outcome)
        }
        "reject" => {
            let rejected = workspace
                .approvals()
                .reject_send(approval_id, req.review_note.as_deref())
                .await
                .map_err(corvus_err_to_mcp)?;
            json_tool_result(&rejected)
        }
        other => Err(McpError::invalid_params(
            format!("invalid decision '{other}'; expected 'approve' or 'reject'"),
            None,
        )),
    }
}

pub(crate) fn parse_args<T: for<'de> Deserialize<'de>>(value: Value) -> Result<T, McpError> {
    serde_json::from_value(value)
        .map_err(|err| McpError::invalid_params(format!("invalid tool arguments: {err}"), None))
}

pub(crate) fn parse_prefixed_id<T>(field: &str, raw: &str) -> Result<T, McpError>
where
    T: std::str::FromStr,
    T::Err: std::fmt::Display,
{
    raw.trim()
        .parse::<T>()
        .map_err(|err| McpError::invalid_params(format!("invalid {field} '{raw}': {err}"), None))
}

fn spotlight_addresses(spotlight: &mut ResponseSpotlighter, addrs: &[EmailAddress]) -> Vec<Value> {
    addrs
        .iter()
        .map(|a| {
            json!({
                "name": spotlight.wrap_opt(a.name.as_deref()),
                "address": a.address,
            })
        })
        .collect()
}

pub(crate) fn corvus_err_to_mcp(err: CorvusError) -> McpError {
    let problem = err.to_problem_detail();
    let message = format!("{}: {}", problem.code, problem.detail);
    let data = Some(json!({ "code": problem.code, "status": problem.status }));
    match problem.status {
        400 | 404 | 422 => McpError::invalid_params(message, data),
        401 | 403 | 409 | 410 => McpError::invalid_request(message, data),
        _ => McpError::internal_error(message, data),
    }
}

pub(crate) fn json_tool_result<T: Serialize>(payload: &T) -> Result<CallToolResult, McpError> {
    let val = serde_json::to_value(payload)
        .map_err(|err| McpError::internal_error(format!("JSON encode failed: {err}"), None))?;
    let text = serde_json::to_string_pretty(&val)
        .map_err(|err| McpError::internal_error(format!("JSON format failed: {err}"), None))?;
    let mut res = CallToolResult::success(vec![ContentBlock::text(text)]);
    res.structured_content = Some(val);
    Ok(res)
}

pub(crate) fn spotlighted_tool_result(
    data: Value,
    spotlighting: SpotlightingMetadata,
) -> Result<CallToolResult, McpError> {
    let envelope = json!({
        "spotlighting": spotlighting,
        "data": data,
    });
    json_tool_result(&envelope)
}
