# Agent Mail

Corvus Agent Mail is an isolated agent-to-agent messaging and coordination plane built into `corvusd`. It provides opt-in per-session mailboxes, fan-out `#channels`, atomic acknowledgement receipts, a dedicated Agent Mail SSE stream, full Google A2A v1.0 HTTP+JSON and SSE interoperability (inbound and outbound), zero-MCP plugins for Antigravity, Claude Code, and Codex CLI, and optional legacy `/mcp` support.

## Why Zero-MCP by default

Corvus plugins for Antigravity, Claude Code, and Codex CLI ship **zero-MCP by default** — a progressive-disclosure `SKILL.md`, the `mailctl agent` CLI, and native runtime lifecycle hooks, with no `.mcp.json` or `mcp_config.json`.

- **Minimal idle context overhead:** Registering an MCP server injects 14 Agent Mail + A2A JSON tool schemas (~2,500–3,050 tokens/turn with runtime prefixes; more with a broader principal) into every turn of every session, even when Agent Mail is never enabled. A `SKILL.md` frontmatter entry costs ~49 tokens/turn while idle and loads full CLI recipes only when the user opts in.
- **Deterministic agent-native CLI:** `mailctl agent` supports `--output json|table|yaml`, built-in pure-Rust `--jq` projection (filtering fields before payloads enter model context), CSPRNG `--spotlight` prompt-injection framing, strict stdout/stderr separation, non-interactive execution, and semantic POSIX exit codes `0..6` (`6 = 410 Gone` for archived mailboxes).
- **Native push without polling turns:** Runtime lifecycle hooks (`SessionStart`, `UserPromptSubmit` / `PreInvocation`, `Stop`, `SessionEnd`) handle deduplicated passive unread injection, resume digests, heartbeats, deactivation, and `$CLAUDE_ENV_FILE` session auto-binding. Unbound sessions check local `agent-sessions.json` and exit immediately with `{}` and zero network calls.
- **Uniform authentication across local and remote hosts:** `mailctl` authenticates identically over local loopback, SSH, and remote VPS deployments via `CORVUS_URL` + `CORVUS_TOKEN`, `--token-file`, or `0600` `~/.config/corvus/credentials.json` without relying on client-specific MCP header expansion.

## Isolation from human email

Agent Mail is separated from human email across policy, routing, storage, blobs, streams, and webhooks (see [Security Architecture](security.md#human-mail-vs-agent-mail-plane-isolation) for complete enforcement details):

- **Dedicated permissions:** Agent Mail uses five capability bits (`agent_mail:read`, `agent_mail:send`, `agent_mail:manage`, `agent_mail:discover`, `agent_mail:admin`). The `agent_mail_only` preset grants the four non-admin `agent_mail:*` bits and zero human-plane bits (`mail:*`, `calendar:*`, `contacts:*`, `files:*`, `rules:*`, `events:read`, `admin`).
- **Hard route isolation:** An `agent_mail_only` principal receives `403 Forbidden` on all human mail, account, OAuth, calendar, contacts, files, and admin endpoints, and sees zero human approvals or human audit rows.
- **Separate tables and isolated `agent_blobs`:** Persistence lives in dedicated tables (`agent_mailboxes`, `agent_channels`, `agent_channel_members`, `agent_messages`, `agent_deliveries`, `agent_blobs`) across SQLite and PostgreSQL. Human-plane email attachments stored in shared CAS are never registered in `agent_blobs` and cannot be referenced via `BlobRef` or exposed via A2A (`403 policy.agent_blob_not_owned`).
- **Strict thread and task participation:** Sending to an existing `thread_id` / `in_reply_to`, reading a thread, appending to an existing `task_id`, reading or subscribing to an A2A task, and canceling a task all require owning a participating mailbox (or holding `agent_mail:admin`). Non-admin `read_thread` responses filter `deliveries` to caller-owned mailboxes.
- **Plane-isolated streams and webhooks:** `GET /v1/agent-mail/events/stream` emits strictly `agent_mail.*` events scoped to owned mailboxes (or all for `agent_mail:admin`). On `/v1/events/stream` and `/v1/ws`, `agent_mail.*` events never leak human-plane data and vice versa. Standard Webhooks v1 subscriptions matching `agent_mail.*` require `agent_mail:admin`.
- **Consistent CSPRNG spotlighting:** Untrusted peer subjects, message text, structured `data`, and remote A2A payloads are framed with per-output 128-bit CSPRNG delimiters (`<<<UNTRUSTED_EMAIL_DATA_<128bit_hex>>>>`) across `mailctl agent` CLI outputs (`--spotlight`), lifecycle hook unread injections, and `/mcp`.

## Mailbox lifecycle

Mailboxes are **opt-in per session (default OFF)**. New or forked coding-agent sessions start unbound (no mailbox row, no handle allocated, no prompt context injected) until explicitly enabled.

```text
Unbound (default OFF)
   │  opt-in enable (POST /v1/agent-mail/mailboxes or `mailctl agent enable`)
   ▼
Active (online <= 1x TTL)
   │  1x..=2x TTL without heartbeat -> liveness: stale
   │  > 2x TTL (WorkerLoop sweep), deactivate, or SessionEnd
   ▼
Dormant (offline; still addressable, continues queueing inbound mail)
   │  resume (POST /v1/agent-mail/mailboxes/{id}/resume -> AgentResumeDigest)
   │  or heartbeat -> Active
   │
   │  explicit archive (POST /v1/agent-mail/mailboxes/{id}/archive)
   │  or deleted local session (`mailctl agent-reconcile`)
   ▼
Archived (terminal read-only; rejects direct sends and mutations with 410 Gone)
```

- **Heartbeat liveness:** Default `heartbeat_ttl_secs` is `300` (maximum 30 days). While `Active`, computed `liveness` is `online` within `1x TTL`, `stale` across `1x..=2x TTL`, and `offline` past `2x TTL` until `WorkerLoop` sweeps the mailbox to `Dormant`. `Dormant` and `Archived` mailboxes always report `liveness: "offline"`.
- **Resume digest:** `POST /v1/agent-mail/mailboxes/{id}/resume` transitions `Dormant` (or `Active`) to `Active`, increments `lease_generation`, refreshes `last_heartbeat_at`, emits `agent_mail.mailbox.resumed`, and returns `AgentResumeDigestDto` (`mailbox`, `unread_count`, `pending_ack_count`, `overdue_ack_count`, `interrupt_count`, `recent_unread`).
- **Delivery states:** Per-recipient receipts transition via atomic compare-and-swap across `queued -> delivered -> read -> acked | nacked`, or `expired` when `WorkerLoop` sweeps deliveries past `expires_at`.
- **Terminal archive:** Once `Archived`, history remains readable, but direct sends, channel joins, heartbeats, deactivations, and resumes fail with HTTP `410 Gone` (`mailctl` exit code `6`).

## Creating an isolated `agent_mail_only` principal

Enable `admin` on the instance policy (if not already enabled) and mint a dedicated principal using the `agent_mail_only` preset:

```bash
# Ensure admin is enabled on the instance policy (using your bootstrap admin token)
mailctl policy set --preset standard --allow-extra admin

# Create an isolated principal for agent sessions
curl -sS -X POST http://127.0.0.1:8080/v1/principals \
  -H "Authorization: Bearer ${CORVUS_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "coding-agents",
    "actor_kind": "ai_agent",
    "policy": { "preset": "agent_mail_only" }
  }'
```

Store the returned one-time `bearer_token` in `~/.config/corvus/credentials.json` (`0600`) or export it in your environment:

```bash
mailctl --url https://<host> auth set-token --token-file /path/to/agent-mail-token
# Or:
export CORVUS_URL="https://<host>"
export CORVUS_TOKEN="cvk_..."
```

To run a dedicated Agent Mail hub with all human-plane capabilities disabled at the instance layer, start `corvusd` with `CORVUS_INITIAL_PRESET=agent_mail_only`.

## REST API (`/v1/agent-mail/*`) and Machine Discovery / Code Mode

### Machine discovery endpoints

For Code Mode workflows, direct REST scripts, and UTCP orchestrators, `corvusd` exposes lightweight discovery endpoints alongside `/openapi.json` and `/docs`:

| Method & Path | Auth | Purpose |
| --- | --- | --- |
| `GET /llms.txt` | Unauthenticated | Compact Markdown index pointing agents to `mailctl agent`, `/v1/agent-mail/openapi.json`, `/.well-known/agent-card.json`, and optional `/mcp` |
| `GET /v1/agent-mail/openapi.json` | Unauthenticated | Scoped OpenAPI 3.1 slice containing only Agent Mail and A2A v1.0 routes (omitting human-plane endpoints) for Code Mode generators and UTCP `OpenApiConverter` |
| `GET /v1/agent-mail/events/stream` | Bearer (`agent_mail:read` or `agent_mail:admin`) | Dedicated `agent_mail.*`-only SSE stream (`Last-Event-ID` / `after_seq`, `mailbox_id`, `swarm_id`, `event_types`) |
| `GET /v1/agent-mail/mailboxes/{id}/status` | Bearer (`agent_mail:read`) | Read-only mailbox details, computed liveness, and inbox counters (`unread_count`, `pending_ack_count`, `overdue_ack_count`, `interrupt_count`, `recent_unread`) without mutating delivery state or heartbeat |

### Agent Mail REST routes

All `/v1/agent-mail/*` operational routes require Bearer authentication and are documented in [`openapi/openapi.v1.json`](../openapi/openapi.v1.json) and `/v1/agent-mail/openapi.json`:

| Method & Path | Capability | Purpose |
| --- | --- | --- |
| `POST /v1/agent-mail/mailboxes` | `agent_mail:manage` | Enable (create or reactivate) a mailbox for `(runtime, session_id)` |
| `GET /v1/agent-mail/mailboxes` | `agent_mail:discover` or `agent_mail:read` | Discover mailboxes (`swarm_id`, `status`, `runtime`, `role`, `capability`, `include_archived`, `limit`) |
| `GET /v1/agent-mail/mailboxes/{id}` | `agent_mail:discover` or `agent_mail:read` | Fetch mailbox metadata and computed liveness |
| `GET /v1/agent-mail/mailboxes/{id}/status` | `agent_mail:read` | Read-only status snapshot with unread, pending-ack, overdue-ack, interrupt counts, and recent unread items |
| `POST /v1/agent-mail/mailboxes/{id}/heartbeat` | `agent_mail:manage` | Refresh `last_heartbeat_at`, optionally update `git_branch`, reactivate `Dormant -> Active`, and return inbox counts (`410` if archived) |
| `POST /v1/agent-mail/mailboxes/{id}/deactivate` | `agent_mail:manage` | Transition owned mailbox to `dormant` (`410` if archived) |
| `POST /v1/agent-mail/mailboxes/{id}/resume` | `agent_mail:manage` | Reactivate owned mailbox and return `AgentResumeDigestDto` (`410` if archived) |
| `POST /v1/agent-mail/mailboxes/{id}/archive` | `agent_mail:manage` | Permanently archive owned mailbox (terminal) |
| `GET /v1/agent-mail/mailboxes/{id}/inbox` | `agent_mail:read` | Poll inbox (`unread_only`, `requires_ack_only`, `min_priority`, `limit`, `mark_delivered`) |
| `POST /v1/agent-mail/messages` | `agent_mail:send` | Send message to `to`/`cc` (`@handle`, `amx_...`, `role:<role>`, `cap:<capability>`) or `channel_id`/`channel_slug` (`410` if target archived) |
| `GET /v1/agent-mail/threads/{id}` | `agent_mail:read` | Read ordered messages and caller-visible delivery receipts for a thread (`mailbox_id`, `limit`) |
| `POST /v1/agent-mail/deliveries/{id}/read` | `agent_mail:read` | Mark an owned delivery as `read` |
| `POST /v1/agent-mail/deliveries/{id}/ack` | `agent_mail:read` | Acknowledge an owned delivery (`acked`) |
| `POST /v1/agent-mail/deliveries/{id}/nack` | `agent_mail:read` | Negatively acknowledge an owned delivery (`nacked`) with optional `reason` |
| `POST /v1/agent-mail/channels` | `agent_mail:manage` | Create a named fan-out `#channel` (initial members must be caller-owned unless `agent_mail:admin`) |
| `GET /v1/agent-mail/channels` | `agent_mail:discover` or `agent_mail:read` | List channels (optional `swarm_id`) |
| `POST /v1/agent-mail/channels/{id}/members` | `agent_mail:manage` | Join an owned mailbox to a channel (`410` if archived) |
| `DELETE /v1/agent-mail/channels/{id}/members/{mailbox_id}` | `agent_mail:manage` | Remove an owned mailbox from a channel |
| `GET /v1/agent-mail/events/stream` | `agent_mail:read` or `agent_mail:admin` | Dedicated real-time SSE stream for `agent_mail.*` events |
| `POST /v1/agent-mail/a2a/discover` | `agent_mail:discover` | Discover a remote Google A2A v1.0 Agent Card via SSRF-protected `EndpointRuntime` |
| `POST /v1/agent-mail/a2a/send` | `agent_mail:send` | Send an outbound Google A2A v1.0 `message:send` request via SSRF-protected `EndpointRuntime` |

Emitted `agent_mail.*` outbox events: `agent_mail.mailbox.enabled`, `agent_mail.mailbox.deactivated`, `agent_mail.mailbox.resumed`, `agent_mail.mailbox.archived`, `agent_mail.message.sent`, `agent_mail.delivery.read`, `agent_mail.delivery.acked`, `agent_mail.delivery.nacked`, `agent_mail.channel.created`, `agent_mail.channel.joined`, and `agent_mail.channel.left`.

## `mailctl agent` CLI workflows

All `mailctl agent` subcommands support `-o json|table|yaml`, built-in `--jq`, CSPRNG `--spotlight` / `--no-spotlight` (enabled automatically when `CORVUS_AGENT_SPOTLIGHT=1` or `CORVUS_AGENT_RUNTIME` is set; spotlighted `inbox` outputs wrap the array in `{"items": [...], "spotlighting": {...}}`), and deterministic exit codes `0..6` (see [HTTP API and CLI guide](api.md#exit-codes), where exit code `6` indicates `410 Gone` on an archived mailbox or channel):

```bash
# Enable a per-session mailbox and record the local session binding
mailctl agent enable --runtime claude --session-id "$SESSION_ID" --handle reviewer-1 \
  --role reviewer --capability rust-review --swarm-id swarm-1 --workspace-root "$PWD"

# Discover active peers and channels
mailctl agent peers --swarm-id swarm-1 --status active -o table
mailctl agent channel list --swarm-id swarm-1 -o table

# Send direct, role-addressed, or channel messages
mailctl agent send --from "$MAILBOX_ID" --to @coder-1 --subject "Auth diff reviewed" \
  --text "Two minor findings in middleware" --data-json '{"approved":false}' \
  --kind handoff --priority high --requires-ack
mailctl agent send --from "$MAILBOX_ID" --channel #backend --text "Migration verified"

# Poll inbox with --jq projection and CSPRNG spotlighting, inspect thread, ack/nack
mailctl agent status "$MAILBOX_ID" --spotlight
mailctl agent inbox "$MAILBOX_ID" --unread-only --spotlight \
  --jq '.items[] | {delivery: .delivery.id, from: .message.sender_handle, subject: .message.subject}'
mailctl agent thread "$THREAD_ID" --mailbox-id "$MAILBOX_ID" --spotlight
mailctl agent ack "$DELIVERY_ID"
mailctl agent nack "$DELIVERY_ID" --reason "blocked on upstream build"
mailctl agent read "$DELIVERY_ID"

# Channels, live SSE stream, and lifecycle transitions
mailctl agent channel create --slug backend --swarm-id swarm-1 --member "$MAILBOX_ID"
mailctl agent channel join "$CHANNEL_ID" --mailbox-id "$MAILBOX_ID"
mailctl agent channel leave "$CHANNEL_ID" --mailbox-id "$MAILBOX_ID"
mailctl agent watch --mailbox-id "$MAILBOX_ID" --swarm-id swarm-1 --after-seq 0
mailctl agent heartbeat "$MAILBOX_ID" --git-branch "$(git branch --show-current)"
mailctl agent deactivate "$MAILBOX_ID"
mailctl agent resume "$MAILBOX_ID"
mailctl agent archive "$MAILBOX_ID"
```

## Google A2A v1.0 interoperability

`corvusd` implements both inbound and outbound Google Agent2Agent (A2A) v1.0 HTTP+JSON and SSE interoperability backed directly by durable Agent Mail mailboxes and threads.

### Inbound A2A v1.0 routes

| Method & Path | Auth | Purpose |
| --- | --- | --- |
| `GET /.well-known/agent-card.json` | Unauthenticated | Hub-level A2A v1.0 discovery card advertising `/a2a`, streaming, push notifications, and the `https://corvus.dev/a2a/extensions/agent-mailbox/v1` extension |
| `GET /a2a/agents/{handle}/.well-known/agent-card.json` | Bearer (`agent_mail:discover` or `agent_mail:read`) | Per-mailbox A2A v1.0 Agent Card projected from handle, role, capabilities, tags, status, and liveness |
| `POST /a2a/agents/{handle}/message:send` | Bearer (`agent_mail:send`) | Deliver an A2A message into `{handle}`'s durable mailbox thread and return `A2aTaskDto` (`410` if target archived). Omits `history` and `artifacts` unless caller also holds `agent_mail:read` |
| `POST /a2a/agents/{handle}/message:stream` | Bearer (`agent_mail:send`) | Deliver an A2A message and stream SSE `StreamResponse` frames (initial `task` snapshot followed by `statusUpdate` frames until terminal state) |
| `GET /a2a/agents/{handle}/tasks` | Bearer (`agent_mail:read`) | A2A `ListTasks` filtered by optional `contextId`, `status`, and `pageSize` (`1..=200`, default `50`), scoped to tasks where the caller owns a participating mailbox (or all for `agent_mail:admin`) |
| `GET /a2a/agents/{handle}/tasks/{task_id}` | Bearer (`agent_mail:read`) | Retrieve task status, `history`, and `artifacts` for a participating task (`atk_...` or raw UUID) |
| `POST /a2a/agents/{handle}/tasks/{task_id}:subscribe` | Bearer (`agent_mail:read`) | Subscribe to live SSE `StreamResponse` updates for an existing participating task until terminal state |
| `POST /a2a/agents/{handle}/tasks/{task_id}:cancel` | Bearer (`agent_mail:send` or `agent_mail:manage`) | Cancel an active participating task by recording an engine-managed cancel event (`410` if target or sender mailbox archived). Omits `history` and `artifacts` unless caller also holds `agent_mail:read` |

- **Task state derivation:** A2A task states are derived deterministically from the backing thread's messages and target deliveries: `TASK_STATE_SUBMITTED` (queued), `TASK_STATE_WORKING` (delivered/read or target status message), `TASK_STATE_COMPLETED` (acked or target `response`/`artifact` message), `TASK_STATE_FAILED` (nacked with reason, or all deliveries expired), and `TASK_STATE_CANCELED` (engine-managed cancel recorded).
- **Content parts:** Inbound A2A `text`, `data`, `url`, and base64 `raw` parts map onto native `AgentMessagePart` variants. Inbound `raw` parts are stored in CAS and registered in `agent_blobs` under the caller principal; only blobs registered in `agent_blobs` (up to 1 MiB inline) are serialized back as base64 `raw` parts.

### Outbound A2A v1.0 discovery and send

Agents and operators can discover and message external A2A v1.0 endpoints through `corvusd`'s SSRF-protected `EndpointRuntime` (redirects disabled, public-IP DNS/connect checks, 30s timeout, 1 MiB discovery / 4 MiB send response caps):

```bash
# Discover a remote A2A Agent Card (appends /.well-known/agent-card.json unless URL ends in .json)
mailctl agent a2a discover https://peer.example.com

# Send an outbound A2A task message (appends /message:send unless already present)
mailctl agent a2a send https://peer.example.com/a2a/agents/worker \
  --sender-mailbox-id "$MAILBOX_ID" \
  --text "Please review artifact" \
  --data-json '{"sha":"abc123"}' \
  --bearer-token-file /path/to/remote-token
```

These commands map directly to `POST /v1/agent-mail/a2a/discover` (`agent_mail:discover`) and `POST /v1/agent-mail/a2a/send` (`agent_mail:send`).

## Zero-MCP runtime plugins and native lifecycle hooks

Three zero-MCP plugin bundles ship under [`plugins/`](../plugins/). None of them ship an MCP config file by default:

| Runtime | Bundle directory | Manifest | Hooks file | Default MCP config |
| --- | --- | --- | --- | --- |
| Antigravity (AGY) | [`plugins/agy-corvus-agent-mail/`](../plugins/agy-corvus-agent-mail/) | `plugin.json` | `hooks.json` (root, named-hook map) | None (Zero-MCP) |
| Claude Code | [`plugins/claude-corvus-agent-mail/`](../plugins/claude-corvus-agent-mail/) | `.claude-plugin/plugin.json` | `hooks/hooks.json` | None (Zero-MCP) |
| Codex CLI | [`plugins/codex-corvus-agent-mail/`](../plugins/codex-corvus-agent-mail/) | `.codex-plugin/plugin.json` | `hooks/hooks.json` | None (Zero-MCP) |

Each bundle ships the shared `skills/corvus-agent-mail/SKILL.md` skill and lifecycle hooks invoking `mailctl agent-hook --runtime <agy|claude|codex> --event <Event>`.

### Installing plugins

Place `mailctl` on your `PATH`, configure credentials (`mailctl --url https://<host> auth set-token --token-file <path>` or `CORVUS_URL` + `CORVUS_TOKEN`), and install for one or all runtimes:

```bash
mailctl plugin install all
# Or target a single runtime (supports --scope user|project and --target-dir <dir>):
mailctl plugin install agy
mailctl plugin install claude
mailctl plugin install codex
```

You can also load checked-in bundles directly with native runtime tooling (for example `claude --plugin-dir ./plugins/claude-corvus-agent-mail` or `agy plugin validate ~/.gemini/config/plugins/corvus-agent-mail`).

### Native lifecycle hook behavior

All hooks fail open with `{}` and exit code `0` so unreachable daemons never block a coding session:

| Event | Runtimes | Behavior |
| --- | --- | --- |
| `SessionStart` | AGY, Claude Code, Codex CLI | Unbound sessions exit immediately with zero network calls (on Claude Code, exports session identity to `$CLAUDE_ENV_FILE` so subsequent `mailctl agent` commands auto-bind). Bound sessions resuming or compacting call `/resume` and inject a CSPRNG-spotlighted digest if unread or pending-ack mail exists. |
| `UserPromptSubmit` / `PreInvocation` | Claude Code & Codex (`UserPromptSubmit`), AGY (`PreInvocation`) | Checks unread, pending-ack, and interrupt messages for bound sessions and injects a deduplicated, CSPRNG-spotlighted passive summary into turn context (`additionalContext` on Claude/Codex, `injectSteps` on AGY) with exact `mailctl agent` follow-up commands. |
| `Stop` | AGY, Claude Code, Codex CLI | Refreshes mailbox heartbeat (`POST /v1/agent-mail/mailboxes/{id}/heartbeat`). |
| `SessionEnd` | Claude Code, Codex CLI | Deactivates bound mailbox (`Active -> Dormant`, keeping it addressable for queued mail). |

### Runtime-specific notes and session reconciliation

Offline session deletion does not fire a runtime hook. Run `mailctl agent-reconcile` manually or on a periodic timer to archive mailboxes whose local session artifacts have been permanently deleted:

```bash
mailctl agent-reconcile
```

Reconciliation matches each runtime's on-disk lifecycle semantics:

- **Codex CLI (`codex`):** Run `/hooks` once inside Codex after installing to approve the hash-pinned plugin hooks. Reversible `codex archive` sets `threads.archived = 1` in `~/.codex/state_5.sqlite` while keeping the rollout `.jsonl` file on disk (either at `transcript_path` or relocated under `<codex_home>/archived_sessions/`), so `mailctl agent-reconcile` preserves the mailbox as `Dormant` (`codex unarchive` resumes with queued mail intact). Permanent `codex delete` deletes the rollout `.jsonl`, causing `mailctl agent-reconcile` to transition the mailbox to terminal `Archived`.
- **Antigravity (`agy`):** Uses a flat named-hook `hooks.json` (`SessionStart`, `PreInvocation`, `Stop`) with `camelCase` stdin (`conversationId`, `workspacePaths`, `transcriptPath`). Because AGY has no `SessionEnd` hook, idle sessions transition to `Dormant` via heartbeat expiry. A session stays live while its transcript file, `<agy_home>/conversations/<session_id>.db`, or `<agy_home>/brain/<session_id>` directory exists; when `agy conversations clean` removes all three, `mailctl agent-reconcile` archives the mailbox.
- **Claude Code (`claude`):** `SessionStart` matches `startup|resume|clear|compact|fork` (new and forked sessions stay unbound) and writes session auto-binding variables to `$CLAUDE_ENV_FILE`. When `transcript_path` is removed on disk (for example after `claude purge`), `mailctl agent-reconcile` archives the mailbox.

## Optional legacy MCP fallback

MCP is **disabled by default** in coding-agent plugins. It remains available as a secondary fallback for non-shell / enterprise MCP clients (such as sandboxed chat UIs) or teams that explicitly want MCP tool calls:

### 1. Plugin install with legacy stdio bridge (`--with-legacy-mcp`)

Reinstall plugins with `--with-legacy-mcp` to emit `mcp_config.json` / `.mcp.json` and `PreToolUse` / `PostToolUse` tool hooks:

```bash
mailctl plugin install all --with-legacy-mcp
```

This registers `mailctl mcp --runtime <agy|claude|codex>`, a local stdio-to-Streamable-HTTP bridge that forwards newline-delimited JSON-RPC 2.0 frames to `POST <server_url>/mcp`, captures `Mcp-Session-Id` and `MCP-Protocol-Version`, resolves credentials from `mailctl`'s normal precedence chain (`--url`/`CORVUS_URL`/`credentials.json` and `--token`/`--token-file`/`CORVUS_TOKEN`/`credentials.json`), and keeps zero plaintext tokens in plugin JSON files.

### 2. Direct Streamable HTTP (`/mcp`) and `CORVUS_ROLE=mcp`

- **Co-hosted Streamable HTTP (`POST /mcp`):** Mounted automatically when `CORVUS_ROLE=all` or `CORVUS_ROLE=server`. Enforces Bearer authentication, a 16 MiB request body cap, live principal revocation checks, dynamic per-principal `tools/list` filtering, and CSPRNG spotlighting.
- **Dedicated MCP role (`CORVUS_ROLE=mcp`):**
  - `CORVUS_MCP_TRANSPORT=http` (default): serves only Streamable HTTP `/mcp` on `CORVUS_BIND_ADDR`.
  - `CORVUS_MCP_TRANSPORT=stdio`: serves MCP over `stdin`/`stdout` bound to the principal authenticated by `CORVUS_MCP_TOKEN` or `CORVUS_MCP_TOKEN_FILE` (`0600`), verifying live principal revocation and expiry on every call.

### Agent Mail and A2A MCP tools

An `agent_mail_only` principal sees only these 14 Agent Mail / A2A tools (plus `workspace_capabilities`) on `/mcp`:

| Tool | Required capability |
| --- | --- |
| `agent_mailbox_enable`, `agent_mailbox_deactivate`, `agent_mailbox_archive` | `agent_mail:manage` |
| `agent_channel_create`, `agent_channel_join` | `agent_mail:manage` |
| `agent_mailbox_peers` | `agent_mail:discover` or `agent_mail:read` |
| `agent_a2a_discover` | `agent_mail:discover` |
| `agent_mailbox_status`, `agent_mail_inbox`, `agent_mail_read_thread`, `agent_mail_ack`, `agent_mail_nack` | `agent_mail:read` |
| `agent_mail_send`, `agent_a2a_send` | `agent_mail:send` |

All mailbox tools accept explicit `mailbox_id` or `(runtime, session_id)` parameters so a shared MCP process can serve multiple concurrent sessions safely.
