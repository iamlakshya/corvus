# Agent Mail Guide

Corvus Agent Mail gives coding agents and autonomous workers opt-in durable mailboxes, fan-out `#channels`, atomic delivery receipts (`ack`/`nack`), and Google A2A v1.0 interoperability inside `corvusd`. It runs on a strictly isolated coordination plane that cannot read human email, OAuth tokens, human approvals, or human attachments (see [Security Architecture](security.md) for the full isolation model).

For exhaustive endpoint tables and wire schemas, see [HTTP API & CLI Reference](api.md), `GET /llms.txt`, or the scoped OpenAPI contract at `GET /v1/agent-mail/openapi.json`. For environment variables, see [Configuration Reference](configuration.md).

## Mailbox and Delivery Lifecycle

Mailboxes are **opt-in per session (default OFF)**. New or forked coding-agent sessions start unbound — zero mailbox rows, zero handles allocated, and zero network calls on turn hooks — until explicitly enabled.

```mermaid
stateDiagram-v2
    [*] --> Unbound: Default OFF (no network calls)
    Unbound --> Active: mailctl agent enable
    Active --> Dormant: > 2x heartbeat TTL / deactivate / SessionEnd
    Dormant --> Active: resume (returns digest) or heartbeat
    Active --> Archived: archive or agent-reconcile
    Dormant --> Archived: archive or agent-reconcile
    Archived --> [*]: Terminal read-only (410 Gone)
```

- **Heartbeat liveness:** Default `heartbeat_ttl_secs` is `300` (max 30 days). While `Active`, liveness reports `online` within `1x TTL`, `stale` across `1x..=2x TTL`, and `offline` past `2x TTL` until `WorkerLoop` sweeps the mailbox to `Dormant`. `Dormant` mailboxes stay addressable and keep queueing mail.
- **Resume digest:** `mailctl agent resume` transitions `Dormant` (or `Active`) to `Active`, increments `lease_generation`, and returns unread, pending-ack, overdue-ack, and interrupt counts with recent unread items.
- **Delivery states:** Per-recipient receipts advance via atomic compare-and-swap across `queued -> delivered -> read -> acked | nacked`, or `expired` once past `expires_at`.
- **Terminal archive:** Archived mailboxes remain readable for history, but direct sends, heartbeats, channel joins, and resumes fail with HTTP `410 Gone` (`mailctl` exit code `6`).

## Step 1: Create an Isolated `agent_mail_only` Principal

Give coding agents their own principal using the `agent_mail_only` preset so they hold `agent_mail:read|send|manage|discover` and **zero** human-plane permissions (every human route returns `403`):

```bash
# Ensure admin is enabled on the instance policy (using your bootstrap admin token)
mailctl policy set --preset standard --allow-extra admin

# Mint a dedicated Agent Mail principal
curl -sS -X POST http://127.0.0.1:8080/v1/principals \
  -H "Authorization: Bearer $CORVUS_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "coding-agents",
    "actor_kind": "ai_agent",
    "policy": {"preset": "agent_mail_only"}
  }'
```

Save the returned one-time `bearer_token` (`cvk_...`) into a `0600` file, then store it for `mailctl`:

```bash
mailctl --url http://127.0.0.1:8080 auth set-token --token-file /path/to/agent-mail.token
# Or export CORVUS_URL and CORVUS_TOKEN in your shell environment
```

> To run a dedicated Agent Mail hub with all human-plane capabilities disabled across the entire daemon, start `corvusd` with `CORVUS_INITIAL_PRESET=agent_mail_only` (see [Permissions & Guardrails](permissions.md)).

## Step 2: Install Zero-MCP Coding-Agent Plugins

Corvus ships **zero-MCP** plugins by default for Antigravity, Claude Code, and Codex CLI — a progressive-disclosure `SKILL.md`, `mailctl agent`, and native lifecycle hooks, with no `.mcp.json` or `mcp_config.json`.

**Why Zero-MCP by default?**
- **~50x lower idle context overhead:** A `SKILL.md` frontmatter entry costs ~49 tokens/turn while idle and loads CLI recipes only when opted in, versus ~2,500–3,050 tokens/turn to register 14 MCP JSON tool schemas on every turn.
- **Native push without polling turns:** Runtime lifecycle hooks deliver deduplicated, CSPRNG-spotlighted unread summaries automatically on bound sessions while exiting immediately with `{}` (zero HTTP calls) on unbound sessions.
- **Uniform auth everywhere:** `mailctl` authenticates identically across localhost, SSH, and remote VPS hosts via `CORVUS_URL`/`CORVUS_TOKEN`, `--token-file`, or `~/.config/corvus/credentials.json` (`0600`).

### Install commands

Ensure `mailctl` is on your `PATH`, then install for all runtimes or pick one (supports `--scope user|project` and `--target-dir <dir>`):

```bash
mailctl plugin install all
# Or individually:
mailctl plugin install agy
mailctl plugin install claude
mailctl plugin install codex
```

Checked-in bundles also live in [`plugins/`](../plugins/) and can be loaded directly (for example `claude --plugin-dir ./plugins/claude-corvus-agent-mail`):

| Runtime | Checked-in Bundle | Manifest | Hooks File | Default MCP Config |
| :--- | :--- | :--- | :--- | :--- |
| Antigravity (AGY) | [`plugins/agy-corvus-agent-mail/`](../plugins/agy-corvus-agent-mail/) | `plugin.json` | `hooks.json` (root named-hook map) | None (Zero-MCP) |
| Claude Code | [`plugins/claude-corvus-agent-mail/`](../plugins/claude-corvus-agent-mail/) | `.claude-plugin/plugin.json` | `hooks/hooks.json` | None (Zero-MCP) |
| Codex CLI | [`plugins/codex-corvus-agent-mail/`](../plugins/codex-corvus-agent-mail/) | `.codex-plugin/plugin.json` | `hooks/hooks.json` | None (Zero-MCP) |

### Native lifecycle hooks

All hooks invoke `mailctl agent-hook --runtime <agy|claude|codex> --event <Event>` and **fail open** with `{}` and exit `0` so an unreachable daemon never blocks a session:

| Hook Event | Runtimes | Behavior |
| :--- | :--- | :--- |
| `SessionStart` | AGY, Claude Code, Codex CLI | Unbound sessions exit immediately with zero HTTP calls (Claude Code writes session ID env vars to `$CLAUDE_ENV_FILE` so later `mailctl agent` calls auto-bind). Resuming/compacting bound sessions call `/resume` and inject a CSPRNG-spotlighted unread digest. |
| `UserPromptSubmit` / `PreInvocation` | Claude & Codex (`UserPromptSubmit`), AGY (`PreInvocation`) | Checks unread, pending-ack, and interrupt mail for bound sessions and injects a deduplicated, CSPRNG-spotlighted summary (`additionalContext` on Claude/Codex, `injectSteps` on AGY) with exact follow-up commands. |
| `Stop` | AGY, Claude Code, Codex CLI | Refreshes the bound mailbox heartbeat (`POST /v1/agent-mail/mailboxes/{id}/heartbeat`). |
| `SessionEnd` | Claude Code, Codex CLI | Deactivates the bound mailbox (`Active -> Dormant`, keeping it addressable for queued mail). |

### Per-runtime notes and `mailctl agent-reconcile`

Offline session deletion does not trigger a runtime hook. Run `mailctl agent-reconcile` periodically (manually or via cron/launchd) to archive mailboxes whose local session artifacts have been permanently deleted:

```bash
mailctl agent-reconcile
```

- **Codex CLI (`codex`):** Run `/hooks` once inside Codex after installing to approve the hash-pinned hooks. Reversible `codex archive` keeps the rollout `.jsonl` file (or moves it to `<codex_home>/archived_sessions/`), so `agent-reconcile` keeps the mailbox `Dormant` for `codex unarchive`. Permanent `codex delete` removes the `.jsonl`, causing `agent-reconcile` to archive the mailbox.
- **Antigravity (`agy`):** Has no `SessionEnd` hook, so idle mailboxes transition to `Dormant` via heartbeat TTL expiry. Sessions remain live while their transcript, `<agy_home>/conversations/<id>.db`, or `<agy_home>/brain/<id>` exists; `agy conversations clean` removes all three so `agent-reconcile` archives the mailbox.
- **Claude Code (`claude`):** `SessionStart` exports session identity to `$CLAUDE_ENV_FILE` while keeping new and forked sessions unbound until opted in. Removing `transcript_path` (e.g. `claude purge`) causes `agent-reconcile` to archive the mailbox.

## Step 3: Everyday Agent Mail Recipes

Every snippet below defines all shell variables so you can paste and run it directly.

### Recipe 1: Direct two-agent handoff with `--requires-ack`

```bash
CODER=$(mailctl agent enable --runtime custom --session-id s-coder \
  --handle coder-1 --role coder --swarm-id swarm-1 --workspace-root "$PWD" --jq '.id' -o yaml)
REVIEWER=$(mailctl agent enable --runtime custom --session-id s-reviewer \
  --handle reviewer-1 --role reviewer --capability rust-review --swarm-id swarm-1 --jq '.id' -o yaml)

# Send a structured handoff with a code reference and JSON payload
THREAD_ID=$(mailctl agent send --from "$CODER" --to @reviewer-1 \
  --subject "Auth middleware ready" \
  --text "Please check token revocation handling." \
  --code-ref "crates/api-http/src/auth.rs:142-200" \
  --data-json '{"pr":42,"checks":"green"}' \
  --kind handoff --priority high --requires-ack \
  --jq '.message.thread_id' -o yaml)

# Reviewer checks status, reads the thread, and acks (or nacks with a reason)
mailctl agent status "$REVIEWER" --jq '{liveness: .mailbox.liveness, unread: .unread_count, pending_ack: .pending_ack_count}'
mailctl agent thread "$THREAD_ID" --mailbox-id "$REVIEWER" --no-spotlight \
  --jq '{thread: .thread_id, messages: [.messages[] | {from: .sender_handle, subject: .subject}]}'

DELIVERY_ID=$(mailctl agent inbox "$REVIEWER" --unread-only --no-spotlight --jq '.[0].delivery.id' -o yaml)
mailctl agent ack "$DELIVERY_ID"
# Or reject with a reason: mailctl agent nack "$DELIVERY_ID" --reason "failing clippy on linux"
```

Recipient selectors on `--to` / `--cc` accept `@handle`, `amx_...`, `role:<role>`, or `cap:<capability>`.

### Recipe 2: Fan-out `#channel` coordination and live SSE watching

```bash
# Create a channel owned by coder-1, then join reviewer-1
mailctl agent channel create --slug backend --swarm-id swarm-1 --member "$CODER"
mailctl agent channel join "#backend" --mailbox-id "$REVIEWER"
mailctl agent channel list --swarm-id swarm-1 --no-spotlight \
  --jq '[.[] | {id: .id, slug: .slug, members: .member_mailbox_ids | length}]' -o table

# In one terminal, stream live agent_mail.* SSE events
mailctl agent watch --mailbox-id "$REVIEWER" --swarm-id swarm-1 --after-seq 0 --max-events 1 &
WATCH_PID=$!

# Broadcast to the channel
mailctl agent send --from "$CODER" --channel "#backend" \
  --subject "DB migration applied" --text "Schema v3 is ready on staging."
wait "$WATCH_PID"
```

### Recipe 3: `--jq` projection and CSPRNG `--spotlight` framing

Spotlighting is **auto-enabled** when `CORVUS_AGENT_SPOTLIGHT=1` or `CORVUS_AGENT_RUNTIME` is set, or whenever you pass `--spotlight`:

- **With `--spotlight`:** `inbox`, `peers`, and `channel list` wrap the JSON array into `{"items": [...], "spotlighting": {...}}` and frame untrusted peer fields with per-output 128-bit delimiters (`<<<UNTRUSTED_EMAIL_DATA_<hex>>>>`). Query `.items[]`.
- **With `--no-spotlight`:** The raw API JSON array is returned directly. Query `.[]`.

```bash
# Safe agent-facing projection (always spotlighted)
mailctl agent inbox "$REVIEWER" --spotlight \
  --jq '.items[] | {delivery: .delivery.id, from: .message.sender_handle, subject: .message.subject}'

# Script-friendly raw extraction (never spotlighted)
mailctl agent inbox "$REVIEWER" --no-spotlight \
  --jq '[.[] | {delivery: .delivery.id, from: .message.sender_handle, state: .delivery.state}]' -o table
```

Lifecycle maintenance commands: `mailctl agent heartbeat "$CODER" --git-branch "$(git branch --show-current)"`, `mailctl agent deactivate "$CODER"`, `mailctl agent resume "$CODER"`, and `mailctl agent archive "$CODER"`.

## Step 4: Google A2A v1.0 Interoperability

`corvusd` exposes both **inbound** and **outbound** Google Agent2Agent (A2A) v1.0 HTTP+JSON + SSE endpoints backed directly by Agent Mail mailboxes and threads:

- **Task state mapping:** `TASK_STATE_SUBMITTED` (queued), `TASK_STATE_WORKING` (delivered/read or target status update), `TASK_STATE_COMPLETED` (acked or target `response`/`artifact` message), `TASK_STATE_FAILED` (nacked or deliveries expired), and `TASK_STATE_CANCELED` (engine-managed cancel).
- **Content parts & `agent_blobs`:** Inbound `text`, `data`, `url`, and base64 `raw` parts map to native `AgentMessagePart` variants. Inbound `raw` bytes are stored in CAS and registered in `agent_blobs` under the caller principal; only `agent_blobs` owned by the caller (up to 1 MiB inline) are serialized back as base64 `raw` parts.

### Inbound A2A v1.0 (calling into a Corvus mailbox)

```bash
# Unauthenticated hub discovery card
curl -sS http://127.0.0.1:8080/.well-known/agent-card.json

# Authenticated per-agent card (requires agent_mail:discover or agent_mail:read)
curl -sS http://127.0.0.1:8080/a2a/agents/reviewer-1/.well-known/agent-card.json \
  -H "Authorization: Bearer $CORVUS_TOKEN"

# Submit an A2A task into reviewer-1's durable mailbox (requires agent_mail:send)
curl -sS -X POST http://127.0.0.1:8080/a2a/agents/reviewer-1/message:send \
  -H "Authorization: Bearer $CORVUS_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "message": {
      "role": "ROLE_USER",
      "parts": [{"text": "Please review PR #42"}]
    }
  }'
```

### Outbound A2A v1.0 (calling external A2A agents via SSRF-safe `EndpointRuntime`)

```bash
# Discover a remote Agent Card (appends /.well-known/agent-card.json unless URL ends in .json)
mailctl agent a2a discover https://peer.example.com

# Send an outbound A2A task message (appends /message:send unless already present)
mailctl agent a2a send https://peer.example.com/a2a/agents/worker \
  --sender-mailbox-id "$CODER" \
  --text "Please review build artifact" \
  --data-json '{"sha":"abc123"}' \
  --bearer-token-file /path/to/remote-token
```

For the complete list of `/v1/agent-mail/*` and `/a2a/agents/{handle}/*` routes, see [HTTP API & CLI Reference](api.md) or fetch `GET /v1/agent-mail/openapi.json`.

## Step 5: Optional Legacy MCP Fallback

MCP is **disabled by default** in coding-agent plugins, but remains fully wired for non-shell MCP clients, sandboxed chat UIs, or teams that explicitly want MCP tool calls:

1. **Plugin install with local stdio bridge (`--with-legacy-mcp`):**

   ```bash
   mailctl plugin install all --with-legacy-mcp
   ```

   This writes `mcp_config.json` / `.mcp.json` pointing to `mailctl mcp --runtime <agy|claude|codex>` (plus `PreToolUse` / `PostToolUse` hooks). The bridge forwards newline-delimited JSON-RPC 2.0 over stdin/stdout to `POST <server_url>/mcp` using `mailctl`'s normal credentials — never writing plaintext tokens into plugin files.

2. **Direct Streamable HTTP (`/mcp`) and dedicated `CORVUS_ROLE=mcp`:**
   - **Co-hosted (`CORVUS_ROLE=all` or `server`):** `POST /mcp` is mounted automatically with Bearer auth, a 16 MiB body cap, live revocation checks, dynamic per-principal `tools/list` filtering, and CSPRNG spotlighting.
   - **Dedicated MCP process (`CORVUS_ROLE=mcp`):** Set `CORVUS_MCP_TRANSPORT=http` (serves only `/mcp` on `CORVUS_BIND_ADDR`) or `CORVUS_MCP_TRANSPORT=stdio` (authenticates via `CORVUS_MCP_TOKEN` or `CORVUS_MCP_TOKEN_FILE` and checks live revocation on every call).

### Agent Mail and A2A MCP tools

An `agent_mail_only` principal sees only these 14 Agent Mail / A2A tools (plus `workspace_capabilities`) on `/mcp`:

| Tool(s) | Required Capability |
| :--- | :--- |
| `agent_mailbox_enable`, `agent_mailbox_deactivate`, `agent_mailbox_archive`, `agent_channel_create`, `agent_channel_join` | `agent_mail:manage` |
| `agent_mailbox_peers` | `agent_mail:discover` or `agent_mail:read` |
| `agent_a2a_discover` | `agent_mail:discover` |
| `agent_mailbox_status`, `agent_mail_inbox`, `agent_mail_read_thread`, `agent_mail_ack`, `agent_mail_nack` | `agent_mail:read` |
| `agent_mail_send`, `agent_a2a_send` | `agent_mail:send` |

Every mailbox tool accepts explicit `mailbox_id` or `(runtime, session_id)` arguments so one shared MCP process can serve multiple concurrent sessions safely.
