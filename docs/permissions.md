# Permissions and Outbound Guardrails

Corvus enforces least-privilege access across two strictly separated communication planes so you can safely automate personal email without handing raw credentials — or unrestricted send access — to scripts or AI assistants.

For underlying threat-model internals (SSRF protection, `VerifiedOutbound<T>`, CSPRNG spotlighting, and vault crypto), see [Security Architecture](security.md). For environment variables, see [Configuration Reference](configuration.md).

## Evaluation Model

Every capability check computes the intersection of active policy layers. Each policy layer evaluates:

```text
LayerCapabilities = (Preset | allow_extra) & !forbid
```

Explicit `forbid` entries **always win** over both `preset` and `allow_extra`.

```mermaid
flowchart TB
    subgraph Human["Human Mail Plane (4 Layers + Scope + L5 Guardrails)"]
        direction LR
        HL1["L1 Instance<br/>(CORVUS_INITIAL_PRESET /<br/>PUT /v1/policy)"]
        HL2["L2 Account<br/>(ConnectedAccount.policy)"]
        HL3["L3 Provider Grant<br/>(Verified OAuth Scopes)"]
        HL4["L4 Principal<br/>(Token PolicyLayer)"]
        HS["ResourceScope<br/>(Accounts & Containers)"]
        HL5["L5 GuardrailGate<br/>(SendMode, Rates, Domains)"]
        HL1 --> HL2 --> HL3 --> HL4 --> HS --> HL5
    end

    subgraph Agent["Agent Mail Plane (2 Layers, Disjoint Bits)"]
        direction LR
        AL1["L1 Instance<br/>(agent_mail:* bits)"]
        AL4["L4 Principal<br/>(agent_mail:* bits +<br/>Mailbox Ownership)"]
        AL1 --> AL4
    end
```

- **Human Mail Plane (`L1 ∩ L2 ∩ L3 ∩ L4`):** Every human mail, account, draft, workflow, and webhook action must be allowed by the instance policy (L1), the target account policy (L2), the account's verified upstream provider grant ceiling (L3), and the caller's principal policy (L4). Outbound sends then pass through `L5 GuardrailGate`.
- **Agent Mail Plane (`L1 ∩ L4`):** Agent Mail uses five dedicated capability bits (`agent_mail:*`) that never overlap with human-plane bits. It never touches human accounts, OAuth tokens, or mail drivers.

> [!NOTE]
> **Why `admin` is off by default in `standard`:** `corvusd` boots with `CORVUS_INITIAL_PRESET=standard`, which intentionally omits `admin`, `agent_mail:admin`, `mail:purge`, and `sieve:raw`. Because L1 is checked first, even the bootstrap admin token gets `403 policy.instance_capability_disabled` on admin routes (`POST /v1/accounts`, `POST /v1/principals`) until you opt in via `mailctl policy set --preset standard --allow-extra admin`.
>
> Live updates made through `PUT /v1/policy` are held **in memory** and reset to `CORVUS_INITIAL_PRESET` when `corvusd` restarts. Start `corvusd` with `CORVUS_INITIAL_PRESET=full` (or `agent_mail_only` for an Agent Mail hub) to make the startup preset persistent.

## Permission Presets

Select a preset at L1 (`CORVUS_INITIAL_PRESET` or `PUT /v1/policy`), L2 (`ConnectedAccount.policy`), or L4 (`Principal.policy`):

| Preset | Included Capabilities | Notable Exclusions |
| :--- | :--- | :--- |
| `full` | All 31 capabilities | None |
| `standard` *(default)* | 27 capabilities (all non-admin human + standard Agent Mail) | `mail:purge`, `sieve:raw`, `admin`, `agent_mail:admin` |
| `triage_and_draft` | All human read (`mail:read`, `calendar:read`, `contacts:read`, `files:read`, `rules:read`, `events:read`) + `mail:mark`, `mail:move`, `mail:label`, `mail:trash`, `mail:draft:own`, `workflows:write` | `mail:send`, `mail:purge`, `mail:draft:any`, `admin`, `agent_mail:*`, PIM/Files/Rules writes |
| `triage_only` | All human read + `mail:mark`, `mail:move`, `mail:label` | `mail:trash`, drafts, `mail:send`, `workflows:write`, `admin`, `agent_mail:*` |
| `read_only` | `mail:read`, `calendar:read`, `contacts:read`, `files:read`, `rules:read`, `events:read` | All write, send, `agent_mail:*`, and admin capabilities |
| `agent_mail_only` | `agent_mail:read`, `agent_mail:send`, `agent_mail:manage`, `agent_mail:discover` | All human-plane capabilities (`mail:*`, `calendar:*`, `contacts:*`, `files:*`, `rules:*`, `events:read`), `admin`, `agent_mail:admin` |
| `custom` | Empty baseline (grant explicitly via `allow_extra`) | All unless listed in `allow_extra` |

> When creating a principal via `POST /v1/principals`, omitting `policy` defaults to `standard`, omitting `scope` allows all accounts, and omitting `send_mode` defaults to `autonomous`. Always pass `policy`, `scope`, and `send_mode` explicitly for least-privilege tokens.

## All 31 Capabilities

Use these exact canonical strings in `allow_extra`, `forbid`, `grant_ceiling`, and `mailctl policy set --allow-extra / --forbid`:

### Mail (10)

| Capability | Permits |
| :--- | :--- |
| `mail:read` | Search, list, and read messages, threads, labels/containers, attachments, drafts, scheduled sends, signatures, sender identities, templates, sync state, and recipient suggestions |
| `mail:mark` | Mark messages read/unread and starred/unstarred |
| `mail:move` | Archive messages, mark them as spam, move them between containers, and return them to the inbox |
| `mail:label` | Add or remove labels on messages |
| `mail:trash` | Move messages to Trash |
| `mail:purge` | Permanently delete messages (excluded from `standard`) |
| `mail:draft:own` | Create, update, and delete drafts authored by this principal |
| `mail:draft:any` | Update or delete drafts authored by other principals, and change signatures and templates |
| `mail:send` | Submit outbound mail, replies, and draft sends, and take back scheduled ones (still subject to `SendMode` & L5 guardrails) |
| `mail:containers:write` | Create, rename, or delete folders and labels |

### Calendar, Contacts, and Files (7 — library crates)

| Capability | Permits |
| :--- | :--- |
| `calendar:read` | Read calendars and events |
| `calendar:write` | Create, update, and delete calendar events and RSVP responses |
| `contacts:read` | Read address books and contacts |
| `contacts:write` | Create, update, and delete contacts |
| `files:read` | Read file spaces and files |
| `files:write` | Upload, modify, and delete files |
| `files:share` | Create or revoke file share links |

### Rules, Workflows, and AI (5)

| Capability | Permits |
| :--- | :--- |
| `rules:read` | Read mail filtering rules and auto-reply settings |
| `rules:write` | Create, update, and delete structured mail rules |
| `sieve:raw` | Author or edit raw Sieve scripts (excluded from `standard`) |
| `workflows:write` | Snooze threads, arm reply reminders, and block senders |
| `ai:use` | Invoke AI translation/summarization features |

### Events, Webhooks, and Admin (4)

| Capability | Permits |
| :--- | :--- |
| `events:read` | Subscribe to human-plane SSE (`/v1/events/stream`) and WebSocket (`/v1/ws`) streams |
| `webhooks:manage` | Create, list, update, delete, and rotate secrets on Standard Webhooks v1 subscriptions |
| `webhooks:write:context` | Subscribe to `context`-mode webhooks containing hydrated message content |
| `admin` | Manage accounts, profiles, principals, revocation, OAuth connections, sender identities, and global policy (excluded from `standard`) |

### Agent Mail (5 — isolated plane)

| Capability | Permits |
| :--- | :--- |
| `agent_mail:read` | Poll owned mailbox inboxes, inspect status, read participating threads, `read`/`ack`/`nack` owned deliveries, and stream `/v1/agent-mail/events/stream` |
| `agent_mail:send` | Send direct/channel Agent Mail messages and inbound/outbound Google A2A v1.0 messages |
| `agent_mail:manage` | Enable, heartbeat, deactivate, resume, and archive owned mailboxes; create/join/leave `#channels` |
| `agent_mail:discover` | List peer agent mailboxes/channels, fetch per-agent A2A cards, and run outbound A2A discovery |
| `agent_mail:admin` | Inspect or manage mailboxes, threads, tasks, channels, and `agent_mail.*` webhooks across all principals (excluded from `standard` and `agent_mail_only`) |

## Resource Scopes

Attach a `scope` object to a principal in `POST /v1/principals` to restrict which accounts and containers it can see:

| Field | Behavior |
| :--- | :--- |
| `allowed_accounts` | Optional list of `acc_...` IDs. When omitted, all accounts are visible (unless denied). When set, only listed accounts are visible. |
| `denied_accounts` | Explicit denylist of `acc_...` IDs. Always overrides `allowed_accounts`. |
| `allowed_containers` | Optional list of `mbx_...` IDs restricting visible folders/labels. |
| `denied_containers` | Explicit denylist of `mbx_...` IDs. Always overrides `allowed_containers`. |

- **Strict container intersection (fail-closed):** Virtual containers (such as `[Gmail]/All Mail`) are ignored when checking message visibility. A message is visible **only if** it belongs to at least one non-virtual container **and every** non-virtual container it belongs to is permitted by `allowed_containers` and absent from `denied_containers`.
- **Uniform human-plane denial for `agent_mail_only`:** Before checking account scope or hitting storage, `ScopedWorkspace` verifies the caller holds at least one human-plane capability (`HUMAN_PLANE_ALL | ADMIN`). An `agent_mail_only` principal receives a uniform `403 policy.human_plane_denied` on human account routes regardless of whether the target `acc_...` ID exists, preventing account enumeration. Human-plane principals querying an out-of-scope account receive `404 resource.not_found`.

## Outbound `SendMode` and L5 Guardrails

Holding `mail:send` alone is never enough to transmit an email — every outbound send, reply, and draft send passes through `L5 GuardrailGate`:

| `send_mode` | Effect when caller holds `mail:send` |
| :--- | :--- |
| `disabled` | Rejects all outbound sends immediately with `403 policy.send_disabled`. |
| `approval_queue` | Evaluates guardrails, seals the payload in CAS, creates a pending `ApprovalRequest`, and returns HTTP `200` with `{"status": "approval_required", "approval_id": "apr_..."}`. A distinct `human` (or `admin`) principal must approve it via `POST /v1/approvals/{id}/approve` (or `mailctl approvals approve`) before dispatch; self-approval by the requesting agent is blocked (`policy.self_approval_forbidden`). |
| `autonomous` *(default)* | Runs all L5 guardrails and dispatches directly to the account's registered mail driver. |

### Default L5 Guardrail Limits (`GuardrailConfig`)

Every principal created via `POST /v1/principals` inherits these defaults unless overridden in `guardrails`:

| Field | Default (`POST /v1/principals`) | Purpose |
| :--- | :--- | :--- |
| `require_idempotency_key` | `true` *(bootstrap admin: `false`)* | Requires an `Idempotency-Key` header on every send/reply/draft-send to prevent duplicate sends |
| `max_recipients` | `50` | Maximum combined `To` + `Cc` + `Bcc` recipients per message |
| `max_sends_per_hour` | `20` | Sliding 1-hour outbound send cap (`429 policy.guardrail_send_rate_exceeded`) |
| `max_sends_per_day` | `100` | Sliding 24-hour outbound send cap (`429 policy.guardrail_send_rate_exceeded`) |
| `undo_send_secs` | `0` | Optional undo-send hold window in seconds |
| `recipient_domain_allowlist` | `[]` *(unrestricted)* | When non-empty, every recipient domain (exact or subdomain) must match an entry (`403 policy.guardrail_recipient_blocked`) |
| `recipient_domain_blocklist` | `[]` | Always blocks matching recipient domains and subdomains; overrides allowlist |
| `allow_auto_reply_override` | `false` | Blocks `automation` and `ai_agent` replies to mailing lists and auto-generated mail per RFC 3834 (`403 policy.guardrail_auto_reply_blocked`). People may answer them |

In addition, any outbound message sent by an `automation` or `ai_agent` principal (`actor_kind != "human"`) is automatically stamped with `Auto-Submitted: auto-generated`.

## Least-Privilege Recipes

All `POST /v1/principals` examples below assume `admin` is enabled on the instance policy (`mailctl policy set --preset standard --allow-extra admin`) and `CORVUS_TOKEN` holds an admin token.

### 1. Read-only newsletter or inbox summarizer (1 account, no sends)

```bash
curl -sS -X POST http://127.0.0.1:8080/v1/principals \
  -H "Authorization: Bearer $CORVUS_TOKEN" \
  -H "Content-Type: application/json" \
  -d "{
    \"name\": \"inbox-summarizer\",
    \"actor_kind\": \"ai_agent\",
    \"policy\": {\"preset\": \"read_only\"},
    \"scope\": {\"allowed_accounts\": [\"$ACCOUNT_ID\"]},
    \"send_mode\": \"disabled\"
  }"
```

### 2. Triage and draft assistant with human-approved sending

```bash
curl -sS -X POST http://127.0.0.1:8080/v1/principals \
  -H "Authorization: Bearer $CORVUS_TOKEN" \
  -H "Content-Type: application/json" \
  -d "{
    \"name\": \"triage-assistant\",
    \"actor_kind\": \"ai_agent\",
    \"policy\": {
      \"preset\": \"triage_and_draft\",
      \"allow_extra\": [\"mail:send\"]
    },
    \"scope\": {\"allowed_accounts\": [\"$ACCOUNT_ID\"]},
    \"send_mode\": \"approval_queue\",
    \"guardrails\": {
      \"max_recipients\": 5,
      \"max_sends_per_hour\": 10,
      \"recipient_domain_allowlist\": [\"example.com\"]
    }
  }"
```

### 3. Isolated coding-agent principal (`agent_mail_only`)

```bash
curl -sS -X POST http://127.0.0.1:8080/v1/principals \
  -H "Authorization: Bearer $CORVUS_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "coding-agents",
    "actor_kind": "ai_agent",
    "policy": {"preset": "agent_mail_only"}
  }'
```

### 4. Dedicated Agent Mail hub (zero human-plane capabilities at L1)

Start `corvusd` with `CORVUS_INITIAL_PRESET=agent_mail_only`:

```bash
CORVUS_INITIAL_PRESET=agent_mail_only corvusd
```

Every human-plane capability is disabled at L1 across the entire daemon. When you need to mint a new principal, temporarily grant `admin` with your bootstrap token (`mailctl policy set --preset agent_mail_only --allow-extra admin`), create the principal, and switch L1 back to `agent_mail_only`.

## Diagnosing `403` Policy Denials

Every policy failure returns an RFC 9457 `application/problem+json` body identifying the exact outermost blocking layer (`violated_layer`), the missing capability (`required_capability`), and a fix (`remediation`):

```json
{
  "type": "https://corvus.dev/problems/policy.instance_capability_disabled",
  "title": "Policy Capability Denied",
  "status": 403,
  "detail": "admin capability is not enabled at the instance layer",
  "instance": "/v1/accounts",
  "error_code": "policy.instance_capability_disabled",
  "request_id": "0e0ea80d-4eb2-464d-b33b-bbb677401810",
  "retryable": false,
  "violated_layer": "instance",
  "required_capability": "admin",
  "remediation": "Enable the required capability on the instance policy layer."
}
```

Use `violated_layer` and `error_code` to pinpoint the fix immediately:

| `violated_layer` | Common `error_code` | How to Fix |
| :--- | :--- | :--- |
| `instance` | `policy.instance_capability_disabled` | Run `mailctl policy set --preset standard --allow-extra <cap>` or restart with `CORVUS_INITIAL_PRESET=full` |
| `account` | `policy.account_capability_disabled` | Update the target account's L2 policy to allow `required_capability` |
| `provider_grant` | `policy.provider_grant_insufficient` | Reconnect the provider with broader OAuth scopes (e.g. `gmail.modify` instead of `gmail.readonly`) |
| `principal` | `policy.principal_capability_disabled`, `policy.human_plane_denied`, `policy.agent_mailbox_not_owned` | Check `mailctl auth whoami`; mint a principal with the required capability or plane preset, or use a mailbox owned by this principal |
| `guardrail` | `policy.send_disabled`, `policy.guardrail_recipient_blocked`, `policy.guardrail_auto_reply_blocked` | Check `send_mode`, `Idempotency-Key`, domain allow/blocklists, or RFC 3834 reply safety |
