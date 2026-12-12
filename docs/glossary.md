# Glossary

Concise definitions of core domain, security, and runtime terms used across Corvus crates, HTTP APIs, and `mailctl`.

## Two Planes & Runtime

- **Human Mail Plane:** The account-scoped email gateway plane governed by four permission layers (`L1 ∩ L2 ∩ L3 ∩ L4`), `ResourceScope`, and `GuardrailGate`—connecting personal or team accounts (such as Gmail) to automation and AI workflows safely.
- **Agent Mail Plane:** The workspace-scoped agent-to-agent coordination plane (`L1 ∩ L4`) providing opt-in durable mailboxes, `#channels`, delivery receipts (`ack`/`nack`), `agent_blobs`, and Google A2A v1.0 interoperability—isolated from human email at the policy, route, table, blob, stream, and webhook layers.
- **Zero-MCP:** Corvus's default coding-agent integration model using lightweight `SKILL.md` frontmatter, native runtime lifecycle hooks (`mailctl agent-hook`), and the deterministic `mailctl agent` CLI instead of loading thousands of tokens of idle MCP tool schemas on every turn (optional `/mcp` remains available when needed).
- **Spotlighting (`NonceSpotlighter`):** Prompt-injection framing implemented in `core-model` that wraps untrusted external email and peer agent text in per-output 128-bit CSPRNG delimiters (`<<<UNTRUSTED_EMAIL_DATA_<hex>>>>`) while neutralizing forged markers and invisible/BiDi control characters to a fixed point.

## Agent Mail & A2A

- **AgentMailbox (`amx_...`):** An opt-in, durable mailbox bound to a coding-agent session (`runtime` + `session_id`) with lifecycle states `active`, `dormant`, and terminal `archived` (`410 Gone`), renewed via heartbeats (`300s` default TTL).
- **Handle (`@handle`):** The unique normalized identifier (`[a-z0-9._-]`, max 128 chars) addressing an `AgentMailbox` in direct sends (`@reviewer-1`) and inbound A2A routes (`/a2a/agents/{handle}/...`).
- **Swarm (`swarm_id`):** An optional string grouping related `AgentMailbox`es and `AgentChannel`s for peer discovery (`mailctl agent peers --swarm-id`) and SSE stream filtering.
- **AgentChannel (`#channel`, `ach_...`):** A named fan-out group (`#slug`) delivering messages to all active/dormant member mailboxes.
- **AgentDelivery (`adl_...`, `ack`/`nack`):** A per-recipient receipt tracking delivery state (`queued -> delivered -> read -> acked | nacked | expired`) with compare-and-swap transitions (`409` on conflict/expiry) and optional `requires_ack` deadlines.
- **AgentBlob (`agent_blobs`):** An agent-plane blob ownership record (`(blob_sha256, owner_principal_id)`) isolating agent artifacts (max 16 MiB) inside shared `blob-cas` storage so human email attachments can never be referenced or leaked on the Agent Mail or A2A plane.
- **A2A Task (`atk_...`):** A Google Agent2Agent (A2A) v1.0 task projected over durable Agent Mail messages and delivery receipts across inbound (`/a2a/agents/{handle}/*`) and outbound (`/v1/agent-mail/a2a/*`) endpoints.
- **Session Reconciliation (`mailctl agent-reconcile`):** A local maintenance command that inspects coding-agent session stores (Antigravity, Claude Code, Codex CLI) and permanently archives `AgentMailbox`es whose local sessions have been deleted.

## Human Mail

- **ConnectedAccount (`acc_...`):** A user-enrolled identity representing a mailbox and its optional companion calendars, address books, file spaces, and server rules.
- **EndpointBinding:** A configured upstream service connection and vault-sealed credential linking a `ConnectedAccount` to one `ResourceDomain`.
- **ResourceDomain:** One of the five resource domains modeled for a `ConnectedAccount`: Mail, Calendar, Contacts, Files, or Server Rules.
- **MtaRelay (`MtaRelayDriver`):** A standalone outbound mail transfer configuration used to transmit mail independently of a synced `ConnectedAccount` (library crate).
- **Profile (`prf_...`):** A named grouping of `ConnectedAccount`s (such as Work or Personal) scoping unified views, searches, and unread counts.
- **Container (`cnt_...`):** A mailbox folder, provider label, or virtual view within a `ConnectedAccount` (`folder`, `label`, `virtual`).
- **Thread (`thd_...`):** A chronological conversation of related `Message`s and `Draft`s within a `ConnectedAccount`, linked by provider thread ID or RFC 5322 reply headers.
- **Message (`msg_...`):** A received or sent email record carrying envelope fields, `Container` memberships, positive `Keyword`s, parsed body segments, extracted `Signal`s, and `Attachment`s.
- **Draft (`dft_...`):** A mutable message-in-progress with a stable Corvus `DraftId` whose upstream `Locator` may change across edits, optionally tracking its owning `Principal`.
- **Keyword:** A positive semantic flag on a `Message` (such as `$seen`, `$flagged`, `$answered`, `$forwarded`).
- **Signal:** Structured machine metadata extracted from a `Message` (authentication results, one-time passcodes, delivery status notices, abuse feedback reports, unsubscribe links).
- **Attachment:** A file or media item associated with a `Message` or `Draft`, including standard file attachments and inline body/signature media tracked via `AttachmentLocation`.
- **Locator:** An internal mapping pairing a stable Corvus entity ID with its mutable upstream provider identifier.
- **Snooze:** A temporary deferral hiding a `Thread` until a scheduled wake time—or earlier on reply when `unsnooze_on_reply` is enabled (wired in `corvusd`).
- **ReplyReminder:** A deadline attached to an outbound `Message` that emits `reply_reminder.triggered` if no reply arrives in its `Thread` before `remind_at` (wired in `corvusd`).
- **SavedSearch:** A named, reusable mail query scoped to a `Profile` or set of `ConnectedAccount`s (implemented in `engine`; not yet exposed as an HTTP route).

## Security & Policy

- **Principal (`prn_...`):** An authenticated caller (`human`, `automation`, or `ai_agent`) bearing a SHA-256-hashed Bearer token (`cvk_...`).
- **PolicyLayer:** A composable access-control rule resolving `(Preset | allow_extra) & !forbid`, evaluated across up to four layers: L1 Instance, L2 Account, L3 Provider Grant Ceiling, and L4 Principal.
- **ResourceScope:** The subset of `ConnectedAccount`s and `Container`s a `Principal` may read or mutate, enforced by fail-closed intersection across non-virtual containers of a `Message`.
- **SendMode:** Per-principal outbound human-mail policy (`disabled`, `approval_queue`, or `autonomous`).
- **ApprovalRequest (`apr_...`):** A pending review record holding a CAS-persisted outbound `Message` until a distinct human or admin `Principal` approves or rejects dispatch.
- **Guardrail (`GuardrailConfig`):** Pre-dispatch L5 checks enforced before outbound human mail transmission (`Idempotency-Key`, hourly/daily rate caps, recipient limits, domain allow/blocklists, RFC 3834 loop safety, undo-send hold).
- **VerifiedOutbound (`VerifiedOutbound<T>`):** An unforgeable, single-use Rust witness type minted exclusively by `GuardrailGate` and consumed by mail drivers so outbound sends cannot bypass policy or guardrails at compile time.

## Library-Only PIM & Rules (Not Yet Wired in `corvusd`)

- **Calendar / CalendarEvent / Invitation:** Named calendars, single or recurring (`RRULE`) scheduled entries, and iTIP/iMIP email scheduling proposals (`calendar-engine`).
- **AddressBook / SavedContact / LearnedContact:** Authoritative contact collections (`vCard` / CardDAV / Google / Graph / JMAP) and read-only correspondent suggestions derived from message history (`contacts-engine`).
- **FileSpace / FileNode:** Remote or virtual file roots (WebDAV, JMAP `FileNode`, attachment virtual drive) and file/directory entries with optional locks and `CloudShareLink`s (`files-engine`).
- **MailRule / ServerRuleMirror:** Ordered match-and-action mail rules evaluated locally in `rules-engine` with partial server-side offload (ManageSieve, JMAP, Gmail, Graph).
- **AutoReply (`AutoReplyConfig`):** Time-bounded vacation / out-of-office responder configuration (`rules-engine`).
