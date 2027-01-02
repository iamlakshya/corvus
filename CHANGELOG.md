# Changelog

All notable changes to Corvus are documented here. Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [0.2.1] - 2027-01-02

### Fixed

- **Archived Gmail messages without a label are visible again.** Corvus stored them, but hid them from lists, conversations, and search, because they are in no folder. Tokens with `allowed_containers` or `denied_containers` still do not see them. Nothing needs to be imported again.

## [0.2.0] - 2027-01-02

### Removed

- **Messages between coding agents are now a project of their own: [Roost](https://github.com/iamlakshya/roost).** Corvus is only about your email again. Gone are `/v1/agent-mail/*`, `/a2a/*`, `/.well-known/agent-card.json`, the MCP tools `agent_*`, `mailctl agent`, `agent-hook`, `agent-reconcile`, and `plugin`, the flags `--spotlight`, `--no-spotlight`, and `mailctl mcp --runtime`, the `CORVUS_AGENT_*` variables, the `agent_mail:*` capabilities, the `agent_mail_only` preset, and exit code `6`.

### Changed

- `/llms.txt` now explains to an agent how to read and answer email.
- The error `policy.human_plane_denied` no longer exists. Callers without the access they need get another `403`, such as `policy.denied`.
- Event streams need `events:read`. Until now, `agent_mail:read` was enough to connect. Every preset includes `events:read`, so this concerns only tokens with a `custom` policy.

### Upgrading

- **Nothing is deleted.** Messages between agents stay in the database, and nothing reads them any more. Roost starts empty and does not import them.
- **Your accounts, mail, and tokens keep working.** Tokens with the `agent_mail_only` preset may do nothing any more, so revoke them. `CORVUS_INITIAL_PRESET=agent_mail_only` is refused at startup.
- **Remove the plugins that `mailctl plugin install` added** to your coding agents, because their hooks call a command that no longer exists.

## [0.1.5] - 2027-01-02

### Added

- **Everything a full mail app needs**, described screen by screen in [Build a Mail App](docs/mail-client.md):
  - **Inbox:** `GET /v1/threads` lists conversations of several accounts together. Message lists can be filtered by unread, starred, and date.
  - **Conversations:** `GET .../threads/{id}/messages` returns every message with its body, and `GET .../messages/{id}/source` the original with all headers. Message content now reports unsubscribe links, one-time codes, and whether the sender is genuine.
  - **Actions:** `POST .../messages/bulk` changes up to 200 messages or whole threads, `POST /v1/audit/undo` undoes them together, and `POST .../messages/{id}/inbox` brings mail back from the archive, trash, or spam.
  - **Writing:** `POST .../messages/{id}/draft` starts a reply or forward with everything filled in. `GET /v1/contacts/suggest` suggests recipients learned from your mail. Signatures, sender identities, and templates can be stored per account.
  - **Undo send:** `GET` and `DELETE .../scheduled-sends` show outgoing mail and take it back. Until now, a held message could not be stopped.
  - **Organizing:** folders and labels can be renamed, folders deleted, searches saved, and snoozes and reminders listed.
  - **State:** `GET .../sync` tells how far an import is and whether an account must be connected again. `GET /v1/events/cursor` lets an app follow changes without replaying the whole history.
- Events for drafts (`draft.created`, `draft.updated`, `draft.deleted`), for taking mail back (`outbox.cancelled`), and for expired logins (`account.reauthorization_required`, `account.reauthorized`).
- Search results can be paged through, and drafts can refuse an edit based on an old version (`expected_version`).

### Fixed

- **One expired Gmail login no longer stops the other accounts:** They shared a lockout of up to 5 hours, which also blocked connecting the account again.
- **Blocked senders, snoozes, and reply reminders now react to new mail.** Nothing applied them when mail arrived.
- **Lists are right immediately after a change.** An archived or read conversation stayed in the inbox list until the next sync.
- **Folder counts are real.** They were always 0 for Gmail, because its label list leaves them out.
- **Trashing a sent message** no longer asks Gmail to remove the `SENT` label, which it manages itself.
- Trouble at Google is no longer reported as an expired login.

### Changed

- **People can answer mailing lists and automatic mail.** Loop protection now applies only to agents and automations. It also takes effect for the first time, because Corvus now recognizes such mail as it is synced.
- **Page cursors are safe to put in a URL.** Cursors from an earlier version are refused with `request.invalid_cursor`, so load the list again.
- **OpenAPI:** file downloads and uploads are described as binary data, and the Agent Mail send operation is now called `send_agent_message`, because two operations shared a name.

## [0.1.4] - 2027-01-02

### Fixed

- **Large imports stay fast on SQLite:** Adding, updating, or deleting a message read the whole search index, which slowed an import from 90 messages a minute to 15 once the index no longer fitted in memory. The first start after this update adds a small lookup table. Earlier versions cannot open the database after that, so back it up first.
- **Searches that use only filters are fast and show the newest mail first**, such as `is:unread newer_than:30d`. They read the whole index on SQLite, and returned mail in import order, or by an unrelated score on PostgreSQL.

## [0.1.3] - 2027-01-01

### Added

- **Everything a mail app needs to read and answer mail:**
  - `GET /v1/search` searches every account the caller can read, with Gmail-style filters.
  - `GET /v1/accounts/{acc}/messages/{id}/content` returns the full message with its formatting and attachment list.
  - `GET /v1/accounts/{acc}/attachments/{id}` downloads an attachment.
  - `/v1/accounts/{acc}/drafts/{id}/attachments` lists, adds, and removes files that go out with a draft, up to 15 MiB in total.

### Fixed

- **Changes made in Gmail no longer duplicate mail, and deletions now reach Corvus:** Corvus could not find its own copy of a Gmail message again, so every read, star, or label change added a second copy, and deleted mail stayed. An interrupted import now also continues without duplicates or missing attachments.
- **Synced mail is searchable:** Gmail sync never added mail to the search index, so search, including the MCP tool, found nothing. Mail imported by an earlier version becomes searchable once it changes in Gmail or is imported again.
- **Sent drafts leave Gmail's Drafts folder:** Corvus deleted only its own copy of a draft after sending it.
- **Drafts are sent with their attachments** instead of silently without them.
- **Search reports when more messages match** than the limit allows.

### Changed

- **Stored email keeps its formatting:** Sanitized HTML now keeps layout tables, colours, and safe inline CSS. Mail imported by an earlier version stays plain until it changes in Gmail or is imported again.
- **Queued mail takes about a third of the space**, so sends with attachments need less memory.
- **Accounts that are up to date sync every 30 seconds by default instead of every 60:** Set `CORVUS_MAIL_SYNC_INTERVAL_SECS` to change it.

## [0.1.2] - 2027-01-01

### Changed

- **Accounts that are up to date sync every 60 seconds instead of every 2:** Set `CORVUS_MAIL_SYNC_INTERVAL_SECS` to change it. Imports now run without a break between pages, and a failed sync waits for the next scheduled one.
- **Reply-aware scheduled sends check for new mail first:** With `cancel_if_replied`, the worker syncs the account just before sending, so a reply that arrived since the last sync still cancels the send.

### Fixed

- **Gmail push notifications start a sync:** `POST /v1/accounts/{acc}/gmail/pubsub` recorded a wakeup that no worker acted on. Workers now sync the account within `CORVUS_WORKER_INTERVAL_MS`, including when another process records the wakeup.

### Security

- **HTML sanitizer update:** Updated `ammonia` to 4.2.9 for RUSTSEC-2026-0756. Corvus was not affected because it never enables `filter_style_properties`.

### Documentation

- Corrected the README, which listed Pub/Sub as wired. Corvus will receive Gmail notifications by Pub/Sub pull, and HTTP push is deferred ([ADR 0004](docs/adr/0004-gmail-change-notifications-by-pubsub-pull.md)).

## [0.1.1] - 2026-12-31

### Added

- **Demo mode & CLI flags (`corvusd`):** Added `corvusd --demo` to boot an ephemeral SQLite sandbox pre-seeded with sample human mail, a pending AI triage approval, and an isolated Agent Mail swarm (cleaned up on shutdown), plus `corvusd --version` and `corvusd --help`.
- **Scheduled-send dispatch & reply-aware cancellation:** Wired `WorkerLoop` to dispatch due scheduled sends (`process_due_scheduled_sends`) and exposed `cancel_if_replied` on `POST /v1/accounts/{acc}/messages/send`, `POST /v1/accounts/{acc}/messages/{id}/reply`, `POST /v1/accounts/{acc}/drafts/{id}/send`, and `mailctl` (`--cancel-if-replied`) to cancel pending scheduled sends automatically when a reply arrives on the thread first.
- **Clean-room provider autodiscovery:** Added `POST /v1/providers/discover` (`admin`-gated, SSRF-safe via `EndpointRuntime`, with `offline_only` zero-network mode) and `mailctl accounts discover <email> [--offline-only]` backed by `drivers-mail` (well-known provider table, DNS MX suffix mapping, RFC 8620 `/.well-known/jmap`, domain autoconfig XML, and Mozilla ISPDB).
- **Driver error taxonomy & automatic cursor reset:** Added `DriverError::Rejected` and `DriverError::CursorExpired`, with `SyncSupervisor` automatically clearing expired sync checkpoints and recovering cleanly on the next baseline pass.
- **Driver conformance suite (`driver-conformance`):** Added the 23rd workspace crate verifying Gmail, Microsoft Graph, JMAP, and IMAP/SMTP `MailDriver` implementations against shared protocol-neutral behavioral invariants.
- **Optional zero-API-key local CLI AI backend (`ai-translate`):** Added `LocalCliAiBackend` supporting local `claude` and `codex` CLI invocations with bounded timeouts and CSPRNG prompt spotlighting.
- **Release installer & disk maintenance scripts:** Added `scripts/install.sh` (SHA-256 verified GitHub Releases installer for Linux/macOS) and `scripts/disk_clean.py` (dry-run-by-default Cargo cache and stale worktree cleaner).

### Changed

- **Build & CI toolchain configuration:** Configured `[profile.dev]` and `[profile.release]` with `debug = "line-tables-only"` to preserve file:line backtraces while reducing local `target/` disk footprint, and pinned CI and Docker builds to Rust `1.100.1`.

### Fixed

- **Gmail imports no longer exceed Google's quota:** Raw message and attachment downloads were counted at 5 quota units instead of the 60 and 20 Google charges, so importing any mailbox of about 100 messages or more was throttled and restarted from the beginning of the page. Imports now stay within 6,000 units per minute, which is about 90 messages per minute.
- **Slow syncs save their progress:** `SyncSupervisor` renews its lease while a pass is running, so a pass longer than 60 seconds no longer loses its checkpoint. Gmail imports also save progress every 25 messages instead of every 100.
- **Background sync no longer blocks other work:** `corvusd` runs mail sync separately from scheduled sends, reminders, and webhooks, waits as long as the provider asks after a rate limit, and stops a running sync promptly on shutdown.
- **`gmail connect` and `POST /v1/accounts/{acc}/sync` return after one page:** The background worker imports the rest, so a large mailbox no longer runs past the `mailctl` timeout.

### Security

- **HTML sanitizer update:** Updated `ammonia` to 4.2.8 for RUSTSEC-2026-0716. Corvus was not affected because it never allows the `math` or `set` tags.

## [0.1.0] - 2026-12-13

### Added

- **Workspace foundation (`0.1.0`):** Rust 2024 workspace enforcing `#![forbid(unsafe_code)]`, denied `unwrap_used`/`expect_used`, and dual MIT / Apache-2.0 licensing.
- **Core daemon (`corvusd`) & persistence:** OpenAPI 3.1 HTTP API, Scalar UI (`/docs`), SSE (`/v1/events/stream`), WebSocket (`/v1/ws`), Standard Webhooks v1 dispatcher, HKDF-SHA256 + AES-256-GCM credential vault (`KeyringVault`), local POSIX and S3-compatible blob CAS, and SQLite (`storage-sqlite`) + PostgreSQL 17 / Neon (`storage-postgres`) storage adapters verified via `storage-conformance`.
- **Google OAuth 2.0 PKCE & Gmail REST API v1:** Live daemon enrollment (`POST /v1/providers/google/oauth/start`, `POST /v1/accounts/{acc}/gmail/connect`, `DELETE .../gmail/disconnect`), incremental sync (`POST /v1/accounts/{acc}/sync`), Google Cloud Pub/Sub watch/wakeup (`.../gmail/watch`, `.../gmail/pubsub`), official Google host pinning, verify-before-persist bindings, automatic restore on restart, and `mailctl gmail` commands.
- **Isolated Agent Mail plane (`/v1/agent-mail/*`):** Opt-in per-session mailboxes with heartbeat liveness and terminal `410 Gone` archival, fan-out `#channels`, atomic `read`/`ack`/`nack` delivery receipts, dedicated SSE stream (`/v1/agent-mail/events/stream`), `agent_mail_only` preset, strict thread/task participation checks, and isolated `agent_blobs` ownership registry.
- **Google A2A v1.0 HTTP+JSON & SSE gateway:** Inbound hub and per-agent discovery cards (`/.well-known/agent-card.json`, `/a2a/agents/{handle}/.well-known/agent-card.json`), `message:send`, `message:stream`, `tasks` list/get/subscribe/cancel, and SSRF-protected outbound A2A discovery and send (`/v1/agent-mail/a2a/discover`, `/v1/agent-mail/a2a/send`, `mailctl agent a2a`).
- **Zero-MCP coding-agent plugins & discovery:** Progressive-disclosure `SKILL.md` + native lifecycle hooks (`mailctl agent-hook`) + session reconciliation (`mailctl agent-reconcile`) + cross-runtime installer (`mailctl plugin install agy|claude|codex|all`) for Antigravity, Claude Code, and Codex CLI, plus unauthenticated `GET /llms.txt` and scoped `GET /v1/agent-mail/openapi.json` discovery endpoints.
- **Optional MCP surface (`/mcp` & `CORVUS_ROLE=mcp`):** Co-hosted Streamable HTTP `/mcp`, dedicated `CORVUS_ROLE=mcp` (`http` and `stdio` transports with live principal revocation checks), and opt-in `--with-legacy-mcp` plugin mode backed by the `mailctl mcp` stdio-to-HTTP bridge.
- **Operator & agent CLI (`mailctl`):** Full command suite across `auth`, `status`, `policy`, `accounts`, `gmail`, `mail`, `approvals`, `webhooks`, `events`, `agent`, `agent-hook`, `agent-reconcile`, `plugin`, `mcp`, and `completion`, with JSON/table/YAML rendering, pure-Rust `--jq` filtering, `--spotlight` prompt-injection framing, and semantic exit codes `0..6`.
- **Security hardening:** 4-layer permission intersection + `ResourceScope` + `L5 GuardrailGate` (`VerifiedOutbound<T>`), per-output 128-bit CSPRNG spotlighting (`NonceSpotlighter` in `core-model`, wired into `mailctl agent`, `mailctl agent-hook`, and `/mcp`), and 4-stage SSRF-hardened `EndpointRuntime`.
- **Standalone library crates:** IMAP/SMTP/MTA/POP3/local archive (`drivers-mail`), JMAP (`drivers-jmap`), Microsoft Graph (`drivers-cloud-mail`), calendars (`calendar-engine`), contacts (`contacts-engine`), files (`files-engine`), rules/Sieve/OOO/cloud links (`rules-engine`), translation/AI (`ai-translate`), and importers/snapshots (`migration-snapshots`).
- **Release distribution:** Prebuilt release archives (`x86_64` / `aarch64` Linux and macOS) with SHA-256 checksums, CycloneDX SBOMs, and native multi-arch container images (`ghcr.io/iamlakshya/corvus`).

[Unreleased]: https://github.com/iamlakshya/corvus/compare/v0.1.5...HEAD
[0.1.5]: https://github.com/iamlakshya/corvus/compare/v0.1.4...v0.1.5
[0.1.4]: https://github.com/iamlakshya/corvus/compare/v0.1.3...v0.1.4
[0.1.3]: https://github.com/iamlakshya/corvus/compare/v0.1.2...v0.1.3
[0.1.2]: https://github.com/iamlakshya/corvus/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/iamlakshya/corvus/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/iamlakshya/corvus/releases/tag/v0.1.0
