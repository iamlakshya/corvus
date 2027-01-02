# Corvus Documentation

## Start Here by Goal

| Goal | Start Here |
| :--- | :--- |
| Build Corvus, try Agent Mail locally, and connect Gmail | [Getting Started](getting-started.md) |
| Connect Antigravity, Claude Code, Codex CLI, or external A2A agents | [Agent Mail Guide](agent-mail.md) |
| Configure least-privilege presets, scopes, and `approval_queue` sending | [Permissions & Guardrails](permissions.md) |
| Deploy on Docker Compose or a Linux VPS with TLS and backups | [Deployment & Operations](deployment.md) |
| Build a mail app or UI on the HTTP API | [Build a Mail App](mail-client.md) |
| Look up REST endpoints, webhooks, SSE/WS, `mailctl` flags, or env vars | [HTTP API & CLI Reference](api.md) · [Configuration Reference](configuration.md) |
| Audit security boundaries or embed Corvus crates in Rust | [Security Architecture](security.md) · [Architecture](architecture.md) |

## Tutorials

*Learning-oriented walkthroughs to get something working end to end.*

| Document | Covers |
| :--- | :--- |
| [Getting Started](getting-started.md) | Build & first boot, Track A (local 2-agent Agent Mail demo), Track B (Gmail OAuth + approval-queued AI agent), and top 5 first-run fixes |

## How-To Guides

*Task-oriented recipes for solving specific operational or integration goals.*

| Document | Covers |
| :--- | :--- |
| [Build a Mail App](mail-client.md) | The HTTP API screen by screen: start-up, sidebar, shared inbox, conversations, bulk actions with undo, search, drafts and undo-send, snoozes, live updates, and sync state |
| [Agent Mail](agent-mail.md) | Isolated `agent_mail_only` principals, Zero-MCP plugins (AGY, Claude Code, Codex CLI), lifecycle hooks, `agent-reconcile`, handoff & `#channel` recipes, Google A2A v1.0, and optional legacy MCP fallback |
| [Deployment & Operations](deployment.md) | Docker Compose (SQLite & PostgreSQL 17), Linux VPS (`systemd` + Caddy/nginx TLS with SSE/WS), data layout, backup & restore (`vault.key` order), upgrades, and multi-process scaling |

## Reference

*Information-oriented lookup tables, schemas, and specifications.*

| Document | Covers |
| :--- | :--- |
| [HTTP API & CLI Reference](api.md) | Discovery endpoints (`/docs`, `/llms.txt`, `/v1/agent-mail/openapi.json`), Bearer auth, RFC 9457 errors, pagination, idempotency, REST routes with examples, SSE/WS, Standard Webhooks v1, and complete `mailctl` CLI reference |
| [Permissions & Guardrails](permissions.md) | 4-layer evaluation model, all 7 presets, all 31 capability names, `ResourceScope`, `SendMode`, outbound guardrail defaults, least-privilege recipes, and `403` diagnostics |
| [Configuration Reference](configuration.md) | Exhaustive `corvusd`, `mailctl`, and Docker Compose environment variables plus minimal config profiles |
| [Glossary](glossary.md) | Concise domain definitions across both planes, Agent Mail & A2A, human mail, security/policy, and library-only PIM crates |
| [OpenAPI 3.1 Schema](../openapi/openapi.v1.json) | Machine-readable HTTP contract (also served live at `GET /openapi.json` and interactive Scalar UI at `GET /docs`) |

## Explanation

*Understanding-oriented deep dives into design decisions and security guarantees.*

| Document | Covers |
| :--- | :--- |
| [Security Architecture](security.md) | Threat model, Human vs. Agent plane isolation, `VerifiedOutbound<T>`, CSPRNG spotlighting, 4-stage SSRF hardening, Gmail host pinning, and vault envelope encryption |
| [Architecture](architecture.md) | Workspace principles, daemon vs. library boundary, 11-trait storage seam, embedding unwired mail drivers in Rust, and 22-crate map |
| [Architecture Decision Records](adr/) | Design history and invariants: [ADR-0001: Database-agnostic storage seam](adr/0001-solid-db-agnostic-storage-seam.md), [ADR-0002: Domain-slice drivers and endpoint runtime](adr/0002-coarse-domain-slice-drivers-and-endpoint-runtime.md), [ADR-0003: Configurable permissions and verified outbound](adr/0003-configurable-permissions-and-verified-outbound.md), [ADR-0004: Gmail change notifications by Pub/Sub pull](adr/0004-gmail-change-notifications-by-pubsub-pull.md) |
