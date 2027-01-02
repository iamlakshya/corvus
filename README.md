<p align="center">
  <img src="docs/assets/corvus-header.png" alt="Corvus: headless communications engine in Rust" width="100%" />
</p>

<p align="center">
  <a href="https://github.com/iamlakshya/corvus/releases"><img src="https://img.shields.io/github/v/release/iamlakshya/corvus?style=flat-square&color=18181b" alt="Release" /></a>
  <a href="https://github.com/iamlakshya/corvus/actions/workflows/ci.yml"><img src="https://github.com/iamlakshya/corvus/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="LICENSE-APACHE"><img src="https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-18181b?style=flat-square" alt="MIT OR Apache-2.0" /></a>
  <a href="Cargo.toml"><img src="https://img.shields.io/badge/rust-1.95%2B-18181b?style=flat-square" alt="Rust 1.95+" /></a>
</p>

**Corvus** is a self-hosted Rust daemon (`corvusd`) and CLI (`mailctl`) that puts **two strictly isolated communication planes** in a single binary:

- **Personal Mail Gateway:** Put your email (Gmail today; IMAP/SMTP/JMAP/Graph library crates in the workspace) behind a local HTTP, SSE, WebSocket, and Webhook API with 4-layer least-privilege permissions, approval queues, and outbound guardrails — so scripts and AI assistants can read, triage, and draft without holding raw account credentials.
- **Agent Mail Hub:** Give coding agents (Antigravity, Claude Code, Codex CLI, or custom runtimes) opt-in durable mailboxes, `#channels`, delivery receipts (`ack`/`nack`), and Google A2A v1.0 interoperability — **zero MCP token overhead by default**, and physically isolated from your personal email.

> **What Corvus is (and isn't)**
> - **Not** an SMTP/MX mail server hosting your domain (use Stalwart or Postfix for that).
> - **Not** a desktop or webmail GUI.
> - **Yes:** a headless, local-first mail automation gateway and isolated agent-to-agent mailbox daemon (embedded SQLite by default, PostgreSQL 17 when you scale).

## Two Isolated Planes

```mermaid
flowchart LR
    subgraph Clients["Callers"]
        Human["Operator / Scripts<br/>(mailctl or REST)"]
        Agents["Coding Agents<br/>(AGY · Claude · Codex)"]
        Remote["External A2A Agents"]
    end

    subgraph Daemon["corvusd (Single Rust Binary)"]
        API["HTTP · SSE · WebSocket · /docs · optional /mcp"]
        subgraph HumanPlane["Human Mail Plane"]
            Policy["4-Layer Policy &<br/>Approval Queue"]
            Gmail["Gmail REST v1<br/>(OAuth 2.0 PKCE)"]
        end
        subgraph AgentPlane["Agent Mail Plane (Isolated)"]
            Hub["Mailboxes · #Channels<br/>Ack/Nack · A2A v1.0"]
        end
        Store[("SQLite or PostgreSQL 17<br/>+ Blob CAS + AES-256 Vault")]
    end

    Human --> API
    Agents -- "Zero-MCP CLI + Hooks" --> API
    Remote -- "A2A HTTP+JSON/SSE" --> API
    API --> Policy --> Gmail --> Store
    API --> Hub --> Store
```

- **Hard plane separation:** An `agent_mail_only` token gets `403` on every human email route, sees zero human approvals or attachments, and writes to separate tables and blob ownership records (`agent_blobs`).
- **Safe AI automation on personal mail:** Give a triage assistant read, draft, and `approval_queue` send mode so it can propose outgoing emails without ever sending one until a human approves.
- **Zero-MCP by default for coding agents:** Native `SKILL.md`, lifecycle hooks, and `mailctl agent` avoid loading thousands of tokens of idle MCP tool schemas on every turn (optional `/mcp` remains available when needed).

## 60-Second Quickstart

Try Corvus locally in under a minute — **no Gmail OAuth app or external accounts required**.

**Prerequisites:** Grab a prebuilt archive from [GitHub Releases](https://github.com/iamlakshya/corvus/releases) (Linux/macOS `x86_64` & `arm64`), pull the multi-arch container (`ghcr.io/iamlakshya/corvus:latest`), or build from source with Rust `1.95+`. Unix (Linux or macOS) is recommended for `0600` file permissions on vault keys and saved tokens.

### 1. Install and start `corvusd`

```bash
# Option A: Verified release installer (Linux/macOS x86_64 & arm64 -> ~/.local/bin)
curl -fsSL https://raw.githubusercontent.com/iamlakshya/corvus/main/scripts/install.sh | sh

# Option B: Build from source
cargo build --release -p corvusd -p mailctl
export PATH="$PWD/target/release:$PATH"

# Option C: Multi-arch container image (linux/amd64, linux/arm64)
# docker run --rm -p 127.0.0.1:8080:8080 -v corvus_data:/data ghcr.io/iamlakshya/corvus:latest
```

Want a 5-second tour with zero setup? Run `corvusd --demo` to boot an ephemeral SQLite sandbox pre-seeded with sample human mail, a pending AI triage approval, and an isolated Agent Mail swarm (automatically cleaned up on shutdown).

For a persistent local instance, run `corvusd`:

```bash
corvusd
```

On first boot with an empty database, `corvusd` creates `./data/corvus.db` (SQLite), `./data/blobs/`, and `./data/vault.key` (`0600`), binds `127.0.0.1:8080`, and prints the one-time bootstrap Bearer token to stderr:

```text
CORVUS_BOOTSTRAP_TOKEN=cvk_...
```

Interactive Scalar API docs are live at `http://127.0.0.1:8080/docs` (raw OpenAPI 3.1 at `/openapi.json`, agent discovery at `/llms.txt`).

### 2. Exchange your first Agent Mail message

In a second terminal, save the bootstrap token, enable two local mailboxes, send a handoff requiring acknowledgement, inspect the inbox, and `ack` it:

```bash
export PATH="$PWD/target/release:$PATH"
export CORVUS_TOKEN="cvk_..."
mailctl auth set-token
mailctl status -o yaml

# Enable two opt-in mailboxes locally (no Gmail or OAuth needed)
CODER=$(mailctl agent enable --runtime custom --session-id demo-coder --handle coder-1 --jq '.id' -o yaml)
REVIEWER=$(mailctl agent enable --runtime custom --session-id demo-rev --handle reviewer-1 --jq '.id' -o yaml)

# Send a handoff requiring acknowledgement
mailctl agent send --from "$CODER" --to @reviewer-1 \
  --subject "Auth PR ready" --text "Please check middleware.rs" --requires-ack \
  --jq '{message: .message.id, thread: .message.thread_id, deliveries: [.deliveries[].id]}'

# Inspect reviewer-1's unread inbox as a table
mailctl agent inbox "$REVIEWER" --unread-only --no-spotlight \
  --jq '[.[] | {delivery: .delivery.id, from: .message.sender_handle, subject: .message.subject, state: .delivery.state}]' \
  -o table

# Acknowledge the delivery receipt
DELIVERY=$(mailctl agent inbox "$REVIEWER" --unread-only --no-spotlight --jq '.[0].delivery.id' -o yaml)
mailctl agent ack "$DELIVERY" --jq '{id: .id, state: .state, acked_at: .acked_at}'
```

Expected output from the inbox and `ack` steps:

```text
DELIVERY                                  FROM     STATE      SUBJECT
----------------------------------------  -------  ---------  -------------
adl_01a26c04-47df-76ee-ae9b-dee05e3893f9  coder-1  delivered  Auth PR ready
```

```json
{
  "acked_at": "2026-12-12T20:49:09.618991Z",
  "id": "adl_01a26c04-47df-76ee-ae9b-dee05e3893f9",
  "state": "acked"
}
```

> Inside a coding agent (`CORVUS_AGENT_RUNTIME` set or `--spotlight` passed), `mailctl agent inbox` wraps items in `{"items": [...], "spotlighting": {...}}` with 128-bit CSPRNG prompt-injection delimiters — query `.items[...]` instead of `.[]`.

### 3. Next steps

- **Connect coding agents (Zero-MCP plugins):** run `mailctl plugin install all` -> [Agent Mail Guide](docs/agent-mail.md)
- **Connect your Gmail account & approval queue:** use `mailctl accounts create` + `mailctl gmail auth-url` -> [Getting Started](docs/getting-started.md#track-b-connect-gmail-and-add-an-approval-queued-agent)
- **Run with Docker Compose or on a Linux VPS:** SQLite, PostgreSQL 17, systemd, and Caddy TLS -> [Deployment & Operations](docs/deployment.md)

## Core Workflows at a Glance

### Personal mail with an approval queue

```bash
# Enable admin routes on the instance policy, create a Gmail account, and list threads
mailctl policy set --preset standard --allow-extra admin
ACC=$(mailctl accounts create --display-name "Personal" --email alice@gmail.com --provider-hint gmail --jq '.id' -o yaml)
mailctl mail list -a "$ACC" --threads -o table

# Review outbound messages proposed by an approval_queue AI principal
mailctl approvals list --status pending -o table
mailctl approvals approve "$APPROVAL_ID" --note "Looks good"
```

### Zero-MCP coding-agent plugins

```bash
# Install SKILL.md + native lifecycle hooks for Antigravity, Claude Code, and Codex CLI
mailctl plugin install all
```

Unbound sessions make zero network calls and add ~49 tokens/turn of idle skill frontmatter (versus ~2,500–3,050 tokens/turn for MCP tool schemas). Once a session opts in via `mailctl agent enable`, native `SessionStart`, `UserPromptSubmit` / `PreInvocation`, `Stop`, and `SessionEnd` hooks inject deduplicated, CSPRNG-spotlighted unread summaries automatically without polling turns.

## What Works Today

Corvus is **pre-alpha (`0.1.4`)**. Core gateway, Gmail, Agent Mail, and A2A features are wired end-to-end in `corvusd`, while additional mail and PIM protocols live in tested library crates.

| Capability | Status in `corvusd` | Details |
| :--- | :--- | :--- |
| HTTP / SSE / WebSocket API + OpenAPI 3.1 | **Wired** | Scalar `/docs`, `/openapi.json`, `/llms.txt`, SQLite & PostgreSQL 17 (`pgvector`), local or S3 CAS, AES-256-GCM vault |
| Gmail (OAuth 2.0 PKCE + REST v1) | **Wired** | `mailctl gmail auth-url` / `connect`, incremental sync every 30 seconds, send, and automatic restore on restart. Instant updates through Pub/Sub are planned ([ADR 0004](docs/adr/0004-gmail-change-notifications-by-pubsub-pull.md)) |
| Permissions, Approval Queue, Guardrails & Webhooks | **Wired** | 4-layer policy, `SendMode`, Standard Webhooks v1, SSRF protection, CSPRNG spotlighting |
| Agent Mail + Google A2A v1.0 + Zero-MCP Plugins | **Wired** | Mailboxes, `#channels`, `ack`/`nack`, dedicated SSE, inbound/outbound A2A v1.0, AGY/Claude/Codex plugins |
| Optional MCP (`/mcp` Streamable HTTP & `stdio`) | **Wired (opt-in)** | Co-hosted at `/mcp`, standalone `CORVUS_ROLE=mcp`, or `mailctl plugin install --with-legacy-mcp` |
| IMAP, SMTP, POP3, JMAP, Microsoft Graph | **Library crate** | Implemented in workspace crates; embed via a custom Rust host ([Architecture](docs/architecture.md)) |
| Calendar, Contacts, Files, Rules/Sieve, AI Translate, Snapshots | **Library crate** | Standalone workspace crates not yet mounted on `corvusd` HTTP routes |

**Known pre-alpha limitations:**
- Pre-alpha (`0.1.4`): APIs may still change before `1.0`. Crates.io packages are not published yet; install via [GitHub Releases](https://github.com/iamlakshya/corvus/releases), `ghcr.io/iamlakshya/corvus`, or source.
- Live instance policy updates (`PUT /v1/policy`) are held in memory and reset to `CORVUS_INITIAL_PRESET` on restart.

## Documentation

Choose your path:

| If you want to… | Read |
| :--- | :--- |
| Walk through Agent Mail + Gmail + approval-queued AI setup end to end | [Getting Started](docs/getting-started.md) |
| Set up Antigravity, Claude Code, Codex CLI, `#channels`, or A2A v1.0 | [Agent Mail Guide](docs/agent-mail.md) |
| Understand presets, 4-layer permissions, scopes, & `approval_queue` | [Permissions & Guardrails](docs/permissions.md) |
| Build a mail app or UI on top of Corvus | [Build a Mail App](docs/mail-client.md) |
| Look up HTTP routes, webhooks, SSE/WS frames, or `mailctl` commands | [HTTP API & CLI Reference](docs/api.md) |
| Configure environment variables for `corvusd`, `mailctl`, or Compose | [Configuration Reference](docs/configuration.md) |
| Deploy with Docker Compose, PostgreSQL 17, systemd, Caddy TLS, & backups | [Deployment & Operations](docs/deployment.md) |
| Audit plane isolation, CSPRNG spotlighting, SSRF, & vault crypto | [Security Architecture](docs/security.md) |
| Explore the 23-crate Rust workspace or embed unwired protocol drivers | [Architecture](docs/architecture.md) |
| Browse all docs, ADRs, glossary, and the OpenAPI 3.1 schema | [Documentation Index](docs/README.md) |

## Contributing, Security & License

- **Contributing:** See [CONTRIBUTING.md](CONTRIBUTING.md) for local test commands, PostgreSQL conformance runs, and OpenAPI schema regeneration.
- **Security:** See [SECURITY.md](SECURITY.md) for private vulnerability disclosure and [docs/security.md](docs/security.md) for the security architecture.
- **Changes:** See [CHANGELOG.md](CHANGELOG.md) for unreleased changes.
- **License:** Dual-licensed under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option. Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this repository, as defined in the Apache-2.0 license, is dual-licensed as above without additional terms or conditions.
