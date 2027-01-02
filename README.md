<p align="center">
  <img src="docs/assets/corvus-header.png" alt="Corvus: headless communications engine in Rust" width="100%" />
</p>

<p align="center">
  <a href="https://github.com/iamlakshya/corvus/releases"><img src="https://img.shields.io/github/v/release/iamlakshya/corvus?style=flat-square&color=18181b" alt="Release" /></a>
  <a href="https://github.com/iamlakshya/corvus/actions/workflows/ci.yml"><img src="https://github.com/iamlakshya/corvus/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="LICENSE-APACHE"><img src="https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-18181b?style=flat-square" alt="MIT OR Apache-2.0" /></a>
  <a href="Cargo.toml"><img src="https://img.shields.io/badge/rust-1.95%2B-18181b?style=flat-square" alt="Rust 1.95+" /></a>
</p>

**Corvus** is a self-hosted Rust daemon (`corvusd`) and CLI (`mailctl`) that puts your email behind a local HTTP, SSE, WebSocket, and webhook API. Mail apps, scripts, and AI assistants can read, sort, and draft through it without holding the credentials of your account. Each token has its own permissions, and sending can wait for your approval.

Gmail works today. IMAP, SMTP, JMAP, and Microsoft Graph are library crates in the workspace.

> **What Corvus is (and isn't)**
> - **Not** an SMTP/MX mail server hosting your domain (use Stalwart or Postfix for that).
> - **Not** a desktop or webmail GUI.
> - **Yes:** a headless, local-first mail gateway (embedded SQLite by default, PostgreSQL 17 when you scale).

## How It Works

```mermaid
flowchart LR
    Apps["Mail apps and scripts"]
    Assistants["AI assistants"]

    subgraph Daemon["corvusd (single Rust binary)"]
        API["HTTP · SSE · WebSocket · webhooks · MCP"]
        Policy["Permissions &<br/>approval queue"]
        Gmail["Gmail REST v1<br/>(OAuth 2.0 PKCE)"]
        Store[("SQLite or PostgreSQL 17<br/>+ files + encrypted vault")]
    end

    Apps --> API
    Assistants --> API
    API --> Policy --> Gmail --> Store
```

- **Your own copy:** Corvus syncs your mail into your own database, so apps and assistants never talk to Google.
- **Safe automation:** Give an assistant read, draft, and `approval_queue` send mode, and it can propose mail without ever sending any until a person approves.
- **Marked as untrusted:** Text from strangers is framed in MCP answers, so that an assistant does not mistake it for instructions.

> **Looking for messages between coding agents?** That was a part of Corvus until 0.1 and is now a project of its own: [Roost](https://github.com/iamlakshya/roost).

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

For a tour without any setup, run `corvusd --demo`. It starts with sample mail and a reply by an AI assistant that waits for approval, and removes everything when it stops.

For a persistent local instance, run `corvusd`:

```bash
corvusd
```

On first boot with an empty database, `corvusd` creates `./data/corvus.db` (SQLite), `./data/blobs/`, and `./data/vault.key` (`0600`), binds `127.0.0.1:8080`, and prints the one-time bootstrap Bearer token to stderr:

```text
CORVUS_BOOTSTRAP_TOKEN=cvk_...
```

Interactive Scalar API docs are live at `http://127.0.0.1:8080/docs` (raw OpenAPI 3.1 at `/openapi.json`, a guide for AI agents at `/llms.txt`).

### 2. Look around in the demo

`corvusd --demo` prints an account ID and two tokens. In a second terminal, use them to see what an assistant wants to send:

```bash
export CORVUS_TOKEN="cvk_..." # the admin token
mailctl mail list -a "acc_..." --threads -o table
mailctl approvals list --status pending -o yaml

# The assistant may read and draft, but what it sends waits for you.
CORVUS_TOKEN="cvk_..." mailctl auth whoami --jq '.principal_capabilities'
```

### 3. Next steps

- **Connect your Gmail account & approval queue:** use `mailctl accounts create` + `mailctl gmail auth-url` -> [Getting Started](docs/getting-started.md#3-connect-gmail-and-add-an-approval-queued-agent)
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

## What Works Today

Corvus is **pre-alpha (`0.2.1`)**. The mail gateway and Gmail are wired end-to-end in `corvusd`, while additional mail and PIM protocols live in tested library crates.

| Capability | Status in `corvusd` | Details |
| :--- | :--- | :--- |
| HTTP / SSE / WebSocket API + OpenAPI 3.1 | **Wired** | Scalar `/docs`, `/openapi.json`, `/llms.txt`, SQLite & PostgreSQL 17 (`pgvector`), local or S3 CAS, AES-256-GCM vault |
| Gmail (OAuth 2.0 PKCE + REST v1) | **Wired** | `mailctl gmail auth-url` / `connect`, incremental sync every 30 seconds, send, and automatic restore on restart. Instant updates through Pub/Sub are planned ([ADR 0004](docs/adr/0004-gmail-change-notifications-by-pubsub-pull.md)) |
| Permissions, Approval Queue, Guardrails & Webhooks | **Wired** | 4-layer policy, `SendMode`, Standard Webhooks v1, SSRF protection, CSPRNG spotlighting |
| Optional MCP (`/mcp` Streamable HTTP & `stdio`) | **Wired (opt-in)** | Co-hosted at `/mcp`, standalone `CORVUS_ROLE=mcp`, or `mailctl mcp` for clients that start a program |
| IMAP, SMTP, POP3, JMAP, Microsoft Graph | **Library crate** | Implemented in workspace crates; embed via a custom Rust host ([Architecture](docs/architecture.md)) |
| Calendar, Contacts, Files, Rules/Sieve, AI Translate, Snapshots | **Library crate** | Standalone workspace crates not yet mounted on `corvusd` HTTP routes |

**Known pre-alpha limitations:**
- Pre-alpha (`0.2.1`): APIs may still change before `1.0`. Crates.io packages are not published yet; install via [GitHub Releases](https://github.com/iamlakshya/corvus/releases), `ghcr.io/iamlakshya/corvus`, or source.
- Live instance policy updates (`PUT /v1/policy`) are held in memory and reset to `CORVUS_INITIAL_PRESET` on restart.

## Documentation

Choose your path:

| If you want to… | Read |
| :--- | :--- |
| Set up Gmail and an assistant whose mail you approve | [Getting Started](docs/getting-started.md) |
| Understand presets, 4-layer permissions, scopes, & `approval_queue` | [Permissions & Guardrails](docs/permissions.md) |
| Build a mail app or UI on top of Corvus | [Build a Mail App](docs/mail-client.md) |
| Look up HTTP routes, webhooks, SSE/WS frames, or `mailctl` commands | [HTTP API & CLI Reference](docs/api.md) |
| Configure environment variables for `corvusd`, `mailctl`, or Compose | [Configuration Reference](docs/configuration.md) |
| Deploy with Docker Compose, PostgreSQL 17, systemd, Caddy TLS, & backups | [Deployment & Operations](docs/deployment.md) |
| Audit access rules, CSPRNG spotlighting, SSRF, & vault crypto | [Security Architecture](docs/security.md) |
| Explore the 23-crate Rust workspace or embed unwired protocol drivers | [Architecture](docs/architecture.md) |
| Browse all docs, ADRs, glossary, and the OpenAPI 3.1 schema | [Documentation Index](docs/README.md) |

## Contributing, Security & License

- **Contributing:** See [CONTRIBUTING.md](CONTRIBUTING.md) for local test commands, PostgreSQL conformance runs, and OpenAPI schema regeneration.
- **Security:** See [SECURITY.md](SECURITY.md) for private vulnerability disclosure and [docs/security.md](docs/security.md) for the security architecture.
- **Changes:** See [CHANGELOG.md](CHANGELOG.md) for unreleased changes.
- **License:** Dual-licensed under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option. Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this repository, as defined in the Apache-2.0 license, is dual-licensed as above without additional terms or conditions.
