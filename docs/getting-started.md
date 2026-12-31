# Getting Started

This tutorial takes you from a clean checkout to working examples on **both** Corvus planes in about 15 minutes:

1. Build and boot `corvusd` with embedded SQLite.
2. **Track A (2 minutes, no external accounts):** Exchange durable Agent Mail messages with delivery receipts and spotlighting.
3. **Track B (10 minutes):** Connect a Gmail account via OAuth 2.0 PKCE and create a scoped AI triage agent gated behind `approval_queue`.

Want Docker Compose, PostgreSQL 17, or a Linux VPS with TLS instead of a local build? Head straight to [Deployment & Operations](deployment.md).

## 1. Install `corvusd` and `mailctl`

- **One-line verified installer (Linux/macOS `x86_64` & `arm64`):** Downloads the release archive and verifies `SHA256SUMS.txt` automatically, installing `corvusd` and `mailctl` into `~/.local/bin` (override with `--bin-dir` or `--version`):

```bash
curl -fsSL https://raw.githubusercontent.com/iamlakshya/corvus/main/scripts/install.sh | sh
```

- **Prebuilt binaries:** Download the `corvus-<version>-<target>.tar.gz` archive and `SHA256SUMS.txt` directly from [GitHub Releases](https://github.com/iamlakshya/corvus/releases), extract `corvusd` and `mailctl` onto your `PATH`, and skip to step 2.
- **Build from source:** Requires **Rust `1.95+`** (`Cargo.toml` sets `rust-version = "1.95"`). **Unix (Linux or macOS)** is recommended so newly created `vault.key` and `credentials.json` files receive `0600` permissions automatically.

Build both binaries in release mode (or install `mailctl` globally onto your `PATH`):

```bash
cargo build --release -p corvusd -p mailctl
export PATH="$PWD/target/release:$PATH"

# Optional: install mailctl into ~/.cargo/bin
cargo install --path crates/mailctl
```

## 2. First Boot and Authentication

> [!TIP]
> **5-second zero-setup demo:** Run `corvusd --demo` to boot an ephemeral SQLite sandbox pre-seeded with sample human mail, a pending AI triage approval, and an isolated Agent Mail swarm (ready to inspect immediately via `/docs` or `mailctl` and cleaned up automatically on shutdown).

Start a persistent `corvusd` instance in terminal 1:

```bash
corvusd
```

On first boot with zero principals in the database, `corvusd`:

1. Creates `./data/corvus.db` (SQLite WAL) and runs embedded migrations.
2. Initializes `./data/blobs/` (local CAS) and `./data/vault.key` (`0600`).
3. Creates a bootstrap admin principal and prints its persistent Bearer token **once** to stderr:

```text
CORVUS_BOOTSTRAP_TOKEN=cvk_...
```

4. Binds `http://127.0.0.1:8080` (interactive Scalar docs at `/docs`, OpenAPI JSON at `/openapi.json`, agent discovery at `/llms.txt`).

In terminal 2, store the token in `~/.config/corvus/credentials.json` (`0600`) without passing secrets as CLI flags, then verify daemon health and your identity:

```bash
export PATH="$PWD/target/release:$PATH"
export CORVUS_TOKEN="cvk_..."

mailctl auth set-token
mailctl status -o yaml
mailctl auth whoami --jq '{principal_id: .principal_id, name: .principal_name, actor: .actor_kind, preset: .instance_policy.preset}'
```

Expected output from `mailctl auth whoami`:

```json
{
  "actor": "human",
  "name": "bootstrap-admin",
  "preset": "standard",
  "principal_id": "tok_..."
}
```

> `mailctl ... --jq '<expr>'` prints quoted JSON strings by default (`-o json`). Append `-o yaml` when capturing an ID into a shell variable (e.g. `$(mailctl ... --jq '.id' -o yaml)`) to get an unquoted raw value.

## Track A: Try Agent Mail Locally (2 Minutes)

Agent Mail works out of the box with zero external credentials and is isolated from human email.

### 1. Enable two mailboxes and discover peers

```bash
CODER=$(mailctl agent enable \
  --runtime custom --session-id tutorial-coder --handle coder-1 \
  --role coder --swarm-id tutorial --jq '.id' -o yaml)

REVIEWER=$(mailctl agent enable \
  --runtime custom --session-id tutorial-rev --handle reviewer-1 \
  --role reviewer --swarm-id tutorial --jq '.id' -o yaml)

mailctl agent peers --swarm-id tutorial --status active --no-spotlight \
  --jq '[.[] | {handle: .handle, id: .id, role: .role, liveness: .liveness}]' \
  -o table
```

### 2. Send a handoff with `--requires-ack`

```bash
THREAD_ID=$(mailctl agent send \
  --from "$CODER" --to @reviewer-1 \
  --subject "Auth middleware ready" \
  --text "Please check rate-limit handling in middleware.rs" \
  --kind handoff --priority high --requires-ack \
  --jq '.message.thread_id' -o yaml)
```

### 3. Inspect the inbox with CSPRNG spotlighting, read the thread, and `ack`

When `--spotlight` is passed (or `CORVUS_AGENT_RUNTIME` is set inside a coding agent), `mailctl agent inbox` wraps untrusted peer text in 128-bit CSPRNG delimiters and envelopes the list under `.items`:

```bash
# Inspect unread deliveries with CSPRNG prompt-injection framing
mailctl agent inbox "$REVIEWER" --unread-only --spotlight \
  --jq '.items[] | {delivery: .delivery.id, from: .message.sender_handle, subject: .message.subject}'

# Read the full thread context
mailctl agent thread "$THREAD_ID" --mailbox-id "$REVIEWER" --spotlight \
  --jq '{thread: .thread_id, messages: [.messages[] | {from: .sender_handle, subject: .subject}]}'

# Capture the delivery ID and acknowledge receipt
DELIVERY_ID=$(mailctl agent inbox "$REVIEWER" --unread-only --spotlight --jq '.items[0].delivery.id' -o yaml)
mailctl agent ack "$DELIVERY_ID" --jq '{id: .id, state: .state, acked_at: .acked_at}'
```

### 4. Optional: install Zero-MCP coding-agent plugins

To wire Antigravity, Claude Code, and Codex CLI into your local or remote `corvusd` with native lifecycle hooks (and zero idle MCP schema tokens):

```bash
mailctl plugin install all
```

See [Agent Mail Guide](agent-mail.md) for isolated `agent_mail_only` principals, `#channels`, `mailctl agent-reconcile`, and Google A2A v1.0.

## Track B: Connect Gmail and Add an Approval-Queued Agent

### 1. Enable `admin` on the instance policy

`corvusd` boots with the `standard` instance preset, which intentionally leaves `admin` disabled until you opt in (see [Permissions & Guardrails](permissions.md) for why and how `CORVUS_INITIAL_PRESET` works across restarts). Enable `admin` now:

```bash
mailctl policy set --preset standard --allow-extra admin
```

### 2. Create the connected account

Use `mailctl accounts create` with `--provider-hint gmail`:

```bash
ACCOUNT_ID=$(mailctl accounts create \
  --display-name "Personal" \
  --email "alice@gmail.com" \
  --provider-hint gmail \
  --jq '.id' -o yaml)
```

### 3. Authorize via Google OAuth 2.0 PKCE and connect Gmail

1. In Google Cloud Console, enable the **Gmail API** and create an OAuth 2.0 Client ID with redirect URI `http://127.0.0.1:8787/callback`. Save the client secret to a `0600` file (`./google-client-secret.txt`).
2. Generate a PKCE `S256` authorization URL (defaults to `https://www.googleapis.com/auth/gmail.modify`):

```bash
mailctl gmail auth-url \
  --client-id "$GOOGLE_CLIENT_ID" \
  --redirect-uri "http://127.0.0.1:8787/callback" \
  --login-hint "alice@gmail.com"
```

3. Open the returned `authorization_url` in your browser, approve consent, and copy the `code` query parameter from the redirect URL along with the `code_verifier` printed above.
4. Connect the account so `corvusd` exchanges the code, verifies `users/me/profile`, seals the refresh token in `vault.key`, and syncs the first page. The background worker imports the rest at about 90 messages per minute, just under Google's quota:

```bash
mailctl gmail connect "$ACCOUNT_ID" \
  --client-id "$GOOGLE_CLIENT_ID" \
  --client-secret-file ./google-client-secret.txt \
  --auth-code "$GOOGLE_AUTH_CODE" \
  --redirect-uri "http://127.0.0.1:8787/callback" \
  --code-verifier "$CODE_VERIFIER"
```

5. List synced threads and trigger an incremental delta sync anytime:

```bash
mailctl mail list -a "$ACCOUNT_ID" --threads -o table
mailctl accounts sync "$ACCOUNT_ID"
```

Credentials are stored as an encrypted `EndpointBinding` and restored automatically when `corvusd` restarts.

### 4. Create a scoped `approval_queue` AI agent and test the guardrail

`mailctl` does not yet have a `principals create` subcommand, so mint scoped principals via `POST /v1/principals`. This principal can triage and draft only on `$ACCOUNT_ID`, and any `mail:send` attempt is parked in the human approval queue:

```bash
curl -sS -X POST http://127.0.0.1:8080/v1/principals \
  -H "Authorization: Bearer $CORVUS_TOKEN" \
  -H "Content-Type: application/json" \
  -d "{
    \"name\": \"triage-agent\",
    \"actor_kind\": \"ai_agent\",
    \"policy\": {\"preset\": \"triage_and_draft\", \"allow_extra\": [\"mail:send\"]},
    \"scope\": {\"allowed_accounts\": [\"$ACCOUNT_ID\"]},
    \"send_mode\": \"approval_queue\"
  }"
```

Copy the one-time `bearer_token` (`cvk_...`) from the JSON response into `AGENT_TOKEN`, then submit a send as the agent:

```bash
export AGENT_TOKEN="cvk_..."

# Principals created via POST /v1/principals require an Idempotency-Key by default
APPROVAL_ID=$(mailctl --token "$AGENT_TOKEN" mail send \
  -a "$ACCOUNT_ID" \
  --to "bob@example.com" \
  --subject "Quick follow-up" \
  --body "Drafted by triage-agent for your review." \
  --idempotency-key "tutorial-send-1" \
  --jq '.approval_id' -o yaml)
```

Nothing is sent yet — the request returns `status: "approval_required"` with `apr_...`. Switch back to your admin token to inspect and decide:

```bash
mailctl approvals list --status pending -o table

# Approve to dispatch via Gmail (or reject to cancel without sending):
mailctl approvals reject "$APPROVAL_ID" --note "Tutorial dry run"
# mailctl approvals approve "$APPROVAL_ID" --note "Looks good"
```

## First-Run Troubleshooting

| Error / Symptom | Fix |
| :--- | :--- |
| **`403 policy.instance_capability_disabled`** when creating an account or principal | The default `standard` instance preset omits `admin`. Run `mailctl policy set --preset standard --allow-extra admin`, or start `corvusd` with `CORVUS_INITIAL_PRESET=full`. |
| **`mail_driver` not found** when syncing or sending | Connect Gmail with `mailctl gmail connect "$ACCOUNT_ID" ...`. IMAP, SMTP, POP3, JMAP, and Microsoft Graph currently live in workspace library crates; embed them via a custom Rust host ([Architecture](architecture.md)). |
| **No `CORVUS_BOOTSTRAP_TOKEN` printed on restart** | Bootstrap runs only when the `principals` table is empty. Mint a new principal using an existing admin token, or delete `./data/corvus.db` in local development. |
| **Address `127.0.0.1:8080` already in use** | Start `corvusd` with `CORVUS_BIND_ADDR=127.0.0.1:8090`, and point `mailctl` at it via `CORVUS_URL=http://127.0.0.1:8090` or `--url`. |
| **`410 Gone` (exit code `6`) on an Agent Mail command** | The target mailbox or channel is permanently `archived` (terminal read-only). Enable a new mailbox for the session instead; see [Agent Mail Guide](agent-mail.md). |

## Next Steps

- [Agent Mail Guide](agent-mail.md) — isolate coding-agent tokens, install plugins, and interoperate over A2A v1.0.
- [Permissions & Guardrails](permissions.md) — presets, all 31 capabilities, container scopes, and guardrail limits.
- [Deployment & Operations](deployment.md) — Docker Compose, PostgreSQL 17, systemd, Caddy TLS, and backups.
