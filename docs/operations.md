# Corvus Operator Runbook

This runbook covers production deployment, runtime backend selection (`SQLite` vs `PostgreSQL 17 + pgvector`), secret vault management, foreign mail imports, SHA-256 manifest-verified snapshots, and AI/MCP security operations for **Corvus** (`corvusd` & `mailctl`).

---

## 1. Deployment Topologies

Corvus ships a single multi-stage non-root container image (`deploy/Dockerfile`, UID/GID `65532`) containing both `/usr/local/bin/corvusd` and `/usr/local/bin/mailctl`.

### 1.1 Zero-Daemon Local / Homelab (SQLite WAL + Local POSIX CAS)

```bash
cp deploy/.env.example deploy/.env
# Edit deploy/.env if needed, then start:
docker compose -f deploy/compose.yaml up -d
```

- Uses `DATABASE_URL=sqlite:///data/corvus.db` (WAL mode, contentless FTS5, chunked `f16` vector search).
- Stores content-addressed attachments & raw MIME blobs under `/data/blobs/<ab>/<cd>/<sha256>`.
- Runs `CORVUS_ROLE=all` (HTTP/SSE/WS API + background sync/snooze/reminder/webhook worker in one process).
- Verify health: `curl -fsS http://127.0.0.1:8080/readyz` and interactive OpenAPI docs at `http://127.0.0.1:8080/docs`.

### 1.2 Horizontally Scalable Cloud / Multi-Worker (PostgreSQL 17 + `pgvector`)

```bash
# Set POSTGRES_PASSWORD (and optional S3 CAS credentials) in deploy/.env
docker compose -f deploy/compose.yaml --profile postgres up -d
```

- **`corvus-server`** (`CORVUS_ROLE=server`): stateless HTTP/SSE/WS + MCP server behind PostgreSQL 17 (`pgvector/pgvector:pg17`), horizontally scalable with `LISTEN/NOTIFY` event fanout.
- **`corvus-worker`** (`CORVUS_ROLE=worker`): dedicated background worker using PostgreSQL `FOR UPDATE SKIP LOCKED` job claims and fenced `lease_epoch` sync coordination.
- **Shared CAS**: mount shared storage at `/data/blobs` or switch to S3-compatible object storage (`CORVUS_CAS_BACKEND=s3`) for AWS S3, Cloudflare R2, MinIO, or Garage.

---

## 2. Permission Presets & Outbound Guardrails

Corvus defaults to **`CORVUS_PERMISSION_PRESET=standard`** (no hardcoded read-only lock). Operators can live-reconfigure L1 instance policies or per-account/per-principal policies at any time:

| Preset | Recommended Role | Outbound Send Behavior |
| --- | --- | --- |
| `standard` *(default)* | Everyday API, `mailctl`, web/desktop clients | `Autonomous` (respects `undo_send_secs` & rate caps) |
| `triage_and_draft` | Autonomous AI inbox agents | `ApprovalQueue` (requires human/admin approval) |
| `triage_only` | Sorting & labeling bots | No draft/send capabilities |
| `read_only` | RAG / analytics / search indexers | Zero writes; write/send tools hidden from MCP |
| `full` | Self-hosted operator with `mail:purge`, `sieve:raw`, `admin` | `Autonomous` |

### Key Security Controls
- **Non-Root Hardened Containers:** `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, UID/GID `65532`.
- **Vault Master Key (`CORVUS_VAULT_KEY_FILE` / `CORVUS_VAULT_KEY_HEX`):** 32-byte master key deriving per-account HKDF-SHA256 + AES-256-GCM AAD subkeys. Back up this key separately from DB snapshots—without it, sealed OAuth tokens and passwords cannot be unsealed.
- **Bootstrap Admin Token:** Set `CORVUS_BOOTSTRAP_TOKEN_FILE=/data/bootstrap-admin.token` (`0600`) and `CORVUS_PRINT_BOOTSTRAP_TOKEN=false` in production so tokens never enter log aggregators.

---

## 3. Privacy-First Translation & AI Assistant Controls

1. **Explicit Opt-In Gate:** `TranslationPrivacyPolicy` denies all translation providers by default until explicitly listed in `approved_providers`.
2. **Local-Only Mode:** Set `CORVUS_TRANSLATE_LOCAL_ONLY=true` to guarantee email text can only be dispatched to self-hosted translators (e.g., local LibreTranslate or Ollama), blocking DeepL and cloud OpenAI endpoints at the policy layer.
3. **PII Redaction & 15-Day Cache:** Built-in PII redaction masks SSNs, Luhn-valid payment cards, and API keys (`sk-`, `cvk_`, `ghp_`, `AKIA`) before external calls and caches DOM-safe translations for 15 days keyed by `sha256(source_text + target_lang + provider_id)`.
4. **Hallucination Verification:** Every AI summary and draft reply is diffed against source-thread URLs, email addresses, and phone numbers; unverified fabricated entities are flagged and optionally redacted (`[REDACTED_UNVERIFIED_URL]`, `[REDACTED_UNVERIFIED_PHONE]`, `[REDACTED_UNVERIFIED_EMAIL]`).

---

## 4. MCP Server Operations (`stdio` & Streamable HTTP `/mcp`)

- **Dynamic Tool Filtering:** MCP `tools/list` dynamically inspects the authenticated principal's `EffectivePermissions` and `SendMode`. Read-only agents never see `mail_triage`, `mail_draft_create`, `mail_send`, or `approvals_*`; `SendMode::Disabled` principals never see `mail_send`.
- **CSPRNG Spotlighting:** Every untrusted email body, subject, snippet, and attachment filename returned over MCP is wrapped in fresh per-response 128-bit random-nonce delimiters (`<<<UNTRUSTED_EMAIL_DATA_<hex>>>> ... <<<END_UNTRUSTED_EMAIL_DATA_<hex>>>>`) with spoofed inner delimiters neutralized.
- **Approval Queue Workflow:** AI agents configured with `SendMode::ApprovalQueue` invoke `mail_send` -> Corvus persists a tamper-evident payload in CAS and returns `approval_required` (`apr_...`) -> human/admin reviewers call `approvals_list` and `approvals_decide(approve)` to mint a `VerifiedOutbound` witness and dispatch.

---

## 5. Foreign Mail Imports & Manifest-Verified Snapshots

### Supported Foreign Mail Imports (`crates/migration-snapshots`)
- **RFC 4155 `mboxrd`:** Streaming message reader with reversible `>From ` / `>>From ` unescaping.
- **Maildir:** Scans `cur/` and `new/` (ignoring `tmp/`), mapping `:2,DFPRST` filename flags to canonical keywords.
- **Thunderbird Profiles:** Walks `ImapMail/` and `Mail/` (including `.sbd` subdirectories) while automatically ignoring `.msf` Mork indexes and metadata files.
- **K-9 Mail (`.k9s`):** Parses XML account, incoming/outgoing server, and sender identity exports.
- **Apple Mail (`.emlx`):** Reads exact byte-count header + raw RFC 5322 slice + trailing `<plist>` flag bitmask.
- **Raw `.eml` & Hardened `.zip`:** Rejects zip-slip path traversal (`..`, absolute paths, Windows drive letters) and zip-bomb compression-ratio/size bombs prior to touching storage.
- **Idempotency:** Every imported message is indexed by `import:sha256:<raw_mime_sha256>` locator—re-running an import skips already-ingested messages cleanly.

### Backup & Restore (`export_snapshot` / `verify_snapshot` / `restore_snapshot`)
1. `export_snapshot` writes deterministic logical JSONL (`db_export.jsonl`), copies all referenced CAS blobs (`blobs/<ab>/<cd>/<sha256>`), and seals `manifest.json` with SHA-256 digests and format/schema versions.
2. `verify_snapshot` validates every relative path against traversal and recomputes SHA-256 for `db_export.jsonl` and every blob.
3. `restore_snapshot` fails closed before mutating storage if ANY file is missing, truncated, or corrupted.
4. Snapshots are backend-portable: export from `SQLite` and restore directly into `PostgreSQL 17` (or vice versa) with zero schema translation.
