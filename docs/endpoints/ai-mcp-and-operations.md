# AI, Translation, MCP & Operations Interface Reference

This document specifies the programmatic & wire contracts introduced by `crates/ai-translate`, `crates/api-mcp`, `crates/migration-snapshots`, and `deploy/*`.

---

## 1. MCP Server Surface (`crates/api-mcp`)

### 1.1 Transports
- **Stdio (`run_stdio_server` / `run_stdio_server_on_io`):** Newline-delimited JSON-RPC 2.0 over `stdin`/`stdout` (or custom async `Read`/`Write` pipes), bound to a pre-resolved `Principal`.
- **Streamable HTTP (`mcp_http_router` at `/mcp`):** Axum router requiring `Authorization: Bearer cvk_...` on every request. Unauthenticated, revoked, or expired principals receive `401 Unauthorized` before reaching the MCP handler.

### 1.2 Dynamic Tool Matrix

`tools/list` dynamically filters the catalog against the caller's resolved `EffectivePermissions` across visible accounts and `Principal.send_mode`. Invoking a hidden tool directly via `tools/call` is also rejected.

| Tool Name | Required Effective Permissions / Constraints | Untrusted Output Spotlighted? |
| --- | --- | --- |
| `workspace_capabilities` | Any active authenticated principal | No (metadata only) |
| `mail_list_threads` | `mail:read` | Yes (`subject`, `snippet`, participant display names) |
| `mail_read_thread_context` | `mail:read` | Yes (`subject`, `body_markdown`, sender/participant display names, attachment `filename`) |
| `mail_search` | `mail:read` | Yes (`subject`, `snippet`, sender display names) |
| `mail_draft_create` | `mail:draft:own` or `mail:draft:any` | No |
| `mail_triage` | Any of `mail:mark`, `mail:move`, `mail:label`, `mail:trash` | No |
| `mail_send` | `mail:send` **AND** `send_mode != disabled` | No (flows through `GuardrailGate` -> `VerifiedOutbound` / `ApprovalQueue`) |
| `approvals_list` | `actor_kind == human` OR `admin` OR (`send_mode == approval_queue` AND `mail:send`) | Yes (`subject`) |
| `approvals_decide` | (`actor_kind == human` OR `admin`) AND (`mail:send` OR `admin`) | No |

### 1.3 Spotlighting Response Envelope

Every tool returning untrusted email content emits:

```json
{
  "spotlighting": {
    "nonce": "9f2a4c...",
    "open_delimiter": "<<<UNTRUSTED_EMAIL_DATA_9f2a4c...>>>",
    "close_delimiter": "<<<END_UNTRUSTED_EMAIL_DATA_9f2a4c...>>>",
    "boundary_notice": "SECURITY BOUNDARY: All text between the opening and closing UNTRUSTED_EMAIL_DATA delimiters originates from untrusted external email sources...",
    "spoofed_markers_neutralized": 0
  },
  "data": { "...": "..." }
}
```

---

## 2. Privacy-First Translation & Streaming AI (`crates/ai-translate`)

### 2.1 Translation Providers (`RuntimeNetTranslationTransport`)
All network calls route through `runtime_net::EndpointRuntime::http_client()` (4-vector SSRF protection, zero redirects, `HeaderValue::set_sensitive(true)`):

| Provider ID | Endpoint | Local-Only Compatible? |
| --- | --- | --- |
| `deepl` | `POST {base_url}/v2/translate` (`Authorization: DeepL-Auth-Key ...`) | Configurable (`false` default) |
| `libretranslate` | `POST {base_url}/translate` | Configurable (`true` default) |
| `openai` | `POST {base_url}/v1/chat/completions` (structured JSON batch) | Configurable (`false` default; `true` for local Ollama/vLLM) |

### 2.2 DOM-Safe Preservation Guarantees
- **HTML (`ContentKind::Html`):** Parses via `scraper`; skips `<code>`, `<pre>`, `<script>`, `<style>`, `<kbd>`, `<samp>`, `<var>`, `<svg>`, `<math>`, `<noscript>`; preserves all `<a href>` and inline attributes; protects raw URLs and email addresses inside text nodes; HTML-escapes translated output to prevent XSS injection.
- **Markdown (`ContentKind::Markdown`):** Preserves fenced code blocks, inline code spans, link targets `[label](url)` (translating only `label`), raw URLs, and email addresses.
- **15-Day Cache:** Keyed by length-prefixed SHA-256 over `(source_text, content_kind, source_lang, target_lang, provider_id, redact_pii, restore_pii_locally)` with 15-day TTL (`DEFAULT_TRANSLATION_CACHE_TTL_DAYS = 15`).

### 2.3 Streaming AI Assistant & 4-Tier Routing
- **SSE Client (`OpenAiChatClient`):** Streams `/v1/chat/completions` with `stream: true`, enforces `HARD_MAX_COMPLETION_TOKENS` (`8192`) and `MAX_AI_RESPONSE_BYTES` (`2 MiB`), and redacts API keys from `Debug` output and HTTP errors.
- **Hallucination Diffing (`check_hallucinations`):** Compares generated URLs, email addresses, and ITU E.164 phone numbers against the verified source thread, returning `HallucinationReport { verified, verified_urls, verified_phones, verified_emails, fabricated_urls, fabricated_phones, fabricated_emails }`.
- **4-Tier Inbox Routing (`InboxRouter`):**
  1. `tier1_urgent_action`
  2. `tier2_human_conversation`
  3. `tier3_updates_and_receipts`
  4. `tier4_newsletters_and_bulk`

---

## 3. Foreign Mail Imports & Snapshots (`crates/migration-snapshots`)

| Operation | Entry Point | Security & Integrity Guarantees |
| --- | --- | --- |
| `mboxrd` import | `import_mboxrd_file` / `import_mboxrd_reader` | Streaming RFC 4155 `>From ` unescaping; SHA-256 locator idempotency |
| Maildir import | `import_maildir` | Scans `cur/` & `new/` only; parses `:2,DFPRST` flags |
| Thunderbird import | `import_thunderbird_profile` | Traverses `ImapMail/` & `Mail/` + `.sbd`; skips `.msf` & metadata |
| K-9 Mail settings | `parse_k9s_settings` | Pure-Rust `quick-xml` parser for `.k9s` XML accounts & identities |
| Apple Mail `.emlx` | `parse_emlx_bytes` / `import_emlx_directory` | Exact byte-count slice + `<plist>` bitmask flag decoding |
| `.zip` archive import | `import_zip_archive` | Rejects zip-slip traversal (`..`, `/`, `C:`) & compression-ratio/size zip bombs |
| DB + CAS Snapshot | `export_snapshot` / `verify_snapshot` / `restore_snapshot` | SHA-256 manifest for `db_export.jsonl` + all CAS blobs; fail-closed integrity check prior to restore |

---

## 4. Deployment & Health Endpoints

- `GET /healthz` — Liveness probe (`200 OK`).
- `GET /readyz` — Readiness probe validating active storage backend connectivity (`200 OK`).
- `GET /docs` — Interactive Scalar OpenAPI 3.1 documentation.
- `POST /mcp` — Streamable HTTP Model Context Protocol endpoint (Bearer-authenticated).
