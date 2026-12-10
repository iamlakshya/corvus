# Classic Mail Drivers & Standalone MTA Relays Reference

This document summarizes the wire-protocol behaviors, configuration surfaces, quirk profiles, and operational invariants exposed by `crates/drivers-mail` for Corvus accounts (`/v1/accounts`, `/v1/accounts/:id/shared-mailboxes`) and standalone outbound relays (`/v1/mtas`, `/v1/mtas/:id/test`).

---

## 1. Server Quirk Profiles (`QuirkDetector`)

`QuirkDetector::detect(greeting, id_response, capabilities, host_hint)` automatically classifies upstream IMAP/SMTP endpoints and exposes normalized capability flags through `MailDriver::capabilities()` so `crates/engine` remains 100% free of `match provider` conditionals:

| Vendor (`ServerVendor`) | `SentCopyPolicy` | `MOVE` vs Fallback | Sync Mode | Notable Quirks |
| --- | --- | --- | --- | --- |
| `exchange_online` | `ImplicitServerCopy` | `UID MOVE` (fallback `COPY+STORE+EXPUNGE`) | UID watermark | M365 Shared Mailboxes via `ExchangeSharedUser` SASL `XOAUTH2` (`user=shared@org.com\x01auth=Bearer ...`), max 3 concurrent connections |
| `gmail_imap` | `ImplicitServerCopy` | `UID MOVE` | `CONDSTORE` + UID watermark | `X-GM-EXT-1` (`X-GM-MSGID`, `X-GM-THRID`, `X-GM-RAW`), `multi_mailbox_per_message = true`, `server_threading = true` |
| `proton_mail_bridge` | `ImplicitServerCopy` | `UID MOVE` | UID watermark | `QRESYNC` / `CONDSTORE` safety-disabled; max 2 concurrent connections |
| `dovecot` | `ClientAppend` | `UID MOVE` | `IMAP4rev2` + `QRESYNC` (`VANISHED`) | `LIST-STATUS`, `SPECIAL-USE`, `LITERAL-`, `UTF8=ACCEPT`, `UIDPLUS` |
| `fastmail_cyrus` | `ClientAppend` | `UID MOVE` | `IMAP4rev2` + `QRESYNC` (`VANISHED`) | Full RFC 9051 + `LIST-STATUS` + `SPECIAL-USE` |
| `generic` | `ClientAppend` | Advertised-capability gated | UID watermark | Falls back to `UID COPY` + `UID STORE (\Deleted)` + `EXPUNGE` when `MOVE` is absent |

---

## 2. IMAP4rev2 / rev1 Driver (`ImapSmtpMailDriver`)

- **Transport & Security:** Uses `RuntimeNetConnector` (`EndpointRuntime`) by default for SSRF-safe DNS, Happy Eyeballs v2, greeting-safe SOCKS5h/HTTP `CONNECT` proxies, implicit TLS (port `993`), and `STARTTLS` (port `143`) protected by the CVE-2021-3618 pre-TLS empty-buffer guard.
- **Locator Convention:** Remote message identifiers use `<mailbox>::<uidvalidity>::<uid>` (e.g. `INBOX::1001::42`), allowing unambiguous container-scoped `FETCH`, `STORE`, `MOVE`, and `EXPUNGE`.
- **Container Role Resolution:** Prefers RFC 6154 `SPECIAL-USE` attributes (`\Inbox`, `\Sent`, `\Drafts`, `\Trash`, `\Junk`, `\Archive`, `\All`, `\Flagged`, `\Important`), falling back to multilingual localized names (English, German, French, Spanish, Italian, Dutch, Polish, Japanese, and `[Gmail]/...`).
- **Selective `MimePlan` Fetching:** Parses `BODYSTRUCTURE` into `mime_context::MimePlan` during `sync_delta` so text/HTML/calendar/report sections fetch eagerly while standalone attachments exceeding `max_eager_attachment_bytes` (default `5 MiB`) defer until `fetch_attachment_stream` is called.
- **RFC 2177 `IDLE`:** `ImapSmtpMailDriver::watch_idle` forwards `* <n> EXISTS`, `* <n> EXPUNGE`, and `* <seq> FETCH` wakeups and renews `IDLE` via `DONE` -> `IDLE` every `14` minutes (`DEFAULT_IDLE_RENEWAL_SECS = 840`).
- **Server Search:** `compile_imap_search` translates `SearchQueryAst` (`And`/`Or`/`Not`, `From`/`To`/`Cc`/`Subject`, `IsUnread`/`IsStarred`, `Before`/`After`, `LargerThan`/`SmallerThan`, `Label`/`Container`) into RFC 9051/3501 `UID SEARCH` (auto-adding `CHARSET UTF-8` when needed and leveraging `X-GM-RAW` on Gmail).

---

## 3. SMTP Submission & Standalone MTA Relays (`SmtpClient`, `SmtpMtaRelay`, `HttpMtaRelay`)

### SMTP Submission (`SmtpClient` & `SmtpMtaRelay`)
- Supports `ImplicitTls` (465) and `StartTls` (587) with CVE-2021-3618 pre-STARTTLS guard, `AUTH PLAIN`, `AUTH LOGIN`, and `AUTH XOAUTH2` (including M365 Delegated Shared Mailboxes).
- Negotiates `SIZE` enforcement, `8BITMIME`, `SMTPUTF8`, `DSN` (`RET=HDRS` + `NOTIFY=FAILURE,DELAY`), and `PIPELINING`.
- **Crash-Safe `data_dot_sent` Fence:** Any transport failure while transmitting the dot-stuffed body (`data_dot_sent == false`) returns `DriverError::Transport`/`Transient` (safe to retry); any transport drop, EOF, or timeout **on or after** transmitting the final `.\r\n` terminator (`data_dot_sent == true`) returns **`DriverError::AmbiguousSend`**, causing `engine::ScopedMail` to park the send in `AutomationState::MaybeSent` rather than risking a duplicate send.

### Transactional HTTP MTA Relays (`HttpMtaRelay`)
Implements `engine::MtaRelayDriver` (`send_raw(VerifiedOutbound<RawMimePayload>)` + `test_connection`) through `EndpointRuntime`'s SSRF-safe HTTP client (`RuntimeNetHttpTransport`):

| `HttpMtaProvider` | Send Endpoint | Health Endpoint | Auth Header |
| --- | --- | --- | --- |
| `resend` | `POST /emails` | `GET /domains` | `Authorization: Bearer <api_key>` |
| `postmark` | `POST /email` | `GET /server` | `X-Postmark-Server-Token: <api_key>` |
| `mailgun` | `POST /v3/<domain>/messages.mime` | `GET /v3/domains` | `Authorization: Basic base64(api:<api_key>)` |
| `ses_compatible` | `POST /v2/email/outbound-emails` | `GET /v2/email/account` | `Authorization: Bearer <api_key>` |

HTTP `401`/`403` map to `DriverError::AuthRequired`, `429` (with `Retry-After` parsing) maps to `DriverError::RateLimited`, `400`/`404`/`422` map to `DriverError::InvalidInput`, and `5xx` maps to `DriverError::Transient`.

---

## 4. POP3 (`Pop3MailDriver`) & Local Archive (`LocalArchiveDriver`)

- **`Pop3MailDriver`:** Supports implicit TLS (`995`) and `STLS` (`110`, CVE-2021-3618 guarded), `USER`/`PASS` and `AUTH XOAUTH2`, `UIDL` incremental checkpointing, `TOP` preview / `RETR` full fetch with dot-unstuffing, `DELE`, and optional paired `SmtpClient` for `send_raw`. When `delete_after_fetch == true`, every message in the batch MUST succeed through `Pop3MessageSink::commit_message` before any `DELE` or `QUIT` is sent.
- **`LocalArchiveDriver`:** Implements `engine::MailDriver` with zero network I/O against `Arc<dyn MailStore>` + `Arc<dyn BlobCasStore>`. Bootstraps default `Archive`/`Drafts`/`Trash` containers, parses imported RFC 5322 messages and attachments into content-addressed blobs via `mime_context::inbound::parse_raw_mime`, supports offline container CRUD, keyword/folder mutations, local drafts, `SearchQueryAst` search, and `purge_message` with CAS ref-count decrement. Returns `DriverError::NotSupported` for `send_raw`.
