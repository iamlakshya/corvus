# PRD — PR-07: Classic & Local Mail Drivers (`crates/drivers-mail`: IMAP4rev2/rev1, SMTP, MTA Relays, POP3, M365 Shared Mailboxes & Local Archive)

**Status:** Implemented (`crates/drivers-mail`)  
**Crate License:** `MIT OR Apache-2.0` (strictly permissive dependency tree; zero SQL/DB driver imports; zero `match provider` logic in `engine`)  
**Safety Invariants:** `#![forbid(unsafe_code)]`, `[lints] workspace = true` (zero `.unwrap()`/`.expect()` in `src/`), all `.rs` files `< 1,000` lines

---

## 1. Objective & Scope

`crates/drivers-mail` implements Corvus's classic and local mail protocol adapters against the provider-agnostic `engine::MailDriver` and `engine::MtaRelayDriver` traits while delegating socket security, SSRF validation, Happy Eyeballs v2, greeting-safe proxy tunneling, TLS/pinning, and CVE-2021-3618 pre-STARTTLS protection to `runtime-net::EndpointRuntime`.

### Deliverables

| Module | Responsibilities |
| --- | --- |
| `transport.rs` | `TransportSecurity` (`ImplicitTls`, `StartTls`, `Plaintext`), `MailStream`, injectable `MailConnector` (`RuntimeNetConnector` production default + `DirectTcpConnector` for loopback fixtures), and `LineStream` enforcing `runtime_net::ensure_pre_tls_buffer_empty` on every STARTTLS/STLS upgrade (CVE-2021-3618). |
| `quirks.rs` | `QuirkDetector` mapping server greeting banners, RFC 2971 `ID` pairs, capabilities, and hostnames to `DetectedQuirkProfile` across Exchange Online / M365, Gmail IMAP, Proton Mail Bridge, Dovecot, Fastmail/Cyrus, and Generic servers (`ServerSentCopyPolicy::{ImplicitServerCopy, ClientAppend}`, `X-GM-MSGID`/`X-GM-THRID`, `MOVE` vs `COPY+STORE+EXPUNGE`, `CONDSTORE`/`QRESYNC`, `LIST-STATUS`, `UIDPLUS`, and M365 Delegated Shared Mailbox SASL `XOAUTH2`). |
| `imap/{mod,protocol,parse,bodystructure,sync,idle,search}.rs` | Full async IMAP4rev2/rev1 protocol session, `BODYSTRUCTURE` S-expression parser integrated with `mime_context::mime_plan::MimePlan`, RFC 6154 `SPECIAL-USE` + multilingual folder role resolver, `QRESYNC`/`VANISHED` & UID-watermark incremental sync, RFC 2177 `IDLE` push-wakeup loop with 14-minute re-IDLE renewal, `SearchQueryAst` -> IMAP `UID SEARCH` compiler, and `ImapSmtpMailDriver` (`impl MailDriver`). |
| `smtp.rs` | Async SMTP submission client (`EHLO`, `STARTTLS` + CVE-2021-3618 guard, `AUTH PLAIN`/`LOGIN`/`XOAUTH2` incl. M365 delegated shared mailboxes, `SIZE`, `8BITMIME`, `SMTPUTF8`, `DSN`, `PIPELINING`, RFC 5321 dot-stuffing, and the **crash-safe `data_dot_sent` fence** mapping post-`.` I/O errors strictly to `DriverError::AmbiguousSend`). |
| `mta_relay.rs` | Standalone `SmtpMtaRelay` and `HttpMtaRelay` (Resend, Postmark, Mailgun, SES-compatible HTTP relays using `EndpointRuntime`'s SSRF-safe HTTP client), both implementing `engine::MtaRelayDriver` and strictly requiring compile-time `VerifiedOutbound<RawMimePayload>`. |
| `pop3.rs` | `Pop3MailDriver` (`impl MailDriver`) with `STLS`/TLS + CVE-2021-3618 guard, `USER`/`PASS`/`AUTH XOAUTH2`, `UIDL` incremental checkpointing, `TOP`/`RETR`, optional paired SMTP send, and the **crash-safe pre-`QUIT` commit fence** preventing server deletion before durable persistence. |
| `local_archive.rs` | `LocalArchiveDriver` (`impl MailDriver`) for offline/server-local archive accounts backed purely by `storage-core` (`MailStore` + `BlobCasStore`) and `mime-context::inbound`. |

---

## 2. IMAP4rev2 `QRESYNC` / `MimePlan` Sync & 14-Minute `IDLE` Loop

`ImapSmtpMailDriver` avoids downloading multi-megabyte attachments during delta sync by parsing `BODYSTRUCTURE` into `mime_context::MimePlan` and issuing selective `BODY.PEEK[...]` fetches, while `run_idle_loop` keeps push wakeups alive across 15-minute NAT/firewall timeouts via periodic 14-minute `DONE` -> `IDLE` renewals.

```mermaid
sequenceDiagram
    autonumber
    participant Sup as SyncSupervisor / Caller
    participant Drv as ImapSmtpMailDriver
    participant Plan as mime_context::MimePlan
    participant Srv as IMAP4rev2/rev1 Server

    Sup->>Drv: sync_delta(checkpoint)
    Drv->>Srv: CAPABILITY / STARTTLS (CVE-2021-3618 guard) / AUTH / ENABLE QRESYNC UTF8=ACCEPT
    Drv->>Srv: LIST "" "*" RETURN (SPECIAL-USE STATUS (MESSAGES UNSEEN))
    Srv-->>Drv: Mailboxes + SPECIAL-USE roles + counts

    loop Each selectable mailbox
        alt QRESYNC active & matching UIDVALIDITY
            Drv->>Srv: SELECT "INBOX" (QRESYNC (uidvalidity modseq))
            Srv-->>Drv: * VANISHED (EARLIER) <uids> + HIGHESTMODSEQ
            Drv->>Srv: UID FETCH 1:last_uid (UID FLAGS MODSEQ) (CHANGEDSINCE modseq)
        else UID-watermark fallback
            Drv->>Srv: SELECT "INBOX" + UID SEARCH ALL (reconcile vanished UIDs)
        end
        Drv->>Srv: UID FETCH last_uid+1:* (UID FLAGS BODYSTRUCTURE [X-GM-*])
        Srv-->>Drv: Metadata + BODYSTRUCTURE S-expr
        Drv->>Plan: from_body_structure(bs, 5 MiB)
        Plan-->>Drv: Eager text/html/headers + deferred large attachments
        Drv->>Srv: UID FETCH <uid> (BODY.PEEK[HEADER.FIELDS ...] BODY.PEEK[1.1] ...)
        Srv-->>Drv: Selective section bytes (large attachments deferred)
    end
    Drv-->>Sup: SyncBatch { next_checkpoint, upserted_count, deleted_count }

    par Push Wakeup Loop (RFC 2177 IDLE)
        Drv->>Srv: C001 IDLE
        Srv-->>Drv: + idling
        Srv-->>Drv: * 5 EXISTS (live push)
        Drv-->>Sup: IdleEvent::Exists(5)
        Note over Drv,Srv: Every 14 minutes (840s) before NAT/29m timeout
        Drv->>Srv: DONE
        Srv-->>Drv: C001 OK IDLE terminated
        Drv-->>Sup: IdleEvent::Renewed
        Drv->>Srv: C002 IDLE
    end
```

---

## 3. Crash-Safe SMTP `data_dot_sent` Fence (`AmbiguousSend` -> `MaybeSent`)

To guarantee Corvus **never double-sends** an outbound message when a network drop happens right after the SMTP server receives the final `.\r\n` terminator, `SmtpClient::submit_payload` enforces a strict two-phase `data_dot_sent` state fence:

```mermaid
stateDiagram-v2
    [*] --> Handshake: Connect / STARTTLS (CVE-2021-3618 guard) / EHLO / AUTH
    Handshake --> Envelope: MAIL FROM + RCPT TO + DATA (pipelined if advertised)
    Envelope --> SendingBody: 354 Start mail input\n(data_dot_sent = false)

    SendingBody --> SafeRetryError: I/O error or EOF mid-DATA\n(server NEVER saw '.')
    SafeRetryError --> [*]: Return DriverError::Transport / Transient\n(safe for caller retry)

    SendingBody --> DotFenceCrossed: Emit final ".\\r\\n"\n(data_dot_sent = true)

    DotFenceCrossed --> AmbiguousOutcome: I/O error, TCP reset, or timeout\nbefore final SMTP reply
    AmbiguousOutcome --> [*]: Return DriverError::AmbiguousSend\n-> Engine parks AutomationState::MaybeSent\n(NEVER auto-retry!)

    DotFenceCrossed --> RejectedDefinitively: Explicit 4xx / 5xx SMTP reply
    RejectedDefinitively --> [*]: Return Transient / InvalidInput\n(server definitively rejected)

    DotFenceCrossed --> Accepted: Explicit 250 OK (queue/submission ID)
    Accepted --> SentCopyCheck: Check SentCopyPolicy vs QuirkProfile
    SentCopyCheck --> [*]: ImplicitServerCopy -> sent_copy_filed=true\nClientAppend -> IMAP APPEND to Sent
```

---

## 4. Microsoft 365 Delegated Shared Mailbox SASL `XOAUTH2` Flow

Exchange Online / M365 shared mailboxes require authenticating with the **delegate user's** OAuth 2.0 Bearer token while targeting the **shared mailbox address** in the SASL `XOAUTH2` `user=` attribute (`ExchangeSharedUser`), whereas proxy/master-user IMAP servers use explicit `authzid` delegation (`AuthzidDelegation`).

```mermaid
flowchart LR
    Cfg["ImapEndpointConfig / SmtpConfig\nusername = alice@contoso.com\nshared_mailbox = Some(billing@contoso.com)\naccess_token = delegate OAuth2 Bearer"] --> Det["QuirkDetector\n(Greeting / ID / Host)"]

    Det -- "Exchange Online / M365\n(ExchangeSharedUser)" --> ExFmt["Validate CR/LF/SOH\nuser=billing@contoso.com\\x01\nauth=Bearer <delegate_token>\\x01\\x01"]
    Det -- "Proxy / Master-User Server\n(AuthzidDelegation)" --> AzFmt["Validate CR/LF/SOH\nuser=alice@contoso.com\\x01\nauthzid=billing@contoso.com\\x01\nauth=Bearer <delegate_token>\\x01\\x01"]

    ExFmt & AzFmt --> B64["Base64 Encode"]
    B64 --> Wire{"SASL-IR\nadvertised?"}
    Wire -- "Yes" --> Inline["AUTHENTICATE XOAUTH2 <b64>\n(or SMTP AUTH XOAUTH2 <b64>)"]
    Wire -- "No" --> Cont["AUTHENTICATE XOAUTH2\n<- + \n-> <b64>"]
    Inline & Cont --> Caps["MailDriverCapabilities\nquirks.delegated_shared_mailbox = true\nsubmission_auto_files_sent = true"]
```

---

## 5. Security & Crash-Safety Invariants

1. **CVE-2021-3618 Pre-STARTTLS Guard:** `LineStream::upgrade_starttls` inspects unread buffered cleartext bytes and invokes `runtime_net::ensure_pre_tls_buffer_empty` on every IMAP `STARTTLS`, SMTP `STARTTLS`, and POP3 `STLS` upgrade, failing closed if a MITM coalesces plaintext bytes into the upgrade packet.
2. **Zero SQL / DB Imports:** `crates/drivers-mail` has zero `sqlx` or `rusqlite` dependencies; `LocalArchiveDriver` talks exclusively to `storage-core` trait objects (`MailStore` + `BlobCasStore`).
3. **Compile-Time Guardrail Witness:** `ImapSmtpMailDriver::send_raw`, `Pop3MailDriver::send_raw`, `SmtpMtaRelay::send_raw`, and `HttpMtaRelay::send_raw` all consume `engine::VerifiedOutbound<RawMimePayload>` by value.
4. **POP3 Pre-`QUIT` Commit Fence:** When `delete_after_fetch == true`, `Pop3MailDriver::sync_delta` commits every fetched message via `Pop3MessageSink::commit_message` **before** issuing any `DELE` or `QUIT`. Any commit error aborts immediately without deleting messages on the upstream POP3 server.
5. **SSRF Defense on HTTP MTA Relays:** `HttpMtaRelay::new` routes strictly through `EndpointRuntime::http_client()` (`SsrfSafeHttpClient`), blocking loopback, link-local/IMDS, and non-allowlisted private CIDRs across all four `reqwest` SSRF vectors.
