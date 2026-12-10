# PRD — PR-13: Canonical Mail Rules, ManageSieve/JMAP/Gmail/Graph Server-Rule Offload, Local Sieve Evaluator, 5-Backend Vacation/OOO & Cloud Share Links

**Status:** Implemented (`crates/rules-engine/`)  
**Crate License:** `MIT OR Apache-2.0` (strictly permissive dependency tree; zero SQL/DB-driver imports)  
**Safety Invariants:** `#![forbid(unsafe_code)]`, `[lints] workspace = true` (zero `.unwrap()`/`.expect()` in `src/`), every `.rs` file `< 1,000` lines

---

## 1. Objective & Scope

PR-13 delivers `crates/rules-engine`, providing Corvus's canonical 2-phase inbox sorting engine, priority-preserving longest-prefix server-rule offload compiler, 4 upstream `engine::ServerRulesDriver` implementations, a pure-Rust bounded-depth local Sieve evaluator, a unified 5-backend Vacation / Out-of-Office manager (`OooService`), and 3 SSRF-hardened Cloud Share Link providers (`CloudLinkProvider`) gated by compile-time `VerifiedOutbound<ShareLinkRequest>` witnesses.

### Deliverables

| Module | Responsibilities |
| --- | --- |
| `sorter/{mod.rs, eval.rs}` | **2-Phase Sync Sorter (`TwoPhaseSorter`)**: Phase 1 evaluates canonical `MailRule`s and rich boolean `RuleExpr` trees (`AllOf`/`AnyOf`/`Not`, `From`, `To`, `Cc`, `Subject`, `Header`, `SizeGreater`/`Less`, `HasAttachment`, `BodyContains`, `ListId`, `SpamScore`, bounded regex) against an immutable message snapshot without mid-evaluation mutation, producing a coalesced `NetSortPlan` + `Vec<RuleHereWhy>`. Phase 2 dispatches minimal upstream mutations BEFORE updating local storage, recording a 7-day reversible `AuditEntry` + `AuditUndoOp` (`restore_message_state`) and `rule.applied` outbox event. |
| `compiler/{mod.rs, sieve.rs, cloud.rs}` | **Longest-Prefix Server-Rule Offload Compiler (`compile_longest_prefix`)**: Partitions ordered active `MailRule`s into `(offloaded_prefix, local_suffix)` halting at the first rule unsupported by the target server (or after a Gmail `stop_processing` rule) so priority semantics are never inverted. Compiles to injection-safe RFC 5228 Sieve, Gmail Filter JSON, and MS Graph `messageRule` JSON. |
| `sieve_eval/{mod.rs, parser.rs}` | **Pure-Rust Local Sieve Subset Evaluator**: Bounded lexer/parser/evaluator (`MAX_SIEVE_SCRIPT_BYTES = 256 KiB`, `MAX_SIEVE_TOKENS = 8_192`, `MAX_SIEVE_AST_DEPTH = 32`) supporting `require`, `if`/`elsif`/`else`, `allof`/`anyof`/`not`, `address`, `header`, `size`, `exists`, `fileinto` (`:copy`), `addflag`/`setflag`/`removeflag`, `discard`, `keep`, `stop`, comments, and multiline `text:` literals. |
| `drivers/{managesieve.rs, managesieve_proto.rs, managesieve_vacation.rs}` | **ManageSieve RFC 5804 Driver**: Async `runtime-net` client with **CVE-2021-3618 pre-STARTTLS empty-buffer guard**, bounded line (`16 KiB`) and literal (`1 MiB`) reads, `AUTHENTICATE PLAIN`/`XOAUTH2`, full raw Sieve API (`LISTSCRIPTS`, `GETSCRIPT`, `PUTSCRIPT`, `SETACTIVE`, `DELETESCRIPT`, `HAVESPACE`, `CHECKSCRIPT`), and RFC 5230 `vacation` script synthesis. |
| `drivers/{jmap_sieve.rs, gmail_filters.rs, graph_rules.rs}` | **Cloud Server-Rules Drivers**: JMAP Sieve RFC 9661 (`SieveScript/{get,set,validate}`, `onSuccessActivateScript`) + RFC 8621 `VacationResponse`; Gmail `users/me/settings/{filters,vacation}`; MS Graph `/me/mailFolders/inbox/messageRules` + `/me/mailboxSettings` `automaticRepliesSetting`. |
| `ooo.rs` | **5-Backend Vacation / OOO Service (`OooService`)**: Dispatches `VacationResponderConfig` across JMAP VacationResponse, Gmail Vacation, MS Graph Automatic Replies, ManageSieve RFC 5230 `vacation`, and Local Corvus Fallback (guarded by RFC 3834 `AutoReplySafety`, `min_interval_days` per-sender dedup + `compare_and_swap_auto_reply` CAS, and `GuardrailGate::verify_mail_outbound` with mandatory `Auto-Submitted: auto-replied`). |
| `cloud_links/{mod.rs, gdrive.rs, onedrive.rs, nextcloud.rs}` | **SSRF-Safe Cloud Share Links (`CloudLinkProvider`)**: Chunked resumable uploads & external link minting for Google Drive, OneDrive / SharePoint (`createUploadSession` + `createLink`), and Nextcloud / OwnCloud (WebDAV `PUT` + OCS Share API v1 with `OCS-APIRequest: true`), strictly consuming `VerifiedOutbound<ShareLinkRequest>`. |

---

## 2. 2-Phase Sync Sorter & Longest-Prefix Offload Architecture

```mermaid
flowchart TD
    Rules["Ordered MailRules (priority, id)"] --> Split["compile_longest_prefix(rules, ServerRulesCapabilities, Target)"]
    Split --> Prefix["offloaded_prefix\n(All rules up to first unsupported rule)"]
    Split --> Suffix["local_suffix\n(First unsupported rule + all subsequent rules)"]

    Prefix --> Comp{"Target Compiler"}
    Comp -- "ManageSieve / JMAP Sieve" --> Sieve["RFC 5228 Sieve\n(injection-safe escaping + require [...])"]
    Comp -- "Gmail REST" --> Gmail["Gmail Filter JSON\n(criteria + action)"]
    Comp -- "MS Graph" --> Graph["Graph messageRule JSON\n(conditions + actions + sequence)"]

    Sieve & Gmail & Graph --> Driver["ServerRulesDriver::sync_server_rules\n-> Vec&lt;ServerRuleMirror&gt;"]

    Inbound["Inbound Message + Headers + Body"] --> P1["Phase 1: TwoPhaseSorter::evaluate_phase1\nPure evaluation against immutable snapshot\n(zero mid-evaluation mutation)"]
    Suffix --> P1
    P1 --> Plan["NetSortPlan (coalesced keywords/labels/containers/disposition)\n+ Vec&lt;RuleHereWhy&gt;"]
    Plan --> P2["Phase 2: TwoPhaseSorter::apply_phase2"]
    P2 --> Upstream["1. Minimal MailDriver::mutate_message / purge_message"]
    Upstream --> LocalDB["2. MailStore::upsert_message / delete_message"]
    LocalDB --> Audit["3. 7-Day Reversible AuditEntry + AuditUndoOp\n+ EventOutboxStore (rule.applied)"]
```

---

## 3. 5-Backend Vacation / Out-of-Office Dispatch & Local RFC 3834 Safety

```mermaid
flowchart TD
    Cfg["VacationResponderConfig + expected_saved_at"] --> CAS["WorkflowAndLeaseStore::compare_and_swap_auto_reply"]
    CAS -- "CAS Conflict" --> Conflict["Return Ok(false) (no remote mutation)"]
    CAS -- "CAS Won" --> Dispatch{"OooService Backend"}

    Dispatch -- "1. JMAP" --> B1["JMAP RFC 8621\nVacationResponse/get & set"]
    Dispatch -- "2. Gmail" --> B2["Gmail REST\nusers/me/settings/vacation"]
    Dispatch -- "3. MS Graph" --> B3["MS Graph\n/me/mailboxSettings automaticRepliesSetting"]
    Dispatch -- "4. ManageSieve" --> B4["ManageSieve RFC 5230\nvacation Sieve synthesis"]
    Dispatch -- "5. Local Fallback" --> Local["Local Corvus Responder"]

    Local --> Window{"Enabled & within\n[starts_at, ends_at]?"}
    Window -- "No" --> Skip1["SkippedInactive"]
    Window -- "Yes" --> RFC3834["evaluate_rfc3834_safety\nBlock Auto-Submitted, Precedence: bulk/list,\nList-*, X-Auto-Response-Suppress, Return-Path: <>,\nown addresses, system/noreply senders"]
    RFC3834 -- "Unsafe" --> Skip2["SkippedUnsafe"]
    RFC3834 -- "Safe" --> Dedup{"Per-sender dedup\nwindow (min_interval_days)"}
    Dedup -- "Within Window" --> Skip3["SkippedDeduplicated"]
    Dedup -- "Eligible" --> Fence["Atomic CAS Fence\ncompare_and_swap_auto_reply"]
    Fence -- "Lost Race" --> Skip4["SkippedConcurrentCas"]
    Fence -- "Won" --> Gate["GuardrailGate::verify_mail_outbound\nMandatory Auto-Submitted: auto-replied"]
    Gate --> Witness["VerifiedOutbound&lt;OutboundSubmission&gt;\n-> LocalOooDispatcher"]
```

---

## 4. Security & SOLID Invariants

1. **Zero SQL / DB-Driver Imports:** `crates/rules-engine` depends exclusively on `storage-core` trait seams (`WorkflowAndLeaseStore`, `MailStore`, `AccountAndPrincipalStore`, `EventOutboxStore`).
2. **CVE-2021-3618 Pre-STARTTLS Guard:** `ManageSieveDriver` verifies `ensure_pre_tls_buffer_empty(reader.buffer())` before upgrading a TCP stream to TLS via `runtime_net::upgrade_starttls`, failing closed if a MITM pipelines plaintext bytes after `STARTTLS OK`.
3. **Sieve Injection Prevention:** `escape_sieve_string` rejects NUL/CR/LF and escapes `\` and `"`; `validate_sieve_header_name` restricts header names strictly to RFC 5322 `ftext` excluding `:`/`"`/`\`.
4. **Bounded Resource Consumption:** ManageSieve lines are capped at `16 KiB` and literals at `1 MiB`; local Sieve parsing is bounded to `256 KiB`, `8,192` tokens, and AST depth `32`; regex evaluation uses a `1 MiB` size budget.
5. **Compile-Time Outbound Witnesses & SSRF Hardening:** All HTTP drivers default to `RulesHttpTransport::RuntimeSsrf` (`ctx.runtime.http_client()`), validating dynamic upstream `Location` / `uploadUrl` targets against `IpPolicy`. External share links strictly consume `VerifiedOutbound<ShareLinkRequest>` and local OOO replies strictly pass `GuardrailGate::verify_mail_outbound`.
