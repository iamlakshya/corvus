# Glossary

Concise definitions of core domain, security, and runtime terms used across Corvus crates, HTTP APIs, and `mailctl`.

## Runtime

- **Spotlighting (`NonceSpotlighter`):** Prompt-injection framing implemented in `core-model` that wraps untrusted external email in per-output 128-bit CSPRNG delimiters (`<<<UNTRUSTED_EMAIL_DATA_<hex>>>>`) while neutralizing forged markers and invisible/BiDi control characters to a fixed point.

## Mail

- **ConnectedAccount (`acc_...`):** A user-enrolled identity representing a mailbox and its optional companion calendars, address books, file spaces, and server rules.
- **EndpointBinding:** A configured upstream service connection and vault-sealed credential linking a `ConnectedAccount` to one `ResourceDomain`.
- **ResourceDomain:** One of the five resource domains modeled for a `ConnectedAccount`: Mail, Calendar, Contacts, Files, or Server Rules.
- **MtaRelay (`MtaRelayDriver`):** A standalone outbound mail transfer configuration used to transmit mail independently of a synced `ConnectedAccount` (library crate).
- **Profile (`prf_...`):** A named grouping of `ConnectedAccount`s (such as Work or Personal) scoping unified views, searches, and unread counts.
- **Container (`mbx_...`):** A mailbox folder, provider label, or virtual view within a `ConnectedAccount` (`folder`, `label`, `virtual`).
- **Thread (`thd_...`):** A chronological conversation of related `Message`s and `Draft`s within a `ConnectedAccount`, linked by provider thread ID or RFC 5322 reply headers.
- **Message (`msg_...`):** A received or sent email record carrying envelope fields, `Container` memberships, positive `Keyword`s, parsed body segments, extracted `Signal`s, and `Attachment`s.
- **Draft (`dft_...`):** A mutable message-in-progress with a stable Corvus `DraftId` whose upstream `Locator` may change across edits, optionally tracking its owning `Principal`.
- **Keyword:** A positive semantic flag on a `Message` (such as `$seen`, `$flagged`, `$answered`, `$forwarded`).
- **Signal:** Structured machine metadata extracted from a `Message` (authentication results, one-time passcodes, delivery status notices, abuse feedback reports, unsubscribe links).
- **Attachment:** A file or media item associated with a `Message` or `Draft`, including standard file attachments and inline body/signature media tracked via `AttachmentLocation`.
- **Locator:** An internal mapping pairing a stable Corvus entity ID with its mutable upstream provider identifier.
- **Snooze:** A temporary deferral hiding a `Thread` until a scheduled wake time—or earlier on reply when `unsnooze_on_reply` is enabled (wired in `corvusd`).
- **ReplyReminder:** A deadline attached to an outbound `Message` that emits `reply_reminder.triggered` if no reply arrives in its `Thread` before `remind_at` (wired in `corvusd`).
- **SavedSearch:** A named, reusable mail query scoped to a `Profile` or set of `ConnectedAccount`s (implemented in `engine`; not yet exposed as an HTTP route).

## Security & Policy

- **Principal (`prn_...`):** An authenticated caller (`human`, `automation`, or `ai_agent`) bearing a SHA-256-hashed Bearer token (`cvk_...`).
- **PolicyLayer:** A composable access-control rule resolving `(Preset | allow_extra) & !forbid`, evaluated across up to four layers: L1 Instance, L2 Account, L3 Provider Grant Ceiling, and L4 Principal.
- **ResourceScope:** The subset of `ConnectedAccount`s and `Container`s a `Principal` may read or mutate, enforced by fail-closed intersection across non-virtual containers of a `Message`.
- **SendMode:** Per-principal outbound policy (`disabled`, `approval_queue`, or `autonomous`).
- **ApprovalRequest (`apr_...`):** A pending review record holding a CAS-persisted outbound `Message` until a distinct human or admin `Principal` approves or rejects dispatch.
- **Guardrail (`GuardrailConfig`):** Pre-dispatch L5 checks enforced before outbound mail transmission (`Idempotency-Key`, hourly/daily rate caps, recipient limits, domain allow/blocklists, RFC 3834 loop safety, undo-send hold).
- **VerifiedOutbound (`VerifiedOutbound<T>`):** An unforgeable, single-use Rust witness type minted exclusively by `GuardrailGate` and consumed by mail drivers so outbound sends cannot bypass policy or guardrails at compile time.

## Library-Only PIM & Rules (Not Yet Wired in `corvusd`)

- **Calendar / CalendarEvent / Invitation:** Named calendars, single or recurring (`RRULE`) scheduled entries, and iTIP/iMIP email scheduling proposals (`calendar-engine`).
- **AddressBook / SavedContact / LearnedContact:** Authoritative contact collections (`vCard` / CardDAV / Google / Graph / JMAP) and read-only correspondent suggestions derived from message history (`contacts-engine`).
- **FileSpace / FileNode:** Remote or virtual file roots (WebDAV, JMAP `FileNode`, attachment virtual drive) and file/directory entries with optional locks and `CloudShareLink`s (`files-engine`).
- **MailRule / ServerRuleMirror:** Ordered match-and-action mail rules evaluated locally in `rules-engine` with partial server-side offload (ManageSieve, JMAP, Gmail, Graph).
- **AutoReply (`AutoReplyConfig`):** Time-bounded vacation / out-of-office responder configuration (`rules-engine`).
