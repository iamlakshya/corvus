# Glossary

Key domain terms used across Corvus crates and HTTP APIs.

## Mail

- **ConnectedAccount:** A user-enrolled identity representing a mailbox and its optional companion calendars, address books, file spaces, and server rules. May bind a unified provider or a composite of separate upstream services.
- **EndpointBinding:** A configured upstream service connection and credential linking a `ConnectedAccount` to one `ResourceDomain`.
- **ResourceDomain:** One of the five resource areas modeled for a `ConnectedAccount`: Mail, Calendar, Contacts, Files, or Server Rules.
- **MtaRelay (`MtaRelayDriver`):** A standalone outbound mail transfer configuration used to transmit mail independently of a synced `ConnectedAccount`.
- **Profile:** A named grouping of `ConnectedAccount`s (such as Work or Personal) that scopes unified views, searches, saved searches, and unread counts.
- **Container:** A mailbox folder, provider label, or virtual view within a `ConnectedAccount` (`ContainerKind::Folder`, `Label`, `Virtual`).
- **Thread:** A chronological conversation of related `Message`s and `Draft`s within a `ConnectedAccount`, linked by provider conversation identity or reply headers (`Message-ID`, `In-Reply-To`, `References`).
- **Message:** A received or sent email record carrying envelope fields, `Container` memberships, positive `Keyword`s, parsed body segments, extracted `Signal`s, and `Attachment`s.
- **Draft:** A mutable message-in-progress with a stable Corvus `DraftId` whose upstream `Locator` may change across edits, optionally tracking the owning `Principal`.
- **Keyword:** A positive semantic flag on a `Message` (such as `seen`, `flagged`, `answered`, `forwarded`).
- **Signal:** Structured machine metadata extracted from a `Message` (authentication results, one-time passcodes, delivery status notices, abuse feedback reports, unsubscribe links).
- **Attachment:** A file or media item associated with a `Message` or `Draft`, including standard file attachments as well as inline body or signature/quote media tracked via `AttachmentLocation`.
- **Locator:** An internal mapping pairing a Corvus entity ID with its mutable upstream provider identifier.
- **SavedSearch:** A named, reusable mail query scoped to a `Profile` or set of `ConnectedAccount`s.

## Calendar, contacts, and files (library crates)

- **Calendar:** A named collection of `CalendarEvent`s belonging to a `ConnectedAccount`.
- **CalendarEvent:** A single or recurring scheduled entry inside a `Calendar`, including recurrence rules (`RRULE`), overrides, attendees, and reminders.
- **Invitation:** A scheduling proposal, response, cancellation, or counter-proposal carried inside a `Message` (iTIP/iMIP) linking mail to a `CalendarEvent`.
- **AddressBook:** A named collection of authoritative `SavedContact` records belonging to a `ConnectedAccount`.
- **SavedContact:** A person or organization record stored in an `AddressBook`.
- **LearnedContact:** A suggested correspondent derived from message history without modifying any `AddressBook`.
- **FileSpace:** A root remote or virtual storage area belonging to a `ConnectedAccount` containing `FileNode` entries.
- **FileNode:** A file or directory entry inside a `FileSpace`, with optional lock state and external share links (`CloudShareLink`).

## Rules and workflows

- **MailRule:** An ordered automation pairing match conditions with triage actions for a `ConnectedAccount`. Can be evaluated locally by `rules-engine` and, where supported, partially mirrored to an upstream provider (`ServerRuleMirror`).
- **ServerRuleMirror:** The server-compatible portion of a `MailRule` offloaded to an upstream provider (ManageSieve, JMAP, Gmail, or Microsoft Graph).
- **AutoReply (`AutoReplyConfig`):** A time-bounded vacation / out-of-office responder configuration for a `ConnectedAccount`.
- **Snooze:** A temporary deferral that hides a `Thread` until a scheduled wake time, or earlier when matching thread activity arrives and `unsnooze_on_reply` is enabled on `SnoozeRecord`.
- **ReplyReminder:** A deadline attached to an outbound `Message` that raises an alert if no reply arrives in its `Thread` before the deadline.

## Security and access control

- **Principal:** An authenticated caller (`human`, `automation`, or `ai_agent`) bearing a scoped Bearer token whose effective capabilities equal the intersection of all four active policy layers and provider grants.
- **PolicyLayer:** A composable access-control rule combining a base preset, `allow_extra`, and `forbid`, evaluated across four layers: instance, `ConnectedAccount`, provider grant ceiling, and `Principal`.
- **ResourceScope:** The subset of `ConnectedAccount`s and `Container`s a `Principal` may observe or mutate, enforced by strict intersection across non-virtual containers of a `Message`.
- **SendMode:** Outbound mail policy for a `Principal` (`disabled`, `approval_queue`, or `autonomous`).
- **ApprovalRequest:** A pending review record holding a proposed outbound `Message` until a distinct authorized reviewer approves or rejects dispatch.
- **Guardrail (`GuardrailConfig`):** Pre-dispatch checks enforced before outbound mail transmission, covering `Idempotency-Key` enforcement, hourly/daily rate caps, recipient count and domain allow/block lists, RFC 3834 auto-reply loop checks, and undo-send holds.
