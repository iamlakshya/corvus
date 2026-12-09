# Corvus

Corvus is a unified communications and context domain spanning mail, calendars, contacts, files, and automated inbox workflows across heterogeneous providers. This glossary defines the canonical ubiquitous language shared across specifications, APIs, and code.

## Language

### Mail

**ConnectedAccount**:
A user-enrolled identity representing a mailbox and its optional companion **Calendar**s, **AddressBook**s, **FileSpace**s, and **ServerRule**s. A **ConnectedAccount** may bind a single unified provider or a composite of separate upstream services.
_Avoid_: Provider account, user, tenant, connection

**EndpointBinding**:
A configured upstream service connection and credential linking a **ConnectedAccount** to one **ResourceDomain**.
_Avoid_: Account type, driver config, socket

**ResourceDomain**:
One of the five top-level communication and productivity areas managed for a **ConnectedAccount**: Mail, Calendar, Contacts, Files, or Server Rules.
_Avoid_: Module, capability group, subsystem

**MtaRelay**:
A standalone outbound mail transfer configuration used to transmit transactional or application mail independently of any synced **ConnectedAccount**.
_Avoid_: Outbound account, SMTP profile

**Profile**:
A named, color-tagged grouping of **ConnectedAccount**s (such as Work or Personal) that scopes unified views, searches, **SavedSearch**es, and unread counts.
_Avoid_: Workspace, persona, folder group

**Container**:
A mailbox folder, provider label, or virtual view within a **ConnectedAccount** that holds or categorizes **Message**s.
_Avoid_: Folder, label, tag, directory

**Thread**:
A chronological conversation of related **Message**s and **Draft**s within a **ConnectedAccount**, linked by provider conversation identity or reply references.
_Avoid_: Conversation, chain, topic

**Message**:
An immutable received or sent email record carrying envelope details, **Container** memberships, positive **Keyword**s, readable body segments, structured **Signal**s, and **Attachment**s.
_Avoid_: Email, mail item, letter

**Draft**:
A mutable message-in-progress with a stable public identity whose upstream **Locator** may rotate across edits, optionally owned by a specific **Principal** until edited by another actor.
_Avoid_: Unsent message, compose session

**Keyword**:
A positive semantic flag attached to a **Message** (such as seen, flagged, answered, or forwarded), modeled without negated flag names.
_Avoid_: Flag, status bit, tag

**Signal**:
A structured machine fact extracted from a **Message**, such as authentication verification results, one-time passcodes, delivery status notices, abuse feedback reports, or unsubscribe metadata.
_Avoid_: Metadata bag, badge, annotation

**Attachment**:
A file or media item attached to a **Message** or **Draft**, distinct from inline display media embedded in the message body.
_Avoid_: File part, MIME leaf, payload

**Locator**:
An internal reference pairing a canonical Corvus entity (such as a **Message**, **Draft**, **CalendarEvent**, **SavedContact**, or **FileNode**) with its mutable upstream provider address.
_Avoid_: External ID, native ID, remote key

**SavedSearch**:
A named, reusable mail query scoped to a **Profile** or set of **ConnectedAccount**s that surfaces matching **Message**s and live unread counts.
_Avoid_: Smart folder, virtual mailbox, preset filter

### PIM & Files

**Calendar**:
A named collection of **CalendarEvent**s belonging to a **ConnectedAccount**, synced from a remote scheduling provider or maintained locally.
_Avoid_: Schedule, event feed, calendar folder

**CalendarEvent**:
A scheduled single or recurring time entry inside a **Calendar**, preserving recurrence rules, occurrence overrides, attendee participation states, and cross-client reminders.
_Avoid_: Meeting, appointment, ICS item

**Invitation**:
A scheduling proposal, response, cancellation, or counter-proposal carried inside a **Message** that links email communication to a **CalendarEvent**.
_Avoid_: ICS attachment, meeting mail

**AddressBook**:
A named collection of authoritative **SavedContact** entries belonging to a **ConnectedAccount**.
_Avoid_: Contact list, directory, phonebook

**SavedContact**:
An authoritative person or organization record stored in an **AddressBook**, including contact details and group memberships.
_Avoid_: Contact card, person, vCard entry

**LearnedContact**:
A suggested correspondent derived from **Message** history that informs recipient suggestions without altering any **AddressBook**.
_Avoid_: Auto-contact, shadow contact, suggestion

**FileSpace**:
A root remote or virtual storage area belonging to a **ConnectedAccount** that exposes a hierarchy of **FileNode**s.
_Avoid_: Drive, mount, bucket, share

**FileNode**:
A file or directory entry inside a **FileSpace**, including its lock state, access metadata, and optional external share links.
_Avoid_: Remote file, document, object

### Rules & Workflows

**MailRule**:
An ordered automation pairing matching conditions with triage actions for a **ConnectedAccount**, evaluated as an **EngineRule** and optionally mirrored in part as a **ServerRule**.
_Avoid_: Filter, client rule, workflow

**ServerRule**:
An upstream provider filter derived from the server-compatible portion of one or more **MailRule**s so triage can run before **Message**s reach Corvus.
_Avoid_: Sieve filter, remote rule, provider filter

**EngineRule**:
The authoritative Corvus-side evaluation of a **MailRule** on incoming or existing **Message**s, with reversible actions.
_Avoid_: Local filter, post-sync hook

**AutoReply**:
A time-bounded out-of-office or vacation responder configured for a **ConnectedAccount** and synchronized with its upstream server when supported.
_Avoid_: OOO, vacation script, responder

**Snooze**:
A temporary deferral that hides a **Thread** from active inbox views until a scheduled wake time or until a new human reply arrives.
_Avoid_: Deferral, hold, remind-later

**ReplyReminder**:
A deadline attached to an outbound **Message** that surfaces a follow-up alert if no reply arrives in its **Thread** before the deadline.
_Avoid_: Follow-up, nudge, boomerang

### Security & Access

**Principal**:
An authenticated caller (Human, Automation, or AI Agent) bearing a scoped credential whose effective capabilities equal the intersection of all active **PolicyLayer**s and provider grants.
_Avoid_: User token, API key, client

**PolicyLayer**:
A composable access-control rule combining a base capability preset, explicit additions, and overriding prohibitions, evaluated at the instance, **ConnectedAccount**, and **Principal** boundaries.
_Avoid_: Role, ACL, permission profile

**ResourceScope**:
The subset of **ConnectedAccount**s and **Container**s a **Principal** is permitted to observe or mutate, enforced by strict intersection across all non-virtual **Container**s of a **Message**.
_Avoid_: Filter view, visibility list, tenant scope

**SendMode**:
The configurable outbound disposition policy for a **Principal**: disabled, gated behind a **SendApproval** queue, or autonomous subject to **Guardrail**s.
_Avoid_: Read-only lock, GUI send prompt

**SendApproval**:
A pending review request holding a proposed outbound **Message** or **Invitation** response until an authorized reviewer approves or rejects dispatch.
_Avoid_: Pending send, confirmation modal, hold queue

**Guardrail**:
A mandatory pre-dispatch safety check enforced before external transmission, covering rate caps, recipient allow/block lists, auto-reply loop prevention, duplicate-send prevention, and undo holds.
_Avoid_: Validator, throttle, safety hook
