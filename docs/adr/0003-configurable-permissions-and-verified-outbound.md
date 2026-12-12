# Four-Layer Permissions and VerifiedOutbound Witnesses

- **Status:** Accepted
- **Date:** 2026-12-09

## Context

Headless automation and AI agents need flexible access control without hardcoding a global read-only lock or relying on interactive GUI prompts. Outbound operations (sending mail, sending calendar invitations, creating external file share links) carry higher risk than reads and should require explicit authorization checks before calling any driver.

## Decision

Evaluate effective permissions as the bitwise intersection of four layers—`Instance ∩ ConnectedAccount ∩ ProviderGrant ∩ Principal`—where each layer computes `(Preset | AllowExtra) & !Forbid`. Default the instance layer to the `standard` preset (which includes read, triage, drafts, mail send, and domain CRUD, while excluding `mail:purge`, `sieve:raw`, and `admin` unless explicitly added). Require an unforgeable `VerifiedOutbound<T>` witness type (constructible only inside `engine::guardrails`) on outbound driver entry points: `MailDriver::send_raw`, `MtaRelayDriver::send_raw`, `CalendarDriver::send_scheduling`, and `FilesDriver::create_share_link`.

## Considered Options

- **Hardcoded read-only default with GUI send confirmation:** Simplifies interactive desktop safety, but does not work for headless servers, CLI workflows, or unattended automation.
- **HTTP-layer middleware checks without typed witnesses:** Flexible, but makes it possible for background workers or future code paths to invoke a driver send method directly and skip authorization or guardrail checks.
- **Four-layer bitmask + `VerifiedOutbound<T>` witness (chosen):** Lets operators run with `standard` out of the box, restrict principals with narrower presets (such as `triage_and_draft` or `read_only`), or route outbound mail through `SendMode::ApprovalQueue` (when `mail:send` is granted), while ensuring drivers cannot be called without passing through `engine::guardrails`.

## Consequences

- Callers obtain a `ScopedWorkspace` for the acting `Principal` and mint `VerifiedOutbound<T>` through `engine::guardrails` before invoking outbound driver methods.
- Scope of witness enforcement today: mail send witnesses enforce active principal status, account scope, `mail:send`, `SendMode` (`autonomous`, `approval_queue`, `disabled`), `Idempotency-Key`, rate limits, recipient domain allow/block lists, RFC 3834 loop checks, and audit logging. Calendar scheduling and file share-link witnesses currently enforce active principal status, account scope, capability (`calendar:write` / `files:share`), and audit logging (without mail rate caps or `SendMode` approval queuing).
- Policy denials return RFC 9457 `ProblemDetails` with `violated_layer`, `required_capability`, and `remediation` so clients can diagnose which layer denied the request.
