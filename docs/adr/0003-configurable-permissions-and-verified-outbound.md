# Configurable Four-Layer Permissions and Compile-Time VerifiedOutbound

Corvus rejects hardcoded `read_only` locks in favor of a four-layer bitwise permission model (`Instance ∩ ConnectedAccount ∩ ProviderGrant ∩ Principal`) defaulting to the `standard` preset (full read, triage, drafts, autonomous send, and PIM/Files/Rules/AI CRUD, with irreversible `mail:purge` and `sieve:raw` opt-in). Every external transmission entry point (`MailDriver::send_raw`, `CalendarDriver::send_scheduling`, `FilesDriver::create_share_link`, and `MtaRelay::send`) requires an unforgeable `VerifiedOutbound<T>` witness constructible only inside `engine::guardrails`.

## Considered Options

- **Hardcoded read-only default with GUI send confirmation:** Simplifies AI safety for desktop apps, but breaks headless automation, server-to-server workflows, and CLI usage where no GUI modal exists.
- **Runtime middleware checks without type-level witnesses:** Flexible, but allows background workers, webhook handlers, or future endpoints to call a driver send method directly while accidentally skipping rate caps, recipient blocklists, `SendApproval`, or RFC 3834 loop checks.
- **Four-layer `(Preset | AllowExtra) & !Forbid` bitmask + `VerifiedOutbound<T>` witness (chosen):** Gives operators immediate usability under `standard`, instant lock-down to `triage_and_draft` (`ApprovalQueue`) or `read_only` per principal or account, and compile-time proof that zero outbound paths bypass guardrails.

## Consequences

- All HTTP routes, MCP tools, and background schedulers must obtain a `ScopedWorkspace` for the acting `Principal` and route outbound payloads through `engine::guardrails` before invoking any driver.
- Denials always report structured RFC 9457 metadata (`violated_layer`, `required_capability`, `remediation`) so operators and clients can diagnose which of the four policy layers restricted an action.
- Action reversibility (7-day undo log) and `SendApproval` queues operate completely headlessly via REST, SSE/WebSockets, Webhooks, and `mailctl`.
