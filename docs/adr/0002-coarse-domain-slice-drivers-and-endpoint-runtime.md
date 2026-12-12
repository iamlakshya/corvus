# Coarse Domain-Slice Drivers and Shared Network Runtime

- **Status:** Accepted
- **Date:** 2026-12-09

## Context

A single mailbox account may come from one unified provider (such as JMAP) or a combination of separate upstream services (IMAP, SMTP, CalDAV, CardDAV, WebDAV, ManageSieve). Protocol drivers also share networking and safety concerns: SSRF IP/DNS checks, proxy routing, timeouts, and OAuth token refresh.

## Decision

Model upstream protocol integrations as five coarse domain-slice driver traits (`MailDriver`, `CalendarDriver`, `ContactsDriver`, `FilesDriver`, and `ServerRulesDriver`) composed per `ConnectedAccount` inside `DriverRegistry` (plus `MtaRelayDriver` for standalone outbound relays). Centralize shared HTTP/TCP client construction, SSRF DNS/IP pinning, proxy tunneling, TLS controls, and circuit breaking in `runtime_net::EndpointRuntime`, while providing reusable `runtime_net` helpers (`TokenBroker`, `QuotaBucket`, backoff) that individual driver clients compose directly.

## Considered Options

- **Single unified command bus:** Keeps the engine entry point small, but pushes unrelated domain payloads into large enums and complicates streaming `AsyncRead` transfers for attachments and WebDAV files.
- **Dynamic `TypeMap` of fine-grained micro-capability traits:** Maximizes mix-and-match granularity, but loses compile-time exhaustiveness and multiplies trait boilerplate across every driver.
- **Five coarse domain-slice traits + shared `runtime-net` primitives (chosen):** Avoids provider-specific branching in `crates/engine`, supports both unified providers and composite accounts, and keeps SSRF and network policy in one auditable crate.

## Consequences

- Provider-specific quirks (such as connection limits or shared mailbox conventions) live in driver configuration (`ServerQuirkProfile`) rather than in `crates/engine`.
- Capability differences across providers are exposed via driver capability structs (`MailDriverCapabilities`, `ServerRulesCapabilities`, etc.). Note that local rule evaluation currently lives in the standalone `crates/rules-engine` crate (using a custom Sieve-subset evaluator) and is not yet wired into `corvusd`.
