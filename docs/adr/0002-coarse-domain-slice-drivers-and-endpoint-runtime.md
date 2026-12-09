# Coarse Domain-Slice Drivers and Concrete EndpointRuntime

Corvus models upstream protocol integrations as five coarse domain-slice driver traits (`MailDriver`, `CalendarDriver`, `ContactsDriver`, `FilesDriver`, and `ServerRulesDriver`) composed per `ConnectedAccount`, rather than per-provider monoliths or granular micro-facets. Cross-cutting wire resilience—single-flight multi-audience OAuth token refresh, token-bucket quota pacing, `Retry-After` backoff, circuit breaking, SOCKS5/HTTP `CONNECT` proxy tunneling, and 4-vector SSRF DNS pinning—lives in a single concrete `runtime_net::EndpointRuntime` shared by every driver.

## Considered Options

- **Single unified command bus (`Authorized<Command>`):** Keeps the engine entry point tiny, but forces unrelated domain payloads into giant cross-domain enums and breaks streaming `AsyncRead` ergonomics for large attachments and WebDAV files.
- **Dynamic `TypeMap` of 20+ micro-capability traits + layered decorator wrappers:** Maximizes mix-and-match granularity, but erases compile-time exhaustiveness and multiplies trait-by-decorator boilerplate (~8 traits × 7 resilience wrappers).
- **Five coarse domain-slice traits + concrete `EndpointRuntime` (chosen):** Eliminates `match provider` branching in `crates/engine`, natively supports both unified accounts (Fastmail JMAP supplying all five slices) and composite ISP accounts (IMAP + SMTP + CalDAV + CardDAV + WebDAV + ManageSieve), and keeps wire resilience in one auditable module.

## Consequences

- Provider-specific quirks (such as Exchange Online single-connection limits or delegated shared mailboxes) are encoded declaratively inside driver configuration (`ServerQuirkProfile`) instead of leaking into `crates/engine`.
- Capability degradation (for example, local folders, Snooze, Send-Later, or `sieve-rs` evaluation on POP3/SMTP accounts) is synthesized transparently in `crates/engine` based on driver capability flags rather than provider identity.
