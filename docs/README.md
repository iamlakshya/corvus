# Documentation

Technical documentation for Corvus. Each subsystem in the 22-crate workspace has a requirements document, contract reference, and architectural record.

## Core specifications

| Document | Contents |
| --- | --- |
| [README.md](../README.md) | Overview, architecture diagrams, quickstart, and workspace layout |
| [SPEC.md](../SPEC.md) | v1 architecture, permission matrix, protocol invariants, and API catalog |
| [GLOSSARY.md](../GLOSSARY.md) | Domain terminology across mail, calendar, contacts, files, and rules |
| [RESEARCH.md](../RESEARCH.md) | Protocol research synthesis and architectural trade-offs |
| [IMPLEMENTATION_PLAN.md](../IMPLEMENTATION_PLAN.md) | Engineering roadmap and crate decomposition |
| [docs/operations.md](operations.md) | Production operations runbook (backups, snapshots, key rotation, monitoring) |
| [openapi/openapi.v1.json](../openapi/openapi.v1.json) | Committed OpenAPI 3.1.0 schema (zero-drift verified in CI) |

## Architecture decision records

| ADR | Decision |
| --- | --- |
| [ADR-0001](adr/0001-solid-db-agnostic-storage-seam.md) | Database-agnostic `storage-core` trait seam (SQLite and PostgreSQL 17 / Neon) |
| [ADR-0002](adr/0002-coarse-domain-slice-drivers-and-endpoint-runtime.md) | Five domain-slice driver traits backed by `runtime-net::EndpointRuntime` |
| [ADR-0003](adr/0003-configurable-permissions-and-verified-outbound.md) | Four-layer `PermissionSet` (`standard` default) and linear `VerifiedOutbound<T>` witness |

## API and contract references (`docs/endpoints/`)

- [Conventions and error model (RFC 9457, auth, cursors, webhooks)](endpoints/README.md)
- [HTTP REST, OpenAPI 3.1, Scalar, SSE, WebSockets, Standard Webhooks, and `mailctl`](endpoints/http-sse-ws-webhooks-cli.md)
- [AI assistant, DOM-safe translation, `rmcp` MCP server, and operations](endpoints/ai-mcp-and-operations.md)
- [Policy layers, guardrails, and canonical domain types](endpoints/policy-and-types.md)
- [Engine workflows, approvals, snooze, reminders, and 7-day undo](endpoints/engine-workflows.md)
- [Hybrid BM25+vector search, 3-valued server algebra, and saved searches](endpoints/search-and-saved-searches.md)
- [Storage adapters, streaming blob CAS, and HKDF credential vault](endpoints/storage-and-vault.md)
- [Network runtime, 4-vector SSRF, OAuth broker, proxies, and autoconfig](endpoints/autoconfig-and-network.md)
- [MIME parsing, 4-stage DOM context slicer, OpenPGP/S-MIME, and OTP signals](endpoints/context-and-crypto.md)
- [Classic mail drivers: IMAP4rev2, M365 shared mailboxes, SMTP, MTA relays, POP3, and local archive](endpoints/mail-drivers-classic.md)
- [JMAP mail driver (RFC 8620/8621, EventSource SSE, and `HOLDFOR`)](endpoints/mail-driver-jmap.md)
- [Cloud mail drivers: Gmail REST v1 and Microsoft Graph (`ImmutableId`)](endpoints/mail-drivers-cloud.md)
- [Rules, ManageSieve/JMAP/Gmail/Graph offload, 5-backend OOO, and cloud share links](endpoints/rules-sieve-ooo-cloud.md)
- [Calendar engine, bounded `RRULE`, surgical `.ics`/Graph patching, and `AnswerRoute` iMIP](endpoints/calendar-and-invitations.md)
- [Contacts engine, surgical vCard 2.1-4.0 patching, 3-way ETag merge, and learned directory](endpoints/contacts-and-directory.md)
- [Unified files (WebDAV + JMAP FileNode), crash-safe `uncertain` WAL, and attachment drive](endpoints/files-and-attachments.md)

## Subsystem PRDs (`docs/prds/`)

| Subsystem | Document |
| --- | --- |
| Workspace governance and CI gates | [PR-01-workspace-governance.md](prds/PR-01-workspace-governance.md) |
| Pure core model and 10 storage ports | [PR-02-core-model-and-storage-traits.md](prds/PR-02-core-model-and-storage-traits.md) |
| Blob CAS and HKDF AES-256-GCM vault | [PR-03-blob-cas-and-vault.md](prds/PR-03-blob-cas-and-vault.md) |
| SQLite adapter and conformance suite | [PR-03a-storage-sqlite-and-conformance.md](prds/PR-03a-storage-sqlite-and-conformance.md) |
| PostgreSQL 17 / Neon adapter (`pgvector`) | [PR-03b-storage-postgres.md](prds/PR-03b-storage-postgres.md) |
| SSRF-safe network runtime and autoconfig | [PR-04-runtime-net.md](prds/PR-04-runtime-net.md) |
| MIME context slicer, crypto, and composer | [PR-05-mime-context.md](prds/PR-05-mime-context.md) |
| Engine core, `ScopedWorkspace`, and `VerifiedOutbound` | [PR-06-engine-core.md](prds/PR-06-engine-core.md) |
| IMAP4rev2, SMTP, MTA relays, POP3, and local archive | [PR-07-drivers-imap-smtp-pop3.md](prds/PR-07-drivers-imap-smtp-pop3.md) |
| JMAP RFC 8620/8621 mail driver | [PR-08-drivers-jmap.md](prds/PR-08-drivers-jmap.md) |
| Gmail REST and Microsoft Graph mail drivers | [PR-09-drivers-gmail-graph.md](prds/PR-09-drivers-gmail-graph.md) |
| HTTP/SSE/WS/Webhooks API, `corvusd`, and `mailctl` | [PR-10-11-api-http-corvusd-cli.md](prds/PR-10-11-api-http-corvusd-cli.md) |
| Hybrid BM25+vector search and server algebra | [PR-12-hybrid-search.md](prds/PR-12-hybrid-search.md) |
| Rules, Sieve/cloud offload, 5-backend OOO, and cloud links | [PR-13-rules-sieve-ooo-cloud.md](prds/PR-13-rules-sieve-ooo-cloud.md) |
| Calendar engine, bounded `RRULE`, and `AnswerRoute` iMIP | [PR-14-calendar-imip.md](prds/PR-14-calendar-imip.md) |
| Contacts engine, vCard 2.1-4.0, and learned directory | [PR-15-contacts-vcard.md](prds/PR-15-contacts-vcard.md) |
| WebDAV, JMAP FileNode, `uncertain` WAL, and attachment drive | [PR-16-files-webdav-jmap.md](prds/PR-16-files-webdav-jmap.md) |
| Translation, streaming AI, `rmcp` MCP, imports, and deploy | [PR-17-18-ai-mcp-import-deploy.md](prds/PR-17-18-ai-mcp-import-deploy.md) |

## Deployment and release

- [`deploy/Dockerfile`](../deploy/Dockerfile): multi-stage non-root container image (`distroless` and `runtime` targets)
- [`deploy/compose.yaml`](../deploy/compose.yaml): SQLite and PostgreSQL 17 `pgvector` Compose profiles
- [`deploy/.env.example`](../deploy/.env.example): annotated environment variable reference
- [`.github/workflows/ci.yml`](../.github/workflows/ci.yml): formatting, clippy, `cargo-deny`, file-length, and test checks
- [`.github/workflows/release.yml`](../.github/workflows/release.yml): multi-platform binaries, CycloneDX SBOM, SHA-256 checksums, and container publishing
