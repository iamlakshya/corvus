# Corvus Documentation Hub

Welcome to the **Corvus** technical documentation. Every subsystem in the 22-crate Rust workspace has a dedicated Product Requirement Document (PRD) with data-flow diagrams, an endpoint/contract specification, and corresponding architectural invariants.

---

## Core Specifications & Governance

| Document | Description |
| --- | --- |
| [README.md](../README.md) | Project overview, architecture visuals, quickstart, and workspace topology |
| [SPEC.md](../SPEC.md) | Locked v1 architecture, permission matrix, protocol invariants, and API catalog |
| [GLOSSARY.md](../GLOSSARY.md) | Canonical ubiquitous domain language across Mail, Calendar, Contacts, Files, and Rules |
| [RESEARCH.md](../RESEARCH.md) | Clean-room protocol research synthesis and architectural trade-off analysis |
| [IMPLEMENTATION_PLAN.md](../IMPLEMENTATION_PLAN.md) | Wave-parallelized engineering roadmap and crate decomposition |
| [docs/operations.md](operations.md) | Production operations runbook (backups, snapshots, key rotation, monitoring, scaling) |
| [openapi/openapi.v1.json](../openapi/openapi.v1.json) | Committed OpenAPI 3.1.0 schema (byte-for-byte zero-drift verified in CI) |

---

## Architecture Decision Records (ADRs)

| ADR | Decision |
| --- | --- |
| [ADR-0001](adr/0001-solid-db-agnostic-storage-seam.md) | SOLID database-agnostic `storage-core` trait seam (`SQLite` ↔ `PostgreSQL 17 / Neon`) |
| [ADR-0002](adr/0002-coarse-domain-slice-drivers-and-endpoint-runtime.md) | Five coarse domain-slice driver traits backed by `runtime-net::EndpointRuntime` |
| [ADR-0003](adr/0003-configurable-permissions-and-verified-outbound.md) | Configurable 4-layer `PermissionSet` (`standard` default) and linear `VerifiedOutbound<T>` witness |

---

## API, Protocol & Contract References (`docs/endpoints/`)

- [Conventions & Error Model (RFC 9457, Auth, Cursors, Webhooks)](endpoints/README.md)
- [HTTP REST, OpenAPI 3.1, Scalar, SSE, WebSockets, Standard Webhooks & `mailctl` CLI](endpoints/http-sse-ws-webhooks-cli.md)
- [AI Assistant, DOM-Safe Translation, `rmcp` MCP Server & Operations](endpoints/ai-mcp-and-operations.md)
- [Policy Layers, Guardrails & Canonical Domain Types](endpoints/policy-and-types.md)
- [Engine Workflows, Approvals, Snooze, Reminders & 7-Day Undo](endpoints/engine-workflows.md)
- [Hybrid BM25+Vector Search, 3-Valued Server Algebra & Saved Searches](endpoints/search-and-saved-searches.md)
- [Storage Adapters, Streaming Blob CAS & HKDF Credential Vault](endpoints/storage-and-vault.md)
- [Network Runtime, 4-Vector SSRF, OAuth Broker, Proxies & Autoconfig](endpoints/autoconfig-and-network.md)
- [MIME Parsing, 4-Stage DOM Context Slicer, OpenPGP/S-MIME & OTP Signals](endpoints/context-and-crypto.md)
- [Classic Mail Drivers: IMAP4rev2, M365 Shared Mailboxes, SMTP, MTA Relays, POP3 & Local Archive](endpoints/mail-drivers-classic.md)
- [JMAP Mail Driver (RFC 8620/8621, EventSource SSE & `HOLDFOR`)](endpoints/mail-driver-jmap.md)
- [Cloud Mail Drivers: Gmail REST v1 & Microsoft Graph (`ImmutableId`)](endpoints/mail-drivers-cloud.md)
- [Rules, ManageSieve/JMAP/Gmail/Graph Offload, 5-Backend OOO & Cloud Share Links](endpoints/rules-sieve-ooo-cloud.md)
- [Calendar Engine, Bounded `RRULE`, Surgical `.ics`/Graph Patching & `AnswerRoute` iMIP](endpoints/calendar-and-invitations.md)
- [Contacts Engine, Surgical vCard 2.1–4.0 Patching, 3-Way ETag Merge & Learned Directory](endpoints/contacts-and-directory.md)
- [Unified Files (`WebDAV` + `JMAP FileNode`), Crash-Safe `uncertain` WAL & Attachment Virtual Drive](endpoints/files-and-attachments.md)

---

## Subsystem PRDs & Data-Flow Diagrams (`docs/prds/`)

| Subsystem | Document |
| --- | --- |
| Workspace Governance & CI Gates | [PR-01-workspace-governance.md](prds/PR-01-workspace-governance.md) |
| Pure Core Model & 10 Storage Ports | [PR-02-core-model-and-storage-traits.md](prds/PR-02-core-model-and-storage-traits.md) |
| Blob CAS & HKDF AES-256-GCM Vault | [PR-03-blob-cas-and-vault.md](prds/PR-03-blob-cas-and-vault.md) |
| SQLite Adapter & Shared Conformance Suite | [PR-03a-storage-sqlite-and-conformance.md](prds/PR-03a-storage-sqlite-and-conformance.md) |
| PostgreSQL 17 / Neon Adapter (`pgvector`) | [PR-03b-storage-postgres.md](prds/PR-03b-storage-postgres.md) |
| SSRF-Safe Network Runtime & Autoconfig | [PR-04-runtime-net.md](prds/PR-04-runtime-net.md) |
| MIME Context Slicer, Crypto & Composer | [PR-05-mime-context.md](prds/PR-05-mime-context.md) |
| Engine Core, `ScopedWorkspace` & `VerifiedOutbound` | [PR-06-engine-core.md](prds/PR-06-engine-core.md) |
| IMAP4rev2, SMTP, MTA Relays, POP3 & Local Archive | [PR-07-drivers-imap-smtp-pop3.md](prds/PR-07-drivers-imap-smtp-pop3.md) |
| JMAP RFC 8620/8621 Mail Driver | [PR-08-drivers-jmap.md](prds/PR-08-drivers-jmap.md) |
| Gmail REST & Microsoft Graph Mail Drivers | [PR-09-drivers-gmail-graph.md](prds/PR-09-drivers-gmail-graph.md) |
| HTTP/SSE/WS/Webhooks API, `corvusd` & `mailctl` | [PR-10-11-api-http-corvusd-cli.md](prds/PR-10-11-api-http-corvusd-cli.md) |
| Hybrid BM25+Vector Search & Server Algebra | [PR-12-hybrid-search.md](prds/PR-12-hybrid-search.md) |
| Rules, Sieve/Cloud Offload, 5-Backend OOO & Cloud Links | [PR-13-rules-sieve-ooo-cloud.md](prds/PR-13-rules-sieve-ooo-cloud.md) |
| Calendar Engine, Bounded `RRULE` & `AnswerRoute` iMIP | [PR-14-calendar-imip.md](prds/PR-14-calendar-imip.md) |
| Contacts Engine, vCard 2.1–4.0 & Learned Directory | [PR-15-contacts-vcard.md](prds/PR-15-contacts-vcard.md) |
| WebDAV, JMAP `FileNode`, `uncertain` WAL & Attachment Drive | [PR-16-files-webdav-jmap.md](prds/PR-16-files-webdav-jmap.md) |
| Translation, Streaming AI, `rmcp` MCP, Imports & Deploy | [PR-17-18-ai-mcp-import-deploy.md](prds/PR-17-18-ai-mcp-import-deploy.md) |

---

## Deployment & Release Assets

- [`deploy/Dockerfile`](../deploy/Dockerfile) — Multi-stage non-root container image (`distroless` + `runtime` targets)
- [`deploy/compose.yaml`](../deploy/compose.yaml) — Zero-daemon SQLite profile & PostgreSQL 17 `pgvector` profile
- [`deploy/.env.example`](../deploy/.env.example) — Complete annotated environment reference
- [`.github/workflows/ci.yml`](../.github/workflows/ci.yml) — Workspace formatting, clippy, `cargo-deny`, file-length, and test gates
- [`.github/workflows/release.yml`](../.github/workflows/release.yml) — Multi-platform binaries, CycloneDX SBOM, SHA-256 checksums, and Docker release pipeline
