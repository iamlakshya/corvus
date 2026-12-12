# Documentation

## Guides

| Document | Contents |
| --- | --- |
| [Getting started](getting-started.md) | Building, first boot, enabling admin, Docker Compose, and troubleshooting |
| [Configuration](configuration.md) | Environment variables for `corvusd` and `mailctl`, defaults, and permissions |
| [HTTP API and CLI](api.md) | Auth, RFC 9457 errors, pagination, SSE/WebSocket, webhooks, and `mailctl` |
| [Agent Mail](agent-mail.md) | Isolated agent mailboxes, A2A v1.0 gateway, `/mcp`, and AGY/Claude/Codex plugins |
| [Operations](operations.md) | Data layout, backups, restore, TLS reverse proxy, logging, and scaling notes |
| [Architecture](architecture.md) | Workspace structure, storage seam, and daemon vs. library boundaries |

## Reference

- [OpenAPI 3.1 schema](../openapi/openapi.v1.json) (also served live at `/openapi.json` and `/docs`)
- [Glossary](glossary.md)
- [Architecture decision records](adr/)
  - [ADR-0001: Database-agnostic storage seam](adr/0001-solid-db-agnostic-storage-seam.md)
  - [ADR-0002: Domain-slice drivers and endpoint runtime](adr/0002-coarse-domain-slice-drivers-and-endpoint-runtime.md)
  - [ADR-0003: Configurable permissions and verified outbound](adr/0003-configurable-permissions-and-verified-outbound.md)
