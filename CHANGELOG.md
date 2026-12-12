# Changelog

All notable changes to Corvus are documented here. Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added

- Workspace foundation (`0.1.0`, Rust 2024, `#![forbid(unsafe_code)]`, dual-licensed MIT / Apache-2.0).
- `corvusd` daemon serving the OpenAPI 3.1 HTTP API, Scalar UI (`/docs`), SSE (`/v1/events/stream`), WebSocket (`/v1/ws`), Standard Webhooks v1 dispatcher, encrypted credential vault (`CORVUS_VAULT_KEY_FILE` / env), and local or S3 blob CAS.
- SQLite (`storage-sqlite`) and PostgreSQL 17 / Neon (`storage-postgres`) storage adapters with shared conformance tests (`storage-conformance`).
- `mailctl` operator CLI with JSON/table/YAML output, `--jq` filtering, shell completions, and PKCE OAuth URL/callback helpers.
- Standalone workspace library crates for IMAP/SMTP/MTA/POP3/local archive (`drivers-mail`), JMAP (`drivers-jmap`), Gmail and Microsoft Graph (`drivers-cloud-mail`), calendars (`calendar-engine`), contacts (`contacts-engine`), files (`files-engine`), rules/Sieve/OOO/cloud links (`rules-engine`), translation/AI (`ai-translate`), MCP (`api-mcp`), and importers/snapshots (`migration-snapshots`).
