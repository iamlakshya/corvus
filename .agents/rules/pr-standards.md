# Corvus Pull Request & Engineering Standards

Every pull request (`PR-01` through `PR-18` and all subsequent changes) MUST pass the following six gates before review or merge.

---

## 1. Domain Modeling (`GLOSSARY.md` & `docs/adr/`)
- Keep [GLOSSARY.md](../../GLOSSARY.md) strictly implementation-free (1–2 sentences per term, bold cross-references, `_Avoid_:` lists). Add or update terms whenever a PR introduces a new domain concept.
- Add an ADR in `docs/adr/` **only** when all three criteria hold: (1) hard to reverse, (2) surprising without context, and (3) the result of a genuine trade-off. Keep ADRs concise.

## 2. PRD, Mermaid Data Flows & Endpoint Docs
- Every feature PR ships a PRD at `docs/prds/PR-XX-<slug>.md` documenting problem scope, invariants, and at least one Mermaid sequence/state/flow diagram.
- Any PR modifying `/v1` routes, webhooks, SSE/WS events, or MCP tools MUST update the corresponding `docs/endpoints/<domain>.md` file and regenerate `openapi/openapi.v1.json` (zero-drift checked in CI).

## 3. Clean-Room & Architectural Seams
- **Clean-room permissive OSS only (`MIT OR Apache-2.0`):** Never copy source code, SQL migrations, or proto definitions from copyleft (`AGPL`/`GPL`/`LGPL`) or proprietary repositories. Every new crate dependency must pass `cargo deny check licenses bans advisories`.
- **SOLID DB-agnostic persistence:** `crates/engine` MUST NEVER import `sqlx`, `rusqlite`, or SQL dialect types. All persistence flows exclusively through `crates/storage-core` traits verified by `crates/storage-conformance`.
- **No `match provider` leaks:** Domain orchestration in `crates/engine` must never branch on provider identity; protocol differences belong inside the five coarse driver slices or declarative `ServerQuirkProfile` structs.
- **No unsafe code:** Workspace crates enforce `#![forbid(unsafe_code)]`.
- **Compile-time outbound guardrails:** Every outbound mail, scheduling, share-link, or MTA send must require `VerifiedOutbound<T>` constructed only inside `engine::guardrails`.

## 4. Thermo-Nuclear Code Quality Review Gate
Before opening a PR, audit the full diff against:
- **Hard `< 1,000` LOC ceiling** per `.rs` file (`./scripts/check_file_lengths.sh --max-lines 999`; aim for 200–600 lines per focused module).
- Atomic state updates, crash-safe fences (`maybe_sent`, POP3 `QUIT`, fenced `lease_epoch`), and zero unguarded panics/unwraps in production paths.
- High module depth: avoid shallow pass-through wrappers, duplicated conversion boilerplate, or business logic leaking into `api-http`, `api-mcp`, or `mailctl`.

## 5. Deslop Gate
Perform a final cleanup pass on every changed file:
- Remove redundant comments that narrate obvious code, dead code, unused imports, and speculative abstractions.
- Eliminate defensive re-validation of already-proven internal invariants, unnecessary casts, and excessive nesting.

## 6. Automated CI Verification
All local & CI commands must pass with zero warnings:
```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo deny check licenses bans advisories
./scripts/check_file_lengths.sh --max-lines 999
cargo nextest run --workspace --all-features
```
