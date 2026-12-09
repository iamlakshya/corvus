## Summary

<!-- Concise summary of what this PR delivers and which wave/PR milestone it implements (e.g., PR-02, PR-03a). -->

## PRD, ADRs & Documentation

- PRD: `docs/prds/PR-XX-<slug>.md`
- ADRs added/updated (if applicable):
- Endpoint docs / `openapi/openapi.v1.json` updated (if applicable):
- `GLOSSARY.md` updated (if new domain concepts introduced):

## Architecture & Invariants Checklist

- [ ] **Clean-room permissive licensing:** Zero code copied from copyleft/proprietary repos; `cargo deny check` passes.
- [ ] **SOLID storage seam:** `crates/engine` imports zero SQL/DB-driver crates; storage changes verified via `storage-conformance`.
- [ ] **Provider-agnostic domain:** Zero `match provider` leaks in `crates/engine`; outbound calls require `VerifiedOutbound<T>`.
- [ ] **Thermo-nuclear modularity:** Every `.rs` file is `< 1,000` lines (`./scripts/check_file_lengths.sh --max-lines 999`).
- [ ] **Deslop pass complete:** No dead code, redundant narration comments, or shallow pass-through wrappers.

## Verification

```bash
# Paste exact verification commands run and their results
./scripts/check_file_lengths.sh --max-lines 999
```

- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --workspace --all-targets --all-features -- -D warnings`
- [ ] `cargo deny check licenses bans advisories`
- [ ] `./scripts/check_file_lengths.sh --max-lines 999`
- [ ] `cargo nextest run --workspace --all-features`
- [ ] OpenAPI 3.1 zero-drift check (when `api-http` is present)
