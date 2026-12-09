# PR-01: Workspace Governance, Normative Specification, Domain Glossary & CI Gates

**Status:** Active (Wave 0 Foundation)  
**Scope:** Repository documentation, ubiquitous domain language, Architecture Decision Records, license/clean-room guardrails, file-length gate, and PR/CI automation.  
**Non-Goals:** Creating `Cargo.toml` or `crates/` (owned by sibling `PR-02` so Wave 0 branches merge conflict-free).

---

## 1. Problem Statement & Goals

Before writing Rust crates across parallel wave branches, Corvus requires an unambiguous normative contract and automated engineering guardrails so that every subsequent PR (`PR-02`–`PR-18`) maintains:
1. **Clean-room permissive licensing (`MIT OR Apache-2.0`):** Zero copyleft (`AGPL`, `GPL`, `LGPL`) or proprietary dependencies, enforced automatically by `cargo-deny`.
2. **Ubiquitous domain language:** A single implementation-free [GLOSSARY.md](../../GLOSSARY.md) preventing term drift across Mail, PIM, Files, Rules, and Security crates.
3. **Architectural boundary memory:** High-bar ADRs under [docs/adr/](../adr/) explaining *why* the SOLID storage seam, 5 coarse domain-slice drivers, and configurable permission/guardrail witness exist.
4. **Thermo-nuclear modularity:** A CI-enforced `< 1,000` line ceiling per `.rs` source file (`scripts/check_file_lengths.sh`), strict Clippy lints (`clippy.toml`), and mandatory PR review gates (`.agents/rules/pr-standards.md`, `.github/pull_request_template.md`, `.github/workflows/ci.yml`).

---

## 2. Invariants & Acceptance Criteria

| Invariant | Enforcement Mechanism | Verification |
| --- | --- | --- |
| Dual permissive license (`MIT OR Apache-2.0`) with zero copyleft deps | `LICENSE-APACHE`, `LICENSE-MIT`, `deny.toml` (`cargo-deny` v2 allowlist) | `cargo deny check licenses bans advisories` in CI |
| Every `.rs` source file under `crates/` and `tests/` is `< 1,000` lines | `scripts/check_file_lengths.sh --max-lines 999` | Runs cleanly pre-crates and fails CI on any violation |
| Clean relative documentation links (zero machine-local `file://` links) | Repo-relative markdown links across `SPEC.md`, `RESEARCH.md`, `IMPLEMENTATION_PLAN.md`, `README.md` | Visual & link audit |
| Stable Rust toolchain with `rustfmt` and `clippy` pinned | `rust-toolchain.toml` + `clippy.toml` | `cargo fmt --all -- --check` and `cargo clippy -- -D warnings` |
| Every PR passes 6-step documentation, quality, deslop, and CI gates | `.agents/rules/pr-standards.md` + `.github/pull_request_template.md` + `.github/workflows/ci.yml` | PR template checklist & required CI workflow |

---

## 3. PR Gate & CI Data Flow

```mermaid
flowchart LR
    DEV["Wave Branch PR"] --> DOCS["1. Glossary, ADR & PRD/Endpoint Docs"]
    DOCS --> IMPL["2. Deep-Module Implementation"]
    IMPL --> REV["3. Quality Audit (<1,000 LOC, Zero SQL/Provider Leaks)"]
    REV --> DESLOP["4. Deslop Pass (Strip Redundancy & Churn)"]
    DESLOP --> CI{"5. GitHub Actions CI"}

    CI --> FMT["cargo fmt --check"]
    CI --> CLIPPY["cargo clippy -D warnings"]
    CI --> DENY["cargo deny check (Permissive Licenses)"]
    CI --> LEN["check_file_lengths.sh --max-lines 999"]
    CI --> TEST["cargo nextest run (SQLite + Postgres Conformance)"]

    FMT & CLIPPY & DENY & LEN & TEST --> MERGE["6. Merge to main"]
```

---

## 4. Deliverables

- Root docs: [SPEC.md](../../SPEC.md), [RESEARCH.md](../../RESEARCH.md), [IMPLEMENTATION_PLAN.md](../../IMPLEMENTATION_PLAN.md), [README.md](../../README.md), [GLOSSARY.md](../../GLOSSARY.md)
- ADRs: [0001-solid-db-agnostic-storage-seam.md](../adr/0001-solid-db-agnostic-storage-seam.md), [0002-coarse-domain-slice-drivers-and-endpoint-runtime.md](../adr/0002-coarse-domain-slice-drivers-and-endpoint-runtime.md), [0003-configurable-permissions-and-verified-outbound.md](../adr/0003-configurable-permissions-and-verified-outbound.md)
- Endpoint conventions: [docs/endpoints/README.md](../endpoints/README.md)
- Governance & CI: `LICENSE-APACHE`, `LICENSE-MIT`, `rust-toolchain.toml`, `clippy.toml`, `deny.toml`, `scripts/check_file_lengths.sh`, `.agents/rules/pr-standards.md`, `.github/pull_request_template.md`, `.github/workflows/ci.yml`
