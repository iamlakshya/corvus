# Contributing to Corvus

Thank you for your interest in contributing. Corvus is in pre-alpha (`0.1.0`), so opening an issue to discuss larger design changes before writing code can save time.

## Prerequisites

- Rust 1.95 or newer (`Cargo.toml` sets `rust-version = "1.95"`, `rust-toolchain.toml` selects `stable` with `rustfmt` and `clippy`).
- Optional: [`cargo-nextest`](https://nexte.st/) for faster test runs, [`cargo-deny`](https://embarkstudios.github.io/cargo-deny/) for license and advisory checks, and PostgreSQL 17 with `pgvector` for live Postgres conformance tests.

## Building and testing

Run the same checks CI runs:

```bash
./scripts/check_file_lengths.sh --max-lines 999
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
cargo deny check
cargo test --workspace --all-features
```

With `cargo-nextest`:

```bash
cargo nextest run --workspace --all-features
```

### Live PostgreSQL tests

PostgreSQL integration tests are marked `#[ignore]` so `cargo test` runs cleanly without a database server. To run them against a local or Neon PostgreSQL 17 (`pgvector`) instance:

```bash
TEST_POSTGRES_URL="postgres://corvus:password@127.0.0.1:5432/corvus_test" \
  cargo test -p storage-postgres -- --ignored
```

## Updating the OpenAPI schema

`openapi/openapi.v1.json` is verified byte-for-byte in CI by `api-http`'s `openapi_zero_drift` test. If your change adds or modifies HTTP routes or request/response DTOs, regenerate the committed spec:

```bash
UPDATE_OPENAPI=1 cargo test -p api-http --test openapi_zero_drift
```

## Code standards

- Every crate enforces `#![forbid(unsafe_code)]`, `clippy::unwrap_used = "deny"`, and `clippy::expect_used = "deny"` in non-test code.
- Keep individual Rust source files under 1,000 lines (`./scripts/check_file_lengths.sh --max-lines 999`).
- Database driver dependencies (`sqlx`, `storage-sqlite`, `storage-postgres`) stay strictly in the storage adapter crates and `corvusd` (plus test-only dev-dependencies where needed).
- Use clear, focused commit messages (Conventional Commits style such as `fix(api): ...` or `feat(mailctl): ...`).

## Licensing

By submitting a contribution, you agree that it is dual-licensed under Apache-2.0 or MIT, without any additional terms or conditions.
