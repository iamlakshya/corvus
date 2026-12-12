## Summary

<!-- Describe what this change does and why. -->

## Testing

- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --workspace --all-targets --all-features -- -D warnings`
- [ ] `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps`
- [ ] `cargo nextest run --workspace --all-features`
- [ ] If touching `storage-postgres`: ran `cargo nextest run -p storage-postgres --run-ignored ignored-only` against PostgreSQL 17 (`pgvector`)
- [ ] If touching `api-http` routes or DTOs: regenerated `openapi/openapi.v1.json` (`UPDATE_OPENAPI=1 cargo test -p api-http --test openapi_zero_drift`)
