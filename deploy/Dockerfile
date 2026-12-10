# syntax=docker/dockerfile:1.7

# ---------------------------------------------------------------------------
# Stage 1: Multi-crate Rust release builder (corvusd + mailctl)
# ---------------------------------------------------------------------------
FROM rust:1.95-bookworm AS builder

WORKDIR /src

# Install native build prerequisites for bundled SQLite & TLS crypto crates.
RUN apt-get update \
    && apt-get install -y --no-install-recommends pkg-config cmake perl clang \
    && rm -rf /var/lib/apt/lists/*

# Copy workspace manifests first for deterministic dependency layer caching.
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY crates ./crates

RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked --bin corvusd --bin mailctl \
    && mkdir -p /out \
    && cp /src/target/release/corvusd /out/corvusd \
    && cp /src/target/release/mailctl /out/mailctl \
    && strip /out/corvusd /out/mailctl

# Prepare writable non-root data directory (UID/GID 65532 matches distroless nonroot).
RUN mkdir -p /data/blobs && chown -R 65532:65532 /data

# ---------------------------------------------------------------------------
# Stage 2a: Ultra-minimal Distroless non-root image (`--target distroless`)
# ---------------------------------------------------------------------------
FROM gcr.io/distroless/cc-debian12:nonroot AS distroless

COPY --from=builder /out/corvusd /usr/local/bin/corvusd
COPY --from=builder /out/mailctl /usr/local/bin/mailctl
COPY --from=builder --chown=65532:65532 /data /data

ENV CORVUS_BIND_ADDR=0.0.0.0:8080 \
    CORVUS_DATA_DIR=/data \
    CORVUS_ROLE=all \
    CORVUS_INITIAL_PRESET=standard \
    CORVUS_CAS_BACKEND=local \
    RUST_LOG=info

VOLUME ["/data"]
EXPOSE 8080

USER 65532:65532
ENTRYPOINT ["/usr/local/bin/corvusd"]

# ---------------------------------------------------------------------------
# Stage 2b: Hardened Debian-slim non-root runtime with built-in HTTP healthcheck
# ---------------------------------------------------------------------------
FROM debian:bookworm-slim AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 65532 corvus \
    && useradd --uid 65532 --gid 65532 --home-dir /data --shell /usr/sbin/nologin corvus

COPY --from=builder /out/corvusd /usr/local/bin/corvusd
COPY --from=builder /out/mailctl /usr/local/bin/mailctl
COPY --from=builder --chown=65532:65532 /data /data

ENV CORVUS_BIND_ADDR=0.0.0.0:8080 \
    CORVUS_DATA_DIR=/data \
    CORVUS_ROLE=all \
    CORVUS_INITIAL_PRESET=standard \
    CORVUS_CAS_BACKEND=local \
    RUST_LOG=info

VOLUME ["/data"]
EXPOSE 8080

HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
    CMD ["curl", "-fsS", "http://127.0.0.1:8080/readyz"]

USER 65532:65532
ENTRYPOINT ["/usr/local/bin/corvusd"]
