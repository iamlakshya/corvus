# PR-03 — Streaming SHA-256 Content-Addressed Blob Store (`blob-cas`) & HKDF AES-256-GCM Credential Vault

**Status:** Implemented (`crates/blob-cas`)  
**Branch:** `feat/pr-03-blob-cas-and-vault`  
**License:** `MIT OR Apache-2.0`  
**Related Specs:** [SPEC.md](../../SPEC.md) (§7), [IMPLEMENTATION_PLAN.md](../../IMPLEMENTATION_PLAN.md) (Phase 2), [storage-and-vault.md](../endpoints/storage-and-vault.md)

---

## 1. Problem Statement & Goals

Mail attachments and raw MIME payloads range from kilobytes to tens of megabytes and frequently repeat across forwarded threads, replies, and multiple accounts. Meanwhile, upstream OAuth refresh tokens, provider secrets, and webhook signing keys must be encrypted at rest in PostgreSQL with strict isolation between accounts and credential purposes, while supporting zero-downtime key rotation.

`crates/blob-cas` provides two foundational, zero-`unsafe`, standalone Rust subsystems:

1. **Streaming $O(1)$-Memory SHA-256 CAS (`CasBackend`):**
   - Computes SHA-256 on the fly in fixed **64 KiB** chunks (`STREAM_CHUNK_SIZE`) without buffering whole blobs in RAM.
   - Enforces caller-supplied `max_bytes` limits cleanly on the wire/stream boundary, immediately aborting and cleaning up staging state on overflow.
   - Provides two interchangeable backends implementing the exact same `CasBackend` trait:
     - `LocalPosixCas`: atomic crash-safe local filesystem store with 2-level hex fanout (`<root>/ab/cd/<64-hex-sha256>`), isolated staging writes (`<root>/.staging/tmp-<random>`), `file.sync_data().await` (`datasync`), atomic POSIX `rename`, automatic deduplication, and `sweep_orphaned_staging(older_than)` crash recovery.
     - `ObjectStoreCas`: cloud/S3-compatible store backed by `Arc<dyn object_store::ObjectStore>` (`InMemory`, `LocalFileSystem`, AWS S3, Cloudflare R2, Deuxfleurs Garage, MinIO) using `<prefix>/ab/cd/<64-hex-sha256>` (default prefix `blobs`) and bounded-memory multipart streaming.
2. **HKDF-SHA256 + AES-256-GCM Envelope Credential Vault (`KeyringVault`):**
   - Extracts HKDF-SHA256 PRKs (`salt = b"corvus.vault.v1"`) **once at construction** for the active master key and any historical `retired_keys`.
   - Derives per-purpose 256-bit AES subkeys via `HKDF-Expand(prk, info = purpose)`.
   - Seals secrets with a fresh random 96-bit CSPRNG nonce (`OsRng`) and **mandatory canonical length-prefixed AAD** over `(scheme, version, key_id, account_id, purpose)`, producing `enc:v1:<key_id>:<base64url_nonce>:<base64url_ciphertext>`.
   - Defeats row-transplant and cross-purpose substitution attacks and enables zero-downtime key rotation (`k1 -> k2`) via `needs_reencrypt()` and `rotate_envelope()`.

### Non-Goals
- Database schema migrations, attachment metadata tables, or mark-and-sweep GC scheduling (owned by the PostgreSQL storage/worker crates).
- KMS network calls (HSM/KMS integration wraps `KeyringVault` master key provisioning at boot).

---

## 2. Security & Crash-Safety Invariants

### 2.1 Digest Validation & Path Traversal Defense
`Sha256Digest::from_hex` enforces a strict 64-byte lowercase hexadecimal alphabet (`[0-9a-f]{64}`):
- Rejects uppercase hex (`A-F`), short/long strings, leading/trailing whitespace, `/`, `\`, `..`, and NUL bytes.
- Because `blob_path()` and `object_path()` only accept validated `Sha256Digest` values, path traversal into parent directories or `.staging/` is structurally impossible.

### 2.2 LocalPosixCas Crash-Safety Invariants
1. **Isolated Staging:** All incoming writes target `<root>/.staging/tmp-<32-hex-random>` opened with `create_new(true)` (`O_CREAT | O_EXCL`), preventing partial blobs from ever appearing under `<root>/ab/cd/`.
2. **Immediate Overflow Abort & Cleanup:** If `total_bytes + chunk_len > max_bytes`, `stream_hash_to_writer` returns `CasError::MaxSizeExceeded` before writing the overflowing chunk; `LocalPosixCas` closes and deletes the staging file immediately.
3. **Durability Before Visibility (`datasync` + Atomic `rename`):** `staging_file.sync_data().await` flushes payload blocks to stable storage, the file descriptor is closed, staged byte length and digest are verified, parent `<root>/ab/cd` directories are created, and `tokio::fs::rename` atomically publishes the immutable blob.
4. **Content Deduplication:** If `<root>/ab/cd/<sha256>` already exists after staging, the staging file is deleted and `StoredBlobMeta { deduplicated: true, .. }` is returned without mutating the existing immutable blob.
5. **Hard-Crash Recovery (`SIGKILL` / Power Loss):** Any `tmp-*` files abandoned in `<root>/.staging` after an abrupt process crash are reclaimed by `sweep_orphaned_staging(older_than)` without touching in-flight uploads younger than `older_than`.

### 2.3 ObjectStoreCas Parity & Streaming Invariants
- Uses canonical object keys `<prefix>/ab/cd/<64-hex-sha256>` (default `blobs/ab/cd/<sha256>`).
- Streams incoming bytes in 64 KiB chunks while tracking SHA-256 and `max_bytes`.
- Payloads `<= multipart_chunk_size` (default 5 MiB) avoid staging copy overhead and write directly after checking `head()` for deduplication.
- Payloads `> multipart_chunk_size` stream via S3-compliant `put_multipart` to `<prefix>/.staging/tmp-<random>` with bounded memory (`<= multipart_chunk_size + 64 KiB`), call `abort()` on error or `max_bytes` overflow, atomically promote via `copy_if_not_exists` (falling back to `exists` + `copy` when unsupported), and delete the staging object.
- `get_reader` wraps `GetResult::into_stream()` in a zero-`unsafe` `StreamAsyncRead` adapter, maintaining $O(1)$ read memory.

### 2.4 Vault Cryptographic & AAD Invariants
1. **Domain Separation:** `HKDF-Extract(salt = b"corvus.vault.v1", ikm = master_secret_32b)` runs once per key at vault construction. Per-purpose subkeys derive from `HKDF-Expand(prk, info = purpose.as_bytes())`, cryptographically separating e.g. `oauth_refresh_token` from `webhook_signing_secret`.
2. **Mandatory Canonical Length-Prefixed AAD Binding:** Every `seal` and `open` authenticates big-endian `u32` length-prefixed AAD over `(ENVELOPE_SCHEME, ENVELOPE_VERSION, key_id, account_id, purpose)`. This mathematically eliminates delimiter collisions (e.g., `("a:b", "c")` vs `("a", "b:c")`), binds envelope header metadata (`scheme`, `version`, `key_id`) under the GCM tag, and rejects cross-account row transplants and cross-purpose substitutions with `VaultError::DecryptionFailed`.
3. **Nonce Freshness:** Every `seal` draws a fresh 96-bit random nonce from `OsRng`. Encrypting identical plaintexts under identical `(account_id, purpose)` produces distinct ciphertexts.
4. **Memory Hygiene:** Pre-extracted PRKs, ephemeral per-purpose subkeys, expanded `Aes256Gcm` round keys (`aes-gcm/zeroize`), and decrypted plaintexts (`Zeroizing<Vec<u8>>`) are zeroized on drop. `KeyringVault`'s `Debug` implementation prints only key IDs, never key bytes.
5. **Zero-Downtime Key Rotation (`k1 -> k2`):** Operators load `active_key_id = "k2"` with `retired_keys = { "k1": <old_key> }`. Existing `enc:v1:k1:...` envelopes continue decrypting seamlessly, `needs_reencrypt(envelope)` returns `true`, and background or read-path workers call `rotate_envelope(envelope, account_id, purpose)` to re-seal under `k2`. Once all rows migrate, `k1` is removed from configuration.

---

## 3. Architecture Diagrams

### 3.1 Atomic CAS Staging, Deduplication & Crash Recovery

```mermaid
sequenceDiagram
    autonumber
    participant Caller
    participant CAS as LocalPosixCas
    participant Staging as ".staging/tmp-<rand>"
    participant Tree as "<root>/ab/cd/<sha256>"

    Caller->>CAS: put_reader(stream, max_bytes)
    CAS->>Staging: open(create_new=true)
    loop 64 KiB chunks (O(1) RAM)
        CAS->>CAS: check total + n <= max_bytes
        alt Overflow (total + n > max_bytes)
            CAS->>Staging: drop & unlink staging file
            CAS-->>Caller: Err(CasError::MaxSizeExceeded)
        else Within limit
            CAS->>CAS: Sha256::update(chunk)
            CAS->>Staging: write_all(chunk)
        end
    end
    CAS->>Staging: sync_data() [datasync] & close
    CAS->>CAS: verify staged byte count & normalized Sha256Digest
    CAS->>Tree: try_exists(final_path)
    alt Already present (Deduplicated)
        CAS->>Staging: remove_file(staging_path)
        CAS-->>Caller: Ok(StoredBlobMeta { deduplicated: true })
    else New blob
        CAS->>Tree: create_dir_all(<root>/ab/cd)
        CAS->>Tree: atomic rename(staging_path -> final_path)
        CAS-->>Caller: Ok(StoredBlobMeta { deduplicated: false })
    end
```

### 3.2 Vault Envelope Sealing & Zero-Downtime Key Rotation (`k1 -> k2`)

```mermaid
flowchart LR
    subgraph Boot["Vault Construction (Once)"]
        K2["Active Master Key (k2, 32B)"] --> HKDF2["HKDF-Extract\nsalt='corvus.vault.v1'"] --> PRK2["Zeroizing PRK(k2)"]
        K1["Retired Master Key (k1, 32B)"] --> HKDF1["HKDF-Extract\nsalt='corvus.vault.v1'"] --> PRK1["Zeroizing PRK(k1)"]
    end

    subgraph Rotate["Zero-Downtime Rotation: rotate_envelope(env_k1, account_id, purpose)"]
        ENV1["enc:v1:k1:<nonce>:<ct>"] --> PARSE["Parse Header & Lookup key_id='k1'"]
        PARSE --> EXP1["HKDF-Expand(PRK(k1), info=purpose)"]
        EXP1 --> DEC["AES-256-GCM Open\nLength-Prefixed AAD(enc,v1,k1,account_id,purpose)"]
        DEC -->|"AAD/Tag Mismatch"| ERR["Err(VaultError::DecryptionFailed)"]
        DEC -->|"Verified"| PT["Zeroizing<Vec<u8>> Plaintext"]
        PT --> CHECK{"key_id != 'k2'?"}
        CHECK -->|"false"| SAME["Return Verified Envelope Unchanged"]
        CHECK -->|"true"| EXP2["HKDF-Expand(PRK(k2), info=purpose)"]
        EXP2 --> ENC["AES-256-GCM Seal\nFresh 96-bit OsRng Nonce\nLength-Prefixed AAD(enc,v1,k2,account_id,purpose)"]
        ENC --> ENV2["enc:v1:k2:<new_nonce>:<new_ct>"]
    end

    PRK1 -.-> EXP1
    PRK2 -.-> EXP2
```

---

## 4. Verification & Acceptance Criteria

| Requirement | Verification Coverage |
| --- | --- |
| `#![forbid(unsafe_code)]` & `#![deny(clippy::unwrap_used)]` | Enforced at crate root (`src/lib.rs`) + `cargo clippy --all-targets -- -D warnings`. |
| Every `.rs` file `< 700` lines | Verified via `wc -l` across `src/` and `tests/`. |
| `Sha256Digest` path-traversal & normalization rejection | Unit/integration tests for uppercase, short/long, `../`, `/`, `\`, NUL, serde deserialization. |
| `LocalPosixCas` multi-MB streaming, 2-level fanout & dedup | Multi-MB (> 2 MiB) streaming test verifying `ab/cd/<sha256>` layout, `deduplicated` toggle, and byte-exact `get_reader`/`get_bytes`. |
| `max_bytes` overflow abort + zero staging leftovers | Overflow test verifying `CasError::MaxSizeExceeded` and empty `.staging/` directory afterward. |
| Crash recovery (`sweep_orphaned_staging`) | Tests verifying stale `tmp-*` files are removed with accurate byte counts while fresh files are retained. |
| `ObjectStoreCas` parity (`InMemory` & `LocalFileSystem`) | Shared parity test suite covering single-PUT, multipart streaming staging/copy/cleanup, `max_bytes` abort, dedup, `exists`, `delete`, `get_reader`, and `S3CasConfig` validation. |
| `KeyringVault` seal/open, AAD isolation & `k1 -> k2` rotation | Tests for roundtrip, distinct random nonces, cross-account transplant rejection, cross-purpose rejection, tampered ciphertext/tag/nonce rejection, malformed/unknown key envelopes, `needs_reencrypt`, and `k1 -> k2` rotation (plus key retirement once `k1` is dropped). |
