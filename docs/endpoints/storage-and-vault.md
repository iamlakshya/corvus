# Storage (`blob-cas`) & Credential Vault (`KeyringVault`) Reference

**Crate:** `crates/blob-cas` (`blob-cas`)  
**Related PRD:** [PR-03-blob-cas-and-vault.md](../prds/PR-03-blob-cas-and-vault.md)  
**Normative Architecture:** [SPEC.md](../../SPEC.md) (§7)

---

## 1. Content-Addressed Blob Storage (`CasBackend`)

All storage backends expose a single async trait (`CasBackend`) supporting both static generic dispatch (`put_reader<R>`) and dynamic object dispatch (`Arc<dyn CasBackend>` via `put_stream`):

| Operation | Signature | Behavior |
| --- | --- | --- |
| `put_reader` | `async fn put_reader<R: AsyncRead + Unpin + Send>(&self, reader: R, max_bytes: u64) -> Result<StoredBlobMeta, CasError>` | Streams bytes in 64 KiB chunks (`STREAM_CHUNK_SIZE`), computes SHA-256 on the fly, enforces `max_bytes`, deduplicates identical content, and returns `StoredBlobMeta`. |
| `put_stream` | `async fn put_stream<'a>(&'a self, reader: Pin<Box<dyn AsyncRead + Send + 'a>>, max_bytes: u64) -> Result<StoredBlobMeta, CasError>` | Object-safe entry point backing `put_reader` and `put_bytes`. |
| `put_bytes` | `async fn put_bytes(&self, bytes: Bytes, max_bytes: u64) -> Result<StoredBlobMeta, CasError>` | Convenience wrapper for small in-memory payloads while still enforcing `max_bytes`. |
| `get_reader` | `async fn get_reader(&self, digest: &Sha256Digest) -> Result<Pin<Box<dyn AsyncRead + Send>>, CasError>` | Returns an $O(1)$-memory streaming reader (`CasError::BlobNotFound` if absent). |
| `get_bytes` | `async fn get_bytes(&self, digest: &Sha256Digest) -> Result<Bytes, CasError>` | Reads the full blob into `Bytes` (`CasError::BlobNotFound` if absent). |
| `verify_blob` | `async fn verify_blob(&self, digest: &Sha256Digest) -> Result<u64, CasError>` | Streams a stored blob in 64 KiB chunks and verifies its SHA-256 digest (`CasError::IntegrityMismatch` on corruption). |
| `exists` | `async fn exists(&self, digest: &Sha256Digest) -> Result<bool, CasError>` | Checks presence without reading blob content. |
| `delete` | `async fn delete(&self, digest: &Sha256Digest) -> Result<bool, CasError>` | Idempotent removal: returns `Ok(true)` if removed, `Ok(false)` if already absent. |

### 1.1 Normalized Digest Contract (`Sha256Digest`)

- Validated strictly as **64 lowercase hexadecimal ASCII characters** (`[0-9a-f]{64}`).
- Uppercase strings, truncated/oversized strings, whitespace, `/`, `\`, `..`, and NUL bytes fail immediately with `CasError::InvalidDigest`.
- `serde` deserialization invokes `Sha256Digest::from_hex`, preventing untrusted API or DB payloads from injecting invalid paths.

### 1.2 Backend A: `LocalPosixCas` (Default Homelab Volume)

```text
<root>/
├── .staging/
│   └── tmp-<32-hex-csprng>       # In-flight staging writes (datasync'd before rename)
└── <ab>/
    └── <cd>/
        └── <64-hex-sha256>       # Immutable content-addressed blob
```

- **Construction:** `LocalPosixCas::open(root).await` creates `<root>` and `<root>/.staging`.
- **Integrity Check:** `verify_blob(&digest).await` streams a stored file in 64 KiB chunks and verifies its on-disk SHA-256 against `digest` (`CasError::IntegrityMismatch` on bit-rot/corruption).
- **Orphan Staging Sweep:** `sweep_orphaned_staging(older_than: Duration).await` deletes `tmp-*` files in `<root>/.staging` older than `older_than` (e.g., `Duration::from_secs(3600)`) and returns `SweepReport { removed_files, reclaimed_bytes, retained_files }`.

### 1.3 Backend B: `ObjectStoreCas` (S3 / Cloudflare R2 / Garage / MinIO)

```text
s3://<bucket>/
└── <prefix>/                     # Default prefix: "blobs"
    ├── .staging/
    │   └── tmp-<32-hex-csprng>   # Multipart staging object for blobs > multipart_chunk_size
    └── <ab>/
        └── <cd>/
            └── <64-hex-sha256>   # Immutable content-addressed object
```

- **Constructors:**
  - `ObjectStoreCas::in_memory()` — `object_store::memory::InMemory` for fast unit/integration tests.
  - `ObjectStoreCas::from_local_fs(root)` — `object_store::local::LocalFileSystem`.
  - `ObjectStoreCas::from_s3_config(S3CasConfig)` — `AmazonS3Builder` supporting AWS S3, Cloudflare R2, Deuxfleurs Garage, and MinIO (path-style or virtual-hosted, custom endpoint, `allow_http`, `SecretString` credentials).
  - `ObjectStoreCas::new(store)` / `ObjectStoreCas::with_prefix(store, prefix)` — wraps any custom `Arc<dyn ObjectStore>`.
- **Multipart Streaming:** Defaults to 5 MiB part chunks (`DEFAULT_MULTIPART_CHUNK_SIZE`). Configurable down to 64 KiB (`MIN_MULTIPART_CHUNK_SIZE`) via `with_multipart_chunk_size()`. Aborts in-flight multipart uploads immediately on `max_bytes` overflow or read error.
- **Orphan Sweep:** `sweep_orphaned_staging(older_than: Duration).await` removes stale staging objects under `<prefix>/.staging/`.

---

## 2. Envelope Credential Vault (`KeyringVault`)

### 2.1 Envelope Wire Format

```text
enc:v1:<key_id>:<base64url_nonce>:<base64url_ciphertext>
```

| Field | Specification |
| --- | --- |
| Scheme | Literal `enc` |
| Version | Literal `v1` |
| `key_id` | Non-empty ASCII identifier `[A-Za-z0-9._-]{1,64}` (e.g., `k1`, `k2`, `prod-2026-01`) |
| `base64url_nonce` | Unpadded URL-safe Base64 encoding of a 12-byte (96-bit) `OsRng` nonce |
| `base64url_ciphertext` | Unpadded URL-safe Base64 encoding of AES-256-GCM ciphertext + 16-byte authentication tag |

### 2.2 Key Derivation & AAD Binding

- **Extract (Once at Construction):** `PRK = HKDF-SHA256-Extract(salt = b"corvus.vault.v1", ikm = master_key_32_bytes)` stored in `Zeroizing<[u8; 32]>`.
- **Expand (Per Operation):** `subkey = HKDF-SHA256-Expand(PRK, info = purpose.as_bytes(), len = 32)` stored in `Zeroizing<[u8; 32]>`.
- **Mandatory Canonical AAD:** Big-endian `u32` length-prefixed sequence `len(scheme) || scheme || len(version) || version || len(key_id) || key_id || len(account_id) || account_id || len(purpose) || purpose`.
  - `account_id`: must be non-empty (any UTF-8 value is safely domain-separated without delimiter ambiguity).
  - `purpose`: must be non-empty (e.g., `oauth.refresh_token`, `oauth.access_token`, `webhook.signing_secret`).

### 2.3 API Summary

| Method | Signature | Description |
| --- | --- | --- |
| `KeyringVault::new` | `(active_key_id, active_master_secret: SecretBox<[u8; 32]>, retired_keys: HashMap<String, SecretBox<[u8; 32]>>) -> Result<Self, VaultError>` | Pre-extracts HKDF PRKs for active and retired keys. |
| `seal` | `(&self, plaintext: &[u8], account_id: &str, purpose: &str) -> Result<String, VaultError>` | Encrypts under `active_key_id` with random 96-bit nonce and mandatory AAD. |
| `open` | `(&self, envelope: &str, account_id: &str, purpose: &str) -> Result<Zeroizing<Vec<u8>>, VaultError>` | Authenticates and decrypts using active or retired key; rejects AAD mismatch or corruption. |
| `needs_reencrypt` | `(&self, envelope: &str) -> bool` | Returns `true` when `envelope` is a valid v1 envelope sealed with a non-active `key_id`. |
| `rotate_envelope` | `(&self, envelope: &str, account_id: &str, purpose: &str) -> Result<String, VaultError>` | Verifies & opens `envelope`, then re-seals under `active_key_id` if `needs_reencrypt` is `true`. |
| `parse_master_key_hex` | `(&str) -> Result<SecretBox<[u8; 32]>, VaultError>` | Decodes a 64-hex master secret into a zeroizing `SecretBox`. |
| `parse_master_key_base64` | `(&str) -> Result<SecretBox<[u8; 32]>, VaultError>` | Decodes a standard or URL-safe Base64 32-byte master secret. |

### 2.4 Zero-Downtime Key Rotation Runbook (`k1 -> k2`)

1. **Generate `k2`:** Provision a new 32-byte random master secret (64 hex chars or 44 Base64 chars).
2. **Deploy Dual-Key Config:** Configure the service with `active_key_id = "k2"` and `retired_keys = { "k1": <previous_secret> }`.
   - All new credentials are sealed as `enc:v1:k2:...`.
   - Existing `enc:v1:k1:...` credentials continue opening transparently with zero downtime.
3. **Re-Encrypt Existing Rows:** Scan stored credential envelopes; whenever `vault.needs_reencrypt(&env)` is `true`, call `vault.rotate_envelope(&env, &account_id, &purpose)` and persist the updated `enc:v1:k2:...` envelope atomically.
4. **Retire `k1`:** Once zero `enc:v1:k1:...` rows remain in the database, remove `k1` from `retired_keys` and redeploy.

---

## 3. Error Taxonomy

| Type | Variant | Typical HTTP / Caller Action |
| --- | --- | --- |
| `CasError` | `InvalidDigest` | Reject caller input (`400 Bad Request`). |
| `CasError` | `BlobNotFound` | Return `404 Not Found` or trigger lazy upstream hydration. |
| `CasError` | `MaxSizeExceeded` | Reject oversized payload (`413 Payload Too Large`); staging is already cleaned up. |
| `CasError` | `IntegrityMismatch` | Alert operator on storage corruption (`500 Internal Server Error`). |
| `CasError` | `InvalidConfig` | Fail fast on service boot. |
| `CasError` | `Io` / `ObjectStore` | Retryable storage/network error (`503 Service Unavailable`). |
| `VaultError` | `InvalidKeyId` / `DuplicateKeyId` / `InvalidMasterKey` | Fail fast on service boot. |
| `VaultError` | `InvalidContext` | Bug / invalid caller context (`500`). |
| `VaultError` | `MalformedEnvelope` / `UnknownKeyId` / `DecryptionFailed` | Reject tampered, transplanted, or unreadable credential; never fall back to plaintext. |
