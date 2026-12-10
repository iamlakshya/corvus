//! Provider-agnostic [`EmbeddingProvider`] trait, SSRF-hardened
//! [`OpenAiCompatibleEmbedder`] (OpenAI / Ollama / vLLM / Voyage / LiteLLM
//! `/v1/embeddings`), and pure-Rust [`HashDeterministicEmbedder`].

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use core_model::CorvusError;
use runtime_net::EndpointRuntime;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use url::Url;

/// Canonical result alias used across the Corvus search and embedding APIs.
pub type CorvusResult<T> = Result<T, CorvusError>;

/// Provider-agnostic text-to-vector embedding interface.
#[async_trait]
pub trait EmbeddingProvider: Send + Sync {
    /// Stable model identifier stored alongside vectors (e.g. `"text-embedding-3-small"`).
    fn model_id(&self) -> &str;

    /// Output vector dimensionality produced by this provider.
    fn dimensions(&self) -> usize;

    /// Embeds a batch of input texts in order, returning one L2-normalized vector per input.
    async fn embed_batch(&self, texts: &[String]) -> CorvusResult<Vec<Vec<f32>>>;
}

/// Normalizes `vector` in-place to unit L2 length.
///
/// Returns `false` if the vector is empty, contains non-finite values, or has zero norm.
pub fn l2_normalize(vector: &mut [f32]) -> bool {
    if vector.is_empty() {
        return false;
    }
    let mut sum_sq = 0.0_f64;
    for &v in vector.iter() {
        if !v.is_finite() {
            return false;
        }
        sum_sq += f64::from(v) * f64::from(v);
    }
    let norm = sum_sq.sqrt();
    if !norm.is_finite() || norm <= f64::EPSILON {
        return false;
    }
    for v in vector.iter_mut() {
        *v = (f64::from(*v) / norm) as f32;
    }
    true
}

/// Configuration for [`OpenAiCompatibleEmbedder`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenAiCompatibleConfig {
    /// Base URL (e.g. `"https://api.openai.com/v1"` or `"http://ollama.lan:11434/v1"`).
    pub base_url: String,
    /// Optional Bearer API key (omit for unauthenticated local Ollama / vLLM).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub api_key: Option<String>,
    /// Model name sent in the `/embeddings` request body.
    pub model_id: String,
    /// Expected output vector dimensionality.
    pub dimensions: usize,
    /// Whether to include the optional OpenAI `"dimensions"` field in request payloads.
    pub send_dimensions_param: bool,
    /// Maximum number of texts per `/embeddings` HTTP batch (clamped `>= 1`).
    pub max_batch_size: usize,
    /// Maximum number of retries on HTTP 429, 5xx, or transient transport errors.
    pub max_retries: usize,
    /// Base retry backoff in milliseconds (exponentially doubled per retry).
    pub initial_backoff_ms: u64,
}

impl OpenAiCompatibleConfig {
    /// Constructs a sensible default configuration for an OpenAI-compatible endpoint.
    #[must_use]
    pub fn new(
        base_url: impl Into<String>,
        model_id: impl Into<String>,
        dimensions: usize,
    ) -> Self {
        Self {
            base_url: base_url.into(),
            api_key: None,
            model_id: model_id.into(),
            dimensions,
            send_dimensions_param: false,
            max_batch_size: 64,
            max_retries: 2,
            initial_backoff_ms: 200,
        }
    }
}

/// Response returned by an [`EmbeddingHttpTransport`] call.
#[derive(Debug, Clone)]
pub struct EmbeddingHttpResponse {
    pub status: u16,
    pub body: String,
    pub retry_after_secs: Option<u64>,
}

/// Transport seam backing [`OpenAiCompatibleEmbedder`].
///
/// Production callers always use [`RuntimeNetEmbeddingTransport`] backed by
/// [`EndpointRuntime::http_client`] (full 4-vector SSRF defense).
#[async_trait]
pub trait EmbeddingHttpTransport: Send + Sync {
    async fn post_json(
        &self,
        url: &Url,
        bearer_token: Option<&str>,
        payload: &serde_json::Value,
    ) -> CorvusResult<EmbeddingHttpResponse>;
}

/// Production SSRF-validated HTTP transport backed by [`EndpointRuntime`].
pub struct RuntimeNetEmbeddingTransport {
    runtime: Arc<EndpointRuntime>,
}

impl RuntimeNetEmbeddingTransport {
    #[must_use]
    pub const fn new(runtime: Arc<EndpointRuntime>) -> Self {
        Self { runtime }
    }
}

#[async_trait]
impl EmbeddingHttpTransport for RuntimeNetEmbeddingTransport {
    async fn post_json(
        &self,
        url: &Url,
        bearer_token: Option<&str>,
        payload: &serde_json::Value,
    ) -> CorvusResult<EmbeddingHttpResponse> {
        let mut req =
            self.runtime
                .http_client()
                .post(url)
                .map_err(|err| CorvusError::Validation {
                    code: "embeddings.ssrf_or_url_blocked".to_owned(),
                    detail: err.to_string(),
                })?;
        req = req.header(reqwest::header::CONTENT_TYPE, "application/json");
        if let Some(token) = bearer_token
            && !token.is_empty()
        {
            req = req.header(reqwest::header::AUTHORIZATION, format!("Bearer {token}"));
        }
        let body_bytes = serde_json::to_vec(payload).map_err(|err| CorvusError::Internal {
            detail: format!("failed to serialize embedding request: {err}"),
        })?;

        let resp = req
            .body(body_bytes)
            .send()
            .await
            .map_err(|err| CorvusError::Internal {
                detail: format!("embedding HTTP transport error: {err}"),
            })?;

        let status = resp.status().as_u16();
        let retry_after_secs = resp
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok());
        let body = resp.text().await.map_err(|err| CorvusError::Internal {
            detail: format!("failed to read embedding response body: {err}"),
        })?;

        Ok(EmbeddingHttpResponse {
            status,
            body,
            retry_after_secs,
        })
    }
}

/// OpenAI-compatible `/v1/embeddings` client supporting OpenAI, Ollama, vLLM,
/// Voyage, and LiteLLM with SSRF validation, batch chunking, bounded retries,
/// and L2 normalization.
pub struct OpenAiCompatibleEmbedder {
    config: OpenAiCompatibleConfig,
    endpoint_url: Url,
    transport: Arc<dyn EmbeddingHttpTransport>,
}

impl OpenAiCompatibleEmbedder {
    /// Creates an SSRF-hardened [`OpenAiCompatibleEmbedder`] using [`EndpointRuntime`].
    pub fn new(
        config: OpenAiCompatibleConfig,
        runtime: Arc<EndpointRuntime>,
    ) -> CorvusResult<Self> {
        let transport = Arc::new(RuntimeNetEmbeddingTransport::new(runtime));
        Self::with_transport(config, transport)
    }

    /// Creates an [`OpenAiCompatibleEmbedder`] with a custom [`EmbeddingHttpTransport`].
    pub fn with_transport(
        config: OpenAiCompatibleConfig,
        transport: Arc<dyn EmbeddingHttpTransport>,
    ) -> CorvusResult<Self> {
        if config.model_id.trim().is_empty() {
            return Err(CorvusError::Validation {
                code: "embeddings.invalid_model_id".to_owned(),
                detail: "embedding model_id must not be empty".to_owned(),
            });
        }
        if config.dimensions == 0 {
            return Err(CorvusError::Validation {
                code: "embeddings.invalid_dimensions".to_owned(),
                detail: "embedding dimensions must be greater than zero".to_owned(),
            });
        }
        let endpoint_url = resolve_embeddings_url(&config.base_url)?;
        Ok(Self {
            config,
            endpoint_url,
            transport,
        })
    }

    /// Returns the resolved `/embeddings` endpoint URL.
    #[must_use]
    pub const fn endpoint_url(&self) -> &Url {
        &self.endpoint_url
    }

    async fn embed_chunk(&self, chunk: &[String]) -> CorvusResult<Vec<Vec<f32>>> {
        let mut payload = serde_json::json!({
            "model": self.config.model_id,
            "input": chunk,
        });
        if self.config.send_dimensions_param
            && let Some(obj) = payload.as_object_mut()
        {
            obj.insert(
                "dimensions".to_owned(),
                serde_json::Value::from(self.config.dimensions),
            );
        }

        let max_attempts = self.config.max_retries.saturating_add(1);
        let mut attempt = 0;

        loop {
            attempt += 1;
            let resp_res = self
                .transport
                .post_json(&self.endpoint_url, self.config.api_key.as_deref(), &payload)
                .await;

            match resp_res {
                Ok(resp) if (200..300).contains(&resp.status) => {
                    return parse_embeddings_response(
                        &resp.body,
                        chunk.len(),
                        self.config.dimensions,
                    );
                }
                Ok(resp) if resp.status == 429 || (500..600).contains(&resp.status) => {
                    if attempt >= max_attempts {
                        if resp.status == 429 {
                            return Err(CorvusError::RateLimited {
                                detail: format!(
                                    "embedding provider rate-limited after {attempt} attempt(s)"
                                ),
                                retry_after_secs: resp.retry_after_secs,
                            });
                        }
                        return Err(CorvusError::Internal {
                            detail: format!(
                                "embedding provider returned HTTP {} after {attempt} attempt(s)",
                                resp.status
                            ),
                        });
                    }
                    let delay = compute_retry_delay(
                        self.config.initial_backoff_ms,
                        attempt,
                        resp.retry_after_secs,
                    );
                    tokio::time::sleep(delay).await;
                }
                Ok(resp) => {
                    return Err(CorvusError::Validation {
                        code: "embeddings.provider_rejected".to_owned(),
                        detail: format!(
                            "embedding provider rejected request with HTTP {}: {}",
                            resp.status,
                            truncate_error_body(&resp.body)
                        ),
                    });
                }
                Err(err) => {
                    let is_validation = matches!(err, CorvusError::Validation { .. });
                    if is_validation || attempt >= max_attempts {
                        return Err(err);
                    }
                    let delay = compute_retry_delay(self.config.initial_backoff_ms, attempt, None);
                    tokio::time::sleep(delay).await;
                }
            }
        }
    }
}

#[async_trait]
impl EmbeddingProvider for OpenAiCompatibleEmbedder {
    fn model_id(&self) -> &str {
        &self.config.model_id
    }

    fn dimensions(&self) -> usize {
        self.config.dimensions
    }

    async fn embed_batch(&self, texts: &[String]) -> CorvusResult<Vec<Vec<f32>>> {
        if texts.is_empty() {
            return Ok(Vec::new());
        }
        let chunk_size = self.config.max_batch_size.max(1);
        let mut results = Vec::with_capacity(texts.len());
        for chunk in texts.chunks(chunk_size) {
            let mut vectors = self.embed_chunk(chunk).await?;
            results.append(&mut vectors);
        }
        Ok(results)
    }
}

#[derive(Deserialize)]
struct OpenAiEmbeddingsResponse {
    data: Vec<OpenAiEmbeddingDatum>,
}

#[derive(Deserialize)]
struct OpenAiEmbeddingDatum {
    index: usize,
    embedding: Vec<f32>,
}

fn parse_embeddings_response(
    body: &str,
    expected_count: usize,
    expected_dims: usize,
) -> CorvusResult<Vec<Vec<f32>>> {
    let parsed: OpenAiEmbeddingsResponse =
        serde_json::from_str(body).map_err(|err| CorvusError::Internal {
            detail: format!("invalid OpenAI-compatible embeddings JSON response: {err}"),
        })?;
    if parsed.data.len() != expected_count {
        return Err(CorvusError::Internal {
            detail: format!(
                "embedding provider returned {} vectors for batch of {expected_count}",
                parsed.data.len()
            ),
        });
    }

    let mut ordered: Vec<Option<Vec<f32>>> = vec![None; expected_count];
    for mut item in parsed.data {
        if item.index >= expected_count {
            return Err(CorvusError::Internal {
                detail: format!(
                    "embedding response index {} out of bounds for batch size {expected_count}",
                    item.index
                ),
            });
        }
        if item.embedding.len() != expected_dims {
            return Err(CorvusError::Internal {
                detail: format!(
                    "embedding vector dimension mismatch: expected {expected_dims}, got {}",
                    item.embedding.len()
                ),
            });
        }
        if !l2_normalize(&mut item.embedding) {
            return Err(CorvusError::Internal {
                detail: format!(
                    "embedding vector at index {} has zero norm or non-finite component",
                    item.index
                ),
            });
        }
        ordered[item.index] = Some(item.embedding);
    }

    let mut out = Vec::with_capacity(expected_count);
    for (idx, slot) in ordered.into_iter().enumerate() {
        let vec = slot.ok_or_else(|| CorvusError::Internal {
            detail: format!("missing embedding vector for batch index {idx}"),
        })?;
        out.push(vec);
    }
    Ok(out)
}

fn resolve_embeddings_url(base_url: &str) -> CorvusResult<Url> {
    let trimmed = base_url.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(CorvusError::Validation {
            code: "embeddings.invalid_url".to_owned(),
            detail: "embedding base_url must not be empty".to_owned(),
        });
    }
    let full = if trimmed.ends_with("/embeddings") {
        trimmed.to_owned()
    } else if trimmed.ends_with("/v1") {
        format!("{trimmed}/embeddings")
    } else {
        format!("{trimmed}/v1/embeddings")
    };
    Url::parse(&full).map_err(|err| CorvusError::Validation {
        code: "embeddings.invalid_url".to_owned(),
        detail: format!("invalid embedding endpoint URL '{full}': {err}"),
    })
}

fn compute_retry_delay(
    initial_backoff_ms: u64,
    attempt: usize,
    retry_after_secs: Option<u64>,
) -> Duration {
    if let Some(secs) = retry_after_secs {
        return Duration::from_secs(secs.min(5));
    }
    let shift = u32::try_from(attempt.saturating_sub(1)).unwrap_or(0).min(6);
    let backoff_ms = initial_backoff_ms.saturating_mul(1u64 << shift).min(5_000);
    Duration::from_millis(backoff_ms)
}

fn truncate_error_body(body: &str) -> String {
    let trimmed = body.trim();
    if trimmed.chars().count() <= 200 {
        trimmed.to_owned()
    } else {
        let prefix: String = trimmed.chars().take(200).collect();
        format!("{prefix}...")
    }
}

/// Fast pure-Rust deterministic word + character-trigram feature-hashing embedder
/// suitable for zero-API offline deployments, local hybrid search, and tests.
#[derive(Debug, Clone)]
pub struct HashDeterministicEmbedder {
    model_id: String,
    dimensions: usize,
}

impl Default for HashDeterministicEmbedder {
    fn default() -> Self {
        Self {
            model_id: "corvus-hash-trigram-v1".to_owned(),
            dimensions: 128,
        }
    }
}

impl HashDeterministicEmbedder {
    /// Creates a new deterministic embedder with explicit dimensionality (`>= 1`).
    pub fn new(dimensions: usize) -> CorvusResult<Self> {
        Self::with_model("corvus-hash-trigram-v1", dimensions)
    }

    /// Creates a new deterministic embedder with custom model identifier and dimensionality.
    pub fn with_model(model_id: impl Into<String>, dimensions: usize) -> CorvusResult<Self> {
        let model_id = model_id.into();
        if model_id.trim().is_empty() {
            return Err(CorvusError::Validation {
                code: "embeddings.invalid_model_id".to_owned(),
                detail: "embedding model_id must not be empty".to_owned(),
            });
        }
        if dimensions == 0 {
            return Err(CorvusError::Validation {
                code: "embeddings.invalid_dimensions".to_owned(),
                detail: "embedding dimensions must be greater than zero".to_owned(),
            });
        }
        Ok(Self {
            model_id,
            dimensions,
        })
    }

    /// Synchronously computes the deterministic L2-normalized embedding for `text`.
    #[must_use]
    pub fn embed_one(&self, text: &str) -> Vec<f32> {
        let mut vec = vec![0.0_f32; self.dimensions];
        let lower = text.to_lowercase();

        // 1. Whole-token features (weighted 2.0)
        for token in lower
            .split(|c: char| !c.is_alphanumeric())
            .filter(|t| !t.is_empty())
        {
            project_feature(&mut vec, b"w:", token.as_bytes(), 2.0);
            // 2. Character trigrams within each token (weighted 1.0)
            let chars: Vec<char> = token.chars().collect();
            if chars.len() >= 3 {
                for window in chars.windows(3) {
                    let mut buf = [0u8; 12];
                    let mut offset = 0;
                    for &ch in window {
                        let encoded = ch.encode_utf8(&mut buf[offset..]);
                        offset += encoded.len();
                    }
                    project_feature(&mut vec, b"t:", &buf[..offset], 1.0);
                }
            }
        }

        if !l2_normalize(&mut vec) {
            // Deterministic non-zero fallback unit vector for empty / punctuation-only input.
            vec[0] = 1.0;
        }
        vec
    }
}

fn project_feature(target: &mut [f32], prefix: &[u8], feature: &[u8], weight: f32) {
    let mut hasher = Sha256::new();
    hasher.update(prefix);
    hasher.update(feature);
    let digest = hasher.finalize();

    let bucket_raw = u64::from_le_bytes([
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
    ]);
    let idx = (bucket_raw as usize) % target.len();
    let sign = if (digest[8] & 1) == 0 {
        1.0_f32
    } else {
        -1.0_f32
    };
    target[idx] += sign * weight;
}

#[async_trait]
impl EmbeddingProvider for HashDeterministicEmbedder {
    fn model_id(&self) -> &str {
        &self.model_id
    }

    fn dimensions(&self) -> usize {
        self.dimensions
    }

    async fn embed_batch(&self, texts: &[String]) -> CorvusResult<Vec<Vec<f32>>> {
        Ok(texts.iter().map(|t| self.embed_one(t)).collect())
    }
}
