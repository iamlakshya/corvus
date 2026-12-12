-- Corvus PostgreSQL 17 / Neon Serverless Agent Mail Blob Ownership Registry (Migration 0003)
-- Tracks agent-plane blob ownership and authoritative byte sizes separately from human email attachments.

CREATE TABLE IF NOT EXISTS agent_blobs (
    blob_sha256        TEXT NOT NULL,
    owner_principal_id TEXT NOT NULL,
    size_bytes         BIGINT NOT NULL,
    media_type         TEXT NOT NULL,
    created_at         TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (blob_sha256, owner_principal_id)
);
CREATE INDEX IF NOT EXISTS idx_agent_blobs_sha256 ON agent_blobs(blob_sha256);
