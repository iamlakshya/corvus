-- Corvus PostgreSQL 17 / Neon Serverless Agent Mailbox Schema (Forward-Only Migration 0002)
-- Completely isolated tables for Corvus Agent Mail (mailboxes, channels, messages, and
-- per-recipient deliveries) with native UUID, TIMESTAMPTZ, and JSONB storage.

CREATE TABLE IF NOT EXISTS agent_mailboxes (
    id UUID PRIMARY KEY,
    handle TEXT NOT NULL UNIQUE,
    runtime TEXT NOT NULL,
    session_id TEXT NOT NULL,
    owner_principal_id UUID NOT NULL,
    swarm_id TEXT,
    role TEXT,
    status TEXT NOT NULL,
    last_heartbeat_at TIMESTAMPTZ NOT NULL,
    heartbeat_ttl_secs BIGINT NOT NULL,
    payload_json JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    UNIQUE (runtime, session_id)
);

CREATE INDEX IF NOT EXISTS idx_agent_mailboxes_swarm_status
    ON agent_mailboxes (swarm_id, status);

CREATE INDEX IF NOT EXISTS idx_agent_mailboxes_owner
    ON agent_mailboxes (owner_principal_id);

CREATE INDEX IF NOT EXISTS idx_agent_mailboxes_status_heartbeat
    ON agent_mailboxes (status, last_heartbeat_at);

CREATE INDEX IF NOT EXISTS idx_agent_mailboxes_payload_gin
    ON agent_mailboxes USING GIN (payload_json);

CREATE TABLE IF NOT EXISTS agent_channels (
    id UUID PRIMARY KEY,
    slug TEXT NOT NULL UNIQUE,
    swarm_id TEXT,
    archived BOOLEAN NOT NULL DEFAULT FALSE,
    payload_json JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_agent_channels_swarm
    ON agent_channels (swarm_id, archived);

CREATE TABLE IF NOT EXISTS agent_channel_members (
    channel_id UUID NOT NULL REFERENCES agent_channels(id) ON DELETE CASCADE,
    mailbox_id UUID NOT NULL REFERENCES agent_mailboxes(id) ON DELETE CASCADE,
    joined_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (channel_id, mailbox_id)
);

CREATE INDEX IF NOT EXISTS idx_agent_channel_members_mailbox
    ON agent_channel_members (mailbox_id);

CREATE TABLE IF NOT EXISTS agent_messages (
    id UUID PRIMARY KEY,
    thread_id UUID NOT NULL,
    sender_mailbox_id UUID NOT NULL,
    channel_id UUID,
    task_id UUID,
    idempotency_key TEXT,
    expires_at TIMESTAMPTZ,
    payload_json JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_agent_messages_idempotency
    ON agent_messages (sender_mailbox_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_agent_messages_thread
    ON agent_messages (thread_id, created_at ASC, id ASC);

CREATE INDEX IF NOT EXISTS idx_agent_messages_task
    ON agent_messages (task_id, created_at ASC, id ASC)
    WHERE task_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_agent_messages_channel
    ON agent_messages (channel_id, created_at DESC)
    WHERE channel_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS agent_deliveries (
    id UUID PRIMARY KEY,
    message_id UUID NOT NULL REFERENCES agent_messages(id) ON DELETE CASCADE,
    thread_id UUID NOT NULL,
    recipient_mailbox_id UUID NOT NULL REFERENCES agent_mailboxes(id) ON DELETE CASCADE,
    state TEXT NOT NULL,
    requires_ack BOOLEAN NOT NULL DEFAULT FALSE,
    priority TEXT NOT NULL,
    ack_deadline_at TIMESTAMPTZ,
    expires_at TIMESTAMPTZ,
    payload_json JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_agent_deliveries_recipient_inbox
    ON agent_deliveries (recipient_mailbox_id, state, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_agent_deliveries_message
    ON agent_deliveries (message_id);

CREATE INDEX IF NOT EXISTS idx_agent_deliveries_thread
    ON agent_deliveries (thread_id);

CREATE INDEX IF NOT EXISTS idx_agent_deliveries_expires
    ON agent_deliveries (expires_at)
    WHERE expires_at IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_agent_deliveries_ack_deadline
    ON agent_deliveries (recipient_mailbox_id, ack_deadline_at)
    WHERE requires_ack = TRUE;
