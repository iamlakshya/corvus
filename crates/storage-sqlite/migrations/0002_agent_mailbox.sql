-- Corvus Agent Mailbox SQLite Schema (Migration 0002)
-- Isolated tables for AI agent mailboxes, channels, channel membership, messages, and per-recipient deliveries.

CREATE TABLE IF NOT EXISTS agent_mailboxes (
    id                 TEXT PRIMARY KEY,
    handle             TEXT NOT NULL UNIQUE,
    runtime            TEXT NOT NULL,
    session_id         TEXT NOT NULL,
    owner_principal_id TEXT NOT NULL,
    swarm_id           TEXT,
    role               TEXT,
    status             TEXT NOT NULL,
    last_heartbeat_at  TEXT NOT NULL,
    heartbeat_ttl_secs INTEGER NOT NULL,
    payload_json       TEXT NOT NULL,
    created_at         TEXT NOT NULL,
    updated_at         TEXT NOT NULL,
    UNIQUE(runtime, session_id)
);
CREATE INDEX IF NOT EXISTS idx_agent_mailboxes_status ON agent_mailboxes(status);
CREATE INDEX IF NOT EXISTS idx_agent_mailboxes_swarm ON agent_mailboxes(swarm_id);
CREATE INDEX IF NOT EXISTS idx_agent_mailboxes_owner ON agent_mailboxes(owner_principal_id);

CREATE TABLE IF NOT EXISTS agent_channels (
    id           TEXT PRIMARY KEY,
    slug         TEXT NOT NULL UNIQUE,
    swarm_id     TEXT,
    archived     INTEGER NOT NULL DEFAULT 0,
    payload_json TEXT NOT NULL,
    created_at   TEXT NOT NULL,
    updated_at   TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_agent_channels_swarm ON agent_channels(swarm_id);

CREATE TABLE IF NOT EXISTS agent_channel_members (
    channel_id TEXT NOT NULL REFERENCES agent_channels(id) ON DELETE CASCADE,
    mailbox_id TEXT NOT NULL REFERENCES agent_mailboxes(id) ON DELETE CASCADE,
    joined_at  TEXT NOT NULL,
    PRIMARY KEY(channel_id, mailbox_id)
);

CREATE TABLE IF NOT EXISTS agent_messages (
    id                TEXT PRIMARY KEY,
    thread_id         TEXT NOT NULL,
    sender_mailbox_id TEXT NOT NULL,
    channel_id        TEXT,
    task_id           TEXT,
    idempotency_key   TEXT,
    expires_at        TEXT,
    payload_json      TEXT NOT NULL,
    created_at        TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_agent_messages_thread ON agent_messages(thread_id, created_at);
CREATE INDEX IF NOT EXISTS idx_agent_messages_task ON agent_messages(task_id, created_at);
CREATE INDEX IF NOT EXISTS idx_agent_messages_channel ON agent_messages(channel_id, created_at);
CREATE UNIQUE INDEX IF NOT EXISTS idx_agent_messages_sender_idempotency
    ON agent_messages(sender_mailbox_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL;

CREATE TABLE IF NOT EXISTS agent_deliveries (
    id                   TEXT PRIMARY KEY,
    message_id           TEXT NOT NULL REFERENCES agent_messages(id) ON DELETE CASCADE,
    thread_id            TEXT NOT NULL,
    recipient_mailbox_id TEXT NOT NULL REFERENCES agent_mailboxes(id) ON DELETE CASCADE,
    state                TEXT NOT NULL,
    requires_ack         INTEGER NOT NULL DEFAULT 0,
    priority             TEXT NOT NULL,
    ack_deadline_at      TEXT,
    expires_at           TEXT,
    payload_json         TEXT NOT NULL,
    created_at           TEXT NOT NULL,
    updated_at           TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_agent_deliveries_recipient_state_created
    ON agent_deliveries(recipient_mailbox_id, state, created_at);
CREATE INDEX IF NOT EXISTS idx_agent_deliveries_message ON agent_deliveries(message_id);
CREATE INDEX IF NOT EXISTS idx_agent_deliveries_expires ON agent_deliveries(expires_at);
