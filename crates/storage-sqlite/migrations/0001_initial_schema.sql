-- Corvus Unified SQLite Schema (Migration 0001)
-- Single unified WAL-mode database: accounts, mail, FTS5, embeddings, PIM, files, workflows, outbox, blobs.

-- ============================================================================
-- 1. Accounts, Profiles, Bindings, MTA Relays, Principals, Idempotency, Audit
-- ============================================================================

CREATE TABLE IF NOT EXISTS profiles (
    id               TEXT PRIMARY KEY,
    name             TEXT NOT NULL,
    account_ids_json TEXT NOT NULL,
    is_default       INTEGER NOT NULL DEFAULT 0,
    payload_json     TEXT NOT NULL,
    created_at       TEXT NOT NULL,
    updated_at       TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS connected_accounts (
    id               TEXT PRIMARY KEY,
    primary_email    TEXT NOT NULL,
    status           TEXT NOT NULL,
    profile_ids_json TEXT NOT NULL,
    payload_json     TEXT NOT NULL,
    created_at       TEXT NOT NULL,
    updated_at       TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS endpoint_bindings (
    id           TEXT PRIMARY KEY,
    account_id   TEXT NOT NULL REFERENCES connected_accounts(id) ON DELETE CASCADE,
    domain       TEXT NOT NULL,
    protocol     TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    created_at   TEXT NOT NULL,
    updated_at   TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_endpoint_bindings_account ON endpoint_bindings(account_id, domain);

CREATE TABLE IF NOT EXISTS mta_relays (
    id           TEXT PRIMARY KEY,
    name         TEXT NOT NULL,
    enabled      INTEGER NOT NULL DEFAULT 1,
    payload_json TEXT NOT NULL,
    created_at   TEXT NOT NULL,
    updated_at   TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS principals (
    id           TEXT PRIMARY KEY,
    name         TEXT NOT NULL,
    token_hash   TEXT NOT NULL UNIQUE,
    revoked      INTEGER NOT NULL DEFAULT 0,
    expires_at   TEXT,
    payload_json TEXT NOT NULL,
    created_at   TEXT NOT NULL,
    updated_at   TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS idempotency_records (
    principal_id           TEXT NOT NULL,
    operation              TEXT NOT NULL,
    idempotency_key        TEXT NOT NULL,
    request_payload_sha256 TEXT NOT NULL,
    state                  TEXT NOT NULL,
    response_json          TEXT,
    created_at             TEXT NOT NULL,
    expires_at             TEXT NOT NULL,
    PRIMARY KEY (principal_id, operation, idempotency_key)
);
CREATE INDEX IF NOT EXISTS idx_idempotency_expires ON idempotency_records(expires_at);

CREATE TABLE IF NOT EXISTS audit_log (
    id                  TEXT PRIMARY KEY,
    principal_id        TEXT NOT NULL,
    account_id          TEXT,
    operation           TEXT NOT NULL,
    required_capability TEXT,
    allowed             INTEGER NOT NULL,
    undoable            INTEGER NOT NULL DEFAULT 0,
    undone_at           TEXT,
    occurred_at         TEXT NOT NULL,
    payload_json        TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_principal_time ON audit_log(principal_id, occurred_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_audit_account_time ON audit_log(account_id, occurred_at DESC, id DESC);

CREATE TABLE IF NOT EXISTS audit_undo_ops (
    audit_id             TEXT PRIMARY KEY REFERENCES audit_log(id) ON DELETE CASCADE,
    op_kind              TEXT NOT NULL,
    inverse_payload_json TEXT NOT NULL,
    expires_at           TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS send_approvals (
    id           TEXT PRIMARY KEY,
    account_id   TEXT NOT NULL,
    requested_by TEXT NOT NULL,
    status       TEXT NOT NULL,
    reviewed_by  TEXT,
    review_note  TEXT,
    created_at   TEXT NOT NULL,
    reviewed_at  TEXT,
    payload_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_send_approvals_status_time ON send_approvals(status, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_send_approvals_account_time ON send_approvals(account_id, created_at DESC, id DESC);

-- ============================================================================
-- 2. Mail: Containers, Labels, Aux, Threads, Messages, Bodies, Drafts, Locators
-- ============================================================================

CREATE TABLE IF NOT EXISTS containers (
    id           TEXT PRIMARY KEY,
    account_id   TEXT NOT NULL,
    full_path    TEXT NOT NULL,
    kind         TEXT NOT NULL,
    payload_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_containers_account ON containers(account_id, full_path);

CREATE TABLE IF NOT EXISTS labels (
    id           TEXT PRIMARY KEY,
    account_id   TEXT NOT NULL,
    name         TEXT NOT NULL,
    payload_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_labels_account ON labels(account_id, name);

CREATE TABLE IF NOT EXISTS sender_identities (
    id           TEXT PRIMARY KEY,
    account_id   TEXT NOT NULL,
    email        TEXT NOT NULL,
    is_default   INTEGER NOT NULL DEFAULT 0,
    payload_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sender_identities_account ON sender_identities(account_id, is_default DESC, email);

CREATE TABLE IF NOT EXISTS signatures (
    id           TEXT PRIMARY KEY,
    account_id   TEXT NOT NULL,
    name         TEXT NOT NULL,
    payload_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_signatures_account ON signatures(account_id, name);

CREATE TABLE IF NOT EXISTS email_templates (
    id           TEXT PRIMARY KEY,
    account_id   TEXT,
    name         TEXT NOT NULL,
    payload_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_email_templates_account ON email_templates(account_id, name);

CREATE TABLE IF NOT EXISTS blocked_senders (
    account_id TEXT NOT NULL,
    address    TEXT NOT NULL,
    PRIMARY KEY (account_id, address)
);

CREATE TABLE IF NOT EXISTS threads (
    id              TEXT PRIMARY KEY,
    account_id      TEXT NOT NULL,
    unread_count    INTEGER NOT NULL DEFAULT 0,
    last_message_at TEXT NOT NULL,
    payload_json    TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_threads_account_time ON threads(account_id, last_message_at DESC, id DESC);

CREATE TABLE IF NOT EXISTS thread_containers (
    thread_id    TEXT NOT NULL REFERENCES threads(id) ON DELETE CASCADE,
    container_id TEXT NOT NULL,
    PRIMARY KEY (thread_id, container_id)
);
CREATE INDEX IF NOT EXISTS idx_thread_containers_cid ON thread_containers(container_id, thread_id);

CREATE TABLE IF NOT EXISTS messages (
    id              TEXT PRIMARY KEY,
    account_id      TEXT NOT NULL,
    thread_id       TEXT NOT NULL,
    received_at     TEXT NOT NULL,
    size_bytes      INTEGER NOT NULL DEFAULT 0,
    has_attachments INTEGER NOT NULL DEFAULT 0,
    category        TEXT NOT NULL,
    sender_email    TEXT,
    payload_json    TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_messages_account_time ON messages(account_id, received_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_messages_thread ON messages(thread_id, received_at DESC, id DESC);

CREATE TABLE IF NOT EXISTS message_containers (
    message_id   TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    container_id TEXT NOT NULL,
    PRIMARY KEY (message_id, container_id)
);
CREATE INDEX IF NOT EXISTS idx_message_containers_cid ON message_containers(container_id, message_id);

CREATE TABLE IF NOT EXISTS message_keywords (
    message_id TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    keyword    TEXT NOT NULL,
    PRIMARY KEY (message_id, keyword)
);
CREATE INDEX IF NOT EXISTS idx_message_keywords_kw ON message_keywords(keyword, message_id);

CREATE TABLE IF NOT EXISTS message_bodies (
    message_id   TEXT PRIMARY KEY REFERENCES messages(id) ON DELETE CASCADE,
    payload_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS drafts (
    id              TEXT PRIMARY KEY,
    account_id      TEXT NOT NULL,
    owner_principal TEXT,
    updated_at      TEXT NOT NULL,
    payload_json    TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_drafts_account_time ON drafts(account_id, updated_at DESC, id DESC);

CREATE TABLE IF NOT EXISTS attachments (
    id           TEXT PRIMARY KEY,
    message_id   TEXT,
    draft_id     TEXT,
    account_id   TEXT NOT NULL,
    filename     TEXT,
    payload_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_attachments_message ON attachments(message_id);
CREATE INDEX IF NOT EXISTS idx_attachments_draft ON attachments(draft_id);

CREATE TABLE IF NOT EXISTS transfer_jobs (
    id                TEXT PRIMARY KEY,
    source_account_id TEXT NOT NULL,
    target_account_id TEXT NOT NULL,
    stage             TEXT NOT NULL,
    state             TEXT NOT NULL,
    updated_at        TEXT NOT NULL,
    payload_json      TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS returned_receipts (
    message_id   TEXT PRIMARY KEY,
    account_id   TEXT NOT NULL,
    status       TEXT NOT NULL,
    payload_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS locators (
    account_id     TEXT NOT NULL,
    kind           TEXT NOT NULL,
    entity_id      TEXT NOT NULL,
    remote_id      TEXT NOT NULL,
    secondary_key  TEXT,
    etag_or_modseq TEXT,
    updated_at     TEXT NOT NULL,
    PRIMARY KEY (account_id, kind, entity_id)
);
CREATE INDEX IF NOT EXISTS idx_locators_remote ON locators(account_id, kind, remote_id, secondary_key);

-- ============================================================================
-- 3. Full-Text Search (FTS5), Vector Embeddings & Saved Searches
-- ============================================================================

CREATE VIRTUAL TABLE IF NOT EXISTS messages_fts USING fts5(
    message_id UNINDEXED,
    account_id UNINDEXED,
    subject,
    body_text,
    participants_text,
    tokenize = 'unicode61'
);

CREATE VIRTUAL TABLE IF NOT EXISTS attachments_fts USING fts5(
    attachment_id UNINDEXED,
    message_id UNINDEXED,
    account_id UNINDEXED,
    filename,
    tokenize = 'unicode61'
);

CREATE TABLE IF NOT EXISTS message_embeddings (
    message_id  TEXT NOT NULL,
    model_id    TEXT NOT NULL,
    account_id  TEXT NOT NULL,
    dims        INTEGER NOT NULL,
    l2_norm     REAL NOT NULL,
    vector_blob BLOB NOT NULL,
    PRIMARY KEY (message_id, model_id)
);
CREATE INDEX IF NOT EXISTS idx_message_embeddings_model_acc ON message_embeddings(model_id, account_id);

CREATE TABLE IF NOT EXISTS saved_searches (
    id           TEXT PRIMARY KEY,
    profile_id   TEXT,
    name         TEXT NOT NULL,
    payload_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_saved_searches_profile ON saved_searches(profile_id, name);

-- ============================================================================
-- 4. Calendar, Events, Occurrence Overrides, Invitations & Reminders
-- ============================================================================

CREATE TABLE IF NOT EXISTS calendars (
    id           TEXT PRIMARY KEY,
    account_id   TEXT NOT NULL,
    name         TEXT NOT NULL,
    payload_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_calendars_account ON calendars(account_id, name);

CREATE TABLE IF NOT EXISTS calendar_events (
    id           TEXT PRIMARY KEY,
    calendar_id  TEXT NOT NULL,
    account_id   TEXT NOT NULL,
    starts_at    TEXT NOT NULL,
    ends_at      TEXT NOT NULL,
    payload_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_calendar_events_range ON calendar_events(calendar_id, starts_at, ends_at);

CREATE TABLE IF NOT EXISTS event_occurrence_overrides (
    series_event_id TEXT NOT NULL REFERENCES calendar_events(id) ON DELETE CASCADE,
    recurrence_id   TEXT NOT NULL,
    payload_json    TEXT NOT NULL,
    PRIMARY KEY (series_event_id, recurrence_id)
);

CREATE TABLE IF NOT EXISTS invitations (
    id           TEXT PRIMARY KEY,
    account_id   TEXT NOT NULL,
    message_id   TEXT NOT NULL UNIQUE,
    payload_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_invitations_account ON invitations(account_id);

CREATE TABLE IF NOT EXISTS event_reminders (
    id            TEXT PRIMARY KEY,
    event_id      TEXT NOT NULL,
    account_id    TEXT NOT NULL,
    trigger_at    TEXT NOT NULL,
    snoozed_until TEXT,
    state         TEXT NOT NULL,
    updated_at    TEXT NOT NULL,
    payload_json  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_event_reminders_due ON event_reminders(state, trigger_at, snoozed_until);

-- ============================================================================
-- 5. Contacts, Conflicts & Learned Contacts
-- ============================================================================

CREATE TABLE IF NOT EXISTS address_books (
    id           TEXT PRIMARY KEY,
    account_id   TEXT NOT NULL,
    name         TEXT NOT NULL,
    payload_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_address_books_account ON address_books(account_id, name);

CREATE TABLE IF NOT EXISTS saved_contacts (
    id              TEXT PRIMARY KEY,
    address_book_id TEXT NOT NULL,
    account_id      TEXT NOT NULL,
    full_name       TEXT NOT NULL,
    search_blob     TEXT NOT NULL,
    payload_json    TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_saved_contacts_book ON saved_contacts(address_book_id, full_name, id);
CREATE INDEX IF NOT EXISTS idx_saved_contacts_account ON saved_contacts(account_id);

CREATE TABLE IF NOT EXISTS contact_conflicts (
    contact_id   TEXT PRIMARY KEY REFERENCES saved_contacts(id) ON DELETE CASCADE,
    account_id   TEXT NOT NULL,
    payload_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS learned_contacts (
    id           TEXT PRIMARY KEY,
    account_id   TEXT NOT NULL,
    email        TEXT NOT NULL,
    display_name TEXT,
    send_count   INTEGER NOT NULL DEFAULT 0,
    recv_count   INTEGER NOT NULL DEFAULT 0,
    last_seen_at TEXT NOT NULL,
    UNIQUE (account_id, email)
);
CREATE INDEX IF NOT EXISTS idx_learned_contacts_account ON learned_contacts(account_id, email);

-- ============================================================================
-- 6. Files: Spaces, Nodes, File Ops & Cloud Share Links
-- ============================================================================

CREATE TABLE IF NOT EXISTS file_spaces (
    id           TEXT PRIMARY KEY,
    account_id   TEXT NOT NULL,
    name         TEXT NOT NULL,
    payload_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_file_spaces_account ON file_spaces(account_id, name);

CREATE TABLE IF NOT EXISTS file_nodes (
    id           TEXT PRIMARY KEY,
    space_id     TEXT NOT NULL,
    account_id   TEXT NOT NULL,
    parent_id    TEXT,
    name         TEXT NOT NULL,
    full_path    TEXT NOT NULL,
    payload_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_file_nodes_parent ON file_nodes(space_id, parent_id, name, id);
CREATE INDEX IF NOT EXISTS idx_file_nodes_account ON file_nodes(account_id);

CREATE TABLE IF NOT EXISTS file_ops (
    id           TEXT PRIMARY KEY,
    account_id   TEXT NOT NULL,
    updated_at   TEXT NOT NULL,
    payload_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_file_ops_account_time ON file_ops(account_id, updated_at DESC, id DESC);

CREATE TABLE IF NOT EXISTS cloud_share_links (
    id           TEXT PRIMARY KEY,
    account_id   TEXT NOT NULL,
    revoked      INTEGER NOT NULL DEFAULT 0,
    created_at   TEXT NOT NULL,
    payload_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_cloud_share_links_account ON cloud_share_links(account_id, created_at DESC);

-- ============================================================================
-- 7. Workflows: Rules, Mirrors, Auto-Replies, Snoozes, Leases, Automations
-- ============================================================================

CREATE TABLE IF NOT EXISTS mail_rules (
    id           TEXT PRIMARY KEY,
    account_id   TEXT NOT NULL,
    priority     INTEGER NOT NULL,
    payload_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_mail_rules_account_prio ON mail_rules(account_id, priority ASC, id ASC);

CREATE TABLE IF NOT EXISTS server_rule_mirrors (
    rule_id        TEXT PRIMARY KEY REFERENCES mail_rules(id) ON DELETE CASCADE,
    account_id     TEXT NOT NULL,
    remote_rule_id TEXT NOT NULL,
    synced_hash    TEXT NOT NULL,
    synced_at      TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_server_rule_mirrors_account ON server_rule_mirrors(account_id);

CREATE TABLE IF NOT EXISTS auto_replies (
    account_id   TEXT PRIMARY KEY,
    saved_at     TEXT NOT NULL,
    payload_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS snoozes (
    id           TEXT PRIMARY KEY,
    account_id   TEXT NOT NULL,
    snooze_until TEXT NOT NULL,
    state        TEXT NOT NULL,
    updated_at   TEXT NOT NULL,
    payload_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_snoozes_due ON snoozes(state, snooze_until);

CREATE TABLE IF NOT EXISTS reply_reminders (
    id           TEXT PRIMARY KEY,
    account_id   TEXT NOT NULL,
    remind_at    TEXT NOT NULL,
    state        TEXT NOT NULL,
    updated_at   TEXT NOT NULL,
    payload_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_reply_reminders_due ON reply_reminders(state, remind_at);

CREATE TABLE IF NOT EXISTS sync_checkpoints (
    account_id TEXT NOT NULL,
    domain     TEXT NOT NULL,
    scope_key  TEXT NOT NULL,
    cursor     TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (account_id, domain, scope_key)
);

CREATE TABLE IF NOT EXISTS sync_leases (
    account_id           TEXT NOT NULL,
    domain               TEXT NOT NULL,
    holder_id            TEXT NOT NULL,
    lease_epoch          INTEGER NOT NULL,
    expires_at           TEXT NOT NULL,
    pending_wakeup_seq   INTEGER NOT NULL DEFAULT 0,
    processed_wakeup_seq INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (account_id, domain)
);

CREATE TABLE IF NOT EXISTS scheduled_automations (
    id               TEXT PRIMARY KEY,
    account_id       TEXT NOT NULL,
    kind             TEXT NOT NULL,
    state            TEXT NOT NULL,
    run_at           TEXT NOT NULL,
    payload_json     TEXT NOT NULL,
    attempt          INTEGER NOT NULL DEFAULT 0,
    max_attempts     INTEGER NOT NULL,
    claim_token      TEXT,
    claim_expires_at TEXT,
    last_error       TEXT,
    created_at       TEXT NOT NULL,
    updated_at       TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_scheduled_automations_due ON scheduled_automations(state, run_at, claim_expires_at);

-- ============================================================================
-- 8. Monotonic Event Outbox & Webhook Subscriptions / Deliveries
-- ============================================================================

CREATE TABLE IF NOT EXISTS outbox_events (
    seq            INTEGER PRIMARY KEY AUTOINCREMENT,
    id             TEXT NOT NULL UNIQUE,
    event_type     TEXT NOT NULL,
    schema_version TEXT NOT NULL,
    account_id     TEXT,
    resource_kind  TEXT NOT NULL,
    resource_id    TEXT NOT NULL,
    payload_json   TEXT NOT NULL,
    occurred_at    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS webhook_subscriptions (
    id           TEXT PRIMARY KEY,
    enabled      INTEGER NOT NULL DEFAULT 1,
    payload_json TEXT NOT NULL,
    created_at   TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS webhook_deliveries (
    id              TEXT PRIMARY KEY,
    webhook_id      TEXT NOT NULL REFERENCES webhook_subscriptions(id) ON DELETE CASCADE,
    event_seq       INTEGER NOT NULL,
    attempt         INTEGER NOT NULL DEFAULT 0,
    state           TEXT NOT NULL,
    claim_token     TEXT,
    claim_expires_at TEXT,
    http_status     INTEGER,
    error_message   TEXT,
    next_attempt_at TEXT,
    created_at      TEXT NOT NULL,
    updated_at      TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_due ON webhook_deliveries(state, next_attempt_at, claim_expires_at);
CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_hook ON webhook_deliveries(webhook_id, created_at DESC, id DESC);

-- ============================================================================
-- 9. Content-Addressed Blob Reference & Pin Tracking
-- ============================================================================

CREATE TABLE IF NOT EXISTS blobs (
    sha256     TEXT PRIMARY KEY,
    size_bytes INTEGER NOT NULL,
    ref_count  INTEGER NOT NULL DEFAULT 1,
    pinned     INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_blobs_gc ON blobs(ref_count, pinned, created_at);
