-- Corvus PostgreSQL 17 / Neon Serverless Initial Schema (Forward-Only Migration 0001)
-- Supports pg_trgm trigram fuzzy search, optional pgvector halfvec HNSW cosine indexes,
-- PostgreSQL 17 TOAST COMPRESSION lz4 on message_bodies, GIN-indexed UUID[]/TEXT[] arrays,
-- FOR UPDATE SKIP LOCKED worker queues, and LISTEN/NOTIFY corvus_events outbox triggers.

CREATE EXTENSION IF NOT EXISTS pg_trgm;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_available_extensions WHERE name = 'vector') THEN
        BEGIN
            CREATE EXTENSION IF NOT EXISTS vector;
        EXCEPTION
            WHEN insufficient_privilege OR undefined_file OR feature_not_supported THEN
                NULL;
        END;
    END IF;
END
$$;

-- =============================================================================
-- 1. Accounts, Profiles, Bindings, MTA Relays, Principals, Idempotency, Audit
-- =============================================================================

CREATE TABLE IF NOT EXISTS profiles (
    id UUID PRIMARY KEY,
    name TEXT NOT NULL,
    color TEXT,
    account_ids UUID[] NOT NULL DEFAULT '{}',
    is_default BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS connected_accounts (
    id UUID PRIMARY KEY,
    display_name TEXT NOT NULL,
    primary_email TEXT NOT NULL,
    provider_hint TEXT,
    status TEXT NOT NULL,
    policy_json JSONB NOT NULL,
    grant_ceiling_bits TEXT NOT NULL,
    profile_ids UUID[] NOT NULL DEFAULT '{}',
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_connected_accounts_profile_ids_gin
    ON connected_accounts USING GIN (profile_ids);

CREATE TABLE IF NOT EXISTS endpoint_bindings (
    id UUID PRIMARY KEY,
    account_id UUID NOT NULL,
    domain TEXT NOT NULL,
    protocol TEXT NOT NULL,
    endpoint_url TEXT NOT NULL,
    port INTEGER,
    use_tls BOOLEAN NOT NULL DEFAULT TRUE,
    credential_ref TEXT,
    proxy_id TEXT,
    quirk_profile TEXT,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_endpoint_bindings_account_id
    ON endpoint_bindings (account_id, domain);

CREATE TABLE IF NOT EXISTS mta_relays (
    id UUID PRIMARY KEY,
    name TEXT NOT NULL,
    host TEXT NOT NULL,
    port INTEGER NOT NULL,
    use_tls BOOLEAN NOT NULL DEFAULT TRUE,
    starttls BOOLEAN NOT NULL DEFAULT TRUE,
    username TEXT,
    credential_ref TEXT,
    default_from_json JSONB NOT NULL,
    allowed_from_domains TEXT[] NOT NULL DEFAULT '{}',
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS principals (
    id UUID PRIMARY KEY,
    name TEXT NOT NULL,
    actor_kind TEXT NOT NULL,
    policy_json JSONB NOT NULL,
    scope_json JSONB NOT NULL,
    send_mode TEXT NOT NULL,
    e2ee_policy TEXT NOT NULL,
    content_framing TEXT NOT NULL,
    guardrails_json JSONB NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    revoked BOOLEAN NOT NULL DEFAULT FALSE,
    expires_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_principals_token_hash
    ON principals (token_hash);

CREATE TABLE IF NOT EXISTS idempotency_records (
    principal_id UUID NOT NULL,
    operation TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_payload_sha256 TEXT NOT NULL,
    state TEXT NOT NULL,
    response_json JSONB,
    created_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (principal_id, operation, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_idempotency_expires_at
    ON idempotency_records (expires_at);

CREATE TABLE IF NOT EXISTS principal_audit_log (
    id UUID PRIMARY KEY,
    principal_id UUID NOT NULL,
    actor_kind TEXT NOT NULL,
    account_id UUID,
    operation TEXT NOT NULL,
    resource_kind TEXT NOT NULL,
    resource_id TEXT,
    allowed BOOLEAN NOT NULL,
    violated_layer TEXT,
    required_capability TEXT,
    undoable BOOLEAN NOT NULL DEFAULT FALSE,
    undone_at TIMESTAMPTZ,
    occurred_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_principal_audit_occurred
    ON principal_audit_log (occurred_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_principal_audit_principal_sends
    ON principal_audit_log (principal_id, occurred_at DESC)
    WHERE allowed = TRUE;

CREATE TABLE IF NOT EXISTS audit_undo_ops (
    audit_id UUID PRIMARY KEY REFERENCES principal_audit_log(id) ON DELETE CASCADE,
    op_kind TEXT NOT NULL,
    inverse_payload_json JSONB NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS send_approvals (
    id UUID PRIMARY KEY,
    account_id UUID NOT NULL,
    requested_by UUID NOT NULL,
    draft_id UUID,
    recipients TEXT[] NOT NULL DEFAULT '{}',
    subject TEXT NOT NULL,
    payload_sha256 TEXT NOT NULL,
    status TEXT NOT NULL,
    reviewed_by UUID,
    review_note TEXT,
    created_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ,
    reviewed_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_send_approvals_created
    ON send_approvals (created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_send_approvals_status_account
    ON send_approvals (status, account_id, created_at DESC, id DESC);

-- =============================================================================
-- 2. Mail: Containers, Labels, Identities, Threads, Messages, Bodies, Drafts
-- =============================================================================

CREATE TABLE IF NOT EXISTS containers (
    id UUID PRIMARY KEY,
    account_id UUID NOT NULL,
    parent_id UUID,
    name TEXT NOT NULL,
    full_path TEXT NOT NULL,
    kind TEXT NOT NULL,
    role TEXT,
    role_override TEXT,
    is_exclusive BOOLEAN NOT NULL DEFAULT TRUE,
    is_selectable BOOLEAN NOT NULL DEFAULT TRUE,
    sync_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    visible BOOLEAN NOT NULL DEFAULT TRUE,
    oldest_first BOOLEAN NOT NULL DEFAULT FALSE,
    color TEXT,
    total_messages BIGINT NOT NULL DEFAULT 0,
    unread_messages BIGINT NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_containers_account
    ON containers (account_id, full_path);

CREATE TABLE IF NOT EXISTS labels (
    id UUID PRIMARY KEY,
    account_id UUID NOT NULL,
    name TEXT NOT NULL,
    color TEXT,
    container_id UUID
);

CREATE INDEX IF NOT EXISTS idx_labels_account
    ON labels (account_id, name);

CREATE TABLE IF NOT EXISTS sender_identities (
    id TEXT PRIMARY KEY,
    account_id UUID NOT NULL,
    email TEXT NOT NULL,
    display_name TEXT,
    reply_to TEXT,
    auto_cc TEXT[] NOT NULL DEFAULT '{}',
    auto_bcc TEXT[] NOT NULL DEFAULT '{}',
    is_wildcard BOOLEAN NOT NULL DEFAULT FALSE,
    is_default BOOLEAN NOT NULL DEFAULT FALSE,
    verification_state TEXT NOT NULL,
    delivery_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    signature_id TEXT
);

CREATE INDEX IF NOT EXISTS idx_sender_identities_account
    ON sender_identities (account_id);

CREATE TABLE IF NOT EXISTS signatures (
    id TEXT PRIMARY KEY,
    account_id UUID NOT NULL,
    name TEXT NOT NULL,
    text_body TEXT NOT NULL,
    html_body TEXT,
    is_default_new BOOLEAN NOT NULL DEFAULT FALSE,
    is_default_reply BOOLEAN NOT NULL DEFAULT FALSE,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_signatures_account
    ON signatures (account_id);

CREATE TABLE IF NOT EXISTS email_templates (
    id TEXT PRIMARY KEY,
    account_id UUID,
    name TEXT NOT NULL,
    subject_template TEXT NOT NULL,
    body_markdown TEXT NOT NULL,
    body_html TEXT,
    placeholders TEXT[] NOT NULL DEFAULT '{}',
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_email_templates_account
    ON email_templates (account_id);

CREATE TABLE IF NOT EXISTS blocked_senders (
    account_id UUID NOT NULL,
    address TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (account_id, address)
);

CREATE TABLE IF NOT EXISTS threads (
    id UUID PRIMARY KEY,
    account_id UUID NOT NULL,
    subject TEXT,
    normalized_subject TEXT NOT NULL,
    message_ids UUID[] NOT NULL DEFAULT '{}',
    draft_ids UUID[] NOT NULL DEFAULT '{}',
    participants_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    container_ids UUID[] NOT NULL DEFAULT '{}',
    keywords TEXT[] NOT NULL DEFAULT '{}',
    snippet TEXT,
    message_count INTEGER NOT NULL DEFAULT 0,
    unread_count INTEGER NOT NULL DEFAULT 0,
    has_attachments BOOLEAN NOT NULL DEFAULT FALSE,
    first_message_at TIMESTAMPTZ NOT NULL,
    last_message_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_threads_list_order
    ON threads (last_message_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_threads_account_order
    ON threads (account_id, last_message_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_threads_container_ids_gin
    ON threads USING GIN (container_ids);
CREATE INDEX IF NOT EXISTS idx_threads_keywords_gin
    ON threads USING GIN (keywords);

CREATE TABLE IF NOT EXISTS messages (
    id UUID PRIMARY KEY,
    account_id UUID NOT NULL,
    thread_id UUID NOT NULL,
    version BIGINT NOT NULL DEFAULT 1,
    container_ids UUID[] NOT NULL DEFAULT '{}',
    keywords TEXT[] NOT NULL DEFAULT '{}',
    rfc_message_id TEXT,
    in_reply_to TEXT[] NOT NULL DEFAULT '{}',
    message_references TEXT[] NOT NULL DEFAULT '{}',
    subject TEXT,
    normalized_subject TEXT NOT NULL,
    from_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    sender_json JSONB,
    to_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    cc_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    bcc_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    reply_to_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    sent_at TIMESTAMPTZ,
    received_at TIMESTAMPTZ NOT NULL,
    size_bytes BIGINT NOT NULL DEFAULT 0,
    snippet TEXT,
    has_attachments BOOLEAN NOT NULL DEFAULT FALSE,
    signals_json JSONB NOT NULL,
    subject_tsv TSVECTOR GENERATED ALWAYS AS (
        setweight(to_tsvector('english', coalesce(subject, '')), 'A') ||
        setweight(to_tsvector('english', coalesce(snippet, '')), 'B')
    ) STORED
);

CREATE INDEX IF NOT EXISTS idx_messages_list_order
    ON messages (received_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_messages_account_order
    ON messages (account_id, received_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_messages_thread_id
    ON messages (thread_id, received_at ASC);
CREATE INDEX IF NOT EXISTS idx_messages_container_ids_gin
    ON messages USING GIN (container_ids);
CREATE INDEX IF NOT EXISTS idx_messages_keywords_gin
    ON messages USING GIN (keywords);
CREATE INDEX IF NOT EXISTS idx_messages_subject_tsv_gin
    ON messages USING GIN (subject_tsv);

-- Vertically partitioned message bodies using PostgreSQL 17 TOAST COMPRESSION lz4
CREATE TABLE IF NOT EXISTS message_bodies (
    message_id UUID PRIMARY KEY,
    latest_markdown TEXT COMPRESSION lz4 NOT NULL,
    latest_text TEXT COMPRESSION lz4 NOT NULL,
    segments_json JSONB COMPRESSION lz4 NOT NULL DEFAULT '[]'::jsonb,
    sanitized_html TEXT COMPRESSION lz4,
    raw_text TEXT COMPRESSION lz4,
    clean_fallback_used BOOLEAN NOT NULL DEFAULT FALSE,
    projection_version INTEGER NOT NULL DEFAULT 1,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS drafts (
    id UUID PRIMARY KEY,
    account_id UUID NOT NULL,
    thread_id UUID,
    in_reply_to_message_id UUID,
    owner_principal UUID,
    version BIGINT NOT NULL DEFAULT 1,
    from_json JSONB,
    to_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    cc_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    bcc_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    subject TEXT NOT NULL DEFAULT '',
    body_markdown TEXT COMPRESSION lz4 NOT NULL DEFAULT '',
    body_html TEXT COMPRESSION lz4,
    attachment_ids UUID[] NOT NULL DEFAULT '{}',
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_drafts_account
    ON drafts (account_id, updated_at DESC);

CREATE TABLE IF NOT EXISTS attachments (
    id UUID PRIMARY KEY,
    message_id UUID,
    draft_id UUID,
    account_id UUID NOT NULL,
    blob_sha256 TEXT,
    filename TEXT,
    mime_type TEXT NOT NULL,
    size_bytes BIGINT NOT NULL DEFAULT 0,
    disposition TEXT NOT NULL,
    content_id TEXT,
    location TEXT NOT NULL,
    is_likely_decorative BOOLEAN NOT NULL DEFAULT FALSE,
    availability TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_attachments_message
    ON attachments (message_id) WHERE message_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_attachments_draft
    ON attachments (draft_id) WHERE draft_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_attachments_filename_trgm
    ON attachments USING GIN (filename gin_trgm_ops) WHERE filename IS NOT NULL;

CREATE TABLE IF NOT EXISTS transfer_jobs (
    id UUID PRIMARY KEY,
    source_account_id UUID NOT NULL,
    source_message_id UUID NOT NULL,
    target_account_id UUID NOT NULL,
    target_container_id UUID NOT NULL,
    delete_source BOOLEAN NOT NULL DEFAULT FALSE,
    stage TEXT NOT NULL,
    state TEXT NOT NULL,
    blob_sha256 TEXT,
    target_message_id UUID,
    last_error TEXT,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS returned_receipts (
    message_id UUID PRIMARY KEY,
    account_id UUID NOT NULL,
    disposition_notification_to TEXT NOT NULL,
    status TEXT NOT NULL,
    acted_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS protocol_locators (
    account_id UUID NOT NULL,
    kind TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    remote_id TEXT NOT NULL,
    secondary_key TEXT,
    etag_or_modseq TEXT,
    updated_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (account_id, kind, entity_id)
);

CREATE INDEX IF NOT EXISTS idx_protocol_locators_remote
    ON protocol_locators (account_id, kind, remote_id, secondary_key);

-- =============================================================================
-- 3. Hybrid Search: Weighted tsvector + pg_trgm + pgvector halfvec HNSW
-- =============================================================================

CREATE TABLE IF NOT EXISTS message_search_index (
    message_id UUID PRIMARY KEY,
    account_id UUID NOT NULL,
    subject TEXT NOT NULL DEFAULT '',
    body_text TEXT COMPRESSION lz4 NOT NULL DEFAULT '',
    participants_text TEXT NOT NULL DEFAULT '',
    search_tsv TSVECTOR GENERATED ALWAYS AS (
        setweight(to_tsvector('english', coalesce(subject, '')), 'A') ||
        setweight(to_tsvector('english', coalesce(participants_text, '')), 'B') ||
        setweight(to_tsvector('english', coalesce(body_text, '')), 'C')
    ) STORED,
    combined_trgm TEXT GENERATED ALWAYS AS (
        coalesce(subject, '') || ' ' || coalesce(participants_text, '') || ' ' || left(coalesce(body_text, ''), 4096)
    ) STORED,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_message_search_tsv_gin
    ON message_search_index USING GIN (search_tsv);
CREATE INDEX IF NOT EXISTS idx_message_search_trgm_gin
    ON message_search_index USING GIN (combined_trgm gin_trgm_ops);
CREATE INDEX IF NOT EXISTS idx_message_search_account
    ON message_search_index (account_id);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'vector') THEN
        CREATE TABLE IF NOT EXISTS message_embeddings (
            message_id UUID PRIMARY KEY,
            account_id UUID NOT NULL,
            model_id TEXT NOT NULL,
            dimensions INTEGER NOT NULL,
            embedding vector NOT NULL,
            updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        CREATE INDEX IF NOT EXISTS idx_message_embeddings_account_model
            ON message_embeddings (account_id, model_id, dimensions);
        IF EXISTS (SELECT 1 FROM pg_type WHERE typname = 'halfvec') THEN
            CREATE INDEX IF NOT EXISTS idx_message_embeddings_hnsw_1536
                ON message_embeddings
                USING hnsw ((embedding::halfvec(1536)) halfvec_cosine_ops)
                WITH (m = 16, ef_construction = 64)
                WHERE dimensions = 1536;
            CREATE INDEX IF NOT EXISTS idx_message_embeddings_hnsw_768
                ON message_embeddings
                USING hnsw ((embedding::halfvec(768)) halfvec_cosine_ops)
                WITH (m = 16, ef_construction = 64)
                WHERE dimensions = 768;
            CREATE INDEX IF NOT EXISTS idx_message_embeddings_hnsw_384
                ON message_embeddings
                USING hnsw ((embedding::halfvec(384)) halfvec_cosine_ops)
                WITH (m = 16, ef_construction = 64)
                WHERE dimensions = 384;
        END IF;
    ELSE
        CREATE TABLE IF NOT EXISTS message_embeddings (
            message_id UUID PRIMARY KEY,
            account_id UUID NOT NULL,
            model_id TEXT NOT NULL,
            dimensions INTEGER NOT NULL,
            embedding REAL[] NOT NULL,
            updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        CREATE INDEX IF NOT EXISTS idx_message_embeddings_account_model
            ON message_embeddings (account_id, model_id, dimensions);
    END IF;
END
$$;

CREATE TABLE IF NOT EXISTS saved_searches (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    profile_id UUID,
    account_ids UUID[] NOT NULL DEFAULT '{}',
    query TEXT NOT NULL,
    unread_badge_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_saved_searches_profile
    ON saved_searches (profile_id);

-- =============================================================================
-- 4. Calendar, Invitations & Reminders
-- =============================================================================

CREATE TABLE IF NOT EXISTS calendars (
    id UUID PRIMARY KEY,
    account_id UUID NOT NULL,
    name TEXT NOT NULL,
    description TEXT,
    color TEXT,
    timezone TEXT,
    read_only BOOLEAN NOT NULL DEFAULT FALSE,
    is_primary BOOLEAN NOT NULL DEFAULT FALSE,
    sync_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_calendars_account
    ON calendars (account_id);

CREATE TABLE IF NOT EXISTS calendar_events (
    id UUID PRIMARY KEY,
    calendar_id UUID NOT NULL,
    account_id UUID NOT NULL,
    series_uid TEXT NOT NULL,
    recurrence_id TEXT,
    rrule TEXT,
    summary TEXT NOT NULL,
    description TEXT,
    location TEXT,
    join_url TEXT,
    starts_at TIMESTAMPTZ NOT NULL,
    ends_at TIMESTAMPTZ NOT NULL,
    all_day BOOLEAN NOT NULL DEFAULT FALSE,
    timezone TEXT,
    status TEXT NOT NULL,
    transparency TEXT NOT NULL,
    organizer_json JSONB,
    attendees_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    edited_fields SMALLINT NOT NULL DEFAULT 0,
    sequence INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_calendar_events_range
    ON calendar_events (calendar_id, starts_at, ends_at);

CREATE TABLE IF NOT EXISTS event_occurrence_overrides (
    series_event_id UUID NOT NULL,
    recurrence_id TEXT NOT NULL,
    cancelled BOOLEAN NOT NULL DEFAULT FALSE,
    summary TEXT,
    description TEXT,
    location TEXT,
    starts_at TIMESTAMPTZ,
    ends_at TIMESTAMPTZ,
    join_url TEXT,
    edited_fields SMALLINT NOT NULL DEFAULT 0,
    PRIMARY KEY (series_event_id, recurrence_id)
);

CREATE TABLE IF NOT EXISTS message_invitations (
    id UUID PRIMARY KEY,
    account_id UUID NOT NULL,
    message_id UUID NOT NULL,
    calendar_event_id UUID,
    series_uid TEXT NOT NULL,
    recurrence_id TEXT,
    method TEXT NOT NULL,
    organizer_json JSONB NOT NULL,
    summary TEXT NOT NULL,
    starts_at TIMESTAMPTZ NOT NULL,
    ends_at TIMESTAMPTZ NOT NULL,
    part_stat TEXT NOT NULL,
    answer_route TEXT NOT NULL,
    sequence INTEGER NOT NULL DEFAULT 0,
    responded_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_message_invitations_message
    ON message_invitations (message_id);
CREATE INDEX IF NOT EXISTS idx_message_invitations_account
    ON message_invitations (account_id);

CREATE TABLE IF NOT EXISTS event_reminders (
    id TEXT PRIMARY KEY,
    event_id UUID NOT NULL,
    account_id UUID NOT NULL,
    trigger_at TIMESTAMPTZ NOT NULL,
    snoozed_until TIMESTAMPTZ,
    state TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_event_reminders_due
    ON event_reminders (state, trigger_at, snoozed_until);

-- =============================================================================
-- 5. Contacts & Learned Contact Affinity
-- =============================================================================

CREATE TABLE IF NOT EXISTS address_books (
    id UUID PRIMARY KEY,
    account_id UUID NOT NULL,
    name TEXT NOT NULL,
    description TEXT,
    read_only BOOLEAN NOT NULL DEFAULT FALSE,
    is_primary BOOLEAN NOT NULL DEFAULT FALSE,
    sync_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_address_books_account
    ON address_books (account_id);

CREATE TABLE IF NOT EXISTS saved_contacts (
    id UUID PRIMARY KEY,
    address_book_id UUID NOT NULL,
    account_id UUID NOT NULL,
    uid TEXT NOT NULL,
    full_name TEXT NOT NULL,
    given_name TEXT,
    family_name TEXT,
    nickname TEXT,
    organization TEXT,
    title TEXT,
    notes TEXT,
    values_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    groups TEXT[] NOT NULL DEFAULT '{}',
    photo_blob_sha256 TEXT,
    etag TEXT,
    has_conflict BOOLEAN NOT NULL DEFAULT FALSE,
    search_blob TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_saved_contacts_book_name
    ON saved_contacts (address_book_id, full_name ASC, id ASC);
CREATE INDEX IF NOT EXISTS idx_saved_contacts_account
    ON saved_contacts (account_id);
CREATE INDEX IF NOT EXISTS idx_saved_contacts_search_trgm
    ON saved_contacts USING GIN (search_blob gin_trgm_ops);

CREATE TABLE IF NOT EXISTS contact_conflicts (
    contact_id UUID PRIMARY KEY,
    account_id UUID NOT NULL,
    local_etag TEXT,
    remote_etag TEXT,
    local_snapshot_json JSONB NOT NULL,
    remote_snapshot_json JSONB NOT NULL,
    detected_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS learned_contacts (
    id UUID PRIMARY KEY,
    account_id UUID NOT NULL,
    email TEXT NOT NULL,
    display_name TEXT,
    send_count BIGINT NOT NULL DEFAULT 0,
    recv_count BIGINT NOT NULL DEFAULT 0,
    last_seen_at TIMESTAMPTZ NOT NULL,
    UNIQUE (account_id, email)
);

CREATE INDEX IF NOT EXISTS idx_learned_contacts_email_trgm
    ON learned_contacts USING GIN (email gin_trgm_ops);
CREATE INDEX IF NOT EXISTS idx_learned_contacts_name_trgm
    ON learned_contacts USING GIN (display_name gin_trgm_ops) WHERE display_name IS NOT NULL;

-- =============================================================================
-- 6. Files, File Operations & Cloud Share Links
-- =============================================================================

CREATE TABLE IF NOT EXISTS file_spaces (
    id UUID PRIMARY KEY,
    account_id UUID NOT NULL,
    name TEXT NOT NULL,
    kind TEXT NOT NULL,
    root_path TEXT NOT NULL,
    quota_used_bytes BIGINT,
    quota_total_bytes BIGINT,
    read_only BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_file_spaces_account
    ON file_spaces (account_id);

CREATE TABLE IF NOT EXISTS file_nodes (
    id UUID PRIMARY KEY,
    space_id UUID NOT NULL,
    account_id UUID NOT NULL,
    parent_id UUID,
    name TEXT NOT NULL,
    full_path TEXT NOT NULL,
    kind TEXT NOT NULL,
    mime_type TEXT,
    size_bytes BIGINT NOT NULL DEFAULT 0,
    blob_sha256 TEXT,
    etag TEXT,
    locked_by TEXT,
    lock_expires_at TIMESTAMPTZ,
    modified_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_file_nodes_children
    ON file_nodes (space_id, parent_id, name ASC, id ASC);
CREATE INDEX IF NOT EXISTS idx_file_nodes_account
    ON file_nodes (account_id);
CREATE INDEX IF NOT EXISTS idx_file_nodes_name_trgm
    ON file_nodes USING GIN (name gin_trgm_ops);
CREATE INDEX IF NOT EXISTS idx_file_nodes_path_trgm
    ON file_nodes USING GIN (full_path gin_trgm_ops);

CREATE TABLE IF NOT EXISTS file_operations (
    id TEXT PRIMARY KEY,
    account_id UUID NOT NULL,
    space_id UUID NOT NULL,
    node_id UUID,
    kind TEXT NOT NULL,
    state TEXT NOT NULL,
    bytes_transferred BIGINT NOT NULL DEFAULT 0,
    total_bytes BIGINT,
    error_message TEXT,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_file_operations_account
    ON file_operations (account_id, created_at DESC, id DESC);

CREATE TABLE IF NOT EXISTS cloud_share_links (
    id TEXT PRIMARY KEY,
    account_id UUID NOT NULL,
    provider TEXT NOT NULL,
    file_node_id UUID,
    filename TEXT NOT NULL,
    size_bytes BIGINT NOT NULL DEFAULT 0,
    url TEXT NOT NULL,
    password_protected BOOLEAN NOT NULL DEFAULT FALSE,
    expires_at TIMESTAMPTZ,
    revoked BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_cloud_share_links_account
    ON cloud_share_links (account_id, created_at DESC);

-- =============================================================================
-- 7. Rules, Auto-Replies, Snoozes, Reminders, Sync Leases & Automations
-- =============================================================================

CREATE TABLE IF NOT EXISTS mail_rules (
    id UUID PRIMARY KEY,
    account_id UUID NOT NULL,
    name TEXT NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    priority INTEGER NOT NULL DEFAULT 0,
    match_mode TEXT NOT NULL,
    conditions_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    actions_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    stop_processing BOOLEAN NOT NULL DEFAULT FALSE,
    offload_to_server BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_mail_rules_account_priority
    ON mail_rules (account_id, priority ASC, created_at ASC, id ASC);

CREATE TABLE IF NOT EXISTS server_rule_mirrors (
    rule_id UUID PRIMARY KEY,
    account_id UUID NOT NULL,
    remote_rule_id TEXT NOT NULL,
    synced_hash TEXT NOT NULL,
    synced_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_server_rule_mirrors_account
    ON server_rule_mirrors (account_id);

CREATE TABLE IF NOT EXISTS auto_replies (
    account_id UUID PRIMARY KEY,
    enabled BOOLEAN NOT NULL DEFAULT FALSE,
    subject TEXT NOT NULL DEFAULT '',
    body_text TEXT NOT NULL DEFAULT '',
    body_html TEXT,
    starts_at TIMESTAMPTZ,
    ends_at TIMESTAMPTZ,
    contacts_only BOOLEAN NOT NULL DEFAULT FALSE,
    internal_only BOOLEAN NOT NULL DEFAULT FALSE,
    min_interval_days INTEGER NOT NULL DEFAULT 0,
    saved_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS snoozes (
    id TEXT PRIMARY KEY,
    account_id UUID NOT NULL,
    thread_id UUID NOT NULL,
    original_container_ids UUID[] NOT NULL DEFAULT '{}',
    snooze_until TIMESTAMPTZ NOT NULL,
    unsnooze_on_reply BOOLEAN NOT NULL DEFAULT TRUE,
    state TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_snoozes_due
    ON snoozes (state, snooze_until ASC, id ASC);

CREATE TABLE IF NOT EXISTS reply_reminders (
    id TEXT PRIMARY KEY,
    account_id UUID NOT NULL,
    message_id UUID NOT NULL,
    thread_id UUID NOT NULL,
    remind_at TIMESTAMPTZ NOT NULL,
    state TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_reply_reminders_due
    ON reply_reminders (state, remind_at ASC, id ASC);

CREATE TABLE IF NOT EXISTS sync_checkpoints (
    account_id UUID NOT NULL,
    domain TEXT NOT NULL,
    scope_key TEXT NOT NULL,
    cursor TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (account_id, domain, scope_key)
);

CREATE TABLE IF NOT EXISTS sync_leases (
    account_id UUID NOT NULL,
    domain TEXT NOT NULL,
    holder_id TEXT NOT NULL,
    lease_epoch BIGINT NOT NULL DEFAULT 0,
    expires_at TIMESTAMPTZ NOT NULL,
    pending_wakeup_seq BIGINT NOT NULL DEFAULT 0,
    processed_wakeup_seq BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (account_id, domain)
);

CREATE TABLE IF NOT EXISTS scheduled_automations (
    id TEXT PRIMARY KEY,
    account_id UUID NOT NULL,
    kind TEXT NOT NULL,
    state TEXT NOT NULL,
    run_at TIMESTAMPTZ NOT NULL,
    payload_json JSONB NOT NULL,
    attempt INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 3,
    claim_token TEXT,
    claim_expires_at TIMESTAMPTZ,
    last_error TEXT,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_scheduled_automations_due
    ON scheduled_automations (state, run_at ASC, claim_expires_at ASC);

-- =============================================================================
-- 8. Monotonic Event Outbox (BIGSERIAL + NOTIFY) & Webhook Deliveries
-- =============================================================================

CREATE TABLE IF NOT EXISTS events (
    seq BIGSERIAL PRIMARY KEY,
    id UUID NOT NULL UNIQUE,
    event_type TEXT NOT NULL,
    schema_version TEXT NOT NULL,
    account_id UUID,
    resource_kind TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    payload_json JSONB NOT NULL,
    occurred_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_events_account_seq
    ON events (account_id, seq);

CREATE OR REPLACE FUNCTION corvus_notify_outbox_event()
RETURNS TRIGGER AS $$
BEGIN
    PERFORM pg_notify(
        'corvus_events',
        json_build_object(
            'seq', NEW.seq,
            'id', 'evt_' || NEW.id::text,
            'event_type', NEW.event_type,
            'account_id', CASE WHEN NEW.account_id IS NOT NULL THEN 'acc_' || NEW.account_id::text ELSE NULL END
        )::text
    );
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_events_notify ON events;
CREATE TRIGGER trg_events_notify
    AFTER INSERT ON events
    FOR EACH ROW
    EXECUTE FUNCTION corvus_notify_outbox_event();

CREATE TABLE IF NOT EXISTS webhook_subscriptions (
    id UUID PRIMARY KEY,
    url TEXT NOT NULL,
    secret_ref TEXT NOT NULL,
    previous_secret_ref TEXT,
    event_types TEXT[] NOT NULL DEFAULT '{}',
    account_ids UUID[] NOT NULL DEFAULT '{}',
    payload_mode TEXT NOT NULL,
    filter_expr TEXT,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    consecutive_failures INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS webhook_deliveries (
    id TEXT PRIMARY KEY,
    webhook_id UUID NOT NULL,
    event_seq BIGINT NOT NULL,
    attempt INTEGER NOT NULL DEFAULT 0,
    state TEXT NOT NULL,
    claim_token TEXT,
    claim_expires_at TIMESTAMPTZ,
    http_status INTEGER,
    error_message TEXT,
    next_attempt_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_due
    ON webhook_deliveries (state, next_attempt_at ASC, claim_expires_at ASC);
CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_webhook
    ON webhook_deliveries (webhook_id, created_at DESC, id DESC);

-- =============================================================================
-- 9. Blob CAS Metadata & Ref-Counting Table
-- =============================================================================

CREATE TABLE IF NOT EXISTS blobs (
    sha256 TEXT PRIMARY KEY,
    size_bytes BIGINT NOT NULL,
    ref_count BIGINT NOT NULL DEFAULT 1,
    pinned BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    unreferenced_since TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_blobs_sweep
    ON blobs (unreferenced_since ASC, created_at ASC)
    WHERE ref_count = 0 AND pinned = FALSE;
