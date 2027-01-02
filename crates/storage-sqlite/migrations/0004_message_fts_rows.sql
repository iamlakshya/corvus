-- FTS5 finds an entry quickly only by rowid. This maps each message to its entry, so replacing or
-- deleting one does not read the whole search index.

CREATE TABLE IF NOT EXISTS message_fts_rows (
    message_id TEXT PRIMARY KEY,
    fts_rowid  INTEGER NOT NULL
) WITHOUT ROWID;

INSERT OR REPLACE INTO message_fts_rows (message_id, fts_rowid)
SELECT message_id, rowid FROM messages_fts;
