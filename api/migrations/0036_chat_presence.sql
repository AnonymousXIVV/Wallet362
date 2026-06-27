-- ===========================================================================
-- Chain-IQ — migration 0036: chat_presence table
--
-- Tracks agent online/typing status per client thread so the client-side
-- chat UI can show real-time presence indicators without WebSockets.
-- The agent heartbeats via POST /api/admin/messages/presence every ~20s.
-- Presence expires: online >60s old → offline; typing >10s old → cleared.
-- ===========================================================================

CREATE TABLE IF NOT EXISTS chat_presence (
    user_id      TEXT NOT NULL PRIMARY KEY,  -- the CLIENT's user id
    is_typing    INTEGER NOT NULL DEFAULT 0,
    last_seen_at TEXT    NOT NULL            -- ISO-8601 UTC
);

INSERT INTO schema_migrations (version, applied_at)
VALUES (36, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'));
