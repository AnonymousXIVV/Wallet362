-- Migration 0030: Sessions V2 — admin token_version, page visit tracking
-- Adds per-admin force-logout support and per-session page history.

ALTER TABLE admins ADD COLUMN token_version INTEGER NOT NULL DEFAULT 0;
ALTER TABLE sessions ADD COLUMN current_page TEXT;

CREATE TABLE IF NOT EXISTS session_page_visits (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  session_id   INTEGER NOT NULL,
  page         TEXT NOT NULL,
  entered_at   INTEGER NOT NULL DEFAULT (strftime('%s','now')),
  exited_at    INTEGER,
  duration_sec INTEGER,
  FOREIGN KEY(session_id) REFERENCES sessions(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_spv_session ON session_page_visits(session_id, entered_at DESC);

INSERT INTO schema_migrations (version, applied_at)
VALUES (30, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'));
