-- Soft-delete for offices and teams (recycle bin restore).

ALTER TABLE offices ADD COLUMN deleted_at TEXT;
ALTER TABLE teams ADD COLUMN deleted_at TEXT;

CREATE INDEX IF NOT EXISTS idx_offices_deleted ON offices(deleted_at);
CREATE INDEX IF NOT EXISTS idx_teams_deleted ON teams(deleted_at);

INSERT OR IGNORE INTO schema_migrations (version, applied_at)
VALUES (25, datetime('now'));
