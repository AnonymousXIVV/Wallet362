-- 0015_settings_history.sql
-- Records every time a Super Admin saves platform settings so the admin
-- panel can show a full audit trail of who changed what and when.

CREATE TABLE IF NOT EXISTS platform_settings_history (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  admin_id     TEXT NOT NULL,
  admin_name   TEXT NOT NULL DEFAULT '',
  admin_role   TEXT NOT NULL DEFAULT '',
  changed_at   TEXT NOT NULL DEFAULT (datetime('now')),
  snapshot     TEXT NOT NULL,          -- full settings JSON at time of save
  keys_changed TEXT NOT NULL DEFAULT '[]' -- JSON array of changed field names
);

CREATE INDEX IF NOT EXISTS idx_psh_changed_at ON platform_settings_history (changed_at DESC);

INSERT OR IGNORE INTO schema_migrations (version, applied_at)
VALUES (15, datetime('now'));
