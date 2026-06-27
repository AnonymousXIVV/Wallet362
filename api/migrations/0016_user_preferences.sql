-- 0016_user_preferences.sql
-- Per-account key/value preferences store. Lets the wallet UI persist
-- things like favorited assets, table sort order, dismissed banners, etc.
-- across devices instead of in browser localStorage (which leaked between
-- different users sharing the same browser and never synced).

CREATE TABLE IF NOT EXISTS user_preferences (
  user_id    TEXT PRIMARY KEY,
  value      TEXT NOT NULL DEFAULT '{}', -- JSON object
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);

INSERT OR IGNORE INTO schema_migrations (version, applied_at)
VALUES (16, datetime('now'));
