-- 0018_password_changed_at.sql
-- Stores the timestamp of the most recent password change for a user.

ALTER TABLE users ADD COLUMN password_changed_at TEXT;

INSERT OR IGNORE INTO schema_migrations (version, applied_at)
VALUES (18, datetime('now'));
