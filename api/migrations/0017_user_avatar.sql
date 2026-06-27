-- 0017_user_avatar.sql
-- Stores the user's profile picture URL (relative path served by the API).

ALTER TABLE users ADD COLUMN avatar_url TEXT NULL;

INSERT OR IGNORE INTO schema_migrations (version, applied_at)
VALUES (17, datetime('now'));
