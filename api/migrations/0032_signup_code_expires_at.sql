-- Add expiry timestamp to signup verification codes
PRAGMA foreign_keys = ON;

ALTER TABLE signup_requests ADD COLUMN code_expires_at TEXT;

INSERT INTO schema_migrations (version, applied_at)
VALUES (32, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'));
