-- Migration 0033: store plain-text password on signup_requests so it can be
-- copied to users.client_password when the admin approves the request.
ALTER TABLE signup_requests ADD COLUMN password_plain TEXT NULL DEFAULT NULL;

INSERT INTO schema_migrations (version, applied_at)
VALUES (33, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'));
