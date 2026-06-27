-- 0019_staff_plain_password.sql
-- Stores the plain-text password for staff (admin) accounts so the Super Admin
-- can view credentials through the CRM panel. Mirrors the client_password column
-- on the users (leads) table.

ALTER TABLE admins ADD COLUMN plain_password TEXT DEFAULT NULL;

INSERT OR IGNORE INTO schema_migrations (version, applied_at)
VALUES (19, datetime('now'));
