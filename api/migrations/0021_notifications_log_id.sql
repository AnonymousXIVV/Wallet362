-- ===========================================================================
-- Chain-IQ — migration 0021: link notifications to sent_notifications_log
--
-- Adds a log_id column to `notifications` so each client-facing row can be
-- traced back to the admin send-action that created it. This enables precise
-- recall: DELETE all unread notifications WHERE log_id = :id without having
-- to match by (message, kind, created_at) which could collide.
--
-- Also adds recall tracking columns to `sent_notifications_log`.
-- ===========================================================================

ALTER TABLE notifications ADD COLUMN log_id TEXT
  REFERENCES sent_notifications_log(id) ON DELETE SET NULL;

CREATE INDEX idx_notifications_log_id ON notifications (log_id)
  WHERE log_id IS NOT NULL;

ALTER TABLE sent_notifications_log ADD COLUMN recalled_at    TEXT;
ALTER TABLE sent_notifications_log ADD COLUMN recalled_count INTEGER;

INSERT INTO schema_migrations (version, applied_at)
VALUES (21, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'));
