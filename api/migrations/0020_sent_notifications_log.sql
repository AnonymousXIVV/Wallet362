-- ===========================================================================
-- Chain-IQ — migration 0020: admin-sent notifications log
--
-- Tracks every notification pushed from the admin panel to clients.
-- One row per "send action" (not per recipient), recording:
--   - which admin sent it
--   - the message and kind
--   - whether it was a broadcast (user_id IS NULL) or targeted
--   - the display name + email of the recipient at send time (snapshot)
--   - how many rows were written to the notifications table
--
-- This lets the Notifications panel show a clean history without having to
-- scan the client notifications table for rows injected by admins.
-- ===========================================================================

CREATE TABLE sent_notifications_log (
  id               TEXT PRIMARY KEY,
  admin_id         TEXT    NOT NULL REFERENCES admins(id) ON DELETE SET NULL,
  admin_name       TEXT    NOT NULL,
  kind             TEXT    NOT NULL DEFAULT 'info'
                             CHECK (kind IN ('info','security','transaction','system')),
  message          TEXT    NOT NULL,
  is_broadcast     INTEGER NOT NULL DEFAULT 0,   -- 1 = all clients
  user_id          TEXT    REFERENCES users(id) ON DELETE SET NULL,
  user_name        TEXT,
  user_email       TEXT,
  recipient_count  INTEGER NOT NULL DEFAULT 0,
  created_at       TEXT    NOT NULL
);

CREATE INDEX idx_snl_admin_time ON sent_notifications_log (admin_id, created_at DESC);
CREATE INDEX idx_snl_time       ON sent_notifications_log (created_at DESC);

INSERT INTO schema_migrations (version, applied_at)
VALUES (20, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'));
