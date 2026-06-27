-- ===========================================================================
-- Chain-IQ — migration 0003: per-user notifications
-- ===========================================================================
--
-- Backs the bell-icon dropdown and the dedicated /dashboard/notifications
-- page. Read-state lives in `read_at` (NULL means unread) rather than a
-- boolean so we know *when* a user dismissed each item — useful for future
-- "show only since last visit" UX without a schema migration.
--
-- Index covers the only access pattern today: list this user's notifications,
-- newest first, with an optional WHERE read_at IS NULL filter.
-- ===========================================================================

CREATE TABLE notifications (
  id         TEXT PRIMARY KEY,
  user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  kind       TEXT NOT NULL DEFAULT 'info'
                CHECK (kind IN ('info','security','transaction','system')),
  message    TEXT NOT NULL,
  read_at    TEXT,
  created_at TEXT NOT NULL
);

CREATE INDEX idx_notifications_user_created
  ON notifications (user_id, created_at DESC);

CREATE INDEX idx_notifications_user_unread
  ON notifications (user_id, read_at)
  WHERE read_at IS NULL;

INSERT INTO schema_migrations (version, applied_at)
VALUES (3, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'));
