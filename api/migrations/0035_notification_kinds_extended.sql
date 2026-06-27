-- ===========================================================================
-- Chain-IQ — migration 0035: extend notification kind values
--
-- SQLite cannot ALTER a CHECK constraint, so both affected tables are
-- recreated with the expanded kind list:
--   info | security | transaction | system | warning | blocked | failed
--
-- Execution order: sent_notifications_log first (parent), then notifications
-- (child that references it) so the FK copy succeeds.
-- ===========================================================================

-- 1. Recreate sent_notifications_log with extended kinds -----------------
CREATE TABLE sent_notifications_log_v2 (
  id               TEXT PRIMARY KEY,
  admin_id         TEXT    NOT NULL REFERENCES admins(id) ON DELETE SET NULL,
  admin_name       TEXT    NOT NULL,
  kind             TEXT    NOT NULL DEFAULT 'info'
                     CHECK (kind IN ('info','security','transaction','system','warning','blocked','failed')),
  message          TEXT    NOT NULL,
  is_broadcast     INTEGER NOT NULL DEFAULT 0,
  user_id          TEXT    REFERENCES users(id) ON DELETE SET NULL,
  user_name        TEXT,
  user_email       TEXT,
  recipient_count  INTEGER NOT NULL DEFAULT 0,
  created_at       TEXT    NOT NULL,
  recalled_at      TEXT,
  recalled_count   INTEGER
);

INSERT INTO sent_notifications_log_v2
  SELECT id, admin_id, admin_name, kind, message, is_broadcast,
         user_id, user_name, user_email, recipient_count, created_at,
         recalled_at, recalled_count
  FROM sent_notifications_log;

DROP TABLE sent_notifications_log;
ALTER TABLE sent_notifications_log_v2 RENAME TO sent_notifications_log;

-- 2. Recreate notifications with extended kinds --------------------------
CREATE TABLE notifications_v2 (
  id         TEXT PRIMARY KEY,
  user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  kind       TEXT NOT NULL DEFAULT 'info'
                 CHECK (kind IN ('info','security','transaction','system','warning','blocked','failed')),
  message    TEXT NOT NULL,
  read_at    TEXT,
  created_at TEXT NOT NULL,
  log_id     TEXT REFERENCES sent_notifications_log(id) ON DELETE SET NULL
);

INSERT INTO notifications_v2
  SELECT id, user_id, kind, message, read_at, created_at, log_id
  FROM notifications;

DROP TABLE notifications;
ALTER TABLE notifications_v2 RENAME TO notifications;

-- 3. Recreate indexes ----------------------------------------------------
CREATE INDEX idx_notifications_user_created
  ON notifications (user_id, created_at DESC);

CREATE INDEX idx_notifications_user_unread
  ON notifications (user_id, read_at)
  WHERE read_at IS NULL;

CREATE INDEX idx_notifications_log_id
  ON notifications (log_id)
  WHERE log_id IS NOT NULL;

-- 4. Record migration ----------------------------------------------------
INSERT INTO schema_migrations (version, applied_at)
VALUES (35, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'));
