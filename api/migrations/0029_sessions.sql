-- Migration 0029: Live Sessions, Visitor Log, and Session Tracking
-- Enables: real-time online presence, visitor analytics, and SA-level tracking/notifications.

CREATE TABLE IF NOT EXISTS sessions (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  user_type     TEXT NOT NULL CHECK(user_type IN ('admin','client')),
  user_id       INTEGER,            -- FK to users  (clients)
  admin_id      INTEGER,            -- FK to admins (staff)
  session_key   TEXT UNIQUE NOT NULL,  -- sha256(jti) — links heartbeat/logout back to this row
  ip            TEXT,
  user_agent    TEXT,
  country       TEXT,
  country_code  TEXT,               -- ISO 3166-1 alpha-2 e.g. "GB"
  city          TEXT,
  region        TEXT,
  lat           REAL,
  lon           REAL,
  logged_in_at  INTEGER NOT NULL DEFAULT (strftime('%s','now')),
  last_seen_at  INTEGER NOT NULL DEFAULT (strftime('%s','now')),
  logged_out_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_sess_admin  ON sessions(admin_id);
CREATE INDEX IF NOT EXISTS idx_sess_user   ON sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_sess_active ON sessions(last_seen_at) WHERE logged_out_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_sess_key    ON sessions(session_key);

CREATE TABLE IF NOT EXISTS visitor_log (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  ip           TEXT,
  user_agent   TEXT,
  country      TEXT,
  country_code TEXT,
  city         TEXT,
  region       TEXT,
  path         TEXT,
  referrer     TEXT,
  visited_at   INTEGER NOT NULL DEFAULT (strftime('%s','now'))
);
CREATE INDEX IF NOT EXISTS idx_visitor_at ON visitor_log(visited_at DESC);
CREATE INDEX IF NOT EXISTS idx_visitor_ip ON visitor_log(ip, visited_at DESC);

CREATE TABLE IF NOT EXISTS tracked_sessions (
  id                  INTEGER PRIMARY KEY AUTOINCREMENT,
  tracked_by_admin_id INTEGER NOT NULL,
  user_type           TEXT NOT NULL CHECK(user_type IN ('admin','client')),
  tracked_user_id     INTEGER NOT NULL,
  created_at          INTEGER NOT NULL DEFAULT (strftime('%s','now')),
  UNIQUE(tracked_by_admin_id, user_type, tracked_user_id)
);
CREATE INDEX IF NOT EXISTS idx_tracked_by ON tracked_sessions(tracked_by_admin_id);

INSERT INTO schema_migrations (version, applied_at)
VALUES (29, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'));
