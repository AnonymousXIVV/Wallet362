-- ===========================================================================
-- Chain-IQ — Unify leads + users into one `users` table (migration 0008)
--
-- Until now there were two parallel rows per person:
--   leads (sales prospect: stage, funnel, agent assignment, comments)
--   users (active client:  KYC, balance, cards, login)
--
-- A "lead_convert" step had to promote the lead to a user. This created
-- two sources of truth for the same human, made the credentials shown on
-- the lead card useless until conversion, and forced a sync helper to
-- mirror data both directions.
--
-- This migration collapses everything into ONE row per person. The `users`
-- table grows the lead-pipeline columns and the per-lead history tables
-- are renamed to point at users.id. The `leads` table and the convert
-- step are removed entirely.
--
-- Since `users` already had a soft `lead_id` FK toward leads (added in
-- 0007) we have to rebuild the table to drop that FK before we can drop
-- the leads table. SQLite's "rebuild + rename" pattern is used.
-- ===========================================================================

PRAGMA foreign_keys = ON;

-- 1. Drop the lead-history child tables. No other tables depend on them.
DROP TABLE IF EXISTS lead_comments;
DROP TABLE IF EXISTS lead_status_history;

-- 2. Rebuild users to add the lead-pipeline columns and drop lead_id.
--    All existing user rows are preserved with their account data; the new
--    pipeline columns default to sensible "fresh lead" values.
CREATE TABLE users_new (
  id                  TEXT PRIMARY KEY,
  first_name          TEXT NOT NULL DEFAULT '',
  last_name           TEXT NOT NULL DEFAULT '',
  name                TEXT NOT NULL,
  email               TEXT NOT NULL UNIQUE,
  phone               TEXT,
  country             TEXT,
  country_code        TEXT,
  password_hash       TEXT,
  client_password     TEXT,                                                      -- plaintext mirror shown to admins
  stage               TEXT NOT NULL DEFAULT 'New',
  funnel              TEXT,
  affiliate           TEXT,
  kyc_status          TEXT NOT NULL DEFAULT 'Not Submitted'
                      CHECK (kyc_status IN ('Not Submitted','Under Review','Failed','Approved')),
  status              TEXT NOT NULL DEFAULT 'Active'
                      CHECK (status IN ('Active','Suspended','Blocked')),
  agent_id            TEXT REFERENCES admins(id)  ON DELETE SET NULL,           -- canonical "owner" agent
  assigned_office_id  TEXT REFERENCES offices(id) ON DELETE SET NULL,
  assigned_team_id    TEXT REFERENCES teams(id)   ON DELETE SET NULL,
  assigned_by         TEXT,                                                     -- free-text snapshot of last assigner
  registered_date     TEXT,
  last_comment_date   TEXT,
  token_version       INTEGER NOT NULL DEFAULT 0,
  email_verified_at   TEXT,
  withdraw_pin_hash   TEXT,
  deleted_at          TEXT,
  deleted_by          TEXT REFERENCES admins(id) ON DELETE SET NULL,
  created_at          TEXT NOT NULL,
  updated_at          TEXT NOT NULL
);

INSERT INTO users_new (id, name, email, phone, country, password_hash,
                       kyc_status, status, agent_id, token_version,
                       email_verified_at, withdraw_pin_hash,
                       deleted_at, deleted_by, created_at, updated_at)
SELECT id, name, email, phone, country, password_hash,
       kyc_status, status, agent_id, token_version,
       email_verified_at, withdraw_pin_hash,
       deleted_at, deleted_by, created_at, updated_at
  FROM users;

DROP TABLE users;
ALTER TABLE users_new RENAME TO users;

CREATE INDEX idx_users_agent        ON users(agent_id);
CREATE INDEX idx_users_kyc          ON users(kyc_status);
CREATE INDEX idx_users_live         ON users(deleted_at);
CREATE INDEX idx_users_stage_live   ON users(stage)              WHERE deleted_at IS NULL;
CREATE INDEX idx_users_office_live  ON users(assigned_office_id) WHERE deleted_at IS NULL;
CREATE INDEX idx_users_team_live    ON users(assigned_team_id)   WHERE deleted_at IS NULL;
CREATE INDEX idx_users_agent_live   ON users(agent_id)           WHERE deleted_at IS NULL;
CREATE INDEX idx_users_email        ON users(email);
CREATE INDEX idx_users_created_live ON users(created_at DESC)    WHERE deleted_at IS NULL;
CREATE INDEX idx_users_deleted      ON users(deleted_at)         WHERE deleted_at IS NOT NULL;

-- 3. Now safe to drop leads (no FKs reference it any more).
DROP TABLE IF EXISTS leads;

-- 4. Re-create the history + comments tables, now keyed on users.id.
CREATE TABLE user_status_history (
  id           TEXT PRIMARY KEY,
  user_id      TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  from_stage   TEXT,                                          -- NULL on the first row
  to_stage     TEXT NOT NULL,
  by_admin_id  TEXT REFERENCES admins(id) ON DELETE SET NULL,
  by_name      TEXT NOT NULL,
  created_at   TEXT NOT NULL
);
CREATE INDEX idx_user_status_user ON user_status_history(user_id, created_at DESC);

CREATE TABLE user_comments (
  id           TEXT PRIMARY KEY,
  user_id      TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  text         TEXT NOT NULL,
  by_admin_id  TEXT REFERENCES admins(id) ON DELETE SET NULL,
  by_name      TEXT NOT NULL,
  created_at   TEXT NOT NULL
);
CREATE INDEX idx_user_comments_user ON user_comments(user_id, created_at DESC);

INSERT INTO schema_migrations (version, applied_at)
VALUES (8, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'));
