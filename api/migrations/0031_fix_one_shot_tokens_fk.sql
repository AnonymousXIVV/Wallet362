-- ===========================================================================
-- Chain-IQ — Fix one_shot_tokens.lead_id FK (migration 0031)
--
-- Migration 0007 created one_shot_tokens with:
--   lead_id TEXT REFERENCES leads(id) ON DELETE CASCADE
--
-- Migration 0008 dropped the `leads` table (unified into `users`), but
-- never updated this FK. SQLite validates FK references at DELETE time
-- when PRAGMA foreign_keys = ON, so every permanent deletion of a users
-- row throws "no such table: main.leads".
--
-- This migration rebuilds one_shot_tokens with the corrected FK pointing
-- to users(id) instead of the defunct leads(id).
-- ===========================================================================

PRAGMA foreign_keys = OFF;

CREATE TABLE one_shot_tokens_new (
  id            TEXT PRIMARY KEY,
  kind          TEXT NOT NULL CHECK (kind IN ('password_reset','email_verify','lead_activate')),
  selector      TEXT NOT NULL UNIQUE,
  verifier_hash TEXT NOT NULL,
  user_id       TEXT REFERENCES users(id)  ON DELETE CASCADE,
  lead_id       TEXT REFERENCES users(id)  ON DELETE CASCADE,
  payload_json  TEXT,
  expires_at    TEXT NOT NULL,
  used_at       TEXT,
  created_at    TEXT NOT NULL,
  created_by_admin TEXT REFERENCES admins(id) ON DELETE SET NULL
);

INSERT INTO one_shot_tokens_new
  SELECT id, kind, selector, verifier_hash, user_id, lead_id,
         payload_json, expires_at, used_at, created_at, created_by_admin
    FROM one_shot_tokens;

DROP TABLE one_shot_tokens;
ALTER TABLE one_shot_tokens_new RENAME TO one_shot_tokens;

CREATE INDEX idx_ost_kind_user ON one_shot_tokens(kind, user_id);
CREATE INDEX idx_ost_kind_lead ON one_shot_tokens(kind, lead_id);
CREATE INDEX idx_ost_expires   ON one_shot_tokens(expires_at);

PRAGMA foreign_keys = ON;

INSERT INTO schema_migrations (version, applied_at)
VALUES (31, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'));
