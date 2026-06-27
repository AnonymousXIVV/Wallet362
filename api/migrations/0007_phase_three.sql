-- ===========================================================================
-- Chain-IQ — Phase-3 backend completeness (migration 0007)
--
-- Adds the database surface for the 19 follow-on backend items:
--   Card lifecycle (revoke/upgrade/admin freeze/block, PIN verify)
--   Auth flows  (password reset, email verification, admin reset)
--   Lead → user conversion + activation tokens
--   Admin notifications feed
--   Hardening      (rate-limit table, audit-export bookmark)
--   Polish     (soft-delete users, withdrawal PIN, pagination cursors)
--
-- All additive: no destructive changes to live tables.
-- ===========================================================================

PRAGMA foreign_keys = ON;

-- --- users: soft-delete + email verification + withdrawal PIN + lead link ---
ALTER TABLE users ADD COLUMN deleted_at         TEXT;
ALTER TABLE users ADD COLUMN deleted_by         TEXT REFERENCES admins(id) ON DELETE SET NULL;
ALTER TABLE users ADD COLUMN email_verified_at  TEXT;
ALTER TABLE users ADD COLUMN withdraw_pin_hash  TEXT;     -- separate from card PIN; optional 2FA
ALTER TABLE users ADD COLUMN lead_id            TEXT REFERENCES leads(id) ON DELETE SET NULL;
CREATE INDEX idx_users_live ON users(deleted_at);

-- --- cards: revoke fields (soft-revoke; row stays for audit linkage) -------
ALTER TABLE cards ADD COLUMN revoked_at TEXT;
ALTER TABLE cards ADD COLUMN revoked_by TEXT REFERENCES admins(id) ON DELETE SET NULL;
ALTER TABLE cards ADD COLUMN revoke_reason TEXT;
-- Note: cards.user_id remains UNIQUE — to upgrade/re-issue we DELETE the
-- revoked row after setting revoked_at, OR we keep it and the new card route
-- bypasses the unique constraint. Implementation: card_upgrade.php deletes
-- the old row inside the same tx as the new INSERT (architecture §9.2).
-- card_revoke.php DELETEs the row outright after stamping audit_log with the
-- snapshot, since SQLite cannot keep two rows with same user_id under UNIQUE.
-- The revoked_* columns above are vestigial for the case where we ever lift
-- the UNIQUE constraint; today they are unused but harmless.

-- --- One-shot tokens: password reset + email verify + lead activation ------
CREATE TABLE one_shot_tokens (
  id            TEXT PRIMARY KEY,
  kind          TEXT NOT NULL CHECK (kind IN ('password_reset','email_verify','lead_activate')),
  selector      TEXT NOT NULL UNIQUE,    -- public half of the token (lookup key)
  verifier_hash TEXT NOT NULL,           -- bcrypt(secret half) — never stored in plaintext
  user_id       TEXT REFERENCES users(id) ON DELETE CASCADE,    -- bound user (or NULL for lead_activate before convert)
  lead_id       TEXT REFERENCES users(id) ON DELETE CASCADE,    -- bound lead (lead_activate only)
  payload_json  TEXT,                    -- e.g. { new_email } for email-change verify
  expires_at    TEXT NOT NULL,
  used_at       TEXT,
  created_at    TEXT NOT NULL,
  created_by_admin TEXT REFERENCES admins(id) ON DELETE SET NULL  -- non-null only for admin-initiated tokens
);
CREATE INDEX idx_ost_kind_user ON one_shot_tokens(kind, user_id);
CREATE INDEX idx_ost_kind_lead ON one_shot_tokens(kind, lead_id);
CREATE INDEX idx_ost_expires   ON one_shot_tokens(expires_at);

-- --- Admin notifications feed (queue events) -------------------------------
-- Per-admin row OR per-office/team row? We store one row per visibility
-- target so a single event can fan out to multiple admins (e.g. a withdrawal
-- request goes to every SA + the OM for that office). A per-row read_at
-- means each admin has their own read state.
CREATE TABLE admin_notifications (
  id           TEXT PRIMARY KEY,
  admin_id     TEXT NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
  kind         TEXT NOT NULL,            -- 'withdrawal_request','card_apply','kyc_submitted','client_message',...
  title        TEXT NOT NULL,
  body         TEXT,
  link_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  link_kind    TEXT,                     -- 'user'|'withdrawal'|'kyc'|'card_apply'|'message'
  link_id      TEXT,                     -- e.g. withdrawal id, card_apply notification id
  read_at      TEXT,
  created_at   TEXT NOT NULL
);
CREATE INDEX idx_an_admin_time ON admin_notifications(admin_id, created_at DESC);
CREATE INDEX idx_an_admin_unread ON admin_notifications(admin_id, read_at);

-- --- Rate-limit buckets (sliding window per (key, route)) ------------------
-- Keys are typically `ip:1.2.3.4` or `user:U123`. Routes are slugs like
-- `client.login`, `client.kyc_submit`. Each row is one hit; the middleware
-- counts rows newer than (now - window) and refuses if over the cap.
CREATE TABLE rate_limit_hits (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  bucket_key  TEXT NOT NULL,
  route_slug  TEXT NOT NULL,
  hit_at      TEXT NOT NULL
);
CREATE INDEX idx_rlh_bucket ON rate_limit_hits(bucket_key, route_slug, hit_at);

-- --- Audit-export bookmark (so the cron exports only new rows each run) ---
CREATE TABLE audit_export_state (
  id              INTEGER PRIMARY KEY CHECK (id = 1),  -- single row
  last_exported_at TEXT,
  last_run_at      TEXT
);
INSERT INTO audit_export_state (id, last_exported_at, last_run_at) VALUES (1, NULL, NULL);

INSERT INTO schema_migrations (version, applied_at)
VALUES (7, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'));
