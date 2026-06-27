-- ===========================================================================
-- Chain-IQ — Initial schema (migration 0001)
-- See ARCHITECTURE.md §8 for rationale.
-- ===========================================================================

PRAGMA foreign_keys = ON;

-- Schema version tracking (used by GET /api/health)
CREATE TABLE IF NOT EXISTS schema_migrations (
  version    INTEGER PRIMARY KEY,
  applied_at TEXT    NOT NULL
);

-- ---------------------------------------------------------------------------
-- Group 1 — Org structure
-- ---------------------------------------------------------------------------

CREATE TABLE offices (
  id         TEXT PRIMARY KEY,
  name       TEXT NOT NULL UNIQUE,
  created_at TEXT NOT NULL
);

CREATE TABLE teams (
  id         TEXT PRIMARY KEY,
  office_id  TEXT NOT NULL REFERENCES offices(id) ON DELETE CASCADE,
  name       TEXT NOT NULL,
  created_at TEXT NOT NULL,
  UNIQUE (office_id, name)
);

CREATE TABLE admins (
  id            TEXT PRIMARY KEY,
  name          TEXT NOT NULL,
  email         TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  role          TEXT NOT NULL CHECK (role IN ('Super Admin','Office Manager','Team Leader','Agent')),
  office_id     TEXT REFERENCES offices(id) ON DELETE SET NULL,
  team_id       TEXT REFERENCES teams(id)   ON DELETE SET NULL,
  status        TEXT NOT NULL DEFAULT 'Active' CHECK (status IN ('Active','Suspended','Disabled')),
  last_login_at TEXT,
  created_at    TEXT NOT NULL
);
CREATE INDEX idx_admins_office ON admins(office_id);
CREATE INDEX idx_admins_team   ON admins(team_id);
CREATE INDEX idx_admins_role   ON admins(role);

-- ---------------------------------------------------------------------------
-- Group 2 — The client
-- ---------------------------------------------------------------------------

CREATE TABLE users (
  id            TEXT PRIMARY KEY,
  name          TEXT NOT NULL,
  email         TEXT NOT NULL UNIQUE,
  phone         TEXT,
  country       TEXT,
  password_hash TEXT,
  kyc_status    TEXT NOT NULL DEFAULT 'Not Submitted'
                CHECK (kyc_status IN ('Not Submitted','Under Review','Failed','Approved')),
  status        TEXT NOT NULL DEFAULT 'Active'
                CHECK (status IN ('Active','Suspended','Blocked')),
  agent_id      TEXT REFERENCES admins(id) ON DELETE SET NULL,
  created_at    TEXT NOT NULL,
  updated_at    TEXT NOT NULL
);
CREATE INDEX idx_users_agent ON users(agent_id);
CREATE INDEX idx_users_kyc   ON users(kyc_status);

CREATE TABLE balances (
  user_id       TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  fiat_minor    INTEGER NOT NULL DEFAULT 0,
  fiat_currency TEXT    NOT NULL DEFAULT 'USD',
  btc_sat       INTEGER NOT NULL DEFAULT 0,
  eth_wei_e9    INTEGER NOT NULL DEFAULT 0,
  usdt_minor    INTEGER NOT NULL DEFAULT 0,
  card_minor    INTEGER NOT NULL DEFAULT 0,
  updated_at    TEXT NOT NULL
);

-- ---------------------------------------------------------------------------
-- Group 3 — The financial product
-- ---------------------------------------------------------------------------

CREATE TABLE cards (
  id        TEXT PRIMARY KEY,
  user_id   TEXT NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
  type      TEXT NOT NULL CHECK (type IN ('Premium','Gold','Platinum')),
  pin_hash  TEXT NOT NULL,
  status    TEXT NOT NULL DEFAULT 'Active' CHECK (status IN ('Active','Frozen','Blocked')),
  issued_by TEXT NOT NULL REFERENCES admins(id),
  issued_at TEXT NOT NULL
);

CREATE TABLE transactions (
  id           TEXT PRIMARY KEY,
  user_id      TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  type         TEXT NOT NULL,
  asset        TEXT NOT NULL,
  amount_minor INTEGER NOT NULL,
  description  TEXT,
  status       TEXT NOT NULL DEFAULT 'Completed'
               CHECK (status IN ('Pending','Completed','Failed','Reversed')),
  created_by   TEXT REFERENCES admins(id),
  created_at   TEXT NOT NULL
);
CREATE INDEX idx_tx_user_time ON transactions(user_id, created_at DESC);

-- ---------------------------------------------------------------------------
-- Group 4 — Compliance & ops
-- ---------------------------------------------------------------------------

CREATE TABLE kyc_documents (
  id           TEXT PRIMARY KEY,
  user_id      TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  kind         TEXT NOT NULL CHECK (kind IN ('ID_FRONT','ID_BACK','SELFIE','POA')),
  storage_path TEXT NOT NULL,
  uploaded_at  TEXT NOT NULL,
  reviewed_by  TEXT REFERENCES admins(id),
  reviewed_at  TEXT,
  decision     TEXT CHECK (decision IN ('Approved','Failed'))
);
CREATE INDEX idx_kyc_user ON kyc_documents(user_id);

CREATE TABLE messages (
  id         TEXT PRIMARY KEY,
  user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  agent_id   TEXT REFERENCES admins(id),
  sender     TEXT NOT NULL CHECK (sender IN ('client','agent')),
  body       TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE INDEX idx_msg_user_time ON messages(user_id, created_at);

CREATE TABLE audit_log (
  id              TEXT PRIMARY KEY,
  actor_admin_id  TEXT REFERENCES admins(id),
  actor_role      TEXT,
  target_user_id  TEXT,
  target_admin_id TEXT,
  action          TEXT NOT NULL,
  before_json     TEXT,
  after_json      TEXT,
  ip              TEXT,
  user_agent      TEXT,
  created_at      TEXT NOT NULL
);
CREATE INDEX idx_audit_time   ON audit_log(created_at DESC);
CREATE INDEX idx_audit_actor  ON audit_log(actor_admin_id);
CREATE INDEX idx_audit_target ON audit_log(target_user_id);

-- ---------------------------------------------------------------------------
-- Mark this migration as applied
-- ---------------------------------------------------------------------------
INSERT INTO schema_migrations (version, applied_at)
VALUES (1, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'));
