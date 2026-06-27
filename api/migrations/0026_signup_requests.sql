-- Client signup approval queue (superadmin review + email verification code)
PRAGMA foreign_keys = ON;

CREATE TABLE signup_requests (
  id                      TEXT PRIMARY KEY,
  name                    TEXT NOT NULL,
  email                   TEXT NOT NULL,
  password_hash           TEXT NOT NULL,
  phone                   TEXT,
  country                 TEXT,
  status                  TEXT NOT NULL DEFAULT 'pending',
  rejection_code          TEXT,
  rejection_message       TEXT,
  verification_code_hash  TEXT,
  user_id                 TEXT REFERENCES users(id) ON DELETE SET NULL,
  reviewed_by             TEXT REFERENCES admins(id) ON DELETE SET NULL,
  reviewed_at             TEXT,
  created_at              TEXT NOT NULL,
  updated_at              TEXT NOT NULL
);

CREATE INDEX idx_signup_email ON signup_requests(email);
CREATE INDEX idx_signup_status ON signup_requests(status, created_at DESC);

INSERT INTO schema_migrations (version, applied_at)
VALUES (26, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'));
