-- ===========================================================================
-- Chain-IQ — Migration 0002: deposit requests + client notify support
-- ===========================================================================

PRAGMA foreign_keys = ON;

-- ---------------------------------------------------------------------------
-- Client-initiated deposit requests
-- Stores the user's declaration that they have sent funds to a crypto address.
-- Admin approves (credits balance + creates Completed tx) or rejects.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS deposit_requests (
  id               TEXT    PRIMARY KEY,
  user_id          TEXT    NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  asset            TEXT    NOT NULL,
  amount_display   REAL    NOT NULL,
  address          TEXT    NOT NULL,
  network          TEXT,
  status           TEXT    NOT NULL DEFAULT 'Pending'
                   CHECK (status IN ('Pending','Approved','Rejected','Cancelled')),
  tx_id            TEXT    REFERENCES transactions(id) ON DELETE SET NULL,
  rejection_reason TEXT,
  rejection_code   TEXT,
  decided_by       TEXT    REFERENCES admins(id) ON DELETE SET NULL,
  decided_at       TEXT,
  created_at       TEXT    NOT NULL,
  updated_at       TEXT    NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_deposit_req_user   ON deposit_requests(user_id);
CREATE INDEX IF NOT EXISTS idx_deposit_req_status ON deposit_requests(status, created_at DESC);

INSERT INTO schema_migrations (version, applied_at)
VALUES (24, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'));
