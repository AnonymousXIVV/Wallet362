-- ===========================================================================
-- Chain-IQ — Add 'Processing' withdrawal status (migration 0037)
--
-- SQLite cannot ALTER a CHECK constraint, so we rebuild the withdrawals
-- table using the standard rename pattern.
-- ===========================================================================

PRAGMA foreign_keys = OFF;

CREATE TABLE withdrawals_new (
  id              TEXT PRIMARY KEY,
  user_id         TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  asset           TEXT NOT NULL CHECK (asset IN ('USD','BTC','ETH','USDT','CARD')),
  amount_minor    INTEGER NOT NULL CHECK (amount_minor > 0),
  destination     TEXT NOT NULL,
  network         TEXT,
  note            TEXT,
  status          TEXT NOT NULL DEFAULT 'Pending'
                  CHECK (status IN ('Pending','Processing','Approved','Rejected','Cancelled')),
  hold_tx_id      TEXT REFERENCES transactions(id) ON DELETE SET NULL,
  decision_note   TEXT,
  decided_by      TEXT REFERENCES admins(id) ON DELETE SET NULL,
  decided_at      TEXT,
  created_at      TEXT NOT NULL,
  updated_at      TEXT NOT NULL
);

INSERT INTO withdrawals_new
  SELECT id, user_id, asset, amount_minor, destination, network, note,
         status, hold_tx_id, decision_note, decided_by, decided_at,
         created_at, updated_at
    FROM withdrawals;

DROP TABLE withdrawals;

ALTER TABLE withdrawals_new RENAME TO withdrawals;

CREATE INDEX idx_withdrawals_user_time ON withdrawals(user_id, created_at DESC);
CREATE INDEX idx_withdrawals_status    ON withdrawals(status);

PRAGMA foreign_keys = ON;

INSERT INTO schema_migrations (version, applied_at)
VALUES (37, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'));
