-- ===========================================================================
-- Chain-IQ — Phase-2 client features (migration 0006)
--
-- Adds the database surface for the seven feature areas wired up in this pass:
--   1. Client KYC upload                — uses existing kyc_documents table;
--                                         no schema change here.
--   2. Client card application          — uses existing cards table; no schema
--                                         change. The "applied but not yet
--                                         issued" state is represented by the
--                                         absence of a cards row + an audit
--                                         entry of action='client.card_apply'.
--   3. Client ↔ Agent messaging         — adds read_at to existing messages
--                                         table so each side knows what's
--                                         been seen by the other.
--   4. Admin audit-log reader           — uses existing audit_log; no schema
--                                         change.
--   5. Client profile / settings        — uses existing users.{name,phone,
--                                         country,email,password_hash}; no
--                                         schema change.
--   6. Withdrawal request flow          — NEW withdrawals table (separate
--                                         from transactions because a request
--                                         lives across multiple states before
--                                         being either approved (which then
--                                         writes a transactions row) or
--                                         rejected (no transactions row).
--   7. Trade endpoint                   — uses existing transactions table.
--                                         Each trade writes two transaction
--                                         rows (debit source, credit target)
--                                         plus a balances UPDATE in one tx.
-- ===========================================================================

PRAGMA foreign_keys = ON;

-- ---------------------------------------------------------------------------
-- Withdrawals — explicit two-step flow:
--   1. Client requests:  status='Pending', balance is held (debited from the
--      user's available balance via a 'Pending' transactions row of negative
--      amount; on cancel/reject, that pending row is reversed).
--   2. Admin decides:    status flips to 'Approved' or 'Rejected'. On approve,
--      the holding tx flips to 'Completed' and decided_at/decided_by are set.
--      On reject, the holding tx flips to 'Reversed' and the held funds are
--      credited back atomically.
--
-- destination is intentionally free-text (bank account, wallet address, IBAN)
-- because the project ships without a real settlement integration. The admin
-- panel surfaces the string as-is to the human approving the request.
-- ---------------------------------------------------------------------------
CREATE TABLE withdrawals (
  id              TEXT PRIMARY KEY,
  user_id         TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  asset           TEXT NOT NULL CHECK (asset IN ('USD','BTC','ETH','USDT','CARD')),
  amount_minor    INTEGER NOT NULL CHECK (amount_minor > 0),
  destination     TEXT NOT NULL,
  network         TEXT,
  note            TEXT,                                    -- client-supplied note
  status          TEXT NOT NULL DEFAULT 'Pending'
                  CHECK (status IN ('Pending','Approved','Rejected','Cancelled')),
  hold_tx_id      TEXT REFERENCES transactions(id) ON DELETE SET NULL,
  decision_note   TEXT,                                    -- admin's reason on reject / note on approve
  decided_by      TEXT REFERENCES admins(id) ON DELETE SET NULL,
  decided_at      TEXT,
  created_at      TEXT NOT NULL,
  updated_at      TEXT NOT NULL
);
CREATE INDEX idx_withdrawals_user_time ON withdrawals(user_id, created_at DESC);
CREATE INDEX idx_withdrawals_status    ON withdrawals(status);

-- ---------------------------------------------------------------------------
-- messages.read_at — lets each side know what the other has seen.
--
-- Semantics: read_at marks "seen by the *other* side" (a client message gets
-- read_at when the agent reads it; an agent message gets read_at when the
-- client reads it). The read endpoints stamp every counterparty row whose
-- read_at IS NULL in one UPDATE.
-- ---------------------------------------------------------------------------
ALTER TABLE messages ADD COLUMN read_at TEXT;
CREATE INDEX idx_messages_unread ON messages(user_id, sender, read_at);

INSERT INTO schema_migrations (version, applied_at)
VALUES (6, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'));
