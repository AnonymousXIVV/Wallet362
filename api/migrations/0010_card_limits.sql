-- ---------------------------------------------------------------------------
-- 0010 — Per-card spending limits
--
-- Stores customer-configurable limits as a single JSON blob on the cards row.
-- Six independent caps are tracked: daily, monthly, single-transaction, ATM,
-- online, and international.  All amounts are USD whole dollars (the UI works
-- in dollars; we don't need cent precision for soft policy caps).
--
-- A JSON column keeps the schema flexible: adding or renaming a limit later
-- only touches application code, not the table.  NULL means "use defaults"
-- which the UI/API layers translate into the platform's standard tier caps.
-- ---------------------------------------------------------------------------

ALTER TABLE cards ADD COLUMN limits_json TEXT;
