-- 0009_trades_enabled.sql
-- Per-client toggle for the wallet's Trades page. When 0, the user's
-- sidebar hides the Trades menu entry and /dashboard/trades redirects
-- away. Default 1 keeps backward compatibility for every existing row.

ALTER TABLE users ADD COLUMN trades_enabled INTEGER NOT NULL DEFAULT 1;
