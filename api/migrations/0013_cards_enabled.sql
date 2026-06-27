-- 0013_cards_enabled.sql
-- Per-client toggle for the wallet's Cards page. When 0, the user's
-- sidebar hides the Cards menu entry, /dashboard/cards redirects away,
-- and the dashboard's right-column "cards" widget is replaced by the
-- Market Pulse widget. Default 1 keeps backward compatibility for every
-- existing row.

ALTER TABLE users ADD COLUMN cards_enabled INTEGER NOT NULL DEFAULT 1;
