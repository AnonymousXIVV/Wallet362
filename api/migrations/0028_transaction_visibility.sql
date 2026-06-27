-- Migration 0028: add hidden flag and manual display_order to transactions
--
-- hidden        INTEGER DEFAULT 0  -- 1 = hidden from the client's history view
-- display_order INTEGER DEFAULT NULL -- when set, controls client-visible sort order

ALTER TABLE transactions ADD COLUMN hidden        INTEGER NOT NULL DEFAULT 0;
ALTER TABLE transactions ADD COLUMN display_order INTEGER;
