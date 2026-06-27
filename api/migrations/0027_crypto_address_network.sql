-- ===========================================================================
-- Chain-IQ — Add network column to crypto_addresses (migration 0027)
--
-- Each wallet address entry now carries the blockchain network it belongs to
-- (e.g. "Tron (TRC-20)", "Ethereum (ERC-20)"). This is displayed to clients
-- on the deposit screen so they know exactly which network to send funds on.
-- ===========================================================================

ALTER TABLE crypto_addresses ADD COLUMN network TEXT;

INSERT INTO schema_migrations (version, applied_at)
VALUES (27, strftime('%Y-%m-%dT%H:%M:%fZ','now'));
