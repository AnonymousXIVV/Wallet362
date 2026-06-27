-- ===========================================================================
-- Chain-IQ — Crypto deposit address book (migration 0012)
--
-- Replaces the localStorage-only `globalAddressData` / `clientAddressData`
-- arrays in the admin SPA with a real, server-side source of truth that
-- both the admin UI and the user-facing deposit modal read from.
--
--   scope='global'  → asset-level address pool available to every client
--   scope='client'  → addresses dedicated to one specific client
--
-- The user-facing /api/client/crypto/addresses?asset=XYZ endpoint prefers
-- client-specific Active rows for the calling user; if none exist, it falls
-- back to global Active rows for that asset.
-- ===========================================================================

CREATE TABLE crypto_addresses (
  id             TEXT PRIMARY KEY,                       -- ULID
  scope          TEXT NOT NULL CHECK (scope IN ('global','client')),
  asset          TEXT NOT NULL,                          -- ticker, e.g. 'BTC'
  asset_name     TEXT,                                   -- optional display name, e.g. 'Bitcoin'
  user_id        TEXT REFERENCES users(id) ON DELETE SET NULL,
  client_email   TEXT,                                   -- snapshot for fast lookup; NULL for global
  addresses_json TEXT NOT NULL,                          -- JSON array of address strings (1..3)
  status         TEXT NOT NULL DEFAULT 'Active'
                 CHECK (status IN ('Active','Deprecated','Blacklisted')),
  created_by     TEXT REFERENCES admins(id) ON DELETE SET NULL,
  created_at     TEXT NOT NULL,
  updated_at     TEXT NOT NULL
);

CREATE INDEX idx_crypto_addr_scope_asset ON crypto_addresses(scope, asset, status);
CREATE INDEX idx_crypto_addr_client      ON crypto_addresses(client_email, asset, status);
CREATE INDEX idx_crypto_addr_user        ON crypto_addresses(user_id, asset, status);

INSERT INTO schema_migrations (version, applied_at)
VALUES (12, strftime('%Y-%m-%dT%H:%M:%fZ','now'));
