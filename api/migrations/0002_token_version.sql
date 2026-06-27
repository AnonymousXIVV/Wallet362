-- ===========================================================================
-- Chain-IQ — migration 0002: per-user token version (server-side revocation)
-- ===========================================================================
--
-- Adds an opaque counter to `users` that we embed in every issued client JWT
-- as the `tv` claim. AuthGuard::requireClient() refuses any token whose `tv`
-- does not match the current row, so incrementing this column instantly
-- invalidates every outstanding session for that user — the mechanism behind
-- POST /api/client/logout-everywhere.
--
-- New columns must be NOT NULL with a literal default in SQLite, hence `0`.
-- All existing users start at 0; any JWT issued before this migration is
-- treated as `tv = 0` for compatibility, so they remain valid until the
-- first time the user clicks "Sign out everywhere" (or until they expire).
-- ===========================================================================

ALTER TABLE users ADD COLUMN token_version INTEGER NOT NULL DEFAULT 0;

INSERT INTO schema_migrations (version, applied_at)
VALUES (2, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'));
