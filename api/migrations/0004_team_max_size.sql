-- ===========================================================================
-- Chain-IQ — Add max_size to teams (migration 0004)
--
-- The CRM panels enforce a per-team agent cap. Until now this lived only in
-- the React mock data; promoting it to a column lets the backend reject
-- agent creation that would overflow the team.
-- ===========================================================================

ALTER TABLE teams ADD COLUMN max_size INTEGER NOT NULL DEFAULT 10;

INSERT INTO schema_migrations (version, applied_at)
VALUES (4, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'));
