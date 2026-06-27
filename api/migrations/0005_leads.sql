-- ===========================================================================
-- Chain-IQ — Leads CRM (migration 0005)
--
-- Three tables back the entire Lead Management surface:
--   leads                 — the core sales-prospect row (one per lead)
--   lead_comments         — append-only comment thread on a lead
--   lead_status_history   — append-only audit trail of stage changes
--
-- Soft-delete on leads via deleted_at (NULL = live, ISO timestamp = in bin).
-- Partial indexes on assignment columns skip soft-deleted rows so the live
-- queries (which dominate traffic) stay narrow.
--
-- Note on assignment columns:
--   assigned_office_id / assigned_team_id / assigned_agent_id are independent
--   nullable FKs — a lead can sit at office level only (team and agent NULL),
--   team level (agent NULL), or agent level. The hierarchy is enforced in
--   PHP at write time (assigning to an agent auto-fills team + office) so
--   the read-side queries can rely on the columns being internally consistent.
-- ===========================================================================

PRAGMA foreign_keys = ON;

CREATE TABLE leads (
  id                  TEXT PRIMARY KEY,
  first_name          TEXT NOT NULL,
  last_name           TEXT NOT NULL,
  email               TEXT NOT NULL,
  phone               TEXT,
  country             TEXT,
  country_code        TEXT,
  stage               TEXT NOT NULL DEFAULT 'New',
  funnel              TEXT,
  affiliate           TEXT,
  client_password     TEXT,                                                       -- plain; used by impersonation flow (matches existing UI semantic)
  assigned_office_id  TEXT REFERENCES offices(id) ON DELETE SET NULL,
  assigned_team_id    TEXT REFERENCES teams(id)   ON DELETE SET NULL,
  assigned_agent_id   TEXT REFERENCES admins(id)  ON DELETE SET NULL,
  assigned_by         TEXT,                                                       -- free-text: name of admin who last assigned (audit-style)
  last_comment_date   TEXT,
  registered_date     TEXT,
  deleted_at          TEXT,                                                       -- NULL = live; ISO ts = in recycle bin
  deleted_by          TEXT REFERENCES admins(id) ON DELETE SET NULL,
  created_at          TEXT NOT NULL,
  updated_at          TEXT NOT NULL
);

-- Live-row indexes (partial: skip soft-deleted) — these back the most common
-- list filters (by office / team / agent / stage). The full-table index on
-- email exists so import-dedup checks are O(log n) without requiring uniqueness.
CREATE INDEX idx_leads_office_live  ON leads(assigned_office_id) WHERE deleted_at IS NULL;
CREATE INDEX idx_leads_team_live    ON leads(assigned_team_id)   WHERE deleted_at IS NULL;
CREATE INDEX idx_leads_agent_live   ON leads(assigned_agent_id)  WHERE deleted_at IS NULL;
CREATE INDEX idx_leads_stage_live   ON leads(stage)              WHERE deleted_at IS NULL;
CREATE INDEX idx_leads_email        ON leads(email);
CREATE INDEX idx_leads_created_live ON leads(created_at DESC)    WHERE deleted_at IS NULL;
CREATE INDEX idx_leads_deleted      ON leads(deleted_at)         WHERE deleted_at IS NOT NULL;

-- ---------------------------------------------------------------------------
-- Comments — append-only. Edits/deletes intentionally not supported here;
-- the lead profile in the CRM shows the running history.
-- ---------------------------------------------------------------------------
CREATE TABLE lead_comments (
  id           TEXT PRIMARY KEY,
  lead_id      TEXT NOT NULL REFERENCES leads(id) ON DELETE CASCADE,
  text         TEXT NOT NULL,
  by_admin_id  TEXT REFERENCES admins(id) ON DELETE SET NULL,
  by_name      TEXT NOT NULL,                                  -- snapshot at write time so a renamed/deleted admin still attributes correctly
  created_at   TEXT NOT NULL
);
CREATE INDEX idx_lead_comments_lead ON lead_comments(lead_id, created_at DESC);

-- ---------------------------------------------------------------------------
-- Status history — append-only ledger of stage transitions. Written by the
-- update endpoint whenever stage actually changes.
-- ---------------------------------------------------------------------------
CREATE TABLE lead_status_history (
  id           TEXT PRIMARY KEY,
  lead_id      TEXT NOT NULL REFERENCES leads(id) ON DELETE CASCADE,
  from_stage   TEXT,                                           -- NULL on the first row (lead created at stage X)
  to_stage     TEXT NOT NULL,
  by_admin_id  TEXT REFERENCES admins(id) ON DELETE SET NULL,
  by_name      TEXT NOT NULL,
  created_at   TEXT NOT NULL
);
CREATE INDEX idx_lead_status_lead ON lead_status_history(lead_id, created_at DESC);

INSERT INTO schema_migrations (version, applied_at)
VALUES (5, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'));
