-- Melhorias do CRM/Kanban (aditivo; o código funciona sem esta migração,
-- apenas sem persistir valor/comissão/motivo detalhado/primeiro contato).
ALTER TABLE leads ADD COLUMN estimated_value REAL NOT NULL DEFAULT 0;
ALTER TABLE leads ADD COLUMN commission_value REAL NOT NULL DEFAULT 0;
ALTER TABLE leads ADD COLUMN loss_reason TEXT NOT NULL DEFAULT '';
ALTER TABLE leads ADD COLUMN first_contact_at TEXT;

CREATE TABLE IF NOT EXISTS lead_events (
  id TEXT PRIMARY KEY,
  lead_id TEXT NOT NULL,
  type TEXT NOT NULL,
  detail TEXT NOT NULL DEFAULT '',
  actor_name TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_lead_events_lead ON lead_events(lead_id, created_at);
