CREATE TABLE IF NOT EXISTS run_roster_entries (
  id TEXT PRIMARY KEY,
  run_id TEXT NOT NULL REFERENCES krampus_runs(id) ON DELETE CASCADE,
  group_id TEXT NOT NULL REFERENCES krampus_groups(id) ON DELETE CASCADE,
  position_no INTEGER NOT NULL,
  member_name TEXT NOT NULL,
  run_role TEXT NOT NULL DEFAULT 'Krampus',
  is_under_18 BOOLEAN NOT NULL DEFAULT FALSE,
  assigned_bib_number TEXT NOT NULL DEFAULT '',
  group_start_number TEXT NOT NULL DEFAULT '',
  contact_phone TEXT NOT NULL DEFAULT '',
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
