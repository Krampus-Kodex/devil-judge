ALTER TABLE app_users
  ADD COLUMN IF NOT EXISTS member_function TEXT NOT NULL DEFAULT '';

ALTER TABLE krampus_groups
  ADD COLUMN IF NOT EXISTS current_year_group_photo_url TEXT NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS current_year_photo_year INTEGER NOT NULL DEFAULT 2026;

ALTER TABLE krampus_runs
  ADD COLUMN IF NOT EXISTS event_category TEXT NOT NULL DEFAULT 'krampuslauf';

CREATE TABLE IF NOT EXISTS craft_vendors (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  category TEXT NOT NULL,
  country TEXT NOT NULL DEFAULT 'Österreich',
  city TEXT NOT NULL,
  federal_state TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  website_or_contact TEXT NOT NULL DEFAULT '',
  photo_url TEXT NOT NULL DEFAULT '',
  owner_user_id TEXT NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
