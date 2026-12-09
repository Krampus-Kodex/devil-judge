CREATE TABLE IF NOT EXISTS app_users (
  id TEXT PRIMARY KEY,
  email TEXT NOT NULL UNIQUE,
  username TEXT NOT NULL DEFAULT '',
  password_hash TEXT NOT NULL,
  email_verified BOOLEAN NOT NULL DEFAULT TRUE,
  display_name TEXT NOT NULL DEFAULT '',
  role TEXT NOT NULL DEFAULT '',
  birth_date TEXT NOT NULL DEFAULT '',
  group_id TEXT NOT NULL DEFAULT '',
  auto_locked BOOLEAN NOT NULL DEFAULT FALSE,
  auto_lock_reason TEXT NOT NULL DEFAULT '',
  auto_locked_at TEXT NOT NULL DEFAULT '',
  judge_red_star BOOLEAN NOT NULL DEFAULT FALSE,
  judge_red_star_reason TEXT NOT NULL DEFAULT '',
  judge_red_star_at TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS user_sessions (
  token_hash TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
  expires_at TIMESTAMPTZ NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS krampus_groups (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  country TEXT NOT NULL DEFAULT 'Österreich',
  origin_city TEXT NOT NULL,
  origin_district TEXT NOT NULL DEFAULT '',
  federal_state TEXT NOT NULL,
  founded_year INTEGER NOT NULL,
  lat DOUBLE PRECISION NOT NULL,
  lng DOUBLE PRECISION NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  leader_name TEXT NOT NULL,
  logo_url TEXT NOT NULL DEFAULT '',
  banner_url TEXT NOT NULL DEFAULT '',
  owner_user_id TEXT NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
  mod_status TEXT NOT NULL DEFAULT 'clean',
  mod_incident_event TEXT NOT NULL DEFAULT '',
  mod_incident_description TEXT NOT NULL DEFAULT '',
  mod_incident_source TEXT NOT NULL DEFAULT '',
  mod_updated_at TEXT NOT NULL DEFAULT '',
  mod_updated_by TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS group_members (
  id TEXT PRIMARY KEY,
  group_id TEXT NOT NULL REFERENCES krampus_groups(id) ON DELETE CASCADE,
  display_name TEXT NOT NULL,
  club_role TEXT NOT NULL,
  run_role TEXT NOT NULL,
  is_under_18 BOOLEAN NOT NULL DEFAULT FALSE,
  photo_url TEXT NOT NULL DEFAULT '',
  consent_confirmed BOOLEAN NOT NULL DEFAULT TRUE,
  added_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS krampus_runs (
  id TEXT PRIMARY KEY,
  title TEXT NOT NULL,
  date_time TEXT NOT NULL,
  country TEXT NOT NULL DEFAULT 'Österreich',
  city TEXT NOT NULL,
  district TEXT NOT NULL DEFAULT '',
  federal_state TEXT NOT NULL,
  lat DOUBLE PRECISION NOT NULL,
  lng DOUBLE PRECISION NOT NULL,
  street_or_venue TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  organizer_user_id TEXT NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
  organizer_name TEXT NOT NULL,
  organizer_group_id TEXT NOT NULL DEFAULT '',
  organizer_birth_date TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS run_participants (
  run_id TEXT NOT NULL REFERENCES krampus_runs(id) ON DELETE CASCADE,
  group_id TEXT NOT NULL REFERENCES krampus_groups(id) ON DELETE CASCADE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (run_id, group_id)
);

CREATE TABLE IF NOT EXISTS chat_messages (
  id TEXT PRIMARY KEY,
  sender_user_id TEXT NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
  sender_name TEXT NOT NULL,
  sender_role TEXT NOT NULL,
  sender_group_id TEXT NOT NULL DEFAULT '',
  text TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS banned_persons (
  id TEXT PRIMARY KEY,
  full_name TEXT NOT NULL,
  associated_group_name TEXT NOT NULL DEFAULT '',
  photo_url TEXT NOT NULL DEFAULT '',
  incident_event TEXT NOT NULL,
  ban_reason TEXT NOT NULL,
  incident_source TEXT NOT NULL,
  created_by_user_id TEXT NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS incident_reports (
  id TEXT PRIMARY KEY,
  event_name TEXT NOT NULL,
  group_name TEXT NOT NULL,
  description TEXT NOT NULL,
  reporter_source TEXT NOT NULL,
  reporter_user_id TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'open',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
