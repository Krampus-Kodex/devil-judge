CREATE TABLE IF NOT EXISTS run_ratings (
  id TEXT PRIMARY KEY,
  run_id TEXT NOT NULL,
  rater_user_id TEXT NOT NULL,
  rater_role TEXT NOT NULL,
  target_type TEXT NOT NULL,
  target_id TEXT NOT NULL,
  score_reliability INT NOT NULL DEFAULT 0,
  score_behavior INT NOT NULL DEFAULT 0,
  score_organization INT NOT NULL DEFAULT 0,
  total_points INT NOT NULL DEFAULT 0,
  comment TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (run_id, rater_user_id, target_type, target_id)
);

CREATE TABLE IF NOT EXISTS direct_inquiries (
  id TEXT PRIMARY KEY,
  sender_user_id TEXT NOT NULL DEFAULT '',
  sender_name TEXT NOT NULL,
  sender_contact TEXT NOT NULL,
  target_type TEXT NOT NULL,
  target_id TEXT NOT NULL,
  target_name TEXT NOT NULL,
  message TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
