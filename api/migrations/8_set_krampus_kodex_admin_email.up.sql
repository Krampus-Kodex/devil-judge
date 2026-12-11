UPDATE app_users
SET email = 'krampus-kodex@hotmail.com'
WHERE role = 'super_admin' OR email IN ('devil.judge@hotmail.com', 'eignermario1982@hotmail.com');
