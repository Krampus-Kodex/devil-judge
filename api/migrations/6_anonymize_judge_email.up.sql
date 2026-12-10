UPDATE app_users
SET email = 'devil.judge@hotmail.com',
    display_name = 'JUDGE',
    username = 'JUDGE'
WHERE role = 'super_admin' OR LOWER(email) LIKE '%eignermario%';
