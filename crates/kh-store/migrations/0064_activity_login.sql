-- The other AI's account that a process carried the login of, while it ran as `account` (decision 0005).
ALTER TABLE activity_programs ADD COLUMN login TEXT CHECK (login IS NULL OR length(login) BETWEEN 1 AND 64);
ALTER TABLE activity_files ADD COLUMN login TEXT CHECK (login IS NULL OR length(login) BETWEEN 1 AND 64);
