-- Tries to open a file that were refused (decision 0005). NULL if it worked. 'left_out' is a file that the loan left
-- out, such as one that looks like a secret.
ALTER TABLE activity_files ADD COLUMN refused TEXT CHECK (refused IS NULL OR refused IN ('no_access', 'left_out'));
