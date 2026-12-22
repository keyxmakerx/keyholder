-- What was done with files in lent folders, as each machine summed it up (decision 0005). What the files held stays on
-- the machine.

ALTER TABLE activity_batches ADD COLUMN file_uses INTEGER NOT NULL DEFAULT 0 CHECK (file_uses >= 0);
ALTER TABLE activity_batches ADD COLUMN more_files INTEGER NOT NULL DEFAULT 0 CHECK (more_files >= 0);

CREATE TABLE activity_files (
    id           INTEGER PRIMARY KEY NOT NULL,
    host_id      TEXT NOT NULL,
    batch        INTEGER NOT NULL,
    at           INTEGER NOT NULL,
    times        INTEGER NOT NULL CHECK (times >= 1),
    -- The loan, as the machine names it.
    loan_id      TEXT NOT NULL CHECK (length(loan_id) = 28),
    -- Whose loan it was, if Keyholder knows such a loan on that machine.
    identity_id  TEXT REFERENCES identities (id),
    -- NULL if no record says who did it. Then it may have been someone else.
    account      TEXT CHECK (account IS NULL OR length(account) BETWEEN 1 AND 64),
    action       TEXT NOT NULL CHECK (action IN
                     ('read', 'created', 'written', 'renamed', 'deleted', 'rights', 'unchecked')),
    path         TEXT NOT NULL CHECK (length(path) <= 500),
    new_path     TEXT CHECK (new_path IS NULL OR length(new_path) <= 500),
    program      TEXT NOT NULL CHECK (length(program) <= 300),
    size         INTEGER CHECK (size IS NULL OR size >= 0),
    cut          INTEGER NOT NULL CHECK (cut IN (0, 1)),
    as_root      INTEGER NOT NULL CHECK (as_root IN (0, 1)),
    -- When it may be removed. The batch and its event stay.
    until        INTEGER NOT NULL,
    CHECK ((action = 'renamed') = (new_path IS NOT NULL)),
    FOREIGN KEY (host_id, batch) REFERENCES activity_batches (host_id, number)
) STRICT;

CREATE INDEX activity_files_by_identity ON activity_files (identity_id, at);
CREATE INDEX activity_files_until ON activity_files (until);

CREATE TRIGGER activity_files_no_update BEFORE UPDATE ON activity_files
BEGIN SELECT RAISE(ABORT, 'what was recorded cannot change'); END;
CREATE TRIGGER activity_files_kept BEFORE DELETE ON activity_files
WHEN OLD.until > unixepoch() * 1000
BEGIN SELECT RAISE(ABORT, 'what was recorded is kept for 90 days'); END;
