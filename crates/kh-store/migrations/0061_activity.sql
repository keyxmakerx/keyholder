-- What the AIs' accounts did, as each machine summed it up (decision 0005). The full record stays on the machine.

CREATE TABLE activity_batches (
    host_id        TEXT NOT NULL REFERENCES hosts (id),
    number         INTEGER NOT NULL CHECK (number >= 1),
    received_at    INTEGER NOT NULL,
    from_at        INTEGER NOT NULL,
    to_at          INTEGER NOT NULL CHECK (to_at >= from_at),
    -- How many starts of a program it lists, and how many more there were.
    starts         INTEGER NOT NULL CHECK (starts >= 0),
    more           INTEGER NOT NULL CHECK (more >= 0),
    -- Over the batch as it was received, and over the machine's full record for it.
    sha256         BLOB NOT NULL CHECK (length(sha256) = 32),
    record_sha256  BLOB NOT NULL CHECK (length(record_sha256) = 32),
    PRIMARY KEY (host_id, number)
) STRICT;

CREATE TRIGGER activity_batches_in_order BEFORE INSERT ON activity_batches
WHEN NEW.number IS NOT 1 + (SELECT coalesce(max(number), 0) FROM activity_batches WHERE host_id = NEW.host_id)
BEGIN SELECT RAISE(ABORT, 'batches are numbered without gaps'); END;
CREATE TRIGGER activity_batches_no_update BEFORE UPDATE ON activity_batches
BEGIN SELECT RAISE(ABORT, 'a batch cannot change'); END;
CREATE TRIGGER activity_batches_no_delete BEFORE DELETE ON activity_batches
BEGIN SELECT RAISE(ABORT, 'batches are never deleted'); END;

CREATE TABLE activity_programs (
    id           INTEGER PRIMARY KEY NOT NULL,
    host_id      TEXT NOT NULL,
    batch        INTEGER NOT NULL,
    at           INTEGER NOT NULL,
    times        INTEGER NOT NULL CHECK (times >= 1),
    account      TEXT NOT NULL CHECK (length(account) BETWEEN 1 AND 64),
    -- Whose account it was by the policy when this came, if anyone's.
    identity_id  TEXT REFERENCES identities (id),
    program      TEXT NOT NULL CHECK (length(program) <= 300),
    -- The arguments, without what looked like a secret to the machine.
    line         TEXT NOT NULL CHECK (length(line) <= 1000),
    cut          INTEGER NOT NULL CHECK (cut IN (0, 1)),
    as_root      INTEGER NOT NULL CHECK (as_root IN (0, 1)),
    ring         INTEGER NOT NULL CHECK (ring IN (0, 1)),
    -- When it may be removed. The batch and its event stay.
    until        INTEGER NOT NULL,
    FOREIGN KEY (host_id, batch) REFERENCES activity_batches (host_id, number)
) STRICT;

CREATE INDEX activity_programs_by_identity ON activity_programs (identity_id, at);
CREATE INDEX activity_programs_until ON activity_programs (until);

CREATE TRIGGER activity_programs_no_update BEFORE UPDATE ON activity_programs
BEGIN SELECT RAISE(ABORT, 'what was recorded cannot change'); END;
CREATE TRIGGER activity_programs_kept BEFORE DELETE ON activity_programs
WHEN OLD.until > unixepoch() * 1000
BEGIN SELECT RAISE(ABORT, 'what was recorded is kept for 90 days'); END;
