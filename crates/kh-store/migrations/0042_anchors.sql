-- The event log's outside copy (`keyholder anchor-log` on another machine): how far it goes, and
-- what a comparison with it found. Lending halts while a finding waits for a person.
CREATE TABLE anchor_state (
    id             INTEGER PRIMARY KEY NOT NULL CHECK (id = 1),
    -- The run of anchors being sent. A person who accepts that this log and the outside copy
    -- differ, as after restoring a backup, starts the next run: the outside copy keeps the old
    -- one, and stops holding this log to its anchors after event from_seq.
    epoch          INTEGER NOT NULL DEFAULT 0 CHECK (epoch >= 0),
    from_seq       INTEGER NOT NULL DEFAULT 0 CHECK (from_seq >= 0),
    -- The newest anchor of this run that the outside copy confirmed.
    confirmed_seq  INTEGER CHECK (confirmed_seq IS NULL OR confirmed_seq >= 1),
    confirmed_at   INTEGER,
    -- Why the outside copy can't be reached now, and since when.
    problem        TEXT CHECK (problem IS NULL OR length(problem) BETWEEN 1 AND 300),
    problem_since  INTEGER,
    -- What did not match, and what accepting it would mean.
    halted_at      INTEGER,
    finding        TEXT CHECK (finding IS NULL OR length(finding) BETWEEN 1 AND 500),
    next_epoch     INTEGER,
    next_from      INTEGER,
    CHECK ((confirmed_seq IS NULL) = (confirmed_at IS NULL)),
    CHECK ((problem IS NULL) = (problem_since IS NULL)),
    CHECK ((halted_at IS NULL) = (finding IS NULL)),
    CHECK ((halted_at IS NULL) = (next_epoch IS NULL)),
    CHECK ((halted_at IS NULL) = (next_from IS NULL))
) STRICT;

INSERT INTO anchor_state (id) VALUES (1);

CREATE TRIGGER anchor_state_no_delete BEFORE DELETE ON anchor_state
BEGIN SELECT RAISE(ABORT, 'the anchor state is never deleted'); END;
