-- Whether this database is the newest one. Keyholder notes the head of its event log in the vault, and compares the two
-- at each start and before each new note. An older copy put back is behind that note: nothing is lent and nobody can
-- approve until `keyholder restored` is run.
CREATE TABLE store_state (
    id             INTEGER PRIMARY KEY NOT NULL CHECK (id = 1),
    -- The run of notes. `keyholder restored` starts the next one, so the notes before it no longer count.
    epoch          INTEGER NOT NULL DEFAULT 0 CHECK (epoch >= 0),
    -- Set at each start, until the vault's note was compared.
    waiting_since  INTEGER,
    -- When this database first left a note.
    noted_at       INTEGER,
    -- What did not match, and what the vault's note said.
    behind_at      INTEGER,
    finding        TEXT CHECK (finding IS NULL OR length(finding) BETWEEN 1 AND 500),
    vault_epoch    INTEGER CHECK (vault_epoch IS NULL OR vault_epoch >= 0),
    -- The recovery code that was valid at that note. NULL if there was none.
    vault_code     TEXT CHECK (vault_code IS NULL OR length(vault_code) BETWEEN 1 AND 64),
    CHECK ((behind_at IS NULL) = (finding IS NULL)),
    CHECK ((behind_at IS NULL) = (vault_epoch IS NULL)),
    CHECK (behind_at IS NOT NULL OR vault_code IS NULL)
) STRICT;

INSERT INTO store_state (id) VALUES (1);

CREATE TRIGGER store_state_no_delete BEFORE DELETE ON store_state
BEGIN SELECT RAISE(ABORT, 'the state of the database is never deleted'); END;
