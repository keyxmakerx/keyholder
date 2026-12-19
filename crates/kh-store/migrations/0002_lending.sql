-- Lending core tables: the revocation queue, the lending switch, command lines beside
-- uses, and the read-limit window on loans. Owned by kh-lend.

-- Take-backs waiting for the vault. A row is written in the same transaction that ends
-- the loan, and marked done once the vault has revoked the token or no longer knows it.
-- While any row is not done, nothing is lent and nothing is read (spec 4.5).
CREATE TABLE revocations (
    loan_id     TEXT PRIMARY KEY NOT NULL REFERENCES loans (id),
    accessor    TEXT NOT NULL CHECK (length(accessor) BETWEEN 1 AND 128),
    queued_at   INTEGER NOT NULL,
    attempts    INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    last_error  TEXT CHECK (last_error IS NULL OR length(last_error) <= 200),
    done_at     INTEGER,
    CHECK (done_at IS NULL OR done_at >= queued_at)
) STRICT;

CREATE INDEX revocations_pending ON revocations (queued_at) WHERE done_at IS NULL;

-- Only for a loan that has ended, with the loan's own accessor.
CREATE TRIGGER revocations_for_ended_loan BEFORE INSERT ON revocations
WHEN NOT EXISTS (
    SELECT 1 FROM loans l
    WHERE l.id = NEW.loan_id AND l.state = 'ended' AND l.token_accessor = NEW.accessor)
BEGIN SELECT RAISE(ABORT, 'a revocation needs an ended loan and its accessor'); END;

CREATE TRIGGER revocations_fixed BEFORE UPDATE ON revocations
WHEN NEW.loan_id IS NOT OLD.loan_id
  OR NEW.accessor IS NOT OLD.accessor
  OR NEW.queued_at IS NOT OLD.queued_at
  OR OLD.done_at IS NOT NULL
BEGIN SELECT RAISE(ABORT, 'a revocation only records attempts until it is done'); END;

CREATE TRIGGER revocations_no_delete BEFORE DELETE ON revocations
BEGIN SELECT RAISE(ABORT, 'revocations are never deleted'); END;

-- The lending switch: one row. "Shut it all down" sets shut_down_at; only a person
-- reopening clears it. Identities stay paused either way.
CREATE TABLE lending_state (
    id            INTEGER PRIMARY KEY NOT NULL CHECK (id = 1),
    shut_down_at  INTEGER,
    shut_down_by  TEXT CHECK (shut_down_by IS NULL OR length(shut_down_by) <= 40),
    CHECK ((shut_down_at IS NULL) = (shut_down_by IS NULL))
) STRICT;

INSERT INTO lending_state (id) VALUES (1);

CREATE TRIGGER lending_state_no_delete BEFORE DELETE ON lending_state
BEGIN SELECT RAISE(ABORT, 'the lending switch is never deleted'); END;

-- The command line a use was for, redacted (issue 4). The use row in `uses` is the
-- gate and is written before the read; this row is evidence beside it, written once after
-- the read. `full` means the read's value and its encodings were removed as well as the
-- flag and header patterns; `patterns` means the read failed, so no value was known.
-- Nothing is written before the read: a command line can hold the value itself (an agent
-- that read it before), and a row replaced later would leave the first version in the
-- WAL and in freed pages. uses.command_line stays NULL.
CREATE TABLE use_commands (
    use_id          TEXT PRIMARY KEY NOT NULL REFERENCES uses (id),
    command_line    TEXT NOT NULL CHECK (length(command_line) BETWEEN 1 AND 2000),
    -- SHA-256 of the full command as sent, for matching. Never the command itself.
    command_sha256  BLOB NOT NULL CHECK (length(command_sha256) = 32),
    redaction       TEXT NOT NULL CHECK (redaction IN ('patterns', 'full'))
) STRICT;

CREATE TRIGGER use_commands_no_update BEFORE UPDATE ON use_commands
BEGIN SELECT RAISE(ABORT, 'command lines cannot change'); END;

CREATE TRIGGER use_commands_no_delete BEFORE DELETE ON use_commands
BEGIN SELECT RAISE(ABORT, 'command lines are never deleted'); END;

-- Where the hourly read limit counts from. A person letting a paused loan go on moves it
-- to now, so the loan gets a fresh hour.
ALTER TABLE loans ADD COLUMN read_window_from INTEGER;

-- Where the flood brakes count from. Resuming an identity moves it to now, so requests and
-- declines from before the pause do not trip the brakes again at once.
ALTER TABLE identities ADD COLUMN brake_from INTEGER;
