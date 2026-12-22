-- The audit match: the vault's own audit log, compared with what Keyholder approved.
--
-- Keyholder follows the vault's audit file. Every successful read of a key in it must belong to a
-- use recorded here first, and every loan token minted must belong to a loan. Anything else is a
-- finding, and lending halts while a finding waits for a person to acknowledge it.

-- Where the follower is in the file, and whether the match is running. One row.
CREATE TABLE audit_watch (
    id             INTEGER PRIMARY KEY NOT NULL CHECK (id = 1),
    -- The file by inode, how far it was read, and the SHA-256 of its first bytes.
    inode          INTEGER,
    pos            INTEGER CHECK (pos IS NULL OR pos >= 0),
    head           BLOB CHECK (head IS NULL OR length(head) = 32),
    -- When the file was first followed. Older entries are not matched.
    started_at     INTEGER,
    -- When the first entry with a readable token accessor was seen. Until then the match cannot
    -- work and says so.
    running_since  INTEGER,
    -- Loans issued after this must show up in the audit file.
    expect_from    INTEGER,
    -- Why the file can't be followed now, and since when.
    problem        TEXT CHECK (problem IS NULL OR length(problem) BETWEEN 1 AND 300),
    problem_since  INTEGER,
    CHECK ((inode IS NULL) = (pos IS NULL)),
    CHECK ((problem IS NULL) = (problem_since IS NULL))
) STRICT;

INSERT INTO audit_watch (id) VALUES (1);

CREATE TRIGGER audit_watch_no_delete BEFORE DELETE ON audit_watch
BEGIN SELECT RAISE(ABORT, 'the audit watch is never deleted'); END;

-- One row per read or mint seen in the audit log. The vault's request id is the key, so an entry
-- read twice is matched once. No value or token is stored; an accessor cannot use a token.
CREATE TABLE audit_entries (
    audit_id   TEXT PRIMARY KEY NOT NULL CHECK (length(audit_id) BETWEEN 1 AND 128),
    kind       TEXT NOT NULL CHECK (kind IN ('read', 'mint')),
    at         INTEGER NOT NULL,
    accessor   TEXT CHECK (accessor IS NULL OR length(accessor) BETWEEN 1 AND 128),
    -- 'waiting': a mint whose loan has not stored its accessor yet.
    -- 'orphan': a mint whose answer never reached Keyholder; its loan ended as lost.
    state      TEXT NOT NULL CHECK (state IN ('matched', 'waiting', 'orphan', 'mismatch')),
    loan_id    TEXT REFERENCES loans (id),
    -- The use this read is, so that no use covers two reads.
    use_id     TEXT UNIQUE REFERENCES uses (id),
    -- For a mint that is an orphan or a mismatch: when its token was revoked.
    revoked_at INTEGER,
    CHECK (use_id IS NULL OR kind = 'read'),
    CHECK (state IN ('mismatch', 'waiting') OR loan_id IS NOT NULL),
    CHECK (kind = 'mint' OR state IN ('matched', 'mismatch')),
    CHECK ((state = 'matched' AND kind = 'read') = (use_id IS NOT NULL))
) STRICT;

CREATE INDEX audit_entries_waiting ON audit_entries (at) WHERE state = 'waiting';
CREATE INDEX audit_entries_mints ON audit_entries (accessor) WHERE kind = 'mint';
CREATE INDEX audit_entries_loan ON audit_entries (loan_id) WHERE kind = 'mint';
CREATE INDEX audit_entries_to_revoke ON audit_entries (at)
    WHERE kind = 'mint' AND state IN ('orphan', 'mismatch') AND revoked_at IS NULL;

CREATE TRIGGER audit_entries_settled BEFORE UPDATE ON audit_entries
WHEN NEW.audit_id IS NOT OLD.audit_id OR NEW.kind IS NOT OLD.kind OR NEW.at IS NOT OLD.at
  OR NEW.accessor IS NOT OLD.accessor
  OR (OLD.state <> 'waiting' AND (NEW.state IS NOT OLD.state OR NEW.loan_id IS NOT OLD.loan_id
                                  OR NEW.use_id IS NOT OLD.use_id))
BEGIN SELECT RAISE(ABORT, 'a settled audit entry cannot change'); END;

CREATE TRIGGER audit_entries_no_delete BEFORE DELETE ON audit_entries
BEGIN SELECT RAISE(ABORT, 'audit entries are never deleted'); END;

-- What did not match. Lending halts while any row has no acked_at.
CREATE TABLE audit_findings (
    id        INTEGER PRIMARY KEY NOT NULL,
    -- The vault's time for the entry, or when Keyholder noticed.
    at        INTEGER NOT NULL,
    kind      TEXT NOT NULL CHECK (kind IN ('read', 'mint', 'blind')),
    what      TEXT NOT NULL CHECK (length(what) BETWEEN 1 AND 500),
    audit_id  TEXT REFERENCES audit_entries (audit_id),
    acked_at  INTEGER,
    acked_by  TEXT CHECK (acked_by IS NULL OR length(acked_by) <= 40),
    CHECK ((acked_at IS NULL) = (acked_by IS NULL))
) STRICT;

CREATE INDEX audit_findings_open ON audit_findings (id) WHERE acked_at IS NULL;

CREATE TRIGGER audit_findings_fixed BEFORE UPDATE ON audit_findings
WHEN NEW.id IS NOT OLD.id OR NEW.at IS NOT OLD.at OR NEW.kind IS NOT OLD.kind
  OR NEW.what IS NOT OLD.what OR NEW.audit_id IS NOT OLD.audit_id OR OLD.acked_at IS NOT NULL
BEGIN SELECT RAISE(ABORT, 'a finding can only be acknowledged, once'); END;

CREATE TRIGGER audit_findings_no_delete BEFORE DELETE ON audit_findings
BEGIN SELECT RAISE(ABORT, 'findings are never deleted'); END;
