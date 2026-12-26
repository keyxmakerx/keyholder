-- What the watcher found in what the AIs did (decision 0008).

CREATE TABLE watch_findings (
    id           TEXT PRIMARY KEY NOT NULL CHECK (
                     length(id) = 28 AND substr(id, 1, 2) = 'n_'
                     AND substr(id, 3, 1) BETWEEN '0' AND '7'
                     AND substr(id, 3) NOT GLOB '*[^0-9a-hjkmnp-tv-z]*'),
    -- Whose it is. NULL for an account that belonged to no AI by the policy when it was recorded.
    identity_id  TEXT REFERENCES identities (id),
    found_by     TEXT NOT NULL CHECK (found_by IN ('rule', 'ai')),
    -- The rule's name, from kh_core::watch::Rule, or the AI's kind of finding.
    kind         TEXT NOT NULL CHECK (length(kind) BETWEEN 1 AND 40),
    level        TEXT NOT NULL CHECK (level IN ('low', 'medium', 'high')),
    found_at     INTEGER NOT NULL,
    -- When what it is about happened, by the machine's clock.
    first_at     INTEGER NOT NULL,
    last_at      INTEGER NOT NULL CHECK (last_at >= first_at),
    -- How often it happened. Not every time has a line below.
    times        INTEGER NOT NULL CHECK (times >= 1),
    -- Whether an alert was sent for it.
    alerted      INTEGER NOT NULL CHECK (alerted IN (0, 1)),
    seen_at      INTEGER,
    -- A p_ person id. No foreign key: the login migrations own that table.
    seen_by      TEXT,
    CHECK ((seen_at IS NULL) = (seen_by IS NULL))
) STRICT;

CREATE INDEX watch_findings_by_identity ON watch_findings (identity_id, kind, found_at);
CREATE INDEX watch_findings_unseen ON watch_findings (found_at) WHERE seen_at IS NULL;

CREATE TRIGGER watch_findings_fixed BEFORE UPDATE ON watch_findings
WHEN OLD.seen_at IS NOT NULL
  OR NEW.id IS NOT OLD.id OR NEW.identity_id IS NOT OLD.identity_id OR NEW.found_by IS NOT OLD.found_by
  OR NEW.kind IS NOT OLD.kind OR NEW.level IS NOT OLD.level OR NEW.found_at IS NOT OLD.found_at
  OR NEW.alerted IS NOT OLD.alerted OR NEW.times < OLD.times
  OR NEW.first_at > OLD.first_at OR NEW.last_at < OLD.last_at
BEGIN SELECT RAISE(ABORT, 'a finding only grows until it is seen'); END;
CREATE TRIGGER watch_findings_no_delete BEFORE DELETE ON watch_findings
BEGIN SELECT RAISE(ABORT, 'findings are never deleted'); END;

-- What a finding points at: the first ones, and only where they are. The text stays where it was recorded.
CREATE TABLE watch_lines (
    finding_id   TEXT NOT NULL REFERENCES watch_findings (id),
    source       TEXT NOT NULL CHECK (source IN ('program', 'file', 'key', 'root', 'folder', 'visit', 'delivery')),
    -- The row in activity_programs or activity_files, or the request's id.
    ref          TEXT NOT NULL CHECK (length(ref) BETWEEN 1 AND 28),
    -- When the row it points at may be removed. NULL for a request, which stays.
    until        INTEGER,
    PRIMARY KEY (finding_id, source, ref)
) STRICT;

CREATE INDEX watch_lines_until ON watch_lines (until) WHERE until IS NOT NULL;

-- What the owner said is normal, for one AI and one program.
CREATE TABLE watch_expected (
    id           INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
    identity_id  TEXT NOT NULL REFERENCES identities (id),
    rule         TEXT NOT NULL CHECK (length(rule) BETWEEN 1 AND 40),
    program      TEXT NOT NULL CHECK (length(program) BETWEEN 1 AND 300),
    person_id    TEXT NOT NULL,
    -- The signed proof in step_up_proofs. No foreign key, for the same reason.
    proof_id     TEXT NOT NULL,
    created_at   INTEGER NOT NULL,
    -- 90 days at most.
    until        INTEGER NOT NULL CHECK (until > created_at AND until <= created_at + 7776000000),
    ended_at     INTEGER CHECK (ended_at IS NULL OR ended_at >= created_at)
) STRICT;

CREATE INDEX watch_expected_by_identity ON watch_expected (identity_id, rule, program);

CREATE TRIGGER watch_expected_fixed BEFORE UPDATE ON watch_expected
WHEN OLD.ended_at IS NOT NULL
  OR NEW.id IS NOT OLD.id OR NEW.identity_id IS NOT OLD.identity_id OR NEW.rule IS NOT OLD.rule
  OR NEW.program IS NOT OLD.program OR NEW.person_id IS NOT OLD.person_id OR NEW.proof_id IS NOT OLD.proof_id
  OR NEW.created_at IS NOT OLD.created_at OR NEW.until IS NOT OLD.until
BEGIN SELECT RAISE(ABORT, 'what is expected can only be ended'); END;
CREATE TRIGGER watch_expected_no_delete BEFORE DELETE ON watch_expected
BEGIN SELECT RAISE(ABORT, 'what was expected is never deleted'); END;

-- How far the rules have read the event log. They start at its end, not with what happened before they existed.
CREATE TABLE watch_cursor (
    one  INTEGER PRIMARY KEY NOT NULL CHECK (one = 1),
    seq  INTEGER NOT NULL
) STRICT;
INSERT INTO watch_cursor (one, seq) SELECT 1, coalesce(max(seq), 0) FROM events;

-- A summary's rows are read together.
CREATE INDEX activity_programs_by_batch ON activity_programs (host_id, batch);
CREATE INDEX activity_files_by_batch ON activity_files (host_id, batch);
