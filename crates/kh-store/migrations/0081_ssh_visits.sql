-- Visits over SSH (decision 0006): what an AI asked for, and what the machine did with it.

CREATE TABLE ssh_requests (
    id              TEXT PRIMARY KEY NOT NULL CHECK (
                        length(id) = 28 AND substr(id, 1, 2) = 's_'
                        AND substr(id, 3, 1) BETWEEN '0' AND '7'
                        AND substr(id, 3) NOT GLOB '*[^0-9a-hjkmnp-tv-z]*'),
    host_id         TEXT NOT NULL REFERENCES hosts (id),
    identity_id     TEXT NOT NULL REFERENCES identities (id),
    account         TEXT NOT NULL CHECK (length(account) BETWEEN 1 AND 32),
    asked_minutes   INTEGER NOT NULL CHECK (asked_minutes BETWEEN 1 AND 1440),
    -- AI-written, checked by kh-core::text.
    reason          TEXT NOT NULL CHECK (length(reason) BETWEEN 15 AND 500),
    -- The visit document, exactly as the machine's helper wrote it (kh-core::root::ssh). It comes a moment after the
    -- request, and nobody can approve before.
    visit_doc       TEXT CHECK (visit_doc IS NULL OR (json_valid(visit_doc) AND length(visit_doc) <= 65536)),
    state           TEXT NOT NULL DEFAULT 'pending' CHECK (state IN (
                        'pending', 'approved', 'declined', 'refused', 'cancelled', 'expired')),
    created_at      INTEGER NOT NULL,
    decided_at      INTEGER,
    decided_by      TEXT CHECK (decided_by IS NULL OR (
                        length(decided_by) = 28 AND substr(decided_by, 1, 2) = 'p_')),
    -- The signed proof in step_up_proofs, for an approval, and the time the owner gave.
    proof_id        TEXT UNIQUE,
    minutes         INTEGER CHECK (minutes IS NULL OR minutes BETWEEN 1 AND asked_minutes),
    refusal_rule    TEXT CHECK (refusal_rule IS NULL OR length(refusal_rule) BETWEEN 1 AND 64),
    -- Approved, but the machine never opened it.
    failed_at       INTEGER,
    failed_why      TEXT CHECK (failed_why IS NULL OR length(failed_why) BETWEEN 1 AND 200),

    CHECK ((state = 'pending') = (decided_at IS NULL)),
    CHECK ((state IN ('approved', 'declined')) = (decided_by IS NOT NULL)),
    CHECK ((state = 'approved') = (proof_id IS NOT NULL)),
    CHECK ((state = 'approved') = (minutes IS NOT NULL)),
    CHECK (state <> 'approved' OR visit_doc IS NOT NULL),
    CHECK ((state = 'refused') = (refusal_rule IS NOT NULL)),
    CHECK (failed_at IS NULL OR state = 'approved'),
    CHECK ((failed_at IS NULL) = (failed_why IS NULL)),
    CHECK (decided_at IS NULL OR decided_at >= created_at)
) STRICT;

CREATE INDEX ssh_requests_by_identity ON ssh_requests (identity_id, created_at);
CREATE INDEX ssh_requests_live ON ssh_requests (host_id) WHERE state = 'pending' OR (state = 'approved' AND failed_at IS NULL);

CREATE TRIGGER ssh_requests_insert BEFORE INSERT ON ssh_requests
WHEN NEW.state NOT IN ('pending', 'refused') OR NEW.visit_doc IS NOT NULL
  OR NOT EXISTS (SELECT 1 FROM hosts h
                 WHERE h.id = NEW.host_id AND h.enrolled_at IS NOT NULL AND h.removed_at IS NULL)
BEGIN SELECT RAISE(ABORT, 'a visit request starts pending or refused, on an enrolled machine'); END;

-- The document must be about this very request.
CREATE TRIGGER ssh_requests_document BEFORE UPDATE OF visit_doc ON ssh_requests
WHEN NEW.visit_doc IS NOT OLD.visit_doc AND (
        OLD.visit_doc IS NOT NULL OR OLD.state <> 'pending'
        OR json_extract(NEW.visit_doc, '$.id') IS NOT NEW.id
        OR json_extract(NEW.visit_doc, '$.host') IS NOT NEW.host_id
        OR json_extract(NEW.visit_doc, '$.identity') IS NOT NEW.identity_id
        OR json_extract(NEW.visit_doc, '$.account') IS NOT NEW.account
        OR json_extract(NEW.visit_doc, '$.minutes') IS NOT NEW.asked_minutes)
BEGIN SELECT RAISE(ABORT, 'a visit document is written once and must match its request'); END;

-- Once decided, only one thing can still be said: that the machine never opened it.
CREATE TRIGGER ssh_requests_final BEFORE UPDATE ON ssh_requests
WHEN OLD.state <> 'pending' AND (
        OLD.failed_at IS NOT NULL OR NEW.failed_at IS NULL
        OR NEW.state IS NOT OLD.state OR NEW.decided_at IS NOT OLD.decided_at OR NEW.decided_by IS NOT OLD.decided_by
        OR NEW.proof_id IS NOT OLD.proof_id OR NEW.minutes IS NOT OLD.minutes
        OR NEW.refusal_rule IS NOT OLD.refusal_rule
        OR EXISTS (SELECT 1 FROM ssh_visits WHERE request_id = OLD.id))
BEGIN SELECT RAISE(ABORT, 'a decided visit request cannot change'); END;

CREATE TRIGGER ssh_requests_asked_fixed BEFORE UPDATE ON ssh_requests
WHEN NEW.id IS NOT OLD.id
  OR NEW.host_id IS NOT OLD.host_id
  OR NEW.identity_id IS NOT OLD.identity_id
  OR NEW.account IS NOT OLD.account
  OR NEW.asked_minutes IS NOT OLD.asked_minutes
  OR NEW.reason IS NOT OLD.reason
  OR NEW.created_at IS NOT OLD.created_at
BEGIN SELECT RAISE(ABORT, 'what a visit request asked for cannot change'); END;

CREATE TRIGGER ssh_requests_no_delete BEFORE DELETE ON ssh_requests
BEGIN SELECT RAISE(ABORT, 'visit requests are never deleted'); END;

-- One visit at most for each request. The row is written before the machine lets anyone in.
CREATE TABLE ssh_visits (
    request_id     TEXT PRIMARY KEY NOT NULL REFERENCES ssh_requests (id),
    started_at     INTEGER NOT NULL,
    -- `opening`: the machine is about to. `ended`: nobody gets in, and all that ran is ended.
    state          TEXT NOT NULL DEFAULT 'opening' CHECK (state IN ('opening', 'open', 'ended')),
    -- When the machine opened it, and when its time is over by that.
    opened_at      INTEGER,
    ends_at        INTEGER,
    -- The SSH server's public host keys as a JSON list, and its port.
    host_keys      TEXT CHECK (host_keys IS NULL OR (json_valid(host_keys) AND length(host_keys) <= 32768)),
    port           INTEGER CHECK (port IS NULL OR port BETWEEN 1 AND 65535),
    -- Someone wants it over before that. The machine is told, and says when it is done.
    recalled_at    INTEGER,
    recalled_why   TEXT CHECK (recalled_why IS NULL OR length(recalled_why) BETWEEN 1 AND 200),
    -- The machine couldn't end all of it, or didn't say that it did.
    stuck_at       INTEGER,
    ended_at       INTEGER,
    ended_why      TEXT CHECK (ended_why IS NULL OR length(ended_why) BETWEEN 1 AND 200),
    programs_ended INTEGER CHECK (programs_ended IS NULL OR programs_ended >= 0),
    -- When the machine should have said that it is over.
    due_at         INTEGER GENERATED ALWAYS AS (
                       min(coalesce(ends_at, started_at + 300000), coalesce(recalled_at, 9223372036854775807))) VIRTUAL,
    CHECK ((opened_at IS NULL) = (ends_at IS NULL)),
    CHECK ((opened_at IS NULL) = (host_keys IS NULL)),
    CHECK ((opened_at IS NULL) = (port IS NULL)),
    CHECK (opened_at IS NULL OR (opened_at >= started_at AND ends_at > opened_at)),
    CHECK ((recalled_at IS NULL) = (recalled_why IS NULL)),
    CHECK ((state = 'ended') = (ended_at IS NOT NULL)),
    CHECK ((ended_at IS NULL) = (ended_why IS NULL)),
    CHECK (state <> 'open' OR opened_at IS NOT NULL)
) STRICT;

CREATE INDEX ssh_visits_running ON ssh_visits (state) WHERE state <> 'ended';

-- Defence in depth: whatever the server decided, a visit starts only from an approved request that is at most 15
-- minutes old, for an identity that isn't paused, on a machine still in use, while nothing is shut down.
CREATE TRIGGER ssh_visits_allowed BEFORE INSERT ON ssh_visits
WHEN NEW.state <> 'opening' OR NEW.opened_at IS NOT NULL OR NEW.recalled_at IS NOT NULL
  OR NOT EXISTS (
    SELECT 1 FROM ssh_requests r
      JOIN identities i ON i.id = r.identity_id
      JOIN hosts h ON h.id = r.host_id
    WHERE r.id = NEW.request_id AND r.state = 'approved' AND r.failed_at IS NULL
      AND NEW.started_at BETWEEN r.decided_at AND r.created_at + 900000
      AND i.paused_at IS NULL AND h.removed_at IS NULL)
  OR EXISTS (SELECT 1 FROM lending_state WHERE shut_down_at IS NOT NULL)
BEGIN SELECT RAISE(ABORT, 'a visit needs a fresh approval, and nothing paused or shut down'); END;

CREATE TRIGGER ssh_visits_one_way BEFORE UPDATE ON ssh_visits
WHEN OLD.state = 'ended'
  OR NEW.request_id IS NOT OLD.request_id
  OR NEW.started_at IS NOT OLD.started_at
  OR NEW.state = 'opening' AND OLD.state <> 'opening'
  OR OLD.opened_at IS NOT NULL AND (
        NEW.opened_at IS NOT OLD.opened_at OR NEW.ends_at IS NOT OLD.ends_at
        OR NEW.host_keys IS NOT OLD.host_keys OR NEW.port IS NOT OLD.port)
  OR OLD.recalled_at IS NOT NULL AND (NEW.recalled_at IS NOT OLD.recalled_at OR NEW.recalled_why IS NOT OLD.recalled_why)
BEGIN SELECT RAISE(ABORT, 'a visit only moves on'); END;

CREATE TRIGGER ssh_visits_no_delete BEFORE DELETE ON ssh_visits
BEGIN SELECT RAISE(ABORT, 'visits are never deleted'); END;
