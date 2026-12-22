-- Requests to run something as root, their input files, and the runs. Apart from `requests` and `loans`, which need
-- a key.

CREATE TABLE root_requests (
    id            TEXT PRIMARY KEY NOT NULL CHECK (
                      length(id) = 28 AND substr(id, 1, 2) = 'x_'
                      AND substr(id, 3, 1) BETWEEN '0' AND '7'
                      AND substr(id, 3) NOT GLOB '*[^0-9a-hjkmnp-tv-z]*'),
    host_id       TEXT NOT NULL REFERENCES hosts (id),
    identity_id   TEXT NOT NULL REFERENCES identities (id),
    account       TEXT NOT NULL CHECK (length(account) BETWEEN 1 AND 32),
    -- A task's name, or `one-off`.
    task          TEXT NOT NULL CHECK (length(task) BETWEEN 1 AND 48),
    -- The run document, exactly as the helper wrote it (kh-core::root::run). A request refused before the helper
    -- could write one has none.
    run_doc       TEXT CHECK (run_doc IS NULL OR (json_valid(run_doc) AND length(run_doc) <= 65536)),
    -- AI-written, checked by kh-core::text.
    reason        TEXT NOT NULL CHECK (length(reason) BETWEEN 15 AND 500),
    state         TEXT NOT NULL DEFAULT 'pending' CHECK (state IN (
                      'pending', 'approved', 'declined', 'refused', 'cancelled', 'expired')),
    created_at    INTEGER NOT NULL,
    decided_at    INTEGER,
    decided_by    TEXT CHECK (decided_by IS NULL OR (
                      length(decided_by) = 28 AND substr(decided_by, 1, 2) = 'p_')),
    -- The signed proof in step_up_proofs, for an approval.
    proof_id      TEXT UNIQUE,
    refusal_rule  TEXT CHECK (refusal_rule IS NULL OR length(refusal_rule) BETWEEN 1 AND 64),

    CHECK (state = 'refused' OR run_doc IS NOT NULL),
    CHECK ((state = 'pending') = (decided_at IS NULL)),
    CHECK ((state IN ('approved', 'declined')) = (decided_by IS NOT NULL)),
    CHECK ((state = 'approved') = (proof_id IS NOT NULL)),
    CHECK ((state = 'refused') = (refusal_rule IS NOT NULL)),
    CHECK (decided_at IS NULL OR decided_at >= created_at)
) STRICT;

CREATE INDEX root_requests_by_identity ON root_requests (identity_id, created_at);
CREATE INDEX root_requests_pending ON root_requests (created_at) WHERE state = 'pending';

CREATE TRIGGER root_requests_insert_state BEFORE INSERT ON root_requests
WHEN NEW.state NOT IN ('pending', 'refused')
BEGIN SELECT RAISE(ABORT, 'a root request starts pending or refused'); END;

-- The document must be about this very request, and a machine in use.
CREATE TRIGGER root_requests_document BEFORE INSERT ON root_requests
WHEN (NEW.run_doc IS NOT NULL AND (
        json_extract(NEW.run_doc, '$.id') IS NOT NEW.id
        OR json_extract(NEW.run_doc, '$.host') IS NOT NEW.host_id
        OR json_extract(NEW.run_doc, '$.identity') IS NOT NEW.identity_id
        OR json_extract(NEW.run_doc, '$.account') IS NOT NEW.account
        OR json_extract(NEW.run_doc, '$.task') IS NOT NEW.task))
  OR NOT EXISTS (SELECT 1 FROM hosts h
                 WHERE h.id = NEW.host_id AND h.enrolled_at IS NOT NULL AND h.removed_at IS NULL)
BEGIN SELECT RAISE(ABORT, 'a root request must match its document and an enrolled machine'); END;

CREATE TRIGGER root_requests_refused_at_insert BEFORE UPDATE OF state ON root_requests
WHEN NEW.state = 'refused'
BEGIN SELECT RAISE(ABORT, 'a root request can only be refused when it arrives'); END;

CREATE TRIGGER root_requests_final BEFORE UPDATE ON root_requests
WHEN OLD.state <> 'pending'
BEGIN SELECT RAISE(ABORT, 'a decided root request cannot change'); END;

CREATE TRIGGER root_requests_asked_fixed BEFORE UPDATE ON root_requests
WHEN NEW.id IS NOT OLD.id
  OR NEW.host_id IS NOT OLD.host_id
  OR NEW.identity_id IS NOT OLD.identity_id
  OR NEW.account IS NOT OLD.account
  OR NEW.task IS NOT OLD.task
  OR NEW.run_doc IS NOT OLD.run_doc
  OR NEW.reason IS NOT OLD.reason
  OR NEW.created_at IS NOT OLD.created_at
BEGIN SELECT RAISE(ABORT, 'what a root request asked for cannot change'); END;

CREATE TRIGGER root_requests_no_delete BEFORE DELETE ON root_requests
BEGIN SELECT RAISE(ABORT, 'root requests are never deleted'); END;

-- The input files' contents, for the card. Events hold only their hashes, and no agent route returns them.
CREATE TABLE root_request_files (
    request_id  TEXT NOT NULL REFERENCES root_requests (id),
    name        TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 48),
    contents    TEXT NOT NULL CHECK (length(CAST(contents AS BLOB)) <= 65536),
    sha256      TEXT NOT NULL CHECK (length(sha256) = 64),
    PRIMARY KEY (request_id, name)
) STRICT;

CREATE TRIGGER root_request_files_match BEFORE INSERT ON root_request_files
WHEN NOT EXISTS (
    SELECT 1 FROM root_requests r, json_each(r.run_doc, '$.files') f
    WHERE r.id = NEW.request_id AND r.state = 'pending' AND f.key = NEW.name
      AND json_extract(f.value, '$.sha256') = NEW.sha256
      AND json_extract(f.value, '$.size') = length(CAST(NEW.contents AS BLOB)))
BEGIN SELECT RAISE(ABORT, 'an input file must be one the document names'); END;
CREATE TRIGGER root_request_files_no_update BEFORE UPDATE ON root_request_files
BEGIN SELECT RAISE(ABORT, 'input files cannot change'); END;
CREATE TRIGGER root_request_files_no_delete BEFORE DELETE ON root_request_files
BEGIN SELECT RAISE(ABORT, 'input files are never deleted'); END;

-- One run at most for each request. The row is written before the helper starts anything.
CREATE TABLE root_runs (
    request_id     TEXT PRIMARY KEY NOT NULL REFERENCES root_requests (id),
    started_at     INTEGER NOT NULL,
    finished_at    INTEGER,
    -- `unknown`: it started, and the helper never said how it ended.
    outcome        TEXT CHECK (outcome IS NULL OR outcome IN ('exited', 'killed', 'timed_out', 'not_started', 'unknown')),
    exit_code      INTEGER CHECK (exit_code IS NULL OR exit_code BETWEEN 0 AND 255),
    duration_ms    INTEGER CHECK (duration_ms IS NULL OR duration_ms >= 0),
    output_bytes   INTEGER CHECK (output_bytes IS NULL OR output_bytes >= 0),
    output_sha256  BLOB CHECK (output_sha256 IS NULL OR length(output_sha256) = 32),
    CHECK ((finished_at IS NULL) = (outcome IS NULL)),
    CHECK ((outcome IS 'exited') = (exit_code IS NOT NULL)),
    CHECK (finished_at IS NULL OR finished_at >= started_at)
) STRICT;

-- Defence in depth: whatever the server decided, a run starts only from an approved request that is at most 15
-- minutes old, for an identity that isn't paused, on a machine still in use, while nothing is shut down.
CREATE TRIGGER root_runs_allowed BEFORE INSERT ON root_runs
WHEN NEW.finished_at IS NOT NULL
  OR NOT EXISTS (
    SELECT 1 FROM root_requests r
      JOIN identities i ON i.id = r.identity_id
      JOIN hosts h ON h.id = r.host_id
    WHERE r.id = NEW.request_id AND r.state = 'approved'
      AND NEW.started_at BETWEEN r.decided_at AND r.created_at + 900000
      AND i.paused_at IS NULL AND h.removed_at IS NULL)
  OR EXISTS (SELECT 1 FROM lending_state WHERE shut_down_at IS NOT NULL)
BEGIN SELECT RAISE(ABORT, 'a run needs a fresh approval, and nothing paused or shut down'); END;

-- A result is written once. A late one may still replace `unknown`.
CREATE TRIGGER root_runs_result_once BEFORE UPDATE ON root_runs
WHEN NEW.request_id IS NOT OLD.request_id
  OR NEW.started_at IS NOT OLD.started_at
  OR NEW.finished_at IS NULL
  OR (OLD.finished_at IS NOT NULL AND OLD.outcome <> 'unknown')
BEGIN SELECT RAISE(ABORT, 'the result of a run is written once'); END;
CREATE TRIGGER root_runs_no_delete BEFORE DELETE ON root_runs
BEGIN SELECT RAISE(ABORT, 'runs are never deleted'); END;
