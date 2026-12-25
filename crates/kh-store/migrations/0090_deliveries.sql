-- Delivering a key's value to a service (decision 0007): what an AI asked for, and what the machine did with it.
-- Versions 0090 to 0099: deliveries.
--
-- No value, hash of a value or length of a value is in here.

CREATE TABLE delivery_requests (
    id              TEXT PRIMARY KEY NOT NULL CHECK (
                        length(id) = 28 AND substr(id, 1, 2) = 'd_'
                        AND substr(id, 3, 1) BETWEEN '0' AND '7'
                        AND substr(id, 3) NOT GLOB '*[^0-9a-hjkmnp-tv-z]*'),
    host_id         TEXT NOT NULL REFERENCES hosts (id),
    identity_id     TEXT NOT NULL REFERENCES identities (id),
    account         TEXT NOT NULL CHECK (length(account) BETWEEN 1 AND 32),
    -- The rule's name in the machine's list, or what the agent wrote, with what can't be shown written out.
    delivery        TEXT NOT NULL CHECK (length(delivery) BETWEEN 1 AND 64),
    -- The delivery document, exactly as the helper wrote it (kh-core::root::delivery). A request refused before the
    -- helper could write one has none.
    delivery_doc    TEXT CHECK (delivery_doc IS NULL OR (json_valid(delivery_doc) AND length(delivery_doc) <= 32768)),
    -- AI-written, checked by kh-core::text.
    reason          TEXT NOT NULL CHECK (length(reason) BETWEEN 15 AND 500),
    state           TEXT NOT NULL DEFAULT 'pending' CHECK (state IN (
                        'pending', 'approved', 'declined', 'refused', 'cancelled', 'expired')),
    created_at      INTEGER NOT NULL,
    decided_at      INTEGER,
    decided_by      TEXT CHECK (decided_by IS NULL OR (
                        length(decided_by) = 28 AND substr(decided_by, 1, 2) = 'p_')),
    -- The signed proof in step_up_proofs, for an approval.
    proof_id        TEXT UNIQUE,
    refusal_rule    TEXT CHECK (refusal_rule IS NULL OR length(refusal_rule) BETWEEN 1 AND 64),
    -- Approved, but the machine never fetched the value.
    failed_at       INTEGER,
    failed_why      TEXT CHECK (failed_why IS NULL OR length(failed_why) BETWEEN 1 AND 200),

    CHECK (state = 'refused' OR delivery_doc IS NOT NULL),
    CHECK ((state = 'pending') = (decided_at IS NULL)),
    CHECK ((state IN ('approved', 'declined')) = (decided_by IS NOT NULL)),
    CHECK ((state = 'approved') = (proof_id IS NOT NULL)),
    CHECK ((state = 'refused') = (refusal_rule IS NOT NULL)),
    CHECK (failed_at IS NULL OR state = 'approved'),
    CHECK ((failed_at IS NULL) = (failed_why IS NULL)),
    CHECK (decided_at IS NULL OR decided_at >= created_at)
) STRICT;

CREATE INDEX delivery_requests_by_identity ON delivery_requests (identity_id, created_at);
CREATE INDEX delivery_requests_live ON delivery_requests (host_id)
    WHERE state = 'pending' OR (state = 'approved' AND failed_at IS NULL);

CREATE TRIGGER delivery_requests_insert_state BEFORE INSERT ON delivery_requests
WHEN NEW.state NOT IN ('pending', 'refused')
BEGIN SELECT RAISE(ABORT, 'a delivery request starts pending or refused'); END;

-- The document must be about this very request, and a machine in use.
CREATE TRIGGER delivery_requests_document BEFORE INSERT ON delivery_requests
WHEN (NEW.delivery_doc IS NOT NULL AND (
        json_extract(NEW.delivery_doc, '$.id') IS NOT NEW.id
        OR json_extract(NEW.delivery_doc, '$.host') IS NOT NEW.host_id
        OR json_extract(NEW.delivery_doc, '$.identity') IS NOT NEW.identity_id
        OR json_extract(NEW.delivery_doc, '$.account') IS NOT NEW.account
        OR json_extract(NEW.delivery_doc, '$.delivery') IS NOT NEW.delivery))
  OR NOT EXISTS (SELECT 1 FROM hosts h
                 WHERE h.id = NEW.host_id AND h.enrolled_at IS NOT NULL AND h.removed_at IS NULL)
BEGIN SELECT RAISE(ABORT, 'a delivery request must match its document and an enrolled machine'); END;

CREATE TRIGGER delivery_requests_refused_at_insert BEFORE UPDATE OF state ON delivery_requests
WHEN NEW.state = 'refused'
BEGIN SELECT RAISE(ABORT, 'a delivery request can only be refused when it arrives'); END;

-- Once decided, only one thing can still be said: that the machine never fetched it.
CREATE TRIGGER delivery_requests_final BEFORE UPDATE ON delivery_requests
WHEN OLD.state <> 'pending' AND (
        OLD.failed_at IS NOT NULL OR NEW.failed_at IS NULL
        OR NEW.state IS NOT OLD.state OR NEW.decided_at IS NOT OLD.decided_at OR NEW.decided_by IS NOT OLD.decided_by
        OR NEW.proof_id IS NOT OLD.proof_id OR NEW.refusal_rule IS NOT OLD.refusal_rule
        OR EXISTS (SELECT 1 FROM deliveries WHERE request_id = OLD.id))
BEGIN SELECT RAISE(ABORT, 'a decided delivery request cannot change'); END;

CREATE TRIGGER delivery_requests_asked_fixed BEFORE UPDATE ON delivery_requests
WHEN NEW.id IS NOT OLD.id
  OR NEW.host_id IS NOT OLD.host_id
  OR NEW.identity_id IS NOT OLD.identity_id
  OR NEW.account IS NOT OLD.account
  OR NEW.delivery IS NOT OLD.delivery
  OR NEW.delivery_doc IS NOT OLD.delivery_doc
  OR NEW.reason IS NOT OLD.reason
  OR NEW.created_at IS NOT OLD.created_at
BEGIN SELECT RAISE(ABORT, 'what a delivery request asked for cannot change'); END;

CREATE TRIGGER delivery_requests_no_delete BEFORE DELETE ON delivery_requests
BEGIN SELECT RAISE(ABORT, 'delivery requests are never deleted'); END;

-- One fetch at most for each request. The row is written before the vault is asked for anything, so a second try finds it.
CREATE TABLE deliveries (
    request_id    TEXT PRIMARY KEY NOT NULL REFERENCES delivery_requests (id),
    fetched_at    INTEGER NOT NULL,
    -- `fetched`: the machine is writing it. `written`: the service can read it. `removed`: gone from the machine.
    state         TEXT NOT NULL DEFAULT 'fetched' CHECK (state IN ('fetched', 'written', 'removed')),
    written_at    INTEGER,
    -- Someone wants it gone. The machine is told, and says when it is done.
    recalled_at   INTEGER,
    recalled_why  TEXT CHECK (recalled_why IS NULL OR length(recalled_why) BETWEEN 1 AND 200),
    -- The machine couldn't remove it, or didn't say what it did.
    stuck_at      INTEGER,
    removed_at    INTEGER,
    removed_why   TEXT CHECK (removed_why IS NULL OR length(removed_why) BETWEEN 1 AND 200),
    -- When the machine should have said something.
    due_at        INTEGER GENERATED ALWAYS AS (
                      min(iif(written_at IS NULL, fetched_at + 300000, 9223372036854775807),
                          coalesce(recalled_at, 9223372036854775807))) VIRTUAL,
    CHECK (written_at IS NULL OR written_at >= fetched_at),
    CHECK (state <> 'written' OR written_at IS NOT NULL),
    CHECK (state <> 'fetched' OR written_at IS NULL),
    CHECK ((recalled_at IS NULL) = (recalled_why IS NULL)),
    CHECK ((state = 'removed') = (removed_at IS NOT NULL)),
    CHECK ((removed_at IS NULL) = (removed_why IS NULL))
) STRICT;

CREATE INDEX deliveries_standing ON deliveries (state) WHERE state <> 'removed';

-- Defence in depth: whatever the server decided, a value is fetched only for an approved request that is at most 15
-- minutes old, for an identity that isn't paused, on a machine still in use, while nothing is shut down.
CREATE TRIGGER deliveries_allowed BEFORE INSERT ON deliveries
WHEN NEW.state <> 'fetched' OR NEW.recalled_at IS NOT NULL
  OR NOT EXISTS (
    SELECT 1 FROM delivery_requests r
      JOIN identities i ON i.id = r.identity_id
      JOIN hosts h ON h.id = r.host_id
    WHERE r.id = NEW.request_id AND r.state = 'approved' AND r.failed_at IS NULL
      AND NEW.fetched_at BETWEEN r.decided_at AND r.created_at + 900000
      AND i.paused_at IS NULL AND h.removed_at IS NULL)
  OR EXISTS (SELECT 1 FROM lending_state WHERE shut_down_at IS NOT NULL)
BEGIN SELECT RAISE(ABORT, 'a delivery needs a fresh approval, and nothing paused or shut down'); END;

CREATE TRIGGER deliveries_one_way BEFORE UPDATE ON deliveries
WHEN OLD.state = 'removed'
  OR NEW.request_id IS NOT OLD.request_id
  OR NEW.fetched_at IS NOT OLD.fetched_at
  OR NEW.state = 'fetched' AND OLD.state <> 'fetched'
  OR OLD.written_at IS NOT NULL AND NEW.written_at IS NOT OLD.written_at
  OR OLD.recalled_at IS NOT NULL AND (NEW.recalled_at IS NOT OLD.recalled_at OR NEW.recalled_why IS NOT OLD.recalled_why)
BEGIN SELECT RAISE(ABORT, 'a delivery only moves on'); END;

CREATE TRIGGER deliveries_no_delete BEFORE DELETE ON deliveries
BEGIN SELECT RAISE(ABORT, 'deliveries are never deleted'); END;

-- The value is read with a loan like any other, so that the audit match, the revocations and "Shut it all down" need no
-- second way. This is its holder: nobody can be it, so no agent can be handed such a loan, whatever a query forgets.
INSERT INTO identities (id, name, ceiling, created_at)
SELECT 'i_00000000000000000000000000',
       iif(EXISTS (SELECT 1 FROM identities WHERE name = 'Keyholder''s deliveries'),
           'Keyholder''s deliveries ' || lower(hex(randomblob(4))), 'Keyholder''s deliveries'),
       '{"max_terms":{"duration_secs":60,"uses":1},"max_open_loans":0,"scope":{},"max_tier":"brokered","allow_ssh":false,"allow_admin":false,"hours":null}',
       0;

CREATE TRIGGER identities_deliveries_fixed BEFORE UPDATE ON identities
WHEN OLD.id = 'i_00000000000000000000000000' OR NEW.id = 'i_00000000000000000000000000'
BEGIN SELECT RAISE(ABORT, 'the identity that holds deliveries cannot change'); END;

CREATE TRIGGER identity_tokens_no_deliveries BEFORE INSERT ON identity_tokens
WHEN NEW.identity_id = 'i_00000000000000000000000000'
BEGIN SELECT RAISE(ABORT, 'nobody can be the identity that holds deliveries'); END;

ALTER TABLE requests ADD COLUMN delivery_id TEXT REFERENCES delivery_requests (id);
CREATE UNIQUE INDEX requests_by_delivery ON requests (delivery_id) WHERE delivery_id IS NOT NULL;

-- Its loan can be neither longer nor used more often than its request (loans_from_approved_request).
CREATE TRIGGER requests_delivery BEFORE INSERT ON requests
WHEN (NEW.identity_id = 'i_00000000000000000000000000') IS NOT (NEW.delivery_id IS NOT NULL)
  OR (NEW.delivery_id IS NOT NULL AND (
        NEW.asks <> 'existing' OR NEW.requested_uses <> 1 OR NEW.requested_secs > 120
        OR NOT EXISTS (
            SELECT 1 FROM delivery_requests r JOIN deliveries d ON d.request_id = r.id
            WHERE r.id = NEW.delivery_id AND d.state = 'fetched' AND d.fetched_at = NEW.created_at
              AND json_extract(r.delivery_doc, '$.rule.key') = NEW.key_id)))
BEGIN SELECT RAISE(ABORT, 'a delivery reads its own key once, within two minutes'); END;

CREATE TRIGGER requests_delivery_fixed BEFORE UPDATE OF delivery_id ON requests
WHEN NEW.delivery_id IS NOT OLD.delivery_id
BEGIN SELECT RAISE(ABORT, 'what a request asked for cannot change'); END;
