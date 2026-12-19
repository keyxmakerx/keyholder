-- Keyholder core schema: keys, identities, requests, loans, uses and the event log.
--
-- Version range: this crate's own migrations use 0001 to 0099. The login and setup
-- tables use 0100 to 0199.
--
-- Ids are a type prefix plus a canonical lower-case ULID (kh-core::id). Times are Unix
-- milliseconds. Every enum column lists the same strings as kh-core::model; a test in
-- kh-store checks that they match.
--
-- The triggers below make the history immutable from the application's side: decided
-- requests, ended loans, uses and events cannot change or be deleted, whatever SQL the
-- application runs. Someone who can write the database file directly can drop a
-- trigger, so they are a guard against bugs, not against an attacker. The hash chain
-- and its outside anchors are what detect that.

-- Folders of keys.
CREATE TABLE folders (
    id          TEXT PRIMARY KEY NOT NULL CHECK (
                    length(id) = 28 AND substr(id, 1, 2) = 'f_'
                    AND substr(id, 3, 1) BETWEEN '0' AND '7'
                    AND substr(id, 3) NOT GLOB '*[^0-9a-hjkmnp-tv-z]*'),
    name        TEXT NOT NULL UNIQUE CHECK (length(name) BETWEEN 1 AND 120),
    created_at  INTEGER NOT NULL
) STRICT;

-- Keys. Values never live here; they live in OpenBao under kv/data/kh/<id>.
CREATE TABLE keys (
    id                  TEXT PRIMARY KEY NOT NULL CHECK (
                            length(id) = 28 AND substr(id, 1, 2) = 'k_'
                            AND substr(id, 3, 1) BETWEEN '0' AND '7'
                            AND substr(id, 3) NOT GLOB '*[^0-9a-hjkmnp-tv-z]*'),
    name                TEXT NOT NULL UNIQUE CHECK (length(name) BETWEEN 1 AND 120),
    folder_id           TEXT REFERENCES folders (id),
    kind                TEXT NOT NULL CHECK (kind IN (
                            'password', 'login', 'api_key', 'token', 'ssh_key',
                            'certificate', 'env', 'text')),
    tier                TEXT NOT NULL CHECK (tier IN ('brokered', 'minted', 'exposed')),
    description         TEXT NOT NULL DEFAULT '' CHECK (length(description) <= 1000),
    admin               INTEGER NOT NULL DEFAULT 0 CHECK (admin IN (0, 1)),
    canary              INTEGER NOT NULL DEFAULT 0 CHECK (canary IN (0, 1)),
    rotate_every_days   INTEGER CHECK (rotate_every_days > 0),
    rotated_at          INTEGER,
    -- Set when a loan of an Exposed key had at least one use: "used, consider rotating".
    used_since_rotation INTEGER NOT NULL DEFAULT 0 CHECK (used_since_rotation IN (0, 1)),
    created_at          INTEGER NOT NULL,
    deleted_at          INTEGER
) STRICT;

-- A key's id is its OpenBao entity alias and its vault path: it never changes.
-- Keys are deleted softly, because loans and events refer to them.
CREATE TRIGGER keys_id_fixed BEFORE UPDATE OF id ON keys
WHEN NEW.id IS NOT OLD.id
BEGIN SELECT RAISE(ABORT, 'a key id never changes'); END;

CREATE TRIGGER keys_no_delete BEFORE DELETE ON keys
BEGIN SELECT RAISE(ABORT, 'keys are deleted by setting deleted_at'); END;

CREATE TRIGGER keys_stay_deleted BEFORE UPDATE ON keys
WHEN OLD.deleted_at IS NOT NULL
BEGIN SELECT RAISE(ABORT, 'a deleted key cannot change'); END;

-- AI identities.
CREATE TABLE identities (
    id            TEXT PRIMARY KEY NOT NULL CHECK (
                      length(id) = 28 AND substr(id, 1, 2) = 'i_'
                      AND substr(id, 3, 1) BETWEEN '0' AND '7'
                      AND substr(id, 3) NOT GLOB '*[^0-9a-hjkmnp-tv-z]*'),
    name          TEXT NOT NULL UNIQUE CHECK (length(name) BETWEEN 1 AND 120),
    -- kh-core::Ceiling as JSON.
    ceiling       TEXT NOT NULL CHECK (json_valid(ceiling) AND json_type(ceiling) = 'object'),
    -- SHA-256 of the identity's kh_ bearer token. The token itself is never stored.
    token_hash    BLOB UNIQUE CHECK (token_hash IS NULL OR length(token_hash) = 32),
    paused_at     INTEGER,
    paused_reason TEXT CHECK (paused_reason IS NULL OR length(paused_reason) <= 200),
    created_at    INTEGER NOT NULL,
    last_seen_at  INTEGER,
    CHECK ((paused_at IS NULL) = (paused_reason IS NULL))
) STRICT;

CREATE TRIGGER identities_id_fixed BEFORE UPDATE OF id ON identities
WHEN NEW.id IS NOT OLD.id
BEGIN SELECT RAISE(ABORT, 'an identity id never changes'); END;

CREATE TRIGGER identities_no_delete BEFORE DELETE ON identities
BEGIN SELECT RAISE(ABORT, 'identities are never deleted; pause them'); END;

-- Requests. Text written by the AI (key_ref, service, access_wanted, reason) is stored
-- only after kh-core::text has validated it.
CREATE TABLE requests (
    id              TEXT PRIMARY KEY NOT NULL CHECK (
                        length(id) = 28 AND substr(id, 1, 2) = 'r_'
                        AND substr(id, 3, 1) BETWEEN '0' AND '7'
                        AND substr(id, 3) NOT GLOB '*[^0-9a-hjkmnp-tv-z]*'),
    identity_id     TEXT NOT NULL REFERENCES identities (id),
    asks            TEXT NOT NULL CHECK (asks IN ('existing', 'new')),
    -- For an existing key: the key as the AI named it, and the key it resolved to. A
    -- reference that matched nothing, or a key outside the ceiling, leaves key_id NULL.
    key_ref         TEXT CHECK (key_ref IS NULL OR length(key_ref) BETWEEN 1 AND 120),
    key_id          TEXT REFERENCES keys (id),
    -- For a new key.
    new_kind        TEXT CHECK (new_kind IS NULL OR new_kind IN (
                        'password', 'login', 'api_key', 'token', 'ssh_key',
                        'certificate', 'env', 'text')),
    service         TEXT CHECK (service IS NULL OR length(service) BETWEEN 1 AND 120),
    access_wanted   TEXT CHECK (access_wanted IS NULL OR length(access_wanted) BETWEEN 1 AND 300),
    requested_secs  INTEGER NOT NULL CHECK (requested_secs > 0),
    requested_uses  INTEGER NOT NULL CHECK (requested_uses > 0),
    reason          TEXT NOT NULL CHECK (length(reason) BETWEEN 15 AND 500),
    state           TEXT NOT NULL DEFAULT 'pending' CHECK (state IN (
                        'pending', 'approved', 'declined', 'refused', 'cancelled', 'expired')),
    created_at      INTEGER NOT NULL,
    decided_at      INTEGER,
    -- A p_ person id for approvals and declines. No foreign key: the people table is
    -- owned by the login migrations.
    decided_by      TEXT CHECK (decided_by IS NULL OR (
                        length(decided_by) = 28 AND substr(decided_by, 1, 2) = 'p_')),
    decision_note   TEXT CHECK (decision_note IS NULL OR length(decision_note) <= 500),
    approved_secs   INTEGER,
    approved_uses   INTEGER,
    -- kh-core::ceiling::Refusal::rule for a refused request.
    refusal_rule    TEXT CHECK (refusal_rule IS NULL OR length(refusal_rule) <= 64),

    CHECK ((asks = 'existing') = (key_ref IS NOT NULL)),
    CHECK ((asks = 'new') = (new_kind IS NOT NULL AND service IS NOT NULL)),
    CHECK (asks = 'new' OR access_wanted IS NULL),
    CHECK ((state = 'pending') = (decided_at IS NULL)),
    CHECK ((state IN ('approved', 'declined')) = (decided_by IS NOT NULL)),
    CHECK ((state = 'refused') = (refusal_rule IS NOT NULL)),
    CHECK ((state = 'approved') = (approved_secs IS NOT NULL AND approved_uses IS NOT NULL)),
    CHECK (state <> 'approved' OR key_id IS NOT NULL),
    CHECK (approved_secs IS NULL OR approved_secs BETWEEN 1 AND requested_secs),
    CHECK (approved_uses IS NULL OR approved_uses BETWEEN 1 AND requested_uses),
    CHECK (decided_at IS NULL OR decided_at >= created_at)
) STRICT;

CREATE INDEX requests_by_identity ON requests (identity_id, created_at);
CREATE INDEX requests_pending ON requests (created_at) WHERE state = 'pending';

-- A request starts pending, or refused when the ceiling turns it away before any
-- person sees it.
CREATE TRIGGER requests_insert_state BEFORE INSERT ON requests
WHEN NEW.state NOT IN ('pending', 'refused')
BEGIN SELECT RAISE(ABORT, 'a request starts pending or refused'); END;

-- Refused means the ceiling turned it away on arrival, so it is only valid at insert.
CREATE TRIGGER requests_refused_at_insert BEFORE UPDATE OF state ON requests
WHEN NEW.state = 'refused'
BEGIN SELECT RAISE(ABORT, 'a request can only be refused when it arrives'); END;

-- Decided requests can never change.
CREATE TRIGGER requests_final BEFORE UPDATE ON requests
WHEN OLD.state <> 'pending'
BEGIN SELECT RAISE(ABORT, 'a decided request cannot change'); END;

-- What was asked never changes, even while pending.
CREATE TRIGGER requests_asked_fixed BEFORE UPDATE ON requests
WHEN NEW.id IS NOT OLD.id
  OR NEW.identity_id IS NOT OLD.identity_id
  OR NEW.asks IS NOT OLD.asks
  OR NEW.key_ref IS NOT OLD.key_ref
  OR NEW.new_kind IS NOT OLD.new_kind
  OR NEW.service IS NOT OLD.service
  OR NEW.access_wanted IS NOT OLD.access_wanted
  OR NEW.requested_secs IS NOT OLD.requested_secs
  OR NEW.requested_uses IS NOT OLD.requested_uses
  OR NEW.reason IS NOT OLD.reason
  OR NEW.created_at IS NOT OLD.created_at
BEGIN SELECT RAISE(ABORT, 'what a request asked for cannot change'); END;

-- The key is fixed once known. A new-key request gets its key at approval, when the
-- key is saved and approved in one step.
CREATE TRIGGER requests_key_fixed BEFORE UPDATE OF key_id ON requests
WHEN NEW.key_id IS NOT OLD.key_id
 AND NOT (OLD.key_id IS NULL AND OLD.asks = 'new' AND NEW.state = 'approved')
BEGIN SELECT RAISE(ABORT, 'the key of a request cannot change'); END;

CREATE TRIGGER requests_no_delete BEFORE DELETE ON requests
BEGIN SELECT RAISE(ABORT, 'requests are never deleted'); END;

-- Loans. The loan token itself is in an encrypted file; the database holds only its
-- accessor.
CREATE TABLE loans (
    id              TEXT PRIMARY KEY NOT NULL CHECK (
                        length(id) = 28 AND substr(id, 1, 2) = 'l_'
                        AND substr(id, 3, 1) BETWEEN '0' AND '7'
                        AND substr(id, 3) NOT GLOB '*[^0-9a-hjkmnp-tv-z]*'),
    request_id      TEXT NOT NULL UNIQUE REFERENCES requests (id),
    identity_id     TEXT NOT NULL REFERENCES identities (id),
    key_id          TEXT NOT NULL REFERENCES keys (id),
    -- The key's tier when it was lent.
    tier            TEXT NOT NULL CHECK (tier IN ('brokered', 'minted', 'exposed')),
    duration_secs   INTEGER NOT NULL CHECK (duration_secs > 0),
    max_uses        INTEGER NOT NULL CHECK (max_uses > 0),
    uses_made       INTEGER NOT NULL DEFAULT 0 CHECK (uses_made BETWEEN 0 AND max_uses),
    state           TEXT NOT NULL DEFAULT 'issuing' CHECK (state IN (
                        'issuing', 'active', 'paused', 'ended')),
    created_at      INTEGER NOT NULL,
    expires_at      INTEGER NOT NULL,
    token_accessor  TEXT UNIQUE CHECK (token_accessor IS NULL OR length(token_accessor) BETWEEN 1 AND 128),
    paused_reason   TEXT CHECK (paused_reason IS NULL OR length(paused_reason) <= 200),
    ended_at        INTEGER,
    end_reason      TEXT CHECK (end_reason IS NULL OR end_reason IN (
                        'expired', 'spent', 'taken_back', 'returned', 'shutdown', 'lost')),
    -- kh-core::Actor's stored form.
    ended_by        TEXT CHECK (ended_by IS NULL OR length(ended_by) <= 40),

    CHECK (expires_at = created_at + duration_secs * 1000),
    CHECK ((state = 'ended') = (ended_at IS NOT NULL)),
    CHECK ((state = 'ended') = (end_reason IS NOT NULL)),
    CHECK ((state = 'ended') = (ended_by IS NOT NULL)),
    CHECK ((state = 'paused') = (paused_reason IS NOT NULL)),
    CHECK (state IN ('issuing', 'ended') OR token_accessor IS NOT NULL),
    CHECK (end_reason IS NOT 'spent' OR uses_made = max_uses),
    CHECK (ended_at IS NULL OR ended_at >= created_at)
) STRICT;

CREATE INDEX loans_open ON loans (identity_id) WHERE state <> 'ended';
CREATE INDEX loans_by_key ON loans (key_id, created_at);

-- A loan comes only from an approved request, matches it, and never exceeds the
-- approved terms.
CREATE TRIGGER loans_from_approved_request BEFORE INSERT ON loans
WHEN NOT EXISTS (
    SELECT 1 FROM requests r
    WHERE r.id = NEW.request_id
      AND r.state = 'approved'
      AND r.identity_id = NEW.identity_id
      AND r.key_id = NEW.key_id
      AND NEW.duration_secs <= r.approved_secs
      AND NEW.max_uses <= r.approved_uses)
BEGIN SELECT RAISE(ABORT, 'a loan must match an approved request'); END;

-- Defence in depth: never lend a deleted key or a canary, or to a paused identity,
-- whatever the lending core decided.
CREATE TRIGGER loans_lendable BEFORE INSERT ON loans
WHEN NOT EXISTS (
    SELECT 1 FROM keys k WHERE k.id = NEW.key_id AND k.deleted_at IS NULL AND k.canary = 0)
  OR NOT EXISTS (
    SELECT 1 FROM identities i WHERE i.id = NEW.identity_id AND i.paused_at IS NULL)
BEGIN SELECT RAISE(ABORT, 'a deleted key, a canary or a paused identity cannot get a loan'); END;

CREATE TRIGGER loans_insert_fresh BEFORE INSERT ON loans
WHEN NEW.state <> 'issuing' OR NEW.uses_made <> 0 OR NEW.token_accessor IS NOT NULL
BEGIN SELECT RAISE(ABORT, 'a loan starts issuing, unused and without a token'); END;

-- Ended loans can never change.
CREATE TRIGGER loans_final BEFORE UPDATE ON loans
WHEN OLD.state = 'ended'
BEGIN SELECT RAISE(ABORT, 'an ended loan cannot change'); END;

-- The terms of a loan never change.
CREATE TRIGGER loans_terms_fixed BEFORE UPDATE ON loans
WHEN NEW.id IS NOT OLD.id
  OR NEW.request_id IS NOT OLD.request_id
  OR NEW.identity_id IS NOT OLD.identity_id
  OR NEW.key_id IS NOT OLD.key_id
  OR NEW.tier IS NOT OLD.tier
  OR NEW.duration_secs IS NOT OLD.duration_secs
  OR NEW.max_uses IS NOT OLD.max_uses
  OR NEW.created_at IS NOT OLD.created_at
  OR NEW.expires_at IS NOT OLD.expires_at
BEGIN SELECT RAISE(ABORT, 'the terms of a loan cannot change'); END;

-- The token accessor is set once.
CREATE TRIGGER loans_accessor_once BEFORE UPDATE OF token_accessor ON loans
WHEN OLD.token_accessor IS NOT NULL AND NEW.token_accessor IS NOT OLD.token_accessor
BEGIN SELECT RAISE(ABORT, 'the token accessor of a loan is set once'); END;

-- Never back to issuing.
CREATE TRIGGER loans_no_reissue BEFORE UPDATE OF state ON loans
WHEN NEW.state = 'issuing' AND OLD.state <> 'issuing'
BEGIN SELECT RAISE(ABORT, 'a loan cannot go back to issuing'); END;

-- Uses only go up, one at a time, and only while the loan is active. In practice the
-- count is raised by the uses_count trigger below, never directly.
CREATE TRIGGER loans_uses_monotonic BEFORE UPDATE OF uses_made ON loans
WHEN NEW.uses_made <> OLD.uses_made
 AND (NEW.uses_made <> OLD.uses_made + 1 OR OLD.state <> 'active')
BEGIN SELECT RAISE(ABORT, 'uses go up by one, and only on an active loan'); END;

CREATE TRIGGER loans_no_delete BEFORE DELETE ON loans
BEGIN SELECT RAISE(ABORT, 'loans are never deleted'); END;

-- Uses. One row per read, written before the vault is asked (spec 4.4). Inserting the
-- row is what counts the use, so a use that can't be recorded isn't made.
CREATE TABLE uses (
    id            TEXT PRIMARY KEY NOT NULL CHECK (
                      length(id) = 28 AND substr(id, 1, 2) = 'u_'
                      AND substr(id, 3, 1) BETWEEN '0' AND '7'
                      AND substr(id, 3) NOT GLOB '*[^0-9a-hjkmnp-tv-z]*'),
    loan_id       TEXT NOT NULL REFERENCES loans (id),
    -- Which use of the loan this is, from 1.
    n             INTEGER NOT NULL CHECK (n >= 1),
    reason        TEXT NOT NULL CHECK (length(reason) BETWEEN 15 AND 500),
    command_line  TEXT CHECK (command_line IS NULL OR length(command_line) BETWEEN 1 AND 2000),
    at            INTEGER NOT NULL,
    UNIQUE (loan_id, n)
) STRICT;

CREATE TRIGGER uses_on_active_loan BEFORE INSERT ON uses
WHEN NOT EXISTS (
    SELECT 1 FROM loans l
    WHERE l.id = NEW.loan_id
      AND l.state = 'active'
      AND l.uses_made < l.max_uses
      AND NEW.n = l.uses_made + 1
      AND NEW.at < l.expires_at)
BEGIN SELECT RAISE(ABORT, 'a use needs an active loan with a use left, in order'); END;

CREATE TRIGGER uses_count AFTER INSERT ON uses
BEGIN UPDATE loans SET uses_made = uses_made + 1 WHERE id = NEW.loan_id; END;

CREATE TRIGGER uses_no_update BEFORE UPDATE ON uses
BEGIN SELECT RAISE(ABORT, 'uses cannot change'); END;

CREATE TRIGGER uses_no_delete BEFORE DELETE ON uses
BEGIN SELECT RAISE(ABORT, 'uses are never deleted'); END;

-- The event log: append-only and hash-chained (kh-core::event). The hash covers the
-- stored bytes of every column but hash itself.
CREATE TABLE events (
    seq        INTEGER PRIMARY KEY NOT NULL CHECK (seq >= 1),
    at_ms      INTEGER NOT NULL,
    kind       TEXT NOT NULL CHECK (length(kind) BETWEEN 3 AND 64),
    actor      TEXT NOT NULL CHECK (length(actor) BETWEEN 1 AND 40),
    subject    TEXT CHECK (subject IS NULL OR length(subject) BETWEEN 1 AND 64),
    data       TEXT NOT NULL CHECK (json_valid(data) AND json_type(data) = 'object'
                                    AND length(data) <= 16384),
    prev_hash  BLOB NOT NULL CHECK (length(prev_hash) = 32),
    hash       BLOB NOT NULL UNIQUE CHECK (length(hash) = 32)
) STRICT;

CREATE INDEX events_by_subject ON events (subject) WHERE subject IS NOT NULL;
CREATE INDEX events_by_kind ON events (kind, at_ms);

-- The next event must follow the last one and point at its hash. The database cannot
-- compute SHA-256, so the hash itself is checked by verify.
CREATE TRIGGER events_link BEFORE INSERT ON events
WHEN NEW.seq IS NOT (SELECT coalesce(max(seq), 0) + 1 FROM events)
  OR NEW.prev_hash IS NOT coalesce(
         (SELECT hash FROM events WHERE seq = NEW.seq - 1), zeroblob(32))
BEGIN SELECT RAISE(ABORT, 'an event must follow the last event and point at its hash'); END;

CREATE TRIGGER events_no_update BEFORE UPDATE ON events
BEGIN SELECT RAISE(ABORT, 'events cannot change'); END;

CREATE TRIGGER events_no_delete BEFORE DELETE ON events
BEGIN SELECT RAISE(ABORT, 'events are never deleted'); END;

-- Where the head hash was sent outside the app: alert channels and the log stack.
-- This is Keyholder's own note of what it sent. verify checks the log against these,
-- and against copies read back from outside, which are the ones that count.
CREATE TABLE event_anchors (
    id       INTEGER PRIMARY KEY NOT NULL,
    seq      INTEGER NOT NULL REFERENCES events (seq),
    hash     BLOB NOT NULL CHECK (length(hash) = 32),
    channel  TEXT NOT NULL CHECK (length(channel) BETWEEN 1 AND 64),
    sent_at  INTEGER NOT NULL
) STRICT;

CREATE TRIGGER event_anchors_match BEFORE INSERT ON event_anchors
WHEN NEW.hash IS NOT (SELECT hash FROM events WHERE seq = NEW.seq)
BEGIN SELECT RAISE(ABORT, 'an anchor must name an event and its hash'); END;

CREATE TRIGGER event_anchors_no_update BEFORE UPDATE ON event_anchors
BEGIN SELECT RAISE(ABORT, 'anchors cannot change'); END;

CREATE TRIGGER event_anchors_no_delete BEFORE DELETE ON event_anchors
BEGIN SELECT RAISE(ABORT, 'anchors are never deleted'); END;
