-- Where a brokered key may be sent, how, and for what (decision 0002). Range 0010 to 0019 is
-- the broker's.
--
-- A destination is never edited: a change is a new version, and the newest one is the key's. A
-- loan points at the version that was approved, so a later change does not alter it.
CREATE TABLE key_destinations (
    id          INTEGER PRIMARY KEY NOT NULL,
    key_id      TEXT NOT NULL REFERENCES keys (id),
    version     INTEGER NOT NULL CHECK (version >= 1),
    -- kh-core::broker::Destination as JSON. It never holds a value.
    destination TEXT NOT NULL CHECK (json_valid(destination)
                                     AND json_type(destination) = 'object'
                                     AND length(destination) <= 65536),
    -- SHA-256 of the destination's bytes. Step-up terms and events name it.
    sha256      BLOB NOT NULL CHECK (length(sha256) = 32),
    created_at  INTEGER NOT NULL,
    -- The p_ person who set it. No foreign key, as for requests.decided_by.
    created_by  TEXT NOT NULL CHECK (
                    length(created_by) = 28 AND substr(created_by, 1, 2) = 'p_'),
    UNIQUE (key_id, version)
) STRICT;

CREATE TRIGGER key_destinations_next BEFORE INSERT ON key_destinations
WHEN NEW.version IS NOT (
        SELECT coalesce(max(version), 0) + 1 FROM key_destinations WHERE key_id = NEW.key_id)
  OR NOT EXISTS (
        SELECT 1 FROM keys k
        WHERE k.id = NEW.key_id AND k.tier = 'brokered' AND k.deleted_at IS NULL)
BEGIN SELECT RAISE(ABORT, 'a destination is the next version for a live brokered key'); END;

CREATE TRIGGER key_destinations_no_update BEFORE UPDATE ON key_destinations
BEGIN SELECT RAISE(ABORT, 'a destination cannot change; add a version'); END;

CREATE TRIGGER key_destinations_no_delete BEFORE DELETE ON key_destinations
BEGIN SELECT RAISE(ABORT, 'destinations are never deleted'); END;

-- The version a loan was approved for. NULL for a loan that is not brokered, and for a loan made
-- before destinations existed, which the broker refuses.
ALTER TABLE loans ADD COLUMN destination_id INTEGER REFERENCES key_destinations (id);

CREATE TRIGGER loans_destination_match BEFORE INSERT ON loans
WHEN NEW.destination_id IS NOT NULL AND (
        NEW.tier IS NOT 'brokered'
     OR NOT EXISTS (
            SELECT 1 FROM key_destinations d
            WHERE d.id = NEW.destination_id AND d.key_id = NEW.key_id))
BEGIN SELECT RAISE(ABORT, 'a loan''s destination must be one of its own key''s'); END;

CREATE TRIGGER loans_destination_fixed BEFORE UPDATE OF destination_id ON loans
WHEN NEW.destination_id IS NOT OLD.destination_id
BEGIN SELECT RAISE(ABORT, 'the destination of a loan cannot change'); END;
