-- What an AI says that it used an access for, once that access is over. Owned by kh-lend.
--
-- Asked politely, and never required. It is the AI's claim, kept beside the record of what it did and never in place of
-- it. The access is a loan of a key (l_), a folder (g_), a visit over SSH (s_) or a root run (x_), so there is no
-- foreign key; kh-lend checks that it was this identity's and that it is over.

CREATE TABLE used_for (
    access_id    TEXT PRIMARY KEY NOT NULL CHECK (
                     length(access_id) = 28 AND substr(access_id, 1, 2) IN ('l_', 'g_', 's_', 'x_')),
    identity_id  TEXT NOT NULL REFERENCES identities (id),
    -- AI-written: a JSON list of one to three short lines, checked by kh-core::text and with what looked like a
    -- password removed. The event `activity.said` holds the SHA-256 of exactly this text.
    points       TEXT NOT NULL CHECK (
                     json_valid(points) AND json_type(points) = 'array'
                     AND json_array_length(points) BETWEEN 1 AND 3 AND length(points) <= 4096),
    said_at      INTEGER NOT NULL
) STRICT;

CREATE TRIGGER used_for_no_update BEFORE UPDATE ON used_for
BEGIN SELECT RAISE(ABORT, 'what an AI said cannot change'); END;

CREATE TRIGGER used_for_no_delete BEFORE DELETE ON used_for
BEGIN SELECT RAISE(ABORT, 'what an AI said is never deleted'); END;

-- Since when AIs are asked. Of an access that ended before that, nobody can say that the AI kept silent.
CREATE TABLE used_for_since (
    only_one INTEGER PRIMARY KEY NOT NULL CHECK (only_one = 1),
    at       INTEGER NOT NULL
) STRICT;
INSERT INTO used_for_since (only_one, at) VALUES (1, CAST(unixepoch('subsec') * 1000 AS INTEGER));
