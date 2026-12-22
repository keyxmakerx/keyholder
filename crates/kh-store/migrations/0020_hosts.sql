-- Machines with a root helper (decision 0003).

CREATE TABLE hosts (
    id            TEXT PRIMARY KEY NOT NULL CHECK (
                      length(id) = 28 AND substr(id, 1, 2) = 'h_'
                      AND substr(id, 3, 1) BETWEEN '0' AND '7'
                      AND substr(id, 3) NOT GLOB '*[^0-9a-hjkmnp-tv-z]*'),
    name          TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 120),
    created_at    INTEGER NOT NULL,
    -- SHA-256 of the machine's khh_ token, set when it enrols. The token itself is never stored.
    token_hash    BLOB UNIQUE CHECK (token_hash IS NULL OR length(token_hash) = 32),
    enrolled_at   INTEGER,
    removed_at    INTEGER,
    last_seen_at  INTEGER,
    -- What the helper last said: the policy it accepted at the console, and since when its disk is nearly full.
    accepted_serial INTEGER CHECK (accepted_serial IS NULL OR accepted_serial >= 0),
    low_disk_at   INTEGER,
    CHECK ((token_hash IS NULL) = (enrolled_at IS NULL))
) STRICT;

-- A name can be used again once its machine is removed.
CREATE UNIQUE INDEX hosts_name ON hosts (name) WHERE removed_at IS NULL;

CREATE TRIGGER hosts_fixed BEFORE UPDATE ON hosts
WHEN NEW.id IS NOT OLD.id
  OR NEW.created_at IS NOT OLD.created_at
  OR (OLD.enrolled_at IS NOT NULL
      AND (NEW.enrolled_at IS NOT OLD.enrolled_at OR NEW.token_hash IS NOT OLD.token_hash))
BEGIN SELECT RAISE(ABORT, 'a machine enrols once'); END;

CREATE TRIGGER hosts_stay_removed BEFORE UPDATE ON hosts
WHEN OLD.removed_at IS NOT NULL
BEGIN SELECT RAISE(ABORT, 'a removed machine cannot change'); END;

CREATE TRIGGER hosts_no_delete BEFORE DELETE ON hosts
BEGIN SELECT RAISE(ABORT, 'machines are removed by setting removed_at'); END;

-- One-time enrolment codes. The code is needed in the clear to answer the helper's HMAC, so it is kept until it is
-- used or expires, and then wiped.
CREATE TABLE host_codes (
    host_id     TEXT PRIMARY KEY NOT NULL REFERENCES hosts (id),
    code        TEXT CHECK (code IS NULL OR length(code) BETWEEN 16 AND 40),
    created_at  INTEGER NOT NULL,
    expires_at  INTEGER NOT NULL CHECK (expires_at = created_at + 900000),
    failures    INTEGER NOT NULL DEFAULT 0 CHECK (failures >= 0),
    ended_at    INTEGER,
    CHECK ((code IS NULL) = (ended_at IS NOT NULL))
) STRICT;

CREATE TRIGGER host_codes_once BEFORE UPDATE ON host_codes
WHEN OLD.ended_at IS NOT NULL
  OR NEW.host_id IS NOT OLD.host_id
  OR NEW.created_at IS NOT OLD.created_at
  OR (NEW.code IS NOT NULL AND NEW.code IS NOT OLD.code)
BEGIN SELECT RAISE(ABORT, 'an enrolment code is used once'); END;

-- Passkeys added after a machine enrolled, each vouched for by one it already trusts. The signed proof is in
-- step_up_proofs. No foreign keys there: the login migrations own those tables.
CREATE TABLE host_trusts (
    proof_id    TEXT PRIMARY KEY NOT NULL,
    passkey_id  TEXT NOT NULL,
    created_at  INTEGER NOT NULL
) STRICT;

CREATE TRIGGER host_trusts_no_update BEFORE UPDATE ON host_trusts
BEGIN SELECT RAISE(ABORT, 'a trust record cannot change'); END;
CREATE TRIGGER host_trusts_no_delete BEFORE DELETE ON host_trusts
BEGIN SELECT RAISE(ABORT, 'trust records are never deleted'); END;
