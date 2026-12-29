-- Enrolment codes are sealed with a key that is only in Keyholder's memory (crates/kh-server/src/root/mod.rs), so the
-- database doesn't hold one that can be read. Codes that are waiting at the upgrade can't be sealed here. They get a
-- value that opens with no key, and Keyholder ends them as it starts, together with the machines waiting for them.
CREATE TABLE host_codes_sealed (
    host_id     TEXT PRIMARY KEY NOT NULL REFERENCES hosts (id),
    -- "KHA1" || nonce(12) || AES-256-GCM(code) with a 16-byte tag.
    sealed      BLOB CHECK (sealed IS NULL OR (substr(sealed, 1, 4) = X'4B484131' AND length(sealed) = 51)),
    created_at  INTEGER NOT NULL,
    expires_at  INTEGER NOT NULL CHECK (expires_at = created_at + 900000),
    ended_at    INTEGER,
    CHECK ((sealed IS NULL) = (ended_at IS NOT NULL))
) STRICT;

INSERT INTO host_codes_sealed (host_id, sealed, created_at, expires_at, ended_at)
SELECT host_id, CASE WHEN code IS NOT NULL THEN 
    X'4B4841310000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000' END,
    created_at, expires_at, ended_at
FROM host_codes;

DROP TABLE host_codes;
ALTER TABLE host_codes_sealed RENAME TO host_codes;

CREATE TRIGGER host_codes_once BEFORE UPDATE ON host_codes
WHEN OLD.ended_at IS NOT NULL
  OR NEW.host_id IS NOT OLD.host_id
  OR NEW.created_at IS NOT OLD.created_at
  OR (NEW.sealed IS NOT NULL AND NEW.sealed IS NOT OLD.sealed)
BEGIN SELECT RAISE(ABORT, 'an enrolment code is used once'); END;
