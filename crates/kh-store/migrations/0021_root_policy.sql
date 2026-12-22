-- The root policy: signed as a whole, with one section for each machine (kh-core::root::policy).

CREATE TABLE root_policies (
    serial      INTEGER PRIMARY KEY NOT NULL CHECK (serial >= 1),
    set_by      TEXT NOT NULL CHECK (length(set_by) = 28 AND substr(set_by, 1, 2) = 'p_'),
    -- The signed proof in step_up_proofs.
    proof_id    TEXT NOT NULL UNIQUE,
    created_at  INTEGER NOT NULL
) STRICT;

CREATE TRIGGER root_policies_next BEFORE INSERT ON root_policies
WHEN NEW.serial IS NOT (SELECT coalesce(max(serial), 0) + 1 FROM root_policies)
BEGIN SELECT RAISE(ABORT, 'a policy takes the next serial'); END;
CREATE TRIGGER root_policies_no_update BEFORE UPDATE ON root_policies
BEGIN SELECT RAISE(ABORT, 'a signed policy cannot change'); END;
CREATE TRIGGER root_policies_no_delete BEFORE DELETE ON root_policies
BEGIN SELECT RAISE(ABORT, 'policies are never deleted'); END;

CREATE TABLE root_policy_sections (
    serial   INTEGER NOT NULL REFERENCES root_policies (serial),
    host_id  TEXT NOT NULL REFERENCES hosts (id),
    -- The exact text whose hash was signed.
    section  TEXT NOT NULL CHECK (json_valid(section) AND length(section) <= 262144),
    sha256   BLOB NOT NULL CHECK (length(sha256) = 32),
    PRIMARY KEY (serial, host_id)
) STRICT;

CREATE TRIGGER root_policy_sections_match BEFORE INSERT ON root_policy_sections
WHEN json_extract(NEW.section, '$.serial') IS NOT NEW.serial
  OR json_extract(NEW.section, '$.host') IS NOT NEW.host_id
  OR NEW.serial IS NOT (SELECT max(serial) FROM root_policies)
BEGIN SELECT RAISE(ABORT, 'a section belongs to its own machine and the newest policy'); END;
CREATE TRIGGER root_policy_sections_no_update BEFORE UPDATE ON root_policy_sections
BEGIN SELECT RAISE(ABORT, 'a signed section cannot change'); END;
CREATE TRIGGER root_policy_sections_no_delete BEFORE DELETE ON root_policy_sections
BEGIN SELECT RAISE(ABORT, 'sections are never deleted'); END;
