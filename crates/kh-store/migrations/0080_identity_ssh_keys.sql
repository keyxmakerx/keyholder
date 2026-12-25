-- The public half of the SSH key that each AI made for itself. Decision 0006.
-- Versions 0080 to 0089: SSH access.
--
-- A key here opens nothing. It counts on a machine only once the owner has put it in that machine's rules and accepted
-- them at its console.
CREATE TABLE identity_ssh_keys (
    id           INTEGER PRIMARY KEY NOT NULL,
    identity_id  TEXT NOT NULL REFERENCES identities (id),
    -- "ssh-ed25519 AAAA…", with no comment.
    public_key   TEXT NOT NULL CHECK (
                     length(public_key) = 80
                     AND substr(public_key, 1, 32) = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5'),
    set_at       INTEGER NOT NULL,
    -- When the AI sent another one.
    ended_at     INTEGER CHECK (ended_at IS NULL OR ended_at >= set_at)
) STRICT;

CREATE UNIQUE INDEX identity_ssh_keys_current ON identity_ssh_keys (identity_id) WHERE ended_at IS NULL;

CREATE TRIGGER identity_ssh_keys_fixed BEFORE UPDATE ON identity_ssh_keys
WHEN OLD.ended_at IS NOT NULL
  OR NEW.id IS NOT OLD.id
  OR NEW.identity_id IS NOT OLD.identity_id
  OR NEW.public_key IS NOT OLD.public_key
  OR NEW.set_at IS NOT OLD.set_at
BEGIN SELECT RAISE(ABORT, 'an SSH key can only be ended'); END;

CREATE TRIGGER identity_ssh_keys_no_delete BEFORE DELETE ON identity_ssh_keys
BEGIN SELECT RAISE(ABORT, 'SSH keys are never deleted'); END;
