-- Agent tokens that expire, are bound to one machine, and can be replaced and revoked.
-- Versions 0040 to 0049: agent tokens, the audit match and outside log anchors.
--
-- Until now an identity had one token_hash with no expiry and no binding. Those tokens stop
-- working here, on purpose: each identity needs a new token, issued from its page with a passkey.
UPDATE identities SET token_hash = NULL WHERE token_hash IS NOT NULL;

-- The column stays (SQLite cannot drop a UNIQUE column) and stays empty.
CREATE TRIGGER identities_no_token_hash BEFORE UPDATE OF token_hash ON identities
WHEN NEW.token_hash IS NOT NULL
BEGIN SELECT RAISE(ABORT, 'identity tokens live in identity_tokens'); END;

CREATE TRIGGER identities_no_token_hash_insert BEFORE INSERT ON identities
WHEN NEW.token_hash IS NOT NULL
BEGIN SELECT RAISE(ABORT, 'identity tokens live in identity_tokens'); END;

CREATE TABLE identity_tokens (
    id           TEXT PRIMARY KEY NOT NULL CHECK (
                     length(id) = 28 AND substr(id, 1, 2) = 't_'
                     AND substr(id, 3, 1) BETWEEN '0' AND '7'
                     AND substr(id, 3) NOT GLOB '*[^0-9a-hjkmnp-tv-z]*'),
    identity_id  TEXT NOT NULL REFERENCES identities (id),
    -- SHA-256 of the kh_ token. The token itself is never stored.
    token_hash   BLOB NOT NULL UNIQUE CHECK (length(token_hash) = 32),
    issued_at    INTEGER NOT NULL,
    issued_by    TEXT NOT NULL CHECK (length(issued_by) = 28 AND substr(issued_by, 1, 2) = 'p_'),
    -- At most 90 days.
    expires_at   INTEGER NOT NULL CHECK (
                     expires_at > issued_at AND expires_at <= issued_at + 7776000000),
    -- The one machine it works from: an address, or an IPv6 /64. NULL until the first use when the
    -- owner did not name one; that first use must come before claim_by.
    bound_to     TEXT CHECK (bound_to IS NULL OR length(bound_to) BETWEEN 2 AND 49),
    bound_at     INTEGER,
    claim_by     INTEGER,
    -- When the owner was told that it expires soon.
    warned_at    INTEGER,
    ended_at     INTEGER,
    end_reason   TEXT CHECK (end_reason IS NULL OR end_reason IN ('replaced', 'revoked')),
    CHECK ((bound_to IS NULL) = (bound_at IS NULL)),
    CHECK (bound_to IS NOT NULL OR claim_by IS NOT NULL),
    CHECK ((ended_at IS NULL) = (end_reason IS NULL))
) STRICT;

-- One token per identity that has not been replaced or revoked.
CREATE UNIQUE INDEX identity_tokens_current ON identity_tokens (identity_id) WHERE ended_at IS NULL;

CREATE TRIGGER identity_tokens_fixed BEFORE UPDATE ON identity_tokens
WHEN NEW.id IS NOT OLD.id
  OR NEW.identity_id IS NOT OLD.identity_id
  OR NEW.token_hash IS NOT OLD.token_hash
  OR NEW.issued_at IS NOT OLD.issued_at
  OR NEW.issued_by IS NOT OLD.issued_by
  OR NEW.expires_at IS NOT OLD.expires_at
  OR NEW.claim_by IS NOT OLD.claim_by
BEGIN SELECT RAISE(ABORT, 'a token''s terms cannot change; replace it'); END;

CREATE TRIGGER identity_tokens_bound_once BEFORE UPDATE OF bound_to, bound_at ON identity_tokens
WHEN OLD.bound_to IS NOT NULL
 AND (NEW.bound_to IS NOT OLD.bound_to OR NEW.bound_at IS NOT OLD.bound_at)
BEGIN SELECT RAISE(ABORT, 'a token is bound to a machine once'); END;

CREATE TRIGGER identity_tokens_final BEFORE UPDATE ON identity_tokens
WHEN OLD.ended_at IS NOT NULL
BEGIN SELECT RAISE(ABORT, 'an ended token cannot change'); END;

CREATE TRIGGER identity_tokens_no_delete BEFORE DELETE ON identity_tokens
BEGIN SELECT RAISE(ABORT, 'identity tokens are never deleted; revoke them'); END;

-- A live token used from a machine it is not bound to: someone may have copied it. One row for
-- each address, so a flood of tries makes one event and one alert, not thousands.
CREATE TABLE identity_token_refusals (
    token_id  TEXT NOT NULL REFERENCES identity_tokens (id),
    address   TEXT NOT NULL CHECK (length(address) BETWEEN 2 AND 45),
    tries     INTEGER NOT NULL DEFAULT 1 CHECK (tries >= 1),
    first_at  INTEGER NOT NULL,
    last_at   INTEGER NOT NULL,
    PRIMARY KEY (token_id, address)
) STRICT;
