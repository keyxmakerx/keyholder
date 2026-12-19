-- "Didn't work" reports and invited retries (issue 17). Owned by kh-lend.
--
-- An agent reports that a loan's key did not work. The report ends the loan (as `returned`)
-- in the same transaction, if it was still open. A person may then invite one retry of that
-- loan, for an hour. The retry is a normal request that still needs a passkey approval; the
-- only thing the invitation changes is that the retry is left out of the flood brake and the
-- declines-in-a-row count.

-- One report per loan, from the loan's identity, after the loan has ended.
CREATE TABLE loan_reports (
    loan_id      TEXT PRIMARY KEY NOT NULL REFERENCES loans (id),
    outcome      TEXT NOT NULL CHECK (outcome IN ('failed')),
    -- AI-written, checked by kh-core::text (the reason rules) before it is stored.
    note         TEXT NOT NULL CHECK (length(note) BETWEEN 15 AND 500),
    reported_at  INTEGER NOT NULL
) STRICT;

CREATE TRIGGER loan_reports_for_ended_loan BEFORE INSERT ON loan_reports
WHEN NOT EXISTS (
    SELECT 1 FROM loans l
    WHERE l.id = NEW.loan_id AND l.state = 'ended' AND l.ended_at <= NEW.reported_at)
BEGIN SELECT RAISE(ABORT, 'a report needs a loan that has ended'); END;

CREATE TRIGGER loan_reports_no_update BEFORE UPDATE ON loan_reports
BEGIN SELECT RAISE(ABORT, 'reports cannot change'); END;

CREATE TRIGGER loan_reports_no_delete BEFORE DELETE ON loan_reports
BEGIN SELECT RAISE(ABORT, 'reports are never deleted'); END;

-- One invitation per reported loan. It is open until it expires or a request uses it.
CREATE TABLE retry_invitations (
    loan_id        TEXT PRIMARY KEY NOT NULL REFERENCES loan_reports (loan_id),
    -- The p_ person who tapped "Allow one retry". No foreign key, as for requests.decided_by.
    invited_by     TEXT NOT NULL CHECK (
                       length(invited_by) = 28 AND substr(invited_by, 1, 2) = 'p_'),
    invited_at     INTEGER NOT NULL,
    expires_at     INTEGER NOT NULL CHECK (expires_at = invited_at + 3600000),
    -- The request that used it.
    retry_request  TEXT UNIQUE REFERENCES requests (id),
    used_at        INTEGER,
    CHECK ((retry_request IS NULL) = (used_at IS NULL)),
    CHECK (used_at IS NULL OR used_at BETWEEN invited_at AND expires_at)
) STRICT;

CREATE TRIGGER retry_invitations_new BEFORE INSERT ON retry_invitations
WHEN NEW.retry_request IS NOT NULL
BEGIN SELECT RAISE(ABORT, 'an invitation starts unused'); END;

-- Used once, by a request from the loan's own identity for the loan's own key, made at the
-- moment it is used. The key is checked as the request named it (the loan key's id or its
-- name), and as it resolved when the ceiling allowed it; a refused request has no key_id.
-- Nothing else about an invitation ever changes.
CREATE TRIGGER retry_invitations_use BEFORE UPDATE ON retry_invitations
WHEN OLD.retry_request IS NOT NULL
  OR NEW.loan_id IS NOT OLD.loan_id
  OR NEW.invited_by IS NOT OLD.invited_by
  OR NEW.invited_at IS NOT OLD.invited_at
  OR NEW.expires_at IS NOT OLD.expires_at
  OR NEW.retry_request IS NULL
  OR NOT EXISTS (
    SELECT 1 FROM requests r JOIN loans l ON l.id = NEW.loan_id
    WHERE r.id = NEW.retry_request
      AND r.identity_id = l.identity_id
      AND r.asks = 'existing'
      AND (r.key_id IS NULL OR r.key_id = l.key_id)
      AND r.key_ref IN (l.key_id, (SELECT k.name FROM keys k WHERE k.id = l.key_id))
      AND r.created_at = NEW.used_at)
BEGIN SELECT RAISE(ABORT, 'an invitation is used once, by a retry of its own loan'); END;

CREATE TRIGGER retry_invitations_no_delete BEFORE DELETE ON retry_invitations
BEGIN SELECT RAISE(ABORT, 'invitations are never deleted'); END;
