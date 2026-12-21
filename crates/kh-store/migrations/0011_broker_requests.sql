-- What the broker carried (decision 0002). One row per use of a brokered loan, written in the
-- transaction that counts the use, before the loan's token is handed over. How it ended is a
-- second row, since what was asked never changes.
CREATE TABLE broker_requests (
    use_id      TEXT PRIMARY KEY NOT NULL REFERENCES uses (id),
    -- The action, as kh-core::broker::Action, and the method it arrived with.
    action      TEXT NOT NULL CHECK (action IN (
                    'GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'git-fetch', 'git-push')),
    method      TEXT NOT NULL CHECK (method IN (
                    'GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE')),
    host        TEXT NOT NULL CHECK (length(host) BETWEEN 1 AND 260),
    -- The canonical path. A query can hold anything, so only whether there was one is kept.
    path        TEXT NOT NULL CHECK (length(path) BETWEEN 1 AND 2048),
    has_query   INTEGER NOT NULL CHECK (has_query IN (0, 1)),
    at          INTEGER NOT NULL
) STRICT;

CREATE TRIGGER broker_requests_on_brokered_loan BEFORE INSERT ON broker_requests
WHEN NOT EXISTS (
    SELECT 1 FROM uses u JOIN loans l ON l.id = u.loan_id
    WHERE u.id = NEW.use_id AND u.at = NEW.at AND l.destination_id IS NOT NULL)
BEGIN SELECT RAISE(ABORT, 'a brokered request needs a use of a loan with a destination'); END;

CREATE TRIGGER broker_requests_no_update BEFORE UPDATE ON broker_requests
BEGIN SELECT RAISE(ABORT, 'brokered requests cannot change'); END;

CREATE TRIGGER broker_requests_no_delete BEFORE DELETE ON broker_requests
BEGIN SELECT RAISE(ABORT, 'brokered requests are never deleted'); END;

CREATE TABLE broker_results (
    use_id      TEXT PRIMARY KEY NOT NULL REFERENCES broker_requests (use_id),
    -- kh-core::desk::Outcome, or `unknown` when the broker never reported.
    outcome     TEXT NOT NULL CHECK (outcome IN (
                    'answered', 'cut_off', 'service_failed', 'vault_failed', 'not_sent', 'unknown')),
    -- The service's HTTP status, if it answered.
    status      INTEGER CHECK (status IS NULL OR status BETWEEN 100 AND 999),
    -- Body bytes to the service and back, as the broker counted them.
    sent        INTEGER NOT NULL CHECK (sent >= 0),
    received    INTEGER NOT NULL CHECK (received >= 0),
    at          INTEGER NOT NULL
) STRICT;

CREATE TRIGGER broker_results_no_update BEFORE UPDATE ON broker_results
BEGIN SELECT RAISE(ABORT, 'results cannot change'); END;

CREATE TRIGGER broker_results_no_delete BEFORE DELETE ON broker_results
BEGIN SELECT RAISE(ABORT, 'results are never deleted'); END;

-- Requests with no result yet, so that finding the ones nobody reported on does not read them all.
-- The two triggers keep it; nothing else writes it.
CREATE TABLE broker_open (
    use_id      TEXT PRIMARY KEY NOT NULL REFERENCES broker_requests (use_id),
    at          INTEGER NOT NULL
) STRICT;

CREATE TRIGGER broker_requests_open AFTER INSERT ON broker_requests
BEGIN INSERT INTO broker_open (use_id, at) VALUES (NEW.use_id, NEW.at); END;

CREATE TRIGGER broker_results_close AFTER INSERT ON broker_results
BEGIN DELETE FROM broker_open WHERE use_id = NEW.use_id; END;

-- Requests the destination refused, for counting them. The `broker.refused` event beside each
-- says what was asked. They spend no use, so they have none.
CREATE TABLE broker_refusals (
    id          INTEGER PRIMARY KEY NOT NULL,
    loan_id     TEXT NOT NULL REFERENCES loans (id),
    -- kh-core::broker::Denied::rule.
    rule        TEXT NOT NULL CHECK (length(rule) BETWEEN 1 AND 64),
    at          INTEGER NOT NULL
) STRICT;

CREATE INDEX broker_refusals_by_loan ON broker_refusals (loan_id, at);

CREATE TRIGGER broker_refusals_no_update BEFORE UPDATE ON broker_refusals
BEGIN SELECT RAISE(ABORT, 'refusals cannot change'); END;

CREATE TRIGGER broker_refusals_no_delete BEFORE DELETE ON broker_refusals
BEGIN SELECT RAISE(ABORT, 'refusals are never deleted'); END;
