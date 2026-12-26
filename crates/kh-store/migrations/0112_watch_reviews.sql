-- Reviews by the connected service, with the exact text that each one sent.

CREATE TABLE watch_reviews (
    id          TEXT PRIMARY KEY NOT NULL CHECK (
                    length(id) = 28 AND substr(id, 1, 2) = 'w_'
                    AND substr(id, 3, 1) BETWEEN '0' AND '7'
                    AND substr(id, 3) NOT GLOB '*[^0-9a-hjkmnp-tv-z]*'),
    service_id  TEXT NOT NULL REFERENCES watch_services (id),
    identity_id TEXT NOT NULL REFERENCES identities (id),
    -- The events it covers: those after the first number, up to and with the second.
    after_seq   INTEGER NOT NULL,
    to_seq      INTEGER NOT NULL CHECK (to_seq > after_seq),
    made_at     INTEGER NOT NULL,
    -- `waiting` for kh-watcher, `taken` by it, `done`, or `failed`.
    state       TEXT NOT NULL DEFAULT 'waiting' CHECK (state IN ('waiting', 'taken', 'done', 'failed')),
    -- Not to be taken before this.
    take_at     INTEGER NOT NULL,
    taken_at    INTEGER,
    -- How often it was handed out, and so may have been sent.
    tries       INTEGER NOT NULL DEFAULT 0 CHECK (tries >= 0),
    ended_at    INTEGER,
    trouble     TEXT CHECK (trouble IS NULL OR length(trouble) BETWEEN 1 AND 40),
    -- What is sent, what each marker in it stands for, and the records behind each line. All three go when the first of
    -- those records does.
    text        TEXT,
    names       TEXT CHECK (names IS NULL OR json_valid(names)),
    refs        TEXT CHECK (refs IS NULL OR json_valid(refs)),
    until       INTEGER NOT NULL,
    sha256      BLOB NOT NULL CHECK (length(sha256) = 32),
    -- The number of the line that Keyholder made up.
    planted     INTEGER NOT NULL CHECK (planted BETWEEN 1 AND lines),
    lines       INTEGER NOT NULL CHECK (lines >= 2),
    -- How many more didn't fit.
    more        INTEGER NOT NULL CHECK (more >= 0),
    -- By the service's own count, over all tries.
    tokens_in   INTEGER NOT NULL DEFAULT 0,
    tokens_out  INTEGER NOT NULL DEFAULT 0,
    CHECK ((state IN ('done', 'failed')) = (ended_at IS NOT NULL)),
    CHECK (state <> 'failed' OR trouble IS NOT NULL),
    CHECK (state <> 'done' OR trouble IS NULL),
    CHECK ((text IS NULL) = (names IS NULL) AND (text IS NULL) = (refs IS NULL))
) STRICT;

-- One at a time for each AI.
CREATE UNIQUE INDEX watch_reviews_open ON watch_reviews (identity_id) WHERE state IN ('waiting', 'taken');
CREATE INDEX watch_reviews_by_identity ON watch_reviews (identity_id, made_at);
CREATE INDEX watch_reviews_by_time ON watch_reviews (made_at);
CREATE INDEX watch_reviews_kept ON watch_reviews (until) WHERE text IS NOT NULL;

CREATE TRIGGER watch_reviews_fixed BEFORE UPDATE ON watch_reviews
WHEN NEW.id IS NOT OLD.id OR NEW.service_id IS NOT OLD.service_id OR NEW.identity_id IS NOT OLD.identity_id
  OR NEW.after_seq IS NOT OLD.after_seq OR NEW.to_seq IS NOT OLD.to_seq OR NEW.made_at IS NOT OLD.made_at
  OR NEW.sha256 IS NOT OLD.sha256 OR NEW.planted IS NOT OLD.planted OR NEW.lines IS NOT OLD.lines
  OR NEW.more IS NOT OLD.more OR NEW.until IS NOT OLD.until
  OR (NEW.text IS NOT NULL AND (NEW.text IS NOT OLD.text OR NEW.names IS NOT OLD.names OR NEW.refs IS NOT OLD.refs))
  OR (OLD.ended_at IS NOT NULL AND (NEW.state IS NOT OLD.state OR NEW.trouble IS NOT OLD.trouble
      OR NEW.ended_at IS NOT OLD.ended_at OR NEW.tries IS NOT OLD.tries))
BEGIN SELECT RAISE(ABORT, 'what a review was about does not change'); END;
CREATE TRIGGER watch_reviews_no_delete BEFORE DELETE ON watch_reviews
BEGIN SELECT RAISE(ABORT, 'reviews are never deleted'); END;

-- How far each AI's record was reviewed by a service, and how many reviews failed since.
CREATE TABLE watch_progress (
    identity_id  TEXT PRIMARY KEY NOT NULL REFERENCES identities (id),
    service_id   TEXT NOT NULL REFERENCES watch_services (id),
    seq          INTEGER NOT NULL,
    -- When a review last worked, or there was nothing to review.
    reviewed_at  INTEGER,
    failed       INTEGER NOT NULL DEFAULT 0 CHECK (failed >= 0),
    -- When the owner was last told that they fail.
    told_at      INTEGER
) STRICT;

-- A finding of a review, and what the model wrote about it.
ALTER TABLE watch_findings ADD COLUMN review_id TEXT REFERENCES watch_reviews (id);
ALTER TABLE watch_findings ADD COLUMN said TEXT CHECK (said IS NULL OR length(said) <= 300);
CREATE INDEX watch_findings_by_review ON watch_findings (review_id) WHERE review_id IS NOT NULL;
CREATE TRIGGER watch_findings_said_fixed BEFORE UPDATE ON watch_findings
WHEN NEW.review_id IS NOT OLD.review_id OR NEW.said IS NOT OLD.said
BEGIN SELECT RAISE(ABORT, 'what a review said does not change'); END;
