-- The AI service that reviews what the AIs did (decision 0008). Its key is only in kh-watcher, never here.

CREATE TABLE watch_services (
    -- Made up for the connection. kh-watcher has it beside the key, so each side knows whether they mean the same one.
    id            TEXT PRIMARY KEY NOT NULL CHECK (length(id) = 32 AND id NOT GLOB '*[^0-9a-f]*'),
    format        TEXT NOT NULL CHECK (format IN ('anthropic', 'openai', 'claude_code')),
    url           TEXT NOT NULL CHECK (url GLOB 'https://*' AND length(url) <= 300),
    model         TEXT NOT NULL CHECK (length(model) BETWEEN 1 AND 100),
    -- The most in 24 hours.
    reviews_a_day INTEGER NOT NULL CHECK (reviews_a_day BETWEEN 1 AND 1000),
    tokens_a_day  INTEGER NOT NULL CHECK (tokens_a_day BETWEEN 10000 AND 1000000000),
    -- The last event before it was connected. Nothing older is ever sent.
    after_seq     INTEGER NOT NULL,
    connected_at  INTEGER NOT NULL,
    -- A p_ person id and the signed proof. No foreign keys: the login migrations own those tables.
    connected_by  TEXT NOT NULL,
    proof_id      TEXT NOT NULL,
    ended_at      INTEGER CHECK (ended_at IS NULL OR ended_at >= connected_at),
    -- When kh-watcher first said that it has no key for it.
    lost_at       INTEGER,
    -- When the owner was last told that the day's limit makes an AI wait.
    full_told_at  INTEGER
) STRICT;

-- One at a time.
CREATE UNIQUE INDEX watch_services_one ON watch_services ((1)) WHERE ended_at IS NULL;

CREATE TRIGGER watch_services_fixed BEFORE UPDATE ON watch_services
WHEN OLD.ended_at IS NOT NULL
  OR NEW.id IS NOT OLD.id OR NEW.format IS NOT OLD.format OR NEW.url IS NOT OLD.url OR NEW.model IS NOT OLD.model
  OR NEW.reviews_a_day IS NOT OLD.reviews_a_day OR NEW.tokens_a_day IS NOT OLD.tokens_a_day
  OR NEW.after_seq IS NOT OLD.after_seq OR NEW.connected_at IS NOT OLD.connected_at
  OR NEW.connected_by IS NOT OLD.connected_by OR NEW.proof_id IS NOT OLD.proof_id
BEGIN SELECT RAISE(ABORT, 'a connected service can only be ended'); END;
CREATE TRIGGER watch_services_no_delete BEFORE DELETE ON watch_services
BEGIN SELECT RAISE(ABORT, 'a connected service is never deleted'); END;
