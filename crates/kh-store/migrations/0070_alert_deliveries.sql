-- How the last message to each alert channel went, so that a channel that stopped working is seen before it is needed.
-- A table of its own, because 0102 rebuilds alert_channels, and on a new database it runs after this.
CREATE TABLE alert_deliveries (
    channel_id TEXT PRIMARY KEY NOT NULL,
    at_ms      INTEGER NOT NULL,
    ok         INTEGER NOT NULL CHECK (ok IN (0, 1)),
    -- Why it failed, in Keyholder's own words. Never the channel's URL.
    error      TEXT CHECK (error IS NULL OR length(error) <= 200),
    CHECK ((ok = 1) = (error IS NULL))
) STRICT;
