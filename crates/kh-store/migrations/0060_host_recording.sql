-- Whether what the AIs' accounts do on a machine is recorded there, as its helper last said (decision 0005).

CREATE TABLE host_recording (
    host_id      TEXT PRIMARY KEY NOT NULL REFERENCES hosts (id),
    -- The state's name, from kh_core::activity::Recording. Anything but 'on' stops root runs there.
    state        TEXT NOT NULL CHECK (length(state) BETWEEN 1 AND 40),
    -- Since when it is on, or since when it isn't.
    since        INTEGER NOT NULL,
    -- When the machine last said so. Too long ago counts as unknown.
    reported_at  INTEGER NOT NULL,
    -- When the owner was last alerted about a stop there, and about a summary that was refused.
    stop_alerted_at     INTEGER,
    refused_alerted_at  INTEGER
) STRICT;
