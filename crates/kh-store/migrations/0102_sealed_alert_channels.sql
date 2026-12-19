-- Alert channel URLs are credentials, so they are stored sealed (see crates/kh-server/src/sealed.rs).
-- The plain `url` column is replaced by `url_sealed` and a display-only `url_hint` (scheme and host).
-- Keyholder has had no release, so no deployment holds channels yet; the table is rebuilt empty rather
-- than leaving a plain-text copy of any URL in the database file.
DROP TABLE alert_channels;

CREATE TABLE alert_channels (
    id           TEXT PRIMARY KEY NOT NULL,
    kind         TEXT NOT NULL CHECK (kind IN ('webhook', 'ntfy')),
    name         TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 64),
    -- "KHA1" || nonce(12) || AES-256-GCM(url) with a 16-byte tag.
    url_sealed   BLOB NOT NULL CHECK (substr(url_sealed, 1, 4) = X'4B484131' AND length(url_sealed) >= 32),
    url_hint     TEXT NOT NULL CHECK (length(url_hint) BETWEEN 1 AND 300),
    created_at   TEXT NOT NULL,
    last_test_at TEXT,
    last_test_ok INTEGER
) STRICT;
