-- People who log in, their passkeys, browser sessions and pending WebAuthn ceremonies.
-- Owned by the web shell (kh-server). Versions 0100 to 0199 are reserved for it.

CREATE TABLE settings (
    key   TEXT PRIMARY KEY NOT NULL,
    value TEXT NOT NULL
) STRICT;

CREATE TABLE persons (
    id              TEXT PRIMARY KEY NOT NULL CHECK (id GLOB 'p_[0-9a-z]*' AND length(id) = 28),
    display_name    TEXT NOT NULL CHECK (length(display_name) BETWEEN 1 AND 64),
    role            TEXT NOT NULL CHECK (role IN ('owner', 'approver')),
    -- The WebAuthn user handle: 32 random bytes, never shown, never reused.
    webauthn_handle BLOB NOT NULL UNIQUE CHECK (length(webauthn_handle) = 32),
    created_at      TEXT NOT NULL,
    -- Set by `keyholder reset-owner`. A removed person can't log in; the row stays for the proofs that name it.
    removed_at      TEXT
) STRICT;

CREATE TABLE passkeys (
    id               TEXT PRIMARY KEY NOT NULL,
    person_id        TEXT NOT NULL REFERENCES persons (id),
    credential_id    BLOB NOT NULL UNIQUE,
    -- webauthn-rs-core's serialised Credential: a public key and a counter, nothing secret.
    credential_json  TEXT NOT NULL,
    nickname         TEXT NOT NULL CHECK (length(nickname) BETWEEN 1 AND 64),
    -- Whether the authenticator verified the user (PIN or biometric) when it was registered.
    registered_with_uv INTEGER NOT NULL CHECK (registered_with_uv IN (0, 1)),
    created_at       TEXT NOT NULL,
    last_used_at     TEXT
) STRICT;

CREATE INDEX passkeys_person ON passkeys (person_id);

-- Browser sessions. Only the SHA-256 of the cookie value is stored.
CREATE TABLE sessions (
    id_hash      BLOB PRIMARY KEY NOT NULL CHECK (length(id_hash) = 32),
    kind         TEXT NOT NULL CHECK (kind IN ('anonymous', 'setup', 'person')),
    person_id    TEXT REFERENCES persons (id),
    csrf_token   TEXT NOT NULL,
    created_at   TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    expires_at   TEXT NOT NULL,
    CHECK ((kind = 'person') = (person_id IS NOT NULL))
) STRICT;

-- A WebAuthn ceremony that has been started and not yet finished. Each row is used at most once.
CREATE TABLE ceremonies (
    id           TEXT PRIMARY KEY NOT NULL,
    session_hash BLOB NOT NULL,
    purpose      TEXT NOT NULL,
    subject      TEXT,
    state_json   TEXT NOT NULL,
    -- For step-up: the hash of the exact terms and the nonce the challenge was derived from.
    terms_hash   BLOB,
    nonce        BLOB,
    -- For step-up: the approver's checked input (a nickname, lowered terms), as JSON.
    input_json   TEXT,
    expires_at   TEXT NOT NULL
) STRICT;

-- The signed proof of every step-up. Append-only: the event chain holds the SHA-256 of each row's assertion.
CREATE TABLE step_up_proofs (
    id              TEXT PRIMARY KEY NOT NULL,
    person_id       TEXT NOT NULL REFERENCES persons (id),
    passkey_id      TEXT NOT NULL,
    -- The passkey's public key at the time, so the proof can be checked after the passkey is removed.
    credential_json TEXT NOT NULL,
    action          TEXT NOT NULL,
    subject         TEXT,
    terms_text      TEXT NOT NULL,
    terms_hash      BLOB NOT NULL CHECK (length(terms_hash) = 32),
    nonce           BLOB NOT NULL CHECK (length(nonce) = 32),
    assertion_json  TEXT NOT NULL,
    assertion_hash  BLOB NOT NULL CHECK (length(assertion_hash) = 32),
    user_verified   INTEGER NOT NULL CHECK (user_verified IN (0, 1)),
    created_at      TEXT NOT NULL
) STRICT;

CREATE TRIGGER step_up_proofs_no_update BEFORE UPDATE ON step_up_proofs
BEGIN SELECT RAISE(ABORT, 'step-up proofs are append-only'); END;
CREATE TRIGGER step_up_proofs_no_delete BEFORE DELETE ON step_up_proofs
BEGIN SELECT RAISE(ABORT, 'step-up proofs are append-only'); END;

-- One-time setup codes. Only a hash is stored; at most one is live at a time.
CREATE TABLE setup_codes (
    id          TEXT PRIMARY KEY NOT NULL,
    code_hash   BLOB NOT NULL CHECK (length(code_hash) = 32),
    created_at  TEXT NOT NULL,
    expires_at  TEXT NOT NULL,
    used_at     TEXT,
    revoked_at  TEXT,
    failed_attempts INTEGER NOT NULL DEFAULT 0
) STRICT;

-- The recovery code printed on the recovery sheet, stored as an Argon2id hash.
CREATE TABLE recovery_codes (
    id          TEXT PRIMARY KEY NOT NULL,
    phc         TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    confirmed_at TEXT,
    used_at     TEXT
) STRICT;

-- Single-use links that `keyholder recover` prints, to enrol a new passkey.
CREATE TABLE recovery_links (
    token_hash  BLOB PRIMARY KEY NOT NULL CHECK (length(token_hash) = 32),
    person_id   TEXT NOT NULL REFERENCES persons (id),
    created_at  TEXT NOT NULL,
    expires_at  TEXT NOT NULL,
    used_at     TEXT
) STRICT;

-- Alert channels. The URL can carry a token, so it is never shown in full or logged.
CREATE TABLE alert_channels (
    id           TEXT PRIMARY KEY NOT NULL,
    kind         TEXT NOT NULL CHECK (kind IN ('webhook', 'ntfy')),
    name         TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 64),
    url          TEXT NOT NULL,
    created_at   TEXT NOT NULL,
    last_test_at TEXT,
    last_test_ok INTEGER
) STRICT;
