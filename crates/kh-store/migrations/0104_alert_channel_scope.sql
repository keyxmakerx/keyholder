-- Whether a channel gets only the alerts that need the owner soon (crates/kh-server/src/alerts.rs, `Weight`).
-- Channels that exist keep getting every alert.
ALTER TABLE alert_channels ADD COLUMN important_only INTEGER NOT NULL DEFAULT 0 CHECK (important_only IN (0, 1));
