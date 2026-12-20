-- Vault drift (spec 4.7). The server's hourly drift check sets drift_at when the vault's policies,
-- roles, mounts, audit devices or key entities differ from the expected layout; kh-lend halts
-- lending and reading while it is set. Only a person acknowledging it, with a passkey, clears it,
-- and the next check sets it again if the difference is still there. The summary names what
-- differs (policy and mount names), never a value or a token.
ALTER TABLE lending_state ADD COLUMN drift_at INTEGER;
ALTER TABLE lending_state ADD COLUMN drift_summary TEXT
    CHECK (drift_summary IS NULL OR length(drift_summary) BETWEEN 1 AND 2000);
