-- Whether the step-up ceremony demanded user verification (PIN or biometric). `keyholder verify` then
-- checks the UV flag in the signed authenticator data, so a stored proof shows that verification happened.
-- No release exists, so the default only covers rows that cannot exist yet; new rows always set it.
ALTER TABLE step_up_proofs
    ADD COLUMN uv_required INTEGER NOT NULL DEFAULT 1 CHECK (uv_required IN (0, 1));
