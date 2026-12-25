-- What the owner signs about the recording on a machine (decision 0005).

-- Which loss of records waits for the owner, by the time that the machine gave it. NULL if none does.
ALTER TABLE host_recording ADD COLUMN lost_at INTEGER CHECK (lost_at IS NULL OR lost_at >= 0);

-- What a machine is to do for the owner's signature. What it answers is stored nowhere.
CREATE TABLE activity_orders (
    -- The signed proof in step_up_proofs. No foreign key: the login migrations own that table.
    proof_id     TEXT PRIMARY KEY NOT NULL,
    host_id      TEXT NOT NULL REFERENCES hosts (id),
    -- To see what changed in this folder, or NULL to go on after lost records.
    loan_id      TEXT REFERENCES folder_requests (id),
    person_id    TEXT NOT NULL,
    created_at   INTEGER NOT NULL,
    answered_at  INTEGER CHECK (answered_at IS NULL OR answered_at >= created_at)
) STRICT;

CREATE INDEX activity_orders_open ON activity_orders (host_id, created_at) WHERE answered_at IS NULL;
CREATE INDEX activity_orders_by_loan ON activity_orders (loan_id, person_id, created_at);
