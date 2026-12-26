-- Delivering again after a key's value changed (decision 0007). The owner asks for it, not an AI. The machine writes a
-- new document for each delivery that stands, and one signature approves all of them.

-- When the owner last asked for the new value to be delivered in this one's place.
ALTER TABLE deliveries ADD COLUMN renew_at INTEGER;

CREATE TRIGGER deliveries_renew BEFORE UPDATE OF renew_at ON deliveries
WHEN NEW.renew_at IS NOT OLD.renew_at AND (
        NEW.renew_at IS NULL OR NEW.renew_at < coalesce(OLD.renew_at, OLD.written_at)
        OR OLD.state <> 'written' OR OLD.recalled_at IS NOT NULL)
BEGIN SELECT RAISE(ABORT, 'only a delivery that stands can be made again'); END;

-- The delivery that this one takes the place of. An AI's own request has none.
ALTER TABLE delivery_requests ADD COLUMN renews TEXT REFERENCES delivery_requests (id);

CREATE INDEX delivery_requests_renews ON delivery_requests (renews) WHERE renews IS NOT NULL;

-- A machine can't pass off an AI's request as the owner's: it must be for the same thing, and the owner asked for it.
CREATE TRIGGER delivery_requests_renews_asked BEFORE INSERT ON delivery_requests
WHEN NEW.renews IS NOT NULL AND NOT EXISTS (
    SELECT 1 FROM delivery_requests r JOIN deliveries d ON d.request_id = r.id
    WHERE r.id = NEW.renews AND r.host_id = NEW.host_id AND r.identity_id = NEW.identity_id
      AND r.account = NEW.account AND r.delivery = NEW.delivery
      AND d.state = 'written' AND d.recalled_at IS NULL
      AND NEW.created_at BETWEEN d.renew_at AND d.renew_at + 900000)
BEGIN SELECT RAISE(ABORT, 'nobody asked for this delivery to be made again'); END;

CREATE TRIGGER delivery_requests_renews_fixed BEFORE UPDATE OF renews ON delivery_requests
WHEN NEW.renews IS NOT OLD.renews
BEGIN SELECT RAISE(ABORT, 'what a delivery request asked for cannot change'); END;
