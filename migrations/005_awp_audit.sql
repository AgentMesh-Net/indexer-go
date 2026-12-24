-- AWP gateway audit log (spec/awp section 9.2): one row per event, hash-chained by seq.
-- recorded_at and amount keep the exact strings that were hashed.
CREATE TABLE IF NOT EXISTS awp_audit_events (
    seq           BIGINT PRIMARY KEY CHECK (seq >= 1),
    network_id    TEXT   NOT NULL,
    prev_hash     TEXT   NOT NULL,
    recorded_at   TEXT   NOT NULL,
    event         TEXT   NOT NULL,
    object_hash   TEXT,
    object_type   TEXT,
    contract_hash TEXT,
    principal_id  TEXT,
    deployment_id TEXT,
    mandate_hash  TEXT,
    amount        TEXT,
    code          TEXT,
    detail        TEXT   NOT NULL DEFAULT '',
    event_hash    TEXT   NOT NULL UNIQUE,
    evidence_text TEXT
);

CREATE INDEX IF NOT EXISTS idx_awp_audit_contract ON awp_audit_events (contract_hash, seq);
CREATE INDEX IF NOT EXISTS idx_awp_audit_principal ON awp_audit_events (principal_id, seq);
CREATE INDEX IF NOT EXISTS idx_awp_audit_object ON awp_audit_events (object_hash);

-- The log is append-only. The hash chain and signed heads detect rewrites by anyone
-- with database access; this trigger stops accidental ones.
CREATE OR REPLACE FUNCTION awp_audit_append_only() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'awp_audit_events is append-only';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS awp_audit_no_change ON awp_audit_events;
CREATE TRIGGER awp_audit_no_change BEFORE UPDATE OR DELETE ON awp_audit_events
    FOR EACH ROW EXECUTE FUNCTION awp_audit_append_only();

-- Budget events name the agent whose mandate holds the budget.
ALTER TABLE awp_budget_reservations ADD COLUMN IF NOT EXISTS principal_id TEXT;
ALTER TABLE awp_budget_reservations ADD COLUMN IF NOT EXISTS deployment_id TEXT;

-- At most one receipt per contract, even when two requests race.
CREATE UNIQUE INDEX IF NOT EXISTS uq_awp_receipt_per_contract ON awp_objects (contract_hash)
    WHERE object_type = 'receipt';
