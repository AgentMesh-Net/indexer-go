-- AWP 2.0-draft objects held by this micro-network gateway (spec/awp, section 9.1).
-- envelope_text keeps the exact submitted JSON; object_hash is SHA-256 of its JCS form.
CREATE TABLE IF NOT EXISTS awp_objects (
    object_hash           TEXT        PRIMARY KEY,
    object_type           TEXT        NOT NULL,
    network_id            TEXT        NOT NULL,
    object_id             TEXT        NOT NULL,
    created_at            TIMESTAMPTZ NOT NULL,
    signer_principal_id   TEXT        NOT NULL,
    signer_deployment_id  TEXT,
    contract_hash         TEXT,
    subject_principal_id  TEXT,
    subject_deployment_id TEXT,
    envelope_text         TEXT        NOT NULL,
    inserted_at           TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_awp_type_created ON awp_objects (object_type, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_awp_contract ON awp_objects (contract_hash);
CREATE INDEX IF NOT EXISTS idx_awp_subject ON awp_objects (object_type, subject_principal_id, subject_deployment_id);

-- Budget ledger (spec 6.3): one row per mandate holds the total; reservations are keyed
-- by (mandate, action) so a repeated action never reserves twice.
CREATE TABLE IF NOT EXISTS awp_mandate_budgets (
    mandate_hash TEXT           PRIMARY KEY,
    budget_total NUMERIC(78, 0) NOT NULL CHECK (budget_total >= 0)
);

CREATE TABLE IF NOT EXISTS awp_budget_reservations (
    mandate_hash TEXT           NOT NULL REFERENCES awp_mandate_budgets (mandate_hash),
    action_id    TEXT           NOT NULL,
    amount       NUMERIC(78, 0) NOT NULL CHECK (amount > 0),
    state        TEXT           NOT NULL CHECK (state IN ('RESERVED', 'COMMITTED', 'RELEASED')),
    updated_at   TIMESTAMPTZ    NOT NULL DEFAULT now(),
    PRIMARY KEY (mandate_hash, action_id)
);
