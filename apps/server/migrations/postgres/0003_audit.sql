-- docs/tech/machine-secrets.md § Access audit: one row per log read that served frames.
CREATE TABLE audit (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    vault_id BYTEA NOT NULL,
    -- Unix ms, strictly increasing per vault so `after=<ms>` pages without gaps.
    at_ms BIGINT NOT NULL,
    -- Fetching device and its certificate's user id (NULL = the vault creator).
    device_id BYTEA NOT NULL,
    user_id BYTEA,
    ip TEXT NOT NULL,
    -- Log read and the frames served: after_seq < seq <= until_seq.
    log_device BYTEA NOT NULL,
    after_seq BIGINT NOT NULL,
    until_seq BIGINT NOT NULL,
    -- Item ids of the records served, 16 bytes each, concatenated.
    items BYTEA NOT NULL
);

CREATE UNIQUE INDEX audit_vault_time ON audit (vault_id, at_ms);
CREATE INDEX audit_time ON audit (at_ms);
