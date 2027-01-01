-- docs/tech/machine-secrets.md § Access audit: one row per log read that served frames.
CREATE TABLE audit (
    id INTEGER PRIMARY KEY,
    vault_id BLOB NOT NULL,
    -- Unix ms, strictly increasing per vault so `after=<ms>` pages without gaps.
    at_ms INTEGER NOT NULL,
    -- Fetching device and its certificate's user id (NULL = the vault creator).
    device_id BLOB NOT NULL,
    user_id BLOB,
    ip TEXT NOT NULL,
    -- Log read and the frames served: after_seq < seq <= until_seq.
    log_device BLOB NOT NULL,
    after_seq INTEGER NOT NULL,
    until_seq INTEGER NOT NULL,
    -- Item ids of the records served, 16 bytes each, concatenated.
    items BLOB NOT NULL
) STRICT;

CREATE UNIQUE INDEX audit_vault_time ON audit (vault_id, at_ms);
CREATE INDEX audit_time ON audit (at_ms);
