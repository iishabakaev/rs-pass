CREATE TABLE log_bases (
    vault_id BYTEA NOT NULL,
    device_id BYTEA NOT NULL,
    seq BIGINT NOT NULL CHECK (seq > 1),
    hash BYTEA NOT NULL CHECK (octet_length(hash) = 32),
    PRIMARY KEY (vault_id, device_id),
    FOREIGN KEY (vault_id, device_id) REFERENCES devices(vault_id, device_id) ON DELETE CASCADE
);

CREATE TABLE retained_checkpoints (
    vault_id BYTEA PRIMARY KEY REFERENCES vaults(id) ON DELETE CASCADE,
    proof BYTEA NOT NULL
);
