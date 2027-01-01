CREATE TABLE log_bases (
    vault_id BLOB NOT NULL,
    device_id BLOB NOT NULL,
    seq INTEGER NOT NULL CHECK (seq > 1),
    hash BLOB NOT NULL CHECK (length(hash) = 32),
    PRIMARY KEY (vault_id, device_id),
    FOREIGN KEY (vault_id, device_id) REFERENCES devices(vault_id, device_id) ON DELETE CASCADE
) STRICT;

CREATE TABLE retained_checkpoints (
    vault_id BLOB PRIMARY KEY REFERENCES vaults(id) ON DELETE CASCADE,
    proof BLOB NOT NULL
) STRICT;
