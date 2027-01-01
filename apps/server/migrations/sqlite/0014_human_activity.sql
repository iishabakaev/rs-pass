CREATE TABLE human_activity (
    vault_id BLOB NOT NULL,
    device_id BLOB NOT NULL,
    version INTEGER NOT NULL CHECK (version > 0),
    packet BLOB NOT NULL CHECK (length(packet) <= 131072),
    PRIMARY KEY (vault_id, device_id),
    FOREIGN KEY (vault_id, device_id) REFERENCES devices (vault_id, device_id) ON DELETE CASCADE
) STRICT;
