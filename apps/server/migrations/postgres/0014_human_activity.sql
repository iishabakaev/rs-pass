CREATE TABLE human_activity (
    vault_id BYTEA NOT NULL,
    device_id BYTEA NOT NULL,
    version BIGINT NOT NULL CHECK (version > 0),
    packet BYTEA NOT NULL CHECK (octet_length(packet) <= 131072),
    PRIMARY KEY (vault_id, device_id),
    FOREIGN KEY (vault_id, device_id) REFERENCES devices (vault_id, device_id) ON DELETE CASCADE
);
