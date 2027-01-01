-- docs/tech/sync.md § Server transport. Ids: 16-byte UUIDs; hashes: SHA-256.
CREATE TABLE vaults (
    id BYTEA PRIMARY KEY,
    join_cbor BYTEA NOT NULL,
    -- +1 per join file replace; a push verified against an older join file is retried.
    join_version BIGINT NOT NULL,
    -- Last per-vault frame sequence number handed out.
    vault_seq BIGINT NOT NULL,
    bytes BIGINT NOT NULL
);

CREATE TABLE devices (
    vault_id BYTEA NOT NULL REFERENCES vaults (id),
    device_id BYTEA NOT NULL,
    -- DeviceCert CBOR accepted at first login.
    cert BYTEA NOT NULL,
    head_seq BIGINT NOT NULL,
    head_hash BYTEA NOT NULL,
    PRIMARY KEY (vault_id, device_id)
);

CREATE TABLE frames (
    vault_id BYTEA NOT NULL,
    device_id BYTEA NOT NULL,
    seq BIGINT NOT NULL,
    vault_seq BIGINT NOT NULL,
    frame BYTEA NOT NULL,
    PRIMARY KEY (vault_id, device_id, seq),
    FOREIGN KEY (vault_id, device_id) REFERENCES devices (vault_id, device_id)
);

CREATE UNIQUE INDEX frames_vault_seq ON frames (vault_id, vault_seq);

CREATE TABLE challenges (
    nonce_hash BYTEA PRIMARY KEY,
    vault_id BYTEA NOT NULL,
    device_id BYTEA NOT NULL,
    expires_ms BIGINT NOT NULL
);

CREATE INDEX challenges_expiry ON challenges (expires_ms);

CREATE TABLE sessions (
    token_hash BYTEA PRIMARY KEY,
    vault_id BYTEA NOT NULL,
    device_id BYTEA NOT NULL,
    expires_ms BIGINT NOT NULL
);

CREATE INDEX sessions_expiry ON sessions (expires_ms);
