-- docs/tech/sync.md § Server transport. Ids: 16-byte UUIDs; hashes: SHA-256.
CREATE TABLE vaults (
    id BLOB PRIMARY KEY,
    join_cbor BLOB NOT NULL,
    -- +1 per join file replace; a push verified against an older join file is retried.
    join_version INTEGER NOT NULL,
    -- Last per-vault frame sequence number handed out.
    vault_seq INTEGER NOT NULL,
    bytes INTEGER NOT NULL
) STRICT;

CREATE TABLE devices (
    vault_id BLOB NOT NULL REFERENCES vaults (id),
    device_id BLOB NOT NULL,
    -- DeviceCert CBOR accepted at first login.
    cert BLOB NOT NULL,
    head_seq INTEGER NOT NULL,
    head_hash BLOB NOT NULL,
    PRIMARY KEY (vault_id, device_id)
) STRICT;

CREATE TABLE frames (
    vault_id BLOB NOT NULL,
    device_id BLOB NOT NULL,
    seq INTEGER NOT NULL,
    vault_seq INTEGER NOT NULL,
    frame BLOB NOT NULL,
    PRIMARY KEY (vault_id, device_id, seq),
    FOREIGN KEY (vault_id, device_id) REFERENCES devices (vault_id, device_id)
) STRICT;

CREATE UNIQUE INDEX frames_vault_seq ON frames (vault_id, vault_seq);

CREATE TABLE challenges (
    nonce_hash BLOB PRIMARY KEY,
    vault_id BLOB NOT NULL,
    device_id BLOB NOT NULL,
    expires_ms INTEGER NOT NULL
) STRICT;

CREATE INDEX challenges_expiry ON challenges (expires_ms);

CREATE TABLE sessions (
    token_hash BLOB PRIMARY KEY,
    vault_id BLOB NOT NULL,
    device_id BLOB NOT NULL,
    expires_ms INTEGER NOT NULL
) STRICT;

CREATE INDEX sessions_expiry ON sessions (expires_ms);
