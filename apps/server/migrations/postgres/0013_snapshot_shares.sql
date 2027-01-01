CREATE TABLE snapshot_shares (
    vault_id BYTEA NOT NULL REFERENCES vaults (id) ON DELETE CASCADE,
    id BYTEA NOT NULL,
    verifier BYTEA NOT NULL,
    expires_ms BIGINT NOT NULL,
    openings BIGINT NOT NULL,
    delay_ms BIGINT NOT NULL,
    ready_ms BIGINT,
    ciphertext BYTEA,
    wrapped_key BYTEA,
    escrow_signer BYTEA,
    PRIMARY KEY (vault_id, id)
);
