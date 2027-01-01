CREATE TABLE snapshot_shares (
    vault_id BLOB NOT NULL REFERENCES vaults (id) ON DELETE CASCADE,
    id BLOB NOT NULL,
    verifier BLOB NOT NULL,
    expires_ms INTEGER NOT NULL,
    openings INTEGER NOT NULL,
    delay_ms INTEGER NOT NULL,
    ready_ms INTEGER,
    ciphertext BLOB,
    wrapped_key BLOB,
    escrow_signer BLOB,
    PRIMARY KEY (vault_id, id)
) STRICT;
