-- docs/tech/sharing.md § Server ACL: Ed25519 key of the creator's genesis, the trust anchor
-- of the membership fold; NULL for a vault without membership entries.
ALTER TABLE vaults ADD COLUMN anchor BYTEA;
