CREATE TABLE admin_storage_default (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    vault_quota_bytes BIGINT NOT NULL CHECK (vault_quota_bytes BETWEEN 0 AND 9007199254740991)
);
