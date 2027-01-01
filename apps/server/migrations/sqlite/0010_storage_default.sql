CREATE TABLE admin_storage_default (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    vault_quota_bytes INTEGER NOT NULL CHECK (typeof(vault_quota_bytes) = 'integer' AND vault_quota_bytes BETWEEN 0 AND 9007199254740991)
);
