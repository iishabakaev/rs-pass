CREATE TABLE admin_vault_limit (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    max_vaults INTEGER NOT NULL CHECK (typeof(max_vaults) = 'integer' AND max_vaults BETWEEN 0 AND 9007199254740991)
);
