CREATE TABLE admin_registration (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    token_hash BYTEA CHECK (token_hash IS NULL OR octet_length(token_hash) = 32)
);
