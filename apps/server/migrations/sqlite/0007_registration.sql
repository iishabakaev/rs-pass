CREATE TABLE admin_registration (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    token_hash BLOB CHECK (token_hash IS NULL OR (typeof(token_hash) = 'blob' AND length(token_hash) = 32))
);
