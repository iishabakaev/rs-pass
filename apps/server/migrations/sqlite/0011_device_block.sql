-- Relay-local access restriction; independent of the signed device certificate.
ALTER TABLE devices ADD COLUMN server_blocked INTEGER NOT NULL DEFAULT 0
    CHECK (server_blocked IN (0, 1));
