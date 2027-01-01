-- Relay-local access restriction; independent of the signed device certificate.
ALTER TABLE devices ADD COLUMN server_blocked BOOLEAN NOT NULL DEFAULT FALSE;
