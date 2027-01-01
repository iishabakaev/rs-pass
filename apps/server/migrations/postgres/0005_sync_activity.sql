ALTER TABLE vaults ADD COLUMN last_sync_ms BIGINT CHECK (last_sync_ms >= 0);
