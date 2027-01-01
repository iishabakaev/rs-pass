ALTER TABLE vaults ADD COLUMN last_sync_ms INTEGER CHECK (last_sync_ms >= 0);
