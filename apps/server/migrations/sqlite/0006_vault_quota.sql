ALTER TABLE vaults ADD COLUMN quota_bytes INTEGER CHECK (quota_bytes >= 0 AND quota_bytes <= 9007199254740991);
