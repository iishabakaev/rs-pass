-- Item id of a record frame (16 bytes), empty for other payloads; NULL for frames stored
-- before this migration (the access audit then decodes the served frames).
ALTER TABLE frames ADD COLUMN item_id BYTEA;
