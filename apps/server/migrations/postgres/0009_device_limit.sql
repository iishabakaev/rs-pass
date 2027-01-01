CREATE TABLE admin_device_limit (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    max_devices_per_vault BIGINT NOT NULL CHECK (max_devices_per_vault BETWEEN 0 AND 4294967295)
);
